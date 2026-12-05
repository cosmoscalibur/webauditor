//! Orchestration: choose pages, capture them in the browser, apply the rules.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    time::Duration,
};

use auditor_browser::{CaptureKind, CaptureRequest, ChromiumDriver, ChromiumOptions, Profile};
use auditor_csp::ResourceKind;
use auditor_html::extract;
use auditor_model::{
    Finding, Severity,
    dynamic::{DynamicPage, DynamicReport, DynamicSummary, PagePerformance, PerfRun},
};
use auditor_net::{
    audit::Progress,
    client::{ClientOptions, HttpClient},
    sitemap::{self, Sitemap},
    verify::{Verifier, VerifierConfig},
};
use auditor_policy::Scope;
use futures_util::stream::{self, StreamExt};
use serde_json::json;
use url::Url;

use crate::{
    a11y,
    common::{finding, page_occurrence},
    csp, perf,
    sampling::{self, SampleMode, Selection, Stratum},
};

pub struct DynamicConfig {
    pub urls: Vec<Url>,
    pub sitemaps: Vec<Url>,
    pub sample: SampleMode,
    pub perf: bool,
    pub csp: bool,
    pub a11y: bool,
    pub profile: Profile,
    /// Performance runs per page; the report carries the median.
    pub runs: usize,
    /// Policy evaluated as report-only on every page (from `--csp-file`).
    pub candidate_csp: Option<String>,
    pub client: ClientOptions,
    pub browser: ChromiumOptions,
    pub severity_overrides: BTreeMap<String, Severity>,
    pub progress: Option<Progress>,
    pub capture_timeout: Duration,
}

impl DynamicConfig {
    pub fn new(browser: ChromiumOptions) -> Self {
        DynamicConfig {
            urls: Vec::new(),
            sitemaps: Vec::new(),
            sample: SampleMode::Auto,
            perf: true,
            csp: true,
            a11y: true,
            profile: Profile::Mobile,
            runs: 3,
            candidate_csp: None,
            client: ClientOptions::default(),
            browser,
            severity_overrides: BTreeMap::new(),
            progress: None,
            capture_timeout: Duration::from_secs(45),
        }
    }

    fn modules(&self) -> Vec<String> {
        [(self.perf, "perf"), (self.csp, "csp"), (self.a11y, "a11y")]
            .into_iter()
            .filter(|(on, _)| *on)
            .map(|(_, name)| name.to_string())
            .collect()
    }
}

fn say(progress: &Option<Progress>, message: String) {
    if let Some(p) = progress {
        p(message);
    }
}

/// Pages found in the sitemaps (following sitemap indexes).
async fn sitemap_pages(
    verifier: &Verifier,
    roots: &[Url],
    progress: &Option<Progress>,
) -> Vec<Url> {
    let mut pages = Vec::new();
    let mut queue: Vec<(Url, usize)> = roots.iter().cloned().map(|u| (u, 0)).collect();
    let mut seen: HashSet<String> = HashSet::new();
    while let Some((url, depth)) = queue.pop() {
        if !seen.insert(url.to_string()) {
            continue;
        }
        let (_, text) = verifier.fetch_text(&url, 5 * 1024 * 1024).await;
        let Some(parsed) = text.and_then(|t| sitemap::parse(&t).ok()) else {
            say(progress, format!("sitemap {url} could not be read"));
            continue;
        };
        match parsed {
            Sitemap::Index(locs) if depth < 3 => {
                queue.extend(
                    locs.into_iter()
                        .filter_map(|l| Url::parse(&l.url).ok())
                        .map(|u| (u, depth + 1)),
                );
            }
            Sitemap::Index(_) => {}
            Sitemap::UrlSet(locs) => {
                pages.extend(
                    locs.into_iter()
                        .filter_map(|l| Url::parse(&l.url).ok())
                        .filter(|u| matches!(u.scheme(), "http" | "https")),
                );
            }
        }
    }
    pages
}

/// Fetches a few pages per path segment to learn which templates exist.
async fn classify(
    verifier: &Verifier,
    candidates: Vec<Url>,
    progress: &Option<Progress>,
) -> Vec<(Url, String)> {
    let mut by_segment: BTreeMap<String, Vec<Url>> = BTreeMap::new();
    for url in sampling::ordered(candidates) {
        by_segment
            .entry(sampling::first_segment(&url))
            .or_default()
            .push(url);
    }
    let probes: Vec<Url> = by_segment
        .into_values()
        .flat_map(|pages| pages.into_iter().take(sampling::PROBE_PER_SEGMENT))
        .collect();
    say(
        progress,
        format!(
            "sampling: fetching {} pages to learn the templates",
            probes.len()
        ),
    );
    stream::iter(probes)
        .map(|url| async move {
            let page = verifier.fetch_page(&url, 3 * 1024 * 1024).await;
            let fingerprint = page
                .body
                .as_deref()
                .map(|b| format!("{:08x}", extract(b).fingerprint() as u32));
            (url, fingerprint)
        })
        .buffer_unordered(4)
        .filter_map(|(url, fp)| async move { fp.map(|fp| (url, fp)) })
        .collect()
        .await
}

/// Pages audited under one policy and the resources they loaded: (page, kind, resource).
type PolicyPages = (Vec<String>, Vec<(Url, ResourceKind, Url)>);

/// What one audited page contributes to the report-level analyses.
struct Observation {
    final_url: Url,
    enforced_policy: Option<String>,
    resources: Vec<(ResourceKind, Url)>,
    violations: Vec<auditor_model::dynamic::CspViolation>,
    raw_resources: Vec<auditor_browser::Resource>,
}

struct PageOutcome {
    page: DynamicPage,
    findings: Vec<Finding>,
    observation: Option<Observation>,
}

/// Whether the sampled pages of a stratum disagree about serious problems
/// (high or error findings). A problem every page shares belongs to the
/// template and is already characterized; one that only some pages have is
/// content-specific, so the rest of the stratum may hold more. At least two
/// sampled pages are needed to tell.
pub fn inconsistent_serious(per_page: &[Vec<&Finding>]) -> bool {
    if per_page.len() < 2 {
        return false;
    }
    let serious = |page: &Vec<&Finding>| -> BTreeSet<String> {
        page.iter()
            .filter(|f| f.severity >= Severity::High && f.rule_id != "page-not-captured")
            .map(|f| f.rule_id.clone())
            .collect()
    };
    let first = serious(&per_page[0]);
    per_page[1..].iter().any(|p| serious(p) != first)
}

fn usable(c: &auditor_browser::PageCapture) -> Result<(), String> {
    if c.timed_out {
        return Err("timed out".into());
    }
    if let Some(e) = &c.error {
        return Err(e.clone());
    }
    match c.status {
        Some(s) if s >= 400 => Err(format!("HTTP {s}")),
        Some(_) => Ok(()),
        None => Err("no response".into()),
    }
}

async fn audit_page(
    driver: &ChromiumDriver,
    cfg: &DynamicConfig,
    sel: &Selection,
) -> Result<PageOutcome, String> {
    let url = sel.url.as_str();
    let mut page = DynamicPage {
        url: url.to_string(),
        stratum: sel.stratum.clone(),
        selected_as: sel.selected_as.to_string(),
        ..Default::default()
    };
    let mut findings = Vec::new();
    let mut observation = None;
    let mut failures: Vec<String> = Vec::new();

    if cfg.perf {
        let mut runs: Vec<(PerfRun, auditor_browser::PageCapture)> = Vec::new();
        for _ in 0..cfg.runs.max(1) {
            let capture = driver
                .capture(CaptureRequest {
                    url: sel.url.clone(),
                    kind: CaptureKind::Performance(cfg.profile),
                    timeout: cfg.capture_timeout,
                    quiet: Duration::from_millis(1000),
                })
                .await?;
            match usable(&capture) {
                Ok(()) => {
                    if let Some(run) = perf::run_from_capture(&capture) {
                        page.status = capture.status;
                        page.final_url = capture.final_url.as_ref().map(Url::to_string);
                        runs.push((run, capture));
                    }
                }
                Err(e) => failures.push(e),
            }
        }
        if !runs.is_empty() {
            let metrics: Vec<PerfRun> = runs.iter().map(|(r, _)| r.clone()).collect();
            let rep = perf::representative(&metrics);
            let rep_page = runs[rep].1.page.clone().unwrap_or_default();
            let lcp = perf::lcp_element(&rep_page);
            let performance = PagePerformance {
                profile: cfg.profile.as_str().to_string(),
                data: "lab".into(),
                median: PerfRun::median_of(&metrics),
                runs: metrics,
                waterfall: perf::waterfall(&rep_page),
                lcp_element: lcp.clone(),
            };
            findings.extend(perf::metric_findings(url, &performance));
            findings.extend(perf::dom_findings(url, &rep_page, lcp.as_ref()));
            page.performance = Some(performance);
        }
    }

    if cfg.csp || cfg.a11y {
        let candidate = if cfg.csp {
            cfg.candidate_csp.clone()
        } else {
            None
        };
        let capture = driver
            .capture(CaptureRequest {
                url: sel.url.clone(),
                kind: CaptureKind::Inspect {
                    axe: cfg.a11y,
                    candidate_csp: candidate.clone(),
                },
                timeout: cfg.capture_timeout,
                quiet: Duration::from_millis(1500),
            })
            .await?;
        match usable(&capture) {
            Err(e) => failures.push(e),
            Ok(()) => {
                page.status = capture.status;
                page.final_url = capture.final_url.as_ref().map(Url::to_string);
                findings.extend(perf::network_findings(
                    url,
                    capture.final_url.as_ref(),
                    &capture.resources,
                ));
                if cfg.csp {
                    let page_csp = csp::page_csp(&capture, candidate.as_deref());
                    findings.extend(csp::page_findings(url, &page_csp));
                    observation = Some(Observation {
                        final_url: capture.final_url.clone().unwrap_or_else(|| sel.url.clone()),
                        enforced_policy: (!page_csp.enforced.is_empty())
                            .then(|| page_csp.enforced.join("; ")),
                        resources: capture
                            .resources
                            .iter()
                            .filter_map(|r| {
                                Some((ResourceKind::from_cdp(&r.kind), Url::parse(&r.url).ok()?))
                            })
                            .collect(),
                        violations: page_csp.violations.clone(),
                        raw_resources: capture.resources.clone(),
                    });
                    page.csp = Some(page_csp);
                }
                if let Some(axe) = &capture.axe {
                    page.a11y = Some(a11y::summary(axe));
                    findings.extend(a11y::findings(url, axe));
                }
            }
        }
    }

    if page.performance.is_none() && page.csp.is_none() && page.a11y.is_none() {
        let why = failures
            .first()
            .cloned()
            .unwrap_or_else(|| "nothing was captured".into());
        findings.push(finding(
            "page-not-captured",
            Severity::Warning,
            url,
            format!("The browser could not audit the page: {why}"),
            None,
            vec![page_occurrence(url, "document")],
            json!({ "errors": failures }),
        ));
    }
    page.errors = failures;
    Ok(PageOutcome {
        page,
        findings,
        observation,
    })
}

pub async fn run(cfg: DynamicConfig) -> Result<DynamicReport, String> {
    if cfg.urls.is_empty() && cfg.sitemaps.is_empty() {
        return Err("nothing to audit: give at least one --url or --sitemap".into());
    }
    let verifier = Verifier::new(
        HttpClient::new(&cfg.client)?,
        Scope::new(Vec::new()),
        VerifierConfig::default(),
    );

    let mut candidates = sitemap_pages(&verifier, &cfg.sitemaps, &cfg.progress).await;
    candidates.extend(cfg.urls.iter().cloned());
    let candidates: Vec<Url> = candidates
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let strata: Vec<Stratum> = if cfg.sample == SampleMode::All {
        sampling::build_strata(
            candidates
                .iter()
                .cloned()
                .map(|u| (u, "-".to_string()))
                .collect(),
        )
    } else {
        sampling::build_strata(classify(&verifier, candidates, &cfg.progress).await)
    };
    let mut selected = sampling::select(&cfg.urls, &strata, &cfg.sample);
    say(
        &cfg.progress,
        format!(
            "auditing {} pages in {} strata",
            selected.len(),
            strata.len()
        ),
    );

    let driver = ChromiumDriver::new(cfg.browser.clone());
    let mut outcomes: Vec<PageOutcome> = Vec::new();
    let mut expanded_strata: HashSet<String> = HashSet::new();
    let mut queue: Vec<Selection> = std::mem::take(&mut selected);
    let mut done: HashSet<String> = HashSet::new();
    let total_first_round = queue.len();
    let mut index = 0;
    while index < queue.len() {
        let sel = queue[index].clone();
        index += 1;
        if !done.insert(sel.url.to_string()) {
            continue;
        }
        say(
            &cfg.progress,
            format!("page {index}/{}: {}", queue.len(), sel.url),
        );
        let outcome = audit_page(&driver, &cfg, &sel)
            .await
            .map_err(|e| driver.note().unwrap_or(e))?;
        // One round of expansion, once the first round is done.
        if index == total_first_round {
            let all: Vec<&PageOutcome> = outcomes.iter().chain(std::iter::once(&outcome)).collect();
            let taken: HashSet<String> = done.clone();
            for s in &strata {
                let sampled: Vec<&PageOutcome> = all
                    .iter()
                    .copied()
                    .filter(|o| o.page.stratum == s.key)
                    .collect();
                let per_page: Vec<Vec<&Finding>> = sampled
                    .iter()
                    .map(|o| o.findings.iter().collect())
                    .collect();
                if inconsistent_serious(&per_page) && expanded_strata.insert(s.key.clone()) {
                    let more = sampling::expansion(s, &taken);
                    if !more.is_empty() {
                        say(
                            &cfg.progress,
                            format!(
                                "stratum {} has page-specific serious findings: auditing {} more pages",
                                s.key,
                                more.len()
                            ),
                        );
                    }
                    queue.extend(more);
                }
            }
        }
        outcomes.push(outcome);
    }
    let browser_version = driver.browser_version().unwrap_or_else(|| "unknown".into());

    // Report-level analyses.
    let mut inventory = csp::Inventory::default();
    let mut by_policy: BTreeMap<String, PolicyPages> = BTreeMap::new();
    for o in &outcomes {
        if let Some(obs) = &o.observation {
            inventory.add_page(
                &o.page.url,
                Some(&obs.final_url),
                &obs.raw_resources,
                &obs.violations,
            );
            if let Some(policy) = &obs.enforced_policy {
                let entry = by_policy.entry(policy.clone()).or_default();
                entry.0.push(o.page.url.clone());
                entry.1.extend(
                    obs.resources
                        .iter()
                        .map(|(k, u)| (obs.final_url.clone(), *k, u.clone())),
                );
            }
        }
    }
    let mut findings: Vec<Finding> = outcomes.iter().flat_map(|o| o.findings.clone()).collect();
    for (policy, (pages, observed)) in &by_policy {
        findings.extend(csp::unused_allowances(policy, pages, observed));
    }
    for f in &mut findings {
        if let Some(sev) = cfg.severity_overrides.get(&f.rule_id) {
            f.severity = *sev;
        }
    }
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.url.cmp(&b.url))
    });
    let pages: Vec<DynamicPage> = outcomes.into_iter().map(|o| o.page).collect();
    let mut summary = DynamicSummary {
        pages_requested: pages.len(),
        pages_captured: pages
            .iter()
            .filter(|p| p.performance.is_some() || p.csp.is_some() || p.a11y.is_some())
            .count(),
        ..Default::default()
    };
    summary.pages_failed = summary.pages_requested - summary.pages_captured;
    for f in &findings {
        *summary
            .findings_by_severity
            .entry(f.severity.as_str().into())
            .or_default() += 1;
    }
    Ok(DynamicReport {
        schema_version: auditor_model::SCHEMA_VERSION,
        tool_version: env!("CARGO_PKG_VERSION").into(),
        profile: cfg.profile.as_str().into(),
        modules: cfg.modules(),
        browser: browser_version,
        summary,
        pages,
        inventory: inventory.finish(),
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(rule: &str, severity: Severity) -> Finding {
        finding(rule, severity, "u", String::new(), None, vec![], json!({}))
    }

    #[test]
    fn expansion_needs_disagreement_between_sampled_pages() {
        let lcp = f("perf-lcp", Severity::High);
        let alt = f("a11y-image-alt", Severity::Error);
        let low = f("perf-font-display", Severity::Low);
        // Same serious findings everywhere: a template problem, no expansion.
        assert!(!inconsistent_serious(&[
            vec![&lcp, &low],
            vec![&lcp],
            vec![&lcp, &low]
        ]));
        // One page has a serious finding the others lack: expand.
        assert!(inconsistent_serious(&[
            vec![&lcp],
            vec![&lcp, &alt],
            vec![&lcp]
        ]));
        assert!(inconsistent_serious(&[vec![], vec![&alt]]));
        // Low-severity differences do not count; neither does a lone page.
        assert!(!inconsistent_serious(&[vec![&low], vec![]]));
        assert!(!inconsistent_serious(&[vec![&alt]]));
        // A page that could not be captured says nothing about the template.
        let gone = f("page-not-captured", Severity::Error);
        assert!(!inconsistent_serious(&[vec![&gone], vec![]]));
    }
}
