//! Orchestration: choose pages, capture them in the browser, apply the rules.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    time::Duration,
};

use auditor_browser::{
    CaptureKind, CaptureRequest, ChromiumDriver, ChromiumOptions, ProbeConfig, Profile,
};
use auditor_csp::ResourceKind;
use auditor_html::extract;
use auditor_model::{
    Finding, Severity,
    dynamic::{
        DynamicPage, DynamicReport, DynamicSummary, PageInteractions, PagePerformance, PerfRun,
        SelectionSummary,
    },
};
use auditor_net::{
    audit::Progress,
    client::{ClientOptions, HttpClient},
    sitemap::{self, Sitemap},
    verify::{Verifier, VerifierConfig},
};
use auditor_policy::{Include, Scope};
use futures_util::stream::{self, StreamExt};
use serde_json::json;
use url::Url;

use crate::{
    a11y,
    common::{finding, page_occurrence},
    csp, health, perf,
    sampling::{self, SampleMode, Selection, Stratum},
};

pub struct DynamicConfig {
    pub urls: Vec<Url>,
    pub sitemaps: Vec<Url>,
    pub sample: SampleMode,
    pub perf: bool,
    pub csp: bool,
    pub a11y: bool,
    /// Runtime health: script errors, failed subresources, oversized images, unused code.
    pub health: bool,
    /// Click the page's controls (bounded, side effects blocked) and report the errors.
    pub interact: bool,
    pub interact_max: usize,
    /// Controls whose text, id, classes or link match are not clicked.
    pub interact_exclude: Vec<String>,
    /// Pages that are always audited, on top of `urls`.
    pub include: Include,
    /// What earlier runs say about the pages.
    pub memory: sampling::Memory,
    /// Seed of the random part of the sample; a fresh one when `None`.
    pub seed: Option<u64>,
    /// Browsers inspecting pages at the same time (performance runs are always serial).
    pub browsers: usize,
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
            health: true,
            interact: true,
            interact_max: ProbeConfig::default().max_clicks,
            interact_exclude: Vec::new(),
            include: Include::default(),
            memory: sampling::Memory::default(),
            seed: None,
            browsers: std::thread::available_parallelism().map_or(1, |n| (n.get() / 2).clamp(1, 4)),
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
        [
            (self.perf, "perf"),
            (self.csp, "csp"),
            (self.a11y, "a11y"),
            (self.health, "health"),
            (self.interact, "interact"),
        ]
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

/// What is known about one page while its phases run.
struct Partial {
    page: DynamicPage,
    findings: Vec<Finding>,
    observation: Option<Observation>,
    failures: Vec<String>,
}

impl Partial {
    fn new(sel: &Selection) -> Partial {
        Partial {
            page: DynamicPage {
                url: sel.url.to_string(),
                stratum: sel.stratum.clone(),
                selected_as: sel.selected_as.to_string(),
                ..Default::default()
            },
            findings: Vec::new(),
            observation: None,
            failures: Vec::new(),
        }
    }

    fn finish(mut self) -> PageOutcome {
        if self.page.performance.is_none() && !self.page.inspected {
            let url = self.page.url.clone();
            let why = self
                .failures
                .first()
                .cloned()
                .unwrap_or_else(|| "nothing was captured".into());
            self.findings.push(finding(
                "page-not-captured",
                Severity::Warning,
                &url,
                format!("The browser could not audit the page: {why}"),
                None,
                vec![page_occurrence(&url, "document")],
                json!({ "errors": self.failures }),
            ));
        }
        self.page.errors = self.failures;
        PageOutcome {
            page: self.page,
            findings: self.findings,
            observation: self.observation,
        }
    }
}

/// Browsers that inspect pages at the same time. Performance runs never share
/// the machine: they all happen first, one at a time, on the first browser.
struct Pool {
    drivers: Vec<ChromiumDriver>,
    free: std::sync::Mutex<Vec<usize>>,
    slots: tokio::sync::Semaphore,
}

impl Pool {
    fn new(cfg: &DynamicConfig) -> Pool {
        let n = cfg.browsers.max(1);
        Pool {
            drivers: (0..n)
                .map(|_| ChromiumDriver::new(cfg.browser.clone()))
                .collect(),
            free: std::sync::Mutex::new((0..n).rev().collect()),
            slots: tokio::sync::Semaphore::new(n),
        }
    }

    async fn inspect<T>(&self, f: impl AsyncFnOnce(&ChromiumDriver) -> T) -> T {
        let _permit = self
            .slots
            .acquire()
            .await
            .expect("semaphore is never closed");
        let i = self
            .free
            .lock()
            .unwrap()
            .pop()
            .expect("a slot guards a free driver");
        let out = f(&self.drivers[i]).await;
        self.free.lock().unwrap().push(i);
        out
    }

    fn note(&self) -> Option<String> {
        self.drivers.iter().find_map(ChromiumDriver::note)
    }

    fn version(&self) -> Option<String> {
        self.drivers
            .iter()
            .find_map(ChromiumDriver::browser_version)
    }
}

/// Lab performance of one page: runs one after another, stopping at two when they agree.
async fn perf_phase(
    driver: &ChromiumDriver,
    cfg: &DynamicConfig,
    sel: &Selection,
    p: &mut Partial,
) -> Result<(), String> {
    let url = sel.url.as_str();
    let mut runs: Vec<(PerfRun, auditor_browser::PageCapture)> = Vec::new();
    for attempt in 0..cfg.runs.max(1) {
        if attempt == 2 && perf::stable(&runs.iter().map(|(r, _)| r.clone()).collect::<Vec<_>>()) {
            break;
        }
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
                    p.page.status = capture.status;
                    p.page.final_url = capture.final_url.as_ref().map(Url::to_string);
                    runs.push((run, capture));
                }
            }
            Err(e) => p.failures.push(e),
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
        p.findings.extend(perf::metric_findings(url, &performance));
        p.findings
            .extend(perf::dom_findings(url, &rep_page, lcp.as_ref()));
        p.page.performance = Some(performance);
    }
    Ok(())
}

/// One unthrottled load for resources, CSP, accessibility and runtime health.
async fn inspect_phase(
    driver: &ChromiumDriver,
    cfg: &DynamicConfig,
    sel: &Selection,
    mut p: Partial,
) -> Result<Partial, String> {
    let url = sel.url.as_str();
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
                probe: cfg.interact.then(|| ProbeConfig {
                    max_clicks: cfg.interact_max,
                    exclude: cfg.interact_exclude.clone(),
                }),
            },
            timeout: cfg.capture_timeout,
            quiet: Duration::from_millis(1500),
        })
        .await?;
    match usable(&capture) {
        Err(e) => p.failures.push(e),
        Ok(()) => {
            p.page.inspected = true;
            p.page.status = capture.status;
            p.page.final_url = capture.final_url.as_ref().map(Url::to_string);
            p.findings.extend(perf::network_findings(
                url,
                capture.final_url.as_ref(),
                &capture.resources,
            ));
            if cfg.csp {
                let page_csp = csp::page_csp(&capture, candidate.as_deref());
                p.findings.extend(csp::page_findings(url, &page_csp));
                p.observation = Some(Observation {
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
                p.page.csp = Some(page_csp);
            }
            if let Some(axe) = &capture.axe {
                p.page.a11y = Some(a11y::summary(axe));
                p.findings.extend(a11y::findings(url, axe));
            }
            if cfg.health {
                p.findings.extend(health::findings(url, &capture));
            }
            if cfg.interact {
                p.findings.extend(health::click_findings(url, &capture));
            }
            p.page.interactions = capture
                .probe
                .clone()
                .and_then(|v| serde_json::from_value::<PageInteractions>(v).ok());
        }
    }
    Ok(p)
}

/// Audits a batch: every performance run first and alone, then the
/// inspection loads on as many browsers as the pool has.
async fn process_batch(
    pool: &Pool,
    cfg: &DynamicConfig,
    batch: Vec<Selection>,
    first_index: usize,
    total: usize,
) -> Result<Vec<PageOutcome>, String> {
    let fail = |e: String| pool.note().unwrap_or(e);
    let mut partials: Vec<Partial> = batch.iter().map(Partial::new).collect();
    if cfg.perf {
        for (i, sel) in batch.iter().enumerate() {
            say(
                &cfg.progress,
                format!("performance {}/{total}: {}", first_index + i + 1, sel.url),
            );
            perf_phase(&pool.drivers[0], cfg, sel, &mut partials[i])
                .await
                .map_err(fail)?;
        }
    }
    if cfg.csp || cfg.a11y || cfg.health || cfg.interact {
        let done = std::sync::atomic::AtomicUsize::new(0);
        let results: Vec<Result<(usize, Partial), String>> =
            stream::iter(partials.into_iter().enumerate())
                .map(|(i, p)| {
                    let sel = &batch[i];
                    let done = &done;
                    async move {
                        let p = pool
                            .inspect(async |d| inspect_phase(d, cfg, sel, p).await)
                            .await?;
                        let n = done.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                        say(
                            &cfg.progress,
                            format!("inspection {}/{}: {}", first_index + n, total, sel.url),
                        );
                        Ok((i, p))
                    }
                })
                .buffer_unordered(pool.drivers.len())
                .collect()
                .await;
        let mut ordered: Vec<Option<Partial>> = (0..batch.len()).map(|_| None).collect();
        for r in results {
            let (i, p) = r.map_err(fail)?;
            ordered[i] = Some(p);
        }
        partials = ordered.into_iter().flatten().collect();
    }
    Ok(partials.into_iter().map(Partial::finish).collect())
}

pub async fn run(cfg: DynamicConfig) -> Result<DynamicReport, String> {
    if cfg.urls.is_empty() && cfg.sitemaps.is_empty() && cfg.include.literal_urls().is_empty() {
        return Err(
            "nothing to audit: give at least one --url, --sitemap or exact --include".into(),
        );
    }
    let verifier = Verifier::new(
        HttpClient::new(&cfg.client)?,
        Scope::new(Vec::new()),
        VerifierConfig::default(),
    );

    let mut candidates = sitemap_pages(&verifier, &cfg.sitemaps, &cfg.progress).await;
    candidates.extend(cfg.urls.iter().cloned());
    candidates.extend(cfg.include.literal_urls());
    let candidates: Vec<Url> = candidates
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mandatory: Vec<Url> = cfg
        .urls
        .iter()
        .cloned()
        .chain(
            candidates
                .iter()
                .filter(|u| cfg.include.matches(u))
                .cloned(),
        )
        .collect();
    let unmatched_include = cfg.include.unmatched(&candidates);
    let universe = candidates.len();
    let strata: Vec<Stratum> = match cfg.sample {
        // Nothing to spread: only the mandatory pages are audited.
        SampleMode::None => Vec::new(),
        SampleMode::All => sampling::build_strata(
            candidates
                .iter()
                .cloned()
                .map(|u| (u, "-".to_string()))
                .collect(),
        ),
        _ => sampling::build_strata(classify(&verifier, candidates, &cfg.progress).await),
    };
    let seed = cfg.seed.unwrap_or_else(sampling::fresh_seed);
    let chosen = sampling::select(&mandatory, &strata, &cfg.sample, &cfg.memory, seed);
    say(
        &cfg.progress,
        format!(
            "auditing {} pages in {} strata (seed {seed}): {} mandatory, {} earlier failures, {} random",
            chosen.selections.len(),
            strata.len(),
            chosen
                .selections
                .iter()
                .filter(|s| s.selected_as == "mandatory")
                .count(),
            chosen
                .selections
                .iter()
                .filter(|s| s.selected_as == "failed")
                .count(),
            chosen
                .selections
                .iter()
                .filter(|s| s.selected_as == "random")
                .count(),
        ),
    );
    for label in &unmatched_include {
        say(&cfg.progress, format!("include `{label}` matches no page"));
    }

    let pool = Pool::new(&cfg);
    let mut outcomes: Vec<PageOutcome> = Vec::new();
    let mut expanded_strata: HashSet<String> = HashSet::new();
    let mut done: HashSet<String> = HashSet::new();
    let mut queue: Vec<Selection> = chosen.selections.clone();
    let mut round = 0;
    loop {
        let batch: Vec<Selection> = queue
            .drain(..)
            .filter(|s| done.insert(s.url.to_string()))
            .collect();
        if batch.is_empty() {
            break;
        }
        let total = outcomes.len() + batch.len();
        let first_index = outcomes.len();
        outcomes.extend(process_batch(&pool, &cfg, batch, first_index, total).await?);
        // One round of expansion, after the first one.
        if round > 0 {
            break;
        }
        round += 1;
        let all: Vec<&PageOutcome> = outcomes.iter().collect();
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
                let more = sampling::expansion(s, &done);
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
    let browser_version = pool.version().unwrap_or_else(|| "unknown".into());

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
    for label in &unmatched_include {
        findings.push(finding(
            "include-unmatched",
            Severity::Info,
            label,
            format!("The include pattern `{label}` matches no page"),
            Some("Check the pattern, or add the page with --url.".into()),
            Vec::new(),
            json!({}),
        ));
    }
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
    let count = |category: &str| pages.iter().filter(|p| p.selected_as == category).count();
    let mut summary = DynamicSummary {
        pages_requested: pages.len(),
        pages_captured: pages
            .iter()
            .filter(|p| p.performance.is_some() || p.inspected)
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
        selection: SelectionSummary {
            seed,
            universe,
            budget: chosen.budget,
            failed_quota: chosen.failed_quota,
            mandatory: count("mandatory"),
            failed: count("failed"),
            random: count("random"),
            expanded: count("expanded"),
            carried_missing: chosen.carried_missing,
            include: cfg.include.labels(),
            unmatched_include,
        },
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
