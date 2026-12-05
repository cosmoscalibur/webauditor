//! Link audit: sitemap → pages → references → verdicts → findings.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque},
    net::{Ipv4Addr, Ipv6Addr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use auditor_html::{RefKind, Resolved, extract, resolve};
use auditor_model::{
    BrowserRecheck, Finding, LinkRecord, Occurrence, Report, SCHEMA_VERSION, Severity, Summary,
    Verdict,
};
use auditor_policy::{Decision, Policy, normalize};
use futures_util::stream::{self, StreamExt};
use serde_json::json;
use texting_robots::Robot;
use url::{Host, Url};

use crate::{
    analyze::{PageAnalyzer, PageInfo},
    client::{ClientOptions, HttpClient},
    recheck::{RecheckOutcome, Rechecker, select_sample},
    sitemap::{self, Sitemap},
    verify::{Verifier, VerifierConfig},
};

/// Product token used to evaluate `robots.txt`; no group matches it, so the
/// `*` group applies.
const ROBOTS_AGENT: &str = "webauditor";
const MAX_SITEMAP_DEPTH: usize = 3;
const LONG_CHAIN: usize = 3;
const MAX_GROUPED_OCCURRENCES: usize = 50;

/// Links that are not requests to a server but are rewritten by scripts in the
/// browser, so a plain request would report a false 404.
const BUILTIN_SKIPS: &[(&str, &str)] = &[(
    "/cdn-cgi/l/email-protection",
    "built-in: email obfuscation link resolved by JavaScript",
)];

fn builtin_skip(url: &Url) -> Option<&'static str> {
    BUILTIN_SKIPS
        .iter()
        .find(|(path, _)| url.path() == *path)
        .map(|(_, reason)| *reason)
}

/// Receives human-readable progress lines.
pub type Progress = Arc<dyn Fn(String) + Send + Sync>;

pub struct AuditConfig {
    pub policy: Arc<Policy>,
    pub sitemaps: Vec<Url>,
    pub pages: Vec<Url>,
    pub no_external: bool,
    pub ignore_robots: bool,
    pub severity_overrides: BTreeMap<String, Severity>,
    pub verifier: VerifierConfig,
    pub client: ClientOptions,
    pub concurrency: usize,
    pub max_page_bytes: usize,
    pub progress: Option<Progress>,
    /// Modules that analyze every fetched page.
    pub analyzers: Vec<Arc<dyn PageAnalyzer>>,
    /// Verify the URLs referenced by the pages. When false only pages are
    /// fetched (for analyzers on their own).
    pub verify_links: bool,
    /// Reuse pages from earlier runs (see `cache`).
    pub cache: Option<Arc<crate::cache::PageCache>>,
    /// Pages the audit is asked to cover. When not empty, only these (plus `pages`) are
    /// analyzed, and only their references are verified.
    pub include: auditor_policy::Include,
}

impl AuditConfig {
    pub fn new(policy: Arc<Policy>) -> Self {
        AuditConfig {
            policy,
            sitemaps: Vec::new(),
            pages: Vec::new(),
            no_external: false,
            ignore_robots: false,
            severity_overrides: BTreeMap::new(),
            verifier: VerifierConfig::default(),
            client: ClientOptions::default(),
            concurrency: 16,
            max_page_bytes: 5 * 1024 * 1024,
            progress: None,
            analyzers: Vec::new(),
            verify_links: true,
            cache: None,
            include: auditor_policy::Include::default(),
        }
    }
}

struct Ref {
    occ: Occurrence,
    /// `None` for sitemap `<loc>` entries and seeds.
    kind: Option<RefKind>,
    page_https: bool,
}

struct UrlEntry {
    url: Url,
    refs: Vec<Ref>,
}

#[derive(Default)]
struct Collector {
    entries: BTreeMap<String, UrlEntry>,
    /// raw value → (scheme, occurrences)
    unsupported: BTreeMap<String, (String, Vec<Occurrence>)>,
    /// raw `<loc>` → occurrences
    invalid: BTreeMap<String, Vec<Occurrence>>,
    findings: Vec<Finding>,
}

impl Collector {
    fn add(&mut self, url: Url, r: Ref) {
        self.entries
            .entry(url.to_string())
            .or_insert_with(|| UrlEntry {
                url,
                refs: Vec::new(),
            })
            .refs
            .push(r);
    }
}

pub fn is_local_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(d)) => {
            let d = d.to_ascii_lowercase();
            d == "localhost" || d.ends_with(".localhost") || d.ends_with(".local")
        }
        Some(Host::Ipv4(ip)) => is_local_v4(ip),
        Some(Host::Ipv6(ip)) => is_local_v6(ip),
        None => false,
    }
}

fn is_local_v4(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private() || ip.is_link_local() || ip.is_unspecified()
}

fn is_local_v6(ip: Ipv6Addr) -> bool {
    let s0 = ip.segments()[0];
    ip.is_loopback() || ip.is_unspecified() || (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfe80
}

fn host_key(url: &Url) -> String {
    match url.port() {
        Some(p) => format!("{}:{p}", url.host_str().unwrap_or_default()),
        None => url.host_str().unwrap_or_default().to_string(),
    }
}

fn skipped(url: &Url, reason: String) -> LinkRecord {
    LinkRecord {
        url: url.to_string(),
        verdict: Verdict::Skipped,
        subtype: None,
        status: None,
        final_url: None,
        chain: Vec::new(),
        attempts: Vec::new(),
        reason: Some(reason),
    }
}

fn finding(
    rule_id: &str,
    severity: Severity,
    url: &str,
    message: String,
    fix: Option<String>,
    occurrences: Vec<Occurrence>,
    evidence: serde_json::Value,
) -> Finding {
    debug_assert!(
        auditor_model::rules::get(rule_id).is_some(),
        "rule `{rule_id}` is not documented in auditor_model::rules"
    );
    Finding {
        rule_id: rule_id.to_string(),
        severity,
        url: url.to_string(),
        message,
        fix,
        occurrences,
        evidence,
    }
}

fn occurrences_of(refs: &[Ref]) -> Vec<Occurrence> {
    let mut out: Vec<Occurrence> = Vec::new();
    for r in refs {
        if !out.contains(&r.occ) {
            out.push(r.occ.clone());
        }
    }
    out
}

fn describe(rec: &LinkRecord) -> String {
    let sub = rec.subtype.as_deref().unwrap_or("unknown");
    match rec.status {
        Some(code) => format!("HTTP {code} ({sub})"),
        None => sub.to_string(),
    }
}

fn say(progress: &Option<Progress>, message: String) {
    if let Some(p) = progress {
        p(message);
    }
}

/// Reports every 100th completed item of a phase.
fn tick(progress: &Option<Progress>, label: &str, done: &AtomicUsize, total: usize) {
    let n = done.fetch_add(1, Ordering::Relaxed) + 1;
    if n.is_multiple_of(100) || n == total {
        say(progress, format!("{label}: {n}/{total}"));
    }
}

/// Runs the whole audit.
pub async fn run(cfg: AuditConfig, rechecker: &dyn Rechecker) -> Result<Report, String> {
    let policy = cfg.policy.clone();
    let scope = policy.scope.clone();
    let client = HttpClient::new(&cfg.client)?;
    let verifier = Verifier::new(client, scope.clone(), cfg.verifier.clone());
    let conc = cfg.concurrency.max(1);

    let mut records: BTreeMap<String, LinkRecord> = BTreeMap::new();
    let mut col = Collector::default();
    let mut lastmods: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let targeted = !cfg.include.is_empty();
    let mut listed_pages: Vec<Url> = Vec::new();

    // robots.txt of every scope origin.
    let mut robots: HashMap<String, Robot> = HashMap::new();
    if !cfg.ignore_robots {
        for origin in scope.origins() {
            let Ok(robots_url) = origin.join("/robots.txt") else {
                continue;
            };
            let (mut record, text) = verifier.fetch_text(&robots_url, 512 * 1024).await;
            if record.verdict != Verdict::Ok {
                // A site without robots.txt is not a broken link.
                record.reason = Some(format!("robots.txt unavailable: {}", describe(&record)));
                record.verdict = Verdict::Skipped;
            }
            records.insert(record.url.clone(), record);
            if let Some(robot) = text.and_then(|t| Robot::new(ROBOTS_AGENT, t.as_bytes()).ok()) {
                robots.insert(host_key(origin), robot);
            }
        }
    }

    // Sitemaps.
    let mut page_candidates: BTreeSet<String> = BTreeSet::new();
    let mut queue: VecDeque<(Url, usize)> = VecDeque::new();
    let mut visited: HashSet<String> = HashSet::new();
    for url in &cfg.sitemaps {
        if let Some(u) = normalize(url.as_str()) {
            col.add(
                u.clone(),
                Ref {
                    occ: Occurrence {
                        page: u.to_string(),
                        element: "seed".into(),
                        attribute: "--sitemap".into(),
                        line: None,
                        zone: None,
                        section: None,
                        text: None,
                    },
                    kind: None,
                    page_https: u.scheme() == "https",
                },
            );
            queue.push_back((u, 0));
        }
    }
    while let Some((sm_url, depth)) = queue.pop_front() {
        if !visited.insert(sm_url.to_string()) {
            continue;
        }
        if !matches!(policy.decide(&sm_url), Decision::None) {
            continue; // handled with the other URLs: denied or allowed, no request
        }
        let (record, text) = verifier.fetch_text(&sm_url, cfg.max_page_bytes).await;
        records.insert(record.url.clone(), record);
        let Some(text) = text else { continue };
        let parsed = match sitemap::parse(&text) {
            Ok(p) => p,
            Err(e) => {
                col.findings.push(finding(
                    "invalid-sitemap",
                    Severity::Error,
                    sm_url.as_str(),
                    e,
                    None,
                    Vec::new(),
                    json!({}),
                ));
                continue;
            }
        };
        let (locs, is_index) = match parsed {
            Sitemap::Index(l) => (l, true),
            Sitemap::UrlSet(l) => (l, false),
        };
        for loc in locs {
            let occ = Occurrence {
                page: sm_url.to_string(),
                element: "loc".into(),
                attribute: String::new(),
                line: Some(loc.line),
                zone: None,
                section: None,
                text: None,
            };
            match normalize(&loc.url).filter(|u| matches!(u.scheme(), "http" | "https")) {
                None => col.invalid.entry(loc.url).or_default().push(occ),
                Some(u) => {
                    if let (false, Some(lm)) = (is_index, &loc.lastmod) {
                        lastmods.insert(u.to_string(), lm.clone());
                    }
                    if !is_index {
                        listed_pages.push(u.clone());
                        // A targeted audit covers the requested pages and what they reference.
                        if targeted && !cfg.include.matches(&u) {
                            continue;
                        }
                    }
                    col.add(
                        u.clone(),
                        Ref {
                            occ,
                            kind: None,
                            page_https: sm_url.scheme() == "https",
                        },
                    );
                    if is_index {
                        if depth < MAX_SITEMAP_DEPTH {
                            queue.push_back((u, depth + 1));
                        }
                    } else {
                        page_candidates.insert(u.to_string());
                    }
                }
            }
        }
    }
    for page in &cfg.pages {
        if let Some(u) = normalize(page.as_str()) {
            col.add(
                u.clone(),
                Ref {
                    occ: Occurrence {
                        page: u.to_string(),
                        element: "seed".into(),
                        attribute: "--url".into(),
                        line: None,
                        zone: None,
                        section: None,
                        text: None,
                    },
                    kind: None,
                    page_https: u.scheme() == "https",
                },
            );
            page_candidates.insert(u.to_string());
        }
    }

    // Pages named exactly by an include entry are audited even when no sitemap lists them.
    for u in cfg.include.literal_urls() {
        col.add(
            u.clone(),
            Ref {
                occ: Occurrence {
                    page: u.to_string(),
                    element: "seed".into(),
                    attribute: "--include".into(),
                    line: None,
                    zone: None,
                    section: None,
                    text: None,
                },
                kind: None,
                page_https: u.scheme() == "https",
            },
        );
        page_candidates.insert(u.to_string());
        listed_pages.push(u);
    }
    listed_pages.extend(cfg.pages.iter().cloned());
    let unmatched_include = cfg.include.unmatched(&listed_pages);

    // Pages in scope that are neither listed nor disallowed are fetched and analyzed.
    let mut to_fetch: Vec<Url> = Vec::new();
    for key in &page_candidates {
        let Ok(url) = Url::parse(key) else { continue };
        if !scope.contains(&url) || !matches!(policy.decide(&url), Decision::None) {
            continue;
        }
        if let Some(robot) = robots.get(&host_key(&url))
            && !robot.allowed(url.as_str())
        {
            records.insert(key.clone(), skipped(&url, "robots.txt".into()));
            continue;
        }
        to_fetch.push(url);
    }
    let max_body = cfg.max_page_bytes;
    say(
        &cfg.progress,
        format!("sitemaps: {} pages to analyze", to_fetch.len()),
    );
    let analyzed_pages: Vec<String> = to_fetch.iter().map(Url::to_string).collect();
    let page_total = to_fetch.len();
    let page_done = AtomicUsize::new(0);
    // References are extracted as each page arrives so that bodies are not kept.
    type Fetched = (
        Url,
        LinkRecord,
        Url,
        Option<auditor_html::Extraction>,
        Vec<Finding>,
    );
    let mut fetched: Vec<Fetched> = stream::iter(to_fetch)
        .map(|u| {
            let v = &verifier;
            let (progress, done, analyzers) = (&cfg.progress, &page_done, &cfg.analyzers);
            let (cache, lastmod) = (
                cfg.cache.as_deref(),
                lastmods.get(u.as_str()).map(String::as_str),
            );
            async move {
                let page = v.fetch_page_cached(&u, max_body, cache, lastmod).await;
                let extraction = page.body.as_deref().map(extract);
                let mut findings = Vec::new();
                if let (Some(body), Some(extraction)) = (page.body.as_deref(), &extraction) {
                    let info = PageInfo {
                        url: &u,
                        final_url: &page.final_url,
                        status: page.record.status,
                        headers: &page.headers,
                        body,
                        extraction,
                    };
                    for analyzer in analyzers {
                        findings.extend(analyzer.analyze(&info));
                    }
                }
                tick(progress, "pages", done, page_total);
                (u, page.record, page.final_url, extraction, findings)
            }
        })
        .buffer_unordered(conc)
        .collect()
        .await;
    // Completion order is not deterministic; processing order must be.
    fetched.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
    let mut pages_analyzed = 0;
    for (url, record, page_url, extraction, page_findings) in fetched {
        col.findings.extend(page_findings);
        records.insert(url.to_string(), record);
        let Some(extraction) = extraction else {
            continue;
        };
        pages_analyzed += 1;
        let page_https = page_url.scheme() == "https";
        for r in extraction.refs {
            let occ = Occurrence {
                page: page_url.to_string(),
                element: r.element.clone(),
                attribute: r.attribute.clone(),
                line: Some(r.line),
                zone: Some(r.zone),
                section: r.section.clone(),
                text: r.text.clone(),
            };
            match resolve(&page_url, extraction.base.as_deref(), &r.raw) {
                Resolved::Url(u) => {
                    if let Some(u) = normalize(u.as_str()) {
                        col.add(
                            u,
                            Ref {
                                occ,
                                kind: Some(r.kind),
                                page_https,
                            },
                        );
                    }
                }
                Resolved::Unsupported(scheme) if r.kind == RefKind::Anchor => {
                    col.unsupported
                        .entry(r.raw.trim().to_string())
                        .or_insert_with(|| (scheme, Vec::new()))
                        .1
                        .push(occ);
                }
                _ => {}
            }
        }
    }

    // Lists, then verification of every remaining unique URL.
    let mut denied: HashMap<String, (String, Option<String>, Severity)> = HashMap::new();
    let mut todo: Vec<Url> = Vec::new();
    for (key, entry) in &col.entries {
        if records.contains_key(key) {
            continue;
        }
        match policy.decide(&entry.url) {
            Decision::Deny(e) => {
                let mut rec = skipped(&entry.url, format!("deny: {}", e.label));
                rec.verdict = Verdict::Denied;
                records.insert(key.clone(), rec);
                denied.insert(
                    key.clone(),
                    (
                        e.label.clone(),
                        e.reason.clone(),
                        e.severity.unwrap_or(Severity::Error),
                    ),
                );
            }
            Decision::Allow(e) => {
                records.insert(
                    key.clone(),
                    skipped(&entry.url, format!("allow: {}", e.label)),
                );
            }
            Decision::None => {
                if let Some(reason) = builtin_skip(&entry.url) {
                    records.insert(key.clone(), skipped(&entry.url, reason.into()));
                } else if cfg.no_external && !scope.contains(&entry.url) {
                    records.insert(key.clone(), skipped(&entry.url, "no-external".into()));
                } else {
                    todo.push(entry.url.clone());
                }
            }
        }
    }
    if !cfg.verify_links {
        todo.clear();
    }
    say(
        &cfg.progress,
        format!("links: {} unique URLs to verify", todo.len()),
    );
    let link_total = todo.len();
    let link_done = AtomicUsize::new(0);
    let verified: Vec<(Url, LinkRecord)> = stream::iter(todo)
        .map(|u| {
            let v = &verifier;
            let (progress, done) = (&cfg.progress, &link_done);
            async move {
                let rec = v.verify(&u).await;
                tick(progress, "links", done, link_total);
                (u, rec)
            }
        })
        .buffer_unordered(conc)
        .collect()
        .await;
    for (u, rec) in verified {
        records.insert(u.to_string(), rec);
    }

    // http-outdated: an `http://` link that fails, tested once over https.
    let mut twins: Vec<(String, Url)> = Vec::new();
    for rec in records.values() {
        let failed = matches!(rec.verdict, Verdict::Broken | Verdict::Uncertain)
            && !matches!(
                rec.subtype.as_deref(),
                Some("host-circuit-open" | "budget-exhausted")
            );
        if !failed || !rec.url.starts_with("http://") || rec.attempts.is_empty() {
            continue;
        }
        let Ok(mut twin) = Url::parse(&rec.url) else {
            continue;
        };
        if twin.set_scheme("https").is_err() {
            continue;
        }
        if !matches!(policy.decide(&twin), Decision::None)
            || (cfg.no_external && !scope.contains(&twin))
        {
            continue;
        }
        twins.push((rec.url.clone(), twin));
    }
    let mut outdated: HashMap<String, String> = HashMap::new();
    let to_probe: Vec<Url> = twins
        .iter()
        .filter(|(_, t)| !records.contains_key(t.as_str()))
        .map(|(_, t)| t.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let probed: Vec<(Url, LinkRecord)> = stream::iter(to_probe)
        .map(|u| {
            let v = &verifier;
            async move {
                let rec = v.verify(&u).await;
                (u, rec)
            }
        })
        .buffer_unordered(conc)
        .collect()
        .await;
    for (u, rec) in probed {
        records.insert(u.to_string(), rec);
    }
    for (http, twin) in twins {
        if records
            .get(twin.as_str())
            .is_some_and(|r| r.verdict == Verdict::Ok)
        {
            outdated.insert(http, twin.to_string());
        }
    }

    // Scope reachable over plain http without redirect to https.
    let mut plain_http: Vec<(Url, LinkRecord)> = Vec::new();
    for origin in scope.origins() {
        if !cfg.verify_links || is_local_host(origin) || origin.port().is_some() {
            continue;
        }
        let mut probe = origin.clone();
        probe.set_path("/");
        probe.set_query(None);
        if probe.set_scheme("http").is_err() {
            continue;
        }
        let rec = verifier.verify(&probe).await;
        let landed = rec.final_url.as_deref().unwrap_or(&rec.url);
        if rec.verdict == Verdict::Ok && landed.starts_with("http://") {
            plain_http.push((probe.clone(), rec.clone()));
        }
        records.insert(probe.to_string(), rec);
    }

    // Browser recheck of a sample of uncertain external links.
    let uncertain_external: Vec<String> = records
        .values()
        .filter(|r| r.verdict == Verdict::Uncertain && !outdated.contains_key(&r.url))
        // Only links the site actually references, not our own https probes.
        .filter(|r| col.entries.contains_key(&r.url))
        .filter(|r| Url::parse(&r.url).is_ok_and(|u| !scope.contains(&u)))
        .map(|r| r.url.clone())
        .collect();
    let mut recheck = BrowserRecheck {
        status: "skipped".into(),
        reason: Some(rechecker.unavailable_reason()),
        uncertain_external: uncertain_external.len(),
        sample_size: 0,
        resolved_ok: 0,
        resolved_broken: 0,
    };
    if rechecker.available() && !uncertain_external.is_empty() {
        let sample = select_sample(&uncertain_external);
        recheck.status = "done".into();
        recheck.reason = None;
        recheck.sample_size = sample.len();
        for key in sample {
            let Ok(u) = Url::parse(&key) else { continue };
            match rechecker.recheck(&u).await {
                RecheckOutcome::Ok => {
                    if let Some(rec) = records.get_mut(&key) {
                        rec.verdict = Verdict::Ok;
                        rec.subtype = None;
                        rec.reason = Some("confirmed-by-browser".into());
                    }
                    recheck.resolved_ok += 1;
                }
                RecheckOutcome::Broken(sub) => {
                    if let Some(rec) = records.get_mut(&key) {
                        rec.verdict = Verdict::Broken;
                        rec.subtype = Some(sub);
                        rec.reason = Some("confirmed-by-browser".into());
                    }
                    recheck.resolved_broken += 1;
                }
                RecheckOutcome::Uncertain => {}
            }
        }
    }

    if let Some(note) = rechecker.status_note() {
        recheck.reason = Some(note);
    }

    // Findings.
    let mut findings = std::mem::take(&mut col.findings);
    let mut modules = std::collections::BTreeMap::new();
    for analyzer in &cfg.analyzers {
        let (more, data) = analyzer.finish();
        findings.extend(more);
        if let Some(data) = data {
            modules.insert(analyzer.name().to_string(), data);
        }
    }
    if let Some(cache) = &cfg.cache {
        modules.insert("cache".to_string(), cache.summary());
    }
    modules.insert(
        "selection".to_string(),
        json!({
            "targeted": targeted,
            "include": cfg.include.labels(),
            "unmatched_include": unmatched_include,
            "analyzed": analyzed_pages.len(),
        }),
    );
    let mut analyzed_sorted = analyzed_pages;
    analyzed_sorted.sort();
    modules.insert("pages".to_string(), json!(analyzed_sorted));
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
    for (raw, occs) in &col.invalid {
        findings.push(finding(
            "invalid-url",
            Severity::Warning,
            raw,
            format!("`<loc>` is not a valid http(s) URL: {raw}"),
            None,
            occs.clone(),
            json!({}),
        ));
    }
    for (raw, (scheme, occs)) in &col.unsupported {
        findings.push(finding(
            "unsupported-scheme",
            Severity::Low,
            raw,
            format!("`href` uses the `{scheme}:` scheme"),
            None,
            occs.clone(),
            json!({ "scheme": scheme }),
        ));
    }
    // URLs not requested because their host had already answered `uncertain`
    // repeatedly are reported once per host, not once per URL.
    let mut unverified: BTreeMap<String, (Vec<String>, Vec<Occurrence>)> = BTreeMap::new();
    for (key, entry) in &col.entries {
        let Some(rec) = records.get(key) else {
            continue;
        };
        let occs = occurrences_of(&entry.refs);
        static_findings(&policy, entry, key, &occs, &mut findings);
        if rec.verdict == Verdict::Uncertain && rec.subtype.as_deref() == Some("host-circuit-open")
        {
            let (urls, host_occs) = unverified.entry(host_key(&entry.url)).or_default();
            urls.push(key.clone());
            host_occs.extend(occs);
            continue;
        }
        match rec.verdict {
            Verdict::Denied => {
                if let Some((label, reason, sev)) = denied.get(key) {
                    let why = reason
                        .as_deref()
                        .map(|r| format!(": {r}"))
                        .unwrap_or_default();
                    findings.push(finding(
                        "denied-reference",
                        *sev,
                        key,
                        format!("URL matches deny entry `{label}`{why}"),
                        Some("Remove the reference or publish nothing at this URL.".into()),
                        occs.clone(),
                        json!({ "entry": label, "reason": reason }),
                    ));
                }
            }
            Verdict::Broken | Verdict::Uncertain => {
                if let Some(twin) = outdated.get(key) {
                    findings.push(finding(
                        "http-outdated",
                        Severity::Warning,
                        key,
                        format!(
                            "The `http://` link fails ({}) but its `https://` version works",
                            describe(rec)
                        ),
                        Some(format!("Change the link to {twin}")),
                        occs.clone(),
                        json!({ "http": rec, "https": records.get(twin) }),
                    ));
                } else if rec.verdict == Verdict::Broken {
                    let sub = rec.subtype.as_deref().unwrap_or_default();
                    let (rule, sev) = if sub.starts_with("tls-") {
                        ("tls-error", Severity::Warning)
                    } else {
                        ("broken-link", Severity::Error)
                    };
                    findings.push(finding(
                        rule,
                        sev,
                        key,
                        format!("Link is broken: {}", describe(rec)),
                        None,
                        occs.clone(),
                        json!(rec),
                    ));
                } else {
                    let host = entry.url.host_str().unwrap_or_default();
                    findings.push(finding(
                        "uncertain-link",
                        Severity::Info,
                        key,
                        format!(
                            "The link could not be verified: {}. A third party may be rejecting automated requests.",
                            describe(rec)
                        ),
                        Some(format!(
                            "If the link works in a browser, add it to the allow list so it is not requested again:\n[[lists.allow]]\nhost = \"{host}\"\nreason = \"answers {} to automated requests\"",
                            describe(rec)
                        )),
                        occs.clone(),
                        json!(rec),
                    ));
                }
            }
            Verdict::Ok | Verdict::Skipped => {}
        }
        redirect_findings(rec, &occs, &mut findings);
    }
    for (host, (urls, mut occs)) in unverified {
        let count = urls.len();
        occs.truncate(MAX_GROUPED_OCCURRENCES);
        let bare_host = host.split(':').next().unwrap_or(&host).to_string();
        findings.push(finding(
            "host-unverified",
            Severity::Info,
            &host,
            format!(
                "{count} URLs on {host} were not requested: the host answered `uncertain` {} times in a row",
                cfg.verifier.circuit_threshold
            ),
            Some(format!(
                "If the host works in a browser, add it to the allow list:\n[[lists.allow]]\nhost = \"{bare_host}\"\nreason = \"rejects automated requests\""
            )),
            occs,
            json!({ "urls": count, "examples": urls.iter().take(10).collect::<Vec<_>>() }),
        ));
    }
    for (probe, rec) in plain_http {
        findings.push(finding(
            "scope-plain-http",
            Severity::Warning,
            probe.as_str(),
            "The site answers over plain http without redirecting to https".into(),
            Some("Redirect http:// to https:// (and send HSTS).".into()),
            Vec::new(),
            json!(rec),
        ));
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

    let mut summary = Summary {
        pages_analyzed,
        urls_checked: records.len(),
        requests: verifier.requests_made(),
        ..Default::default()
    };
    for rec in records.values() {
        *summary
            .verdicts
            .entry(rec.verdict.as_str().into())
            .or_default() += 1;
    }
    for f in &findings {
        *summary
            .findings_by_severity
            .entry(f.severity.as_str().into())
            .or_default() += 1;
    }
    Ok(Report {
        schema_version: SCHEMA_VERSION,
        tool_version: env!("CARGO_PKG_VERSION").into(),
        summary,
        browser_recheck: recheck,
        findings,
        links: records.into_values().collect(),
        modules,
    })
}

/// Findings that depend only on how a URL is referenced.
fn static_findings(
    policy: &Policy,
    entry: &UrlEntry,
    key: &str,
    occs: &[Occurrence],
    out: &mut Vec<Finding>,
) {
    let url = &entry.url;
    if url.scheme() == "http" && !is_local_host(url) {
        let mut worst = Severity::Low;
        let mut mixed = "none";
        for r in &entry.refs {
            let sev = match (r.page_https, r.kind) {
                (true, Some(k)) if k.is_active() => {
                    mixed = "active";
                    Severity::High
                }
                (true, Some(RefKind::Image | RefKind::Media | RefKind::Meta)) => {
                    if mixed == "none" {
                        mixed = "passive";
                    }
                    Severity::Warning
                }
                _ => Severity::Low,
            };
            worst = worst.max(sev);
        }
        out.push(finding(
            "insecure-link",
            worst,
            key,
            match mixed {
                "active" => {
                    "Active content is loaded over http from an https page (mixed content)".into()
                }
                "passive" => {
                    "Passive content is loaded over http from an https page (mixed content)".into()
                }
                _ => "The reference uses http instead of https".into(),
            },
            Some("Use an https:// URL.".into()),
            occs.to_vec(),
            json!({ "mixed_content": mixed }),
        ));
    }
    if policy.scope.contains(url)
        && let Some(expected) = policy.scope.scheme_of(url)
    {
        let mismatch = entry.refs.iter().any(|r| {
            matches!(
                r.kind,
                None | Some(RefKind::Canonical | RefKind::Alternate | RefKind::Meta)
            )
        }) && url.scheme() != expected;
        if mismatch {
            out.push(finding(
                "scheme-mismatch",
                Severity::Warning,
                key,
                format!(
                    "Uses {} but the audited scope uses {expected}",
                    url.scheme()
                ),
                Some(format!(
                    "Use {expected}:// in sitemap, canonical, hreflang and og: URLs."
                )),
                occs.to_vec(),
                json!({ "expected_scheme": expected }),
            ));
        }
    }
}

fn redirect_findings(rec: &LinkRecord, occs: &[Occurrence], out: &mut Vec<Finding>) {
    if rec.chain.is_empty() {
        return;
    }
    let final_url = rec.final_url.clone().unwrap_or_default();
    if rec.chain.iter().any(|h| matches!(h.status, 301 | 308)) {
        out.push(finding(
            "redirect",
            Severity::Low,
            &rec.url,
            format!("Permanent redirect to {final_url}"),
            Some(format!("Link directly to {final_url}")),
            occs.to_vec(),
            json!({ "chain": rec.chain, "final_url": final_url }),
        ));
    }
    if rec.chain.len() > LONG_CHAIN {
        out.push(finding(
            "redirect-chain-long",
            Severity::Low,
            &rec.url,
            format!("Redirect chain of {} hops", rec.chain.len()),
            Some(format!("Link directly to {final_url}")),
            occs.to_vec(),
            json!({ "chain": rec.chain, "final_url": final_url }),
        ));
    }
    for (i, hop) in rec.chain.iter().enumerate() {
        let next = rec
            .chain
            .get(i + 1)
            .map(|h| h.url.as_str())
            .unwrap_or(final_url.as_str());
        if hop.url.starts_with("https://") && next.starts_with("http://") {
            out.push(finding(
                "redirect-downgrade",
                Severity::Warning,
                &rec.url,
                format!("Redirect from https to http: {} -> {next}", hop.url),
                None,
                occs.to_vec(),
                json!({ "chain": rec.chain, "final_url": final_url }),
            ));
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditor_policy::Scope;

    fn occ() -> Occurrence {
        Occurrence {
            page: "https://example.org/p".into(),
            element: "x".into(),
            attribute: "y".into(),
            line: Some(1),
            zone: None,
            section: None,
            text: None,
        }
    }

    fn policy() -> Policy {
        Policy::new(
            Default::default(),
            Scope::new(vec![Url::parse("https://example.org").unwrap()]),
        )
    }

    fn run_static(url: &str, kind: Option<RefKind>, page_https: bool) -> Vec<Finding> {
        let entry = UrlEntry {
            url: Url::parse(url).unwrap(),
            refs: vec![Ref {
                occ: occ(),
                kind,
                page_https,
            }],
        };
        let mut out = Vec::new();
        static_findings(&policy(), &entry, url, &[occ()], &mut out);
        out
    }

    #[test]
    fn mixed_content_severity_follows_resource_type() {
        let f = run_static("http://cdn.example/a.js", Some(RefKind::Script), true);
        assert_eq!(
            (f[0].rule_id.as_str(), f[0].severity),
            ("insecure-link", Severity::High)
        );
        assert_eq!(f[0].evidence["mixed_content"], "active");

        let f = run_static("http://cdn.example/a.png", Some(RefKind::Image), true);
        assert_eq!(f[0].severity, Severity::Warning);
        assert_eq!(f[0].evidence["mixed_content"], "passive");

        let f = run_static("http://other.example/", Some(RefKind::Anchor), true);
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(f[0].evidence["mixed_content"], "none");

        // An http page loading http script is not *mixed* content.
        let f = run_static("http://cdn.example/a.js", Some(RefKind::Script), false);
        assert_eq!(f[0].severity, Severity::Low);
    }

    #[test]
    fn https_and_local_references_are_not_insecure() {
        assert!(run_static("https://cdn.example/a.js", Some(RefKind::Script), true).is_empty());
        assert!(run_static("http://localhost:8080/a.js", Some(RefKind::Script), true).is_empty());
        assert!(run_static("http://192.168.1.5/a.js", Some(RefKind::Script), true).is_empty());
    }

    #[test]
    fn scheme_mismatch_applies_to_scope_urls_in_sitemap_canonical_and_og() {
        let f = run_static("http://example.org/page", None, true);
        assert!(f.iter().any(|f| f.rule_id == "scheme-mismatch"), "{f:#?}");
        let f = run_static("http://example.org/page", Some(RefKind::Canonical), true);
        assert!(f.iter().any(|f| f.rule_id == "scheme-mismatch"));
        // An ordinary link is covered by insecure-link only.
        let f = run_static("http://example.org/page", Some(RefKind::Anchor), true);
        assert!(f.iter().all(|f| f.rule_id != "scheme-mismatch"));
        // Right scheme, right scope: nothing.
        assert!(run_static("https://example.org/page", None, true).is_empty());
    }

    #[test]
    fn builtin_skips_match_exact_paths_only() {
        let skip = |u: &str| builtin_skip(&Url::parse(u).unwrap()).is_some();
        assert!(skip("https://any.example/cdn-cgi/l/email-protection"));
        assert!(skip("https://any.example/cdn-cgi/l/email-protection?x=1"));
        assert!(!skip("https://any.example/cdn-cgi/l/other"));
        assert!(!skip("https://any.example/email-protection"));
    }

    #[test]
    fn local_hosts() {
        for u in [
            "http://localhost/",
            "http://app.localhost/",
            "http://127.0.0.1/",
            "http://10.1.2.3/",
            "http://172.16.0.1/",
            "http://192.168.0.1/",
            "http://169.254.1.1/",
            "http://[::1]/",
            "http://[fd00::1]/",
            "http://printer.local/",
        ] {
            assert!(is_local_host(&Url::parse(u).unwrap()), "{u}");
        }
        for u in [
            "http://example.org/",
            "http://8.8.8.8/",
            "http://172.32.0.1/",
        ] {
            assert!(!is_local_host(&Url::parse(u).unwrap()), "{u}");
        }
    }

    #[test]
    fn redirect_findings_cover_permanent_long_and_downgrade() {
        use auditor_model::Hop;
        let hop = |u: &str, s| Hop {
            url: u.into(),
            status: s,
        };
        let rec = LinkRecord {
            url: "https://a.example/".into(),
            verdict: Verdict::Ok,
            subtype: None,
            status: Some(200),
            final_url: Some("http://a.example/end".into()),
            chain: vec![
                hop("https://a.example/", 301),
                hop("https://a.example/1", 302),
                hop("https://a.example/2", 302),
                hop("https://a.example/3", 302),
            ],
            attempts: Vec::new(),
            reason: None,
        };
        let mut out = Vec::new();
        redirect_findings(&rec, &[occ()], &mut out);
        let rules: Vec<_> = out.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(
            rules,
            vec!["redirect", "redirect-chain-long", "redirect-downgrade"]
        );
    }
}
