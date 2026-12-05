//! Turns audit reports into one standard document: findings grouped by root
//! cause, ranked by impact over effort, with a diff against an earlier run.

pub mod html;
pub mod markdown;
pub mod meta;

use std::collections::{BTreeMap, BTreeSet};

use auditor_model::{Finding, Severity, rules};
use serde::Serialize;
use serde_json::Value;

use meta::{category, effort, is_link_rule, severity_name, severity_weight};

const EXAMPLES: usize = 3;
const PAGE_SAMPLE: usize = 8;

/// One audit report (links, static or dynamic) as read from JSON.
pub struct Input {
    pub name: String,
    pub value: Value,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Origin {
    /// Whole-sitemap crawl (links, static).
    Crawl,
    /// Browser sample.
    Dynamic,
}

#[derive(Debug, Clone, Serialize)]
pub struct Example {
    pub page: String,
    pub element: String,
    pub snippet: String,
    pub line: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Group {
    pub id: String,
    pub rule_id: String,
    pub origin: Origin,
    pub severity: Severity,
    pub category: &'static str,
    pub title: String,
    pub message: String,
    /// What exactly: the target URL of a link finding, else the first message.
    pub subject: String,
    pub why: String,
    pub fix: Option<String>,
    pub effort: u8,
    /// Distinct pages affected.
    pub pages: usize,
    /// Pages audited by the module that found it.
    pub of_pages: usize,
    pub share: f64,
    pub findings: usize,
    pub score: f64,
    pub priority: &'static str,
    pub examples: Vec<Example>,
    pub sample_pages: Vec<String>,
    /// `new` or `persistent` when a baseline was given.
    pub change: Option<&'static str>,
    /// `crawl` (every page of the crawl), `fixed` (found on a mandatory page or an earlier
    /// failure of a browser run) or `random` (only on randomly sampled pages).
    pub scope: &'static str,
    #[serde(skip)]
    pub all_pages: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PerfRow {
    pub page: String,
    pub lcp_ms: Option<f64>,
    pub fcp_ms: Option<f64>,
    pub ttfb_ms: Option<f64>,
    pub tbt_ms: Option<f64>,
    pub cls: Option<f64>,
    pub requests: Option<u64>,
    pub transfer_kb: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct InvRow {
    pub host: String,
    pub party: String,
    pub state: String,
    pub mode: String,
    pub kinds: String,
    pub pages: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Resolved {
    pub id: String,
    pub rule_id: String,
    pub title: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoveragePage {
    pub url: String,
    pub category: String,
    pub outcome: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CrawlCoverage {
    pub analyzed: usize,
    pub targeted: bool,
    pub include: Vec<String>,
    pub unmatched_include: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DynamicCoverage {
    pub seed: u64,
    pub universe: usize,
    pub budget: usize,
    pub failed_quota: usize,
    pub mandatory: usize,
    pub failed: usize,
    pub random: usize,
    pub expanded: usize,
    pub carried_missing: usize,
    pub include: Vec<String>,
    pub unmatched_include: Vec<String>,
    pub pages: Vec<CoveragePage>,
    pub pages_probed: usize,
    pub controls_clicked: usize,
    pub controls_skipped: BTreeMap<String, usize>,
    pub writes_blocked: usize,
    pub controls_failing: usize,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Coverage {
    pub crawl: Option<CrawlCoverage>,
    pub dynamic: Option<DynamicCoverage>,
}

#[derive(Debug, Serialize)]
pub struct Model {
    pub title: String,
    pub generated: String,
    pub tool_version: String,
    pub crawl_pages: usize,
    pub dynamic_pages: usize,
    pub urls_checked: usize,
    pub verdicts: BTreeMap<String, usize>,
    pub by_severity: BTreeMap<&'static str, usize>,
    pub by_category: BTreeMap<&'static str, CategoryStat>,
    pub groups: Vec<Group>,
    pub perf: Vec<PerfRow>,
    pub inventory: Vec<InvRow>,
    pub libraries: BTreeMap<String, BTreeMap<String, usize>>,
    pub resolved: Vec<Resolved>,
    /// In the baseline, absent now, but its pages were not audited this time: not a resolution.
    pub not_retested: Vec<Resolved>,
    pub coverage: Coverage,
    pub has_baseline: bool,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct CategoryStat {
    pub causes: usize,
    pub findings: usize,
    pub top_score: f64,
}

fn fnv(s: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{:012x}", h & 0xffff_ffff_ffff)
}

/// Digits and thousands separators vary between runs and pages; the cause does not.
fn normalize_message(m: &str) -> String {
    let mut out = String::new();
    let mut in_num = false;
    for c in m.chars() {
        if c.is_ascii_digit() || (in_num && (c == '.' || c == ',')) {
            if !in_num {
                out.push('#');
            }
            in_num = true;
        } else {
            in_num = false;
            out.push(c);
        }
    }
    out
}

fn cause_key(f: &Finding) -> String {
    if is_link_rule(&f.rule_id) {
        return f.url.clone();
    }
    match f.occurrences.first() {
        Some(o)
            if !o.element.is_empty()
                && !matches!(o.element.as_str(), "document" | "csp" | "script") =>
        {
            o.element.clone()
        }
        _ => normalize_message(&f.message),
    }
}

fn priority(score: f64) -> &'static str {
    if score >= 12.0 {
        "P1"
    } else if score >= 4.0 {
        "P2"
    } else {
        "P3"
    }
}

struct Acc {
    first: Finding,
    origin: Origin,
    pages: BTreeSet<String>,
    declared_pages: usize,
    findings: usize,
    severity: Severity,
    examples: Vec<Example>,
}

fn origin_of(v: &Value) -> Origin {
    if v.get("pages").is_some_and(Value::is_array) && v.get("browser").is_some() {
        Origin::Dynamic
    } else {
        Origin::Crawl
    }
}

fn num(v: &Value) -> Option<f64> {
    v.as_f64()
}

fn inventory_rows(entries: &Value) -> Vec<InvRow> {
    entries
        .as_array()
        .map(|a| {
            a.iter()
                .map(|e| InvRow {
                    host: e["host"].as_str().unwrap_or("").into(),
                    party: e["party"].as_str().unwrap_or("").into(),
                    state: e["state"].as_str().unwrap_or("").into(),
                    mode: e["mode"].as_str().unwrap_or("").into(),
                    kinds: e["kinds"]
                        .as_array()
                        .map(|k| {
                            k.iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(", ")
                        })
                        .unwrap_or_default(),
                    pages: e["pages"].as_array().map_or(0, Vec::len),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Which pages a run really audited, so that absence of a finding is only read as a
/// resolution where the page was looked at again.
#[derive(Debug, Default)]
pub struct Audited {
    /// `Some` when the crawl was restricted to the pages it lists.
    pub crawl: Option<BTreeSet<String>>,
    pub dynamic: BTreeSet<String>,
    /// Browser pages that were mandatory or earlier failures.
    pub fixed: BTreeSet<String>,
}

pub fn audited(inputs: &[Input]) -> Audited {
    let mut a = Audited::default();
    for i in inputs {
        match origin_of(&i.value) {
            Origin::Dynamic => {
                for p in i.value["pages"].as_array().into_iter().flatten() {
                    let Some(url) = p["url"].as_str() else {
                        continue;
                    };
                    if p["inspected"] == true || p["performance"].is_object() {
                        a.dynamic.insert(url.to_string());
                    }
                    if matches!(p["selected_as"].as_str(), Some("mandatory" | "failed")) {
                        a.fixed.insert(url.to_string());
                    }
                }
            }
            Origin::Crawl => {
                if i.value["modules"]["selection"]["targeted"] == true {
                    let set = a.crawl.get_or_insert_with(BTreeSet::new);
                    for p in i.value["modules"]["pages"].as_array().into_iter().flatten() {
                        set.extend(p.as_str().map(str::to_string));
                    }
                }
            }
        }
    }
    a
}

/// A group of the baseline run: what it was and where it was seen.
pub struct BaseGroup {
    pub title: String,
    pub origin: Origin,
    pub pages: BTreeSet<String>,
}

/// Groups of a baseline run by id.
pub fn group_ids(inputs: &[Input]) -> BTreeMap<String, BaseGroup> {
    let (groups, ..) = build_groups(inputs, &audited(inputs));
    groups
        .into_iter()
        .map(|g| {
            (
                g.id,
                BaseGroup {
                    title: g.title,
                    origin: g.origin,
                    pages: g.all_pages,
                },
            )
        })
        .collect()
}

fn build_groups(inputs: &[Input], audited: &Audited) -> (Vec<Group>, usize, usize) {
    let mut crawl_pages = 0usize;
    let mut dynamic_pages = 0usize;
    for i in inputs {
        match origin_of(&i.value) {
            Origin::Crawl => {
                crawl_pages = crawl_pages
                    .max(i.value["summary"]["pages_analyzed"].as_u64().unwrap_or(0) as usize)
            }
            Origin::Dynamic => {
                dynamic_pages = dynamic_pages
                    .max(i.value["summary"]["pages_captured"].as_u64().unwrap_or(0) as usize)
            }
        }
    }
    let mut acc: BTreeMap<(Origin2, String, String), Acc> = BTreeMap::new();
    for i in inputs {
        let origin = origin_of(&i.value);
        let Some(list) = i.value["findings"].as_array() else {
            continue;
        };
        for raw in list {
            let Ok(f) = serde_json::from_value::<Finding>(raw.clone()) else {
                continue;
            };
            let key = (Origin2(origin), f.rule_id.clone(), cause_key(&f));
            let pages: BTreeSet<String> = if f.occurrences.is_empty() {
                std::iter::once(f.url.clone()).collect()
            } else {
                f.occurrences.iter().map(|o| o.page.clone()).collect()
            };
            let declared = f.evidence["pages"].as_u64().unwrap_or(0) as usize;
            let a = acc.entry(key).or_insert_with(|| Acc {
                first: f.clone(),
                origin,
                pages: BTreeSet::new(),
                declared_pages: 0,
                findings: 0,
                severity: f.severity,
                examples: Vec::new(),
            });
            a.pages.extend(pages);
            a.declared_pages = a.declared_pages.max(declared);
            a.findings += 1;
            a.severity = a.severity.max(f.severity);
            if a.examples.len() < EXAMPLES
                && let Some(o) = f.occurrences.first()
            {
                a.examples.push(Example {
                    page: o.page.clone(),
                    element: o.element.clone(),
                    snippet: o.text.clone().unwrap_or_default(),
                    line: o.line,
                });
            }
        }
    }
    let mut groups: Vec<Group> = acc
        .into_iter()
        .map(|((_, rule, key), a)| {
            let of_pages = match a.origin {
                Origin::Crawl => crawl_pages,
                Origin::Dynamic => dynamic_pages,
            }
            .max(1);
            let pages = a.pages.len().max(a.declared_pages);
            let share = (pages as f64 / of_pages as f64).min(1.0);
            let e = effort(&rule);
            let score = severity_weight(a.severity) * (1.0 + 4.0 * share) / f64::from(e);
            let r = rules::get(&rule);
            Group {
                id: fnv(&format!("{:?}|{rule}|{key}", a.origin)),
                category: category(&rule),
                title: match r {
                    // Rules sharing one documentation entry (axe) are told apart by their message.
                    Some(r) if r.id == rule => r.summary.to_string(),
                    _ => a.first.message.clone(),
                },
                why: r.map_or_else(String::new, |r| r.explanation.to_string()),
                message: a.first.message.clone(),
                subject: if is_link_rule(&rule) {
                    a.first.url.clone()
                } else {
                    a.first.message.clone()
                },
                fix: a
                    .first
                    .fix
                    .clone()
                    .or_else(|| meta::default_fix(&rule).map(str::to_string)),
                rule_id: rule,
                origin: a.origin,
                severity: a.severity,
                effort: e,
                pages,
                of_pages,
                share,
                findings: a.findings,
                score,
                priority: priority(score),
                examples: a.examples,
                scope: match a.origin {
                    Origin::Crawl => "crawl",
                    Origin::Dynamic if a.pages.iter().any(|p| audited.fixed.contains(p)) => "fixed",
                    Origin::Dynamic => "random",
                },
                sample_pages: a.pages.iter().take(PAGE_SAMPLE).cloned().collect(),
                all_pages: a.pages,
                change: None,
            }
        })
        .collect();
    groups.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.id.cmp(&b.id))
    });
    (groups, crawl_pages, dynamic_pages)
}

/// `Origin` has no `Ord`; this wrapper orders by variant for the grouping map.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Origin2(Origin);
impl PartialOrd for Origin2 {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Origin2 {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        (self.0 as u8).cmp(&(o.0 as u8))
    }
}

pub fn build(title: &str, generated: &str, inputs: &[Input], baseline: Option<&[Input]>) -> Model {
    let audited_now = audited(inputs);
    let (mut groups, crawl_pages, dynamic_pages) = build_groups(inputs, &audited_now);
    let base_ids = baseline.map(group_ids);
    let mut resolved = Vec::new();
    let mut not_retested = Vec::new();
    if let Some(base) = &base_ids {
        for g in &mut groups {
            g.change = Some(if base.contains_key(&g.id) {
                "persistent"
            } else {
                "new"
            });
        }
        let now: BTreeSet<&str> = groups.iter().map(|g| g.id.as_str()).collect();
        for (id, bg) in base {
            if now.contains(id.as_str()) {
                continue;
            }
            // Absent now is a resolution only where the pages were looked at again.
            let retested = match bg.origin {
                Origin::Crawl => audited_now
                    .crawl
                    .as_ref()
                    .is_none_or(|set| bg.pages.iter().all(|p| set.contains(p))),
                Origin::Dynamic => bg.pages.iter().all(|p| audited_now.dynamic.contains(p)),
            };
            let entry = Resolved {
                id: id.clone(),
                rule_id: String::new(),
                title: bg.title.clone(),
            };
            if retested {
                resolved.push(entry);
            } else {
                not_retested.push(entry);
            }
        }
    }
    let mut by_severity: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut by_category: BTreeMap<&'static str, CategoryStat> = BTreeMap::new();
    for g in &groups {
        *by_severity.entry(severity_name(g.severity)).or_default() += g.findings;
        let c = by_category.entry(g.category).or_default();
        c.causes += 1;
        c.findings += g.findings;
        c.top_score = c.top_score.max(g.score);
    }
    let mut verdicts = BTreeMap::new();
    let mut urls_checked = 0;
    let mut perf = Vec::new();
    let mut inventory = Vec::new();
    let mut libraries: BTreeMap<String, BTreeMap<String, usize>> = BTreeMap::new();
    let mut tool_version = String::new();
    for i in inputs {
        let v = &i.value;
        if let Some(t) = v["tool_version"].as_str() {
            tool_version = t.to_string();
        }
        if let Some(m) = v["summary"]["verdicts"].as_object() {
            for (k, n) in m {
                *verdicts.entry(k.clone()).or_default() += n.as_u64().unwrap_or(0) as usize;
            }
        }
        urls_checked =
            urls_checked.max(v["summary"]["urls_checked"].as_u64().unwrap_or(0) as usize);
        if origin_of(v) == Origin::Dynamic {
            for p in v["pages"].as_array().into_iter().flatten() {
                let m = &p["performance"]["median"];
                if m.is_object() {
                    perf.push(PerfRow {
                        page: p["url"].as_str().unwrap_or("").into(),
                        lcp_ms: num(&m["lcp_ms"]),
                        fcp_ms: num(&m["fcp_ms"]),
                        ttfb_ms: num(&m["ttfb_ms"]),
                        tbt_ms: num(&m["tbt_ms"]),
                        cls: num(&m["cls"]),
                        requests: m["requests"].as_u64(),
                        transfer_kb: m["transfer_bytes"].as_u64().map(|b| b / 1024),
                    });
                }
            }
            if inventory.is_empty() {
                inventory = inventory_rows(&v["inventory"]);
            }
        } else if let Some(entries) = v["modules"]["inventory"]["entries"].as_array() {
            inventory = inventory_rows(&Value::Array(entries.clone()));
        }
        if let Some(l) = v["modules"]["scripts"]["libraries"].as_object() {
            for (lib, vers) in l {
                let e = libraries.entry(lib.clone()).or_default();
                for (ver, n) in vers.as_object().into_iter().flatten() {
                    *e.entry(ver.clone()).or_default() += n.as_u64().unwrap_or(0) as usize;
                }
            }
        }
    }
    perf.sort_by(|a, b| a.page.cmp(&b.page));
    Model {
        title: title.into(),
        generated: generated.into(),
        tool_version,
        crawl_pages,
        dynamic_pages,
        urls_checked,
        verdicts,
        by_severity,
        by_category,
        groups,
        perf,
        inventory,
        libraries,
        resolved,
        not_retested,
        coverage: coverage(inputs),
        has_baseline: baseline.is_some(),
    }
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect()
}

/// What each kind of input says about the pages it covered.
fn coverage(inputs: &[Input]) -> Coverage {
    let mut cov = Coverage::default();
    for i in inputs {
        let v = &i.value;
        match origin_of(v) {
            Origin::Crawl => {
                let sel = &v["modules"]["selection"];
                if sel.is_object() {
                    cov.crawl = Some(CrawlCoverage {
                        analyzed: sel["analyzed"].as_u64().unwrap_or(0) as usize,
                        targeted: sel["targeted"] == true,
                        include: strings(&sel["include"]),
                        unmatched_include: strings(&sel["unmatched_include"]),
                    });
                }
            }
            Origin::Dynamic => {
                let sel = &v["selection"];
                let n = |k: &str| sel[k].as_u64().unwrap_or(0) as usize;
                let mut d = DynamicCoverage {
                    seed: sel["seed"].as_u64().unwrap_or(0),
                    universe: n("universe"),
                    budget: n("budget"),
                    failed_quota: n("failed_quota"),
                    mandatory: n("mandatory"),
                    failed: n("failed"),
                    random: n("random"),
                    expanded: n("expanded"),
                    carried_missing: n("carried_missing"),
                    include: strings(&sel["include"]),
                    unmatched_include: strings(&sel["unmatched_include"]),
                    ..Default::default()
                };
                for p in v["pages"].as_array().into_iter().flatten() {
                    d.pages.push(CoveragePage {
                        url: p["url"].as_str().unwrap_or("").into(),
                        category: p["selected_as"].as_str().unwrap_or("").into(),
                        outcome: if p["inspected"] == true || p["performance"].is_object() {
                            "audited"
                        } else {
                            "not-captured"
                        }
                        .into(),
                    });
                    let it = &p["interactions"];
                    if it.is_object() {
                        d.pages_probed += 1;
                        d.controls_clicked += it["clicked"].as_u64().unwrap_or(0) as usize;
                        d.writes_blocked += it["blocked"].as_u64().unwrap_or(0) as usize;
                        for s in it["skipped"].as_array().into_iter().flatten() {
                            *d.controls_skipped
                                .entry(s["reason"].as_str().unwrap_or("other").to_string())
                                .or_default() += 1;
                        }
                        d.controls_failing += it["results"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .filter(|r| r["errors"].as_array().is_some_and(|e| !e.is_empty()))
                            .count();
                    }
                }
                d.pages.sort_by(|a, b| a.url.cmp(&b.url));
                cov.dynamic = Some(d);
            }
        }
    }
    cov
}

pub fn today() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{:02}-{:02}", if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn pct(share: f64) -> String {
    if share > 0.0 && share < 0.01 {
        "<1%".into()
    } else {
        format!("{:.0}%", share * 100.0)
    }
}

pub fn fmt_int(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// At most `per_rule` causes of one rule, in rank order: a dozen broken links must not hide everything else.
pub fn diverse<'a>(
    groups: impl Iterator<Item = &'a Group>,
    n: usize,
    per_rule: usize,
) -> Vec<&'a Group> {
    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    let mut out = Vec::new();
    for g in groups {
        let c = seen.entry(g.rule_id.as_str()).or_default();
        if *c < per_rule {
            *c += 1;
            out.push(g);
            if out.len() == n {
                break;
            }
        }
    }
    out
}

pub fn effort_label(e: u8) -> &'static str {
    match e {
        1 => "quick",
        2 => "moderate",
        _ => "project",
    }
}

#[cfg(test)]
mod tests;
