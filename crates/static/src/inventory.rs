//! Static CSP resource inventory: everything the served HTML asks the browser
//! to load or run, judged against the page's policies (or a candidate policy).
//!
//! States: `done` (the policies allow it, or there is none), `pending` (a
//! policy refuses it) and `unknown-needs-dynamic` (what the resource is, or
//! whether it loads, cannot be told from the HTML alone).

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

use auditor_csp::{
    Check, ElementAttrs, PolicySet, ResourceKind, is_url_source, parse, source_matches,
};
use auditor_html::{
    Resolved,
    dom::{Dom, NodeId, parse as parse_dom},
    resolve,
};
use auditor_model::{
    Finding, Severity,
    dynamic::{InventoryEntry, InventoryEvidence},
};
use auditor_net::analyze::{PageAnalyzer, PageInfo};
use serde_json::{Value, json};
use url::Url;

use crate::common::{finding, occurrence};

const KEEP_PAGES: usize = 10;
const KEEP_EXAMPLES: usize = 3;
const KEEP_EVIDENCE: usize = 5;

/// Directives whose resources all appear in the HTML: only for these can the
/// static inventory say that an allowance is unused.
const STATIC_DIRECTIVES: &[&str] = &[
    "script-src",
    "script-src-elem",
    "style-src",
    "style-src-elem",
    "img-src",
    "media-src",
    "frame-src",
    "object-src",
];

/// Header values may carry several policies: one per line or comma-separated.
pub fn split_policies(text: &str) -> Vec<String> {
    text.split(['\n', ','])
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

enum Target {
    Url(Url),
    Inline(String),
    /// The HTML does not say what it is or whether it loads.
    Unknown(Url),
}

struct Observation {
    kind: ResourceKind,
    target: Target,
    node: NodeId,
}

fn rel_tokens(dom: &Dom, e: NodeId) -> Vec<String> {
    dom.attr(e, "rel")
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect()
}

fn preload_kind(as_attr: &str) -> Option<ResourceKind> {
    Some(match as_attr.trim().to_ascii_lowercase().as_str() {
        "script" => ResourceKind::Script,
        "style" => ResourceKind::Stylesheet,
        "image" => ResourceKind::Image,
        "font" => ResourceKind::Font,
        "fetch" => ResourceKind::Connect,
        "document" | "iframe" => ResourceKind::Frame,
        "audio" | "video" | "track" => ResourceKind::Media,
        "worker" | "sharedworker" => ResourceKind::Worker,
        _ => return None,
    })
}

fn srcset_urls(srcset: &str) -> Vec<&str> {
    srcset
        .split(',')
        .filter_map(|c| c.split_whitespace().next())
        .collect()
}

/// URLs in `url(...)` of a CSS text.
fn css_urls(css: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = css.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find("url(") {
        let start = from + i + 4;
        let Some(end) = css[start..].find(')') else {
            break;
        };
        let raw = css[start..start + end]
            .trim()
            .trim_matches(['"', '\''])
            .trim();
        if !raw.is_empty() {
            out.push(raw.to_string());
        }
        from = start + end;
    }
    out
}

fn is_script_data_block(dom: &Dom, e: NodeId) -> bool {
    let Some(t) = dom.attr(e, "type") else {
        return false;
    };
    let t = t.trim().to_ascii_lowercase();
    if t.is_empty() || t == "module" || t.contains("javascript") || t.contains("ecmascript") {
        return false;
    }
    true
}

fn observe(dom: &Dom, page: &Url, base: Option<&str>) -> Vec<Observation> {
    let mut out = Vec::new();
    let url_of = |raw: &str| match resolve(page, base, raw) {
        Resolved::Url(u) => Some(u),
        _ => None,
    };
    let push_url = |out: &mut Vec<Observation>, kind, raw: &str, node| {
        if let Some(u) = url_of(raw) {
            out.push(Observation {
                kind,
                target: Target::Url(u),
                node,
            });
        }
    };
    for e in dom.elements() {
        let tag = dom.tag(e);
        let attr = |n: &str| dom.attr(e, n).filter(|v| !v.trim().is_empty());
        match tag {
            "script" => {
                if is_script_data_block(dom, e) {
                    continue;
                }
                match attr("src") {
                    Some(src) => push_url(&mut out, ResourceKind::Script, src, e),
                    None => {
                        let content = dom.raw_text(e);
                        if !content.trim().is_empty() {
                            out.push(Observation {
                                kind: ResourceKind::Script,
                                target: Target::Inline(content),
                                node: e,
                            });
                        }
                    }
                }
            }
            "style" => {
                let content = dom.raw_text(e);
                if !content.trim().is_empty() {
                    for raw in css_urls(&content) {
                        if let Some(u) = url_of(&raw) {
                            out.push(Observation {
                                kind: ResourceKind::Other,
                                target: Target::Unknown(u),
                                node: e,
                            });
                        }
                    }
                    out.push(Observation {
                        kind: ResourceKind::Stylesheet,
                        target: Target::Inline(content),
                        node: e,
                    });
                }
            }
            "link" => {
                let Some(href) = attr("href") else { continue };
                let rel = rel_tokens(dom, e);
                let has = |t: &str| rel.iter().any(|r| r == t);
                if has("stylesheet") {
                    push_url(&mut out, ResourceKind::Stylesheet, href, e);
                } else if has("preload") {
                    match attr("as").and_then(preload_kind) {
                        Some(kind) => push_url(&mut out, kind, href, e),
                        None => {
                            if let Some(u) = url_of(href) {
                                out.push(Observation {
                                    kind: ResourceKind::Other,
                                    target: Target::Unknown(u),
                                    node: e,
                                });
                            }
                        }
                    }
                } else if has("modulepreload") {
                    push_url(&mut out, ResourceKind::Script, href, e);
                } else if has("prefetch") {
                    push_url(&mut out, ResourceKind::Prefetch, href, e);
                } else if has("manifest") {
                    push_url(&mut out, ResourceKind::Manifest, href, e);
                } else if has("icon")
                    || has("apple-touch-icon")
                    || has("apple-touch-icon-precomposed")
                    || has("mask-icon")
                {
                    push_url(&mut out, ResourceKind::Image, href, e);
                }
            }
            "img" => {
                if let Some(src) = attr("src") {
                    push_url(&mut out, ResourceKind::Image, src, e);
                }
                if let Some(set) = attr("srcset") {
                    for raw in srcset_urls(set) {
                        push_url(&mut out, ResourceKind::Image, raw, e);
                    }
                }
            }
            "source" => {
                let in_picture = dom.parent(e).is_some_and(|p| dom.tag(p) == "picture");
                let kind = if in_picture {
                    ResourceKind::Image
                } else {
                    ResourceKind::Media
                };
                if let Some(src) = attr("src") {
                    push_url(&mut out, kind, src, e);
                }
                if let Some(set) = attr("srcset") {
                    for raw in srcset_urls(set) {
                        push_url(&mut out, kind, raw, e);
                    }
                }
            }
            "video" | "audio" => {
                if let Some(src) = attr("src") {
                    push_url(&mut out, ResourceKind::Media, src, e);
                }
                if let Some(poster) = attr("poster") {
                    push_url(&mut out, ResourceKind::Image, poster, e);
                }
            }
            "track" => {
                if let Some(src) = attr("src") {
                    push_url(&mut out, ResourceKind::Media, src, e);
                }
            }
            "iframe" | "frame" => {
                if let Some(src) = attr("src") {
                    push_url(&mut out, ResourceKind::Frame, src, e);
                }
            }
            "embed" => {
                if let Some(src) = attr("src") {
                    push_url(&mut out, ResourceKind::Object, src, e);
                }
            }
            "object" => {
                if let Some(data) = attr("data") {
                    push_url(&mut out, ResourceKind::Object, data, e);
                }
            }
            "form" => {
                if let Some(action) = attr("action") {
                    push_url(&mut out, ResourceKind::FormAction, action, e);
                }
            }
            "base" => {
                if let Some(href) = attr("href") {
                    push_url(&mut out, ResourceKind::BaseUri, href, e);
                }
            }
            _ => {}
        }
        if let Some(style) = attr("style") {
            out.push(Observation {
                kind: ResourceKind::StyleAttr,
                target: Target::Inline(style.to_string()),
                node: e,
            });
            for raw in css_urls(style) {
                if let Some(u) = url_of(&raw) {
                    out.push(Observation {
                        kind: ResourceKind::Other,
                        target: Target::Unknown(u),
                        node: e,
                    });
                }
            }
        }
        for (name, value) in dom.attrs(e) {
            if name.len() > 2
                && name.starts_with("on")
                && name.bytes().all(|b| b.is_ascii_lowercase())
                && !value.trim().is_empty()
            {
                out.push(Observation {
                    kind: ResourceKind::ScriptAttr,
                    target: Target::Inline(value.clone()),
                    node: e,
                });
            }
        }
    }
    out
}

pub(crate) fn registrable(url: &Url) -> String {
    use url::Host;
    match url.host() {
        Some(Host::Domain(d)) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            psl::domain_str(&d).unwrap_or(&d).to_string()
        }
        Some(Host::Ipv4(ip)) => ip.to_string(),
        Some(Host::Ipv6(ip)) => ip.to_string(),
        None => String::new(),
    }
}

/// The policies that apply to a page: headers and `<meta>`, plus the candidate as report-only.
fn policies(
    dom: &Dom,
    headers: &[(String, String)],
    candidate: &[String],
) -> (Vec<String>, Vec<String>) {
    let header = |name: &str| -> Vec<String> {
        headers
            .iter()
            .filter(|(k, _)| k == name)
            .flat_map(|(_, v)| split_policies(v))
            .collect()
    };
    let mut enforced = header("content-security-policy");
    for m in dom.find_all("meta") {
        if dom
            .attr(m, "http-equiv")
            .is_some_and(|h| h.eq_ignore_ascii_case("content-security-policy"))
        {
            enforced.extend(
                dom.attr(m, "content")
                    .map(split_policies)
                    .unwrap_or_default(),
            );
        }
    }
    let mut report_only = header("content-security-policy-report-only");
    report_only.extend(candidate.iter().cloned());
    (enforced, report_only)
}

#[derive(Default)]
struct Acc {
    registrable: String,
    third: bool,
    kinds: BTreeSet<String>,
    requests: u32,
    pages: BTreeSet<String>,
    examples: BTreeSet<String>,
    directives: BTreeSet<String>,
    evidence: BTreeSet<InventoryEvidence>,
    enforce: bool,
    report: bool,
    unknown: bool,
    known: bool,
}

fn keep_smallest<T: Ord>(set: &mut BTreeSet<T>, item: T, n: usize) {
    set.insert(item);
    while set.len() > n {
        set.pop_last();
    }
}

#[derive(Default)]
struct State {
    entries: BTreeMap<String, Acc>,
    pages: usize,
    without_policy: BTreeSet<String>,
    /// Served policy text -> pages it covers.
    policy_pages: BTreeMap<String, BTreeSet<String>>,
    /// Served policy text -> distinct (page origin, kind, url) observations.
    observed: BTreeMap<String, BTreeSet<(String, ResourceKind, String)>>,
}

pub struct InventoryAnalyzer {
    candidate: Vec<String>,
    state: Mutex<State>,
}

impl InventoryAnalyzer {
    /// `candidate` is a policy under test (`--csp-file`); it is judged as report-only.
    pub fn new(candidate: Option<&str>) -> InventoryAnalyzer {
        InventoryAnalyzer {
            candidate: candidate.map(split_policies).unwrap_or_default(),
            state: Mutex::new(State::default()),
        }
    }
}

impl PageAnalyzer for InventoryAnalyzer {
    fn name(&self) -> &str {
        "inventory"
    }

    fn analyze(&self, page: &PageInfo<'_>) -> Vec<Finding> {
        let dom = parse_dom(page.body);
        let (enforced, report_only) = policies(&dom, page.headers, &self.candidate);
        let set = PolicySet::new(&enforced, &report_only);
        let page_url = page.url.to_string();
        let page_domain = registrable(page.final_url);
        let origin = page.final_url.origin().ascii_serialization();
        let mut blocked: BTreeMap<(bool, String, String), usize> = BTreeMap::new();
        let mut state = self.state.lock().unwrap();
        state.pages += 1;
        if set.is_empty() {
            state.without_policy.insert(page_url.clone());
        }
        // Allowances are judged against the served enforced policies and the candidate.
        let judged: Vec<String> = enforced
            .iter()
            .chain(self.candidate.iter())
            .cloned()
            .collect();
        for p in &judged {
            state
                .policy_pages
                .entry(p.clone())
                .or_default()
                .insert(page_url.clone());
        }
        for o in observe(&dom, page.final_url, page.extraction.base.as_deref()) {
            let (host, kind, url_text, domain, unknown, enf, rep, directive) = match &o.target {
                Target::Url(u) => {
                    let (e, r) = set.check_url(
                        o.kind,
                        u,
                        page.final_url,
                        ElementAttrs {
                            nonce: dom.attr(o.node, "nonce"),
                            integrity: dom.attr(o.node, "integrity"),
                        },
                    );
                    for p in &judged {
                        state.observed.entry(p.clone()).or_default().insert((
                            origin.clone(),
                            o.kind,
                            u.to_string(),
                        ));
                    }
                    let directive = match (&e, &r) {
                        (Check::Blocked { directive, .. }, _)
                        | (_, Check::Blocked { directive, .. }) => directive.clone(),
                        _ => String::new(),
                    };
                    (
                        u.host_str().unwrap_or_default().to_string(),
                        o.kind,
                        u.to_string(),
                        registrable(u),
                        false,
                        e.is_blocked(),
                        r.is_blocked(),
                        directive,
                    )
                }
                Target::Inline(content) => {
                    let (e, r) = set.check_inline(o.kind, content, dom.attr(o.node, "nonce"));
                    let directive = match (&e, &r) {
                        (Check::Blocked { directive, .. }, _)
                        | (_, Check::Blocked { directive, .. }) => directive.clone(),
                        _ => String::new(),
                    };
                    (
                        "(inline)".to_string(),
                        o.kind,
                        String::new(),
                        "(inline)".to_string(),
                        false,
                        e.is_blocked(),
                        r.is_blocked(),
                        directive,
                    )
                }
                Target::Unknown(u) => (
                    u.host_str().unwrap_or_default().to_string(),
                    o.kind,
                    u.to_string(),
                    registrable(u),
                    true,
                    false,
                    false,
                    String::new(),
                ),
            };
            if host.is_empty() {
                continue;
            }
            let acc = state.entries.entry(host.clone()).or_default();
            acc.registrable = domain.clone();
            acc.third = domain != page_domain && host != "(inline)";
            acc.kinds.insert(if unknown {
                "unknown".to_string()
            } else {
                kind.as_str().to_string()
            });
            acc.requests += 1;
            keep_smallest(&mut acc.pages, page_url.clone(), KEEP_PAGES);
            if !url_text.is_empty() {
                keep_smallest(&mut acc.examples, url_text.clone(), KEEP_EXAMPLES);
            }
            keep_smallest(
                &mut acc.evidence,
                InventoryEvidence {
                    page: page_url.clone(),
                    url: url_text,
                    element: dom.selector(o.node),
                    line: dom.line(o.node),
                },
                KEEP_EVIDENCE,
            );
            if unknown {
                acc.unknown = true;
            } else {
                acc.known = true;
            }
            if enf {
                acc.enforce = true;
            }
            if rep {
                acc.report = true;
            }
            if (enf || rep) && !directive.is_empty() {
                acc.directives.insert(directive.clone());
            }
            if enf || rep {
                *blocked.entry((enf, directive, host)).or_default() += 1;
            }
        }
        drop(state);
        blocked
            .into_iter()
            .map(|((enforce, directive, host), count)| {
                finding(
                    "csp-static-blocked",
                    if enforce { Severity::High } else { Severity::Low },
                    &page_url,
                    format!(
                        "{directive} {} {host}",
                        if enforce { "blocks" } else { "would block (report-only)" }
                    ),
                    Some(format!("Allow {host} in {directive}, or stop loading it.")),
                    vec![occurrence(&page_url, "document", 0, String::new())],
                    json!({ "engine": "static", "disposition": if enforce { "enforce" } else { "report" }, "directive": directive, "blocked": host, "count": count }),
                )
            })
            .collect()
    }

    fn finish(&self) -> (Vec<Finding>, Option<Value>) {
        let mut state = self.state.lock().unwrap();
        let state = std::mem::take(&mut *state);
        let mut findings = Vec::new();
        if let Some(first) = state.without_policy.first() {
            findings.push(finding(
                "csp-absent",
                Severity::Info,
                first,
                format!(
                    "{} of {} page(s) are served without a Content Security Policy",
                    state.without_policy.len(),
                    state.pages
                ),
                None,
                state
                    .without_policy
                    .iter()
                    .take(KEEP_PAGES)
                    .map(|p| occurrence(p, "document", 0, String::new()))
                    .collect(),
                json!({ "engine": "static", "pages": state.without_policy.len() }),
            ));
        }
        for (policy_text, pages) in &state.policy_pages {
            let policy = parse(policy_text);
            let observed = state.observed.get(policy_text);
            for (directive, source) in policy.url_sources() {
                if !STATIC_DIRECTIVES.contains(&directive)
                    || source == "*"
                    || source == "'self'"
                    || source.ends_with(':')
                    || !is_url_source(source)
                {
                    continue;
                }
                let used = observed.is_some_and(|set| {
                    set.iter().any(|(origin, kind, url)| {
                        policy.governing(*kind).is_some_and(|d| d.name == directive)
                            && Url::parse(origin)
                                .ok()
                                .zip(Url::parse(url).ok())
                                .is_some_and(|(page, u)| source_matches(source, &u, &page))
                    })
                });
                if !used {
                    findings.push(finding(
                        "unused-allowance",
                        Severity::Info,
                        source,
                        format!("`{source}` in {directive} matched no resource in the HTML of {} audited page(s)", pages.len()),
                        Some("Candidate only: remove it if nothing outside the audited pages, or loaded by scripts at run time, needs it.".into()),
                        pages.iter().take(KEEP_PAGES).map(|p| occurrence(p, "csp", 0, String::new())).collect(),
                        json!({ "engine": "static", "directive": directive, "source": source, "pages": pages.len() }),
                    ));
                }
            }
        }
        let entries: Vec<InventoryEntry> = state
            .entries
            .into_iter()
            .map(|(host, a)| {
                let pending = a.enforce || a.report;
                let st = if pending {
                    "pending"
                } else if a.unknown && !a.known {
                    "unknown-needs-dynamic"
                } else {
                    "done"
                };
                InventoryEntry {
                    host,
                    registrable_domain: a.registrable,
                    party: if a.third { "third" } else { "first" }.into(),
                    kinds: a.kinds.into_iter().collect(),
                    state: st.into(),
                    mode: pending
                        .then(|| if a.enforce { "enforce" } else { "report-only" }.to_string()),
                    requests: a.requests,
                    transfer_bytes: 0,
                    pages: a.pages.into_iter().collect(),
                    example_urls: a.examples.into_iter().collect(),
                    directives: a.directives.into_iter().collect(),
                    evidence: a.evidence.into_iter().collect(),
                }
            })
            .collect();
        let data = json!({
            "source": "static",
            "pages": state.pages,
            "candidate": self.candidate,
            "entries": entries,
        });
        findings.sort_by(|a, b| (&a.rule_id, &a.url).cmp(&(&b.rule_id, &b.url)));
        (findings, Some(data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditor_html::extract;

    fn run(
        analyzer: &InventoryAnalyzer,
        url: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> Vec<Finding> {
        let u = Url::parse(url).unwrap();
        let ex = extract(body);
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        analyzer.analyze(&PageInfo {
            url: &u,
            final_url: &u,
            status: Some(200),
            headers: &headers,
            body,
            extraction: &ex,
        })
    }

    fn entries(a: &InventoryAnalyzer) -> (Vec<Finding>, Vec<InventoryEntry>) {
        let (f, data) = a.finish();
        let e = serde_json::from_value(data.unwrap()["entries"].clone()).unwrap();
        (f, e)
    }

    const PAGE: &str = r#"<!doctype html><html><head>
<script src="/app.js"></script>
<script src="https://cdn.example/lib.js"></script>
<script src="https://tracker.example/t.js"></script>
<script>console.log(1)</script>
<link rel="stylesheet" href="https://fonts.example/css">
<link rel="preload" href="https://x.example/mystery">
<style>body{background:url(https://img.example/bg.png)}</style>
</head><body onload="init()"><img src="/logo.png"><img src="https://img.example/a.png" srcset="https://img.example/a2.png 2x">
<iframe src="https://video.example/embed"></iframe></body></html>"#;

    fn find<'a>(e: &'a [InventoryEntry], host: &str) -> &'a InventoryEntry {
        e.iter()
            .find(|x| x.host == host)
            .unwrap_or_else(|| panic!("no entry for {host}"))
    }

    #[test]
    fn states_follow_the_policy() {
        let a = InventoryAnalyzer::new(None);
        let csp = "default-src 'self'; script-src 'self' https://cdn.example; style-src https://fonts.example; img-src 'self' https://img.example";
        let f = run(
            &a,
            "https://site.example/",
            &[("content-security-policy", csp)],
            PAGE,
        );
        let (_, e) = entries(&a);
        assert_eq!(find(&e, "cdn.example").state, "done");
        assert_eq!(find(&e, "fonts.example").state, "done");
        let t = find(&e, "tracker.example");
        assert_eq!(
            (t.state.as_str(), t.mode.as_deref(), t.party.as_str()),
            ("pending", Some("enforce"), "third")
        );
        assert_eq!(t.directives, vec!["script-src"]);
        assert_eq!(find(&e, "video.example").state, "pending");
        assert_eq!(find(&e, "video.example").directives, vec!["default-src"]);
        assert_eq!(find(&e, "x.example").state, "unknown-needs-dynamic");
        let inline = find(&e, "(inline)");
        assert_eq!(inline.state, "pending");
        assert!(
            inline.kinds.contains(&"script".to_string())
                && inline.kinds.contains(&"event-handler".to_string())
        );
        assert_eq!(find(&e, "site.example").party, "first");
        assert_eq!(find(&e, "site.example").state, "done");
        // img.example: allowed for img, and its css url() is unknown; the allowed items win.
        assert_eq!(find(&e, "img.example").state, "done");
        let blocked: Vec<_> = f
            .iter()
            .filter(|f| f.rule_id == "csp-static-blocked")
            .collect();
        assert!(blocked.iter().all(|f| f.severity == Severity::High));
        assert!(
            blocked
                .iter()
                .any(|f| f.message.contains("tracker.example"))
        );
        assert!(!blocked.iter().any(|f| f.message.contains("cdn.example")));
    }

    #[test]
    fn nonces_and_hashes_admit_inline_code() {
        let a = InventoryAnalyzer::new(None);
        let body = r#"<script nonce="abc">x()</script>\n<script>y()</script>"#;
        run(
            &a,
            "https://s.example/",
            &[("content-security-policy", "script-src 'nonce-abc'")],
            body,
        );
        let (_, e) = entries(&a);
        let inline = find(&e, "(inline)");
        // One of the two inline scripts is refused.
        assert_eq!(inline.state, "pending");
        assert_eq!(inline.requests, 2);
        assert_eq!(inline.evidence.len(), 2);
    }

    #[test]
    fn a_candidate_policy_is_report_only() {
        let a = InventoryAnalyzer::new(Some("script-src 'self'"));
        let f = run(
            &a,
            "https://s.example/",
            &[],
            r#"<script src="https://cdn.example/a.js"></script>"#,
        );
        let (all, e) = entries(&a);
        let c = find(&e, "cdn.example");
        assert_eq!(
            (c.state.as_str(), c.mode.as_deref()),
            ("pending", Some("report-only"))
        );
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].severity, Severity::Low);
        // A candidate counts as a policy: the page is not "without CSP".
        assert!(!all.iter().any(|f| f.rule_id == "csp-absent"));
    }

    #[test]
    fn no_policy_is_reported_once_and_everything_is_done() {
        let a = InventoryAnalyzer::new(None);
        for p in ["/a", "/b"] {
            assert!(
                run(
                    &a,
                    &format!("https://s.example{p}"),
                    &[],
                    r#"<script src="https://cdn.example/a.js"></script>"#
                )
                .is_empty()
            );
        }
        let (f, e) = entries(&a);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "csp-absent");
        assert_eq!(f[0].url, "https://s.example/a");
        assert_eq!(f[0].evidence["pages"], 2);
        assert_eq!(find(&e, "cdn.example").state, "done");
        assert_eq!(find(&e, "cdn.example").requests, 2);
    }

    #[test]
    fn meta_policies_apply() {
        let a = InventoryAnalyzer::new(None);
        let body = r#"<meta http-equiv="Content-Security-Policy" content="img-src 'none'"><img src="/a.png">"#;
        let f = run(&a, "https://s.example/", &[], body);
        assert_eq!(f.len(), 1);
        assert!(f[0].message.starts_with("img-src blocks"));
    }

    #[test]
    fn unused_allowances_only_for_directives_visible_in_the_html() {
        let a = InventoryAnalyzer::new(None);
        let csp = "default-src 'self'; script-src 'self' https://used.example https://unused.example; connect-src https://api.example; font-src https://fonts.example";
        run(
            &a,
            "https://s.example/",
            &[("content-security-policy", csp)],
            r#"<script src="https://used.example/a.js"></script>"#,
        );
        let (f, _) = entries(&a);
        let unused: Vec<_> = f
            .iter()
            .filter(|f| f.rule_id == "unused-allowance")
            .map(|f| f.url.as_str())
            .collect();
        assert_eq!(unused, vec!["https://unused.example"]);
    }

    #[test]
    fn the_result_does_not_depend_on_page_order() {
        let pages = [
            (
                "https://s.example/1",
                r#"<img src="https://a.example/1.png">"#,
            ),
            (
                "https://s.example/2",
                r#"<img src="https://a.example/2.png"><script src="https://b.example/x.js"></script>"#,
            ),
            (
                "https://s.example/3",
                r#"<img src="https://a.example/3.png">"#,
            ),
        ];
        let go = |order: &[usize]| {
            let a = InventoryAnalyzer::new(None);
            for &i in order {
                run(
                    &a,
                    pages[i].0,
                    &[("content-security-policy", "img-src a.example")],
                    pages[i].1,
                );
            }
            let (f, data) = a.finish();
            (f.len(), data.unwrap().to_string())
        };
        assert_eq!(go(&[0, 1, 2]), go(&[2, 0, 1]));
    }

    #[test]
    fn helpers() {
        assert_eq!(
            css_urls("a{b:url( 'x.png' )} c{d:URL(\"y.woff\")}"),
            vec!["x.png", "y.woff"]
        );
        assert_eq!(srcset_urls("a.png 1x, b.png 2x"), vec!["a.png", "b.png"]);
        assert_eq!(split_policies("a b\nc d, e f"), vec!["a b", "c d", "e f"]);
    }
}
