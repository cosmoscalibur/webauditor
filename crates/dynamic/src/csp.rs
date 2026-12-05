//! Dynamic CSP: effective policies, browser-reported violations, the resource
//! inventory (`done` / `pending`) and unused allowances.

use std::collections::{BTreeMap, BTreeSet};

use auditor_browser::{PageCapture, Resource, classify::registrable_domain};
use auditor_csp::{Policy, ResourceKind, is_url_source, source_matches};
use auditor_model::{
    Finding, Severity,
    dynamic::{CspViolation, InventoryEntry, PageCsp},
};
use serde_json::{Value, json};
use url::Url;

use crate::common::{finding, page_occurrence};

const MAX_PAGES_PER_ENTRY: usize = 10;
const MAX_EXAMPLES: usize = 3;

/// Header values may carry several policies: one per line or comma-separated.
pub fn split_policies(header: &str) -> Vec<String> {
    header
        .split(['\n', ','])
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

/// What a violation blocked, reduced to a host or `(inline)` / `(eval)`.
pub fn blocked_host(blocked: &str) -> String {
    match blocked {
        "inline" => "(inline)".into(),
        "eval" | "wasm-eval" => "(eval)".into(),
        "" => "(unknown)".into(),
        other => Url::parse(other)
            .ok()
            .and_then(|u| {
                u.host_str()
                    .map(str::to_string)
                    .or_else(|| Some(format!("{}:", u.scheme())))
            })
            .unwrap_or_else(|| other.to_string()),
    }
}

/// Violations seen by the page (`securitypolicyviolation`) merged with the
/// browser's own issue reports; duplicates are dropped.
pub fn violations(c: &PageCapture) -> Vec<CspViolation> {
    let mut out: Vec<CspViolation> = Vec::new();
    let mut push = |v: CspViolation| {
        if !out.iter().any(|o| {
            o.effective_directive == v.effective_directive
                && o.blocked == v.blocked
                && o.disposition == v.disposition
        }) {
            out.push(v);
        }
    };
    if let Some(list) = c.page.as_ref().and_then(|p| p["violations"].as_array()) {
        for v in list {
            push(CspViolation {
                violated_directive: v["violated"].as_str().unwrap_or_default().to_string(),
                effective_directive: v["effective"].as_str().unwrap_or_default().to_string(),
                blocked: v["blocked"].as_str().unwrap_or_default().to_string(),
                disposition: v["disposition"].as_str().unwrap_or("enforce").to_string(),
                source_file: v["sourceFile"].as_str().map(str::to_string),
                line: v["line"].as_u64().filter(|l| *l > 0),
            });
        }
    }
    for issue in &c.csp_issues {
        let d = &issue["issue"]["details"]["contentSecurityPolicyIssueDetails"];
        let blocked = d["blockedURL"]
            .as_str()
            .map(str::to_string)
            .or_else(|| match d["violationType"].as_str() {
                Some("kInlineViolation") => Some("inline".into()),
                Some("kEvalViolation") => Some("eval".into()),
                _ => None,
            })
            .unwrap_or_default();
        let directive = d["violatedDirective"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        push(CspViolation {
            effective_directive: directive
                .split_whitespace()
                .next()
                .unwrap_or_default()
                .to_string(),
            violated_directive: directive,
            blocked,
            disposition: if d["isReportOnly"].as_bool().unwrap_or(false) {
                "report"
            } else {
                "enforce"
            }
            .into(),
            source_file: d["sourceCodeLocation"]["url"].as_str().map(str::to_string),
            line: d["sourceCodeLocation"]["lineNumber"]
                .as_u64()
                .map(|l| l + 1),
        });
    }
    out
}

/// The policies in force on the page, from headers and `<meta>`.
pub fn page_csp(c: &PageCapture, candidate: Option<&str>) -> PageCsp {
    let header = |name: &str| {
        c.main_headers
            .iter()
            .filter(|(k, _)| k == name)
            .flat_map(|(_, v)| split_policies(v))
            .collect::<Vec<_>>()
    };
    let mut csp = PageCsp {
        enforced: header("content-security-policy"),
        report_only: header("content-security-policy-report-only"),
        meta: Vec::new(),
        candidate: candidate.map(str::to_string),
        violations: violations(c),
    };
    if let Some(list) = c.page.as_ref().and_then(|p| p["meta"].as_array()) {
        csp.meta = list
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
    }
    // The candidate arrives as a header of ours; do not report it as served.
    if let Some(cand) = candidate {
        csp.report_only.retain(|p| p != cand);
    }
    csp
}

/// (disposition, directive, blocked host)
type GroupKey = (String, String, String);
/// (count, first known source location)
type GroupValue = (usize, Option<(String, u64)>);

pub fn page_findings(url: &str, csp: &PageCsp) -> Vec<Finding> {
    let mut out = Vec::new();
    if csp.enforced.is_empty()
        && csp.meta.is_empty()
        && csp.report_only.is_empty()
        && csp.candidate.is_none()
    {
        out.push(finding(
            "csp-absent",
            Severity::Info,
            url,
            "No Content Security Policy was served".into(),
            None,
            vec![page_occurrence(url, "document")],
            json!({}),
        ));
    }
    let mut groups: BTreeMap<GroupKey, GroupValue> = BTreeMap::new();
    for v in &csp.violations {
        let key = (
            v.disposition.clone(),
            v.effective_directive.clone(),
            blocked_host(&v.blocked),
        );
        let e = groups.entry(key).or_default();
        e.0 += 1;
        if e.1.is_none() {
            e.1 = v.source_file.clone().zip(v.line);
        }
    }
    for ((disposition, directive, host), (count, location)) in groups {
        let enforced = disposition == "enforce";
        out.push(finding(
            "csp-violation",
            if enforced { Severity::High } else { Severity::Low },
            url,
            format!(
                "{directive} {} {host}",
                if enforced { "blocked" } else { "would block (report-only)" }
            ),
            Some(format!("Allow {host} in {directive}, or stop loading it.")),
            vec![page_occurrence(url, "document")],
            json!({ "disposition": disposition, "directive": directive, "blocked": host, "count": count, "location": location }),
        ));
    }
    out
}

#[derive(Default)]
struct Acc {
    kinds: BTreeSet<String>,
    requests: u32,
    bytes: u64,
    pages: BTreeSet<String>,
    examples: Vec<String>,
    enforce: bool,
    report: bool,
    registrable: String,
    third: bool,
}

/// Builds the resource inventory across pages.
#[derive(Default)]
pub struct Inventory {
    entries: BTreeMap<String, Acc>,
}

impl Inventory {
    pub fn add_page(
        &mut self,
        page: &str,
        final_url: Option<&Url>,
        resources: &[Resource],
        violations: &[CspViolation],
    ) {
        let page_domain = final_url.and_then(registrable_domain);
        for r in resources {
            let Ok(u) = Url::parse(&r.url) else { continue };
            if !matches!(u.scheme(), "http" | "https" | "ws" | "wss") {
                continue;
            }
            let Some(host) = u.host_str() else { continue };
            let domain = registrable_domain(&u).unwrap_or_else(|| host.to_string());
            let acc = self.entries.entry(host.to_string()).or_default();
            acc.registrable = domain.clone();
            acc.third = Some(&domain) != page_domain.as_ref();
            acc.kinds
                .insert(ResourceKind::from_cdp(&r.kind).as_str().to_string());
            acc.requests += 1;
            acc.bytes += r.encoded_bytes;
            acc.pages.insert(page.to_string());
            if acc.examples.len() < MAX_EXAMPLES && !acc.examples.contains(&r.url) {
                acc.examples.push(r.url.clone());
            }
            if r.blocked_reason.as_deref() == Some("csp") {
                acc.enforce = true;
            }
        }
        for v in violations {
            let host = blocked_host(&v.blocked);
            let acc = self.entries.entry(host.clone()).or_default();
            if acc.registrable.is_empty() {
                acc.registrable = host.clone();
                acc.third = !host.starts_with('(');
            }
            acc.kinds.insert(
                v.effective_directive
                    .strip_suffix("-src-elem")
                    .or_else(|| v.effective_directive.strip_suffix("-src"))
                    .unwrap_or(&v.effective_directive)
                    .to_string(),
            );
            acc.pages.insert(page.to_string());
            if v.disposition == "enforce" {
                acc.enforce = true;
            } else {
                acc.report = true;
            }
        }
    }

    pub fn finish(self) -> Vec<InventoryEntry> {
        self.entries
            .into_iter()
            .map(|(host, a)| {
                let pending = a.enforce || a.report;
                InventoryEntry {
                    host,
                    registrable_domain: a.registrable,
                    party: if a.third { "third" } else { "first" }.into(),
                    kinds: a.kinds.into_iter().collect(),
                    state: if pending { "pending" } else { "done" }.into(),
                    mode: pending
                        .then(|| if a.enforce { "enforce" } else { "report-only" }.to_string()),
                    requests: a.requests,
                    transfer_bytes: a.bytes,
                    pages: a.pages.into_iter().take(MAX_PAGES_PER_ENTRY).collect(),
                    example_urls: a.examples,
                    ..Default::default()
                }
            })
            .collect()
    }
}

/// Host sources of the enforced policies that no observed resource used.
///
/// `observed` holds `(page url, resource kind, resource url)` for every page
/// audited under that policy.
pub fn unused_allowances(
    policy_text: &str,
    pages: &[String],
    observed: &[(Url, ResourceKind, Url)],
) -> Vec<Finding> {
    let policy: Policy = auditor_csp::parse(policy_text);
    let mut out = Vec::new();
    for (directive, source) in policy.url_sources() {
        // Only host sources: schemes, `'self'` and `*` are not named hosts.
        if source == "*" || source == "'self'" || source.ends_with(':') || !is_url_source(source) {
            continue;
        }
        let used = observed.iter().any(|(page, kind, url)| {
            policy.governing(*kind).is_some_and(|d| d.name == directive)
                && source_matches(source, url, page)
        });
        if !used {
            out.push(finding(
                "unused-allowance",
                Severity::Info,
                source,
                format!(
                    "`{source}` in {directive} matched no resource on {} audited page(s)",
                    pages.len()
                ),
                Some(
                    "Candidate only: remove it if no page or path outside the sample needs it."
                        .into(),
                ),
                pages
                    .iter()
                    .take(MAX_PAGES_PER_ENTRY)
                    .map(|p| page_occurrence(p, "csp"))
                    .collect(),
                json!({ "directive": directive, "source": source, "pages": pages.len() }),
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn policies_are_split_by_line_and_comma() {
        assert_eq!(
            split_policies("a 'self'\nb 'none', c x"),
            vec!["a 'self'", "b 'none'", "c x"]
        );
        assert!(split_policies("  ").is_empty());
    }

    #[test]
    fn blocked_uris_reduce_to_hosts() {
        assert_eq!(blocked_host("inline"), "(inline)");
        assert_eq!(blocked_host("eval"), "(eval)");
        assert_eq!(blocked_host("https://cdn.example/a.js?x=1"), "cdn.example");
        assert_eq!(blocked_host("data"), "data");
        assert_eq!(blocked_host("data:image/png;base64,AA"), "data:");
        assert_eq!(blocked_host(""), "(unknown)");
    }

    #[test]
    fn violations_merge_page_events_and_issues_without_duplicates() {
        let c = PageCapture {
            page: Some(json!({"violations": [
                {"violated":"script-src 'self'","effective":"script-src-elem","blocked":"inline","disposition":"enforce","sourceFile":"https://a/","line":3},
            ]})),
            csp_issues: vec![
                json!({"issue":{"details":{"contentSecurityPolicyIssueDetails":{
                "violatedDirective":"script-src-elem","violationType":"kInlineViolation","isReportOnly":false,
                "sourceCodeLocation":{"url":"https://a/","lineNumber":2}}}}}),
                json!({"issue":{"details":{"contentSecurityPolicyIssueDetails":{
                "violatedDirective":"img-src","blockedURL":"https://x/p.png","isReportOnly":true}}}}),
            ],
            ..Default::default()
        };
        let v = violations(&c);
        assert_eq!(v.len(), 2);
        assert_eq!(v[0].blocked, "inline");
        assert_eq!(v[1].disposition, "report");
        assert_eq!(v[1].effective_directive, "img-src");
    }

    #[test]
    fn page_policies_come_from_headers_meta_and_exclude_the_candidate() {
        let c = PageCapture {
            main_headers: vec![
                (
                    "content-security-policy".into(),
                    "default-src 'self'".into(),
                ),
                (
                    "content-security-policy-report-only".into(),
                    "img-src a, script-src b".into(),
                ),
            ],
            page: Some(json!({"meta": ["font-src c"]})),
            ..Default::default()
        };
        let p = page_csp(&c, Some("script-src b"));
        assert_eq!(p.enforced, vec!["default-src 'self'"]);
        assert_eq!(p.report_only, vec!["img-src a"]);
        assert_eq!(p.meta, vec!["font-src c"]);
        assert_eq!(p.candidate.as_deref(), Some("script-src b"));
    }

    #[test]
    fn findings_group_violations_and_flag_absence() {
        let violation = |dir: &str, blocked: &str, disposition: &str| CspViolation {
            violated_directive: dir.into(),
            effective_directive: dir.into(),
            blocked: blocked.into(),
            disposition: disposition.into(),
            source_file: None,
            line: None,
        };
        let csp = PageCsp {
            enforced: vec!["script-src 'self'".into()],
            violations: vec![
                violation("img-src", "https://x.example/1.png", "enforce"),
                violation("img-src", "https://x.example/2.png", "enforce"),
                violation("font-src", "https://f.example/f.woff2", "report"),
            ],
            ..Default::default()
        };
        let f = page_findings("https://a/", &csp);
        assert_eq!(f.len(), 2);
        assert_eq!(
            (f[0].severity, f[0].evidence["count"].clone()),
            (Severity::High, json!(2))
        );
        assert_eq!(f[1].severity, Severity::Low);
        let absent = page_findings("https://a/", &PageCsp::default());
        assert_eq!(absent[0].rule_id, "csp-absent");
    }

    #[test]
    fn inventory_marks_pending_hosts_and_party() {
        let res = |url: &str, kind: &str, blocked: bool| Resource {
            url: url.into(),
            kind: kind.into(),
            encoded_bytes: 100,
            blocked_reason: blocked.then(|| "csp".to_string()),
            ..Default::default()
        };
        let mut inv = Inventory::default();
        let violation = CspViolation {
            violated_directive: "script-src-elem".into(),
            effective_directive: "script-src-elem".into(),
            blocked: "inline".into(),
            disposition: "report".into(),
            source_file: None,
            line: None,
        };
        inv.add_page(
            "https://www.a.example/p",
            Some(&u("https://www.a.example/p")),
            &[
                res("https://www.a.example/", "Document", false),
                res("https://static.a.example/app.js", "Script", false),
                res("https://cdn.example/lib.js", "Script", true),
                res("https://img.example/x.png", "Image", false),
            ],
            &[violation],
        );
        let entries = inv.finish();
        let by = |h: &str| entries.iter().find(|e| e.host == h).unwrap();
        assert_eq!(
            (
                by("static.a.example").party.as_str(),
                by("static.a.example").state.as_str()
            ),
            ("first", "done")
        );
        assert_eq!(
            (
                by("cdn.example").party.as_str(),
                by("cdn.example").mode.as_deref()
            ),
            ("third", Some("enforce"))
        );
        assert_eq!(by("img.example").state, "done");
        assert_eq!(by("(inline)").mode.as_deref(), Some("report-only"));
        assert_eq!(by("(inline)").kinds, vec!["script".to_string()]);
    }

    #[test]
    fn unused_allowances_follow_the_governing_directive() {
        let page = u("https://site.example/");
        let observed = vec![
            (
                page.clone(),
                ResourceKind::Script,
                u("https://cdn.example/a.js"),
            ),
            (
                page.clone(),
                ResourceKind::Image,
                u("https://old.example/p.png"),
            ),
        ];
        let policy = "default-src 'self'; script-src 'self' cdn.example unused.example; img-src 'self' data: *.img.example";
        let f = unused_allowances(policy, &["https://site.example/".into()], &observed);
        let sources: Vec<_> = f.iter().map(|f| f.url.as_str()).collect();
        // `old.example` is observed but not allowed (that is a violation, not our concern);
        // `cdn.example` is used; `unused.example` and `*.img.example` are not.
        assert_eq!(sources, vec!["unused.example", "*.img.example"]);
        assert_eq!(f[0].evidence["directive"], "script-src");
        // An image under script-src does not use a script-src source.
        let f = unused_allowances("script-src old.example", &["p".into()], &observed);
        assert_eq!(f.len(), 1);
    }
}
