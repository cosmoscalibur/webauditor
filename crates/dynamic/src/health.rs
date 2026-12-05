//! Runtime health of a page as the browser saw it: script errors, failed
//! subresources, oversized images, layout shift sources, unused code and the
//! browser's own mixed-content and deprecation issues.

use auditor_browser::{PageCapture, classify::registrable_domain};
use auditor_model::{Finding, Occurrence, Severity};
use serde_json::{Value, json};
use url::Url;

use crate::common::finding;

const MAX_OCCURRENCES: usize = 10;
/// Unused code must be both large and a large share of the file to be worth a finding.
const JS_MIN_UNUSED: u64 = 50 * 1024;
const JS_MIN_SHARE: f64 = 0.5;
const CSS_MIN_UNUSED: u64 = 30 * 1024;
const CSS_MIN_SHARE: f64 = 0.6;

fn occ(page: &str, element: &str, line: Option<u64>, text: String) -> Occurrence {
    Occurrence {
        page: page.to_string(),
        element: element.to_string(),
        attribute: String::new(),
        line,
        zone: None,
        section: None,
        text: Some(text),
    }
}

fn kb(bytes: u64) -> String {
    format!("{:.0} KB", bytes as f64 / 1024.0)
}

pub fn findings(url: &str, c: &PageCapture) -> Vec<Finding> {
    let mut out = Vec::new();
    let page = c.page.as_ref();
    let page_domain = c.final_url.as_ref().and_then(registrable_domain);

    // Script errors.
    let errors: Vec<&Value> = page
        .and_then(|p| p["errors"].as_array())
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    for (kind, rule, sev, what) in [
        (
            "exception",
            "runtime-js-exception",
            Severity::High,
            "uncaught script error",
        ),
        (
            "rejection",
            "runtime-js-exception",
            Severity::High,
            "unhandled promise rejection",
        ),
        (
            "console",
            "runtime-console-error",
            Severity::Warning,
            "console.error call",
        ),
    ] {
        let list: Vec<&&Value> = errors.iter().filter(|e| e["type"] == kind).collect();
        if list.is_empty() {
            continue;
        }
        let first = list[0]["message"].as_str().unwrap_or_default();
        out.push(finding(
            rule,
            sev,
            url,
            format!(
                "{} {what}{}: {}",
                list.len(),
                if list.len() == 1 { "" } else { "s" },
                first.chars().take(120).collect::<String>()
            ),
            Some("Open the page's console, reproduce it and fix the script that throws.".into()),
            list.iter()
                .take(MAX_OCCURRENCES)
                .map(|e| {
                    occ(
                        url,
                        e["source"].as_str().unwrap_or("script"),
                        e["line"].as_u64().filter(|l| *l > 0),
                        e["message"].as_str().unwrap_or_default().to_string(),
                    )
                })
                .collect(),
            json!({ "engine": "browser", "kind": kind, "count": list.len() }),
        ));
    }

    // Subresources that failed or answered an error.
    let mut bad: Vec<(&auditor_browser::Resource, Severity)> = Vec::new();
    for r in &c.resources {
        if r.kind == "Document" && r.url == url {
            continue;
        }
        let blocked_by_policy = r.blocked_reason.is_some();
        let failed =
            r.failed.as_deref().is_some_and(|f| f != "net::ERR_ABORTED") && !blocked_by_policy;
        let http_error = r.status.is_some_and(|s| s >= 400);
        if !(failed || http_error) {
            continue;
        }
        let same_site = Url::parse(&r.url).ok().and_then(|u| registrable_domain(&u)) == page_domain;
        // A request that never got an answer may be this machine's network, not the site.
        let sev = if http_error
            && same_site
            && matches!(
                r.kind.as_str(),
                "Script" | "Stylesheet" | "Document" | "Fetch" | "XHR"
            ) {
            Severity::High
        } else {
            Severity::Warning
        };
        bad.push((r, sev));
    }
    if let Some(sev) = bad.iter().map(|(_, s)| *s).max() {
        out.push(finding(
            "runtime-subresource-error",
            sev,
            url,
            format!(
                "{} resource(s) failed to load or answered an error",
                bad.len()
            ),
            Some(
                "Fix or remove the reference; a missing script or stylesheet breaks the page."
                    .into(),
            ),
            bad.iter()
                .take(MAX_OCCURRENCES)
                .map(|(r, _)| {
                    let what = r
                        .status
                        .map(|s| format!("HTTP {s}"))
                        .or_else(|| r.failed.clone())
                        .unwrap_or_default();
                    occ(
                        url,
                        &r.kind.to_lowercase(),
                        None,
                        format!("{what} {}", r.url),
                    )
                })
                .collect(),
            json!({ "engine": "browser", "count": bad.len() }),
        ));
    }

    // Oversized images.
    if let Some(list) = page
        .and_then(|p| p["oversized"].as_array())
        .filter(|l| !l.is_empty())
    {
        out.push(finding(
            "runtime-image-oversized",
            if list.len() >= 3 {
                Severity::Warning
            } else {
                Severity::Low
            },
            url,
            format!(
                "{} image(s) are much larger than they are displayed",
                list.len()
            ),
            Some(
                "Serve a smaller size (srcset/sizes or a resized file) and a modern format.".into(),
            ),
            list.iter()
                .take(MAX_OCCURRENCES)
                .map(|i| {
                    occ(
                        url,
                        "img",
                        None,
                        format!(
                            "{} is {}px wide, shown at {}px",
                            i["src"].as_str().unwrap_or_default(),
                            i["natural"],
                            i["rendered"]
                        ),
                    )
                })
                .collect(),
            json!({ "engine": "browser", "count": list.len() }),
        ));
    }

    // Layout shift sources.
    if let Some(shifts) = page.and_then(|p| p["shifts"].as_array()) {
        let total: f64 = shifts.iter().filter_map(|s| s["value"].as_f64()).sum();
        if total >= 0.05 {
            out.push(finding(
                "perf-cls-source",
                Severity::Info,
                url,
                format!("Layout shifts of {total:.2} came from: {}", shifts.iter().flat_map(|s| s["nodes"].as_array().into_iter().flatten()).filter_map(Value::as_str).take(4).collect::<Vec<_>>().join(", ")),
                Some("Reserve space for these elements (width and height, aspect-ratio, min-height).".into()),
                shifts
                    .iter()
                    .take(MAX_OCCURRENCES)
                    .map(|s| occ(url, s["nodes"].as_array().and_then(|n| n.first()).and_then(Value::as_str).unwrap_or("document"), None, format!("shift {:.3} at {:.0} ms", s["value"].as_f64().unwrap_or(0.0), s["at"].as_f64().unwrap_or(0.0))))
                    .collect(),
                json!({ "engine": "browser", "total": total }),
            ));
        }
    }

    // Unused code.
    if let Some(cov) = &c.coverage {
        for (key, rule, min_unused, min_share, what) in [
            (
                "js",
                "runtime-js-unused",
                JS_MIN_UNUSED,
                JS_MIN_SHARE,
                "script",
            ),
            (
                "css",
                "runtime-css-unused",
                CSS_MIN_UNUSED,
                CSS_MIN_SHARE,
                "stylesheet",
            ),
        ] {
            let mut rows: Vec<(String, u64, u64)> = cov[key]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|r| {
                    Some((
                        r["url"].as_str()?.to_string(),
                        r["total"].as_u64()?,
                        r["unused"].as_u64()?,
                    ))
                })
                .filter(|(_, total, unused)| {
                    *unused >= min_unused
                        && *total > 0
                        && *unused as f64 / *total as f64 >= min_share
                })
                .collect();
            rows.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
            if rows.is_empty() {
                continue;
            }
            let unused: u64 = rows.iter().map(|r| r.2).sum();
            out.push(finding(
                rule,
                Severity::Low,
                url,
                format!("{} {what}(s) leave {} unused after load", rows.len(), kb(unused)),
                Some(format!("Split or remove the {what} code that this page does not use; load the rest on demand.")),
                rows.iter()
                    .take(MAX_OCCURRENCES)
                    .map(|(u, total, un)| occ(url, what, None, format!("{u}: {} of {} unused", kb(*un), kb(*total))))
                    .collect(),
                json!({ "engine": "browser", "unused_bytes": unused, "files": rows.len() }),
            ));
        }
    }

    // The browser's own issues.
    let mut mixed: Vec<(String, bool)> = Vec::new();
    let mut deprecations: Vec<String> = Vec::new();
    for issue in &c.other_issues {
        let d = &issue["issue"]["details"];
        if let Some(m) = d.get("mixedContentIssueDetails") {
            let blocked = m["resolutionStatus"] == "MixedContentBlocked";
            let upgraded = m["resolutionStatus"] == "MixedContentAutomaticallyUpgraded";
            if !upgraded {
                mixed.push((
                    m["insecureURL"].as_str().unwrap_or_default().to_string(),
                    blocked,
                ));
            }
        }
        if let Some(dep) = d.get("deprecationIssueDetails") {
            let t = dep["type"]
                .as_str()
                .unwrap_or("deprecated feature")
                .to_string();
            if !deprecations.contains(&t) {
                deprecations.push(t);
            }
        }
    }
    if !mixed.is_empty() {
        let blocked = mixed.iter().any(|(_, b)| *b);
        out.push(finding(
            "runtime-mixed-content",
            if blocked {
                Severity::High
            } else {
                Severity::Warning
            },
            url,
            format!(
                "{} insecure resource(s) on an https page{}",
                mixed.len(),
                if blocked { " (some blocked)" } else { "" }
            ),
            Some("Load them over https.".into()),
            mixed
                .iter()
                .take(MAX_OCCURRENCES)
                .map(|(u, b)| {
                    occ(
                        url,
                        "resource",
                        None,
                        format!("{} {u}", if *b { "blocked" } else { "loaded" }),
                    )
                })
                .collect(),
            json!({ "engine": "browser", "count": mixed.len(), "blocked": blocked }),
        ));
    }
    if !deprecations.is_empty() {
        out.push(finding(
            "runtime-deprecation",
            Severity::Low,
            url,
            format!(
                "The page uses deprecated browser features: {}",
                deprecations.join(", ")
            ),
            Some("Replace them before the browser removes them.".into()),
            deprecations
                .iter()
                .take(MAX_OCCURRENCES)
                .map(|d| occ(url, "script", None, d.clone()))
                .collect(),
            json!({ "engine": "browser", "features": deprecations }),
        ));
    }
    out
}

/// Controls that throw when clicked, from the click probe.
pub fn click_findings(url: &str, c: &PageCapture) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(results) = c.probe.as_ref().and_then(|p| p["results"].as_array()) {
        let bad: Vec<&Value> = results
            .iter()
            .filter(|r| r["errors"].as_array().is_some_and(|e| !e.is_empty()))
            .collect();
        if !bad.is_empty() {
            let first = &bad[0];
            out.push(finding(
                "runtime-click-error",
                Severity::High,
                url,
                format!(
                    "{} control(s) throw an error when clicked, for example \"{}\": {}",
                    bad.len(),
                    first["text"].as_str().unwrap_or(first["selector"].as_str().unwrap_or("")),
                    first["errors"][0]["message"].as_str().unwrap_or("").chars().take(120).collect::<String>()
                ),
                Some("Reproduce the click with the console open and fix the handler; it likely assumes an element that is not there.".into()),
                bad.iter()
                    .take(MAX_OCCURRENCES)
                    .map(|r| {
                        occ(
                            url,
                            r["selector"].as_str().unwrap_or("control"),
                            r["errors"][0]["line"].as_u64().filter(|l| *l > 0),
                            format!(
                                "{} — {}",
                                r["text"].as_str().unwrap_or(""),
                                r["errors"][0]["message"].as_str().unwrap_or("")
                            ),
                        )
                    })
                    .collect(),
                json!({ "engine": "browser", "clicked": c.probe.as_ref().map(|p| p["clicked"].clone()), "failing": bad.len() }),
            ));
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditor_browser::Resource;

    fn capture() -> PageCapture {
        PageCapture {
            final_url: Url::parse("https://www.s.example/").ok(),
            page: Some(json!({
                "errors": [
                    {"type": "exception", "message": "x is not defined", "source": "https://www.s.example/a.js", "line": 7},
                    {"type": "rejection", "message": "boom", "source": null, "line": null},
                    {"type": "console", "message": "failed to load widget", "source": null, "line": null},
                ],
                "oversized": [{"src": "https://www.s.example/big.jpg", "natural": 4000, "rendered": 300}],
                "shifts": [{"value": 0.08, "at": 900.0, "nodes": ["img.hero"]}],
            })),
            resources: vec![
                Resource {
                    url: "https://www.s.example/missing.js".into(),
                    kind: "Script".into(),
                    status: Some(404),
                    ..Default::default()
                },
                Resource {
                    url: "https://cdn.other.example/a.png".into(),
                    kind: "Image".into(),
                    status: Some(500),
                    ..Default::default()
                },
                Resource {
                    url: "https://cdn.other.example/b.js".into(),
                    kind: "Script".into(),
                    blocked_reason: Some("csp".into()),
                    failed: Some("net::ERR_BLOCKED_BY_CSP".into()),
                    ..Default::default()
                },
                Resource {
                    url: "https://www.s.example/ok.css".into(),
                    kind: "Stylesheet".into(),
                    status: Some(200),
                    ..Default::default()
                },
            ],
            coverage: Some(json!({
                "js": [{"url": "https://www.s.example/app.js", "total": 400_000, "unused": 300_000}, {"url": "https://www.s.example/small.js", "total": 10_000, "unused": 9_000}],
                "css": [{"url": "https://www.s.example/site.css", "total": 100_000, "unused": 80_000}],
            })),
            other_issues: vec![
                json!({"issue": {"code": "MixedContentIssue", "details": {"mixedContentIssueDetails": {"resolutionStatus": "MixedContentBlocked", "insecureURL": "http://x.example/a.js"}}}}),
                json!({"issue": {"code": "DeprecationIssue", "details": {"deprecationIssueDetails": {"type": "UnloadHandler"}}}}),
            ],
            ..Default::default()
        }
    }

    #[test]
    fn every_signal_becomes_a_finding_with_the_right_severity() {
        let f = findings("https://www.s.example/", &capture());
        let get = |rule: &str| f.iter().filter(|f| f.rule_id == rule).collect::<Vec<_>>();
        let exc = get("runtime-js-exception");
        assert_eq!(exc.len(), 2);
        assert!(exc.iter().all(|f| f.severity == Severity::High));
        assert_eq!(exc[0].occurrences[0].line, Some(7));
        assert_eq!(get("runtime-console-error")[0].severity, Severity::Warning);
        // A missing same-site script is high; the CSP-blocked one is not a failure.
        let sub = get("runtime-subresource-error");
        assert_eq!(sub.len(), 1);
        assert_eq!(sub[0].severity, Severity::High);
        assert_eq!(sub[0].occurrences.len(), 2);
        assert_eq!(get("runtime-image-oversized")[0].severity, Severity::Low);
        assert_eq!(get("perf-cls-source")[0].severity, Severity::Info);
        assert_eq!(get("runtime-js-unused").len(), 1);
        assert_eq!(get("runtime-js-unused")[0].evidence["files"], 1);
        assert_eq!(get("runtime-css-unused").len(), 1);
        assert_eq!(get("runtime-mixed-content")[0].severity, Severity::High);
        assert!(
            get("runtime-deprecation")[0]
                .message
                .contains("UnloadHandler")
        );
    }

    #[test]
    fn a_control_that_throws_when_clicked_is_high() {
        let c = PageCapture {
            probe: Some(json!({"clicked": 3, "results": [
                {"selector": "div > div.copy-button", "text": "Copiar", "errors": [{"type": "exception", "message": "Cannot set properties of null (setting 'textContent')", "source": "https://s.example/", "line": 12}]},
                {"selector": "button.ok", "text": "Abrir", "errors": []},
            ]})),
            ..Default::default()
        };
        let f = click_findings("https://s.example/", &c);
        assert_eq!(f.len(), 1);
        assert_eq!(
            (f[0].rule_id.as_str(), f[0].severity),
            ("runtime-click-error", Severity::High)
        );
        assert!(
            f[0].message.contains("Copiar") && f[0].message.contains("textContent"),
            "{}",
            f[0].message
        );
        assert_eq!(f[0].occurrences[0].line, Some(12));
    }

    #[test]
    fn a_healthy_page_has_no_findings() {
        let c = PageCapture {
            final_url: Url::parse("https://www.s.example/").ok(),
            page: Some(
                json!({"errors": [], "oversized": [], "shifts": [{"value": 0.01, "at": 1.0, "nodes": []}]}),
            ),
            resources: vec![Resource {
                url: "https://www.s.example/a.js".into(),
                kind: "Script".into(),
                status: Some(200),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(findings("https://www.s.example/", &c).is_empty());
    }
}
