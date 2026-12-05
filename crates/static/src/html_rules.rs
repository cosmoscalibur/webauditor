//! Cheap static rules over the served HTML and headers: markup hygiene,
//! mixed content, subresource integrity, basic SEO and security headers.
//! Page-level findings come from `analyze`; findings about what the whole
//! site lacks (headers, duplicated titles) come from `finish`.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

use crate::{
    common::{finding, occurrence},
    inventory::registrable,
};
use auditor_html::{
    Resolved,
    dom::{Dom, NodeId, parse},
    resolve,
};
use auditor_model::{Finding, Severity};
use auditor_net::analyze::{PageAnalyzer, PageInfo};
use serde_json::{Value, json};

const MAX_NODES: usize = 10;
const MAX_PAGES: usize = 10;
const MAX_DUPLICATES: usize = 50;

#[derive(Default)]
struct State {
    pages: usize,
    https_pages: usize,
    no_hsts: BTreeSet<String>,
    no_nosniff: BTreeSet<String>,
    no_referrer_policy: BTreeSet<String>,
    no_frame_protection: BTreeSet<String>,
    titles: BTreeMap<String, BTreeSet<String>>,
    descriptions: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Default)]
pub struct HtmlAnalyzer {
    state: Mutex<State>,
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

fn norm(text: &str) -> String {
    text.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn nodes_occ(dom: &Dom, page: &str, nodes: &[NodeId]) -> Vec<auditor_model::Occurrence> {
    nodes
        .iter()
        .take(MAX_NODES)
        .map(|&n| occurrence(page, &dom.selector(n), dom.line(n), dom.snippet(n)))
        .collect()
}

fn rel_has(dom: &Dom, e: NodeId, token: &str) -> bool {
    dom.attr(e, "rel")
        .is_some_and(|r| r.split_whitespace().any(|t| t.eq_ignore_ascii_case(token)))
}

fn in_head(dom: &Dom, e: NodeId) -> bool {
    dom.ancestors(e).any(|a| dom.tag(a) == "head")
}

impl PageAnalyzer for HtmlAnalyzer {
    fn name(&self) -> &str {
        "html"
    }

    fn analyze(&self, page: &PageInfo<'_>) -> Vec<Finding> {
        let dom = parse(page.body);
        let url = page.url.as_str();
        let base = page.extraction.base.as_deref();
        let https = page.final_url.scheme() == "https";
        let page_domain = registrable(page.final_url);
        let resolved = |raw: &str| match resolve(page.final_url, base, raw) {
            Resolved::Url(u) => Some(u),
            _ => None,
        };
        let mut out = Vec::new();
        let mut push = |rule: &str, sev: Severity, msg: String, fix: &str, nodes: &[NodeId]| {
            if nodes.is_empty() {
                return;
            }
            let count = nodes.len();
            out.push(finding(
                rule,
                sev,
                url,
                if count > 1 {
                    format!("{msg} ({count})")
                } else {
                    msg
                },
                Some(fix.to_string()),
                nodes_occ(&dom, url, nodes),
                json!({ "engine": "static", "count": count }),
            ));
        };

        let mut blank = Vec::new();
        let mut sri = Vec::new();
        let mut blocking = Vec::new();
        let mut no_dims = Vec::new();
        let mut mixed_active = Vec::new();
        let mut mixed_passive = Vec::new();
        let mut first_img: Option<NodeId> = None;
        for e in dom.elements() {
            let tag = dom.tag(e);
            let attr = |n: &str| dom.attr(e, n).filter(|v| !v.trim().is_empty());
            match tag {
                "a" if attr("href").is_some()
                    && attr("target").is_some_and(|t| t.eq_ignore_ascii_case("_blank")) =>
                {
                    let rel_ok = rel_has(&dom, e, "noopener") || rel_has(&dom, e, "noreferrer");
                    let external = attr("href")
                        .and_then(resolved)
                        .is_some_and(|u| u.host_str() != page.final_url.host_str());
                    if external && !rel_ok {
                        blank.push(e);
                    }
                }
                "script" => {
                    if let Some(u) = attr("src").and_then(resolved) {
                        if attr("integrity").is_none() && registrable(&u) != page_domain {
                            sri.push(e);
                        }
                        let deferred = dom.has_attr(e, "async")
                            || dom.has_attr(e, "defer")
                            || attr("type").is_some_and(|t| t.eq_ignore_ascii_case("module"));
                        if in_head(&dom, e) && !deferred {
                            blocking.push(e);
                        }
                        if https && u.scheme() == "http" {
                            mixed_active.push(e);
                        }
                    }
                }
                "link" if rel_has(&dom, e, "stylesheet") => {
                    if let Some(u) = attr("href").and_then(resolved) {
                        if attr("integrity").is_none() && registrable(&u) != page_domain {
                            sri.push(e);
                        }
                        if https && u.scheme() == "http" {
                            mixed_active.push(e);
                        }
                    }
                }
                "iframe" | "embed" | "object" => {
                    let raw = if tag == "object" {
                        attr("data")
                    } else {
                        attr("src")
                    };
                    if https && raw.and_then(resolved).is_some_and(|u| u.scheme() == "http") {
                        mixed_active.push(e);
                    }
                }
                "img" => {
                    let hidden =
                        dom.has_attr(e, "hidden") || dom.attr(e, "aria-hidden") == Some("true");
                    if attr("src").is_some() && !hidden {
                        if first_img.is_none() && !in_head(&dom, e) {
                            first_img = Some(e);
                        }
                        if !(dom.has_attr(e, "width") && dom.has_attr(e, "height")) {
                            no_dims.push(e);
                        }
                    }
                    if https
                        && attr("src")
                            .and_then(resolved)
                            .is_some_and(|u| u.scheme() == "http")
                    {
                        mixed_passive.push(e);
                    }
                }
                "audio" | "video" | "source"
                    if https
                        && attr("src")
                            .and_then(resolved)
                            .is_some_and(|u| u.scheme() == "http")
                    => {
                        mixed_passive.push(e);
                    }
                _ => {}
            }
        }
        push(
            "html-target-blank",
            Severity::Low,
            "Links open a new tab without rel=\"noopener\"".into(),
            "Add rel=\"noopener\" (or noreferrer) to external links with target=\"_blank\".",
            &blank,
        );
        push(
            "sec-sri-missing",
            Severity::Low,
            "Third-party scripts or stylesheets without an integrity hash".into(),
            "Add integrity and crossorigin to third-party assets that do not change, or host them yourself.",
            &sri,
        );
        push(
            "html-render-blocking-script",
            Severity::Warning,
            "Scripts in <head> block rendering".into(),
            "Add defer (or async), or move the script to the end of <body>.",
            &blocking,
        );
        push(
            "html-img-dimensions",
            Severity::Low,
            "Images without width and height attributes".into(),
            "Set width and height (or CSS aspect-ratio) so the layout does not shift.",
            &no_dims,
        );
        push(
            "html-mixed-content",
            Severity::High,
            "An https page loads scripts, styles or frames over http".into(),
            "Load the resource over https; browsers block it.",
            &mixed_active,
        );
        push(
            "html-mixed-content",
            Severity::Warning,
            "An https page loads images or media over http".into(),
            "Load the resource over https.",
            &mixed_passive,
        );
        if let Some(img) = first_img
            && dom
                .attr(img, "loading")
                .is_some_and(|l| l.eq_ignore_ascii_case("lazy"))
            {
                push(
                    "html-lcp-lazy",
                    Severity::Warning,
                    "The first image on the page is lazy-loaded".into(),
                    "Remove loading=\"lazy\" from the image at the top of the page; it is usually the LCP element.",
                    &[img],
                );
            }

        // SEO basics.
        let head_nodes: Vec<NodeId> = dom.find_all("html").take(1).collect();
        let meta_named = |name: &str| {
            dom.find_all("meta")
                .find(|&m| {
                    dom.attr(m, "name")
                        .is_some_and(|n| n.eq_ignore_ascii_case(name))
                })
                .and_then(|m| dom.attr(m, "content"))
                .map(str::trim)
        };
        let description = meta_named("description").filter(|d| !d.is_empty());
        if description.is_none() {
            push(
                "seo-description-missing",
                Severity::Low,
                "The page has no meta description".into(),
                "Add <meta name=\"description\"> with a summary of the page.",
                &head_nodes,
            );
        }
        let canonical = dom.find_all("link").any(|l| {
            rel_has(&dom, l, "canonical")
                && dom.attr(l, "href").is_some_and(|h| !h.trim().is_empty())
        });
        if !canonical {
            push(
                "seo-canonical-missing",
                Severity::Low,
                "The page has no canonical URL".into(),
                "Add <link rel=\"canonical\"> with the preferred address.",
                &head_nodes,
            );
        }
        let h1: Vec<NodeId> = dom
            .find_all("h1")
            .filter(|&h| !dom.has_attr(h, "hidden") && !dom.text(h).trim().is_empty())
            .collect();
        if h1.is_empty() {
            push(
                "seo-h1-missing",
                Severity::Warning,
                "The page has no <h1>".into(),
                "Give the page one <h1> that names its topic.",
                &head_nodes,
            );
        } else if h1.len() > 1 {
            push(
                "seo-h1-multiple",
                Severity::Low,
                "The page has more than one <h1>".into(),
                "Keep one <h1> and use <h2> for sections.",
                &h1[1..],
            );
        }
        let robots = meta_named("robots")
            .or_else(|| meta_named("googlebot"))
            .unwrap_or("")
            .to_ascii_lowercase();
        let x_robots = header(page.headers, "x-robots-tag")
            .unwrap_or("")
            .to_ascii_lowercase();
        if robots.contains("noindex") || x_robots.contains("noindex") {
            push(
                "seo-noindex",
                Severity::Info,
                "The page asks not to be indexed (noindex)".into(),
                "Confirm it is intentional; remove noindex if the page should appear in search.",
                &head_nodes,
            );
        }

        // Site-wide aggregates.
        let title = dom
            .find_all("title")
            .next()
            .map(|t| norm(&dom.text(t)))
            .filter(|t| !t.is_empty());
        let csp_frame = page
            .headers
            .iter()
            .filter(|(k, _)| k == "content-security-policy")
            .any(|(_, v)| v.to_ascii_lowercase().contains("frame-ancestors"));
        let mut st = self.state.lock().unwrap();
        st.pages += 1;
        if https {
            st.https_pages += 1;
            if header(page.headers, "strict-transport-security").is_none() {
                st.no_hsts.insert(url.to_string());
            }
        }
        if !header(page.headers, "x-content-type-options")
            .is_some_and(|v| v.to_ascii_lowercase().contains("nosniff"))
        {
            st.no_nosniff.insert(url.to_string());
        }
        if header(page.headers, "referrer-policy").is_none() {
            st.no_referrer_policy.insert(url.to_string());
        }
        if header(page.headers, "x-frame-options").is_none() && !csp_frame {
            st.no_frame_protection.insert(url.to_string());
        }
        if let Some(t) = title {
            st.titles.entry(t).or_default().insert(url.to_string());
        }
        if let Some(d) = description {
            st.descriptions
                .entry(norm(d))
                .or_default()
                .insert(url.to_string());
        }
        drop(st);
        out
    }

    fn finish(&self) -> (Vec<Finding>, Option<Value>) {
        let st = std::mem::take(&mut *self.state.lock().unwrap());
        let mut out = Vec::new();
        let mut missing = |rule: &str,
                           sev: Severity,
                           what: &str,
                           fix: &str,
                           pages: &BTreeSet<String>,
                           of: usize| {
            let Some(first) = pages.first() else { return };
            out.push(finding(
                rule,
                sev,
                first,
                format!("{what} on {} of {} pages", pages.len(), of),
                Some(fix.to_string()),
                pages
                    .iter()
                    .take(MAX_PAGES)
                    .map(|p| occurrence(p, "document", 0, String::new()))
                    .collect(),
                json!({ "engine": "static", "pages": pages.len(), "of": of }),
            ));
        };
        missing(
            "header-hsts-missing",
            Severity::Warning,
            "No Strict-Transport-Security header",
            "Send Strict-Transport-Security (start with a short max-age) on every https response.",
            &st.no_hsts,
            st.https_pages,
        );
        missing(
            "header-nosniff-missing",
            Severity::Low,
            "No X-Content-Type-Options: nosniff header",
            "Send X-Content-Type-Options: nosniff.",
            &st.no_nosniff,
            st.pages,
        );
        missing(
            "header-referrer-policy-missing",
            Severity::Low,
            "No Referrer-Policy header",
            "Send Referrer-Policy (for example strict-origin-when-cross-origin).",
            &st.no_referrer_policy,
            st.pages,
        );
        missing(
            "header-frame-protection-missing",
            Severity::Warning,
            "Neither X-Frame-Options nor CSP frame-ancestors",
            "Send Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options) to prevent clickjacking.",
            &st.no_frame_protection,
            st.pages,
        );
        for (rule, what, map) in [
            ("seo-title-duplicate", "title", &st.titles),
            (
                "seo-description-duplicate",
                "meta description",
                &st.descriptions,
            ),
        ] {
            let mut dup: Vec<(&String, &BTreeSet<String>)> =
                map.iter().filter(|(_, p)| p.len() > 1).collect();
            dup.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(b.0)));
            for (text, pages) in dup.into_iter().take(MAX_DUPLICATES) {
                let first = pages.first().cloned().unwrap_or_default();
                out.push(finding(
                    rule,
                    Severity::Low,
                    &first,
                    format!(
                        "The {what} \"{}\" is used on {} pages",
                        text.chars().take(80).collect::<String>(),
                        pages.len()
                    ),
                    Some(format!("Write a {what} that is specific to each page.")),
                    pages
                        .iter()
                        .take(MAX_PAGES)
                        .map(|p| occurrence(p, "document", 0, String::new()))
                        .collect(),
                    json!({ "engine": "static", "pages": pages.len(), "text": text }),
                ));
            }
        }
        out.sort_by(|a, b| (&a.rule_id, &a.url).cmp(&(&b.rule_id, &b.url)));
        (out, Some(json!({ "pages": st.pages })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditor_html::extract;
    use url::Url;

    fn run(a: &HtmlAnalyzer, page: &str, headers: &[(&str, &str)], body: &str) -> Vec<String> {
        let u = Url::parse(page).unwrap();
        let ex = extract(body);
        let h: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        a.analyze(&PageInfo {
            url: &u,
            final_url: &u,
            status: Some(200),
            headers: &h,
            body,
            extraction: &ex,
        })
        .into_iter()
        .map(|f| format!("{}:{}", f.rule_id, f.severity))
        .collect()
    }

    const GOOD: &str = "<!doctype html><html lang=es><head><title>A</title><meta name=description content=\"d\"><link rel=canonical href=\"/\"></head><body><h1>Hi</h1></body></html>";

    #[test]
    fn a_clean_page_has_no_findings() {
        assert!(run(&HtmlAnalyzer::default(), "https://s.example/", &[], GOOD).is_empty());
    }

    fn with(body: &str) -> String {
        GOOD.replace("<h1>Hi</h1>", &format!("<h1>Hi</h1>{body}"))
    }

    #[test]
    fn markup_rules() {
        let a = HtmlAnalyzer::default();
        let r = |body: &str| run(&a, "https://s.example/", &[], &with(body));
        assert!(
            r("<a href=\"https://x.example\" target=_blank>x</a>")
                .contains(&"html-target-blank:low".into())
        );
        assert!(
            !r("<a href=\"https://x.example\" target=_blank rel=\"noopener\">x</a>")
                .iter()
                .any(|f| f.starts_with("html-target-blank"))
        );
        assert!(
            !r("<a href=\"/own\" target=_blank>x</a>")
                .iter()
                .any(|f| f.starts_with("html-target-blank"))
        );
        assert!(
            r("<script src=\"https://cdn.example/a.js\" async></script>")
                .contains(&"sec-sri-missing:low".into())
        );
        assert!(
            !r("<script src=\"https://cdn.example/a.js\" integrity=\"sha384-x\"></script>")
                .iter()
                .any(|f| f.starts_with("sec-sri"))
        );
        assert!(
            !r("<script src=\"/own.js\"></script>")
                .iter()
                .any(|f| f.starts_with("sec-sri"))
        );
        assert!(
            r("<img src=\"/a.png\"><img src=\"/b.png\" width=1 height=1>")
                .contains(&"html-img-dimensions:low".into())
        );
        assert!(
            r("<img src=\"/a.png\" width=1 height=1 loading=lazy>")
                .contains(&"html-lcp-lazy:warning".into())
        );
        assert!(!r("<img src=\"/a.png\" width=1 height=1><img src=\"/b.png\" width=1 height=1 loading=lazy>").iter().any(|f| f.starts_with("html-lcp-lazy")));
    }

    #[test]
    fn head_scripts_block_unless_deferred() {
        let a = HtmlAnalyzer::default();
        let page = |s: &str| {
            format!(
                "<!doctype html><html lang=es><head><title>A</title><meta name=description content=d><link rel=canonical href=/>{s}</head><body><h1>x</h1></body></html>"
            )
        };
        assert!(
            run(
                &a,
                "https://s.example/",
                &[],
                &page("<script src=\"/a.js\"></script>")
            )
            .contains(&"html-render-blocking-script:warning".into())
        );
        for ok in [
            "<script src=\"/a.js\" defer></script>",
            "<script src=\"/a.js\" async></script>",
            "<script type=module src=\"/a.js\"></script>",
            "<script>var a=1</script>",
        ] {
            assert!(
                run(&a, "https://s.example/", &[], &page(ok)).is_empty(),
                "{ok}"
            );
        }
    }

    #[test]
    fn mixed_content_only_on_https_pages() {
        let a = HtmlAnalyzer::default();
        let body = with(
            "<script src=\"http://x.example/a.js\" integrity=\"sha384-x\"></script><img src=\"http://x.example/a.png\" width=1 height=1>",
        );
        let https = run(&a, "https://s.example/", &[], &body);
        assert!(
            https.contains(&"html-mixed-content:high".into())
                && https.contains(&"html-mixed-content:warning".into())
        );
        assert!(
            !run(&a, "http://s.example/", &[], &body)
                .iter()
                .any(|f| f.starts_with("html-mixed"))
        );
    }

    #[test]
    fn seo_rules() {
        let a = HtmlAnalyzer::default();
        let bare = "<!doctype html><html><head><title>A</title></head><body><p>x</p></body></html>";
        let f = run(&a, "https://s.example/", &[], bare);
        for r in [
            "seo-description-missing:low",
            "seo-canonical-missing:low",
            "seo-h1-missing:warning",
        ] {
            assert!(f.contains(&r.to_string()), "{r}: {f:?}");
        }
        assert!(
            run(&a, "https://s.example/", &[], &with("<h1>Two</h1>"))
                .contains(&"seo-h1-multiple:low".into())
        );
        let noindex = GOOD.replace(
            "<title>",
            "<meta name=robots content=\"NOINDEX, follow\"><title>",
        );
        assert!(run(&a, "https://s.example/", &[], &noindex).contains(&"seo-noindex:info".into()));
        assert!(
            run(
                &a,
                "https://s.example/",
                &[("x-robots-tag", "noindex")],
                GOOD
            )
            .contains(&"seo-noindex:info".into())
        );
    }

    #[test]
    fn missing_headers_are_aggregated_and_order_independent() {
        let go = |order: [usize; 3]| {
            let a = HtmlAnalyzer::default();
            let pages = [
                "https://s.example/1",
                "https://s.example/2",
                "https://s.example/3",
            ];
            for i in order {
                let secure: &[(&str, &str)] = if i == 0 {
                    &[
                        ("strict-transport-security", "max-age=1"),
                        ("x-content-type-options", "nosniff"),
                        ("referrer-policy", "no-referrer"),
                        ("content-security-policy", "frame-ancestors 'self'"),
                    ]
                } else {
                    &[]
                };
                run(&a, pages[i], secure, GOOD);
            }
            let (f, _) = a.finish();
            f.iter()
                .map(|f| format!("{} {} {}", f.rule_id, f.url, f.message))
                .collect::<Vec<_>>()
        };
        let f = go([0, 1, 2]);
        // Four headers, plus the title and description all three pages share.
        assert_eq!(f.len(), 6);
        assert!(
            f.iter()
                .any(|l| l.contains("header-hsts-missing") && l.contains("on 2 of 3 pages"))
        );
        assert_eq!(f, go([2, 0, 1]));
    }

    #[test]
    fn duplicated_titles_and_descriptions_are_reported_once() {
        let a = HtmlAnalyzer::default();
        let h: &[(&str, &str)] = &[
            ("strict-transport-security", "x"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "x"),
            ("x-frame-options", "DENY"),
        ];
        for p in ["https://s.example/1", "https://s.example/2"] {
            run(&a, p, h, GOOD);
        }
        run(
            &a,
            "https://s.example/3",
            h,
            &GOOD
                .replace("<title>A", "<title>B")
                .replace("content=\"d\"", "content=\"other\""),
        );
        let (f, _) = a.finish();
        let ids: Vec<&str> = f.iter().map(|f| f.rule_id.as_str()).collect();
        assert_eq!(
            ids,
            vec!["seo-description-duplicate", "seo-title-duplicate"]
        );
        assert_eq!(f[1].evidence["pages"], 2);
    }
}
