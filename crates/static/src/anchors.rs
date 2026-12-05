//! Internal anchors that lead nowhere: `#fragment` links whose target id does
//! not exist (on the page, or on another audited page) and `href="#"` links
//! that nothing seems to handle.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
};

use auditor_html::{
    Resolved,
    dom::{Dom, NodeId, parse},
    resolve,
};
use auditor_model::{Finding, Severity};
use auditor_net::analyze::{PageAnalyzer, PageInfo};
use serde_json::{Value, json};
use url::Url;

use crate::common::{finding, occurrence};

const MAX_NODES: usize = 10;

/// Classes that make a `#` link a widget of the page builder, not a dead link.
fn widget_class(class: &str) -> bool {
    class.starts_with("w-") && class != "w-button"
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16)
        {
            out.push(v);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Ids and `<a name>` anchors of a document.
fn targets(dom: &Dom) -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    for e in dom.elements() {
        if let Some(id) = dom.attr(e, "id").filter(|i| !i.is_empty()) {
            set.insert(id.to_string());
        }
        if dom.tag(e) == "a"
            && let Some(n) = dom.attr(e, "name").filter(|n| !n.is_empty())
        {
            set.insert(n.to_string());
        }
    }
    set
}

/// Whether a fragment can be a scroll target at all (routers and text
/// directives use fragments for other things).
fn checkable(fragment: &str) -> bool {
    !fragment.is_empty()
        && fragment != "top"
        && !fragment.starts_with('!')
        && !fragment.starts_with('/')
        && !fragment.contains(":~:")
}

fn exists(ids: &BTreeSet<String>, fragment: &str) -> bool {
    ids.contains(fragment) || ids.contains(&percent_decode(fragment))
}

fn strip(url: &Url) -> String {
    let mut u = url.clone();
    u.set_fragment(None);
    u.to_string()
}

struct CrossRef {
    source: String,
    target: String,
    fragment: String,
    selector: String,
    line: u64,
    snippet: String,
}

#[derive(Default)]
struct State {
    /// Page (requested and final URL, without fragment) -> its anchor targets.
    pages: BTreeMap<String, BTreeSet<String>>,
    refs: Vec<CrossRef>,
}

#[derive(Default)]
pub struct AnchorsAnalyzer {
    state: Mutex<State>,
}

/// Looks like a link that should do something on its own.
fn handled_elsewhere(dom: &Dom, e: NodeId, scripts: &str) -> bool {
    if dom.attr(e, "role").is_some()
        || dom.has_attr(e, "onclick")
        || ["aria-controls", "aria-expanded", "aria-haspopup"]
            .iter()
            .any(|a| dom.has_attr(e, a))
        || dom.attrs(e).iter().any(|(n, _)| n.starts_with("data-"))
    {
        return true;
    }
    let classes: Vec<&str> = dom
        .attr(e, "class")
        .unwrap_or("")
        .split_whitespace()
        .collect();
    if classes.iter().any(|c| widget_class(c)) {
        return true;
    }
    // A script on the page that names the element's id or one of its classes.
    let by_id = dom.attr(e, "id").is_some_and(|i| {
        !i.is_empty()
            && (scripts.contains(&format!("#{i}"))
                || scripts.contains(&format!("'{i}'"))
                || scripts.contains(&format!("\"{i}\"")))
    });
    by_id
        || classes
            .iter()
            .any(|c| c.len() >= 4 && c != &"w-button" && scripts.contains(&format!(".{c}")))
}

impl PageAnalyzer for AnchorsAnalyzer {
    fn name(&self) -> &str {
        "anchors"
    }

    fn analyze(&self, page: &PageInfo<'_>) -> Vec<Finding> {
        let dom = parse(page.body);
        let url = page.url.as_str();
        let ids = targets(&dom);
        let own = strip(page.final_url);
        let scripts: String = dom
            .find_all("script")
            .filter(|&s| !dom.has_attr(s, "src"))
            .map(|s| dom.raw_text(s))
            .collect::<Vec<_>>()
            .join("\n");
        let mut missing: Vec<(NodeId, String)> = Vec::new();
        let mut empty: Vec<NodeId> = Vec::new();
        let mut cross = Vec::new();
        for e in dom.elements() {
            if !matches!(dom.tag(e), "a" | "area") {
                continue;
            }
            let Some(href) = dom.attr(e, "href").map(str::trim) else {
                continue;
            };
            let lower = href.to_ascii_lowercase();
            if href == "#"
                || lower.starts_with("javascript:")
                    && lower[11..]
                        .trim()
                        .trim_end_matches(';')
                        .trim_end_matches("void(0)")
                        .trim()
                        .is_empty()
            {
                if dom.tag(e) == "a" && !handled_elsewhere(&dom, e, &scripts) {
                    empty.push(e);
                }
                continue;
            }
            let fragment = if let Some(f) = href.strip_prefix('#') {
                f.to_string()
            } else if href.contains('#') {
                match resolve(
                    page.final_url,
                    page.extraction.base.as_deref(),
                    &href[..href.find('#').unwrap_or(0)],
                ) {
                    Resolved::Url(t) if strip(&t) == own => {
                        href[href.find('#').unwrap_or(0) + 1..].to_string()
                    }
                    Resolved::Url(t) if t.host_str() == page.final_url.host_str() => {
                        let f = href[href.find('#').unwrap_or(0) + 1..].to_string();
                        if checkable(&f) {
                            cross.push(CrossRef {
                                source: url.to_string(),
                                target: strip(&t),
                                fragment: f,
                                selector: dom.selector(e),
                                line: dom.line(e),
                                snippet: dom.snippet(e),
                            });
                        }
                        continue;
                    }
                    _ => continue,
                }
            } else {
                continue;
            };
            if checkable(&fragment) && !exists(&ids, &fragment) {
                missing.push((e, fragment));
            }
        }
        {
            let mut st = self.state.lock().unwrap();
            st.pages.insert(own, ids.clone());
            st.pages.insert(strip(page.url), ids);
            st.refs.extend(cross);
        }
        let mut out = Vec::new();
        if !missing.is_empty() {
            let list: BTreeSet<&str> = missing.iter().map(|(_, f)| f.as_str()).collect();
            out.push(finding(
                "broken-anchor",
                Severity::Warning,
                url,
                format!(
                    "{} link(s) point to an anchor that does not exist on this page: {}",
                    missing.len(),
                    list.iter()
                        .take(5)
                        .map(|f| format!("#{f}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                Some("Add the id to the target section, or fix the link.".into()),
                missing
                    .iter()
                    .take(MAX_NODES)
                    .map(|(n, _)| occurrence(url, &dom.selector(*n), dom.line(*n), dom.snippet(*n)))
                    .collect(),
                json!({ "engine": "static", "fragments": list, "count": missing.len() }),
            ));
        }
        if !empty.is_empty() {
            out.push(finding(
                "html-empty-anchor",
                Severity::Warning,
                url,
                format!(
                    "{} link(s) go to \"#\" and no script on the page handles them",
                    empty.len()
                ),
                Some(
                    "Point the link to a section id, or turn it into a <button> with a handler."
                        .into(),
                ),
                empty
                    .iter()
                    .take(MAX_NODES)
                    .map(|&n| occurrence(url, &dom.selector(n), dom.line(n), dom.snippet(n)))
                    .collect(),
                json!({ "engine": "static", "count": empty.len() }),
            ));
        }
        out
    }

    fn finish(&self) -> (Vec<Finding>, Option<Value>) {
        let st = std::mem::take(&mut *self.state.lock().unwrap());
        let mut by_source: BTreeMap<&str, Vec<&CrossRef>> = BTreeMap::new();
        for r in &st.refs {
            if let Some(ids) = st.pages.get(&r.target)
                && !exists(ids, &r.fragment)
            {
                by_source.entry(r.source.as_str()).or_default().push(r);
            }
        }
        let mut out = Vec::new();
        for (source, mut refs) in by_source {
            refs.sort_by(|a, b| {
                (&a.target, &a.fragment, a.line).cmp(&(&b.target, &b.fragment, b.line))
            });
            out.push(finding(
                "broken-anchor",
                Severity::Warning,
                source,
                format!(
                    "{} link(s) point to an anchor that does not exist on the target page: {}",
                    refs.len(),
                    refs.iter()
                        .take(3)
                        .map(|r| format!("{}#{}", r.target, r.fragment))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                Some("Add the id to the target page, or fix the link.".into()),
                refs.iter()
                    .take(MAX_NODES)
                    .map(|r| occurrence(source, &r.selector, r.line, r.snippet.clone()))
                    .collect(),
                json!({ "engine": "static", "cross_page": true, "count": refs.len() }),
            ));
        }
        (out, Some(json!({ "pages": st.pages.len() })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditor_html::extract;

    fn run(a: &AnchorsAnalyzer, page: &str, body: &str) -> Vec<Finding> {
        let u = Url::parse(page).unwrap();
        let ex = extract(body);
        a.analyze(&PageInfo {
            url: &u,
            final_url: &u,
            status: Some(200),
            headers: &[],
            body,
            extraction: &ex,
        })
    }

    fn rules(f: &[Finding]) -> Vec<&str> {
        f.iter().map(|f| f.rule_id.as_str()).collect()
    }

    #[test]
    fn fragments_must_exist_on_the_page() {
        let a = AnchorsAnalyzer::default();
        let body = r##"<a href="#ok">a</a><main id="ok"></main><a href="#gone">b</a><a href="#top">t</a><a href="#!/route">r</a><a href="#:~:text=x">d</a><a href="#named">n</a><a name="named"></a><a href="#caf%C3%A9">c</a><p id="café"></p>"##;
        let f = run(&a, "https://s.example/p", body);
        assert_eq!(rules(&f), vec!["broken-anchor"]);
        assert_eq!(f[0].evidence["fragments"], json!(["gone"]));
        assert_eq!(f[0].occurrences.len(), 1);
        assert!(
            f[0].occurrences[0]
                .text
                .as_deref()
                .unwrap()
                .contains("#gone")
        );
    }

    #[test]
    fn a_link_to_the_same_page_with_a_path_is_checked_too() {
        let a = AnchorsAnalyzer::default();
        let f = run(
            &a,
            "https://s.example/p",
            r##"<a href="/p#missing">x</a><a href="/p#here">y</a><i id="here"></i>"##,
        );
        assert_eq!(rules(&f), vec!["broken-anchor"]);
    }

    #[test]
    fn hash_links_nothing_handles_are_reported_unless_something_does() {
        let a = AnchorsAnalyzer::default();
        let dead = r##"<a href="#" class="button w-button">¿Cómo funciona?</a>"##;
        assert_eq!(
            rules(&run(&a, "https://s.example/p", dead)),
            vec!["html-empty-anchor"]
        );
        assert_eq!(
            rules(&run(
                &a,
                "https://s.example/p",
                r##"<a href="javascript:void(0)">x</a>"##
            )),
            vec!["html-empty-anchor"]
        );
        for handled in [
            r##"<a href="#" role="button">x</a>"##,
            r##"<a href="#" data-w-id="abc">x</a>"##,
            r##"<a href="#" class="w-lightbox">x</a>"##,
            r##"<a href="#" aria-expanded="false">x</a>"##,
            r##"<a href="#" onclick="go()">x</a>"##,
            r##"<a href="#" id="TnCOpen">x</a><script>$('#TnCOpen').click(f)</script>"##,
            r##"<a href="#" class="open-modal">x</a><script>$(".open-modal").on("click", f)</script>"##,
        ] {
            assert!(
                run(&a, "https://s.example/p", handled).is_empty(),
                "{handled}"
            );
        }
    }

    #[test]
    fn links_to_other_audited_pages_are_resolved_at_the_end_in_any_order() {
        let go = |order: [usize; 2]| {
            let a = AnchorsAnalyzer::default();
            let pages = [
                (
                    "https://s.example/a",
                    r##"<a href="/b#sec">x</a><a href="/b#nope">y</a><a href="/elsewhere#z">z</a>"##,
                ),
                ("https://s.example/b", r##"<h2 id="sec"></h2>"##),
            ];
            for i in order {
                assert!(run(&a, pages[i].0, pages[i].1).is_empty());
            }
            let (f, _) = a.finish();
            f.iter()
                .map(|f| (f.url.clone(), f.message.clone()))
                .collect::<Vec<_>>()
        };
        let f = go([0, 1]);
        assert_eq!(f.len(), 1);
        assert!(f[0].1.contains("https://s.example/b#nope"), "{}", f[0].1);
        assert_eq!(f, go([1, 0]));
    }
}
