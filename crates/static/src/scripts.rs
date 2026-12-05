//! Repeated and unused scripts: the same script twice, the same library
//! loaded from two places, library versions that differ across pages, and
//! third-party scripts whose feature never appears on the page.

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
use serde::Deserialize;
use serde_json::{Value, json};
use url::Url;

use crate::common::{finding, occurrence};

const MAX_PAGES: usize = 10;

/// Libraries recognised from the script URL: id and the file-name stems that name it.
const LIBS: &[(&str, &[&str])] = &[
    ("jquery", &["jquery"]),
    ("jquery-migrate", &["jquery-migrate"]),
    ("jquery-ui", &["jquery-ui"]),
    ("bootstrap", &["bootstrap"]),
    ("lodash", &["lodash"]),
    ("underscore", &["underscore"]),
    ("moment", &["moment"]),
    ("react", &["react"]),
    ("react-dom", &["react-dom"]),
    ("vue", &["vue"]),
    ("d3", &["d3"]),
    ("gsap", &["gsap", "tweenmax", "tweenlite"]),
    ("swiper", &["swiper", "swiper-bundle"]),
    ("axios", &["axios"]),
    ("popper", &["popper"]),
    ("webfont", &["webfont"]),
];

/// Suffix tokens that say nothing about which library a file is.
const NOISE: &[&str] = &[
    "min",
    "slim",
    "bundle",
    "js",
    "mjs",
    "pkgd",
    "umd",
    "production",
    "development",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Library {
    pub id: &'static str,
    pub version: Option<String>,
    /// `slim` and similar builds of the same library.
    pub variant: Option<&'static str>,
}

fn is_hash(token: &str) -> bool {
    token.len() >= 6
        && token.chars().all(|c| c.is_ascii_hexdigit())
        && token.chars().any(|c| c.is_ascii_digit())
}

fn looks_like_version(s: &str) -> bool {
    s.chars().next().is_some_and(|c| c.is_ascii_digit())
        && s.chars().all(|c| c.is_ascii_digit() || c == '.')
}

/// Library and version a script URL names, when it is one of the known ones.
pub fn detect(url: &Url) -> Option<Library> {
    let file = url.path_segments()?.next_back()?.to_ascii_lowercase();
    let mut tokens: Vec<&str> = file.split('.').collect();
    let mut variant = None;
    while tokens.len() > 1 {
        let last = *tokens.last().unwrap();
        if last == "slim" {
            variant = Some("slim");
        }
        if NOISE.contains(&last) || is_hash(last) {
            tokens.pop();
        } else {
            break;
        }
    }
    let stem_full = tokens.join(".");
    // `name-1.2.3`: the version follows the last dash.
    let (stem, mut version) = match stem_full.rsplit_once('-') {
        Some((s, v)) if looks_like_version(v) => (s.to_string(), Some(v.to_string())),
        _ => (stem_full, None),
    };
    let &(id, _) = LIBS
        .iter()
        .find(|(_, stems)| stems.contains(&stem.as_str()))?;
    if version.is_none() {
        let segs: Vec<String> = url
            .path_segments()?
            .map(|s| s.to_ascii_lowercase())
            .collect();
        for (i, seg) in segs.iter().enumerate() {
            if let Some((name, v)) = seg.split_once('@') {
                if name == id && looks_like_version(v) {
                    version = Some(v.to_string());
                }
            } else if seg == id
                && let Some(next) = segs.get(i + 1).filter(|n| looks_like_version(n))
            {
                version = Some(next.clone());
            }
        }
    }
    if version.is_none() {
        version = url
            .query_pairs()
            .find(|(k, v)| (k == "ver" || k == "v") && looks_like_version(v))
            .map(|(_, v)| v.into_owned());
    }
    Some(Library {
        id,
        version,
        variant,
    })
}

/// A script that only pays off when `markers` appear in the page.
#[derive(Debug, Clone, Deserialize)]
pub struct MarkerRule {
    pub id: String,
    /// Fragment of the script URL.
    pub url: String,
    pub markers: Vec<String>,
}

pub fn default_marker_rules() -> Vec<MarkerRule> {
    serde_json::from_str(include_str!("../data/script-markers.json"))
        .expect("embedded marker rules are valid")
}

fn normalize(text: &str) -> String {
    text.to_ascii_lowercase().replace(['"', '\''], "")
}

#[derive(Default)]
struct State {
    /// library -> version label -> pages
    versions: BTreeMap<&'static str, BTreeMap<String, BTreeSet<String>>>,
    pages: usize,
}

pub struct ScriptsAnalyzer {
    rules: Vec<MarkerRule>,
    state: Mutex<State>,
}

impl ScriptsAnalyzer {
    /// `extra` rules extend the built-in ones; a rule with a built-in id replaces it.
    pub fn new(extra: Vec<MarkerRule>) -> ScriptsAnalyzer {
        let mut rules = default_marker_rules();
        for r in extra {
            rules.retain(|x| x.id != r.id);
            rules.push(r);
        }
        ScriptsAnalyzer {
            rules,
            state: Mutex::new(State::default()),
        }
    }
}

struct Script {
    node: NodeId,
    url: Url,
}

fn scripts(dom: &Dom, page: &Url, base: Option<&str>) -> Vec<Script> {
    dom.find_all("script")
        .filter_map(|node| {
            let src = dom.attr(node, "src")?;
            match resolve(page, base, src) {
                Resolved::Url(mut url) => {
                    url.set_fragment(None);
                    Some(Script { node, url })
                }
                _ => None,
            }
        })
        .collect()
}

fn occurrences(dom: &Dom, page: &str, nodes: &[NodeId]) -> Vec<auditor_model::Occurrence> {
    nodes
        .iter()
        .take(MAX_PAGES)
        .map(|&n| occurrence(page, &dom.selector(n), dom.line(n), dom.snippet(n)))
        .collect()
}

fn label(l: &Library) -> String {
    let mut s = l.version.clone().unwrap_or_else(|| "unversioned".into());
    if let Some(v) = l.variant {
        s.push('-');
        s.push_str(v);
    }
    s
}

impl PageAnalyzer for ScriptsAnalyzer {
    fn name(&self) -> &str {
        "scripts"
    }

    fn analyze(&self, page: &PageInfo<'_>) -> Vec<Finding> {
        let dom = parse(page.body);
        let list = scripts(&dom, page.final_url, page.extraction.base.as_deref());
        let url = page.url.as_str();
        let mut out = Vec::new();

        // The same URL twice: the download is shared, parsing and execution are not.
        let mut by_url: BTreeMap<&str, Vec<NodeId>> = BTreeMap::new();
        for s in &list {
            by_url.entry(s.url.as_str()).or_default().push(s.node);
        }
        for (u, nodes) in by_url.iter().filter(|(_, n)| n.len() > 1) {
            out.push(finding(
                "js-duplicate-url",
                Severity::Warning,
                url,
                format!("{u} is loaded {} times", nodes.len()),
                Some("Keep one <script> tag for it.".into()),
                occurrences(&dom, url, nodes),
                json!({ "engine": "static", "script": u, "count": nodes.len() }),
            ));
        }

        // The same library from different URLs.
        let mut by_lib: BTreeMap<&'static str, Vec<(&Script, Library)>> = BTreeMap::new();
        for s in &list {
            if let Some(l) = detect(&s.url) {
                by_lib.entry(l.id).or_default().push((s, l));
            }
        }
        {
            let mut state = self.state.lock().unwrap();
            state.pages += 1;
            for (id, items) in &by_lib {
                for (_, l) in items {
                    state
                        .versions
                        .entry(id)
                        .or_default()
                        .entry(l.version.clone().unwrap_or_else(|| "unversioned".into()))
                        .or_default()
                        .insert(url.to_string());
                }
            }
        }
        for (id, items) in &by_lib {
            let distinct: BTreeSet<&str> = items.iter().map(|(s, _)| s.url.as_str()).collect();
            if distinct.len() < 2 {
                continue;
            }
            let versions: BTreeSet<String> = items.iter().map(|(_, l)| label(l)).collect();
            let nodes: Vec<NodeId> = items.iter().map(|(s, _)| s.node).collect();
            out.push(finding(
                "js-duplicate-library",
                if *id == "jquery" { Severity::High } else { Severity::Warning },
                url,
                format!(
                    "{id} is loaded {} times ({})",
                    distinct.len(),
                    versions.iter().cloned().collect::<Vec<_>>().join(", ")
                ),
                Some(format!(
                    "Load one copy of {id}. Two copies make the second replace the global and drop plugins registered on the first."
                )),
                occurrences(&dom, url, &nodes),
                json!({
                    "engine": "static", "library": id,
                    "urls": distinct, "versions": versions,
                    "same_version": versions.len() == 1,
                }),
            ));
        }

        // Scripts without their feature on the page.
        let body = normalize(page.body);
        for rule in &self.rules {
            let hit: Vec<&Script> = list
                .iter()
                .filter(|s| {
                    s.url
                        .as_str()
                        .to_ascii_lowercase()
                        .contains(&rule.url.to_ascii_lowercase())
                })
                .collect();
            if hit.is_empty() {
                continue;
            }
            let used = rule.markers.iter().any(|m| body.contains(&normalize(m)));
            if !used {
                let nodes: Vec<NodeId> = hit.iter().map(|s| s.node).collect();
                out.push(finding(
                    "js-unused-script",
                    Severity::Low,
                    url,
                    format!("{} is loaded but none of its markers appear on the page", rule.id),
                    Some(format!("Remove the script from pages without {}.", rule.markers.join(" / "))),
                    occurrences(&dom, url, &nodes),
                    json!({ "engine": "static", "rule": rule.id, "markers": rule.markers, "script": hit[0].url.as_str() }),
                ));
            }
        }
        out
    }

    fn finish(&self) -> (Vec<Finding>, Option<Value>) {
        let state = std::mem::take(&mut *self.state.lock().unwrap());
        let mut findings = Vec::new();
        let mut libs = serde_json::Map::new();
        for (id, versions) in &state.versions {
            libs.insert(
                id.to_string(),
                json!(
                    versions
                        .iter()
                        .map(|(v, p)| (v.clone(), p.len()))
                        .collect::<BTreeMap<_, _>>()
                ),
            );
            if versions.len() < 2 {
                continue;
            }
            let (first_label, first_pages) = versions.iter().next().unwrap();
            let all_pages: BTreeSet<&String> = versions.values().flatten().collect();
            let first = first_pages.iter().next().cloned().unwrap_or_default();
            findings.push(finding(
                "js-version-drift",
                Severity::Warning,
                &first,
                format!(
                    "{id} appears in {} versions across the site: {}",
                    versions.len(),
                    versions
                        .iter()
                        .map(|(v, p)| format!("{v} ({} pages)", p.len()))
                        .collect::<Vec<_>>()
                        .join(", ")
                ),
                Some("Standardise the version in the shared template.".into()),
                all_pages
                    .iter()
                    .take(MAX_PAGES)
                    .map(|p| occurrence(p, "script", 0, String::new()))
                    .collect(),
                json!({ "engine": "static", "library": id, "first": first_label,
                        "versions": versions.iter().map(|(v, p)| (v.clone(), p.len())).collect::<BTreeMap<_, _>>() }),
            ));
        }
        (
            findings,
            Some(json!({ "pages": state.pages, "libraries": libs })),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditor_html::extract;

    fn lib(url: &str) -> Option<(String, Option<String>, Option<&'static str>)> {
        detect(&Url::parse(url).unwrap()).map(|l| (l.id.to_string(), l.version, l.variant))
    }

    #[test]
    fn libraries_and_versions_come_from_the_url() {
        assert_eq!(
            lib("https://d3e54v103j8qbb.cloudfront.net/js/jquery-3.5.1.min.dc5e7f18c8.js?site=5c4"),
            Some(("jquery".into(), Some("3.5.1".into()), None))
        );
        assert_eq!(
            lib("https://cdnjs.cloudflare.com/ajax/libs/jquery/3.5.1/jquery.slim.min.js"),
            Some(("jquery".into(), Some("3.5.1".into()), Some("slim")))
        );
        assert_eq!(
            lib("https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js"),
            Some(("lodash".into(), Some("4.17.21".into()), None))
        );
        assert_eq!(
            lib("https://x.example/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"),
            Some(("jquery".into(), Some("3.7.1".into()), None))
        );
        assert_eq!(lib("https://x.example/jquery.pjax.js"), None);
        assert_eq!(
            lib("https://x.example/jquery-migrate-3.4.0.min.js").map(|l| l.0),
            Some("jquery-migrate".into())
        );
        assert_eq!(lib("https://x.example/app.js"), None);
    }

    fn run(a: &ScriptsAnalyzer, page: &str, body: &str) -> Vec<Finding> {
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

    #[test]
    fn two_jquery_copies_are_reported_once_per_page() {
        let a = ScriptsAnalyzer::new(vec![]);
        let body = r#"<script src="https://cdn.x/js/jquery-3.5.1.min.abcdef12.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/jquery/3.5.1/jquery.slim.min.js"></script>"#;
        let f = run(&a, "https://s.example/", body);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "js-duplicate-library");
        assert_eq!(f[0].severity, Severity::High);
        assert_eq!(f[0].occurrences.len(), 2);
        assert_eq!(f[0].evidence["same_version"], false); // 3.5.1 vs 3.5.1-slim
    }

    #[test]
    fn the_same_url_twice_and_a_single_copy() {
        let a = ScriptsAnalyzer::new(vec![]);
        let f = run(
            &a,
            "https://s.example/",
            r#"<script src="/a.js"></script><script src="/a.js"></script><script src="/jquery-3.6.0.min.js"></script>"#,
        );
        assert_eq!(
            f.iter().map(|f| f.rule_id.as_str()).collect::<Vec<_>>(),
            vec!["js-duplicate-url"]
        );
        assert!(
            run(
                &a,
                "https://s.example/",
                r#"<script src="/jquery-3.6.0.min.js"></script>"#
            )
            .is_empty()
        );
    }

    #[test]
    fn scripts_without_their_markers_are_unused() {
        let a = ScriptsAnalyzer::new(vec![]);
        let tag = r#"<script src="https://cdn.debounce.io/x.js"></script>"#;
        let f = run(
            &a,
            "https://s.example/",
            &format!("{tag}<form><input type=\"text\"></form>"),
        );
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule_id, "js-unused-script");
        assert!(
            run(
                &a,
                "https://s.example/",
                &format!("{tag}<input type=\"email\">")
            )
            .is_empty()
        );
        assert!(
            run(
                &a,
                "https://s.example/",
                &format!("{tag}<input type=email>")
            )
            .is_empty()
        );
    }

    #[test]
    fn custom_rules_extend_and_replace() {
        let a = ScriptsAnalyzer::new(vec![MarkerRule {
            id: "chat".into(),
            url: "chat.example/w.js".into(),
            markers: vec!["data-chat".into()],
        }]);
        let tag = r#"<script src="https://chat.example/w.js"></script>"#;
        assert_eq!(run(&a, "https://s.example/", tag).len(), 1);
        assert!(
            run(
                &a,
                "https://s.example/",
                &format!("{tag}<div data-chat></div>")
            )
            .is_empty()
        );
    }

    #[test]
    fn version_drift_is_reported_across_pages_in_any_order() {
        let go = |order: [usize; 2]| {
            let a = ScriptsAnalyzer::new(vec![]);
            let pages = [
                (
                    "https://s.example/1",
                    r#"<script src="/jquery-3.5.1.min.js"></script>"#,
                ),
                (
                    "https://s.example/2",
                    r#"<script src="/jquery-3.7.1.min.js"></script>"#,
                ),
            ];
            for i in order {
                run(&a, pages[i].0, pages[i].1);
            }
            let (f, data) = a.finish();
            (
                f.iter()
                    .map(|f| (f.url.clone(), f.message.clone()))
                    .collect::<Vec<_>>(),
                data.unwrap().to_string(),
            )
        };
        let (f, d) = go([0, 1]);
        assert_eq!(f.len(), 1);
        assert!(f[0].1.contains("3.5.1 (1 pages), 3.7.1 (1 pages)"));
        assert_eq!((f, d), go([1, 0]));
    }
}
