//! Static accessibility rules over the parsed DOM: what can be judged without
//! a browser (names, labels, structure, ARIA vocabulary). Colour contrast,
//! focus order and computed roles need the browser: see `auditor dynamic`.

use std::collections::{BTreeMap, HashMap};

use auditor_html::dom::{Dom, NodeId};
use auditor_model::{Finding, Severity};
use serde_json::json;

use crate::{
    aria::{ATTRIBUTES, GENERIC_LINK_TEXTS, ID_REFERENCES, ROLES},
    common::{finding, occurrence},
};

const MAX_NODES: usize = 10;

/// (rule id, severity, WCAG success criterion, message, fix)
type Meta = (
    &'static str,
    Severity,
    &'static str,
    &'static str,
    &'static str,
);

pub const RULES: &[Meta] = &[
    (
        "a11y-static-lang",
        Severity::High,
        "3.1.1",
        "The <html> element has no valid lang attribute",
        "Add lang=\"es\" (or the page language) to <html>.",
    ),
    (
        "a11y-static-title",
        Severity::High,
        "2.4.2",
        "The page has no <title>",
        "Add a descriptive <title> in <head>.",
    ),
    (
        "a11y-static-img-alt",
        Severity::Error,
        "1.1.1",
        "Images without an alt attribute",
        "Add alt text, or alt=\"\" if the image is decorative.",
    ),
    (
        "a11y-static-img-alt-filename",
        Severity::Low,
        "1.1.1",
        "Alt text that looks like a file name",
        "Describe the image instead of repeating its file name.",
    ),
    (
        "a11y-static-link-name",
        Severity::High,
        "2.4.4",
        "Links without an accessible name",
        "Give the link text, aria-label or an image with alt text.",
    ),
    (
        "a11y-static-link-generic",
        Severity::Low,
        "2.4.4",
        "Links whose text does not say where they go",
        "Use text that makes sense out of context.",
    ),
    (
        "a11y-static-button-name",
        Severity::Error,
        "4.1.2",
        "Buttons without an accessible name",
        "Give the button text, aria-label or a value.",
    ),
    (
        "a11y-static-input-image-alt",
        Severity::Error,
        "1.1.1",
        "Image buttons without alt text",
        "Add alt to <input type=\"image\">.",
    ),
    (
        "a11y-static-form-label",
        Severity::Error,
        "1.3.1",
        "Form controls without a label",
        "Associate a <label for>, wrap the control in a <label>, or use aria-label.",
    ),
    (
        "a11y-static-heading-order",
        Severity::Warning,
        "1.3.1",
        "Heading levels skip a level",
        "Use consecutive heading levels.",
    ),
    (
        "a11y-static-heading-empty",
        Severity::Low,
        "2.4.6",
        "Headings without content",
        "Remove the empty heading or give it text.",
    ),
    (
        "a11y-static-main-landmark",
        Severity::Warning,
        "1.3.1",
        "The page has no main landmark",
        "Wrap the main content in <main>.",
    ),
    (
        "a11y-static-main-multiple",
        Severity::Warning,
        "1.3.1",
        "The page has more than one main landmark",
        "Keep a single visible <main>.",
    ),
    (
        "a11y-static-iframe-title",
        Severity::High,
        "4.1.2",
        "Frames without a title",
        "Add a title attribute describing the frame.",
    ),
    (
        "a11y-static-aria-role",
        Severity::Error,
        "4.1.2",
        "Invalid ARIA roles",
        "Use a role defined by ARIA 1.2.",
    ),
    (
        "a11y-static-aria-attribute",
        Severity::Error,
        "4.1.2",
        "Unknown aria-* attributes",
        "Use an attribute defined by ARIA 1.2.",
    ),
    (
        "a11y-static-aria-reference",
        Severity::Error,
        "1.3.1",
        "ARIA references to ids that do not exist",
        "Point aria-labelledby, aria-describedby and similar to existing ids.",
    ),
    (
        "a11y-static-aria-hidden-focusable",
        Severity::High,
        "4.1.2",
        "Focusable elements hidden from assistive technology",
        "Remove aria-hidden, or make the element unfocusable (tabindex=\"-1\", disabled).",
    ),
    (
        "a11y-static-duplicate-id",
        Severity::Warning,
        "4.1.1",
        "Duplicate ids that are referenced by labels or ARIA",
        "Make every referenced id unique.",
    ),
    (
        "a11y-static-tabindex",
        Severity::High,
        "2.4.3",
        "Positive tabindex values",
        "Use tabindex=\"0\" or \"-1\" and rely on document order.",
    ),
    (
        "a11y-static-viewport-zoom",
        Severity::High,
        "1.4.4",
        "The viewport prevents zooming",
        "Remove user-scalable=no and a maximum-scale below 2.",
    ),
    (
        "a11y-static-video-captions",
        Severity::High,
        "1.2.2",
        "Videos without a captions track",
        "Add <track kind=\"captions\"> (or subtitles).",
    ),
    (
        "a11y-static-meta-refresh",
        Severity::High,
        "2.2.1",
        "The page refreshes or redirects after a delay",
        "Use a server redirect, or let the user control the refresh.",
    ),
    (
        "a11y-static-motion",
        Severity::High,
        "2.2.2",
        "Obsolete moving or blinking elements",
        "Replace <marquee> and <blink> with content the user can pause.",
    ),
    (
        "a11y-static-svg-name",
        Severity::High,
        "1.1.1",
        "SVG images without a name",
        "Add <title> or aria-label to svg[role=\"img\"].",
    ),
];

fn meta(id: &str) -> &'static Meta {
    RULES
        .iter()
        .find(|m| m.0 == id)
        .expect("rule is listed in RULES")
}

struct Ctx<'a> {
    dom: &'a Dom,
    ids: HashMap<&'a str, Vec<NodeId>>,
    labels_for: HashMap<&'a str, NodeId>,
}

impl<'a> Ctx<'a> {
    fn new(dom: &'a Dom) -> Self {
        let mut ids: HashMap<&str, Vec<NodeId>> = HashMap::new();
        let mut labels_for = HashMap::new();
        for e in dom.elements() {
            if let Some(id) = dom.attr(e, "id").filter(|i| !i.is_empty()) {
                ids.entry(id).or_default().push(e);
            }
            if dom.tag(e) == "label"
                && let Some(f) = dom.attr(e, "for")
            {
                labels_for.entry(f).or_insert(e);
            }
        }
        Ctx {
            dom,
            ids,
            labels_for,
        }
    }

    fn hidden(&self, e: NodeId) -> bool {
        let d = self.dom;
        let own = |n: NodeId| {
            d.has_attr(n, "hidden")
                || d.attr(n, "aria-hidden") == Some("true")
                || d.attr(n, "style").is_some_and(|s| {
                    let s: String = s
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect::<String>()
                        .to_ascii_lowercase();
                    s.contains("display:none") || s.contains("visibility:hidden")
                })
                || (d.tag(n) == "input"
                    && d.attr(n, "type")
                        .is_some_and(|t| t.eq_ignore_ascii_case("hidden")))
        };
        own(e) || d.ancestors(e).any(own)
    }

    /// aria-label, aria-labelledby, content (including image alt text), title.
    fn name(&self, e: NodeId) -> String {
        let d = self.dom;
        let trimmed = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
        if let Some(l) = d
            .attr(e, "aria-label")
            .map(trimmed)
            .filter(|l| !l.is_empty())
        {
            return l;
        }
        if let Some(refs) = d.attr(e, "aria-labelledby") {
            let text: Vec<String> = refs
                .split_whitespace()
                .filter_map(|id| self.ids.get(id).and_then(|v| v.first()))
                .map(|&n| trimmed(&self.content_name(n)))
                .collect();
            let joined = text.join(" ");
            if !joined.is_empty() {
                return joined;
            }
        }
        let own = trimmed(&self.content_name(e));
        if !own.is_empty() {
            return own;
        }
        d.attr(e, "title").map(trimmed).unwrap_or_default()
    }

    fn content_name(&self, e: NodeId) -> String {
        let d = self.dom;
        let mut out = d.text(e);
        for n in d.descendants(e) {
            match d.tag(n) {
                "img" | "area" => {
                    if let Some(alt) = d.attr(n, "alt") {
                        out.push(' ');
                        out.push_str(alt);
                    }
                }
                "svg" => {
                    for t in d
                        .descendants(n)
                        .into_iter()
                        .filter(|&t| d.tag(t) == "title")
                    {
                        out.push(' ');
                        out.push_str(&d.text(t));
                    }
                    if let Some(l) = d.attr(n, "aria-label") {
                        out.push(' ');
                        out.push_str(l);
                    }
                }
                _ => {
                    if let Some(l) = d.attr(n, "aria-label") {
                        out.push(' ');
                        out.push_str(l);
                    }
                }
            }
        }
        out
    }

    fn has_label(&self, e: NodeId) -> bool {
        let d = self.dom;
        if d.attr(e, "aria-label")
            .is_some_and(|l| !l.trim().is_empty())
            || d.attr(e, "aria-labelledby")
                .is_some_and(|l| l.split_whitespace().any(|id| self.ids.contains_key(id)))
            || d.attr(e, "title").is_some_and(|l| !l.trim().is_empty())
            // axe accepts a non-empty placeholder as a name; the two engines must agree.
            || d.attr(e, "placeholder").is_some_and(|l| !l.trim().is_empty())
        {
            return true;
        }
        if let Some(id) = d.attr(e, "id")
            && self
                .labels_for
                .get(id)
                .is_some_and(|&l| !self.name(l).is_empty())
        {
            return true;
        }
        d.ancestors(e)
            .any(|a| d.tag(a) == "label" && !self.name(a).is_empty())
    }
}

fn is_focusable(dom: &Dom, e: NodeId) -> bool {
    if dom.has_attr(e, "disabled") {
        return false;
    }
    let tabindex = dom
        .attr(e, "tabindex")
        .and_then(|t| t.trim().parse::<i32>().ok());
    if tabindex.is_some_and(|t| t < 0) {
        return false;
    }
    match dom.tag(e) {
        "a" | "area" => dom.has_attr(e, "href") || tabindex.is_some(),
        "button" | "select" | "textarea" => true,
        "input" => !dom
            .attr(e, "type")
            .is_some_and(|t| t.eq_ignore_ascii_case("hidden")),
        _ => tabindex.is_some(),
    }
}

fn valid_lang(lang: &str) -> bool {
    let l = lang.trim();
    if l.is_empty() {
        return false;
    }
    let mut parts = l.split('-');
    let primary = parts.next().unwrap_or("");
    let primary_ok = (primary.len() == 2 || primary.len() == 3)
        && primary.chars().all(|c| c.is_ascii_alphabetic())
        || primary.eq_ignore_ascii_case("x")
        || primary.eq_ignore_ascii_case("i");
    primary_ok
        && parts.all(|p| (1..=8).contains(&p.len()) && p.chars().all(|c| c.is_ascii_alphanumeric()))
}

fn looks_like_filename(alt: &str) -> bool {
    let a = alt.trim().to_ascii_lowercase();
    let has_ext = [
        ".jpg", ".jpeg", ".png", ".gif", ".webp", ".svg", ".avif", ".bmp",
    ]
    .iter()
    .any(|e| a.ends_with(e));
    let camera = a.starts_with("img_")
        || a.starts_with("img-")
        || a.starts_with("dsc")
        || a.starts_with("screenshot");
    (has_ext && !a.contains(' '))
        || (camera && a.chars().any(|c| c.is_ascii_digit()) && !a.contains(' '))
}

fn heading_level(dom: &Dom, e: NodeId) -> Option<u32> {
    match dom.tag(e) {
        t @ ("h1" | "h2" | "h3" | "h4" | "h5" | "h6") => t[1..].parse().ok(),
        _ if dom.attr(e, "role") == Some("heading") => Some(
            dom.attr(e, "aria-level")
                .and_then(|l| l.trim().parse().ok())
                .unwrap_or(2),
        ),
        _ => None,
    }
}

fn viewport_blocks_zoom(content: &str) -> bool {
    content.split([',', ';']).any(|part| {
        let Some((k, v)) = part.split_once('=') else {
            return false;
        };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().to_ascii_lowercase());
        match k.as_str() {
            "user-scalable" => v == "no" || v == "0",
            "maximum-scale" => v.parse::<f64>().is_ok_and(|m| m < 2.0),
            _ => false,
        }
    })
}

/// Hits per rule id: the nodes that broke it.
fn collect(ctx: &Ctx<'_>) -> BTreeMap<&'static str, Vec<NodeId>> {
    let d = ctx.dom;
    let mut hits: BTreeMap<&'static str, Vec<NodeId>> = BTreeMap::new();
    let mut add = |rule: &'static str, n: NodeId| hits.entry(rule).or_default().push(n);

    let html = d.find_all("html").next();
    if let Some(html) = html {
        if !d.attr(html, "lang").is_some_and(valid_lang) {
            add("a11y-static-lang", html);
        }
        let has_title = d.find_all("title").any(|t| !d.text(t).trim().is_empty());
        if !has_title {
            add("a11y-static-title", html);
        }
    }
    let mains: Vec<NodeId> = d
        .elements()
        .filter(|&e| (d.tag(e) == "main" || d.attr(e, "role") == Some("main")) && !ctx.hidden(e))
        .collect();
    if let (Some(html), true) = (html, mains.is_empty()) {
        add("a11y-static-main-landmark", html);
    }
    if mains.len() > 1 {
        for &m in &mains[1..] {
            add("a11y-static-main-multiple", m);
        }
    }

    let mut previous_level: Option<u32> = None;
    for e in d.elements() {
        let tag = d.tag(e);
        let role = d.attr(e, "role").map(str::trim);
        let hidden = ctx.hidden(e);

        if tag == "img"
            && !hidden
            && !d.has_attr(e, "alt")
            && !matches!(role, Some("presentation" | "none"))
        {
            add("a11y-static-img-alt", e);
        }
        if tag == "img" && !hidden && d.attr(e, "alt").is_some_and(looks_like_filename) {
            add("a11y-static-img-alt-filename", e);
        }
        if tag == "a" && d.has_attr(e, "href") && !hidden {
            let name = ctx.name(e);
            if name.is_empty() {
                add("a11y-static-link-name", e);
            } else if GENERIC_LINK_TEXTS.contains(
                &name
                    .to_lowercase()
                    .trim_end_matches(['.', '»', '›', '>', ':'])
                    .trim(),
            ) {
                add("a11y-static-link-generic", e);
            }
        }
        if !hidden {
            let input_type = d.attr(e, "type").unwrap_or("text").to_ascii_lowercase();
            match tag {
                "button" => {
                    if ctx.name(e).is_empty() {
                        add("a11y-static-button-name", e);
                    }
                }
                "input" if matches!(input_type.as_str(), "button" | "submit" | "reset") => {
                    if d.attr(e, "value").is_none_or(|v| v.trim().is_empty())
                        && ctx.name(e).is_empty()
                        && input_type == "button"
                    {
                        add("a11y-static-button-name", e);
                    }
                }
                "input" if input_type == "image" => {
                    if d.attr(e, "alt").is_none_or(|a| a.trim().is_empty())
                        && ctx.name(e).is_empty()
                    {
                        add("a11y-static-input-image-alt", e);
                    }
                }
                "input"
                    if !matches!(
                        input_type.as_str(),
                        "hidden" | "submit" | "reset" | "button" | "image"
                    ) =>
                {
                    if !ctx.has_label(e) {
                        add("a11y-static-form-label", e);
                    }
                }
                "select" | "textarea" => {
                    if !ctx.has_label(e) {
                        add("a11y-static-form-label", e);
                    }
                }
                "iframe" => {
                    if d.attr(e, "title").is_none_or(|t| t.trim().is_empty())
                        && ctx.name(e).is_empty()
                    {
                        add("a11y-static-iframe-title", e);
                    }
                }
                "video" => {
                    let captions = d.descendants(e).into_iter().any(|t| {
                        d.tag(t) == "track"
                            && matches!(d.attr(t, "kind"), Some("captions" | "subtitles"))
                    });
                    if !captions {
                        add("a11y-static-video-captions", e);
                    }
                }
                "marquee" | "blink" => add("a11y-static-motion", e),
                "svg" if role == Some("img") && ctx.name(e).is_empty() => {
                    add("a11y-static-svg-name", e)
                }
                _ => {}
            }
            if let Some(level) = heading_level(d, e) {
                if ctx.name(e).is_empty() {
                    add("a11y-static-heading-empty", e);
                }
                if previous_level.is_some_and(|p| level > p + 1) {
                    add("a11y-static-heading-order", e);
                }
                previous_level = Some(level);
            }
        }
        if let Some(r) = role {
            // The first valid token of the list is the role; any unknown token is reported.
            if r.split_whitespace()
                .any(|t| !ROLES.contains(&t.to_ascii_lowercase().as_str()))
            {
                add("a11y-static-aria-role", e);
            }
        }
        for (name, value) in d.attrs(e) {
            if let Some(attr) = name.strip_prefix("aria-").map(|_| name.as_str())
                && !ATTRIBUTES.contains(&attr)
            {
                add("a11y-static-aria-attribute", e);
                break;
            }
            if ID_REFERENCES.contains(&name.as_str()) {
                let missing = value.split_whitespace().any(|id| !ctx.ids.contains_key(id));
                if missing {
                    add("a11y-static-aria-reference", e);
                }
            }
        }
        if d.attr(e, "aria-hidden") == Some("true") && is_focusable(d, e) {
            add("a11y-static-aria-hidden-focusable", e);
        }
        if d.attr(e, "tabindex")
            .and_then(|t| t.trim().parse::<i32>().ok())
            .is_some_and(|t| t > 0)
        {
            add("a11y-static-tabindex", e);
        }
        if tag == "meta" {
            let http_equiv = d.attr(e, "http-equiv").unwrap_or("").to_ascii_lowercase();
            let content = d.attr(e, "content").unwrap_or("");
            if d.attr(e, "name")
                .is_some_and(|n| n.eq_ignore_ascii_case("viewport"))
                && viewport_blocks_zoom(content)
            {
                add("a11y-static-viewport-zoom", e);
            }
            if http_equiv == "refresh" {
                let delay: f64 = content
                    .split([';', ','])
                    .next()
                    .and_then(|n| n.trim().parse().ok())
                    .unwrap_or(0.0);
                if delay > 0.0 {
                    add("a11y-static-meta-refresh", e);
                }
            }
        }
    }
    // Duplicate ids matter when something points at them.
    let referenced: std::collections::HashSet<&str> = d
        .elements()
        .flat_map(|e| {
            let mut refs: Vec<&str> = Vec::new();
            if d.tag(e) == "label" {
                refs.extend(d.attr(e, "for"));
            }
            for attr in ID_REFERENCES {
                refs.extend(d.attr(e, attr).into_iter().flat_map(str::split_whitespace));
            }
            refs
        })
        .collect();
    for (id, nodes) in &ctx.ids {
        if nodes.len() > 1 && referenced.contains(id) {
            for &n in &nodes[1..] {
                add("a11y-static-duplicate-id", n);
            }
        }
    }
    hits
}

/// Findings of one page: one per rule that fired, with up to ten nodes each.
pub fn check(dom: &Dom, url: &str) -> Vec<Finding> {
    let ctx = Ctx::new(dom);
    let mut out: Vec<Finding> = collect(&ctx)
        .into_iter()
        .map(|(rule, nodes)| {
            let (id, severity, wcag, message, fix) = *meta(rule);
            let count = nodes.len();
            finding(
                id,
                severity,
                url,
                if count == 1 {
                    message.to_string()
                } else {
                    format!("{message} ({count})")
                },
                Some(fix.to_string()),
                nodes
                    .iter()
                    .take(MAX_NODES)
                    .map(|&n| occurrence(url, &dom.selector(n), dom.line(n), dom.snippet(n)))
                    .collect(),
                json!({ "engine": "static", "wcag": wcag, "count": count }),
            )
        })
        .collect();
    out.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditor_html::dom::parse;

    fn rules(html: &str) -> Vec<String> {
        check(&parse(html), "https://a.example/")
            .into_iter()
            .map(|f| f.rule_id)
            .collect()
    }

    fn page(body: &str) -> String {
        format!(
            "<!doctype html><html lang=\"es\"><head><title>T</title></head><body><main>{body}</main></body></html>"
        )
    }

    fn fires(rule: &str, bad: &str, good: &str) {
        let (b, g) = (rules(&page(bad)), rules(&page(good)));
        assert!(
            b.iter().any(|r| r == rule),
            "{rule} should fire for {bad}: {b:?}"
        );
        assert!(
            !g.iter().any(|r| r == rule),
            "{rule} should not fire for {good}: {g:?}"
        );
    }

    #[test]
    fn a_clean_page_has_no_findings() {
        let html = page(
            "<h1>Hola</h1><p>Texto</p><a href=\"/x\">Declaración de renta</a><img src=a.png alt=\"Logo\"><label for=q>Buscar</label><input id=q>",
        );
        assert_eq!(rules(&html), Vec::<String>::new());
    }

    #[test]
    fn document_rules() {
        let doc = |head: &str, attrs: &str| {
            format!(
                "<!doctype html><html{attrs}><head>{head}</head><body><main>x</main></body></html>"
            )
        };
        assert!(rules(&doc("<title>T</title>", "")).contains(&"a11y-static-lang".to_string()));
        assert!(
            rules(&doc("<title>T</title>", " lang=\"\"")).contains(&"a11y-static-lang".to_string())
        );
        assert!(
            rules(&doc("<title>T</title>", " lang=\"not a code\""))
                .contains(&"a11y-static-lang".to_string())
        );
        assert!(
            !rules(&doc("<title>T</title>", " lang=\"es-CO\""))
                .contains(&"a11y-static-lang".to_string())
        );
        assert!(rules(&doc("", " lang=es")).contains(&"a11y-static-title".to_string()));
        assert!(
            rules(&doc("<title> </title>", " lang=es")).contains(&"a11y-static-title".to_string())
        );
        let no_main = "<!doctype html><html lang=es><head><title>T</title></head><body><p>x</p></body></html>";
        assert!(rules(no_main).contains(&"a11y-static-main-landmark".to_string()));
        let two = "<!doctype html><html lang=es><head><title>T</title></head><body><main>a</main><div role=main>b</div></body></html>";
        assert!(rules(two).contains(&"a11y-static-main-multiple".to_string()));
    }

    #[test]
    fn images_and_links() {
        fires(
            "a11y-static-img-alt",
            "<img src=a.png>",
            "<img src=a.png alt=\"\">",
        );
        fires(
            "a11y-static-img-alt-filename",
            "<img src=a.png alt=\"IMG_2034.jpg\">",
            "<img src=a.png alt=\"Dos personas firmando\">",
        );
        fires(
            "a11y-static-link-name",
            "<a href=/x></a>",
            "<a href=/x><img src=a.png alt=\"Inicio\"></a>",
        );
        fires(
            "a11y-static-link-name",
            "<a href=/x><span> </span></a>",
            "<a href=/x aria-label=\"Inicio\"></a>",
        );
        fires(
            "a11y-static-link-generic",
            "<a href=/x>Leer más</a>",
            "<a href=/x>Leer el estatuto tributario</a>",
        );
        fires(
            "a11y-static-link-generic",
            "<a href=/x>click here.</a>",
            "<a href=/x>Descargar la guía</a>",
        );
        // Hidden content is not judged; a link without href is not a link.
        assert!(
            !rules(&page(
                "<a href=/x aria-hidden=true></a><a name=top></a><img src=a.png hidden>"
            ))
            .contains(&"a11y-static-link-name".to_string())
        );
        assert!(
            !rules(&page("<img src=a.png role=presentation>"))
                .contains(&"a11y-static-img-alt".to_string())
        );
    }

    #[test]
    fn controls_and_labels() {
        fires(
            "a11y-static-button-name",
            "<button></button>",
            "<button>Enviar</button>",
        );
        fires(
            "a11y-static-button-name",
            "<button><svg></svg></button>",
            "<button aria-label=Cerrar><svg></svg></button>",
        );
        fires(
            "a11y-static-form-label",
            "<input type=text name=q>",
            "<label for=q>Buscar</label><input id=q>",
        );
        fires(
            "a11y-static-form-label",
            "<select><option>a</option></select>",
            "<label>País <select><option>a</option></select></label>",
        );
        fires(
            "a11y-static-form-label",
            "<textarea></textarea>",
            "<textarea aria-label=Comentario></textarea>",
        );
        fires(
            "a11y-static-form-label",
            "<input id=e><label for=e></label>",
            "<input type=hidden name=csrf>",
        );
        fires(
            "a11y-static-input-image-alt",
            "<input type=image src=go.png>",
            "<input type=image src=go.png alt=Buscar>",
        );
        fires(
            "a11y-static-iframe-title",
            "<iframe src=/f></iframe>",
            "<iframe src=/f title=\"Video\"></iframe>",
        );
        assert!(
            !rules(&page("<input type=submit><input type=hidden>"))
                .contains(&"a11y-static-form-label".to_string())
        );
    }

    #[test]
    fn headings() {
        fires(
            "a11y-static-heading-order",
            "<h1>a</h1><h3>b</h3>",
            "<h1>a</h1><h2>b</h2><h3>c</h3><h2>d</h2>",
        );
        fires("a11y-static-heading-empty", "<h2></h2>", "<h2>Título</h2>");
        fires(
            "a11y-static-heading-empty",
            "<h2><span></span></h2>",
            "<h2><img src=a.png alt=Logo></h2>",
        );
    }

    #[test]
    fn aria_rules() {
        fires(
            "a11y-static-aria-role",
            "<div role=\"buton\"></div>",
            "<div role=\"button\"></div>",
        );
        fires(
            "a11y-static-aria-attribute",
            "<div aria-labeled=x></div>",
            "<div aria-label=x></div>",
        );
        fires(
            "a11y-static-aria-reference",
            "<div aria-labelledby=missing></div>",
            "<h2 id=t>T</h2><div aria-labelledby=t></div>",
        );
        fires(
            "a11y-static-aria-hidden-focusable",
            "<a href=/x aria-hidden=true>x</a>",
            "<a href=/x aria-hidden=true tabindex=-1>x</a>",
        );
        fires(
            "a11y-static-aria-hidden-focusable",
            "<button aria-hidden=true>x</button>",
            "<div aria-hidden=true>decor</div>",
        );
        fires(
            "a11y-static-tabindex",
            "<div tabindex=3></div>",
            "<div tabindex=0></div><div tabindex=-1></div>",
        );
        fires(
            "a11y-static-duplicate-id",
            "<label for=a>x</label><input id=a><input id=a>",
            "<input id=a><input id=b><p id=c></p><p id=c></p>",
        );
    }

    #[test]
    fn media_and_document_behaviour() {
        fires(
            "a11y-static-video-captions",
            "<video src=v.mp4></video>",
            "<video src=v.mp4><track kind=captions src=c.vtt></video>",
        );
        fires("a11y-static-motion", "<marquee>x</marquee>", "<p>x</p>");
        fires(
            "a11y-static-svg-name",
            "<svg role=img></svg>",
            "<svg role=img><title>Gráfico</title></svg>",
        );
        let head = |h: &str| {
            format!(
                "<!doctype html><html lang=es><head><title>T</title>{h}</head><body><main>x</main></body></html>"
            )
        };
        assert!(
            rules(&head(
                "<meta name=viewport content=\"width=device-width, user-scalable=no\">"
            ))
            .contains(&"a11y-static-viewport-zoom".to_string())
        );
        assert!(
            rules(&head(
                "<meta name=viewport content=\"width=device-width, maximum-scale=1\">"
            ))
            .contains(&"a11y-static-viewport-zoom".to_string())
        );
        assert!(
            !rules(&head(
                "<meta name=viewport content=\"width=device-width, initial-scale=1\">"
            ))
            .contains(&"a11y-static-viewport-zoom".to_string())
        );
        assert!(
            rules(&head("<meta http-equiv=refresh content=\"5; url=/x\">"))
                .contains(&"a11y-static-meta-refresh".to_string())
        );
        assert!(
            !rules(&head("<meta http-equiv=refresh content=\"0; url=/x\">"))
                .contains(&"a11y-static-meta-refresh".to_string())
        );
    }

    #[test]
    fn findings_carry_evidence() {
        let f = check(
            &parse(&page("<img src=a.png>\n<img src=b.png>")),
            "https://a.example/p",
        );
        let f = f
            .iter()
            .find(|f| f.rule_id == "a11y-static-img-alt")
            .unwrap();
        assert_eq!(f.severity, Severity::Error);
        assert_eq!(f.occurrences.len(), 2);
        assert_eq!(f.occurrences[0].line, Some(1));
        assert_eq!(f.occurrences[1].line, Some(2));
        assert!(
            f.occurrences[0]
                .text
                .as_deref()
                .unwrap()
                .starts_with("<img src=\"a.png\"")
        );
        assert_eq!(f.evidence["wcag"], "1.1.1");
        assert_eq!(f.evidence["count"], 2);
    }

    #[test]
    fn the_rule_table_is_consistent() {
        let mut ids: Vec<_> = RULES.iter().map(|m| m.0).collect();
        ids.sort_unstable();
        let n = ids.len();
        ids.dedup();
        assert_eq!(n, ids.len());
        for m in RULES {
            assert!(
                auditor_model::rules::get(m.0).is_some(),
                "{} is not documented",
                m.0
            );
        }
    }
}
