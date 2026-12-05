//! Extraction of URL references from HTML, with line, zone, section and link text.

pub mod dom;

use std::{cell::RefCell, collections::BTreeSet};

use auditor_model::Zone;
use html5ever::tendril::{ByteTendril, ReadExt};
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    BufferQueue, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use url::Url;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefKind {
    Anchor,
    Stylesheet,
    Script,
    Image,
    Media,
    Frame,
    Form,
    Canonical,
    Alternate,
    Meta,
    Other,
}

impl RefKind {
    /// Active content: blocked by browsers when loaded over `http` from an
    /// `https` page (mixed content).
    pub fn is_active(self) -> bool {
        matches!(
            self,
            RefKind::Script | RefKind::Stylesheet | RefKind::Frame | RefKind::Form
        )
    }
}

#[derive(Debug, Clone)]
pub struct Reference {
    /// Value exactly as written in the document.
    pub raw: String,
    pub element: String,
    pub attribute: String,
    pub kind: RefKind,
    pub line: u64,
    pub zone: Zone,
    pub section: Option<String>,
    pub text: Option<String>,
}

#[derive(Debug, Default)]
pub struct Extraction {
    /// First `<base href>`, if any.
    pub base: Option<String>,
    pub refs: Vec<Reference>,
    /// `tag@depth` of the first levels of the document: its template skeleton.
    pub skeleton: BTreeSet<String>,
}

impl Extraction {
    /// Stable across pages that share a template: the skeleton plus the
    /// script and stylesheet URLs without their query strings.
    pub fn fingerprint(&self) -> u64 {
        let mut parts: Vec<String> = self.skeleton.iter().cloned().collect();
        let mut assets: Vec<String> = self
            .refs
            .iter()
            .filter(|r| matches!(r.kind, RefKind::Script | RefKind::Stylesheet))
            .map(|r| {
                r.raw
                    .split(['?', '#'])
                    .next()
                    .unwrap_or_default()
                    .to_string()
            })
            .collect();
        assets.sort();
        assets.dedup();
        parts.extend(assets);
        let mut h: u64 = 0xcbf29ce484222325;
        for byte in parts.join("\n").bytes() {
            h ^= u64::from(byte);
            h = h.wrapping_mul(0x100000001b3);
        }
        h
    }
}

/// Result of resolving a raw reference against a page.
#[derive(Debug, PartialEq, Eq)]
pub enum Resolved {
    /// `http`/`https` URL to verify.
    Url(Url),
    /// Scheme that is not verified but flagged (`ftp`, `file`, `data`, `javascript`).
    Unsupported(String),
    /// Same-page fragment, empty value, `mailto:`, `tel:`, unparsable.
    Ignored,
}

/// Resolves `raw` against the page URL and the document `<base href>`.
pub fn resolve(page: &Url, base: Option<&str>, raw: &str) -> Resolved {
    let raw = raw.trim();
    if raw.is_empty() || raw.starts_with('#') {
        return Resolved::Ignored;
    }
    let base_url = base
        .and_then(|b| page.join(b.trim()).ok())
        .unwrap_or_else(|| page.clone());
    let Ok(url) = base_url.join(raw) else {
        return Resolved::Ignored;
    };
    match url.scheme() {
        "http" | "https" => Resolved::Url(url),
        "ftp" | "file" | "data" | "javascript" => Resolved::Unsupported(url.scheme().to_string()),
        _ => Resolved::Ignored,
    }
}

/// Splits a `srcset` value into its URLs.
fn srcset_urls(value: &str) -> Vec<String> {
    value
        .split(',')
        .filter_map(|candidate| candidate.split_whitespace().next())
        .filter(|u| !u.starts_with("data:"))
        .map(str::to_string)
        .collect()
}

/// URLs inside CSS `url(...)` tokens.
fn css_urls(css: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = css;
    while let Some(i) = rest.find("url(") {
        rest = &rest[i + 4..];
        let Some(end) = rest.find(')') else { break };
        let value = rest[..end].trim().trim_matches(|c| c == '"' || c == '\'');
        if !value.is_empty() && !value.starts_with("data:") {
            out.push(value.to_string());
        }
        rest = &rest[end + 1..];
    }
    out
}

/// `content` of `<meta http-equiv="refresh">`: `0; url=...`.
fn meta_refresh_url(content: &str) -> Option<String> {
    let lower = content.to_ascii_lowercase();
    let i = lower.find("url=")?;
    let value = content[i + 4..]
        .trim()
        .trim_matches(|c| c == '"' || c == '\'');
    (!value.is_empty()).then(|| value.to_string())
}

const OG_URL_PROPERTIES: &[&str] = &[
    "og:url",
    "og:image",
    "og:image:url",
    "og:image:secure_url",
    "og:video",
    "og:video:url",
    "og:video:secure_url",
    "og:audio",
    "og:audio:url",
    "og:audio:secure_url",
];

#[derive(Default)]
struct State {
    base: Option<String>,
    refs: Vec<Reference>,
    nav: u32,
    header: u32,
    footer: u32,
    aside: u32,
    section: Option<String>,
    heading_text: Option<String>,
    /// Index into `refs` of the anchor currently collecting its text.
    open_anchor: Option<usize>,
    in_style: bool,
    style_line: u64,
    style_text: String,
    depth: u32,
    skeleton: BTreeSet<String>,
}

const SKELETON_DEPTH: u32 = 4;

fn is_void(name: &str) -> bool {
    matches!(
        name,
        "area"
            | "base"
            | "br"
            | "col"
            | "embed"
            | "hr"
            | "img"
            | "input"
            | "link"
            | "meta"
            | "param"
            | "source"
            | "track"
            | "wbr"
    )
}

impl State {
    fn enter(&mut self, name: &str, void: bool) {
        if self.depth <= SKELETON_DEPTH {
            self.skeleton.insert(format!("{name}@{}", self.depth));
        }
        if !void {
            self.depth += 1;
        }
    }

    fn zone(&self) -> Zone {
        if self.nav > 0 {
            Zone::Menu
        } else if self.footer > 0 {
            Zone::Footer
        } else if self.header > 0 {
            Zone::Header
        } else if self.aside > 0 {
            Zone::Aside
        } else {
            Zone::Body
        }
    }

    fn push(
        &mut self,
        raw: String,
        element: &str,
        attribute: &str,
        kind: RefKind,
        line: u64,
    ) -> usize {
        let zone = self.zone();
        self.refs.push(Reference {
            raw,
            element: element.to_string(),
            attribute: attribute.to_string(),
            kind,
            line,
            zone,
            section: self.section.clone(),
            text: None,
        });
        self.refs.len() - 1
    }
}

struct Sink {
    state: RefCell<State>,
}

fn attr<'a>(attrs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    attrs
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

fn is_heading(name: &str) -> bool {
    matches!(name, "h1" | "h2" | "h3" | "h4" | "h5" | "h6")
}

impl TokenSink for Sink {
    type Handle = ();

    fn process_token(&self, token: Token, line: u64) -> TokenSinkResult<()> {
        let mut st = self.state.borrow_mut();
        match token {
            Token::CharacterTokens(text) => {
                if st.in_style {
                    st.style_text.push_str(&text);
                }
                if let Some(h) = st.heading_text.as_mut() {
                    h.push_str(&text);
                }
                if let Some(i) = st.open_anchor {
                    let t = st.refs[i].text.get_or_insert_with(String::new);
                    if t.len() < 400 {
                        t.push_str(&text);
                    }
                }
            }
            Token::TagToken(tag) => {
                let name: &str = &tag.name;
                match tag.kind {
                    TagKind::StartTag => {
                        let attrs: Vec<(String, String)> = tag
                            .attrs
                            .iter()
                            .map(|a| (a.name.local.to_string(), a.value.to_string()))
                            .collect();
                        st.enter(name, is_void(name) || tag.self_closing);
                        let result = start_tag(&mut st, name, &attrs, line);
                        if !tag.self_closing {
                            return result;
                        }
                    }
                    TagKind::EndTag => end_tag(&mut st, name, line),
                }
            }
            _ => {}
        }
        TokenSinkResult::Continue
    }
}

fn start_tag(
    st: &mut State,
    name: &str,
    attrs: &[(String, String)],
    line: u64,
) -> TokenSinkResult<()> {
    match name {
        "nav" => st.nav += 1,
        "header" => st.header += 1,
        "footer" => st.footer += 1,
        "aside" => st.aside += 1,
        n if is_heading(n) => st.heading_text = Some(String::new()),
        _ => {}
    }
    if let Some(style) = attr(attrs, "style") {
        for u in css_urls(style) {
            st.push(u, name, "style", RefKind::Image, line);
        }
    }
    match name {
        "base" => {
            if st.base.is_none() {
                st.base = attr(attrs, "href").map(str::to_string);
            }
        }
        "a" | "area" => {
            if let Some(href) = attr(attrs, "href") {
                let i = st.push(href.to_string(), name, "href", RefKind::Anchor, line);
                if name == "a" {
                    st.open_anchor = Some(i);
                }
            }
        }
        "link" => {
            if let Some(href) = attr(attrs, "href") {
                let rel = attr(attrs, "rel").unwrap_or("").to_ascii_lowercase();
                let rels: Vec<&str> = rel.split_whitespace().collect();
                // Resource hints name an origin to warm up, not a resource to fetch.
                if rels
                    .iter()
                    .any(|r| matches!(*r, "preconnect" | "dns-prefetch"))
                {
                    return TokenSinkResult::Continue;
                }
                let kind = if rels.contains(&"canonical") {
                    RefKind::Canonical
                } else if rels.contains(&"alternate") && attr(attrs, "hreflang").is_some() {
                    RefKind::Alternate
                } else if rels.contains(&"stylesheet") {
                    RefKind::Stylesheet
                } else {
                    RefKind::Other
                };
                st.push(href.to_string(), name, "href", kind, line);
            }
        }
        "script" => {
            if let Some(src) = attr(attrs, "src") {
                st.push(src.to_string(), name, "src", RefKind::Script, line);
            }
            return TokenSinkResult::RawData(RawKind::ScriptData);
        }
        "style" => {
            st.in_style = true;
            st.style_line = line;
            st.style_text.clear();
            return TokenSinkResult::RawData(RawKind::Rawtext);
        }
        "title" | "textarea" => return TokenSinkResult::RawData(RawKind::Rcdata),
        "xmp" | "iframe" | "noembed" | "noframes" => {
            if name == "iframe"
                && let Some(src) = attr(attrs, "src")
            {
                st.push(src.to_string(), name, "src", RefKind::Frame, line);
            }
            return TokenSinkResult::RawData(RawKind::Rawtext);
        }
        "img" | "source" | "video" | "audio" | "track" | "embed" | "input" | "object" => {
            let kind = match name {
                "img" | "input" => RefKind::Image,
                "embed" | "object" => RefKind::Frame,
                _ => RefKind::Media,
            };
            for key in ["src", "data", "poster"] {
                if let Some(v) = attr(attrs, key) {
                    st.push(v.to_string(), name, key, kind, line);
                }
            }
            if let Some(set) = attr(attrs, "srcset") {
                for u in srcset_urls(set) {
                    st.push(u, name, "srcset", kind, line);
                }
            }
        }
        "form" => {
            if let Some(action) = attr(attrs, "action") {
                st.push(action.to_string(), name, "action", RefKind::Form, line);
            }
        }
        "meta" => {
            let content = attr(attrs, "content");
            if attr(attrs, "http-equiv").is_some_and(|v| v.eq_ignore_ascii_case("refresh"))
                && let Some(u) = content.and_then(meta_refresh_url)
            {
                st.push(u, name, "content", RefKind::Meta, line);
            }
            let key = attr(attrs, "property")
                .or_else(|| attr(attrs, "name"))
                .map(str::to_ascii_lowercase);
            if let (Some(key), Some(content)) = (key, content)
                && (OG_URL_PROPERTIES.contains(&key.as_str()) || key == "twitter:image")
            {
                st.push(content.to_string(), name, "content", RefKind::Meta, line);
            }
        }
        _ => {}
    }
    TokenSinkResult::Continue
}

fn end_tag(st: &mut State, name: &str, line: u64) {
    if !is_void(name) {
        st.depth = st.depth.saturating_sub(1);
    }
    match name {
        "nav" => st.nav = st.nav.saturating_sub(1),
        "header" => st.header = st.header.saturating_sub(1),
        "footer" => st.footer = st.footer.saturating_sub(1),
        "aside" => st.aside = st.aside.saturating_sub(1),
        "a" => {
            if let Some(i) = st.open_anchor.take()
                && let Some(t) = st.refs[i].text.take()
            {
                let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
                st.refs[i].text = (!t.is_empty()).then_some(t);
            }
        }
        "style" => {
            st.in_style = false;
            let css = std::mem::take(&mut st.style_text);
            for u in css_urls(&css) {
                let l = st.style_line;
                st.push(u, "style", "url()", RefKind::Image, l);
            }
        }
        n if is_heading(n) => {
            if let Some(t) = st.heading_text.take() {
                let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
                if !t.is_empty() {
                    st.section = Some(t);
                }
            }
        }
        _ => {}
    }
    let _ = line;
}

/// Extracts every URL reference of `html` in document order.
pub fn extract(html: &str) -> Extraction {
    let sink = Sink {
        state: RefCell::new(State::default()),
    };
    let tokenizer = Tokenizer::new(sink, TokenizerOpts::default());
    let mut bytes = ByteTendril::new();
    let _ = html.as_bytes().read_to_tendril(&mut bytes);
    let input = BufferQueue::default();
    input.push_back(
        bytes
            .try_reinterpret()
            .expect("input originates from a &str, so it is valid UTF-8"),
    );
    let _ = tokenizer.feed(&input);
    tokenizer.end();
    let st = tokenizer.sink.state.into_inner();
    Extraction {
        base: st.base,
        refs: st.refs,
        skeleton: st.skeleton,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raws(e: &Extraction) -> Vec<&str> {
        e.refs.iter().map(|r| r.raw.as_str()).collect()
    }

    #[test]
    fn extracts_common_references() {
        let html = r#"<!doctype html><html><head>
<base href="/docs/">
<link rel="canonical" href="https://example.org/a">
<link rel="stylesheet" href="s.css">
<link rel="alternate" hreflang="es" href="/es/">
<meta property="og:image" content="https://cdn.example/i.png">
<meta http-equiv="refresh" content="5; url=/next">
<script src="app.js"></script>
</head><body>
<img src="a.png" srcset="a1.png 1x, a2.png 2x">
<iframe src="https://frame.example/"></iframe>
<form action="/send"></form>
<div style="background:url('bg.png')"></div>
</body></html>"#;
        let e = extract(html);
        assert_eq!(e.base.as_deref(), Some("/docs/"));
        assert_eq!(
            raws(&e),
            vec![
                "https://example.org/a",
                "s.css",
                "/es/",
                "https://cdn.example/i.png",
                "/next",
                "app.js",
                "a.png",
                "a1.png",
                "a2.png",
                "https://frame.example/",
                "/send",
                "bg.png",
            ]
        );
        assert_eq!(e.refs[0].kind, RefKind::Canonical);
        assert_eq!(e.refs[2].kind, RefKind::Alternate);
        assert!(e.refs[5].kind.is_active());
        assert!(!e.refs[6].kind.is_active());
    }

    #[test]
    fn anchors_carry_line_zone_section_and_text() {
        let html = "<nav>\n<a href=\"/menu\">Home</a>\n</nav>\n<h2>Docs <b>guide</b></h2>\n<p><a href=\"/x\">  read\n more </a></p>\n<footer><a href=\"/f\">F</a></footer>";
        let e = extract(html);
        assert_eq!(e.refs.len(), 3);
        assert_eq!(e.refs[0].zone, Zone::Menu);
        assert_eq!(e.refs[0].line, 2);
        assert_eq!(e.refs[0].text.as_deref(), Some("Home"));
        assert_eq!(e.refs[1].zone, Zone::Body);
        assert_eq!(e.refs[1].section.as_deref(), Some("Docs guide"));
        assert_eq!(e.refs[1].text.as_deref(), Some("read more"));
        assert_eq!(e.refs[2].zone, Zone::Footer);
    }

    #[test]
    fn script_and_comment_content_is_not_parsed_as_markup() {
        let html = r#"<script>var s = '<a href="/in-script">';</script><!-- <a href="/in-comment"> --><a href="/real">r</a>"#;
        let e = extract(html);
        assert_eq!(raws(&e), vec!["/real"]);
    }

    #[test]
    fn unclosed_script_swallows_the_rest_like_a_browser() {
        let html = r#"<script src="a.js"><a href="/lost">x</a>"#;
        let e = extract(html);
        assert_eq!(raws(&e), vec!["a.js"]);
    }

    #[test]
    fn origin_hints_are_not_references() {
        let e = extract(
            r#"<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="dns-prefetch preconnect" href="https://x.example"><link rel="preload" href="/a.css" as="style">"#,
        );
        assert_eq!(raws(&e), vec!["/a.css"]);
    }

    #[test]
    fn pages_of_one_template_share_a_fingerprint() {
        let page = |items: usize, title: &str| {
            format!(
                "<html><head><title>{title}</title><link rel=\"stylesheet\" href=\"/a.css?v=1\"><script src=\"/app.js\"></script></head><body><header></header><main><ul>{}</ul></main><footer></footer></body></html>",
                "<li><a href=\"/x\">x</a></li>".repeat(items)
            )
        };
        let a = extract(&page(2, "one")).fingerprint();
        let b = extract(&page(9, "another title")).fingerprint();
        assert_eq!(a, b);
        let other = extract("<html><head></head><body><div><form></form></div></body></html>")
            .fingerprint();
        assert_ne!(a, other);
        // A different asset set is a different template.
        let c = extract(&page(2, "t").replace("/app.js", "/other.js")).fingerprint();
        assert_ne!(a, c);
    }

    #[test]
    fn style_blocks_yield_css_urls() {
        let e = extract("<style>\n.a{background:url(img/a.png)}\n</style>");
        assert_eq!(raws(&e), vec!["img/a.png"]);
    }

    #[test]
    fn resolves_against_page_and_base() {
        let page = Url::parse("https://example.org/a/b").unwrap();
        let Resolved::Url(u) = resolve(&page, None, "../c?q=1#x") else {
            panic!()
        };
        assert_eq!(u.as_str(), "https://example.org/c?q=1#x");
        let Resolved::Url(u) = resolve(&page, Some("/docs/"), "x.html") else {
            panic!()
        };
        assert_eq!(u.as_str(), "https://example.org/docs/x.html");
        let Resolved::Url(u) = resolve(&page, None, "//cdn.example/x.js") else {
            panic!()
        };
        assert_eq!(u.as_str(), "https://cdn.example/x.js");
        assert_eq!(resolve(&page, None, "#top"), Resolved::Ignored);
        assert_eq!(resolve(&page, None, "mailto:a@b.c"), Resolved::Ignored);
        assert_eq!(
            resolve(&page, None, "javascript:void(0)"),
            Resolved::Unsupported("javascript".into())
        );
        assert_eq!(
            resolve(&page, None, "ftp://x.example/f"),
            Resolved::Unsupported("ftp".into())
        );
    }
}
