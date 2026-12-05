//! Content Security Policy: parsing and URL-source matching.
//!
//! Enough of CSP3 to answer "which directive governs this resource and which
//! source expression allows it": directive fallback chains, scheme sources,
//! host sources (wildcards, ports, paths), `'self'`. Nonces, hashes and
//! `'strict-dynamic'` are not evaluated; whether a resource is really blocked
//! is the browser's verdict, not this crate's.

use url::Url;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    pub name: String,
    pub sources: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Policy {
    pub directives: Vec<Directive>,
}

/// The kind of a fetched resource, as Chromium names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ResourceKind {
    Script,
    Stylesheet,
    Image,
    Font,
    Media,
    Connect,
    Frame,
    Manifest,
    Prefetch,
    Object,
    Worker,
    /// `<form action>`: governed by `form-action`, which has no fallback.
    FormAction,
    /// `<base href>`: governed by `base-uri`, which has no fallback.
    BaseUri,
    /// `style="..."` attributes.
    StyleAttr,
    /// Event handler attributes such as `onclick`.
    ScriptAttr,
    Other,
}

impl ResourceKind {
    /// From the CDP `Network.ResourceType` name.
    pub fn from_cdp(resource_type: &str) -> ResourceKind {
        match resource_type {
            "Script" => ResourceKind::Script,
            "Stylesheet" => ResourceKind::Stylesheet,
            "Image" => ResourceKind::Image,
            "Font" => ResourceKind::Font,
            "Media" | "TextTrack" => ResourceKind::Media,
            "XHR" | "Fetch" | "EventSource" | "WebSocket" | "Ping" | "Preflight" => {
                ResourceKind::Connect
            }
            "Document" => ResourceKind::Frame,
            "Manifest" => ResourceKind::Manifest,
            "Prefetch" => ResourceKind::Prefetch,
            _ => ResourceKind::Other,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ResourceKind::Script => "script",
            ResourceKind::Stylesheet => "stylesheet",
            ResourceKind::Image => "image",
            ResourceKind::Font => "font",
            ResourceKind::Media => "media",
            ResourceKind::Connect => "connect",
            ResourceKind::Frame => "frame",
            ResourceKind::Manifest => "manifest",
            ResourceKind::Prefetch => "prefetch",
            ResourceKind::Object => "object",
            ResourceKind::Worker => "worker",
            ResourceKind::FormAction => "form-action",
            ResourceKind::BaseUri => "base-uri",
            ResourceKind::StyleAttr => "style-attribute",
            ResourceKind::ScriptAttr => "event-handler",
            ResourceKind::Other => "other",
        }
    }

    /// Directives that govern this kind, most specific first.
    pub fn directive_chain(self) -> &'static [&'static str] {
        match self {
            ResourceKind::Script => &["script-src-elem", "script-src", "default-src"],
            ResourceKind::Stylesheet => &["style-src-elem", "style-src", "default-src"],
            ResourceKind::Image => &["img-src", "default-src"],
            ResourceKind::Font => &["font-src", "default-src"],
            ResourceKind::Media => &["media-src", "default-src"],
            ResourceKind::Connect => &["connect-src", "default-src"],
            ResourceKind::Frame => &["frame-src", "child-src", "default-src"],
            ResourceKind::Manifest => &["manifest-src", "default-src"],
            ResourceKind::Prefetch => &["prefetch-src", "default-src"],
            ResourceKind::Object => &["object-src", "default-src"],
            ResourceKind::Worker => &["worker-src", "child-src", "script-src", "default-src"],
            ResourceKind::FormAction => &["form-action"],
            ResourceKind::BaseUri => &["base-uri"],
            ResourceKind::StyleAttr => &["style-src-attr", "style-src", "default-src"],
            ResourceKind::ScriptAttr => &["script-src-attr", "script-src", "default-src"],
            ResourceKind::Other => &[],
        }
    }
}

/// Parses one serialized policy. Directive names are lowercased; a repeated
/// directive is ignored after its first occurrence, as the specification says.
pub mod eval;

pub use eval::{Check, ElementAttrs, PolicySet};

pub fn parse(policy: &str) -> Policy {
    let mut directives: Vec<Directive> = Vec::new();
    for part in policy.split(';') {
        let mut tokens = part.split_ascii_whitespace();
        let Some(name) = tokens.next() else { continue };
        let name = name.to_ascii_lowercase();
        if directives.iter().any(|d| d.name == name) {
            continue;
        }
        directives.push(Directive {
            name,
            sources: tokens.map(str::to_string).collect(),
        });
    }
    Policy { directives }
}

impl Policy {
    pub fn is_empty(&self) -> bool {
        self.directives.is_empty()
    }

    pub fn directive(&self, name: &str) -> Option<&Directive> {
        self.directives.iter().find(|d| d.name == name)
    }

    /// The directive that governs `kind`: the first of its fallback chain present.
    pub fn governing(&self, kind: ResourceKind) -> Option<&Directive> {
        kind.directive_chain()
            .iter()
            .find_map(|name| self.directive(name))
    }

    /// Whether the policy allows `url`, judged by URL-based sources only.
    /// `None` when no directive governs the kind (nothing restricts it).
    pub fn allows(&self, kind: ResourceKind, url: &Url, protected: &Url) -> Option<bool> {
        let directive = self.governing(kind)?;
        Some(
            directive
                .sources
                .iter()
                .any(|s| source_matches(s, url, protected)),
        )
    }

    /// Every (directive, source) pair that names a host, a scheme or `'self'`.
    pub fn url_sources(&self) -> Vec<(&str, &str)> {
        self.directives
            .iter()
            .flat_map(|d| {
                d.sources
                    .iter()
                    .filter(|s| is_url_source(s))
                    .map(move |s| (d.name.as_str(), s.as_str()))
            })
            .collect()
    }
}

/// Source expressions that can match a URL (not keywords, nonces or hashes).
pub fn is_url_source(source: &str) -> bool {
    let s = source.trim();
    if s.is_empty() || s.starts_with('\'') && s != "'self'" {
        return false;
    }
    true
}

fn is_network_scheme(scheme: &str) -> bool {
    matches!(scheme, "http" | "https" | "ws" | "wss" | "ftp")
}

/// `scheme` of the source matches `url_scheme`, allowing the secure upgrades.
fn scheme_matches(source: &str, url_scheme: &str) -> bool {
    source == url_scheme
        || matches!(
            (source, url_scheme),
            ("http", "https")
                | ("ws", "wss")
                | ("ws", "https")
                | ("wss", "https")
                | ("http", "wss")
        )
}

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        "ftp" => Some(21),
        _ => None,
    }
}

/// CSP3 "does url match source expression in origin with redirect count 0".
pub fn source_matches(source: &str, url: &Url, protected: &Url) -> bool {
    let source = source.trim();
    if source == "*" {
        return is_network_scheme(url.scheme());
    }
    if source == "'self'" {
        let default_ports = protected.port().is_none() && url.port().is_none();
        return url.host_str() == protected.host_str()
            && (default_ports || url.port_or_known_default() == protected.port_or_known_default())
            && scheme_matches(protected.scheme(), url.scheme());
    }
    if source.starts_with('\'') {
        return false;
    }
    // Scheme source: `https:`.
    if let Some(scheme) = source.strip_suffix(':')
        && !scheme.contains('/')
    {
        return scheme_matches(&scheme.to_ascii_lowercase(), url.scheme());
    }
    // Host source: [scheme "://"] host [":" port] [path]
    let (scheme, rest) = match source.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
        None => (None, source),
    };
    match &scheme {
        Some(s) if !scheme_matches(s, url.scheme()) => return false,
        None if !scheme_matches(protected.scheme(), url.scheme()) => return false,
        _ => {}
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], Some(&rest[i..])),
        None => (rest, None),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if p == "*" || p.chars().all(|c| c.is_ascii_digit()) => (h, Some(p)),
        _ => (authority, None),
    };
    let host = host.to_ascii_lowercase();
    let Some(url_host) = url.host_str().map(str::to_ascii_lowercase) else {
        return false;
    };
    let host_ok = if let Some(suffix) = host.strip_prefix("*.") {
        url_host.len() > suffix.len() + 1 && url_host.ends_with(&format!(".{suffix}"))
    } else {
        host == url_host
    };
    if !host_ok {
        return false;
    }
    match port {
        Some("*") => {}
        Some(p) => {
            if p.parse::<u16>().ok() != url.port_or_known_default() {
                return false;
            }
        }
        None => {
            if url.port().is_some() && url.port() != default_port(url.scheme()) {
                return false;
            }
        }
    }
    if let Some(path) = path {
        let url_path = url.path();
        if path.ends_with('/') {
            return url_path.starts_with(path);
        }
        return url_path == path;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn parses_directives_and_ignores_repeats() {
        let p = parse(
            "Default-Src 'self'; script-src a.example 'unsafe-inline' ; script-src b.example;;",
        );
        assert_eq!(p.directives.len(), 2);
        assert_eq!(p.directive("default-src").unwrap().sources, vec!["'self'"]);
        assert_eq!(
            p.directive("script-src").unwrap().sources,
            vec!["a.example", "'unsafe-inline'"]
        );
        assert!(parse("").is_empty());
    }

    #[test]
    fn fallback_chains() {
        let p = parse("default-src 'self'; script-src a.example; style-src-elem s.example");
        assert_eq!(
            p.governing(ResourceKind::Script).unwrap().name,
            "script-src"
        );
        assert_eq!(
            p.governing(ResourceKind::Stylesheet).unwrap().name,
            "style-src-elem"
        );
        assert_eq!(
            p.governing(ResourceKind::Image).unwrap().name,
            "default-src"
        );
        assert_eq!(
            p.governing(ResourceKind::Frame).unwrap().name,
            "default-src"
        );
        let p = parse("child-src c.example; default-src d.example");
        assert_eq!(p.governing(ResourceKind::Frame).unwrap().name, "child-src");
        assert!(
            parse("img-src a.example")
                .governing(ResourceKind::Script)
                .is_none()
        );
        assert!(
            parse("default-src a")
                .governing(ResourceKind::Other)
                .is_none()
        );
    }

    #[test]
    fn kinds_from_cdp() {
        assert_eq!(ResourceKind::from_cdp("XHR"), ResourceKind::Connect);
        assert_eq!(ResourceKind::from_cdp("WebSocket"), ResourceKind::Connect);
        assert_eq!(ResourceKind::from_cdp("Document"), ResourceKind::Frame);
        assert_eq!(ResourceKind::from_cdp("TextTrack"), ResourceKind::Media);
        assert_eq!(ResourceKind::from_cdp("Whatever"), ResourceKind::Other);
    }

    #[test]
    fn host_sources() {
        let page = u("https://site.example/");
        let m = |s: &str, url: &str| source_matches(s, &u(url), &page);
        assert!(m("cdn.example", "https://cdn.example/a.js"));
        assert!(!m("cdn.example", "https://other.example/a.js"));
        assert!(m("*.example.com", "https://a.b.example.com/x"));
        assert!(!m("*.example.com", "https://example.com/x"));
        assert!(!m("*.example.com", "https://badexample.com/x"));
        assert!(m("https://cdn.example", "https://cdn.example/a.js"));
        assert!(!m("https://cdn.example", "http://cdn.example/a.js"));
        // No scheme in the source: must be the page's scheme or an upgrade of it.
        assert!(!m("cdn.example", "http://cdn.example/a.js"));
        assert!(m("cdn.example:8443", "https://cdn.example:8443/a.js"));
        assert!(!m("cdn.example", "https://cdn.example:8443/a.js"));
        assert!(m("cdn.example:*", "https://cdn.example:8443/a.js"));
        assert!(m("cdn.example/lib/", "https://cdn.example/lib/a.js"));
        assert!(!m("cdn.example/lib/", "https://cdn.example/other/a.js"));
        assert!(m("cdn.example/a.js", "https://cdn.example/a.js"));
        assert!(!m("cdn.example/a.js", "https://cdn.example/b.js"));
        assert!(m("CDN.Example", "https://cdn.example/a.js"));
    }

    #[test]
    fn scheme_self_star_and_keywords() {
        let page = u("https://site.example/");
        let m = |s: &str, url: &str| source_matches(s, &u(url), &page);
        assert!(m("https:", "https://x.example/a"));
        assert!(!m("https:", "http://x.example/a"));
        assert!(m("data:", "data:image/png;base64,AAAA"));
        assert!(!m("data:", "https://x.example/a"));
        assert!(m("'self'", "https://site.example/a.js"));
        assert!(!m("'self'", "https://cdn.example/a.js"));
        assert!(!m("'self'", "https://site.example:8443/a.js"));
        assert!(m("*", "https://anything.example/a"));
        assert!(!m("*", "data:text/plain,hi"));
        for kw in [
            "'none'",
            "'unsafe-inline'",
            "'strict-dynamic'",
            "'nonce-abc'",
            "'sha256-abc'",
        ] {
            assert!(!m(kw, "https://site.example/a"), "{kw}");
        }
        // An http page allows https upgrades of its own origin.
        let http_page = u("http://site.example/");
        assert!(source_matches(
            "'self'",
            &u("https://site.example/a"),
            &http_page
        ));
    }

    #[test]
    fn allows_uses_the_governing_directive() {
        let page = u("https://site.example/");
        let p = parse("default-src 'self'; img-src * data:; script-src cdn.example");
        assert_eq!(
            p.allows(ResourceKind::Script, &u("https://cdn.example/a.js"), &page),
            Some(true)
        );
        assert_eq!(
            p.allows(ResourceKind::Script, &u("https://site.example/a.js"), &page),
            Some(false)
        );
        assert_eq!(
            p.allows(ResourceKind::Image, &u("https://any.example/a.png"), &page),
            Some(true)
        );
        assert_eq!(
            p.allows(ResourceKind::Font, &u("https://site.example/f.woff"), &page),
            Some(true)
        );
        assert_eq!(
            p.allows(ResourceKind::Font, &u("https://x.example/f.woff"), &page),
            Some(false)
        );
        assert_eq!(
            parse("img-src a").allows(ResourceKind::Script, &u("https://x/a.js"), &page),
            None
        );
    }

    #[test]
    fn url_sources_exclude_keywords() {
        let p =
            parse("script-src 'self' 'unsafe-inline' 'nonce-x' a.example https: ; img-src data:");
        let sources: Vec<_> = p.url_sources();
        assert_eq!(
            sources,
            vec![
                ("script-src", "'self'"),
                ("script-src", "a.example"),
                ("script-src", "https:"),
                ("img-src", "data:"),
            ]
        );
    }
}
