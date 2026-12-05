//! URL normalization and the allow/deny lists.
//!
//! `allow` marks URLs whose verification is skipped (known false positives).
//! `deny` marks URLs that must not appear anywhere (sitemap, crawl, references).
//! A URL matching both lists is denied.

use auditor_model::Severity;
use globset::{GlobBuilder, GlobMatcher};
use regex::Regex;
use serde::Deserialize;
use url::Url;

/// Parses an absolute URL and normalizes it: fragment dropped, trailing dot of
/// the host removed. Host case, IDNA and default ports are handled by `url`.
pub fn normalize(raw: &str) -> Option<Url> {
    let mut url = Url::parse(raw.trim()).ok()?;
    url.set_fragment(None);
    if let Some(host) = url.host_str()
        && let Some(trimmed) = host.strip_suffix('.')
    {
        let trimmed = trimmed.to_string();
        url.set_host(Some(&trimmed)).ok()?;
    }
    Some(url)
}

/// Hosts (with explicit port, if any) that belong to the audited site.
#[derive(Debug, Clone, Default)]
pub struct Scope {
    origins: Vec<Url>,
}

impl Scope {
    pub fn new(origins: Vec<Url>) -> Self {
        Scope { origins }
    }

    pub fn origins(&self) -> &[Url] {
        &self.origins
    }

    /// Same host and explicit port; the scheme is ignored on purpose so that a
    /// scheme mismatch is detected instead of making the URL "external".
    pub fn contains(&self, url: &Url) -> bool {
        self.origins
            .iter()
            .any(|o| o.host_str() == url.host_str() && o.port() == url.port())
    }

    /// Scheme configured for the scope host of `url`, if it is in scope.
    pub fn scheme_of(&self, url: &Url) -> Option<&str> {
        self.origins
            .iter()
            .find(|o| o.host_str() == url.host_str() && o.port() == url.port())
            .map(|o| o.scheme())
    }
}

/// An entry as written in `auditor.toml`. Exactly one matcher must be set.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawEntry {
    pub host: Option<String>,
    pub url: Option<String>,
    pub path: Option<String>,
    pub regex: Option<String>,
    pub reason: Option<String>,
    pub severity: Option<Severity>,
}

#[derive(Debug)]
enum Matcher {
    Host(String),
    HostSuffix(String),
    Url(GlobMatcher),
    Path(Vec<GlobMatcher>),
    Regex(Regex),
}

#[derive(Debug)]
pub struct Entry {
    matcher: Matcher,
    /// Canonical text of the matcher, e.g. `host=www.example.org`.
    pub label: String,
    pub reason: Option<String>,
    pub severity: Option<Severity>,
}

fn glob(pattern: &str) -> Result<GlobMatcher, String> {
    GlobBuilder::new(pattern)
        .literal_separator(true)
        .build()
        .map(|g| g.compile_matcher())
        .map_err(|e| format!("invalid glob `{pattern}`: {e}"))
}

impl Entry {
    pub fn from_raw(raw: &RawEntry) -> Result<Entry, String> {
        let set = [&raw.host, &raw.url, &raw.path, &raw.regex]
            .iter()
            .filter(|v| v.is_some())
            .count();
        if set != 1 {
            return Err(format!(
                "list entry must set exactly one of host, url, path, regex (found {set}): {raw:?}"
            ));
        }
        let (matcher, label) = if let Some(host) = &raw.host {
            let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
            let label = format!("host={host}");
            match host.strip_prefix("*.") {
                Some(rest) => (Matcher::HostSuffix(format!(".{rest}")), label),
                None => (Matcher::Host(host), label),
            }
        } else if let Some(pattern) = &raw.url {
            (Matcher::Url(glob(pattern)?), format!("url={pattern}"))
        } else if let Some(pattern) = &raw.path {
            let mut globs = vec![glob(pattern)?];
            // `/draft/**` also matches `/draft` itself.
            if let Some(dir) = pattern.strip_suffix("/**")
                && !dir.is_empty()
            {
                globs.push(glob(dir)?);
            }
            (Matcher::Path(globs), format!("path={pattern}"))
        } else {
            let pattern = raw.regex.as_deref().unwrap_or_default();
            let re = Regex::new(pattern).map_err(|e| format!("invalid regex `{pattern}`: {e}"))?;
            (Matcher::Regex(re), format!("regex={pattern}"))
        };
        Ok(Entry {
            matcher,
            label,
            reason: raw.reason.clone(),
            severity: raw.severity,
        })
    }

    fn matches(&self, url: &Url, scope: &Scope) -> bool {
        match &self.matcher {
            Matcher::Host(h) => url.host_str() == Some(h.as_str()),
            Matcher::HostSuffix(suffix) => url.host_str().is_some_and(|h| h.ends_with(suffix)),
            Matcher::Url(g) => g.is_match(url.as_str()),
            Matcher::Path(gs) => scope.contains(url) && gs.iter().any(|g| g.is_match(url.path())),
            Matcher::Regex(re) => re.is_match(url.as_str()),
        }
    }
}

#[derive(Debug)]
pub enum Decision<'a> {
    Deny(&'a Entry),
    Allow(&'a Entry),
    None,
}

#[derive(Debug, Default)]
pub struct Lists {
    pub allow: Vec<Entry>,
    pub deny: Vec<Entry>,
}

impl Lists {
    pub fn from_raw(allow: &[RawEntry], deny: &[RawEntry]) -> Result<Lists, String> {
        let allow = allow
            .iter()
            .map(|raw| {
                if raw.severity.is_some() {
                    return Err(format!("`severity` is only valid in deny entries: {raw:?}"));
                }
                Entry::from_raw(raw)
            })
            .collect::<Result<Vec<_>, _>>()?;
        let deny = deny
            .iter()
            .map(Entry::from_raw)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Lists { allow, deny })
    }

    /// Entries that appear in both lists with the same matcher.
    pub fn overlaps(&self) -> Vec<String> {
        self.allow
            .iter()
            .filter(|a| self.deny.iter().any(|d| d.label == a.label))
            .map(|a| a.label.clone())
            .collect()
    }
}

/// Lists plus the scope needed to evaluate `path` matchers.
#[derive(Debug, Default)]
pub struct Policy {
    pub lists: Lists,
    pub scope: Scope,
}

impl Policy {
    pub fn new(lists: Lists, scope: Scope) -> Self {
        Policy { lists, scope }
    }

    /// `deny` wins over `allow`.
    pub fn decide(&self, url: &Url) -> Decision<'_> {
        if let Some(e) = self.lists.deny.iter().find(|e| e.matches(url, &self.scope)) {
            return Decision::Deny(e);
        }
        if let Some(e) = self
            .lists
            .allow
            .iter()
            .find(|e| e.matches(url, &self.scope))
        {
            return Decision::Allow(e);
        }
        Decision::None
    }
}

/// Pages an audit is asked to cover: the entries of `--include`, same syntax as the lists.
#[derive(Debug, Default)]
pub struct Include {
    entries: Vec<Entry>,
    scope: Scope,
}

fn has_glob_chars(s: &str) -> bool {
    s.contains(['*', '?', '[', '{'])
}

impl Include {
    pub fn from_raw(raw: &[RawEntry], scope: Scope) -> Result<Include, String> {
        let entries = raw
            .iter()
            .map(|r| {
                if r.severity.is_some() {
                    return Err(format!("`severity` is not valid in include entries: {r:?}"));
                }
                Entry::from_raw(r)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Include { entries, scope })
    }

    pub fn from_shorthand(lines: &[String], scope: Scope) -> Result<Include, String> {
        let raw: Vec<RawEntry> = lines
            .iter()
            .map(|l| parse_shorthand(l).ok_or_else(|| format!("empty include pattern `{l}`")))
            .collect::<Result<_, _>>()?;
        Include::from_raw(&raw, scope)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn labels(&self) -> Vec<String> {
        self.entries.iter().map(|e| e.label.clone()).collect()
    }

    pub fn matches(&self, url: &Url) -> bool {
        self.entries.iter().any(|e| e.matches(url, &self.scope))
    }

    /// Entries that match none of `urls`.
    pub fn unmatched(&self, urls: &[Url]) -> Vec<String> {
        self.entries
            .iter()
            .filter(|e| !urls.iter().any(|u| e.matches(u, &self.scope)))
            .map(|e| e.label.clone())
            .collect()
    }

    /// Entries that name one page exactly (a URL, or a path under a scope origin): they
    /// are audited even when no sitemap lists them.
    pub fn literal_urls(&self) -> Vec<Url> {
        let mut out = Vec::new();
        for e in &self.entries {
            if let Some(u) = e.label.strip_prefix("url=").filter(|u| !has_glob_chars(u)) {
                out.extend(normalize(u));
            } else if let Some(p) = e.label.strip_prefix("path=").filter(|p| !has_glob_chars(p)) {
                for origin in self.scope.origins() {
                    out.extend(origin.join(p).ok().and_then(|u| normalize(u.as_str())));
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }
}

/// Parses the shorthand used by `--allow`/`--deny` and by list files:
/// `https://x/**` is a url glob, `/draft/**` a path glob, `regex:<re>` a
/// regex, anything else a host. A trailing ` # text` becomes the reason.
pub fn parse_shorthand(line: &str) -> Option<RawEntry> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let (body, reason) = match line.split_once(" #") {
        Some((b, r)) => (b.trim(), Some(r.trim().to_string())),
        None => (line, None),
    };
    let mut raw = RawEntry {
        reason,
        ..Default::default()
    };
    if let Some(re) = body.strip_prefix("regex:") {
        raw.regex = Some(re.to_string());
    } else if body.contains("://") {
        raw.url = Some(body.to_string());
    } else if body.starts_with('/') {
        raw.path = Some(body.to_string());
    } else {
        raw.host = Some(body.to_string());
    }
    Some(raw)
}

/// One entry per line, `#` comments.
pub fn parse_list_file(text: &str) -> Vec<RawEntry> {
    text.lines().filter_map(parse_shorthand).collect()
}

#[cfg(test)]
mod include_tests {
    use super::*;

    fn scope() -> Scope {
        Scope::new(vec![normalize("https://a.example/").unwrap()])
    }

    #[test]
    fn include_matches_paths_urls_and_regexes() {
        let inc = Include::from_shorthand(
            &[
                "/blog/**".into(),
                "https://a.example/pricing".into(),
                "regex:/guia-\\d+$".into(),
            ],
            scope(),
        )
        .unwrap();
        let u = |s: &str| normalize(s).unwrap();
        assert!(inc.matches(&u("https://a.example/blog/x/y")));
        assert!(inc.matches(&u("https://a.example/pricing")));
        assert!(inc.matches(&u("https://a.example/guia-12")));
        assert!(!inc.matches(&u("https://a.example/other")));
        assert!(!inc.matches(&u("https://elsewhere.example/blog/x")));
        assert_eq!(
            inc.unmatched(&[u("https://a.example/blog/x")]),
            vec![
                "url=https://a.example/pricing".to_string(),
                "regex=/guia-\\d+$".to_string()
            ]
        );
    }

    #[test]
    fn literal_entries_become_urls_and_globs_do_not() {
        let inc = Include::from_shorthand(
            &[
                "/pricing".into(),
                "/blog/**".into(),
                "https://a.example/about".into(),
            ],
            scope(),
        )
        .unwrap();
        let urls: Vec<String> = inc.literal_urls().iter().map(Url::to_string).collect();
        assert_eq!(
            urls,
            vec!["https://a.example/about", "https://a.example/pricing"]
        );
        assert!(Include::default().is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        normalize(s).unwrap()
    }

    fn policy(allow: &[RawEntry], deny: &[RawEntry]) -> Policy {
        Policy::new(
            Lists::from_raw(allow, deny).unwrap(),
            Scope::new(vec![u("https://example.org")]),
        )
    }

    fn host(h: &str) -> RawEntry {
        RawEntry {
            host: Some(h.into()),
            ..Default::default()
        }
    }

    fn path(p: &str) -> RawEntry {
        RawEntry {
            path: Some(p.into()),
            ..Default::default()
        }
    }

    #[test]
    fn normalizes_case_port_dot_and_fragment() {
        assert_eq!(
            u("HTTPS://Example.ORG.:443/a#frag").as_str(),
            "https://example.org/a"
        );
        assert_eq!(u("http://example.org:80/").as_str(), "http://example.org/");
        assert_eq!(
            u("https://bücher.example/").as_str(),
            "https://xn--bcher-kva.example/"
        );
        assert!(normalize("not a url").is_none());
    }

    #[test]
    fn host_matchers() {
        let p = policy(&[host("www.instagram.com")], &[host("*.old.example")]);
        assert!(matches!(
            p.decide(&u("https://WWW.Instagram.com/x")),
            Decision::Allow(_)
        ));
        assert!(matches!(
            p.decide(&u("https://instagram.com/")),
            Decision::None
        ));
        assert!(matches!(
            p.decide(&u("https://a.b.old.example/")),
            Decision::Deny(_)
        ));
        // `*.` does not match the bare domain.
        assert!(matches!(
            p.decide(&u("https://old.example/")),
            Decision::None
        ));
    }

    #[test]
    fn url_glob_stops_at_slash_unless_double_star() {
        let allow = RawEntry {
            url: Some("https://www.w3.org/TR/**".into()),
            ..Default::default()
        };
        let p = policy(&[allow], &[]);
        assert!(matches!(
            p.decide(&u("https://www.w3.org/TR/css/syntax/")),
            Decision::Allow(_)
        ));
        assert!(matches!(
            p.decide(&u("https://www.w3.org/other")),
            Decision::None
        ));
    }

    #[test]
    fn path_matcher_applies_only_to_scope_and_includes_dir_itself() {
        let p = policy(&[], &[path("/draft/**")]);
        assert!(matches!(
            p.decide(&u("https://example.org/draft/post")),
            Decision::Deny(_)
        ));
        assert!(matches!(
            p.decide(&u("https://example.org/draft")),
            Decision::Deny(_)
        ));
        assert!(matches!(
            p.decide(&u("https://other.example/draft/post")),
            Decision::None
        ));
        assert!(matches!(
            p.decide(&u("https://example.org/drafts")),
            Decision::None
        ));
    }

    #[test]
    fn scope_ignores_scheme_but_not_host() {
        let p = policy(&[], &[path("/draft/**")]);
        assert!(matches!(
            p.decide(&u("http://example.org/draft/x")),
            Decision::Deny(_)
        ));
        assert!(!p.scope.contains(&u("https://www.example.org/")));
    }

    #[test]
    fn deny_wins_over_allow() {
        let p = policy(&[host("x.example")], &[host("x.example")]);
        assert!(matches!(
            p.decide(&u("https://x.example/")),
            Decision::Deny(_)
        ));
        assert_eq!(p.lists.overlaps(), vec!["host=x.example".to_string()]);
    }

    #[test]
    fn regex_matcher() {
        let re = RawEntry {
            regex: Some(r"^https://[^/]+/staging/".into()),
            ..Default::default()
        };
        let p = policy(&[], &[re]);
        assert!(matches!(
            p.decide(&u("https://example.org/staging/a")),
            Decision::Deny(_)
        ));
    }

    #[test]
    fn invalid_entries_are_rejected() {
        assert!(Entry::from_raw(&RawEntry::default()).is_err());
        let two = RawEntry {
            host: Some("a".into()),
            path: Some("/b".into()),
            ..Default::default()
        };
        assert!(Entry::from_raw(&two).is_err());
        let bad = RawEntry {
            regex: Some("(".into()),
            ..Default::default()
        };
        assert!(Entry::from_raw(&bad).is_err());
        let allow_sev = RawEntry {
            host: Some("a".into()),
            severity: Some(Severity::Low),
            ..Default::default()
        };
        assert!(Lists::from_raw(&[allow_sev], &[]).is_err());
    }

    #[test]
    fn shorthand_and_files() {
        let entries = parse_list_file(
            "# comment\n\nwww.instagram.com  # rejects bots\n/draft/**\nhttps://a.example/**\nregex:^https://x\n",
        );
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].host.as_deref(), Some("www.instagram.com"));
        assert_eq!(entries[0].reason.as_deref(), Some("rejects bots"));
        assert_eq!(entries[1].path.as_deref(), Some("/draft/**"));
        assert_eq!(entries[2].url.as_deref(), Some("https://a.example/**"));
        assert_eq!(entries[3].regex.as_deref(), Some("^https://x"));
    }
}
