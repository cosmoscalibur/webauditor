//! Evaluation of a page's policies against a resource or an inline block.
//!
//! Follows CSP3 for the checks a static audit can make: directive fallback,
//! URL source matching, nonces, hashes (also against `integrity`),
//! `'unsafe-inline'`, `'strict-dynamic'` and several policies at once (all
//! enforced policies must allow; report-only policies are judged on their own).

use base64::Engine;
use sha2::{Digest, Sha256, Sha384, Sha512};
use url::Url;

use crate::{Policy, ResourceKind, parse, source_matches};

/// What the element that loads a resource says about itself.
#[derive(Debug, Clone, Copy, Default)]
pub struct ElementAttrs<'a> {
    pub nonce: Option<&'a str>,
    /// Subresource Integrity metadata (`sha384-...`).
    pub integrity: Option<&'a str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Check {
    Allowed,
    /// Refused by `directive` of the policy at `policy` (index into the set).
    Blocked {
        directive: String,
        policy: usize,
    },
    /// No policy has a directive that governs this kind.
    NoPolicy,
}

impl Check {
    pub fn is_blocked(&self) -> bool {
        matches!(self, Check::Blocked { .. })
    }
}

#[derive(Debug, Clone, Default)]
pub struct PolicySet {
    pub enforced: Vec<Policy>,
    pub report_only: Vec<Policy>,
}

impl PolicySet {
    pub fn new(enforced: &[String], report_only: &[String]) -> PolicySet {
        PolicySet {
            enforced: enforced.iter().map(|p| parse(p)).collect(),
            report_only: report_only.iter().map(|p| parse(p)).collect(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.enforced.is_empty() && self.report_only.is_empty()
    }

    fn run(policies: &[Policy], f: impl Fn(&Policy) -> Option<bool>) -> Check {
        let mut governed = false;
        for (i, p) in policies.iter().enumerate() {
            match f(p) {
                Some(true) => governed = true,
                // The caller names the directive: it knows the kind.
                Some(false) => {
                    return Check::Blocked {
                        directive: String::new(),
                        policy: i,
                    };
                }
                None => {}
            }
        }
        if governed {
            Check::Allowed
        } else {
            Check::NoPolicy
        }
    }

    /// Enforced and report-only verdicts for a URL-based resource.
    pub fn check_url(
        &self,
        kind: ResourceKind,
        url: &Url,
        protected: &Url,
        el: ElementAttrs<'_>,
    ) -> (Check, Check) {
        let one = |p: &Policy| p.check_url(kind, url, protected, el);
        let named = |policies: &[Policy]| {
            let mut check = Self::run(policies, one);
            if let Check::Blocked { policy, directive } = &mut check {
                *directive = policies[*policy]
                    .governing(kind)
                    .map(|d| d.name.clone())
                    .unwrap_or_default();
            }
            check
        };
        (named(&self.enforced), named(&self.report_only))
    }

    /// Enforced and report-only verdicts for an inline `<script>` or `<style>` block.
    pub fn check_inline(
        &self,
        kind: ResourceKind,
        content: &str,
        nonce: Option<&str>,
    ) -> (Check, Check) {
        let named = |policies: &[Policy]| {
            let mut check = Self::run(policies, |p| p.check_inline(kind, content, nonce));
            if let Check::Blocked { policy, directive } = &mut check {
                *directive = policies[*policy]
                    .governing(kind)
                    .map(|d| d.name.clone())
                    .unwrap_or_default();
            }
            check
        };
        (named(&self.enforced), named(&self.report_only))
    }
}

fn sri_hashes(integrity: &str) -> Vec<(&str, &str)> {
    integrity
        .split_ascii_whitespace()
        .filter_map(|t| t.split_once('-'))
        .map(|(alg, rest)| (alg, rest.split('?').next().unwrap_or(rest)))
        .collect()
}

fn digest_b64(alg: &str, content: &str) -> Option<String> {
    let engine = base64::engine::general_purpose::STANDARD;
    Some(match alg {
        "sha256" => engine.encode(Sha256::digest(content.as_bytes())),
        "sha384" => engine.encode(Sha384::digest(content.as_bytes())),
        "sha512" => engine.encode(Sha512::digest(content.as_bytes())),
        _ => return None,
    })
}

fn nonce_sources(sources: &[String]) -> impl Iterator<Item = &str> {
    sources
        .iter()
        .filter_map(|s| s.strip_prefix("'nonce-").and_then(|n| n.strip_suffix('\'')))
}

fn hash_sources(sources: &[String]) -> impl Iterator<Item = (&str, &str)> {
    sources.iter().filter_map(|s| {
        let inner = s.strip_prefix('\'')?.strip_suffix('\'')?;
        let (alg, value) = inner.split_once('-')?;
        matches!(alg, "sha256" | "sha384" | "sha512").then_some((alg, value))
    })
}

fn has_keyword(sources: &[String], keyword: &str) -> bool {
    sources.iter().any(|s| s.eq_ignore_ascii_case(keyword))
}

impl Policy {
    /// `Some(allowed)` for the governing directive; `None` when nothing governs `kind`.
    pub fn check_url(
        &self,
        kind: ResourceKind,
        url: &Url,
        protected: &Url,
        el: ElementAttrs<'_>,
    ) -> Option<bool> {
        let directive = self.governing(kind)?;
        let sources = &directive.sources;
        let elem_kind = matches!(kind, ResourceKind::Script | ResourceKind::Stylesheet);
        if elem_kind {
            if let Some(n) = el.nonce
                && nonce_sources(sources).any(|s| s == n)
            {
                return Some(true);
            }
            if let Some(integrity) = el.integrity {
                let mine = sri_hashes(integrity);
                if hash_sources(sources)
                    .any(|(alg, v)| mine.iter().any(|(a, h)| *a == alg && *h == v))
                {
                    return Some(true);
                }
            }
            // With 'strict-dynamic', only nonces and hashes admit parser-inserted scripts.
            if kind == ResourceKind::Script && has_keyword(sources, "'strict-dynamic'") {
                return Some(false);
            }
        }
        if has_keyword(sources, "'none'") {
            return Some(false);
        }
        Some(sources.iter().any(|s| source_matches(s, url, protected)))
    }

    /// For inline `<script>` / `<style>` content.
    pub fn check_inline(
        &self,
        kind: ResourceKind,
        content: &str,
        nonce: Option<&str>,
    ) -> Option<bool> {
        let directive = self.governing(kind)?;
        let sources = &directive.sources;
        // Attributes cannot carry a nonce, and hashes need 'unsafe-hashes'.
        let attribute = matches!(kind, ResourceKind::StyleAttr | ResourceKind::ScriptAttr);
        if let Some(n) = nonce.filter(|_| !attribute)
            && nonce_sources(sources).any(|s| s == n)
        {
            return Some(true);
        }
        let mine: Vec<(&str, &str)> = hash_sources(sources).collect();
        for (alg, value) in mine.iter().filter(|_| !attribute) {
            if digest_b64(alg, content).as_deref() == Some(*value) {
                return Some(true);
            }
        }
        let has_nonce_or_hash = nonce_sources(sources).next().is_some() || !mine.is_empty();
        let strict = kind == ResourceKind::Script && has_keyword(sources, "'strict-dynamic'");
        // 'unsafe-inline' is ignored once a nonce, a hash or 'strict-dynamic' is present.
        Some(has_keyword(sources, "'unsafe-inline'") && !has_nonce_or_hash && !strict)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    fn set(enforced: &[&str], report: &[&str]) -> PolicySet {
        PolicySet::new(
            &enforced.iter().map(ToString::to_string).collect::<Vec<_>>(),
            &report.iter().map(ToString::to_string).collect::<Vec<_>>(),
        )
    }

    const PAGE: &str = "https://site.example/";

    fn url_check(p: &PolicySet, kind: ResourceKind, url: &str) -> Check {
        p.check_url(kind, &u(url), &u(PAGE), ElementAttrs::default())
            .0
    }

    #[test]
    fn url_sources_and_fallback() {
        let p = set(
            &["default-src 'self'; script-src cdn.example; img-src *"],
            &[],
        );
        assert_eq!(
            url_check(&p, ResourceKind::Script, "https://cdn.example/a.js"),
            Check::Allowed
        );
        assert_eq!(
            url_check(&p, ResourceKind::Script, "https://site.example/a.js"),
            Check::Blocked {
                directive: "script-src".into(),
                policy: 0
            }
        );
        assert_eq!(
            url_check(&p, ResourceKind::Image, "https://any.example/a.png"),
            Check::Allowed
        );
        assert_eq!(
            url_check(&p, ResourceKind::Font, "https://site.example/f.woff2"),
            Check::Allowed
        );
        assert_eq!(
            url_check(&p, ResourceKind::Font, "https://x.example/f.woff2"),
            Check::Blocked {
                directive: "default-src".into(),
                policy: 0
            }
        );
        assert_eq!(
            url_check(
                &set(&["img-src a"], &[]),
                ResourceKind::Script,
                "https://x/a.js"
            ),
            Check::NoPolicy
        );
    }

    #[test]
    fn form_action_and_base_uri_do_not_fall_back() {
        let p = set(&["default-src 'none'"], &[]);
        assert_eq!(
            url_check(&p, ResourceKind::FormAction, "https://x.example/post"),
            Check::NoPolicy
        );
        assert_eq!(
            url_check(&p, ResourceKind::BaseUri, "https://x.example/"),
            Check::NoPolicy
        );
        let p = set(&["form-action 'self'"], &[]);
        assert_eq!(
            url_check(&p, ResourceKind::FormAction, "https://site.example/post"),
            Check::Allowed
        );
        assert!(url_check(&p, ResourceKind::FormAction, "https://x.example/post").is_blocked());
    }

    #[test]
    fn all_enforced_policies_must_allow_and_report_only_is_separate() {
        let p = set(
            &["script-src a.example b.example", "script-src a.example"],
            &["script-src 'none'"],
        );
        let (enforced, report) = p.check_url(
            ResourceKind::Script,
            &u("https://a.example/x.js"),
            &u(PAGE),
            ElementAttrs::default(),
        );
        assert_eq!(enforced, Check::Allowed);
        assert!(report.is_blocked(), "the report-only policy would block it");
        let (enforced, _) = p.check_url(
            ResourceKind::Script,
            &u("https://b.example/x.js"),
            &u(PAGE),
            ElementAttrs::default(),
        );
        assert_eq!(
            enforced,
            Check::Blocked {
                directive: "script-src".into(),
                policy: 1
            }
        );
    }

    #[test]
    fn nonces_and_integrity_hashes_admit_external_scripts() {
        let p = set(&["script-src 'nonce-abc' 'sha384-HASH'"], &[]);
        let allow = |el: ElementAttrs| {
            p.check_url(
                ResourceKind::Script,
                &u("https://cdn.example/a.js"),
                &u(PAGE),
                el,
            )
            .0
        };
        assert_eq!(
            allow(ElementAttrs {
                nonce: Some("abc"),
                integrity: None
            }),
            Check::Allowed
        );
        assert!(
            allow(ElementAttrs {
                nonce: Some("other"),
                integrity: None
            })
            .is_blocked()
        );
        assert_eq!(
            allow(ElementAttrs {
                nonce: None,
                integrity: Some("sha384-HASH sha512-x")
            }),
            Check::Allowed
        );
        assert!(
            allow(ElementAttrs {
                nonce: None,
                integrity: Some("sha256-HASH")
            })
            .is_blocked()
        );
        assert!(allow(ElementAttrs::default()).is_blocked());
    }

    #[test]
    fn strict_dynamic_ignores_host_sources_for_parser_inserted_scripts() {
        let p = set(
            &["script-src 'nonce-abc' 'strict-dynamic' https://cdn.example 'self'"],
            &[],
        );
        let check = |nonce: Option<&str>| {
            p.check_url(
                ResourceKind::Script,
                &u("https://cdn.example/a.js"),
                &u(PAGE),
                ElementAttrs {
                    nonce,
                    integrity: None,
                },
            )
            .0
        };
        assert_eq!(check(Some("abc")), Check::Allowed);
        assert!(check(None).is_blocked());
        // Stylesheets are not affected by 'strict-dynamic'.
        let styles = set(&["style-src https://cdn.example"], &[]);
        assert_eq!(
            url_check(
                &styles,
                ResourceKind::Stylesheet,
                "https://cdn.example/a.css"
            ),
            Check::Allowed
        );
    }

    #[test]
    fn inline_blocks_follow_unsafe_inline_nonce_and_hash_rules() {
        let body = "alert(1)";
        let hash =
            base64::engine::general_purpose::STANDARD.encode(Sha256::digest(body.as_bytes()));
        let inline = |policy: &str, nonce: Option<&str>| {
            set(&[policy], &[])
                .check_inline(ResourceKind::Script, body, nonce)
                .0
        };
        assert!(inline("script-src 'self'", None).is_blocked());
        assert_eq!(inline("script-src 'unsafe-inline'", None), Check::Allowed);
        assert_eq!(inline("script-src 'nonce-n1'", Some("n1")), Check::Allowed);
        assert!(inline("script-src 'nonce-n1'", Some("n2")).is_blocked());
        assert_eq!(
            inline(&format!("script-src 'sha256-{hash}'"), None),
            Check::Allowed
        );
        assert!(inline("script-src 'sha256-AAAA'", None).is_blocked());
        // 'unsafe-inline' is ignored when a nonce or hash is present, and by 'strict-dynamic'.
        assert!(inline("script-src 'unsafe-inline' 'nonce-n1'", None).is_blocked());
        assert!(inline("script-src 'unsafe-inline' 'strict-dynamic'", None).is_blocked());
        // Styles use style-src with the same rules; no governing directive means no verdict.
        let styles = set(&["style-src 'unsafe-inline'"], &[]);
        assert_eq!(
            styles.check_inline(ResourceKind::Stylesheet, "a{}", None).0,
            Check::Allowed
        );
        assert_eq!(
            styles.check_inline(ResourceKind::Script, "x", None).0,
            Check::NoPolicy
        );
    }

    #[test]
    fn object_and_worker_chains() {
        let p = set(
            &["default-src 'none'; worker-src blob:; script-src a.example"],
            &[],
        );
        assert!(url_check(&p, ResourceKind::Object, "https://site.example/o.swf").is_blocked());
        assert_eq!(
            url_check(&p, ResourceKind::Worker, "blob:https://site.example/uuid"),
            Check::Allowed
        );
        let p = set(&["script-src a.example"], &[]);
        assert_eq!(
            url_check(&p, ResourceKind::Worker, "https://a.example/w.js"),
            Check::Allowed
        );
    }
}

#[cfg(test)]
mod attribute_tests {
    use super::*;

    #[test]
    fn attributes_need_unsafe_inline_and_ignore_nonces() {
        let check = |policy: &str, kind| {
            PolicySet::new(&[policy.to_string()], &[])
                .check_inline(kind, "x", Some("n"))
                .0
        };
        assert_eq!(
            check("style-src 'unsafe-inline'", ResourceKind::StyleAttr),
            Check::Allowed
        );
        assert!(check("style-src 'self'", ResourceKind::StyleAttr).is_blocked());
        assert!(
            check(
                "style-src 'unsafe-inline' 'nonce-n'",
                ResourceKind::StyleAttr
            )
            .is_blocked()
        );
        // A more specific -attr directive wins.
        assert_eq!(
            check(
                "style-src 'self'; style-src-attr 'unsafe-inline'",
                ResourceKind::StyleAttr
            ),
            Check::Allowed
        );
        assert!(check("script-src 'self'", ResourceKind::ScriptAttr).is_blocked());
        assert_eq!(
            check("img-src a", ResourceKind::ScriptAttr),
            Check::NoPolicy
        );
    }
}
