//! Documentation of every rule, served by `auditor explain <rule_id>`.

use crate::Severity;

pub struct Rule {
    pub id: &'static str,
    pub severity: Severity,
    pub summary: &'static str,
    pub explanation: &'static str,
}

pub const RULES: &[Rule] = &[
    Rule {
        id: "broken-link",
        severity: Severity::Error,
        summary: "A link or sitemap entry points to something that does not exist.",
        explanation: "The URL answered 404, 410, 500, 502 or 504, the host does not exist (NXDOMAIN), the connection was refused, or the redirect chain loops or is too long. Server errors are retried twice before they are reported. On hosts of the audited scope, any status other than 2xx/3xx is reported here. `evidence` holds every request made and the redirect chain. `preconnect` and `dns-prefetch` link hints are not references, and the Cloudflare email-protection link (`/cdn-cgi/l/email-protection`) is skipped because scripts rewrite it.",
    },
    Rule {
        id: "tls-error",
        severity: Severity::Warning,
        summary: "The certificate of an https URL failed validation.",
        explanation: "Subtypes: `tls-expired`, `tls-hostname-mismatch`, `tls-untrusted` (unknown issuer or incomplete chain). Link verification never skips TLS validation. A certificate can be trusted for the run with `--cacert`. Note that some browsers repair an incomplete chain by downloading the missing intermediate certificate, so visitors may not notice a `tls-untrusted` server that curl and other clients reject.",
    },
    Rule {
        id: "uncertain-link",
        severity: Severity::Info,
        summary: "A third party answered in a way that neither proves nor disproves the link.",
        explanation: "Statuses such as 401, 403, 405, 429, 503 or 999, timeouts and resolver failures on external hosts may come from antibot or antiscraping protection or from a real failure. Check the link once in a browser; if it works, add its host or URL to the allow list (the finding contains a ready-to-paste entry) so it is not requested again. A sample of these links is rechecked in a real browser when a browser backend is available.",
    },
    Rule {
        id: "host-unverified",
        severity: Severity::Info,
        summary: "Many URLs of one host were not requested because the host kept answering `uncertain`.",
        explanation: "After five consecutive `uncertain` answers from an external host the auditor stops requesting it for the rest of the run, so as not to hammer a host that rejects it. The remaining URLs of that host are listed in one finding instead of one per URL; every URL keeps its own record in `links` with subtype `host-circuit-open`. If the host works in a browser, add it to the allow list.",
    },
    Rule {
        id: "http-outdated",
        severity: Severity::Warning,
        summary: "An `http://` link fails, but the same URL over `https://` works.",
        explanation: "Usually an old link that still points to `http` after the target moved to `https`. The https URL is only requested when the http one fails. No content comparison is made: the http version failed, so a successful https answer is the evidence.",
    },
    Rule {
        id: "insecure-link",
        severity: Severity::Low,
        summary: "A reference uses `http://`.",
        explanation: "Severity rises on an https page: high for active content (script, stylesheet, iframe, form action) and warning for passive content (images, media, og: images), because browsers block or flag mixed content. Anchors stay low. Loopback and private-range hosts are never reported.",
    },
    Rule {
        id: "scheme-mismatch",
        severity: Severity::Warning,
        summary: "A sitemap, canonical, hreflang or og: URL of the audited site uses a different scheme than the scope.",
        explanation: "For example `http://` URLs in the sitemap of an https site.",
    },
    Rule {
        id: "scope-plain-http",
        severity: Severity::Warning,
        summary: "The audited site answers over plain http without redirecting to https.",
        explanation: "One request to `http://<host>/` per scope origin that uses default ports. Loopback and private hosts are skipped.",
    },
    Rule {
        id: "redirect",
        severity: Severity::Low,
        summary: "A link goes through a permanent redirect (301/308).",
        explanation: "Link directly to the final URL.",
    },
    Rule {
        id: "redirect-chain-long",
        severity: Severity::Low,
        summary: "A link goes through more than three redirects.",
        explanation: "Link directly to the final URL.",
    },
    Rule {
        id: "redirect-downgrade",
        severity: Severity::Warning,
        summary: "A redirect goes from https to http.",
        explanation: "The chain leaves a secure connection.",
    },
    Rule {
        id: "denied-reference",
        severity: Severity::Error,
        summary: "A URL matches an entry of the deny list.",
        explanation: "Matched without any request against sitemap `<loc>` entries, in-scope URLs found by the crawl and every reference extracted from pages. The severity can be set per entry. Typical uses: a `/draft/**` page that was published, or a site that must no longer be referenced.",
    },
    Rule {
        id: "unsupported-scheme",
        severity: Severity::Low,
        summary: "An `href` uses `ftp:`, `file:`, `data:` or `javascript:`.",
        explanation: "These links cannot be verified and are rarely intended.",
    },
    Rule {
        id: "invalid-url",
        severity: Severity::Warning,
        summary: "A sitemap `<loc>` is not a valid http(s) URL.",
        explanation: "The entry is ignored.",
    },
    Rule {
        id: "invalid-sitemap",
        severity: Severity::Error,
        summary: "A sitemap could not be parsed.",
        explanation: "The document is not valid XML or its root is neither `urlset` nor `sitemapindex`. Gzip-compressed sitemaps are not supported yet.",
    },
];

pub fn get(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique() {
        let mut ids: Vec<_> = RULES.iter().map(|r| r.id).collect();
        ids.sort_unstable();
        let n = ids.len();
        ids.dedup();
        assert_eq!(n, ids.len());
    }
}
