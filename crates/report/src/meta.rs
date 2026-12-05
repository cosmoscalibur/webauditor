//! What the report adds to a rule: where it belongs and how much work fixing it is.

use auditor_model::Severity;

/// Report section of a rule.
pub fn category(rule: &str) -> &'static str {
    match rule {
        "broken-link" | "redirect" | "uncertain-link" | "denied-reference" | "host-unverified"
        | "insecure-link" | "http-outdated" | "scheme-mismatch" | "scope-plain-http"
        | "tls-error" | "invalid-sitemap" | "page-not-captured" | "broken-anchor"
        | "html-empty-anchor" => "Links and protocol",
        "csp-violation" | "csp-absent" | "csp-static-blocked" | "unused-allowance" => {
            "Content Security Policy"
        }
        r if r.starts_with("a11y-") => "Accessibility",
        r if r.starts_with("perf-") => "Performance",
        r if r.starts_with("js-") => "JavaScript",
        r if r.starts_with("header-") || r.starts_with("sec-") => "Security headers and markup",
        r if r.starts_with("seo-") || r.starts_with("html-") => "SEO and HTML",
        r if r.starts_with("runtime-") => "Runtime health",
        _ => "Other",
    }
}

/// 1 = minutes in one template or attribute, 2 = a focused change, 3 = a project.
pub fn effort(rule: &str) -> u8 {
    match rule {
        "a11y-static-lang"
        | "a11y-static-title"
        | "a11y-static-img-alt"
        | "a11y-static-link-generic"
        | "a11y-static-iframe-title"
        | "a11y-static-viewport-zoom"
        | "a11y-static-tabindex"
        | "a11y-static-meta-refresh"
        | "a11y-static-motion"
        | "a11y-static-heading-empty"
        | "js-duplicate-url"
        | "js-duplicate-library"
        | "js-version-drift"
        | "js-unused-script"
        | "broken-link"
        | "redirect"
        | "insecure-link"
        | "http-outdated"
        | "denied-reference"
        | "csp-absent"
        | "unused-allowance"
        | "perf-font-display"
        | "perf-image-dimensions"
        | "html-img-dimensions"
        | "html-target-blank"
        | "seo-title-missing"
        | "seo-canonical-missing"
        | "seo-description-missing"
        | "seo-h1-missing" => 1,
        "perf-lcp"
        | "perf-tbt"
        | "perf-cls"
        | "perf-fcp"
        | "perf-third-party-weight"
        | "tls-error"
        | "host-unverified"
        | "perf-http1"
        | "runtime-js-unused"
        | "runtime-css-unused"
        | "csp-static-blocked"
        | "csp-violation"
        | "uncertain-link" => 3,
        _ => 2,
    }
}

pub fn severity_weight(s: Severity) -> f64 {
    match s {
        Severity::Error => 8.0,
        Severity::High => 5.0,
        Severity::Warning => 3.0,
        Severity::Low => 1.5,
        Severity::Info => 0.5,
    }
}

pub fn severity_name(s: Severity) -> &'static str {
    match s {
        Severity::Error => "error",
        Severity::High => "high",
        Severity::Warning => "warning",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

/// Rules whose findings are about a target URL: each distinct target is its own cause.
pub fn is_link_rule(rule: &str) -> bool {
    matches!(
        rule,
        "broken-link"
            | "redirect"
            | "uncertain-link"
            | "denied-reference"
            | "insecure-link"
            | "http-outdated"
            | "scheme-mismatch"
            | "tls-error"
            | "host-unverified"
    )
}

/// Advice for rules whose findings carry none of their own.
pub fn default_fix(rule: &str) -> Option<&'static str> {
    Some(match rule {
        "broken-link" => {
            "Update the link to the new address, or remove it; restore the page if it should exist."
        }
        "redirect" => "Link to the final address so visitors and crawlers skip the redirect.",
        "uncertain-link" => {
            "Open it in a browser: if it works, add it to the allow list; if not, fix or remove it."
        }
        "denied-reference" => "Remove the reference, or publish nothing at this URL.",
        "insecure-link" | "http-outdated" => "Use the https address.",
        "tls-error" => "Fix the certificate chain on that host, or stop linking to it.",
        "host-unverified" => {
            "Check the host by hand; it blocked or failed every automated request."
        }
        "csp-absent" => {
            "Serve a Content Security Policy, starting as Content-Security-Policy-Report-Only."
        }
        "unused-allowance" => "Remove the source from the policy if no page needs it.",
        _ => return None,
    })
}
