//! Turns what the browser observed into a recheck outcome.
//!
//! Same expectations as the static pipeline (`auditor_net::classify`), plus
//! two browser-specific rules: Chromium `net::ERR_*` names map to the same
//! subtypes, and a final document on another registrable domain is never
//! trusted (interstitials and challenges live on third-party hosts).

use auditor_net::{
    classify::{Outcome, classify_status},
    recheck::RecheckOutcome,
};
use url::{Host, Url};

#[derive(Debug, Clone)]
pub struct Observation {
    pub requested: Url,
    pub final_url: Option<Url>,
    /// Status of the final main-frame document response.
    pub status: Option<u16>,
    /// `net::ERR_*` text of a failed navigation.
    pub error_text: Option<String>,
    pub timed_out: bool,
}

/// `example.co.uk` for `www.example.co.uk`; the address itself for IPs and
/// single-label hosts.
pub fn registrable_domain(url: &Url) -> Option<String> {
    match url.host()? {
        Host::Domain(d) => {
            let d = d.trim_end_matches('.').to_ascii_lowercase();
            Some(psl::domain_str(&d).unwrap_or(&d).to_string())
        }
        Host::Ipv4(ip) => Some(ip.to_string()),
        Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

fn error_outcome(text: &str) -> RecheckOutcome {
    match text.strip_prefix("net::").unwrap_or(text) {
        "ERR_NAME_NOT_RESOLVED" => RecheckOutcome::Broken("dns-nxdomain".into()),
        "ERR_CONNECTION_REFUSED" => RecheckOutcome::Broken("connection-refused".into()),
        "ERR_CERT_DATE_INVALID" => RecheckOutcome::Broken("tls-expired".into()),
        "ERR_CERT_COMMON_NAME_INVALID" => RecheckOutcome::Broken("tls-hostname-mismatch".into()),
        "ERR_CERT_AUTHORITY_INVALID" => RecheckOutcome::Broken("tls-untrusted".into()),
        _ => RecheckOutcome::Uncertain,
    }
}

pub fn classify(obs: &Observation) -> RecheckOutcome {
    if obs.timed_out {
        return RecheckOutcome::Uncertain;
    }
    if let Some(text) = &obs.error_text {
        return error_outcome(text);
    }
    let (Some(status), Some(final_url)) = (obs.status, &obs.final_url) else {
        return RecheckOutcome::Uncertain;
    };
    if registrable_domain(&obs.requested) != registrable_domain(final_url) {
        return RecheckOutcome::Uncertain;
    }
    match classify_status(status) {
        Outcome::Ok => RecheckOutcome::Ok,
        Outcome::Broken(sub) => RecheckOutcome::Broken(sub),
        Outcome::Uncertain(_) => RecheckOutcome::Uncertain,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    fn obs(requested: &str, final_url: Option<&str>, status: Option<u16>) -> Observation {
        Observation {
            requested: u(requested),
            final_url: final_url.map(u),
            status,
            error_text: None,
            timed_out: false,
        }
    }

    #[test]
    fn registrable_domains() {
        let d = |s: &str| registrable_domain(&u(s)).unwrap();
        assert_eq!(d("https://www.itau.co/x"), "itau.co");
        assert_eq!(d("https://banco.itau.co/"), "itau.co");
        assert_eq!(d("https://a.b.example.co.uk/"), "example.co.uk");
        assert_eq!(d("https://example.com./"), "example.com");
        assert_eq!(d("http://127.0.0.1:8080/"), "127.0.0.1");
        assert_eq!(d("http://localhost/"), "localhost");
    }

    #[test]
    fn same_site_statuses_follow_the_static_table() {
        let ok = obs(
            "https://a.example/x",
            Some("https://www.a.example/y"),
            Some(200),
        );
        assert_eq!(classify(&ok), RecheckOutcome::Ok);
        let nf = obs(
            "https://a.example/x",
            Some("https://a.example/x"),
            Some(404),
        );
        assert_eq!(classify(&nf), RecheckOutcome::Broken("not-found".into()));
        let forbidden = obs(
            "https://a.example/x",
            Some("https://a.example/x"),
            Some(403),
        );
        assert_eq!(classify(&forbidden), RecheckOutcome::Uncertain);
    }

    #[test]
    fn a_final_page_on_another_domain_is_never_trusted() {
        for target in [
            "https://challenges.cloudflare.com/turnstile",
            "https://geo.captcha-delivery.com/captcha",
            "https://www.google.com/",
            "https://x.com/i/onboarding",
        ] {
            let o = obs("https://a.example/x", Some(target), Some(200));
            assert_eq!(classify(&o), RecheckOutcome::Uncertain, "{target}");
        }
    }

    #[test]
    fn navigation_errors_map_to_static_subtypes() {
        let mut o = obs("https://a.example/", None, None);
        for (text, expected) in [
            (
                "net::ERR_NAME_NOT_RESOLVED",
                RecheckOutcome::Broken("dns-nxdomain".into()),
            ),
            (
                "net::ERR_CONNECTION_REFUSED",
                RecheckOutcome::Broken("connection-refused".into()),
            ),
            (
                "net::ERR_CERT_DATE_INVALID",
                RecheckOutcome::Broken("tls-expired".into()),
            ),
            (
                "net::ERR_CERT_COMMON_NAME_INVALID",
                RecheckOutcome::Broken("tls-hostname-mismatch".into()),
            ),
            (
                "net::ERR_CERT_AUTHORITY_INVALID",
                RecheckOutcome::Broken("tls-untrusted".into()),
            ),
            ("net::ERR_CONNECTION_RESET", RecheckOutcome::Uncertain),
            (
                "net::ERR_TUNNEL_CONNECTION_FAILED",
                RecheckOutcome::Uncertain,
            ),
            ("net::ERR_ABORTED", RecheckOutcome::Uncertain),
        ] {
            o.error_text = Some(text.into());
            assert_eq!(classify(&o), expected, "{text}");
        }
    }

    #[test]
    fn missing_response_and_timeouts_are_uncertain() {
        assert_eq!(
            classify(&obs("https://a.example/", None, None)),
            RecheckOutcome::Uncertain
        );
        let mut o = obs("https://a.example/", Some("https://a.example/"), Some(200));
        o.timed_out = true;
        assert_eq!(classify(&o), RecheckOutcome::Uncertain);
    }
}
