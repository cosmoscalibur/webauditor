//! Classification of an HTTP outcome. Uses only status and error, nothing else.
//!
//! A healthy link answers 2xx; a dead link answers "not found" or fails in a
//! clear way. Anything else is `Uncertain`: a third party may be rejecting the
//! auditor (antibot/antiscraping) or may really be failing.

use crate::client::TransportError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Ok,
    Broken(String),
    Uncertain(String),
}

pub fn classify_status(code: u16) -> Outcome {
    match code {
        200..=299 => Outcome::Ok,
        404 => Outcome::Broken("not-found".into()),
        410 => Outcome::Broken("gone".into()),
        500 => Outcome::Broken("server-error".into()),
        502 => Outcome::Broken("bad-gateway".into()),
        504 => Outcome::Broken("gateway-timeout".into()),
        other => Outcome::Uncertain(format!("status-{other}")),
    }
}

pub fn classify_error(e: &TransportError) -> Outcome {
    match e {
        TransportError::Timeout => Outcome::Uncertain("timeout".into()),
        TransportError::ConnectionRefused => Outcome::Broken("connection-refused".into()),
        TransportError::Dns { nxdomain: true } => Outcome::Broken("dns-nxdomain".into()),
        TransportError::Dns { nxdomain: false } => Outcome::Uncertain("dns-failure".into()),
        TransportError::Tls(sub) => match *sub {
            "tls-expired" | "tls-hostname-mismatch" | "tls-untrusted" => {
                Outcome::Broken((*sub).into())
            }
            other => Outcome::Uncertain(other.into()),
        },
        TransportError::BudgetExhausted => Outcome::Uncertain("budget-exhausted".into()),
        TransportError::Other(_) => Outcome::Uncertain("connection-error".into()),
    }
}

/// Statuses followed as redirects.
pub fn is_redirect(code: u16) -> bool {
    matches!(code, 301 | 302 | 303 | 307 | 308)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn statuses() {
        assert_eq!(classify_status(200), Outcome::Ok);
        assert_eq!(classify_status(204), Outcome::Ok);
        for (code, sub) in [
            (404, "not-found"),
            (410, "gone"),
            (500, "server-error"),
            (502, "bad-gateway"),
            (504, "gateway-timeout"),
        ] {
            assert_eq!(classify_status(code), Outcome::Broken(sub.into()));
        }
        for code in [401, 403, 405, 429, 503, 999, 304, 100] {
            assert_eq!(
                classify_status(code),
                Outcome::Uncertain(format!("status-{code}"))
            );
        }
    }

    #[test]
    fn errors() {
        assert_eq!(
            classify_error(&TransportError::ConnectionRefused),
            Outcome::Broken("connection-refused".into())
        );
        assert_eq!(
            classify_error(&TransportError::Dns { nxdomain: true }),
            Outcome::Broken("dns-nxdomain".into())
        );
        assert_eq!(
            classify_error(&TransportError::Dns { nxdomain: false }),
            Outcome::Uncertain("dns-failure".into())
        );
        assert_eq!(
            classify_error(&TransportError::Tls("tls-expired")),
            Outcome::Broken("tls-expired".into())
        );
        assert_eq!(
            classify_error(&TransportError::Tls("tls-handshake")),
            Outcome::Uncertain("tls-handshake".into())
        );
        assert_eq!(
            classify_error(&TransportError::Timeout),
            Outcome::Uncertain("timeout".into())
        );
        assert_eq!(
            classify_error(&TransportError::Other("reset".into())),
            Outcome::Uncertain("connection-error".into())
        );
    }

    #[test]
    fn dns_text() {
        assert!(crate::client::dns_text_is_nxdomain(
            "dns error: failed to lookup address information: Name or service not known"
        ));
        assert!(!crate::client::dns_text_is_nxdomain(
            "dns error: failed to lookup address information: Temporary failure in name resolution"
        ));
    }
}
