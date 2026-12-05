//! HTTP client: browser-style User-Agent, manual redirects, classified errors.

use std::{error::Error as StdError, fmt, sync::Arc, time::Duration};

use reqwest::{
    Method,
    header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, LOCATION, RETRY_AFTER},
    redirect,
};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use url::Url;

/// Browser-style User-Agent used for every request. Refresh with each release.
pub const BROWSER_USER_AGENT: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";

/// Header that lets site operators tell auditor traffic apart in their logs.
pub const AUDITOR_HEADER: (&str, &str) = (
    "x-auditor",
    concat!("webauditor/", env!("CARGO_PKG_VERSION")),
);

#[derive(Clone)]
pub struct ClientOptions {
    pub user_agent: String,
    /// Extra headers sent with every request.
    pub extra_headers: Vec<(String, String)>,
    /// Trusted in addition to the bundled web PKI roots.
    pub extra_roots: Vec<CertificateDer<'static>>,
    pub timeout: Duration,
    pub connect_timeout: Duration,
    /// Honor `HTTP(S)_PROXY`/`NO_PROXY`.
    pub use_env_proxy: bool,
}

impl Default for ClientOptions {
    fn default() -> Self {
        ClientOptions {
            user_agent: BROWSER_USER_AGENT.to_string(),
            extra_headers: Vec::new(),
            extra_roots: Vec::new(),
            timeout: Duration::from_secs(20),
            connect_timeout: Duration::from_secs(10),
            use_env_proxy: true,
        }
    }
}

pub fn load_pem_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid PEM certificate: {e}"))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    Timeout,
    ConnectionRefused,
    /// `nxdomain`: the name does not exist (as opposed to a resolver failure).
    Dns {
        nxdomain: bool,
    },
    /// `tls-expired`, `tls-hostname-mismatch`, `tls-untrusted`, `tls-handshake`.
    Tls(&'static str),
    BudgetExhausted,
    Other(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Timeout => f.write_str("timeout"),
            TransportError::ConnectionRefused => f.write_str("connection refused"),
            TransportError::Dns { nxdomain: true } => f.write_str("dns: name does not exist"),
            TransportError::Dns { nxdomain: false } => f.write_str("dns: resolver failure"),
            TransportError::Tls(s) => write!(f, "tls: {s}"),
            TransportError::BudgetExhausted => f.write_str("request budget exhausted"),
            TransportError::Other(s) => f.write_str(s),
        }
    }
}

#[derive(Default)]
struct Found {
    tls: Option<&'static str>,
    refused: bool,
}

fn tls_subtype(err: &rustls::Error) -> &'static str {
    use rustls::{CertificateError as C, Error as E};
    match err {
        E::InvalidCertificate(c) => match c {
            C::Expired | C::ExpiredContext { .. } => "tls-expired",
            C::NotValidForName | C::NotValidForNameContext { .. } => "tls-hostname-mismatch",
            _ => "tls-untrusted",
        },
        _ => "tls-handshake",
    }
}

fn walk(e: &(dyn StdError + 'static), found: &mut Found, text: &mut Vec<String>) {
    text.push(e.to_string());
    if let Some(r) = e.downcast_ref::<rustls::Error>() {
        found.tls.get_or_insert(tls_subtype(r));
    }
    if let Some(io) = e.downcast_ref::<std::io::Error>() {
        if io.kind() == std::io::ErrorKind::ConnectionRefused {
            found.refused = true;
        }
        if let Some(inner) = io.get_ref() {
            walk(inner, found, text);
        }
    }
    if let Some(src) = e.source() {
        walk(src, found, text);
    }
}

/// Whether resolver error text says the name does not exist.
pub fn dns_text_is_nxdomain(text: &str) -> bool {
    let t = text.to_ascii_lowercase();
    [
        "name or service not known",
        "no address associated with hostname",
        "nodename nor servname provided",
        "no such host",
        "nxdomain",
    ]
    .iter()
    .any(|needle| t.contains(needle))
}

impl TransportError {
    pub fn from_reqwest(e: &reqwest::Error) -> TransportError {
        if e.is_timeout() {
            return TransportError::Timeout;
        }
        let mut found = Found::default();
        let mut text = Vec::new();
        walk(e, &mut found, &mut text);
        if let Some(sub) = found.tls {
            return TransportError::Tls(sub);
        }
        if found.refused {
            return TransportError::ConnectionRefused;
        }
        let joined = text.join(": ");
        let lower = joined.to_ascii_lowercase();
        if lower.contains("dns error") || lower.contains("failed to lookup address") {
            return TransportError::Dns {
                nxdomain: dns_text_is_nxdomain(&joined),
            };
        }
        TransportError::Other(joined)
    }
}

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    pub location: Option<String>,
    pub retry_after: Option<Duration>,
    pub content_type: Option<String>,
    /// Every response header, names lowercased, one entry per occurrence.
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

#[derive(Clone)]
pub struct HttpClient {
    inner: reqwest::Client,
}

impl HttpClient {
    pub fn new(opts: &ClientOptions) -> Result<HttpClient, String> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for cert in &opts.extra_roots {
            roots
                .add(cert.clone())
                .map_err(|e| format!("cannot trust extra CA: {e}"))?;
        }
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];

        let mut headers = HeaderMap::new();
        headers.insert(
            ACCEPT,
            HeaderValue::from_static(
                "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            ),
        );
        headers.insert(
            HeaderName::from_static(AUDITOR_HEADER.0),
            HeaderValue::from_static(AUDITOR_HEADER.1),
        );
        for (name, value) in &opts.extra_headers {
            headers.insert(
                HeaderName::from_bytes(name.as_bytes())
                    .map_err(|e| format!("header `{name}`: {e}"))?,
                HeaderValue::from_str(value).map_err(|e| format!("header `{name}`: {e}"))?,
            );
        }
        let mut builder = reqwest::Client::builder()
            .use_preconfigured_tls(tls)
            .user_agent(&opts.user_agent)
            .default_headers(headers)
            .redirect(redirect::Policy::none())
            .timeout(opts.timeout)
            .connect_timeout(opts.connect_timeout);
        if !opts.use_env_proxy {
            builder = builder.no_proxy();
        }
        Ok(HttpClient {
            inner: builder.build().map_err(|e| e.to_string())?,
        })
    }

    /// Sends one request. With `body_cap`, up to that many body bytes are read.
    pub async fn send(
        &self,
        method: Method,
        url: &Url,
        body_cap: Option<usize>,
    ) -> Result<Response, TransportError> {
        self.send_with(method, url, body_cap, &[]).await
    }

    /// Like `send`, with extra request headers (conditional requests).
    pub async fn send_with(
        &self,
        method: Method,
        url: &Url,
        body_cap: Option<usize>,
        extra: &[(String, String)],
    ) -> Result<Response, TransportError> {
        let mut request = self.inner.request(method, url.clone());
        for (name, value) in extra {
            request = request.header(name.as_str(), value.as_str());
        }
        let mut resp = request
            .send()
            .await
            .map_err(|e| TransportError::from_reqwest(&e))?;
        let header = |name| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let location = header(LOCATION);
        let content_type = header(CONTENT_TYPE);
        let retry_after = header(RETRY_AFTER)
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        let status = resp.status().as_u16();
        let headers: Vec<(String, String)> = resp
            .headers()
            .iter()
            .filter_map(|(k, v)| {
                Some((
                    k.as_str().to_ascii_lowercase(),
                    v.to_str().ok()?.to_string(),
                ))
            })
            .collect();
        let mut body = None;
        if let Some(cap) = body_cap {
            let mut buf = Vec::new();
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        buf.extend_from_slice(&chunk);
                        if buf.len() >= cap {
                            buf.truncate(cap);
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => return Err(TransportError::from_reqwest(&e)),
                }
            }
            body = Some(buf);
        }
        Ok(Response {
            status,
            location,
            retry_after,
            content_type,
            headers,
            body,
        })
    }
}
