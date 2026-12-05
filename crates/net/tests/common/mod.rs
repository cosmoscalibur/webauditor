#![allow(dead_code)]

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use auditor_net::{
    client::{ClientOptions, HttpClient},
    verify::{Verifier, VerifierConfig},
};
use auditor_policy::Scope;
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    response::Response,
};
use url::Url;

#[derive(Debug, Clone)]
pub struct Req {
    pub method: String,
    pub path: String,
    pub user_agent: Option<String>,
    pub auditor: Option<String>,
}

#[derive(Clone)]
pub struct Site {
    pub log: Arc<Mutex<Vec<Req>>>,
    /// Base URL of the other fixture, used for "external" links in pages.
    pub ext: String,
    /// Base URL of this fixture.
    pub base: String,
}

pub struct Fixture {
    pub site: Site,
    pub addr: SocketAddr,
}

impl Fixture {
    pub fn url(&self, path: &str) -> Url {
        Url::parse(&format!("{}{path}", self.site.base)).unwrap()
    }

    pub fn requests(&self) -> Vec<Req> {
        self.site.log.lock().unwrap().clone()
    }

    pub fn count(&self, path: &str) -> usize {
        self.requests().iter().filter(|r| r.path == path).count()
    }
}

fn html(body: String) -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Body::from(body))
        .unwrap()
}

fn status(code: u16) -> Response {
    Response::builder()
        .status(StatusCode::from_u16(code).unwrap())
        .body(Body::empty())
        .unwrap()
}

fn redirect(code: u16, to: &str) -> Response {
    Response::builder()
        .status(StatusCode::from_u16(code).unwrap())
        .header(header::LOCATION, to)
        .body(Body::empty())
        .unwrap()
}

fn page(path: &str, site: &Site) -> Option<String> {
    let ext = &site.ext;
    Some(match path {
        "/page/home" => format!(
            r#"<!doctype html><html><head><title>Home</title></head><body>
<nav><a href="/ok">Menu ok</a></nav>
<h2>Docs</h2>
<p><a href="/missing">Broken internal</a> <a href="/redir301">Old</a></p>
<a href="{ext}/ok">ext ok</a>
<a href="{ext}/forbidden">ext forbidden</a>
<a href="{ext}/missing">ext missing</a>
<footer><a href="/ok">Footer ok</a></footer></body></html>"#
        ),
        "/page/second" => format!(
            r#"<!doctype html><html><body>
<a href="/ok">ok</a> <a href="/missing">gone</a> <a href="{ext}/ok">ext ok</a>
<a href="javascript:void(0)">js</a>
</body></html>"#
        ),
        "/page/linkext" => format!("<html><body><a href=\"{ext}/ok\">link</a></body></html>"),
        "/draft/secret" | "/private/x" => {
            "<html><body><a href=\"/ok\">x</a></body></html>".to_string()
        }
        _ => return None,
    })
}

fn log_request(site: &Site, req: Request) -> (Method, String) {
    let header_of = |name: &str| {
        req.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let logged = Req {
        method: req.method().to_string(),
        path: req.uri().path().to_string(),
        user_agent: header_of("user-agent"),
        auditor: header_of("x-auditor"),
    };
    let out = (req.method().clone(), logged.path.clone());
    site.log.lock().unwrap().push(logged);
    out
}

async fn handle(State(site): State<Site>, req: Request) -> Response {
    let (method, path) = log_request(&site, req);
    if let Some(body) = page(&path, &site) {
        return html(body);
    }
    match path.as_str() {
        "/ok" => html("ok".into()),
        "/missing" => status(404),
        "/gone" => status(410),
        "/err500" => status(500),
        "/err503" => status(503),
        "/forbidden" => status(403),
        "/teapot999" => status(999),
        "/ratelimited" => Response::builder()
            .status(429)
            .header(header::RETRY_AFTER, HeaderValue::from_static("0"))
            .body(Body::empty())
            .unwrap(),
        "/head405" => {
            if method == Method::HEAD {
                status(405)
            } else {
                html("ok".into())
            }
        }
        "/redir301" => redirect(301, "/ok"),
        "/redir302" => redirect(302, "/ok"),
        "/to-missing" => redirect(301, "/missing"),
        "/chain1" => redirect(302, "/chain2"),
        "/chain2" => redirect(302, "/chain3"),
        "/chain3" => redirect(302, "/chain4"),
        "/chain4" => redirect(302, "/ok"),
        "/loop-a" => redirect(302, "/loop-b"),
        "/loop-b" => redirect(302, "/loop-a"),
        "/slow" => {
            tokio::time::sleep(Duration::from_secs(3)).await;
            html("slow".into())
        }
        "/robots.txt" => Response::builder()
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::from("User-agent: *\nDisallow: /private/\n"))
            .unwrap(),
        "/sitemap.xml" => {
            let base = &site.base;
            xml(format!(
                "<?xml version=\"1.0\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n<url><loc>{base}/page/home</loc></url>\n<url><loc>{base}/page/second</loc></url>\n<url><loc>{base}/draft/secret</loc></url>\n<url><loc>{base}/private/x</loc></url>\n</urlset>"
            ))
        }
        "/sitemap-index.xml" => {
            let base = &site.base;
            xml(format!(
                "<sitemapindex xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\"><sitemap><loc>{base}/sitemap.xml</loc></sitemap></sitemapindex>"
            ))
        }
        _ => status(404),
    }
}

fn xml(body: String) -> Response {
    Response::builder()
        .header(header::CONTENT_TYPE, "application/xml")
        .body(Body::from(body))
        .unwrap()
}

/// Starts a plain-HTTP fixture on `127.0.0.1`. Its own links use `127.0.0.1`;
/// `ext` is the base URL used for links to the other fixture.
pub async fn start(ext: &str) -> Fixture {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let site = Site {
        log: Arc::new(Mutex::new(Vec::new())),
        ext: ext.to_string(),
        base: format!("http://127.0.0.1:{}", addr.port()),
    };
    let app = Router::new().fallback(handle).with_state(site.clone());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    Fixture { site, addr }
}

/// The "external" fixture is reached through the name `localhost`, so that it
/// differs from the scope host (`127.0.0.1`) for host-based lists.
pub async fn start_external() -> (Fixture, String) {
    let f = start("").await;
    let base = format!("http://localhost:{}", f.addr.port());
    (f, base)
}

pub fn fast_config() -> VerifierConfig {
    VerifierConfig {
        backoff_base: Duration::from_millis(5),
        retry_after_cap: Duration::from_millis(5),
        host_gap: Duration::from_millis(0),
        ..VerifierConfig::default()
    }
}

pub fn test_client_options() -> ClientOptions {
    ClientOptions {
        use_env_proxy: false,
        timeout: Duration::from_millis(800),
        ..ClientOptions::default()
    }
}

pub fn verifier(scope: &[&str], cfg: VerifierConfig) -> Verifier {
    let client = HttpClient::new(&test_client_options()).unwrap();
    let origins = scope.iter().map(|s| Url::parse(s).unwrap()).collect();
    Verifier::new(client, Scope::new(origins), cfg)
}

pub mod pki {
    use super::*;
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
        date_time_ymd,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use tokio_rustls::TlsAcceptor;

    pub struct Ca {
        pub der: CertificateDer<'static>,
        issuer: Issuer<'static, KeyPair>,
    }

    pub fn new_ca() -> Ca {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "test ca");
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = params.self_signed(&key).unwrap();
        Ca {
            der: cert.der().clone(),
            issuer: Issuer::new(params, key),
        }
    }

    impl Ca {
        /// Leaf certificate for `sans`; `expired` backdates the validity.
        pub fn leaf(
            &self,
            sans: &[&str],
            expired: bool,
        ) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
            let key = KeyPair::generate().unwrap();
            let mut params =
                CertificateParams::new(sans.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                    .unwrap();
            if expired {
                params.not_before = date_time_ymd(2000, 1, 1);
                params.not_after = date_time_ymd(2001, 1, 1);
            }
            let cert = params.signed_by(&key, &self.issuer).unwrap();
            (
                cert.der().clone(),
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
        }
    }

    /// HTTPS-only fixture on `localhost`; plain HTTP bytes make the handshake fail.
    pub async fn start_tls(cert: CertificateDer<'static>, key: PrivateKeyDer<'static>) -> Fixture {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let site = Site {
            log: Arc::new(Mutex::new(Vec::new())),
            ext: String::new(),
            base: format!("https://localhost:{}", addr.port()),
        };
        let app = Router::new().fallback(handle).with_state(site.clone());
        tokio::spawn(async move {
            loop {
                let (tcp, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                let app = app.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let io = hyper_util::rt::TokioIo::new(tls);
                    let svc = hyper_util::service::TowerToHyperService::new(app);
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(io, svc)
                    .await;
                });
            }
        });
        Fixture { site, addr }
    }
}
