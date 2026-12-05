//! Runs against a real Chromium; skipped when none is installed.
//! Point `AUDITOR_BROWSER` at a binary to choose one.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use auditor_browser::{ChromiumOptions, ChromiumRechecker, detect};
use auditor_net::{
    client::BROWSER_USER_AGENT,
    recheck::{RecheckOutcome, Rechecker},
};
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::header,
    response::Response,
};
use url::Url;

/// (path, user-agent, x-auditor) of every request.
type Entry = (String, Option<String>, Option<String>);

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<Entry>>>);

fn record(log: &Log, req: Request) -> (String, String) {
    let header_of = |n: &str| {
        req.headers()
            .get(n)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let path = req.uri().path().to_string();
    log.0.lock().unwrap().push((
        path.clone(),
        header_of("user-agent"),
        header_of("x-auditor"),
    ));
    (path, header_of("host").unwrap_or_default())
}

async fn handle(State(log): State<Log>, req: Request) -> Response {
    let (path, host) = record(&log, req);
    let status = |code: u16| {
        Response::builder()
            .status(code)
            .body(Body::from("body"))
            .unwrap()
    };
    let redirect = |to: String| {
        Response::builder()
            .status(302)
            .header(header::LOCATION, to)
            .body(Body::empty())
            .unwrap()
    };
    match path.as_str() {
        "/ok" => Response::builder()
            .header(header::CONTENT_TYPE, "text/html")
            .body(Body::from(
                "<html><body>ok<img src=\"/pixel.png\"></body></html>",
            ))
            .unwrap(),
        "/missing" => status(404),
        "/forbidden" => status(403),
        "/redir" => redirect("/ok".into()),
        "/cross" => {
            let port = host.rsplit(':').next().unwrap_or("80").to_string();
            redirect(format!("http://localhost:{port}/ok"))
        }
        "/slow" => {
            tokio::time::sleep(Duration::from_secs(4)).await;
            status(200)
        }
        _ => status(404),
    }
}

async fn serve() -> (Url, Log) {
    let log = Log::default();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = Url::parse(&format!(
        "http://127.0.0.1:{}",
        listener.local_addr().unwrap().port()
    ))
    .unwrap();
    let app = Router::new().fallback(handle).with_state(log.clone());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, log)
}

fn rechecker(timeout: Duration) -> Option<ChromiumRechecker> {
    let binary = match detect::find(None) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("skipped: {e}");
            return None;
        }
    };
    let mut opts = ChromiumOptions::new(binary);
    opts.navigation_timeout = timeout;
    Some(ChromiumRechecker::new(opts))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn classifies_real_navigations() {
    let Some(browser) = rechecker(Duration::from_secs(20)) else {
        return;
    };
    let (base, log) = serve().await;
    let url = |p: &str| base.join(p).unwrap();

    assert_eq!(browser.recheck(&url("/ok")).await, RecheckOutcome::Ok);
    assert_eq!(browser.recheck(&url("/redir")).await, RecheckOutcome::Ok);
    assert_eq!(
        browser.recheck(&url("/missing")).await,
        RecheckOutcome::Broken("not-found".into())
    );
    assert_eq!(
        browser.recheck(&url("/forbidden")).await,
        RecheckOutcome::Uncertain
    );
    // 127.0.0.1 -> localhost: another registrable domain is never trusted.
    assert_eq!(
        browser.recheck(&url("/cross")).await,
        RecheckOutcome::Uncertain
    );

    let refused = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    assert_eq!(
        browser
            .recheck(&Url::parse(&format!("http://127.0.0.1:{refused}/x")).unwrap())
            .await,
        RecheckOutcome::Broken("connection-refused".into())
    );
    if std::env::var_os("HTTP_PROXY").is_none() && std::env::var_os("http_proxy").is_none() {
        assert_eq!(
            browser
                .recheck(&Url::parse("http://does-not-exist.invalid/").unwrap())
                .await,
            RecheckOutcome::Broken("dns-nxdomain".into())
        );
    }
    assert_eq!(browser.status_note(), None);

    // Page requests carry the browser-style User-Agent and the identification
    // header; images are disabled, so the page's own pixel is never fetched.
    let log = log.0.lock().unwrap().clone();
    let ok: Vec<_> = log.iter().filter(|(p, ..)| p == "/ok").collect();
    assert!(!ok.is_empty());
    for (_, ua, auditor) in &ok {
        assert_eq!(ua.as_deref(), Some(BROWSER_USER_AGENT));
        assert!(
            auditor
                .as_deref()
                .is_some_and(|v| v.starts_with("webauditor/"))
        );
    }
    assert!(log.iter().all(|(p, ..)| p != "/pixel.png"), "{log:?}");
    // Even the browser's own favicon request uses the same User-Agent.
    assert!(
        log.iter()
            .filter(|(p, ..)| p == "/favicon.ico")
            .all(|(_, ua, _)| ua.as_deref() == Some(BROWSER_USER_AGENT)),
        "{log:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_page_is_uncertain_and_the_browser_keeps_working() {
    let Some(browser) = rechecker(Duration::from_secs(1)) else {
        return;
    };
    let (base, _) = serve().await;
    assert_eq!(
        browser.recheck(&base.join("/slow").unwrap()).await,
        RecheckOutcome::Uncertain
    );
    assert_eq!(
        browser.recheck(&base.join("/ok").unwrap()).await,
        RecheckOutcome::Ok
    );
}

#[tokio::test]
async fn a_binary_that_is_not_a_browser_is_reported_not_fatal() {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let fake = {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.path().join("fake-chrome");
        std::fs::write(&p, "#!/bin/sh\nexit 1\n").unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    };
    #[cfg(not(unix))]
    return;
    #[cfg(unix)]
    {
        let browser = ChromiumRechecker::new(ChromiumOptions::new(fake));
        let url = Url::parse("http://127.0.0.1:9/").unwrap();
        assert_eq!(browser.recheck(&url).await, RecheckOutcome::Uncertain);
        let note = browser.status_note().expect("a note explains the failure");
        assert!(note.contains("browser"), "{note}");
        // Later rechecks do not retry the launch.
        assert_eq!(browser.recheck(&url).await, RecheckOutcome::Uncertain);
    }
}
