//! Full captures against a real Chromium; skipped when none is installed.

use std::time::Duration;

use auditor_browser::{
    CaptureKind, CaptureRequest, ChromiumDriver, ChromiumOptions, ProbeConfig, Profile, detect,
};
use axum::{Router, body::Body, extract::Request, http::header, response::Response};
use url::Url;

async fn handle(req: Request) -> Response {
    let path = req.uri().path().to_string();
    let host = req
        .headers()
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    drop(req);
    let page = |body: &str| {
        Response::builder()
            .header(header::CONTENT_TYPE, "text/html")
            .body(Body::from(body.to_string()))
            .unwrap()
    };
    match path.as_str() {
        "/perf" => page(
            r#"<!doctype html><html lang="en"><head><title>perf</title>
<style>@font-face{font-family:X;src:url(/f.woff2)} h1{font-family:X}</style>
<script src="/blocking.js"></script></head>
<body><h1>Hello</h1><img id="hero" src="/hero.png?delay=300" loading="lazy"><p>text</p></body></html>"#,
        ),
        "/hero.png" => {
            tokio::time::sleep(Duration::from_millis(300)).await;
            // 1x1 PNG
            Response::builder()
                .header(header::CONTENT_TYPE, "image/png")
                .body(Body::from(
                    [
                        0x89u8, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 0x0d, 0x49,
                        0x48, 0x44, 0x52, 0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0, 0x1f, 0x15, 0xc4,
                        0x89, 0, 0, 0, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0xf8, 0xcf,
                        0xc0, 0xf0, 0x1f, 0, 5, 0, 1, 0xff, 0x89, 0x99, 0x3d, 0x1d, 0, 0, 0, 0,
                        0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
                    ]
                    .to_vec(),
                ))
                .unwrap()
        }
        "/coverage" => page(
            r#"<!doctype html><html><head><title>c</title><link rel="stylesheet" href="/c.css"><script src="/c.js"></script></head><body><p class="used">x</p></body></html>"#,
        ),
        "/probe" => page(
            r#"<!doctype html><html><head><title>p</title></head><body>
<div class="chat-box copy-button" style="cursor:pointer"><p class="copy-button copy-button__text">Copiar</p></div>
<script>document.querySelectorAll('.copy-button').forEach(function (el) { el.addEventListener('click', function () { var t = el.closest('.copy-button__text'); t.textContent = 'Copiado'; }); });</script>
<button id="ok">Abrir</button><script>document.getElementById('ok').addEventListener('click', function () { window.opened = 1; });</script>
<button id="out">Cerrar sesión</button><script>document.getElementById('out').addEventListener('click', function () { throw new Error('must not be clicked'); });</script>
<button id="save">Guardar cambios</button><script>document.getElementById('save').addEventListener('click', function () { fetch('/api', { method: 'POST', body: 'x' }); });</script>
</body></html>"#,
        ),
        "/c.css" => Response::builder()
            .header(header::CONTENT_TYPE, "text/css")
            .body(Body::from(".used{color:red}.never-matches-anything{color:blue;margin:1px 2px 3px 4px}.also-unused{padding:10px}"))
            .unwrap(),
        "/c.js" => Response::builder()
            .header(header::CONTENT_TYPE, "application/javascript")
            .body(Body::from(format!(
                "function used(){{return 1}} used(); function never(){{{}}}",
                "var a = 1; ".repeat(200)
            )))
            .unwrap(),
        "/blocking.js" => Response::builder()
            .header(header::CONTENT_TYPE, "application/javascript")
            .body(Body::from("window.__blocking = 1;"))
            .unwrap(),
        "/csp" => {
            let other = host.replace("127.0.0.1", "localhost");
            Response::builder()
                .header(header::CONTENT_TYPE, "text/html")
                .header("Content-Security-Policy", "script-src 'self'; img-src 'self'")
                .header("Content-Security-Policy-Report-Only", "font-src 'none'")
                .body(Body::from(format!(
                    "<html><body><script>window.inline=1</script><script src=\"/blocking.js\"></script><img src=\"http://{other}/hero.png\"><img src=\"/hero.png\"></body></html>"
                )))
                .unwrap()
        }
        "/plain" => page(
            "<html><body><script src=\"/blocking.js\"></script><img src=\"/hero.png\"></body></html>",
        ),
        "/a11y" => page(
            "<html><head><title>x</title></head><body><img src=\"/hero.png\"><button></button></body></html>",
        ),
        _ => Response::builder()
            .status(404)
            .body(Body::from("nf"))
            .unwrap(),
    }
}

async fn serve() -> Url {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = Url::parse(&format!(
        "http://127.0.0.1:{}",
        listener.local_addr().unwrap().port()
    ))
    .unwrap();
    tokio::spawn(async move {
        axum::serve(listener, Router::new().fallback(handle))
            .await
            .unwrap()
    });
    base
}

fn driver() -> Option<ChromiumDriver> {
    match detect::find(None) {
        Ok(binary) => Some(ChromiumDriver::new(ChromiumOptions::new(binary))),
        Err(e) => {
            eprintln!("skipped: {e}");
            None
        }
    }
}

fn request(url: Url, kind: CaptureKind) -> CaptureRequest {
    CaptureRequest {
        url,
        kind,
        timeout: Duration::from_secs(30),
        quiet: Duration::from_millis(600),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn performance_capture_reports_metrics_and_dom_facts() {
    let Some(driver) = driver() else { return };
    let base = serve().await;
    let capture = driver
        .capture(request(
            base.join("/perf").unwrap(),
            CaptureKind::Performance(Profile::Desktop),
        ))
        .await
        .unwrap();
    assert_eq!(capture.status, Some(200), "{capture:?}");
    assert!(capture.browser.contains("Chrome"), "{}", capture.browser);
    let page = capture.page.expect("the page was collected");
    assert!(page["fcp"].as_f64().is_some(), "{page}");
    assert!(page["lcp"].as_f64().is_some(), "{page}");
    assert!(page["nav"]["ttfb"].as_f64().unwrap() >= 0.0);
    assert!(page["lcpEl"]["tag"].is_string(), "{page}");
    assert_eq!(page["imagesWithoutDimensions"].as_array().unwrap().len(), 1);
    assert_eq!(page["renderBlockingScripts"].as_array().unwrap().len(), 1);
    assert_eq!(page["fonts"]["total"], 1);
    assert_eq!(page["fonts"]["withoutDisplay"], 1);
    assert!(
        capture
            .resources
            .iter()
            .any(|r| r.url.ends_with("/hero.png?delay=300"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_mobile_profile_is_slower_than_the_desktop_profile() {
    let Some(driver) = driver() else { return };
    let base = serve().await;
    let lcp =
        |capture: auditor_browser::PageCapture| capture.page.unwrap()["lcp"].as_f64().unwrap();
    let desktop = lcp(driver
        .capture(request(
            base.join("/perf").unwrap(),
            CaptureKind::Performance(Profile::Desktop),
        ))
        .await
        .unwrap());
    let mobile = lcp(driver
        .capture(request(
            base.join("/perf").unwrap(),
            CaptureKind::Performance(Profile::Mobile),
        ))
        .await
        .unwrap());
    assert!(mobile > desktop, "mobile {mobile} desktop {desktop}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn csp_violations_and_headers_are_captured() {
    let Some(driver) = driver() else { return };
    let base = serve().await;
    let capture = driver
        .capture(request(
            base.join("/csp").unwrap(),
            CaptureKind::Inspect {
                axe: false,
                candidate_csp: None,
                probe: None,
            },
        ))
        .await
        .unwrap();
    let header = |name: &str| {
        capture
            .main_headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    };
    assert_eq!(
        header("content-security-policy").as_deref(),
        Some("script-src 'self'; img-src 'self'")
    );
    let page = capture.page.unwrap();
    let violations = page["violations"].as_array().unwrap();
    let effective: Vec<_> = violations
        .iter()
        .map(|v| v["effective"].as_str().unwrap())
        .collect();
    assert!(effective.contains(&"script-src-elem"), "{violations:?}");
    assert!(effective.contains(&"img-src"), "{violations:?}");
    assert!(violations.iter().all(|v| v["disposition"] == "enforce"));
    assert!(!capture.csp_issues.is_empty());
    // The cross-origin image was refused by the browser.
    assert!(
        capture
            .resources
            .iter()
            .any(|r| r.kind == "Image" && r.blocked_reason.as_deref() == Some("csp"))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_candidate_policy_is_evaluated_as_report_only() {
    let Some(driver) = driver() else { return };
    let base = serve().await;
    let capture = driver
        .capture(request(
            base.join("/plain").unwrap(),
            CaptureKind::Inspect {
                axe: false,
                candidate_csp: Some("script-src 'none'; img-src 'self'".into()),
                probe: None,
            },
        ))
        .await
        .unwrap();
    let page = capture.page.unwrap();
    let violations = page["violations"].as_array().unwrap();
    assert!(
        violations
            .iter()
            .any(|v| v["effective"] == "script-src-elem" && v["disposition"] == "report"),
        "{violations:?}"
    );
    // Report-only never blocks: the script and the image still loaded.
    assert!(
        capture.resources.iter().all(|r| r.blocked_reason.is_none()),
        "{:?}",
        capture.resources
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn axe_reports_accessibility_violations() {
    let Some(driver) = driver() else { return };
    let base = serve().await;
    let capture = driver
        .capture(request(
            base.join("/a11y").unwrap(),
            CaptureKind::Inspect {
                axe: true,
                candidate_csp: None,
                probe: None,
            },
        ))
        .await
        .unwrap();
    let axe = capture.axe.expect("axe ran");
    assert!(axe["version"].as_str().unwrap().starts_with('4'));
    let ids: Vec<_> = axe["violations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["id"].as_str().unwrap().to_string())
        .collect();
    for expected in ["image-alt", "button-name", "html-has-lang"] {
        assert!(ids.contains(&expected.to_string()), "{ids:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inspection_measures_unused_script_and_style_bytes() {
    let Some(driver) = driver() else { return };
    let base = serve().await;
    let capture = driver
        .capture(request(
            base.join("/coverage").unwrap(),
            CaptureKind::Inspect {
                axe: false,
                candidate_csp: None,
                probe: None,
            },
        ))
        .await
        .unwrap();
    let cov = capture.coverage.expect("coverage was measured");
    let js = cov["js"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["url"].as_str().unwrap().ends_with("/c.js"))
        .expect("script coverage");
    assert!(js["unused"].as_u64().unwrap() > 1500, "{js}");
    assert!(js["unused"].as_u64().unwrap() < js["total"].as_u64().unwrap());
    let css = cov["css"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["url"].as_str().unwrap().ends_with("/c.css"))
        .expect("style coverage");
    assert!(
        css["unused"].as_u64().unwrap() > 0
            && css["unused"].as_u64().unwrap() < css["total"].as_u64().unwrap(),
        "{css}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn probing_finds_controls_that_throw_and_leaves_risky_ones_alone() {
    let Some(driver) = driver() else { return };
    let base = serve().await;
    let capture = driver
        .capture(request(
            base.join("/probe").unwrap(),
            CaptureKind::Inspect {
                axe: false,
                candidate_csp: None,
                probe: Some(ProbeConfig::default()),
            },
        ))
        .await
        .unwrap();
    let probe = capture.probe.expect("the probe ran");
    let results = probe["results"].as_array().unwrap();
    let broken: Vec<_> = results
        .iter()
        .filter(|r| !r["errors"].as_array().unwrap().is_empty())
        .collect();
    assert_eq!(broken.len(), 1, "{probe}");
    assert!(
        broken[0]["selector"].as_str().unwrap().contains("chat-box"),
        "{probe}"
    );
    assert!(
        broken[0]["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("null"),
        "{probe}"
    );
    // The destructive-looking control was skipped, not clicked.
    assert!(!probe["skipped"].as_array().unwrap().is_empty(), "{probe}");
    // A write request made by a click never reached the server.
    assert_eq!(probe["blocked"], 1, "{probe}");
    assert!(
        results
            .iter()
            .any(|r| r["text"] == "Abrir" && r["errors"].as_array().unwrap().is_empty())
    );
}
