//! End to end against a real Chromium and a local site; skipped without a browser.

use std::time::Duration;

use auditor_browser::{ChromiumOptions, Profile, detect};
use auditor_dynamic::{DynamicConfig, run, sampling::SampleMode};
use auditor_model::{Finding, Severity, dynamic::DynamicReport};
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
    let html = |body: String| {
        Response::builder()
            .header(header::CONTENT_TYPE, "text/html")
            .body(Body::from(body))
            .unwrap()
    };
    // Posts a and b have an image without alt text; c and d do not: the problem is
    // page-specific, so a sample of three posts disagrees and the stratum expands.
    let blog = |alt: bool| {
        format!(
            "<!doctype html><html lang=\"en\"><head><title>Post</title><script src=\"/app.js\"></script></head><body><main><h1>Post</h1><img src=\"/pic.png\"{}><p>text</p></main></body></html>",
            if alt { " alt=\"pic\"" } else { "" }
        )
    };
    match path.as_str() {
        "/sitemap.xml" => {
            let urls: String = [
                "/blog/a", "/blog/b", "/blog/c", "/blog/d", "/shop/x", "/gone",
            ]
            .iter()
            .map(|p| format!("<url><loc>http://{host}{p}</loc></url>"))
            .collect();
            Response::builder()
                .header(header::CONTENT_TYPE, "application/xml")
                .body(Body::from(format!("<urlset>{urls}</urlset>")))
                .unwrap()
        }
        p if p.starts_with("/blog/") => html(blog(!(p.ends_with("/a") || p.ends_with("/b")))),
        "/shop/x" => {
            let other = host.replace("127.0.0.1", "localhost");
            Response::builder()
                .header(header::CONTENT_TYPE, "text/html")
                .header("Content-Security-Policy", "script-src 'self' cdn.unused.example; img-src 'self'")
                .body(Body::from(format!(
                    "<!doctype html><html lang=\"en\"><head><title>Shop</title></head><body><main><h1>Shop</h1><script src=\"/app.js\"></script><img src=\"http://{other}/pic.png\" alt=\"x\" width=\"1\" height=\"1\"></main></body></html>"
                )))
                .unwrap()
        }
        "/health" => html(
            "<!doctype html><html lang=\"en\"><head><title>H</title></head><body><main><h1>H</h1><script>console.error('widget failed');</script><script>notDefinedAnywhere();</script><script src=\"/missing.js\"></script></main></body></html>".to_string(),
        ),
        "/app.js" => Response::builder()
            .header(header::CONTENT_TYPE, "application/javascript")
            .body(Body::from("window.app = 1;"))
            .unwrap(),
        "/pic.png" => Response::builder()
            .header(header::CONTENT_TYPE, "image/png")
            .body(Body::from(vec![0x89u8, 0x50, 0x4e, 0x47]))
            .unwrap(),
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

fn config(base: &Url) -> Option<DynamicConfig> {
    let binary = match detect::find(None) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("skipped: {e}");
            return None;
        }
    };
    let mut cfg = DynamicConfig::new(ChromiumOptions::new(binary));
    cfg.sitemaps = vec![base.join("/sitemap.xml").unwrap()];
    cfg.profile = Profile::Desktop;
    cfg.runs = 2;
    cfg.client.use_env_proxy = false;
    cfg.capture_timeout = Duration::from_secs(30);
    Some(cfg)
}

fn by_rule<'a>(r: &'a DynamicReport, rule: &str) -> Vec<&'a Finding> {
    r.findings.iter().filter(|f| f.rule_id == rule).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audits_sampled_pages_with_all_modules() {
    let base = serve().await;
    let Some(mut cfg) = config(&base) else { return };
    cfg.seed = Some(1);
    let report = run(cfg).await.unwrap();

    assert_eq!(
        report.modules,
        vec!["perf", "csp", "a11y", "health", "interact"]
    );
    assert!(report.browser.contains("Chrome"), "{}", report.browser);

    // Strata: blog posts share a template; the shop page is another; /gone is a 404.
    // Auto takes three blog posts; they disagree about a critical finding, so the
    // stratum expands to the fourth.
    let blog: Vec<_> = report
        .pages
        .iter()
        .filter(|p| p.url.contains("/blog/"))
        .collect();
    assert_eq!(
        blog.len(),
        4,
        "{:#?}",
        report
            .pages
            .iter()
            .map(|p| (&p.url, &p.selected_as))
            .collect::<Vec<_>>()
    );
    assert_eq!(blog.iter().filter(|p| p.selected_as == "random").count(), 3);
    assert_eq!(
        blog.iter().filter(|p| p.selected_as == "expanded").count(),
        1
    );
    assert!(report.pages.iter().any(|p| p.url.ends_with("/shop/x")));

    // Performance: median of 2 runs, declared profile, lab.
    let perf = blog[0].performance.as_ref().expect("performance");
    assert_eq!(
        (perf.profile.as_str(), perf.data.as_str(), perf.runs.len()),
        ("desktop", "lab", 2)
    );
    assert!(perf.median.fcp_ms.is_some() && perf.median.ttfb_ms.is_some());
    assert!(!perf.waterfall.is_empty());
    assert!(!by_rule(&report, "perf-render-blocking").is_empty());

    // Accessibility: axe ran on every page and found the missing alt text.
    let alt = by_rule(&report, "a11y-image-alt");
    assert_eq!(alt.len(), 2, "posts a and b only");
    assert_eq!(alt[0].severity, Severity::Error);
    assert!(blog.iter().all(|p| p.a11y.is_some()));

    // CSP: the shop page blocks a cross-origin image and allows a host nobody uses.
    let violation = by_rule(&report, "csp-violation");
    assert!(
        violation
            .iter()
            .any(|f| f.severity == Severity::High && f.evidence["directive"] == "img-src"),
        "{violation:#?}"
    );
    let unused = by_rule(&report, "unused-allowance");
    assert!(
        unused.iter().any(|f| f.url == "cdn.unused.example"),
        "{unused:#?}"
    );
    assert!(
        !by_rule(&report, "csp-absent").is_empty(),
        "the blog has no policy"
    );
    let blocked = report
        .inventory
        .iter()
        .find(|e| e.host == "localhost")
        .expect("localhost entry");
    assert_eq!(
        (
            blocked.state.as_str(),
            blocked.mode.as_deref(),
            blocked.party.as_str()
        ),
        ("pending", Some("enforce"), "third")
    );
    let own = report
        .inventory
        .iter()
        .find(|e| e.host == "127.0.0.1")
        .expect("own host");
    assert_eq!(own.state, "done");

    // Pages that do not answer while the templates are probed are not sampled.
    assert!(!report.pages.iter().any(|p| p.url.ends_with("/gone")));
    assert_eq!(
        report.summary.pages_failed,
        report
            .pages
            .iter()
            .filter(|p| p.performance.is_none() && p.csp.is_none() && p.a11y.is_none())
            .count()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_seed_that_does_not_load_is_reported() {
    let base = serve().await;
    let Some(mut cfg) = config(&base) else { return };
    cfg.sitemaps.clear();
    cfg.urls = vec![base.join("/gone").unwrap()];
    cfg.runs = 1;
    cfg.sample = SampleMode::Pages(1);
    let report = run(cfg).await.unwrap();
    let f = by_rule(&report, "page-not-captured");
    assert_eq!(f.len(), 1);
    assert!(f[0].message.contains("HTTP 404"), "{}", f[0].message);
    assert_eq!(report.summary.pages_failed, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn modules_can_be_selected_and_a_candidate_policy_is_evaluated() {
    let base = serve().await;
    let Some(mut cfg) = config(&base) else { return };
    cfg.sitemaps.clear();
    cfg.urls = vec![base.join("/blog/a").unwrap()];
    cfg.sample = SampleMode::Pages(1);
    cfg.perf = false;
    cfg.a11y = false;
    cfg.health = false;
    cfg.interact = false;
    cfg.candidate_csp = Some("script-src 'none'".into());
    let report = run(cfg).await.unwrap();
    assert_eq!(report.modules, vec!["csp"]);
    assert!(report.pages[0].performance.is_none() && report.pages[0].a11y.is_none());
    let v = by_rule(&report, "csp-violation");
    assert!(
        v.iter()
            .any(|f| f.severity == Severity::Low && f.evidence["directive"] == "script-src-elem"),
        "{v:#?}"
    );
    assert!(
        by_rule(&report, "csp-absent").is_empty(),
        "a candidate policy is under evaluation"
    );
    assert!(by_rule(&report, "a11y-image-alt").is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_reports_script_errors_and_failed_subresources() {
    let base = serve().await;
    let Some(mut cfg) = config(&base) else { return };
    cfg.sitemaps.clear();
    cfg.urls = vec![base.join("/health").unwrap()];
    cfg.sample = SampleMode::Pages(1);
    cfg.perf = false;
    cfg.csp = false;
    cfg.a11y = false;
    cfg.interact = false;
    let report = run(cfg).await.unwrap();
    assert_eq!(report.modules, vec!["health"]);
    assert_eq!(report.summary.pages_captured, 1);
    let exc = by_rule(&report, "runtime-js-exception");
    assert_eq!(exc.len(), 1, "{:#?}", report.findings);
    assert!(
        exc[0].message.contains("notDefinedAnywhere"),
        "{}",
        exc[0].message
    );
    assert_eq!(by_rule(&report, "runtime-console-error").len(), 1);
    let sub = by_rule(&report, "runtime-subresource-error");
    assert_eq!(sub.len(), 1);
    assert_eq!(sub[0].severity, Severity::High);
    assert!(
        sub[0].occurrences[0]
            .text
            .as_deref()
            .unwrap()
            .contains("/missing.js")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn earlier_failures_are_retested_and_include_targets_pages() {
    let base = serve().await;
    let Some(mut cfg) = config(&base) else { return };
    cfg.perf = false;
    cfg.csp = false;
    cfg.a11y = false;
    cfg.health = false;
    cfg.interact = false;
    cfg.seed = Some(5);
    // /blog/d failed before and is still carried: the sample takes it first.
    cfg.memory.carried = vec![auditor_dynamic::sampling::CarriedPage {
        url: base.join("/blog/d").unwrap().to_string(),
        severity: Severity::High,
        failing_runs: 2,
    }];
    let report = run(cfg).await.unwrap();
    let d = report
        .pages
        .iter()
        .find(|p| p.url.ends_with("/blog/d"))
        .expect("the carried page was audited");
    assert_eq!(d.selected_as, "failed");
    assert_eq!(report.selection.seed, 5);
    assert_eq!(report.selection.failed, 1);
    assert!(report.selection.random >= 1);

    // A targeted audit: only what the include pattern matches, plus an unmatched pattern reported.
    let Some(mut cfg) = config(&base) else { return };
    cfg.perf = false;
    cfg.csp = false;
    cfg.a11y = false;
    cfg.health = false;
    cfg.interact = false;
    cfg.sample = SampleMode::None;
    cfg.include = auditor_policy::Include::from_shorthand(
        &["/shop/**".to_string(), "/nope/**".to_string()],
        auditor_policy::Scope::new(vec![auditor_policy::normalize(base.as_str()).unwrap()]),
    )
    .unwrap();
    let report = run(cfg).await.unwrap();
    let urls: Vec<&str> = report.pages.iter().map(|p| p.url.as_str()).collect();
    assert_eq!(urls.len(), 1, "{urls:?}");
    assert!(urls[0].ends_with("/shop/x"));
    assert_eq!(report.pages[0].selected_as, "mandatory");
    assert_eq!(report.selection.unmatched_include, vec!["path=/nope/**"]);
    assert!(by_rule(&report, "include-unmatched").len() == 1);
}
