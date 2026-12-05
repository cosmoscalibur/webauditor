mod common;

use std::{future::Future, pin::Pin, sync::Arc};

use auditor_model::{Finding, Report, Severity, Verdict};
use auditor_net::{
    audit::{AuditConfig, run},
    recheck::{NoBrowser, RecheckOutcome, Rechecker},
};
use auditor_policy::{Lists, Policy, RawEntry, Scope};
use common::{pki, *};
use url::Url;

struct Setup {
    scope: Fixture,
    ext: Fixture,
    /// Base URL of the external fixture, as linked from pages.
    ext_base: String,
}

async fn setup() -> Setup {
    let (ext, ext_base) = start_external().await;
    let scope = start(&ext_base).await;
    Setup {
        scope,
        ext,
        ext_base,
    }
}

fn host(h: &str) -> RawEntry {
    RawEntry {
        host: Some(h.into()),
        ..Default::default()
    }
}

fn path(p: &str) -> RawEntry {
    RawEntry {
        path: Some(p.into()),
        reason: Some("drafts must not be published".into()),
        ..Default::default()
    }
}

fn config(s: &Setup, allow: &[RawEntry], deny: &[RawEntry]) -> AuditConfig {
    let policy = Policy::new(
        Lists::from_raw(allow, deny).unwrap(),
        Scope::new(vec![Url::parse(&s.scope.site.base).unwrap()]),
    );
    let mut cfg = AuditConfig::new(Arc::new(policy));
    cfg.sitemaps = vec![s.scope.url("/sitemap.xml")];
    cfg.verifier = fast_config();
    cfg.client = test_client_options();
    cfg
}

async fn audit(cfg: AuditConfig) -> Report {
    run(cfg, &NoBrowser).await.unwrap()
}

fn by_rule<'a>(r: &'a Report, rule: &str) -> Vec<&'a Finding> {
    r.findings.iter().filter(|f| f.rule_id == rule).collect()
}

fn one<'a>(r: &'a Report, rule: &str, url: &str) -> &'a Finding {
    let found: Vec<_> = r
        .findings
        .iter()
        .filter(|f| f.rule_id == rule && f.url == url)
        .collect();
    assert_eq!(found.len(), 1, "{rule} {url}: {:#?}", r.findings);
    found[0]
}

fn record<'a>(r: &'a Report, url: &str) -> &'a auditor_model::LinkRecord {
    r.links
        .iter()
        .find(|l| l.url == url)
        .unwrap_or_else(|| panic!("no record for {url}"))
}

#[tokio::test]
async fn full_audit_reports_expected_findings() {
    let s = setup().await;
    let report = audit(config(&s, &[], &[])).await;

    // home, second and draft/secret are analyzed; private/x is blocked by robots.txt.
    assert_eq!(report.summary.pages_analyzed, 3);
    let private = s.scope.url("/private/x");
    assert_eq!(record(&report, private.as_str()).verdict, Verdict::Skipped);
    assert_eq!(s.scope.count("/private/x"), 0);

    // Internal broken link with its context.
    let missing = s.scope.url("/missing");
    let f = one(&report, "broken-link", missing.as_str());
    assert_eq!(f.severity, Severity::Error);
    assert_eq!(f.occurrences.len(), 2);
    let home = f
        .occurrences
        .iter()
        .find(|o| o.page.ends_with("/page/home"))
        .unwrap();
    assert_eq!(home.element, "a");
    assert_eq!(home.text.as_deref(), Some("Broken internal"));
    assert_eq!(home.section.as_deref(), Some("Docs"));
    assert_eq!(home.line, Some(4));

    // External: broken, uncertain with allow-list suggestion, healthy.
    let ext_missing = format!("{}/missing", s.ext_base);
    assert_eq!(
        one(&report, "broken-link", &ext_missing).severity,
        Severity::Error
    );
    let ext_forbidden = format!("{}/forbidden", s.ext_base);
    let f = one(&report, "uncertain-link", &ext_forbidden);
    assert_eq!(f.severity, Severity::Info);
    let fix = f.fix.as_deref().unwrap();
    assert!(
        fix.contains("[[lists.allow]]") && fix.contains("host = \"localhost\""),
        "{fix}"
    );
    assert!(
        report
            .findings
            .iter()
            .all(|f| f.url != format!("{}/ok", s.ext_base))
    );

    // Permanent redirect and unsupported scheme.
    let redirect = s.scope.url("/redir301");
    assert_eq!(
        one(&report, "redirect", redirect.as_str()).severity,
        Severity::Low
    );
    assert_eq!(by_rule(&report, "unsupported-scheme").len(), 1);

    // Every request is recorded in exactly one link record.
    let recorded: usize = report.links.iter().map(|l| l.attempts.len()).sum();
    assert_eq!(report.summary.requests as usize, recorded);
    // The servers saw every request that was not an https probe of a plain-http port.
    let seen = s.scope.requests().len() + s.ext.requests().len();
    assert!(seen <= recorded);
    assert_eq!(report.browser_recheck.status, "skipped");
    assert_eq!(report.browser_recheck.uncertain_external, 1);
}

#[tokio::test]
async fn report_is_deterministic() {
    let s = setup().await;
    let a = audit(config(&s, &[], &[])).await;
    let b = audit(config(&s, &[], &[])).await;
    let (mut a, mut b) = (
        serde_json::to_value(&a).unwrap(),
        serde_json::to_value(&b).unwrap(),
    );
    a["summary"]["requests"] = 0.into();
    b["summary"]["requests"] = 0.into();
    assert_eq!(a, b);
}

#[tokio::test]
async fn deny_path_matches_sitemap_entries_without_requesting_them() {
    let s = setup().await;
    let report = audit(config(&s, &[], &[path("/draft/**")])).await;
    let draft = s.scope.url("/draft/secret");
    let f = one(&report, "denied-reference", draft.as_str());
    assert_eq!(f.severity, Severity::Error);
    assert_eq!(f.evidence["entry"], "path=/draft/**");
    assert!(f.message.contains("drafts must not be published"));
    let occ = &f.occurrences[0];
    assert!(occ.page.ends_with("/sitemap.xml"));
    assert_eq!(occ.element, "loc");
    assert_eq!(occ.line, Some(5));
    assert_eq!(s.scope.count("/draft/secret"), 0);
    assert_eq!(record(&report, draft.as_str()).verdict, Verdict::Denied);
}

#[tokio::test]
async fn deny_host_matches_references_in_pages() {
    let s = setup().await;
    let mut entry = host("localhost");
    entry.severity = Some(Severity::High);
    let report = audit(config(&s, &[], &[entry])).await;
    let denied = by_rule(&report, "denied-reference");
    assert_eq!(denied.len(), 3, "{denied:#?}");
    assert!(denied.iter().all(|f| f.severity == Severity::High));
    assert!(
        denied
            .iter()
            .all(|f| f.occurrences.iter().all(|o| o.page.contains("/page/")))
    );
    assert_eq!(s.ext.requests().len(), 0, "denied URLs are never requested");
    assert!(
        by_rule(&report, "broken-link")
            .iter()
            .all(|f| !f.url.starts_with(&s.ext_base))
    );
}

#[tokio::test]
async fn urls_skipped_by_the_circuit_breaker_are_reported_once_per_host() {
    let s = setup().await;
    let mut cfg = config(&s, &[], &[]);
    cfg.concurrency = 1; // deterministic order: /forbidden, /missing, /ok
    cfg.verifier.circuit_threshold = 1;
    let report = audit(cfg).await;
    let grouped = by_rule(&report, "host-unverified");
    assert_eq!(grouped.len(), 1, "{:#?}", report.findings);
    assert_eq!(grouped[0].evidence["urls"], 2);
    assert!(
        grouped[0]
            .fix
            .as_deref()
            .unwrap()
            .contains("host = \"localhost\"")
    );
    // The URL that really answered `uncertain` keeps its own finding.
    assert_eq!(by_rule(&report, "uncertain-link").len(), 1);
    assert!(
        by_rule(&report, "broken-link")
            .iter()
            .all(|f| !f.url.starts_with(&s.ext_base))
    );
}

#[tokio::test]
async fn deny_wins_over_allow() {
    let s = setup().await;
    let report = audit(config(&s, &[host("localhost")], &[host("localhost")])).await;
    assert_eq!(by_rule(&report, "denied-reference").len(), 3);
    assert_eq!(s.ext.requests().len(), 0);
}

#[tokio::test]
async fn allow_skips_requests_and_removes_the_uncertain_finding() {
    let s = setup().await;
    let report = audit(config(&s, &[host("localhost")], &[])).await;
    assert_eq!(s.ext.requests().len(), 0);
    assert!(by_rule(&report, "uncertain-link").is_empty());
    let rec = record(&report, &format!("{}/forbidden", s.ext_base));
    assert_eq!(rec.verdict, Verdict::Skipped);
    assert_eq!(rec.reason.as_deref(), Some("allow: host=localhost"));
    // Internal checks still run.
    assert!(!by_rule(&report, "broken-link").is_empty());
}

#[tokio::test]
async fn no_external_skips_third_party_requests() {
    let s = setup().await;
    let mut cfg = config(&s, &[], &[]);
    cfg.no_external = true;
    let report = audit(cfg).await;
    assert_eq!(s.ext.requests().len(), 0);
    assert_eq!(
        record(&report, &format!("{}/ok", s.ext_base))
            .reason
            .as_deref(),
        Some("no-external")
    );
}

#[tokio::test]
async fn ignore_robots_fetches_disallowed_pages() {
    let s = setup().await;
    let mut cfg = config(&s, &[], &[]);
    cfg.ignore_robots = true;
    let report = audit(cfg).await;
    assert_eq!(s.scope.count("/robots.txt"), 0);
    assert_eq!(s.scope.count("/private/x"), 1);
    assert_eq!(report.summary.pages_analyzed, 4);
}

#[tokio::test]
async fn sitemap_index_is_followed() {
    let s = setup().await;
    let mut cfg = config(&s, &[], &[]);
    cfg.sitemaps = vec![s.scope.url("/sitemap-index.xml")];
    let report = audit(cfg).await;
    assert_eq!(report.summary.pages_analyzed, 3);
    assert_eq!(
        record(&report, s.scope.url("/sitemap.xml").as_str()).verdict,
        Verdict::Ok
    );
}

#[tokio::test]
async fn unreachable_sitemap_is_a_broken_link() {
    let s = setup().await;
    let mut cfg = config(&s, &[], &[]);
    cfg.sitemaps = vec![s.scope.url("/nope.xml")];
    let report = audit(cfg).await;
    let nope = s.scope.url("/nope.xml");
    assert_eq!(
        one(&report, "broken-link", nope.as_str()).severity,
        Severity::Error
    );
}

#[tokio::test]
async fn severity_override_applies_by_rule() {
    let s = setup().await;
    let mut cfg = config(&s, &[], &[]);
    cfg.severity_overrides
        .insert("redirect".into(), Severity::Error);
    let report = audit(cfg).await;
    let redirect = s.scope.url("/redir301");
    assert_eq!(
        one(&report, "redirect", redirect.as_str()).severity,
        Severity::Error
    );
}

#[tokio::test]
async fn request_budget_caps_the_run() {
    let s = setup().await;
    let mut cfg = config(&s, &[], &[]);
    cfg.verifier.request_budget = Some(4);
    let report = audit(cfg).await;
    assert!(report.summary.requests <= 4, "{}", report.summary.requests);
}

#[tokio::test]
async fn failing_http_link_whose_https_works_is_http_outdated() {
    let ca = pki::new_ca();
    let (cert, key) = ca.leaf(&["localhost"], false);
    let tls = pki::start_tls(cert, key).await;
    let ext_base = format!("http://localhost:{}", tls.addr.port());
    let scope = start(&ext_base).await;
    let s = Setup {
        scope,
        ext: tls,
        ext_base,
    };
    let mut cfg = config(&s, &[], &[]);
    cfg.sitemaps = vec![];
    cfg.pages = vec![s.scope.url("/page/linkext")];
    cfg.client.extra_roots = vec![ca.der.clone()];
    let report = audit(cfg).await;

    let http = format!("{}/ok", s.ext_base);
    let f = one(&report, "http-outdated", &http);
    assert_eq!(f.severity, Severity::Warning);
    let https = http.replacen("http://", "https://", 1);
    assert_eq!(
        f.fix.as_deref(),
        Some(format!("Change the link to {https}").as_str())
    );
    assert!(by_rule(&report, "uncertain-link").is_empty());
    assert!(by_rule(&report, "broken-link").is_empty());
    assert_eq!(record(&report, &https).verdict, Verdict::Ok);
}

#[tokio::test]
async fn failing_http_link_whose_https_also_fails_keeps_its_verdict() {
    let free = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let ext_base = format!("http://localhost:{free}");
    let scope = start(&ext_base).await;
    let ext = start("").await;
    let s = Setup {
        scope,
        ext,
        ext_base,
    };
    let mut cfg = config(&s, &[], &[]);
    cfg.sitemaps = vec![];
    cfg.pages = vec![s.scope.url("/page/linkext")];
    let report = audit(cfg).await;
    let http = format!("{}/ok", s.ext_base);
    assert!(by_rule(&report, "http-outdated").is_empty());
    let f = one(&report, "broken-link", &http);
    assert_eq!(f.evidence["subtype"], "connection-refused");
}

#[tokio::test]
async fn working_http_link_costs_no_https_request() {
    let s = setup().await;
    let report = audit(config(&s, &[], &[])).await;
    // `http://localhost:<port>/ok` works, so no https twin is probed.
    let twin = format!("{}/ok", s.ext_base).replacen("http://", "https://", 1);
    assert!(report.links.iter().all(|l| l.url != twin));
    assert!(by_rule(&report, "http-outdated").is_empty());
}

struct FakeBrowser(RecheckOutcome);

impl Rechecker for FakeBrowser {
    fn available(&self) -> bool {
        true
    }

    fn unavailable_reason(&self) -> String {
        String::new()
    }

    fn recheck<'a>(
        &'a self,
        _url: &'a Url,
    ) -> Pin<Box<dyn Future<Output = RecheckOutcome> + Send + 'a>> {
        let outcome = self.0.clone();
        Box::pin(async move { outcome })
    }
}

#[tokio::test]
async fn browser_recheck_can_resolve_uncertain_links() {
    let s = setup().await;
    let report = run(config(&s, &[], &[]), &FakeBrowser(RecheckOutcome::Ok))
        .await
        .unwrap();
    let r = &report.browser_recheck;
    assert_eq!(
        (
            r.status.as_str(),
            r.uncertain_external,
            r.sample_size,
            r.resolved_ok
        ),
        ("done", 1, 1, 1)
    );
    assert!(by_rule(&report, "uncertain-link").is_empty());
    let rec = record(&report, &format!("{}/forbidden", s.ext_base));
    assert_eq!(rec.verdict, Verdict::Ok);
    assert_eq!(rec.reason.as_deref(), Some("confirmed-by-browser"));
}

#[tokio::test]
async fn browser_recheck_can_confirm_broken_links() {
    let s = setup().await;
    let browser = FakeBrowser(RecheckOutcome::Broken("not-found".into()));
    let report = run(config(&s, &[], &[]), &browser).await.unwrap();
    assert_eq!(report.browser_recheck.resolved_broken, 1);
    let url = format!("{}/forbidden", s.ext_base);
    assert_eq!(one(&report, "broken-link", &url).severity, Severity::Error);
}

#[tokio::test]
async fn browser_recheck_leaving_it_uncertain_keeps_the_finding() {
    let s = setup().await;
    let report = run(
        config(&s, &[], &[]),
        &FakeBrowser(RecheckOutcome::Uncertain),
    )
    .await
    .unwrap();
    assert_eq!(report.browser_recheck.status, "done");
    assert_eq!(by_rule(&report, "uncertain-link").len(), 1);
}
