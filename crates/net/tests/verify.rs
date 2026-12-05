mod common;

use auditor_model::Verdict;
use auditor_net::client::BROWSER_USER_AGENT;
use common::*;

/// Scope is the fixture on port A; the second fixture is "external".
async fn setup() -> (Fixture, Fixture) {
    let ext = start("").await;
    let scope = start("").await;
    (scope, ext)
}

fn scope_origin(f: &Fixture) -> String {
    f.site.base.clone()
}

#[tokio::test]
async fn external_statuses_are_classified() {
    let (scope, ext) = setup().await;
    let v = verifier(&[&scope_origin(&scope)], fast_config());

    let cases = [
        ("/ok", Verdict::Ok, None),
        ("/missing", Verdict::Broken, Some("not-found")),
        ("/gone", Verdict::Broken, Some("gone")),
        ("/err500", Verdict::Broken, Some("server-error")),
        ("/forbidden", Verdict::Uncertain, Some("status-403")),
        ("/err503", Verdict::Uncertain, Some("status-503")),
        ("/teapot999", Verdict::Uncertain, Some("status-999")),
        ("/ratelimited", Verdict::Uncertain, Some("status-429")),
    ];
    for (path, verdict, subtype) in cases {
        let rec = v.verify(&ext.url(path)).await;
        assert_eq!(rec.verdict, verdict, "{path}: {rec:?}");
        assert_eq!(rec.subtype.as_deref(), subtype, "{path}");
    }
}

#[tokio::test]
async fn healthy_link_costs_exactly_one_head_request() {
    let (scope, ext) = setup().await;
    let v = verifier(&[&scope_origin(&scope)], fast_config());
    let rec = v.verify(&ext.url("/ok")).await;
    assert_eq!(rec.verdict, Verdict::Ok);
    let reqs = ext.requests();
    assert_eq!(reqs.len(), 1);
    assert_eq!(reqs[0].method, "HEAD");
    assert_eq!(v.requests_made(), 1);
}

#[tokio::test]
async fn every_request_uses_browser_user_agent_and_identification_header() {
    let (scope, ext) = setup().await;
    let v = verifier(&[&scope_origin(&scope)], fast_config());
    v.verify(&ext.url("/forbidden")).await; // HEAD, GET fallback, retries
    let reqs = ext.requests();
    assert!(reqs.len() >= 2);
    for r in reqs {
        assert_eq!(r.user_agent.as_deref(), Some(BROWSER_USER_AGENT));
        assert!(
            r.auditor
                .as_deref()
                .is_some_and(|v| v.starts_with("webauditor/"))
        );
    }
}

#[tokio::test]
async fn rejected_head_falls_back_to_get() {
    let (scope, ext) = setup().await;
    let v = verifier(&[&scope_origin(&scope)], fast_config());
    let rec = v.verify(&ext.url("/head405")).await;
    assert_eq!(rec.verdict, Verdict::Ok);
    let methods: Vec<_> = ext.requests().into_iter().map(|r| r.method).collect();
    assert_eq!(methods, vec!["HEAD", "GET"]);
}

#[tokio::test]
async fn transient_failures_are_retried_at_most_twice() {
    let (scope, ext) = setup().await;
    let v = verifier(&[&scope_origin(&scope)], fast_config());
    let rec = v.verify(&ext.url("/err503")).await;
    assert_eq!(rec.verdict, Verdict::Uncertain);
    // 503 is not a HEAD-fallback status: 1 attempt + 2 retries.
    assert_eq!(ext.count("/err503"), 3);
    assert_eq!(rec.attempts.len(), 3);
}

#[tokio::test]
async fn scope_hosts_have_no_uncertain_verdict() {
    let (scope, _ext) = setup().await;
    let v = verifier(&[&scope_origin(&scope)], fast_config());
    let rec = v.verify(&scope.url("/forbidden")).await;
    assert_eq!(rec.verdict, Verdict::Broken);
    assert_eq!(rec.subtype.as_deref(), Some("status-403"));
}

#[tokio::test]
async fn redirects_are_followed_and_recorded() {
    let (scope, ext) = setup().await;
    let v = verifier(&[&scope_origin(&scope)], fast_config());

    let rec = v.verify(&ext.url("/redir301")).await;
    assert_eq!(rec.verdict, Verdict::Ok);
    assert_eq!(rec.chain.len(), 1);
    assert_eq!(rec.chain[0].status, 301);
    assert_eq!(rec.final_url.as_deref(), Some(ext.url("/ok").as_str()));

    let rec = v.verify(&ext.url("/chain1")).await;
    assert_eq!(rec.verdict, Verdict::Ok);
    assert_eq!(rec.chain.len(), 4);

    let rec = v.verify(&ext.url("/to-missing")).await;
    assert_eq!(rec.verdict, Verdict::Broken);
    assert_eq!(rec.subtype.as_deref(), Some("not-found"));
    assert_eq!(rec.chain.len(), 1);

    let rec = v.verify(&ext.url("/loop-a")).await;
    assert_eq!(rec.verdict, Verdict::Broken);
    assert_eq!(rec.subtype.as_deref(), Some("redirect-loop"));
}

#[tokio::test]
async fn timeout_is_uncertain() {
    let (scope, ext) = setup().await;
    let mut cfg = fast_config();
    cfg.max_retries = 0;
    let v = verifier(&[&scope_origin(&scope)], cfg);
    let rec = v.verify(&ext.url("/slow")).await;
    assert_eq!(rec.verdict, Verdict::Uncertain);
    assert_eq!(rec.subtype.as_deref(), Some("timeout"));
}

#[tokio::test]
async fn connection_refused_is_broken() {
    let (scope, _ext) = setup().await;
    let free = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let v = verifier(&[&scope_origin(&scope)], fast_config());
    let url = url::Url::parse(&format!("http://127.0.0.1:{free}/x")).unwrap();
    let rec = v.verify(&url).await;
    assert_eq!(rec.verdict, Verdict::Broken);
    assert_eq!(rec.subtype.as_deref(), Some("connection-refused"));
}

#[tokio::test]
async fn circuit_breaker_stops_probing_a_host_after_repeated_uncertain() {
    let (scope, ext) = setup().await;
    let mut cfg = fast_config();
    cfg.circuit_threshold = 2;
    let v = verifier(&[&scope_origin(&scope)], cfg);
    for i in 0..2 {
        let mut u = ext.url("/forbidden");
        u.set_query(Some(&format!("n={i}")));
        assert_eq!(v.verify(&u).await.verdict, Verdict::Uncertain);
    }
    let before = ext.requests().len();
    let mut u = ext.url("/ok");
    u.set_query(Some("n=3"));
    let rec = v.verify(&u).await;
    assert_eq!(rec.verdict, Verdict::Uncertain);
    assert_eq!(rec.subtype.as_deref(), Some("host-circuit-open"));
    assert!(rec.attempts.is_empty());
    assert_eq!(ext.requests().len(), before);
}

#[tokio::test]
async fn a_definitive_answer_resets_the_circuit() {
    let (scope, ext) = setup().await;
    let mut cfg = fast_config();
    cfg.circuit_threshold = 2;
    let v = verifier(&[&scope_origin(&scope)], cfg);
    v.verify(&ext.url("/forbidden")).await;
    assert_eq!(v.verify(&ext.url("/ok")).await.verdict, Verdict::Ok);
    v.verify(&ext.url("/teapot999")).await;
    // Two uncertain answers in a row were never reached.
    assert_eq!(v.verify(&ext.url("/gone")).await.verdict, Verdict::Broken);
}

#[tokio::test]
async fn request_budget_is_enforced() {
    let (scope, ext) = setup().await;
    let mut cfg = fast_config();
    cfg.request_budget = Some(2);
    let v = verifier(&[&scope_origin(&scope)], cfg);
    assert_eq!(v.verify(&ext.url("/ok")).await.verdict, Verdict::Ok);
    assert_eq!(v.verify(&ext.url("/gone")).await.verdict, Verdict::Broken);
    let rec = v.verify(&ext.url("/ok?x=1")).await;
    assert_eq!(rec.verdict, Verdict::Uncertain);
    assert_eq!(rec.subtype.as_deref(), Some("budget-exhausted"));
    assert_eq!(ext.requests().len(), 2);
    assert_eq!(v.requests_made(), 2);
}
