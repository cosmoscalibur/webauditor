mod common;

use auditor_model::Verdict;
use auditor_net::client::{ClientOptions, HttpClient};
use auditor_net::verify::Verifier;
use auditor_policy::Scope;
use common::{pki, *};
use url::Url;

fn verifier_trusting(ca: &pki::Ca, scope_base: &str) -> Verifier {
    let opts = ClientOptions {
        extra_roots: vec![ca.der.clone()],
        ..test_client_options()
    };
    Verifier::new(
        HttpClient::new(&opts).unwrap(),
        Scope::new(vec![Url::parse(scope_base).unwrap()]),
        fast_config(),
    )
}

#[tokio::test]
async fn valid_certificate_is_ok() {
    let ca = pki::new_ca();
    let scope = start("").await;
    let (cert, key) = ca.leaf(&["localhost"], false);
    let tls = pki::start_tls(cert, key).await;
    let rec = verifier_trusting(&ca, &scope.site.base)
        .verify(&tls.url("/ok"))
        .await;
    assert_eq!(rec.verdict, Verdict::Ok, "{rec:?}");
}

#[tokio::test]
async fn expired_certificate_is_broken_tls_expired() {
    let ca = pki::new_ca();
    let scope = start("").await;
    let (cert, key) = ca.leaf(&["localhost"], true);
    let tls = pki::start_tls(cert, key).await;
    let rec = verifier_trusting(&ca, &scope.site.base)
        .verify(&tls.url("/ok"))
        .await;
    assert_eq!(rec.verdict, Verdict::Broken, "{rec:?}");
    assert_eq!(rec.subtype.as_deref(), Some("tls-expired"));
}

#[tokio::test]
async fn hostname_mismatch_is_broken() {
    let ca = pki::new_ca();
    let scope = start("").await;
    let (cert, key) = ca.leaf(&["other.example"], false);
    let tls = pki::start_tls(cert, key).await;
    let rec = verifier_trusting(&ca, &scope.site.base)
        .verify(&tls.url("/ok"))
        .await;
    assert_eq!(rec.verdict, Verdict::Broken, "{rec:?}");
    assert_eq!(rec.subtype.as_deref(), Some("tls-hostname-mismatch"));
}

#[tokio::test]
async fn unknown_issuer_is_broken_untrusted() {
    let trusted = pki::new_ca();
    let rogue = pki::new_ca();
    let scope = start("").await;
    let (cert, key) = rogue.leaf(&["localhost"], false);
    let tls = pki::start_tls(cert, key).await;
    let rec = verifier_trusting(&trusted, &scope.site.base)
        .verify(&tls.url("/ok"))
        .await;
    assert_eq!(rec.verdict, Verdict::Broken, "{rec:?}");
    assert_eq!(rec.subtype.as_deref(), Some("tls-untrusted"));
}

#[tokio::test]
async fn plain_http_to_a_tls_only_port_is_not_conclusive() {
    let ca = pki::new_ca();
    let scope = start("").await;
    let (cert, key) = ca.leaf(&["localhost"], false);
    let tls = pki::start_tls(cert, key).await;
    let http = Url::parse(&format!("http://localhost:{}/ok", tls.addr.port())).unwrap();
    let rec = verifier_trusting(&ca, &scope.site.base).verify(&http).await;
    assert_eq!(rec.verdict, Verdict::Uncertain, "{rec:?}");
    assert_eq!(rec.subtype.as_deref(), Some("connection-error"));
}
