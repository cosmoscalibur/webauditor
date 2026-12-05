//! Verifies the URLs given as arguments with the audit pipeline and prints one line each.
//!
//! `cargo run --example probe -- [--cacert FILE] URL...`

use std::time::Instant;

use auditor_net::{
    client::{ClientOptions, HttpClient, load_pem_certs},
    verify::{Verifier, VerifierConfig},
};
use auditor_policy::Scope;
use url::Url;

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1).peekable();
    let mut opts = ClientOptions::default();
    let mut urls = Vec::new();
    while let Some(a) = args.next() {
        if a == "--cacert" {
            let path = args.next().expect("--cacert needs a file");
            opts.extra_roots = load_pem_certs(&std::fs::read(path).unwrap()).unwrap();
        } else {
            urls.push(a);
        }
    }
    let verifier = Verifier::new(
        HttpClient::new(&opts).unwrap(),
        Scope::new(Vec::new()),
        VerifierConfig::default(),
    );
    for u in urls {
        let t = Instant::now();
        let rec = verifier.verify(&Url::parse(&u).unwrap()).await;
        println!(
            "AUDITOR {u} {}ms verdict={} subtype={} status={:?} attempts={}",
            t.elapsed().as_millis(),
            rec.verdict.as_str(),
            rec.subtype.as_deref().unwrap_or("-"),
            rec.status,
            rec.attempts.len()
        );
    }
}
