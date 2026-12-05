//! Spike: browser_oxide as a link-verification backend.
use std::time::Instant;

use browser_oxide::{Page, net::HttpClient, stealth::presets};

const BASE: &str = "http://127.0.0.1:18080";

fn main() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let local = tokio::task::LocalSet::new();
    local.block_on(&rt, async move {
        let profile = presets::chrome_148_macos();
        println!("-- HttpClient (no JS): status/final url per scenario");
        let client = HttpClient::new(&profile).expect("client");
        for p in ["/ok", "/missing", "/forbidden", "/rate", "/redir", "/headblock", "/res", "/csp"] {
            let t = Instant::now();
            let url = format!("{BASE}{p}");
            match client.get_follow(&url, 10).await {
                Ok(r) => println!(
                    "{p:<12} {:>4}ms status={} final={} bytes={}",
                    t.elapsed().as_millis(),
                    r.status,
                    r.url.trim_start_matches(BASE),
                    r.body.len()
                ),
                Err(e) => println!("{p:<12} {:>4}ms error={e}", t.elapsed().as_millis()),
            }
        }
        for u in ["http://127.0.0.1:1/x", "http://does-not-exist.invalid/x"] {
            let t = Instant::now();
            match client.get_follow(u, 10).await {
                Ok(r) => println!("{u} {:>4}ms status={}", t.elapsed().as_millis(), r.status),
                Err(e) => println!("{u} {:>4}ms error={e}", t.elapsed().as_millis()),
            }
        }

        println!("\n-- Page::navigate (JS engine): what is exposed");
        for p in ["/ok", "/missing", "/forbidden", "/ua"] {
            let t = Instant::now();
            let url = format!("{BASE}{p}");
            match Page::navigate(&url, presets::chrome_148_macos(), 5).await {
                Ok(mut page) => {
                    let verdict = page.challenge_verdict();
                    let ua = page.evaluate("navigator.userAgent").unwrap_or_default();
                    let webdriver = page.evaluate("String(navigator.webdriver)").unwrap_or_default();
                    let final_url = page.url().trim_start_matches(BASE).to_string();
                    let title = page.title();
                    let bytes = page.content().len();
                    println!(
                        "{p:<12} {:>4}ms url={final_url} title={title:?} bytes={bytes} verdict={} ua={ua} webdriver={webdriver}",
                        t.elapsed().as_millis(),
                        verdict.as_str(),
                    );
                }
                Err(e) => println!("{p:<12} {:>4}ms error={e}", t.elapsed().as_millis()),
            }
        }
    });
}
