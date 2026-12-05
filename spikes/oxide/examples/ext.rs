use std::time::Instant;
use browser_oxide::{Page, net::HttpClient, stealth::presets};

fn main() {
    let urls: Vec<String> = std::env::args().skip(1).collect();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    tokio::task::LocalSet::new().block_on(&rt, async move {
        let client = HttpClient::new(&presets::chrome_148_macos()).expect("client");
        for u in &urls {
            let t = Instant::now();
            match client.get_follow(u, 10).await {
                Ok(r) => println!("HttpClient {u} {}ms status={} final={} bytes={}", t.elapsed().as_millis(), r.status, r.url, r.body.len()),
                Err(e) => println!("HttpClient {u} {}ms error={e}", t.elapsed().as_millis()),
            }
        }
        for u in &urls {
            let t = Instant::now();
            match Page::navigate(u, presets::chrome_148_macos(), 5).await {
                Ok(mut p) => {
                    let v = p.challenge_verdict();
                    println!("Page {u} {}ms title={:?} bytes={} verdict={}", t.elapsed().as_millis(), p.title(), p.content().len(), v.as_str());
                }
                Err(e) => println!("Page {u} {}ms error={e}", t.elapsed().as_millis()),
            }
        }
    });
}
