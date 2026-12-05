//! HttpClient-only (TLS-impersonating, no JS): final status per URL from argv.
use std::time::Instant;
use browser_oxide::{net::HttpClient, stealth::presets};

fn main() {
    let urls: Vec<String> = std::env::args().skip(1).collect();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    tokio::task::LocalSet::new().block_on(&rt, async move {
        let client = HttpClient::new(&presets::chrome_148_macos()).expect("client");
        for u in &urls {
            let t = Instant::now();
            match client.get_follow(u, 10).await {
                Ok(r) => println!("OXIDE {u} {}ms status={} final={} bytes={}", t.elapsed().as_millis(), r.status, r.url, r.body.len()),
                Err(e) => println!("OXIDE {u} {}ms error={e}", t.elapsed().as_millis()),
            }
        }
    });
}
