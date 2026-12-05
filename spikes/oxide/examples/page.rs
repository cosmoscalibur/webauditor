use std::time::Instant;
use browser_oxide::{Page, stealth::presets};

fn main() {
    let u = std::env::args().nth(1).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    tokio::task::LocalSet::new().block_on(&rt, async move {
        let t = Instant::now();
        match Page::navigate(&u, presets::chrome_148_macos(), 5).await {
            Ok(mut p) => {
                let v = p.challenge_verdict();
                let ua = p.evaluate("navigator.userAgent").unwrap_or_default();
                println!("Page {u} {}ms title={:?} bytes={} verdict={} ua={ua}", t.elapsed().as_millis(), p.title(), p.content().len(), v.as_str());
            }
            Err(e) => println!("Page {u} {}ms error={e}", t.elapsed().as_millis()),
        }
    });
    std::process::exit(0);
}
