//! `cargo run -p auditor-browser --example recheck -- URL...`: one outcome per URL.
use std::time::Instant;

use auditor_browser::{ChromiumOptions, ChromiumRechecker, detect};
use auditor_net::recheck::Rechecker;
use url::Url;

#[tokio::main]
async fn main() {
    let binary = detect::find(None).expect("a browser");
    let mut opts = ChromiumOptions::new(binary);
    if let Ok(flags) = std::env::var("AUDITOR_BROWSER_FLAGS") {
        opts.extra_flags = flags.split_whitespace().map(str::to_string).collect();
    }
    let browser = ChromiumRechecker::new(opts);
    for arg in std::env::args().skip(1) {
        let url = Url::parse(&arg).unwrap();
        let t = Instant::now();
        let outcome = browser.recheck(&url).await;
        println!(
            "{arg} {}ms {outcome:?} note={:?}",
            t.elapsed().as_millis(),
            browser.status_note()
        );
    }
}
