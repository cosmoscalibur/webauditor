//! `cargo run -p auditor-browser --example capture -- URL [candidate-csp]`: dumps one inspect capture.
use std::time::Duration;

use auditor_browser::{CaptureKind, CaptureRequest, ChromiumDriver, ChromiumOptions, detect};
use url::Url;

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let url = Url::parse(&args.next().expect("url")).unwrap();
    let candidate = args.next();
    let mut opts = ChromiumOptions::new(detect::find(None).expect("a browser"));
    if let Ok(flags) = std::env::var("AUDITOR_BROWSER_FLAGS") {
        opts.extra_flags = flags.split_whitespace().map(str::to_string).collect();
    }
    let driver = ChromiumDriver::new(opts);
    let capture = driver
        .capture(CaptureRequest {
            url,
            kind: CaptureKind::Inspect {
                axe: false,
                candidate_csp: candidate,
                probe: false,
            },
            timeout: Duration::from_secs(30),
            quiet: Duration::from_millis(800),
        })
        .await;
    println!("{capture:#?}");
}
