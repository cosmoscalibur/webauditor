//! Spike: classify URLs from argv with headless Chromium over CDP (final status, error text).
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rustenium::browsers::{ChromeBrowser, ChromeConfig, cdp_browser::CdpBrowser};
use rustenium_cdp_definitions::browser_protocol::{emulation, network, page};
use serde_json::Value;

const CHROME: &str = "/opt/pw-browsers/chromium-1243/chrome-linux64/chrome";
const UA: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";

#[tokio::main]
async fn main() {
    let urls: Vec<String> = std::env::args().skip(1).collect();
    let mut flags = vec!["--headless=new".to_string(), "--disable-gpu".into(), "--ignore-certificate-errors".into()];
    if let Ok(p) = std::env::var("SPIKE_PROXY") {
        flags.push(format!("--proxy-server={p}"));
    }
    let mut browser = ChromeBrowser::new(ChromeConfig {
        enable_bidi: false,
        enable_cdp: true,
        chrome_executable_path: Some(CHROME.into()),
        browser_flags: Some(flags),
        ..Default::default()
    })
    .await;
    let events: Arc<Mutex<Vec<(String, Value)>>> = Arc::default();
    let sink = events.clone();
    browser
        .add_event_handler(
            ["Network.responseReceived", "Network.loadingFailed", "Page.loadEventFired"],
            move |e| {
                let sink = sink.clone();
                async move { sink.lock().unwrap().push((e.method, e.params)) }
            },
        )
        .await;
    let _ = browser.send_command(network::commands::Enable::builder().build()).await;
    let _ = browser.send_command(page::commands::Enable::builder().build()).await;
    let _ = browser
        .send_command(emulation::commands::SetUserAgentOverride::builder().user_agent(UA).build().unwrap())
        .await;
    for url in urls {
        events.lock().unwrap().clear();
        let t = Instant::now();
        let nav = <ChromeBrowser as CdpBrowser>::navigate(&mut browser, url.as_str()).await;
        let deadline = Instant::now() + Duration::from_secs(25);
        loop {
            let done = events.lock().unwrap().iter().any(|(m, p)| m == "Page.loadEventFired" || (m == "Network.loadingFailed" && p["type"] == "Document"));
            if done || Instant::now() > deadline {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let ev = events.lock().unwrap().clone();
        let doc = ev.iter().rev().find(|(m, p)| m == "Network.responseReceived" && p["type"] == "Document");
        let status = doc.and_then(|(_, p)| p["response"]["status"].as_i64());
        let final_url = doc.and_then(|(_, p)| p["response"]["url"].as_str()).unwrap_or("");
        let err = nav.as_ref().ok().and_then(|r| r.error_text.clone());
        println!("CHROME {url} {}ms status={status:?} final={final_url} error={err:?}", t.elapsed().as_millis());
    }
}
