//! Spike: rustenium over CDP only (no chromedriver), Chromium from PATH-less explicit binary.
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rustenium::browsers::{ChromeBrowser, ChromeConfig, cdp_browser::CdpBrowser};
use rustenium_cdp_definitions::browser_protocol::{audits, emulation, network, page};
use serde_json::Value;

const CHROME: &str = "/opt/pw-browsers/chromium-1243/chrome-linux64/chrome";
const BASE: &str = "http://127.0.0.1:18080";

type Events = Arc<Mutex<Vec<(String, Value)>>>;

fn summarize(events: &[(String, Value)]) -> String {
    let mut out = Vec::new();
    let mut doc_status = None;
    let mut doc_url = None;
    let mut redirects = 0;
    let mut subresources = 0;
    let mut failed = None;
    let mut loaded = false;
    let mut csp = 0;
    for (m, p) in events {
        match m.as_str() {
            "Network.responseReceived" => {
                if p["type"] == "Document" {
                    doc_status = p["response"]["status"].as_i64();
                    doc_url = p["response"]["url"].as_str().map(str::to_string);
                } else {
                    subresources += 1;
                }
            }
            "Network.requestWillBeSent" => {
                if p.get("redirectResponse").is_some_and(|v| !v.is_null()) {
                    redirects += 1;
                }
            }
            "Network.loadingFailed" => {
                failed = Some(format!(
                    "{} (type={}, blocked={})",
                    p["errorText"], p["type"], p["blockedReason"]
                ));
            }
            "Page.loadEventFired" => loaded = true,
            "Audits.issueAdded" => {
                if p["issue"]["code"] == "ContentSecurityPolicyIssue" {
                    csp += 1;
                }
            }
            _ => {}
        }
    }
    out.push(format!("status={doc_status:?}"));
    out.push(format!("final_url={doc_url:?}"));
    out.push(format!("redirects={redirects}"));
    out.push(format!("subresources={subresources}"));
    out.push(format!("loaded={loaded}"));
    out.push(format!("csp_issues={csp}"));
    if let Some(f) = failed {
        out.push(format!("failed={f}"));
    }
    out.join(" ")
}

async fn visit(browser: &mut ChromeBrowser, events: &Events, url: &str) {
    events.lock().unwrap().clear();
    let t = Instant::now();
    let nav = <ChromeBrowser as CdpBrowser>::navigate(browser, url).await;
    let nav_desc = match &nav {
        Ok(r) => format!("ok error_text={:?}", r.error_text),
        Err(e) => format!("err {e:?}"),
    };
    // Wait for load or failure.
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        {
            let ev = events.lock().unwrap();
            if ev.iter().any(|(m, _)| m == "Page.loadEventFired" || m == "Network.loadingFailed") {
                break;
            }
        }
        if Instant::now() > deadline {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    tokio::time::sleep(Duration::from_millis(150)).await; // late events (audits)
    let ev = events.lock().unwrap().clone();
    println!(
        "{:<28} {:>5}ms nav={} {}",
        url.trim_start_matches(BASE),
        t.elapsed().as_millis(),
        nav_desc,
        summarize(&ev)
    );
}

#[tokio::main]
async fn main() {
    let t = Instant::now();
    let mut browser = ChromeBrowser::new(ChromeConfig {
        enable_bidi: false,
        enable_cdp: true,
        chrome_executable_path: Some(CHROME.into()),
        browser_flags: Some(vec!["--headless=new".into(), "--disable-gpu".into()]),
        ..Default::default()
    })
    .await;
    println!("launch_ms={}", t.elapsed().as_millis());
    let drivers = std::process::Command::new("pgrep").arg("-c").arg("chromedriver").output().unwrap();
    println!("chromedriver processes: {}", String::from_utf8_lossy(&drivers.stdout).trim());

    let events: Events = Arc::default();
    let sink = events.clone();
    browser
        .add_event_handler(
            [
                "Network.responseReceived",
                "Network.requestWillBeSent",
                "Network.loadingFailed",
                "Page.loadEventFired",
                "Audits.issueAdded",
            ],
            move |e| {
                let sink = sink.clone();
                async move {
                    sink.lock().unwrap().push((e.method, e.params));
                }
            },
        )
        .await;
    for (name, res) in [
        ("Network.enable", browser.send_command(network::commands::Enable::builder().build()).await.map(|_| ())),
        ("Page.enable", browser.send_command(page::commands::Enable::builder().build()).await.map(|_| ())),
        ("Audits.enable", browser.send_command(audits::commands::Enable::builder().build()).await.map(|_| ())),
    ] {
        println!("{name}: {res:?}");
    }

    println!("\n-- link-verification scenarios (default UA)");
    for p in ["/ok", "/missing", "/forbidden", "/rate", "/redir", "/headblock", "/res", "/csp"] {
        visit(&mut browser, &events, &format!("{BASE}{p}")).await;
    }
    visit(&mut browser, &events, "http://127.0.0.1:1/x").await;
    visit(&mut browser, &events, "http://does-not-exist.invalid/x").await;

    println!("\n-- throttling commands");
    let cpu = browser
        .send_command(emulation::commands::SetCpuThrottlingRate::builder().rate(4.0).build().unwrap())
        .await;
    println!("Emulation.setCPUThrottlingRate(4): {:?}", cpu.map(|_| ()));
    let net = browser
        .send_command(
            network::commands::EmulateNetworkConditionsByRule::builder()
                .offline(false)
                .matched_network_conditions(vec![network::types::NetworkConditions {
                    url_pattern: "".into(),
                    latency: 150.0,
                    download_throughput: 1_600_000.0 / 8.0,
                    upload_throughput: 750_000.0 / 8.0,
                    connection_type: None,
                    packet_loss: None,
                    packet_queue_length: None,
                    packet_reordering: None,
                }])
                .build()
                .unwrap(),
        )
        .await;
    println!("Network.emulateNetworkConditionsByRule: {:?}", net.map(|_| ()));
    visit(&mut browser, &events, &format!("{BASE}/res")).await;
    let _ = browser
        .send_command(emulation::commands::SetCpuThrottlingRate::builder().rate(1.0).build().unwrap())
        .await;

    println!("\n-- user-agent override");
    let ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/150.0.0.0 Safari/537.36";
    let r = browser
        .send_command(emulation::commands::SetUserAgentOverride::builder().user_agent(ua).build().unwrap())
        .await;
    println!("Emulation.setUserAgentOverride: {:?}", r.map(|_| ()));
    visit(&mut browser, &events, &format!("{BASE}/ua")).await;
    println!("done");
}
