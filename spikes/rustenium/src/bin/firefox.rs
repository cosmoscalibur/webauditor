//! Spike: Firefox over WebDriver BiDi without geckodriver.
use std::{
    collections::HashSet,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use rustenium::browsers::{BidiBrowser, FirefoxConfig, firefox};

const FIREFOX: &str = "/tmp/claude-0/ff-dl/firefox/firefox";
const BASE: &str = "http://127.0.0.1:18080";

#[tokio::main]
async fn main() {
    let t = Instant::now();
    let mut browser = firefox(Some(FirefoxConfig {
        firefox_executable_path: Some(FIREFOX.into()),
        browser_flags: Some(vec!["--headless".into()]),
        ..Default::default()
    }))
    .await;
    println!("launch_ms={}", t.elapsed().as_millis());
    let drivers = std::process::Command::new("pgrep").arg("-c").arg("geckodriver").output().unwrap();
    println!("geckodriver processes: {}", String::from_utf8_lossy(&drivers.stdout).trim());

    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let sink = seen.clone();
    let sub = browser
        .subscribe_events(
            HashSet::from(["network.responseCompleted", "network.fetchError"]),
            move |event| {
                let sink = sink.clone();
                async move {
                    let text = format!("{event:?}");
                    sink.lock().unwrap().push(text);
                }
            },
        )
        .await;
    println!("subscribe: {:?}", sub.map(|_| ()));
    // Workaround: the initial tab predates the contextCreated subscription.
    let created = browser.create_context(false).await;
    println!("create_context: {:?}", created.map(|_| ()));
    tokio::time::sleep(Duration::from_millis(500)).await;
    println!("active context: {:?}", browser.get_active_context_id().map(|c| format!("{c:?}")));
    for p in ["/ok", "/missing", "/forbidden", "/redir"] {
        seen.lock().unwrap().clear();
        let t = Instant::now();
        let r = browser.navigate(&format!("{BASE}{p}")).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let events = seen.lock().unwrap().clone();
        let statuses: Vec<String> = events
            .iter()
            .filter_map(|e| {
                let i = e.find("status: ")?;
                Some(e[i..].chars().take(12).collect::<String>())
            })
            .collect();
        println!("{p:<10} {:>4}ms nav={:?} events={} statuses={:?}", t.elapsed().as_millis(), r.map(|_| ()), events.len(), statuses);
    }
    let r = browser.navigate("http://does-not-exist.invalid/x").await;
    println!("nxdomain nav: {:?}", r.map(|_| ()));
    let ua = browser.evaluate_script("navigator.userAgent".to_string(), true).await;
    println!("ua eval: {:?}", ua.map(|_| ()));
    let _ = browser.close().await;
}
