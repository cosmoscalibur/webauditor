//! Chromium over CDP (rustenium) as the browser recheck backend.
//!
//! rustenium's futures are not `Send` and its failures panic, so the browser
//! lives on a dedicated thread with its own runtime; panics are caught there
//! and turn into "backend unavailable". Only the main document matters: scripts
//! are disabled, every other resource type is refused and the page load is
//! stopped as soon as the main response arrives, so third-party pages are
//! touched as little as possible.

use std::{
    panic::AssertUnwindSafe,
    path::PathBuf,
    sync::{Arc, Mutex},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use auditor_net::{
    client::{AUDITOR_HEADER, BROWSER_USER_AGENT},
    recheck::{RecheckOutcome, Rechecker},
};
use futures_util::FutureExt;
use rustenium::browsers::{
    ChromeBrowser, ChromeConfig, HttpRequest,
    cdp_browser::{CdpBrowser, RequestInterceptOptions},
};
use rustenium_cdp_definitions::browser_protocol::{
    emulation,
    network::{self, types::ResourceType},
    page,
};
use serde_json::Value;
use tempfile::TempDir;
use tokio::sync::{mpsc, oneshot};
use url::Url;

use crate::classify::{Observation, classify};

#[derive(Debug, Clone)]
pub struct ChromiumOptions {
    pub binary: PathBuf,
    /// Extra Chromium command-line flags (e.g. for TLS-inspecting environments).
    pub extra_flags: Vec<String>,
    /// Maximum time for one URL.
    pub navigation_timeout: Duration,
}

impl ChromiumOptions {
    pub fn new(binary: PathBuf) -> Self {
        ChromiumOptions {
            binary,
            extra_flags: Vec::new(),
            navigation_timeout: Duration::from_secs(25),
        }
    }
}

pub(crate) type Events = Arc<Mutex<Vec<(String, Value)>>>;

/// What a session is for.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Link recheck: main document only.
    DocumentOnly,
    /// Page audits: everything loads and observers are installed.
    Full,
}

pub(crate) struct Session {
    pub(crate) browser: ChromeBrowser,
    pub(crate) events: Events,
    pub(crate) version: String,
    pub(crate) _profile: TempDir,
}

struct Job {
    url: Url,
    reply: oneshot::Sender<RecheckOutcome>,
}

pub struct ChromiumRechecker {
    tx: Mutex<Option<mpsc::UnboundedSender<Job>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    note: Arc<Mutex<Option<String>>>,
}

#[cfg(unix)]
pub(crate) fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

#[cfg(not(unix))]
pub(crate) fn is_root() -> bool {
    false
}

pub(crate) async fn launch(opts: &ChromiumOptions, mode: Mode) -> Result<Session, String> {
    let profile =
        tempfile::tempdir().map_err(|e| format!("cannot create a browser profile: {e}"))?;
    let mut flags: Vec<String> = [
        "--headless=new",
        "--disable-gpu",
        "--disable-extensions",
        "--disable-background-networking",
        "--mute-audio",
    ]
    .iter()
    .map(ToString::to_string)
    .collect();
    // Browser-wide, so that requests made outside the page (favicon) match.
    flags.push(format!("--user-agent={BROWSER_USER_AGENT}"));
    flags.extend(opts.extra_flags.iter().cloned());
    let mut browser = ChromeBrowser::new(ChromeConfig {
        enable_bidi: false,
        enable_cdp: true,
        chrome_executable_path: Some(opts.binary.display().to_string()),
        user_data_dir: Some(profile.path().display().to_string()),
        browser_flags: Some(flags),
        // Chromium refuses its sandbox as root; everywhere else keep it on.
        sandbox: !is_root(),
        connection_timeout: Some(Duration::from_secs(10)),
        ..Default::default()
    })
    .await;
    let events: Events = Arc::default();
    let sink = events.clone();
    browser
        .add_event_handler(
            [
                "Network.requestWillBeSent",
                "Network.responseReceived",
                "Network.loadingFinished",
                "Network.loadingFailed",
                "Page.loadEventFired",
                "Audits.issueAdded",
                "CSS.styleSheetAdded",
            ],
            move |e| {
                let sink = sink.clone();
                async move {
                    sink.lock().unwrap().push((e.method, e.params));
                }
            },
        )
        .await;
    let fail = |what: &str, e: &dyn std::fmt::Debug| format!("{what}: {e:?}");
    browser
        .send_command(network::commands::Enable::builder().build())
        .await
        .map_err(|e| fail("Network.enable", &e))?;
    browser
        .send_command(page::commands::Enable::builder().build())
        .await
        .map_err(|e| fail("Page.enable", &e))?;
    browser
        .send_command(
            emulation::commands::SetUserAgentOverride::builder()
                .user_agent(BROWSER_USER_AGENT)
                .build()
                .map_err(|e| fail("user agent", &e))?,
        )
        .await
        .map_err(|e| fail("Emulation.setUserAgentOverride", &e))?;
    if mode == Mode::DocumentOnly {
        // Everything but documents is refused: the verdict needs only the main
        // response, and third-party pages should not be loaded any further.
        // rustenium 1.1.15 ignores the resource-type filter on the first
        // registration (every request pauses), so documents are continued here.
        browser
            .on_request_with_options(
                |request| async move {
                    if matches!(request.cdp_resource_type, ResourceType::Document) {
                        let _ = request.continue_().await;
                    } else {
                        let _ = request.abort().await;
                    }
                },
                RequestInterceptOptions::default().resource_types([
                    ResourceType::Stylesheet,
                    ResourceType::Image,
                    ResourceType::Media,
                    ResourceType::Font,
                    ResourceType::Script,
                    ResourceType::TextTrack,
                    ResourceType::Xhr,
                    ResourceType::Fetch,
                    ResourceType::Prefetch,
                    ResourceType::EventSource,
                    ResourceType::WebSocket,
                    ResourceType::Manifest,
                    ResourceType::Ping,
                    ResourceType::Other,
                ]),
            )
            .await
            .map_err(|e| fail("request interception", &e))?;
        browser
            .send_command(
                emulation::commands::SetScriptExecutionDisabled::builder()
                    .value(true)
                    .build()
                    .map_err(|e| fail("script execution", &e))?,
            )
            .await
            .map_err(|e| fail("Emulation.setScriptExecutionDisabled", &e))?;
    } else {
        browser
            .send_command(
                rustenium_cdp_definitions::browser_protocol::audits::commands::Enable::builder()
                    .build(),
            )
            .await
            .map_err(|e| fail("Audits.enable", &e))?;
        browser
            .add_preload_script(crate::page_js::INIT_SCRIPT)
            .await
            .map_err(|e| fail("init script", &e))?;
    }
    let headers =
        network::types::Headers::new(serde_json::json!({ AUDITOR_HEADER.0: AUDITOR_HEADER.1 }));
    browser
        .send_command(
            network::commands::SetExtraHttpHeaders::builder()
                .headers(headers)
                .build()
                .map_err(|e| fail("headers", &e))?,
        )
        .await
        .map_err(|e| fail("Network.setExtraHTTPHeaders", &e))?;
    let version = match browser
        .send_command(
            rustenium_cdp_definitions::browser_protocol::browser::commands::GetVersion::builder()
                .build(),
        )
        .await
    {
        Ok(r) => r.result["product"]
            .as_str()
            .unwrap_or("unknown")
            .to_string(),
        Err(_) => "unknown".to_string(),
    };
    Ok(Session {
        browser,
        events,
        version,
        _profile: profile,
    })
}

/// Status and final URL of the main-frame document, or its failure text.
fn main_document(events: &Events, frame: Option<&str>) -> Option<Result<(u16, Url), String>> {
    let events = events.lock().unwrap();
    for (method, p) in events.iter().rev() {
        if p["type"] != "Document" || frame.is_some_and(|f| p["frameId"] != f) {
            // `loadingFailed` carries no frame id; its type is enough.
            if !(method == "Network.loadingFailed" && p["type"] == "Document") {
                continue;
            }
        }
        match method.as_str() {
            "Network.responseReceived" => {
                let status = p["response"]["status"].as_u64()? as u16;
                let url = Url::parse(p["response"]["url"].as_str()?).ok()?;
                return Some(Ok((status, url)));
            }
            "Network.loadingFailed" => {
                return Some(Err(p["errorText"]
                    .as_str()
                    .unwrap_or("unknown")
                    .to_string()));
            }
            _ => {}
        }
    }
    None
}

async fn observe(session: &mut Session, url: &Url, timeout: Duration) -> Observation {
    session.events.lock().unwrap().clear();
    let started = Instant::now();
    let mut obs = Observation {
        requested: url.clone(),
        final_url: None,
        status: None,
        error_text: None,
        timed_out: false,
    };
    let nav = tokio::time::timeout(
        timeout,
        <ChromeBrowser as CdpBrowser>::navigate(&mut session.browser, url.as_str()),
    )
    .await;
    let result = match nav {
        Err(_) => {
            obs.timed_out = true;
            return obs;
        }
        Ok(Err(e)) => {
            obs.error_text = Some(format!("{e:?}"));
            return obs;
        }
        Ok(Ok(r)) => r,
    };
    obs.error_text = result.error_text.clone();
    let frame = serde_json::to_value(&*result.frame_id)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string));
    if obs.error_text.is_none() {
        loop {
            match main_document(&session.events, frame.as_deref()) {
                Some(Ok((status, final_url))) => {
                    obs.status = Some(status);
                    obs.final_url = Some(final_url);
                    break;
                }
                Some(Err(text)) => {
                    obs.error_text = Some(text);
                    break;
                }
                None => {}
            }
            if started.elapsed() > timeout {
                obs.timed_out = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    // The verdict needs the main document only.
    let _ = session
        .browser
        .send_command(page::commands::StopLoading::builder().build())
        .await;
    obs
}

fn set_note(note: &Mutex<Option<String>>, text: String) {
    note.lock().unwrap().get_or_insert(text);
}

fn worker(
    opts: ChromiumOptions,
    mut rx: mpsc::UnboundedReceiver<Job>,
    note: Arc<Mutex<Option<String>>>,
) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            set_note(&note, format!("browser runtime failed: {e}"));
            return;
        }
    };
    runtime.block_on(async move {
        let mut session: Option<Session> = None;
        let mut failed = false;
        while let Some(job) = rx.recv().await {
            if failed {
                let _ = job.reply.send(RecheckOutcome::Uncertain);
                continue;
            }
            if session.is_none() {
                match AssertUnwindSafe(launch(&opts, Mode::DocumentOnly))
                    .catch_unwind()
                    .await
                {
                    Ok(Ok(s)) => session = Some(s),
                    Ok(Err(e)) => {
                        set_note(&note, format!("browser could not be started: {e}"));
                        failed = true;
                        let _ = job.reply.send(RecheckOutcome::Uncertain);
                        continue;
                    }
                    Err(_) => {
                        set_note(
                            &note,
                            "browser could not be started (backend failure)".into(),
                        );
                        failed = true;
                        let _ = job.reply.send(RecheckOutcome::Uncertain);
                        continue;
                    }
                }
            }
            let s = session.as_mut().expect("session was just started");
            let outcome = AssertUnwindSafe(observe(s, &job.url, opts.navigation_timeout))
                .catch_unwind()
                .await;
            let outcome = match outcome {
                Ok(obs) => {
                    if std::env::var_os("AUDITOR_BROWSER_DEBUG").is_some() {
                        eprintln!("[browser] {obs:?}");
                    }
                    classify(&obs)
                }
                Err(_) => {
                    set_note(&note, "browser stopped working during the rechecks".into());
                    failed = true;
                    session = None;
                    RecheckOutcome::Uncertain
                }
            };
            let _ = job.reply.send(outcome);
        }
    });
}

impl ChromiumRechecker {
    /// The browser is started on the first recheck, not here.
    pub fn new(opts: ChromiumOptions) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let note = Arc::new(Mutex::new(None));
        let worker_note = note.clone();
        let thread = std::thread::Builder::new()
            .name("chromium-recheck".into())
            .spawn(move || worker(opts, rx, worker_note))
            .expect("the operating system can start a thread");
        ChromiumRechecker {
            tx: Mutex::new(Some(tx)),
            thread: Mutex::new(Some(thread)),
            note,
        }
    }
}

impl Rechecker for ChromiumRechecker {
    fn available(&self) -> bool {
        true
    }

    fn unavailable_reason(&self) -> String {
        String::new()
    }

    fn status_note(&self) -> Option<String> {
        self.note.lock().unwrap().clone()
    }

    fn recheck<'a>(
        &'a self,
        url: &'a Url,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = RecheckOutcome> + Send + 'a>> {
        Box::pin(async move {
            let (reply, answer) = oneshot::channel();
            let sent = self
                .tx
                .lock()
                .unwrap()
                .as_ref()
                .map(|tx| {
                    tx.send(Job {
                        url: url.clone(),
                        reply,
                    })
                    .is_ok()
                })
                .unwrap_or(false);
            if !sent {
                return RecheckOutcome::Uncertain;
            }
            answer.await.unwrap_or(RecheckOutcome::Uncertain)
        })
    }
}

impl Drop for ChromiumRechecker {
    fn drop(&mut self) {
        // Closing the channel ends the worker, which drops (kills) the browser.
        self.tx.lock().unwrap().take();
        if let Some(thread) = self.thread.lock().unwrap().take() {
            let _ = thread.join();
        }
    }
}
