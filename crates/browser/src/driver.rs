//! Full page captures: performance observers, network and CSP events, axe.
//!
//! Same threading model as the recheck backend: the browser lives on its own
//! thread, panics are contained, and the caller only sees `Send` futures.

use std::{
    collections::HashMap,
    panic::AssertUnwindSafe,
    sync::{Arc, Mutex},
    thread::JoinHandle,
    time::{Duration, Instant},
};

use futures_util::FutureExt;
use rustenium::browsers::{
    ChromeBrowser, HttpRequest,
    cdp_browser::{CdpBrowser, RequestInterceptOptions},
};
use rustenium_cdp_definitions::browser_protocol::{emulation, network};
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};
use url::Url;

use crate::{
    chromium::{ChromiumOptions, Mode, Session, launch},
    page_js::{AXE, AXE_RUN, ProbeConfig, probe_script},
};

/// Declared network and CPU profile of a performance run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Mobile,
    Desktop,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::Mobile => "mobile",
            Profile::Desktop => "desktop",
        }
    }
}

struct Conditions {
    cpu_slowdown: f64,
    latency_ms: f64,
    /// Bytes per second; -1 disables throttling.
    down: f64,
    up: f64,
    width: i64,
    height: i64,
    scale: f64,
    mobile: bool,
}

impl Profile {
    fn conditions(self) -> Conditions {
        match self {
            // Slow 4G and a 4x slower CPU, the usual mobile lab profile.
            Profile::Mobile => Conditions {
                cpu_slowdown: 4.0,
                latency_ms: 150.0,
                down: 1_600_000.0 / 8.0,
                up: 750_000.0 / 8.0,
                width: 412,
                height: 823,
                scale: 2.625,
                mobile: true,
            },
            Profile::Desktop => Conditions {
                cpu_slowdown: 1.0,
                latency_ms: 40.0,
                down: 10_000_000.0 / 8.0,
                up: 10_000_000.0 / 8.0,
                width: 1350,
                height: 940,
                scale: 1.0,
                mobile: false,
            },
        }
    }
}

#[derive(Debug, Clone)]
pub enum CaptureKind {
    /// Throttled, clean load for timing metrics.
    Performance(Profile),
    /// Unthrottled load for resources, CSP and accessibility.
    Inspect {
        axe: bool,
        /// Injected as `Content-Security-Policy-Report-Only` on every document.
        candidate_csp: Option<String>,
        /// Click the page's controls afterwards and report the errors they raise.
        probe: Option<ProbeConfig>,
    },
}

#[derive(Debug, Clone)]
pub struct CaptureRequest {
    pub url: Url,
    pub kind: CaptureKind,
    pub timeout: Duration,
    /// Network quiet time after the load event before the page is read.
    pub quiet: Duration,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Resource {
    pub url: String,
    /// CDP resource type (`Document`, `Script`, `Image`, ...).
    pub kind: String,
    pub status: Option<u16>,
    pub protocol: Option<String>,
    pub mime: Option<String>,
    pub encoded_bytes: u64,
    pub from_cache: bool,
    pub failed: Option<String>,
    pub blocked_reason: Option<String>,
    pub frame_id: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct PageCapture {
    pub final_url: Option<Url>,
    pub status: Option<u16>,
    pub error: Option<String>,
    pub timed_out: bool,
    /// Response headers of the main document, names lowercased.
    pub main_headers: Vec<(String, String)>,
    pub resources: Vec<Resource>,
    /// Result of `window.__auditorCollect()`.
    pub page: Option<Value>,
    /// `Audits.issueAdded` params of CSP issues.
    pub csp_issues: Vec<Value>,
    pub axe: Option<Value>,
    /// Result of `PROBE`: `{clicked, skipped, blocked, results: [{selector, text, errors}]}`.
    pub probe: Option<Value>,
    /// `Audits.issueAdded` params of mixed content and deprecation issues.
    pub other_issues: Vec<Value>,
    /// `{"js": [{url, total, unused}], "css": [...]}` in bytes; `None` when not measured.
    pub coverage: Option<Value>,
    pub browser: String,
}

/// Network events reduced to resources, plus what is known about the main document.
#[derive(Debug, Default)]
pub struct EventSummary {
    pub resources: Vec<Resource>,
    pub main_status: Option<u16>,
    pub main_url: Option<String>,
    pub main_headers: Vec<(String, String)>,
    pub csp_issues: Vec<Value>,
    pub other_issues: Vec<Value>,
}

/// Unused bytes per script, from `Profiler.takePreciseCoverage`'s `result`.
///
/// Ranges nest (a function inside its parent); painted outer to inner, the
/// innermost count decides each byte. Returns `(url, total bytes, unused bytes)`.
pub fn js_coverage(result: &Value) -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    for script in result.as_array().into_iter().flatten() {
        let url = script["url"].as_str().unwrap_or_default();
        if !url.starts_with("http") {
            continue;
        }
        let mut ranges: Vec<(u64, u64, bool)> = script["functions"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|f| f["ranges"].as_array().into_iter().flatten())
            .filter_map(|r| {
                Some((
                    r["startOffset"].as_u64()?,
                    r["endOffset"].as_u64()?,
                    r["count"].as_u64()? > 0,
                ))
            })
            .collect();
        let total = ranges.iter().map(|r| r.1).max().unwrap_or(0);
        if total == 0 {
            continue;
        }
        ranges.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
        let mut used = vec![false; total as usize];
        for (start, end, run) in ranges {
            for byte in &mut used[start.min(total) as usize..end.min(total) as usize] {
                *byte = run;
            }
        }
        let unused = used.iter().filter(|u| !**u).count() as u64;
        out.push((url.to_string(), total, unused));
    }
    out
}

/// Bytes of each stylesheet not covered by a used rule.
///
/// `CSS.stopRuleUsageTracking` lists only the rules that were used; the size of
/// each sheet comes from its `CSS.styleSheetAdded` header (which also names its
/// URL), so comments and whitespace count as unused. Inline sheets are skipped.
pub fn css_coverage(rule_usage: &Value, events: &[(String, Value)]) -> Vec<(String, u64, u64)> {
    let mut sheets: std::collections::BTreeMap<&str, (&str, u64, u64)> = Default::default();
    for (m, p) in events {
        if m != "CSS.styleSheetAdded" {
            continue;
        }
        let h = &p["header"];
        if let (Some(id), Some(url), Some(len)) = (
            h["styleSheetId"].as_str(),
            h["sourceURL"].as_str(),
            h["length"].as_u64(),
        ) && url.starts_with("http")
        {
            sheets.insert(id, (url, len, 0));
        }
    }
    for r in rule_usage.as_array().into_iter().flatten() {
        if !r["used"].as_bool().unwrap_or(false) {
            continue;
        }
        let (Some(id), Some(s), Some(e)) = (
            r["styleSheetId"].as_str(),
            r["startOffset"].as_u64(),
            r["endOffset"].as_u64(),
        ) else {
            continue;
        };
        if let Some(sheet) = sheets.get_mut(id) {
            sheet.2 += e.saturating_sub(s);
        }
    }
    let mut by_url: std::collections::BTreeMap<String, (u64, u64)> = Default::default();
    for (url, len, used) in sheets.into_values() {
        let entry = by_url.entry(url.to_string()).or_default();
        entry.0 += len;
        entry.1 += len.saturating_sub(used);
    }
    by_url.into_iter().map(|(u, (t, un))| (u, t, un)).collect()
}

fn coverage_json(js: &[(String, u64, u64)], css: &[(String, u64, u64)]) -> Value {
    let rows = |v: &[(String, u64, u64)]| -> Value {
        v.iter()
            .map(|(url, total, unused)| serde_json::json!({"url": url, "total": total, "unused": unused}))
            .collect()
    };
    serde_json::json!({ "js": rows(js), "css": rows(css) })
}

/// Pure reduction of the CDP events recorded during one capture.
pub fn summarize_events(events: &[(String, Value)], main_frame: Option<&str>) -> EventSummary {
    let mut out = EventSummary::default();
    let mut index: HashMap<String, usize> = HashMap::new();
    for (method, p) in events {
        let id = p["requestId"].as_str().unwrap_or_default().to_string();
        match method.as_str() {
            "Network.requestWillBeSent" => {
                if let (Some(&i), true) = (index.get(&id), !p["redirectResponse"].is_null()) {
                    // The previous hop ended in a redirect.
                    let r = &mut out.resources[i];
                    r.status = p["redirectResponse"]["status"].as_u64().map(|s| s as u16);
                }
                out.resources.push(Resource {
                    url: p["request"]["url"].as_str().unwrap_or_default().to_string(),
                    kind: p["type"].as_str().unwrap_or("Other").to_string(),
                    frame_id: p["frameId"].as_str().map(str::to_string),
                    ..Default::default()
                });
                index.insert(id, out.resources.len() - 1);
            }
            "Network.responseReceived" => {
                let Some(&i) = index.get(&id) else { continue };
                let r = &mut out.resources[i];
                let resp = &p["response"];
                r.status = resp["status"].as_u64().map(|s| s as u16);
                r.protocol = resp["protocol"].as_str().map(str::to_string);
                r.mime = resp["mimeType"].as_str().map(str::to_string);
                r.from_cache = resp["fromDiskCache"].as_bool().unwrap_or(false)
                    || resp["fromPrefetchCache"].as_bool().unwrap_or(false);
                if let Some(url) = resp["url"].as_str() {
                    r.url = url.to_string();
                }
                let is_main = r.kind == "Document"
                    && main_frame.is_none_or(|f| p["frameId"].as_str() == Some(f));
                if is_main {
                    out.main_status = r.status;
                    out.main_url = Some(r.url.clone());
                    out.main_headers = resp["headers"]
                        .as_object()
                        .map(|h| {
                            h.iter()
                                .map(|(k, v)| {
                                    (
                                        k.to_ascii_lowercase(),
                                        v.as_str().unwrap_or_default().to_string(),
                                    )
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                }
            }
            "Network.loadingFinished" => {
                if let Some(&i) = index.get(&id) {
                    out.resources[i].encoded_bytes =
                        p["encodedDataLength"].as_f64().unwrap_or(0.0) as u64;
                }
            }
            "Network.loadingFailed" => {
                if let Some(&i) = index.get(&id) {
                    let r = &mut out.resources[i];
                    r.failed = p["errorText"].as_str().map(str::to_string);
                    r.blocked_reason = p["blockedReason"].as_str().map(str::to_string);
                }
            }
            "Audits.issueAdded" if p["issue"]["code"] == "ContentSecurityPolicyIssue" => {
                out.csp_issues.push(p.clone());
            }
            "Audits.issueAdded"
                if matches!(
                    p["issue"]["code"].as_str(),
                    Some("MixedContentIssue" | "DeprecationIssue")
                ) =>
            {
                out.other_issues.push(p.clone());
            }
            _ => {}
        }
    }
    out
}

struct Job {
    req: CaptureRequest,
    reply: oneshot::Sender<Result<PageCapture, String>>,
}

pub struct ChromiumDriver {
    tx: Mutex<Option<mpsc::UnboundedSender<Job>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    note: Arc<Mutex<Option<String>>>,
    version: Arc<Mutex<Option<String>>>,
}

async fn apply_conditions(s: &mut Session, kind: &CaptureKind) -> Result<(), String> {
    let fail = |what: &str, e: &dyn std::fmt::Debug| format!("{what}: {e:?}");
    let c = match kind {
        CaptureKind::Performance(profile) => profile.conditions(),
        CaptureKind::Inspect { .. } => Conditions {
            cpu_slowdown: 1.0,
            latency_ms: 0.0,
            down: -1.0,
            up: -1.0,
            width: 1350,
            height: 940,
            scale: 1.0,
            mobile: false,
        },
    };
    s.browser
        .send_command(
            emulation::commands::SetCpuThrottlingRate::builder()
                .rate(c.cpu_slowdown)
                .build()
                .map_err(|e| fail("cpu", &e))?,
        )
        .await
        .map_err(|e| fail("Emulation.setCPUThrottlingRate", &e))?;
    s.browser
        .send_command(
            network::commands::EmulateNetworkConditionsByRule::builder()
                .offline(false)
                .matched_network_conditions(vec![network::types::NetworkConditions {
                    url_pattern: "".into(),
                    latency: c.latency_ms,
                    download_throughput: c.down,
                    upload_throughput: c.up,
                    connection_type: None,
                    packet_loss: None,
                    packet_queue_length: None,
                    packet_reordering: None,
                }])
                .build()
                .map_err(|e| fail("network", &e))?,
        )
        .await
        .map_err(|e| fail("Network.emulateNetworkConditionsByRule", &e))?;
    s.browser
        .send_command(
            emulation::commands::SetDeviceMetricsOverride::builder()
                .width(c.width)
                .height(c.height)
                .device_scale_factor(c.scale)
                .mobile(c.mobile)
                .build()
                .map_err(|e| fail("viewport", &e))?,
        )
        .await
        .map_err(|e| fail("Emulation.setDeviceMetricsOverride", &e))?;
    s.browser
        .send_command(
            network::commands::SetCacheDisabled::builder()
                .cache_disabled(true)
                .build()
                .map_err(|e| fail("cache", &e))?,
        )
        .await
        .map_err(|e| fail("Network.setCacheDisabled", &e))?;
    Ok(())
}

/// Adds the candidate policy as a report-only header to every document response.
async fn install_candidate(s: &mut Session, candidate: &str) -> Result<(), String> {
    use rustenium_cdp_definitions::browser_protocol::fetch::{
        commands::{ContinueResponse, FulfillRequest},
        types::HeaderEntry,
    };
    use rustenium_cdp_definitions::browser_protocol::network::types::ResourceType;
    let candidate = candidate.to_string();
    s.browser
        .on_request_with_options(
            move |request| {
                let candidate = candidate.clone();
                async move {
                    if std::env::var_os("AUDITOR_BROWSER_DEBUG").is_some() {
                        eprintln!(
                            "[driver] paused {:?} response_stage={} {}",
                            request.cdp_resource_type,
                            request.is_response_stage(),
                            request.request.url
                        );
                    }
                    if request.is_response_stage()
                        && matches!(request.cdp_resource_type, ResourceType::Document)
                    {
                        let mut headers = request.response_headers.clone().unwrap_or_default();
                        headers.push(HeaderEntry::new(
                            "Content-Security-Policy-Report-Only",
                            candidate.as_str(),
                        ));
                        // Chromium ignores header overrides on a continued response, so
                        // the document is fulfilled again with the extra header.
                        let status = request.response_status_code.unwrap_or(200);
                        let body = if (300..400).contains(&status) {
                            None
                        } else {
                            request.response_body().await.ok()
                        };
                        match body {
                            Some(body) => {
                                use base64::Engine;
                                let encoded = if body.base64_encoded {
                                    body.body
                                } else {
                                    base64::engine::general_purpose::STANDARD.encode(body.body)
                                };
                                let result = request
                                    .respond_with_builder(
                                        FulfillRequest::builder()
                                            .response_code(status)
                                            .response_headers(headers)
                                            .body(rustenium_cdp_definitions::Binary::from(encoded)),
                                    )
                                    .await;
                                if std::env::var_os("AUDITOR_BROWSER_DEBUG").is_some() {
                                    eprintln!("[driver] fulfill: {result:?}");
                                }
                            }
                            None => {
                                let _ =
                                    request.continue_response(ContinueResponse::builder()).await;
                            }
                        }
                    } else if request.is_response_stage() {
                        let _ = request.continue_response(ContinueResponse::builder()).await;
                    } else {
                        let _ = request.continue_().await;
                    }
                }
            },
            RequestInterceptOptions::default().intercept_response(true),
        )
        .await
        .map_err(|e| format!("request interception: {e:?}"))
}

fn eval_string(
    result: Result<
        rustenium_cdp_definitions::js_protocol::runtime::results::EvaluateResult,
        impl std::fmt::Debug,
    >,
) -> Result<Option<String>, String> {
    let r = result.map_err(|e| format!("evaluate: {e:?}"))?;
    if let Some(ex) = r.exception_details {
        return Err(format!("script error: {}", ex.text));
    }
    Ok(r.result.value.and_then(|v| v.as_str().map(str::to_string)))
}

async fn capture(s: &mut Session, req: &CaptureRequest) -> Result<PageCapture, String> {
    s.events.lock().unwrap().clear();
    apply_conditions(s, &req.kind).await?;
    let candidate = match &req.kind {
        CaptureKind::Inspect {
            candidate_csp: Some(c),
            ..
        } => Some(c.clone()),
        _ => None,
    };
    if let Some(c) = &candidate {
        install_candidate(s, c).await?;
    }
    let measure_coverage = matches!(req.kind, CaptureKind::Inspect { .. });
    let mut tracking = false;
    if measure_coverage {
        tracking = start_coverage(s).await;
    }
    let mut out = PageCapture {
        browser: s.version.clone(),
        ..Default::default()
    };
    let started = Instant::now();
    let nav = tokio::time::timeout(
        req.timeout,
        <ChromeBrowser as CdpBrowser>::navigate(&mut s.browser, req.url.as_str()),
    )
    .await;
    let main_frame = match nav {
        Err(_) => {
            out.timed_out = true;
            None
        }
        Ok(Err(e)) => {
            out.error = Some(format!("{e:?}"));
            None
        }
        Ok(Ok(r)) => {
            out.error = r.error_text.clone();
            serde_json::to_value(&*r.frame_id)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
        }
    };
    if out.error.is_none() && !out.timed_out {
        let (mut last_len, mut last_change) = (0usize, Instant::now());
        loop {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let (len, loaded) = {
                let ev = s.events.lock().unwrap();
                (ev.len(), ev.iter().any(|(m, _)| m == "Page.loadEventFired"))
            };
            if len != last_len {
                last_len = len;
                last_change = Instant::now();
            }
            if loaded && last_change.elapsed() >= req.quiet {
                break;
            }
            if started.elapsed() > req.timeout {
                out.timed_out = true;
                break;
            }
        }
        let collected = eval_string(
            s.browser
                .evaluate_script(
                    "window.__auditorCollect ? window.__auditorCollect() : ''",
                    false,
                )
                .await,
        )?;
        out.page = collected
            .filter(|t| !t.is_empty())
            .and_then(|t| serde_json::from_str(&t).ok());
        if tracking {
            out.coverage = stop_coverage(s).await;
        }
        if let CaptureKind::Inspect { axe: true, .. } = &req.kind {
            eval_string(s.browser.evaluate_script(AXE, false).await)?;
            let report = eval_string(s.browser.evaluate_script(AXE_RUN, true).await)?;
            out.axe = report.and_then(|t| serde_json::from_str(&t).ok());
        }
        // Last, because clicking changes the page. A click that navigates away loses the answer.
        if let CaptureKind::Inspect {
            probe: Some(cfg), ..
        } = &req.kind
        {
            out.probe = eval_string(s.browser.evaluate_script(&probe_script(cfg), true).await)
                .ok()
                .flatten()
                .and_then(|t| serde_json::from_str(&t).ok());
        }
    }
    let _ = s.browser.disable_request_interception().await;
    let events = s.events.lock().unwrap().clone();
    let summary = summarize_events(&events, main_frame.as_deref());
    out.status = summary.main_status;
    out.final_url = summary.main_url.as_deref().and_then(|u| Url::parse(u).ok());
    out.main_headers = summary.main_headers;
    out.resources = summary.resources;
    out.csp_issues = summary.csp_issues;
    out.other_issues = summary.other_issues;
    if let Some(c) = out.coverage.take() {
        // Stylesheet URLs come from the events, which are only complete now.
        let css = css_coverage(&c["css_raw"], &events);
        let js: Vec<(String, u64, u64)> = c["js"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|r| {
                Some((
                    r["url"].as_str()?.to_string(),
                    r["total"].as_u64()?,
                    r["unused"].as_u64()?,
                ))
            })
            .collect();
        out.coverage = Some(coverage_json(&js, &css));
    }
    Ok(out)
}

/// Starts JS and CSS coverage. Best effort: a failure only means no coverage.
async fn start_coverage(s: &mut Session) -> bool {
    use rustenium_cdp_definitions::{
        browser_protocol::{css, dom},
        js_protocol::profiler,
    };
    let ok = s
        .browser
        .send_command(dom::commands::Enable::builder().build())
        .await
        .is_ok()
        && s.browser
            .send_command(css::commands::Enable::builder().build())
            .await
            .is_ok()
        && s.browser
            .send_command(css::commands::StartRuleUsageTracking::builder().build())
            .await
            .is_ok()
        && s.browser
            .send_command(profiler::commands::Enable::builder().build())
            .await
            .is_ok();
    if !ok {
        return false;
    }
    let cmd = profiler::commands::StartPreciseCoverage::builder()
        .detailed(true)
        .build();
    s.browser.send_command(cmd).await.is_ok()
}

/// `{"js": [...], "css_raw": rule usage}`; the CSS part is resolved to URLs by the caller.
async fn stop_coverage(s: &mut Session) -> Option<Value> {
    use rustenium_cdp_definitions::{browser_protocol::css, js_protocol::profiler};
    let js = s
        .browser
        .send_command(profiler::commands::TakePreciseCoverage::builder().build())
        .await
        .ok()
        .and_then(|r| serde_json::to_value(&r).ok())?;
    let usage = s
        .browser
        .send_command(css::commands::StopRuleUsageTracking::builder().build())
        .await
        .ok()
        .and_then(|r| serde_json::to_value(&r).ok());
    let _ = s
        .browser
        .send_command(profiler::commands::StopPreciseCoverage::builder().build())
        .await;
    if std::env::var_os("AUDITOR_BROWSER_DEBUG").is_some() {
        eprintln!(
            "[driver] coverage raw: {}",
            js.to_string().chars().take(400).collect::<String>()
        );
    }
    // The response is `{"id":..,"result":{"result":[...]}}`.
    let result = js
        .pointer("/result/result")
        .or_else(|| js.get("result").filter(|v| v.is_array()))
        .cloned()
        .unwrap_or(Value::Null);
    let js_rows: Vec<Value> = js_coverage(&result)
        .into_iter()
        .map(|(url, total, unused)| serde_json::json!({"url": url, "total": total, "unused": unused}))
        .collect();
    Some(serde_json::json!({
        "js": js_rows,
        "css_raw": usage.as_ref().and_then(|u| u.pointer("/result/ruleUsage").or_else(|| u.get("ruleUsage"))).cloned().unwrap_or(Value::Null),
    }))
}

fn set_note(note: &Mutex<Option<String>>, text: String) {
    note.lock().unwrap().get_or_insert(text);
}

fn worker(
    opts: ChromiumOptions,
    mut rx: mpsc::UnboundedReceiver<Job>,
    note: Arc<Mutex<Option<String>>>,
    version: Arc<Mutex<Option<String>>>,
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
                let _ = job.reply.send(Err(note
                    .lock()
                    .unwrap()
                    .clone()
                    .unwrap_or_else(|| "browser unavailable".into())));
                continue;
            }
            if session.is_none() {
                match AssertUnwindSafe(launch(&opts, Mode::Full))
                    .catch_unwind()
                    .await
                {
                    Ok(Ok(s)) => {
                        *version.lock().unwrap() = Some(s.version.clone());
                        session = Some(s);
                    }
                    Ok(Err(e)) => {
                        set_note(&note, format!("browser could not be started: {e}"));
                        failed = true;
                        let _ = job
                            .reply
                            .send(Err(format!("browser could not be started: {e}")));
                        continue;
                    }
                    Err(_) => {
                        set_note(
                            &note,
                            "browser could not be started (backend failure)".into(),
                        );
                        failed = true;
                        let _ = job
                            .reply
                            .send(Err("browser could not be started (backend failure)".into()));
                        continue;
                    }
                }
            }
            let s = session.as_mut().expect("session was just started");
            let result = AssertUnwindSafe(capture(s, &job.req)).catch_unwind().await;
            let result = match result {
                Ok(r) => r,
                Err(_) => {
                    set_note(&note, "browser stopped working during the audit".into());
                    failed = true;
                    session = None;
                    Err("browser stopped working during the audit".into())
                }
            };
            let _ = job.reply.send(result);
        }
    });
}

impl ChromiumDriver {
    /// The browser is started on the first capture.
    pub fn new(opts: ChromiumOptions) -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        let note = Arc::new(Mutex::new(None));
        let version = Arc::new(Mutex::new(None));
        let (n, v) = (note.clone(), version.clone());
        let thread = std::thread::Builder::new()
            .name("chromium-driver".into())
            .spawn(move || worker(opts, rx, n, v))
            .expect("the operating system can start a thread");
        ChromiumDriver {
            tx: Mutex::new(Some(tx)),
            thread: Mutex::new(Some(thread)),
            note,
            version,
        }
    }

    pub async fn capture(&self, req: CaptureRequest) -> Result<PageCapture, String> {
        let (reply, answer) = oneshot::channel();
        let sent = self
            .tx
            .lock()
            .unwrap()
            .as_ref()
            .map(|tx| tx.send(Job { req, reply }).is_ok())
            .unwrap_or(false);
        if !sent {
            return Err("browser driver is closed".into());
        }
        answer
            .await
            .unwrap_or_else(|_| Err("browser driver stopped".into()))
    }

    /// Why the browser stopped working, if it did.
    pub fn note(&self) -> Option<String> {
        self.note.lock().unwrap().clone()
    }

    /// `Chrome/153.0...` once a capture has started the browser.
    pub fn browser_version(&self) -> Option<String> {
        self.version.lock().unwrap().clone()
    }
}

impl Drop for ChromiumDriver {
    fn drop(&mut self) {
        self.tx.lock().unwrap().take();
        if let Some(thread) = self.thread.lock().unwrap().take() {
            let _ = thread.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ev(method: &str, params: Value) -> (String, Value) {
        (method.to_string(), params)
    }

    #[test]
    fn js_coverage_paints_inner_ranges_over_outer_ones() {
        let result = json!([
            {"scriptId":"1","url":"https://a.example/app.js","functions":[
                {"functionName":"","isBlockCoverage":false,"ranges":[{"startOffset":0,"endOffset":100,"count":1}]},
                {"functionName":"unused","isBlockCoverage":false,"ranges":[{"startOffset":20,"endOffset":70,"count":0}]},
                {"functionName":"inner","isBlockCoverage":true,"ranges":[{"startOffset":30,"endOffset":40,"count":2}]}
            ]},
            {"scriptId":"2","url":"","functions":[]},
            {"scriptId":"3","url":"chrome-extension://x/a.js","functions":[{"ranges":[{"startOffset":0,"endOffset":10,"count":0}]}]}
        ]);
        // Bytes 20..70 are unused except 30..40 that run again: 50 - 10.
        assert_eq!(
            js_coverage(&result),
            vec![("https://a.example/app.js".to_string(), 100, 40)]
        );
    }

    #[test]
    fn css_coverage_sums_unused_rule_bytes_per_stylesheet_url() {
        let events = vec![
            ev(
                "CSS.styleSheetAdded",
                json!({"header": {"styleSheetId": "S1", "sourceURL": "https://a.example/site.css", "length": 400}}),
            ),
            ev(
                "CSS.styleSheetAdded",
                json!({"header": {"styleSheetId": "S2", "sourceURL": "", "length": 50}}),
            ),
        ];
        // Only used rules are listed; everything else in the sheet is unused.
        let usage = json!([
            {"styleSheetId": "S1", "startOffset": 0, "endOffset": 100, "used": true},
            {"styleSheetId": "S2", "startOffset": 0, "endOffset": 50, "used": true}
        ]);
        assert_eq!(
            css_coverage(&usage, &events),
            vec![("https://a.example/site.css".to_string(), 400, 300)]
        );
    }

    #[test]
    fn mixed_content_and_deprecation_issues_are_kept_apart_from_csp() {
        let events = vec![
            ev(
                "Audits.issueAdded",
                json!({"issue":{"code":"MixedContentIssue"}}),
            ),
            ev(
                "Audits.issueAdded",
                json!({"issue":{"code":"DeprecationIssue"}}),
            ),
            ev(
                "Audits.issueAdded",
                json!({"issue":{"code":"ContentSecurityPolicyIssue"}}),
            ),
        ];
        let s = summarize_events(&events, None);
        assert_eq!((s.csp_issues.len(), s.other_issues.len()), (1, 2));
    }

    #[test]
    fn events_become_resources_with_the_main_document() {
        let events = vec![
            ev(
                "Network.requestWillBeSent",
                json!({"requestId":"1","type":"Document","frameId":"F","request":{"url":"https://a.example/"}}),
            ),
            ev(
                "Network.responseReceived",
                json!({"requestId":"1","type":"Document","frameId":"F","response":{"url":"https://a.example/","status":200,"protocol":"h2","mimeType":"text/html","headers":{"Content-Security-Policy":"default-src 'self'"}}}),
            ),
            ev(
                "Network.loadingFinished",
                json!({"requestId":"1","encodedDataLength":1234.0}),
            ),
            ev(
                "Network.requestWillBeSent",
                json!({"requestId":"2","type":"Script","frameId":"F","request":{"url":"https://cdn.example/a.js"}}),
            ),
            ev(
                "Network.responseReceived",
                json!({"requestId":"2","type":"Script","frameId":"F","response":{"url":"https://cdn.example/a.js","status":200,"protocol":"http/1.1","mimeType":"text/javascript","fromDiskCache":false}}),
            ),
            ev(
                "Network.loadingFinished",
                json!({"requestId":"2","encodedDataLength":500.0}),
            ),
            ev(
                "Network.requestWillBeSent",
                json!({"requestId":"3","type":"Image","frameId":"F","request":{"url":"https://img.example/p.png"}}),
            ),
            ev(
                "Network.loadingFailed",
                json!({"requestId":"3","errorText":"net::ERR_BLOCKED_BY_CSP","blockedReason":"csp"}),
            ),
            ev(
                "Audits.issueAdded",
                json!({"issue":{"code":"ContentSecurityPolicyIssue"}}),
            ),
            ev(
                "Audits.issueAdded",
                json!({"issue":{"code":"HeavyAdIssue"}}),
            ),
        ];
        let s = summarize_events(&events, Some("F"));
        assert_eq!(s.resources.len(), 3);
        assert_eq!(s.main_status, Some(200));
        assert_eq!(s.main_url.as_deref(), Some("https://a.example/"));
        assert_eq!(
            s.main_headers,
            vec![(
                "content-security-policy".to_string(),
                "default-src 'self'".to_string()
            )]
        );
        assert_eq!(s.resources[1].encoded_bytes, 500);
        assert_eq!(s.resources[1].protocol.as_deref(), Some("http/1.1"));
        assert_eq!(s.resources[2].blocked_reason.as_deref(), Some("csp"));
        assert_eq!(s.csp_issues.len(), 1);
    }

    #[test]
    fn redirects_keep_each_hop_and_the_final_response_wins() {
        let events = vec![
            ev(
                "Network.requestWillBeSent",
                json!({"requestId":"1","type":"Document","frameId":"F","request":{"url":"http://a.example/"}}),
            ),
            ev(
                "Network.requestWillBeSent",
                json!({"requestId":"1","type":"Document","frameId":"F","request":{"url":"https://a.example/"},"redirectResponse":{"status":301}}),
            ),
            ev(
                "Network.responseReceived",
                json!({"requestId":"1","type":"Document","frameId":"F","response":{"url":"https://a.example/","status":200,"headers":{}}}),
            ),
            // A sub-frame document must not be taken for the main one.
            ev(
                "Network.requestWillBeSent",
                json!({"requestId":"2","type":"Document","frameId":"G","request":{"url":"https://frame.example/"}}),
            ),
            ev(
                "Network.responseReceived",
                json!({"requestId":"2","type":"Document","frameId":"G","response":{"url":"https://frame.example/","status":404,"headers":{}}}),
            ),
        ];
        let s = summarize_events(&events, Some("F"));
        assert_eq!(s.resources.len(), 3);
        assert_eq!(s.resources[0].status, Some(301));
        assert_eq!(s.main_status, Some(200));
        assert_eq!(s.main_url.as_deref(), Some("https://a.example/"));
    }
}
