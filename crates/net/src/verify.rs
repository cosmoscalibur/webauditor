//! Verification of one URL: HEAD with GET fallback, bounded retries, manual
//! redirect chain, per-host politeness and circuit breaker.

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use auditor_model::{Attempt, Hop, LinkRecord, Verdict};
use auditor_policy::Scope;
use reqwest::Method;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use url::Url;

use crate::{
    cache::{Entry, MAX_TRUST_SECS, PageCache, now, parse_lastmod},
    classify::{Outcome, classify_error, classify_status, is_redirect},
    client::{HttpClient, Response, TransportError},
};

#[derive(Debug, Clone)]
pub struct VerifierConfig {
    pub max_redirects: usize,
    /// Retries after the first attempt (timeout, 429, 5xx).
    pub max_retries: u32,
    pub backoff_base: Duration,
    pub retry_after_cap: Duration,
    /// Minimum time between request starts to the same host.
    pub host_gap: Duration,
    pub host_concurrency: usize,
    /// Consecutive `uncertain` answers after which an external host is not probed again.
    pub circuit_threshold: u32,
    /// Maximum number of HTTP requests for the whole run.
    pub request_budget: Option<u64>,
}

impl Default for VerifierConfig {
    fn default() -> Self {
        VerifierConfig {
            max_redirects: 10,
            max_retries: 2,
            backoff_base: Duration::from_millis(500),
            retry_after_cap: Duration::from_secs(20),
            host_gap: Duration::from_millis(100),
            host_concurrency: 2,
            circuit_threshold: 5,
            request_budget: None,
        }
    }
}

struct HostState {
    sem: Semaphore,
    last: AsyncMutex<Option<Instant>>,
    uncertain: AtomicU32,
}

#[derive(Clone, Copy)]
enum Mode {
    /// `HEAD`, falling back to `GET`.
    Head,
    /// `GET` reading up to this many body bytes.
    Get(usize),
}

struct Walk {
    attempts: Vec<Attempt>,
    chain: Vec<Hop>,
    final_url: Url,
    outcome: Outcome,
    status: Option<u16>,
    content_type: Option<String>,
    headers: Vec<(String, String)>,
    body: Option<Vec<u8>>,
    /// The first request was conditional and the server answered 304.
    not_modified: bool,
}

pub struct PageFetch {
    pub record: LinkRecord,
    pub final_url: Url,
    /// Response headers of the final response, names lowercased.
    pub headers: Vec<(String, String)>,
    /// Decoded body, only for 2xx HTML responses.
    pub body: Option<String>,
}

pub struct Verifier {
    client: HttpClient,
    scope: Scope,
    cfg: VerifierConfig,
    hosts: Mutex<HashMap<String, Arc<HostState>>>,
    requests: AtomicU64,
}

fn host_key(url: &Url) -> String {
    match url.port() {
        Some(p) => format!("{}:{p}", url.host_str().unwrap_or_default()),
        None => url.host_str().unwrap_or_default().to_string(),
    }
}

fn is_html(content_type: Option<&str>) -> bool {
    match content_type {
        None => true,
        Some(ct) => {
            let ct = ct.to_ascii_lowercase();
            ct.contains("text/html") || ct.contains("application/xhtml")
        }
    }
}

fn jitter() -> Duration {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    Duration::from_millis(u64::from(nanos % 100))
}

impl Verifier {
    pub fn new(client: HttpClient, scope: Scope, cfg: VerifierConfig) -> Verifier {
        Verifier {
            client,
            scope,
            cfg,
            hosts: Mutex::new(HashMap::new()),
            requests: AtomicU64::new(0),
        }
    }

    pub fn requests_made(&self) -> u64 {
        self.requests.load(Ordering::Relaxed)
    }

    fn host_state(&self, url: &Url) -> Arc<HostState> {
        let mut hosts = self.hosts.lock().unwrap();
        hosts
            .entry(host_key(url))
            .or_insert_with(|| {
                Arc::new(HostState {
                    sem: Semaphore::new(self.cfg.host_concurrency.max(1)),
                    last: AsyncMutex::new(None),
                    uncertain: AtomicU32::new(0),
                })
            })
            .clone()
    }

    async fn send_once(
        &self,
        method: Method,
        url: &Url,
        body_cap: Option<usize>,
        extra: &[(String, String)],
    ) -> Result<Response, TransportError> {
        if let Some(budget) = self.cfg.request_budget {
            if self.requests.fetch_add(1, Ordering::Relaxed) >= budget {
                self.requests.fetch_sub(1, Ordering::Relaxed);
                return Err(TransportError::BudgetExhausted);
            }
        } else {
            self.requests.fetch_add(1, Ordering::Relaxed);
        }
        let host = self.host_state(url);
        let _permit = host.sem.acquire().await.expect("semaphore is never closed");
        {
            let mut last = host.last.lock().await;
            if let Some(prev) = *last {
                let elapsed = prev.elapsed();
                if elapsed < self.cfg.host_gap {
                    tokio::time::sleep(self.cfg.host_gap - elapsed).await;
                }
            }
            *last = Some(Instant::now());
        }
        self.client.send_with(method, url, body_cap, extra).await
    }

    /// One request with retries on timeout, 429 and 5xx.
    async fn request(
        &self,
        method: Method,
        url: &Url,
        body_cap: Option<usize>,
        extra: &[(String, String)],
        attempts: &mut Vec<Attempt>,
    ) -> Result<Response, TransportError> {
        let mut tries = 0;
        loop {
            let res = self.send_once(method.clone(), url, body_cap, extra).await;
            attempts.push(Attempt {
                method: method.to_string(),
                url: url.to_string(),
                status: res.as_ref().ok().map(|r| r.status),
                error: res.as_ref().err().map(ToString::to_string),
            });
            let transient = match &res {
                Err(TransportError::Timeout) => true,
                Ok(r) => r.status == 429 || (500..600).contains(&r.status),
                Err(_) => false,
            };
            if !transient || tries >= self.cfg.max_retries {
                return res;
            }
            let wait = match &res {
                Ok(Response {
                    retry_after: Some(d),
                    ..
                }) => (*d).min(self.cfg.retry_after_cap),
                _ => self.cfg.backoff_base * 2u32.pow(tries) + jitter(),
            };
            tokio::time::sleep(wait).await;
            tries += 1;
        }
    }

    async fn exchange(
        &self,
        url: &Url,
        mode: Mode,
        extra: &[(String, String)],
        attempts: &mut Vec<Attempt>,
    ) -> Result<Response, TransportError> {
        match mode {
            Mode::Get(cap) => {
                self.request(Method::GET, url, Some(cap), extra, attempts)
                    .await
            }
            Mode::Head => {
                let res = self.request(Method::HEAD, url, None, &[], attempts).await;
                // Many servers reject HEAD; this is a method fallback.
                let fallback = match &res {
                    Ok(r) => matches!(r.status, 403 | 405 | 501),
                    Err(TransportError::Other(_)) => true,
                    Err(_) => false,
                };
                if fallback {
                    self.request(Method::GET, url, None, &[], attempts).await
                } else {
                    res
                }
            }
        }
    }

    /// `extra` headers go on the first request only.
    async fn walk(&self, start: &Url, mode: Mode, extra: &[(String, String)]) -> Walk {
        let mut walk = Walk {
            attempts: Vec::new(),
            chain: Vec::new(),
            final_url: start.clone(),
            outcome: Outcome::Broken("redirect-chain-too-long".into()),
            status: None,
            content_type: None,
            headers: Vec::new(),
            body: None,
            not_modified: false,
        };
        let mut seen = HashSet::new();
        let mut current = start.clone();
        for _ in 0..=self.cfg.max_redirects {
            walk.final_url = current.clone();
            if !seen.insert(current.as_str().to_string()) {
                walk.outcome = Outcome::Broken("redirect-loop".into());
                return walk;
            }
            let first = current == *start;
            let extra_now: &[(String, String)] = if first { extra } else { &[] };
            let res = self
                .exchange(&current, mode, extra_now, &mut walk.attempts)
                .await;
            let resp = match res {
                Ok(r) => r,
                Err(e) => {
                    walk.outcome = classify_error(&e);
                    return walk;
                }
            };
            if resp.status == 304 && !extra_now.is_empty() {
                walk.outcome = Outcome::Ok;
                walk.status = Some(304);
                walk.not_modified = true;
                return walk;
            }
            if !is_redirect(resp.status) {
                walk.outcome = classify_status(resp.status);
                walk.status = Some(resp.status);
                walk.content_type = resp.content_type;
                walk.headers = resp.headers;
                walk.body = resp.body;
                return walk;
            }
            let Some(location) = resp.location else {
                walk.status = Some(resp.status);
                walk.outcome = Outcome::Uncertain("redirect-without-location".into());
                return walk;
            };
            let next = current.join(location.trim()).ok().map(|mut u| {
                u.set_fragment(None);
                u
            });
            match next {
                Some(next) if matches!(next.scheme(), "http" | "https") => {
                    walk.chain.push(Hop {
                        url: current.to_string(),
                        status: resp.status,
                    });
                    current = next;
                }
                _ => {
                    walk.status = Some(resp.status);
                    walk.outcome = Outcome::Uncertain("redirect-unsupported-target".into());
                    return walk;
                }
            }
        }
        walk
    }

    fn record(&self, start: &Url, w: Walk) -> (LinkRecord, Option<Vec<u8>>, Option<String>) {
        let (mut verdict, subtype) = match w.outcome {
            Outcome::Ok => (Verdict::Ok, None),
            Outcome::Broken(s) => (Verdict::Broken, Some(s)),
            Outcome::Uncertain(s) => (Verdict::Uncertain, Some(s)),
        };
        // Our own server answering anything but 2xx/3xx is a real failure.
        if verdict == Verdict::Uncertain && self.scope.contains(&w.final_url) {
            verdict = Verdict::Broken;
        }
        let record = LinkRecord {
            url: start.to_string(),
            verdict,
            subtype,
            status: w.status,
            final_url: (!w.chain.is_empty()).then(|| w.final_url.to_string()),
            chain: w.chain,
            attempts: w.attempts,
            reason: None,
        };
        (record, w.body, w.content_type)
    }

    /// Verifies one URL (HEAD first). The caller has already applied the lists.
    pub async fn verify(&self, url: &Url) -> LinkRecord {
        let external = !self.scope.contains(url);
        let host = self.host_state(url);
        if external && host.uncertain.load(Ordering::Relaxed) >= self.cfg.circuit_threshold {
            return LinkRecord {
                url: url.to_string(),
                verdict: Verdict::Uncertain,
                subtype: Some("host-circuit-open".into()),
                status: None,
                final_url: None,
                chain: Vec::new(),
                attempts: Vec::new(),
                reason: None,
            };
        }
        let walk = self.walk(url, Mode::Head, &[]).await;
        let (record, _, _) = self.record(url, walk);
        if external {
            match record.verdict {
                Verdict::Uncertain => {
                    host.uncertain.fetch_add(1, Ordering::Relaxed);
                }
                _ => host.uncertain.store(0, Ordering::Relaxed),
            }
        }
        record
    }

    /// Fetches a page (GET) and returns its body when it is HTML.
    pub async fn fetch_page(&self, url: &Url, max_body: usize) -> PageFetch {
        self.fetch_page_cached(url, max_body, None, None).await
    }

    /// `fetch_page` through a page cache. `lastmod` is the sitemap's value for the URL.
    pub async fn fetch_page_cached(
        &self,
        url: &Url,
        max_body: usize,
        cache: Option<&PageCache>,
        lastmod: Option<&str>,
    ) -> PageFetch {
        let entry = cache.and_then(|c| c.get(url));
        let from_entry = |e: &Entry| PageFetch {
            record: LinkRecord {
                url: url.to_string(),
                verdict: Verdict::Ok,
                subtype: None,
                status: Some(200),
                final_url: None,
                chain: Vec::new(),
                attempts: Vec::new(),
                reason: None,
            },
            final_url: url.clone(),
            headers: e.headers.clone(),
            body: Some(e.body.clone()),
        };
        let mut conditional: Vec<(String, String)> = Vec::new();
        if let (Some(c), Some(e)) = (cache, &entry) {
            let current = lastmod
                .and_then(parse_lastmod)
                .is_some_and(|lm| lm <= e.fetched_at);
            if current && now().saturating_sub(e.fetched_at) <= MAX_TRUST_SECS {
                c.stats.skipped.fetch_add(1, Ordering::Relaxed);
                return from_entry(e);
            }
            if let Some(tag) = &e.etag {
                conditional.push(("if-none-match".into(), tag.clone()));
            }
            if let Some(date) = &e.last_modified {
                conditional.push(("if-modified-since".into(), date.clone()));
            }
        }
        let walk = self.walk(url, Mode::Get(max_body), &conditional).await;
        if walk.not_modified
            && let (Some(c), Some(e)) = (cache, entry) {
                c.stats.revalidated.fetch_add(1, Ordering::Relaxed);
                c.put(
                    url,
                    &Entry {
                        fetched_at: now(),
                        ..e.clone()
                    },
                );
                return from_entry(&e);
            }
        let final_url = walk.final_url.clone();
        let ok = walk.outcome == Outcome::Ok;
        let headers = walk.headers.clone();
        let (record, body, content_type) = self.record(url, walk);
        let body = if ok && is_html(content_type.as_deref()) {
            body.map(|b| String::from_utf8_lossy(&b).into_owned())
        } else {
            None
        };
        if let (Some(c), Some(body)) = (cache, &body) {
            c.stats.fetched.fetch_add(1, Ordering::Relaxed);
            if record.chain.is_empty() {
                let header = |n: &str| headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.clone());
                c.put(
                    url,
                    &Entry {
                        url: url.to_string(),
                        etag: header("etag"),
                        last_modified: header("last-modified"),
                        fetched_at: now(),
                        headers: headers.clone(),
                        body: body.clone(),
                    },
                );
            }
        }
        PageFetch {
            record,
            final_url,
            headers,
            body,
        }
    }

    /// Fetches a text resource (sitemap, robots.txt).
    pub async fn fetch_text(&self, url: &Url, max_body: usize) -> (LinkRecord, Option<String>) {
        let walk = self.walk(url, Mode::Get(max_body), &[]).await;
        let ok = walk.outcome == Outcome::Ok;
        let (record, body, _) = self.record(url, walk);
        let text = if ok {
            body.map(|b| String::from_utf8_lossy(&b).into_owned())
        } else {
            None
        };
        (record, text)
    }
}
