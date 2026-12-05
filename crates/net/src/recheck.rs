//! Browser recheck of a sample of `uncertain` external links.
//!
//! Selection is deterministic: URLs are ordered by a hash with a fixed salt and
//! the first `ceil(10%)` are taken, so repeated runs pick the same ones.

use std::{future::Future, pin::Pin};

use url::Url;

pub const SAMPLE_PERCENT: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecheckOutcome {
    Ok,
    Broken(String),
    Uncertain,
}

pub trait Rechecker: Send + Sync {
    fn available(&self) -> bool;
    fn unavailable_reason(&self) -> String;
    /// Something worth telling the user after the rechecks (e.g. the browser
    /// failed to start). Replaces the report's `reason`.
    fn status_note(&self) -> Option<String> {
        None
    }
    fn recheck<'a>(
        &'a self,
        url: &'a Url,
    ) -> Pin<Box<dyn Future<Output = RecheckOutcome> + Send + 'a>>;
}

/// Default backend: no browser integration in this build.
pub struct NoBrowser;

impl Rechecker for NoBrowser {
    fn available(&self) -> bool {
        false
    }

    fn unavailable_reason(&self) -> String {
        "no browser backend in this build".into()
    }

    fn recheck<'a>(
        &'a self,
        _url: &'a Url,
    ) -> Pin<Box<dyn Future<Output = RecheckOutcome> + Send + 'a>> {
        Box::pin(async { RecheckOutcome::Uncertain })
    }
}

/// No browser could be configured; carries the reason shown in the report.
pub struct Unavailable(pub String);

impl Rechecker for Unavailable {
    fn available(&self) -> bool {
        false
    }

    fn unavailable_reason(&self) -> String {
        self.0.clone()
    }

    fn recheck<'a>(
        &'a self,
        _url: &'a Url,
    ) -> Pin<Box<dyn Future<Output = RecheckOutcome> + Send + 'a>> {
        Box::pin(async { RecheckOutcome::Uncertain })
    }
}

fn fnv1a(salt: &str, s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in salt.bytes().chain(s.bytes()) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn sample_size(total: usize) -> usize {
    (total * SAMPLE_PERCENT).div_ceil(100)
}

/// `ceil(10%)` of `urls` (at least one when `urls` is not empty).
pub fn select_sample(urls: &[String]) -> Vec<String> {
    let mut ordered: Vec<(u64, &String)> = urls
        .iter()
        .map(|u| (fnv1a("webauditor-recheck-v1", u), u))
        .collect();
    ordered.sort();
    ordered
        .into_iter()
        .take(sample_size(urls.len()))
        .map(|(_, u)| u.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn urls(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("https://example.com/{i}")).collect()
    }

    #[test]
    fn size_is_ceil_of_ten_percent() {
        assert_eq!(sample_size(0), 0);
        assert_eq!(sample_size(1), 1);
        assert_eq!(sample_size(10), 1);
        assert_eq!(sample_size(11), 2);
        assert_eq!(sample_size(95), 10);
        assert_eq!(select_sample(&[]).len(), 0);
        assert_eq!(select_sample(&urls(3)).len(), 1);
        assert_eq!(select_sample(&urls(100)).len(), 10);
    }

    #[test]
    fn selection_is_deterministic_and_order_independent() {
        let a = urls(50);
        let mut b = a.clone();
        b.reverse();
        let (mut sa, mut sb) = (select_sample(&a), select_sample(&b));
        assert_eq!(sa, select_sample(&a));
        sa.sort();
        sb.sort();
        assert_eq!(sa, sb);
    }
}
