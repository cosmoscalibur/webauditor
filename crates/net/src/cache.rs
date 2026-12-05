//! On-disk cache of fetched pages, for repeated runs.
//!
//! A page is reused without a request when the sitemap's `<lastmod>` says it
//! did not change since it was fetched (and the copy is not older than a
//! week); otherwise it is revalidated with a conditional request and a 304
//! reuses the copy. Only pages that answered 2xx without redirects are kept.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

use serde_json::{Value, json};
use url::Url;

/// A copy older than this is revalidated even when `<lastmod>` says it is current.
pub const MAX_TRUST_SECS: u64 = 7 * 86_400;

#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    pub url: String,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub fetched_at: u64,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

#[derive(Default)]
pub struct CacheStats {
    /// Reused because `<lastmod>` predates the fetch: no request.
    pub skipped: AtomicU64,
    /// Conditional request answered 304.
    pub revalidated: AtomicU64,
    /// Fetched in full.
    pub fetched: AtomicU64,
}

pub struct PageCache {
    dir: PathBuf,
    pub stats: CacheStats,
}

pub fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn fnv(s: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

/// Days since 1970-01-01 of a civil date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Unix time of the end of the period a W3C datetime names: a date alone
/// means the whole day, a time means that second. `None` when it does not parse.
pub fn parse_lastmod(s: &str) -> Option<u64> {
    let s = s.trim();
    let (date, rest) = match s.split_once(['T', 't', ' ']) {
        Some((d, r)) => (d, Some(r)),
        None => (s, None),
    };
    let mut p = date.split('-');
    let (y, m, d): (i64, i64, i64) = (
        p.next()?.parse().ok()?,
        p.next()?.parse().ok()?,
        p.next()?.parse().ok()?,
    );
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let day = days_from_civil(y, m, d) * 86_400;
    let secs = match rest {
        None => day + 86_400,
        Some(r) => {
            let (clock, offset) = match r.find(['Z', 'z', '+']).or_else(|| r.rfind('-')) {
                Some(i) => (&r[..i], &r[i..]),
                None => (r, "Z"),
            };
            let mut c = clock.split(':');
            let h: i64 = c.next()?.parse().ok()?;
            let mi: i64 = c.next().unwrap_or("0").parse().ok()?;
            let se: i64 = c.next().unwrap_or("0").split('.').next()?.parse().ok()?;
            let off = if offset.len() >= 6 && (offset.starts_with('+') || offset.starts_with('-')) {
                let sign = if offset.starts_with('-') { -1 } else { 1 };
                let oh: i64 = offset[1..3].parse().ok()?;
                let om: i64 = offset[4..6].parse().ok()?;
                sign * (oh * 3600 + om * 60)
            } else {
                0
            };
            day + h * 3600 + mi * 60 + se - off
        }
    };
    u64::try_from(secs).ok()
}

impl PageCache {
    pub fn open(dir: &Path) -> Result<PageCache, String> {
        fs::create_dir_all(dir)
            .map_err(|e| format!("cannot create cache {}: {e}", dir.display()))?;
        Ok(PageCache {
            dir: dir.to_path_buf(),
            stats: CacheStats::default(),
        })
    }

    fn path(&self, url: &Url) -> PathBuf {
        self.dir.join(format!("{}.json", fnv(url.as_str())))
    }

    pub fn get(&self, url: &Url) -> Option<Entry> {
        let v: Value = serde_json::from_slice(&fs::read(self.path(url)).ok()?).ok()?;
        let entry = Entry {
            url: v["url"].as_str()?.to_string(),
            etag: v["etag"].as_str().map(str::to_string),
            last_modified: v["last_modified"].as_str().map(str::to_string),
            fetched_at: v["fetched_at"].as_u64()?,
            headers: v["headers"]
                .as_array()?
                .iter()
                .filter_map(|h| Some((h[0].as_str()?.to_string(), h[1].as_str()?.to_string())))
                .collect(),
            body: v["body"].as_str()?.to_string(),
        };
        // A hash collision must not serve another page.
        (entry.url == url.as_str()).then_some(entry)
    }

    /// Best effort: a cache that cannot be written only costs the next run a request.
    pub fn put(&self, url: &Url, entry: &Entry) {
        let doc = json!({
            "url": entry.url, "etag": entry.etag, "last_modified": entry.last_modified,
            "fetched_at": entry.fetched_at, "headers": entry.headers, "body": entry.body,
        });
        let path = self.path(url);
        let tmp = path.with_extension("tmp");
        if fs::write(&tmp, doc.to_string()).is_ok() {
            let _ = fs::rename(&tmp, &path);
        }
    }

    pub fn summary(&self) -> Value {
        json!({
            "skipped_by_lastmod": self.stats.skipped.load(Ordering::Relaxed),
            "revalidated_304": self.stats.revalidated.load(Ordering::Relaxed),
            "fetched": self.stats.fetched.load(Ordering::Relaxed),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lastmod_names_the_end_of_its_period() {
        // 2024-01-01 is 19723 days after the epoch.
        assert_eq!(parse_lastmod("2024-01-01"), Some(19_724 * 86_400));
        assert_eq!(parse_lastmod("2024-01-01T00:00:00Z"), Some(19_723 * 86_400));
        assert_eq!(
            parse_lastmod("2024-01-01T01:00:00+01:00"),
            Some(19_723 * 86_400)
        );
        assert_eq!(
            parse_lastmod("2024-01-01T00:00:00-05:00"),
            Some(19_723 * 86_400 + 5 * 3600)
        );
        assert_eq!(
            parse_lastmod("2024-01-01T10:30:15.250Z"),
            Some(19_723 * 86_400 + 10 * 3600 + 30 * 60 + 15)
        );
        assert_eq!(parse_lastmod("yesterday"), None);
        assert_eq!(parse_lastmod("2024-13-01"), None);
    }

    #[test]
    fn entries_round_trip_and_a_missing_one_is_none() {
        let dir = std::env::temp_dir().join(format!("auditor-cache-{}", std::process::id()));
        let c = PageCache::open(&dir).unwrap();
        let u = Url::parse("https://s.example/a?x=1").unwrap();
        assert!(c.get(&u).is_none());
        let e = Entry {
            url: u.to_string(),
            etag: Some("\"abc\"".into()),
            last_modified: None,
            fetched_at: 5,
            headers: vec![("content-type".into(), "text/html".into())],
            body: "<p>é</p>".into(),
        };
        c.put(&u, &e);
        assert_eq!(c.get(&u), Some(e));
        let _ = fs::remove_dir_all(&dir);
    }
}
