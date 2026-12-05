//! Which pages the browser audits.
//!
//! Strata are the first path segment plus a template fingerprint. `auto`
//! audits the mandatory pages and a few per stratum; `N` spreads N pages over
//! the strata; `all` audits everything; `none` only the mandatory pages. The
//! sample favours earlier failures and pages not audited recently, and breaks
//! ties with a recorded seed, so a run can be repeated.

use std::{
    collections::{HashMap, HashSet},
    str::FromStr,
};

use auditor_model::Severity;
use url::Url;

pub const PAGES_PER_STRATUM: usize = 3;
/// Pages per path segment fetched to learn their templates.
pub const PROBE_PER_SEGMENT: usize = 12;
/// Extra pages taken from a stratum whose sample showed a serious problem.
pub const EXPAND_CAP: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SampleMode {
    /// Only the mandatory pages.
    None,
    Auto,
    Pages(usize),
    All,
}

impl std::fmt::Display for SampleMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SampleMode::None => f.write_str("none"),
            SampleMode::Auto => f.write_str("auto"),
            SampleMode::All => f.write_str("all"),
            SampleMode::Pages(n) => write!(f, "{n}"),
        }
    }
}

impl FromStr for SampleMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(SampleMode::Auto),
            "all" => Ok(SampleMode::All),
            "none" | "0" => Ok(SampleMode::None),
            n => n
                .parse::<usize>()
                .ok()
                .map(SampleMode::Pages)
                .ok_or_else(|| {
                    format!("sample must be `auto`, `all`, `none` or a number, got `{s}`")
                }),
        }
    }
}

pub fn first_segment(url: &Url) -> String {
    url.path_segments()
        .and_then(|mut s| s.next())
        .filter(|s| !s.is_empty())
        .map_or("(root)".to_string(), str::to_ascii_lowercase)
}

fn hash(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

/// Deterministic order that does not depend on the input order.
pub fn ordered(mut urls: Vec<Url>) -> Vec<Url> {
    urls.sort_by_key(|u| (hash(u.as_str()), u.to_string()));
    urls.dedup();
    urls
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stratum {
    /// `segment#fingerprint`.
    pub key: String,
    pub pages: Vec<Url>,
}

/// Groups `(page, fingerprint)` pairs into strata, sorted by key.
pub fn build_strata(classified: Vec<(Url, String)>) -> Vec<Stratum> {
    let mut map: std::collections::BTreeMap<String, Vec<Url>> = Default::default();
    for (url, fingerprint) in classified {
        map.entry(format!("{}#{fingerprint}", first_segment(&url)))
            .or_default()
            .push(url);
    }
    map.into_iter()
        .map(|(key, pages)| Stratum {
            key,
            pages: ordered(pages),
        })
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selection {
    pub url: Url,
    pub stratum: String,
    /// `mandatory`, `failed`, `random` or `expanded`.
    pub selected_as: &'static str,
}

fn stratum_of(strata: &[Stratum], url: &Url) -> String {
    strata
        .iter()
        .find(|s| s.pages.contains(url))
        .map_or_else(|| format!("{}#seed", first_segment(url)), |s| s.key.clone())
}

/// An earlier failure the sample should look at again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarriedPage {
    pub url: String,
    pub severity: Severity,
    /// Runs in which it has failed so far.
    pub failing_runs: u32,
}

/// What earlier runs say about the pages.
#[derive(Debug, Clone, Default)]
pub struct Memory {
    /// Failing until an audit finds them clean.
    pub carried: Vec<CarriedPage>,
    /// Runs since each page was last audited; pages never audited are absent.
    pub age: HashMap<String, u32>,
}

/// At most this share of the sample may go to earlier failures, so repeated
/// failures cannot take the sample over and push out coverage.
pub const FAILED_SHARE_PERCENT: usize = 50;

/// SplitMix64: small, fast, and the same on every platform.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = (self.next() % (i as u64 + 1)) as usize;
            items.swap(i, j);
        }
    }
}

/// A new seed for runs that were not given one.
pub fn fresh_seed() -> u64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    hash(&format!("{nanos}-{}", std::process::id()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chosen {
    pub selections: Vec<Selection>,
    /// Pages the sample could add on top of the mandatory ones.
    pub budget: usize,
    pub failed_quota: usize,
    /// Earlier failures that are no longer among the candidate pages.
    pub carried_missing: usize,
}

/// Chooses the pages of a run in three categories:
///
/// 1. `mandatory`: the pages asked for, always.
/// 2. `failed`: pages that failed in earlier runs and have not been audited clean
///    since, worst first, up to `FAILED_SHARE_PERCENT` of the sample budget.
/// 3. `random`: the rest of the budget, spread over the strata, preferring pages
///    that were audited longest ago (or never) and breaking ties with `seed`.
///
/// The same inputs and seed give the same pages.
pub fn select(
    mandatory: &[Url],
    strata: &[Stratum],
    mode: &SampleMode,
    memory: &Memory,
    seed: u64,
) -> Chosen {
    let mut out: Vec<Selection> = Vec::new();
    let mut taken: HashSet<String> = HashSet::new();
    for m in ordered(mandatory.to_vec()) {
        if taken.insert(m.to_string()) {
            out.push(Selection {
                stratum: stratum_of(strata, &m),
                url: m,
                selected_as: "mandatory",
            });
        }
    }
    let mut chosen = Chosen {
        selections: Vec::new(),
        budget: 0,
        failed_quota: 0,
        carried_missing: 0,
    };
    if *mode == SampleMode::None {
        chosen.selections = out;
        return chosen;
    }
    let stratum_index: HashMap<&str, usize> = strata
        .iter()
        .enumerate()
        .flat_map(|(i, s)| s.pages.iter().map(move |p| (p.as_str(), i)))
        .collect();
    // How many more pages each stratum may give, and how many the sample may add in all.
    let mut quota: Vec<usize> = strata
        .iter()
        .map(|s| match mode {
            SampleMode::Auto => {
                PAGES_PER_STRATUM.saturating_sub(out.iter().filter(|o| o.stratum == s.key).count())
            }
            _ => usize::MAX,
        })
        .collect();
    let candidates: usize = strata
        .iter()
        .flat_map(|s| s.pages.iter())
        .filter(|p| !taken.contains(p.as_str()))
        .count();
    chosen.budget = match mode {
        SampleMode::Auto => quota.iter().sum(),
        SampleMode::Pages(total) => total.saturating_sub(out.len()),
        SampleMode::All | SampleMode::None => candidates,
    };

    let mut failing: Vec<&CarriedPage> = Vec::new();
    for c in &memory.carried {
        if taken.contains(&c.url) {
            continue;
        }
        if stratum_index.contains_key(c.url.as_str()) {
            failing.push(c);
        } else {
            chosen.carried_missing += 1;
        }
    }
    failing.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then(b.failing_runs.cmp(&a.failing_runs))
            .then_with(|| a.url.cmp(&b.url))
    });
    chosen.failed_quota = match mode {
        SampleMode::All => failing.len(),
        _ => chosen.budget * FAILED_SHARE_PERCENT / 100,
    };
    let mut remaining = chosen.budget;
    for c in failing.into_iter().take(chosen.failed_quota) {
        let i = stratum_index[c.url.as_str()];
        let Ok(url) = Url::parse(&c.url) else {
            continue;
        };
        if taken.insert(c.url.clone()) {
            out.push(Selection {
                url,
                stratum: strata[i].key.clone(),
                selected_as: "failed",
            });
            quota[i] = quota[i].saturating_sub(1);
            remaining = remaining.saturating_sub(1);
        }
    }

    // Per stratum: pages not yet taken, least recently audited first, ties shuffled by the seed.
    let mut pools: Vec<Vec<&Url>> = strata
        .iter()
        .map(|s| {
            let mut pool: Vec<&Url> = s
                .pages
                .iter()
                .filter(|p| !taken.contains(p.as_str()))
                .collect();
            Rng::new(seed ^ hash(&s.key)).shuffle(&mut pool);
            pool.sort_by_key(|p| {
                std::cmp::Reverse(memory.age.get(p.as_str()).copied().unwrap_or(u32::MAX))
            });
            pool
        })
        .collect();
    let mut next = vec![0usize; strata.len()];
    loop {
        let mut progressed = false;
        for (i, s) in strata.iter().enumerate() {
            if remaining == 0 {
                break;
            }
            if quota[i] == 0 || next[i] >= pools[i].len() {
                continue;
            }
            let url = pools[i][next[i]].clone();
            next[i] += 1;
            if taken.insert(url.to_string()) {
                out.push(Selection {
                    url,
                    stratum: s.key.clone(),
                    selected_as: "random",
                });
                quota[i] -= 1;
                remaining -= 1;
                progressed = true;
            }
        }
        if !progressed || remaining == 0 {
            break;
        }
    }
    pools.clear();
    chosen.selections = out;
    chosen
}

/// More pages of `stratum` to audit after its sample showed a serious problem.
pub fn expansion(stratum: &Stratum, selected: &HashSet<String>) -> Vec<Selection> {
    stratum
        .pages
        .iter()
        .filter(|u| !selected.contains(u.as_str()))
        .take(EXPAND_CAP)
        .map(|u| Selection {
            url: u.clone(),
            stratum: stratum.key.clone(),
            selected_as: "expanded",
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    fn pages(prefix: &str, n: usize) -> Vec<Url> {
        (0..n)
            .map(|i| u(&format!("https://a.example/{prefix}/p{i}")))
            .collect()
    }

    fn strata() -> Vec<Stratum> {
        let mut classified = Vec::new();
        for p in pages("blog", 8) {
            classified.push((p, "aaaa".to_string()));
        }
        for p in pages("docs", 2) {
            classified.push((p, "bbbb".to_string()));
        }
        for p in pages("blog2", 5) {
            classified.push((p, "cccc".to_string()));
        }
        build_strata(classified)
    }

    #[test]
    fn modes_parse() {
        assert_eq!("auto".parse::<SampleMode>().unwrap(), SampleMode::Auto);
        assert_eq!("all".parse::<SampleMode>().unwrap(), SampleMode::All);
        assert_eq!("7".parse::<SampleMode>().unwrap(), SampleMode::Pages(7));
        assert_eq!("none".parse::<SampleMode>().unwrap(), SampleMode::None);
        assert_eq!("0".parse::<SampleMode>().unwrap(), SampleMode::None);
        assert!("some".parse::<SampleMode>().is_err());
    }

    #[test]
    fn segments() {
        assert_eq!(first_segment(&u("https://a.example/")), "(root)");
        assert_eq!(first_segment(&u("https://a.example/Blog/x/y")), "blog");
    }

    #[test]
    fn strata_are_keyed_by_segment_and_fingerprint() {
        let s = strata();
        let keys: Vec<_> = s.iter().map(|s| s.key.as_str()).collect();
        assert_eq!(keys, vec!["blog#aaaa", "blog2#cccc", "docs#bbbb"]);
        assert_eq!(s[0].pages.len(), 8);
    }

    fn pick(mandatory: &[Url], mode: &SampleMode, memory: &Memory, seed: u64) -> Chosen {
        select(mandatory, &strata(), mode, memory, seed)
    }

    fn failed(url: &str, severity: Severity, runs: u32) -> CarriedPage {
        CarriedPage {
            url: url.into(),
            severity,
            failing_runs: runs,
        }
    }

    #[test]
    fn auto_takes_mandatory_pages_plus_up_to_three_per_stratum() {
        let seed = u("https://a.example/blog/p5");
        let picked = pick(
            std::slice::from_ref(&seed),
            &SampleMode::Auto,
            &Memory::default(),
            1,
        )
        .selections;
        let count = |key: &str| picked.iter().filter(|p| p.stratum == key).count();
        assert_eq!(picked[0].url, seed);
        assert_eq!(picked[0].selected_as, "mandatory");
        // The mandatory page counts toward its stratum's three.
        assert_eq!(
            (count("blog#aaaa"), count("blog2#cccc"), count("docs#bbbb")),
            (3, 3, 2)
        );
        assert_eq!(picked.len(), 8);
        let mut urls: Vec<_> = picked.iter().map(|p| p.url.as_str()).collect();
        urls.sort();
        urls.dedup();
        assert_eq!(urls.len(), picked.len());
    }

    #[test]
    fn the_same_seed_repeats_the_selection_and_another_changes_it() {
        let m = Memory::default();
        let a = pick(&[], &SampleMode::Auto, &m, 7);
        assert_eq!(a, pick(&[], &SampleMode::Auto, &m, 7));
        assert!(
            (0..20).any(|seed| pick(&[], &SampleMode::Auto, &m, seed) != a),
            "randomness changes the pages"
        );
        // Independent of the order the pages arrive in.
        let mut reversed: Vec<(Url, String)> = Vec::new();
        for s in strata() {
            for p in s.pages.into_iter().rev() {
                reversed.push((p, s.key.split('#').nth(1).unwrap().to_string()));
            }
        }
        reversed.reverse();
        assert_eq!(
            a,
            select(&[], &build_strata(reversed), &SampleMode::Auto, &m, 7)
        );
    }

    #[test]
    fn earlier_failures_come_first_up_to_half_of_the_sample() {
        // Budget 9 (3 strata x 3): at most 4 may be failures, worst and most persistent first.
        let carried: Vec<CarriedPage> = (0..8)
            .map(|i| {
                failed(
                    &format!("https://a.example/blog/p{i}"),
                    if i < 2 {
                        Severity::Error
                    } else {
                        Severity::High
                    },
                    i,
                )
            })
            .collect();
        let m = Memory {
            carried,
            age: HashMap::new(),
        };
        let c = pick(&[], &SampleMode::Auto, &m, 3);
        let of = |cat: &str| c.selections.iter().filter(|s| s.selected_as == cat).count();
        assert_eq!((c.budget, c.failed_quota), (9, 4));
        // Only three fit in the blog stratum's quota, but the cap is on the whole sample.
        assert_eq!(of("failed"), 4);
        // Failures beyond a stratum's own three do not take other strata's pages: 4 + 3 + 2.
        assert_eq!(of("failed") + of("random"), 9);
        let first: Vec<&str> = c
            .selections
            .iter()
            .filter(|s| s.selected_as == "failed")
            .map(|s| s.url.as_str())
            .collect();
        assert_eq!(
            &first[..2],
            ["https://a.example/blog/p1", "https://a.example/blog/p0"]
        );
        assert!(c.selections.len() <= 9);
    }

    #[test]
    fn failures_that_left_the_sitemap_are_counted_not_selected() {
        let m = Memory {
            carried: vec![failed("https://a.example/gone", Severity::High, 1)],
            age: HashMap::new(),
        };
        let c = pick(&[], &SampleMode::Auto, &m, 1);
        assert_eq!(c.carried_missing, 1);
        assert!(c.selections.iter().all(|s| s.selected_as != "failed"));
    }

    #[test]
    fn a_mandatory_page_that_also_failed_stays_mandatory() {
        let url = u("https://a.example/blog/p2");
        let m = Memory {
            carried: vec![failed(url.as_str(), Severity::Error, 2)],
            age: HashMap::new(),
        };
        let c = pick(std::slice::from_ref(&url), &SampleMode::Auto, &m, 1);
        assert_eq!(c.selections.iter().filter(|s| s.url == url).count(), 1);
        assert_eq!(c.selections[0].selected_as, "mandatory");
    }

    #[test]
    fn random_pages_prefer_those_audited_longest_ago() {
        let mut age = HashMap::new();
        for p in pages("blog", 8) {
            age.insert(p.to_string(), 0u32);
        }
        // Only p6 and p7 were not audited in the latest run.
        age.insert("https://a.example/blog/p6".into(), 5);
        age.insert("https://a.example/blog/p7".into(), 9);
        let c = pick(
            &[],
            &SampleMode::Auto,
            &Memory {
                carried: vec![],
                age,
            },
            11,
        );
        let blog: Vec<&str> = c
            .selections
            .iter()
            .filter(|s| s.stratum == "blog#aaaa")
            .map(|s| s.url.as_str())
            .collect();
        assert_eq!(
            &blog[..2],
            ["https://a.example/blog/p7", "https://a.example/blog/p6"]
        );
    }

    #[test]
    fn none_takes_only_the_mandatory_pages() {
        let c = pick(
            &[
                u("https://a.example/blog/p1"),
                u("https://a.example/not-listed"),
            ],
            &SampleMode::None,
            &Memory::default(),
            1,
        );
        assert_eq!(c.selections.len(), 2);
        assert!(c.selections.iter().all(|s| s.selected_as == "mandatory"));
    }

    #[test]
    fn n_pages_round_robin_over_strata() {
        let picked = pick(&[], &SampleMode::Pages(4), &Memory::default(), 5).selections;
        assert_eq!(picked.len(), 4);
        let mut keys: Vec<_> = picked.iter().map(|p| p.stratum.clone()).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(
            keys.len(),
            3,
            "every stratum is represented before any gets a second page"
        );
        assert_eq!(
            pick(&[], &SampleMode::Pages(1000), &Memory::default(), 5)
                .selections
                .len(),
            15
        );
    }

    #[test]
    fn all_takes_everything_and_expansion_skips_selected_pages() {
        let s = strata();
        let m = Memory {
            carried: vec![failed("https://a.example/docs/p1", Severity::High, 1)],
            age: HashMap::new(),
        };
        let all = pick(&[], &SampleMode::All, &m, 1).selections;
        assert_eq!(all.len(), 15);
        assert_eq!(all.iter().filter(|s| s.selected_as == "failed").count(), 1);
        let auto = pick(&[], &SampleMode::Auto, &Memory::default(), 1).selections;
        let selected: HashSet<String> = auto.iter().map(|p| p.url.to_string()).collect();
        let more = expansion(&s[0], &selected);
        assert_eq!(more.len(), 5);
        assert!(
            more.iter()
                .all(|m| m.selected_as == "expanded" && !selected.contains(m.url.as_str()))
        );
    }
}
