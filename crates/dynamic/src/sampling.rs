//! Which pages the browser audits.
//!
//! Strata are the first path segment plus a template fingerprint. `auto`
//! audits the seeds and a few pages per stratum; `N` spreads N pages over the
//! strata; `all` audits everything. All choices are deterministic.

use std::{collections::HashSet, str::FromStr};

use url::Url;

pub const PAGES_PER_STRATUM: usize = 3;
/// Pages per path segment fetched to learn their templates.
pub const PROBE_PER_SEGMENT: usize = 12;
/// Extra pages taken from a stratum whose sample showed a serious problem.
pub const EXPAND_CAP: usize = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SampleMode {
    Auto,
    Pages(usize),
    All,
}

impl FromStr for SampleMode {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "auto" => Ok(SampleMode::Auto),
            "all" => Ok(SampleMode::All),
            n => n
                .parse::<usize>()
                .ok()
                .filter(|n| *n > 0)
                .map(SampleMode::Pages)
                .ok_or_else(|| {
                    format!("sample must be `auto`, `all` or a positive number, got `{s}`")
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
    /// `seed`, `sample` or `expanded`.
    pub selected_as: &'static str,
}

fn stratum_of(strata: &[Stratum], url: &Url) -> String {
    strata
        .iter()
        .find(|s| s.pages.contains(url))
        .map_or_else(|| format!("{}#seed", first_segment(url)), |s| s.key.clone())
}

pub fn select(seeds: &[Url], strata: &[Stratum], mode: &SampleMode) -> Vec<Selection> {
    let mut out: Vec<Selection> = Vec::new();
    let mut taken: HashSet<String> = HashSet::new();
    for seed in ordered(seeds.to_vec()) {
        if taken.insert(seed.to_string()) {
            out.push(Selection {
                stratum: stratum_of(strata, &seed),
                url: seed,
                selected_as: "seed",
            });
        }
    }
    let mut take = |out: &mut Vec<Selection>, s: &Stratum, url: &Url| {
        if taken.insert(url.to_string()) {
            out.push(Selection {
                url: url.clone(),
                stratum: s.key.clone(),
                selected_as: "sample",
            });
            true
        } else {
            false
        }
    };
    match mode {
        SampleMode::Auto => {
            for s in strata {
                let mut n = out.iter().filter(|o| o.stratum == s.key).count();
                for url in &s.pages {
                    if n >= PAGES_PER_STRATUM {
                        break;
                    }
                    if take(&mut out, s, url) {
                        n += 1;
                    }
                }
            }
        }
        SampleMode::All => {
            for s in strata {
                for url in &s.pages {
                    take(&mut out, s, url);
                }
            }
        }
        SampleMode::Pages(total) => {
            let mut round = 0;
            while out.len() < *total {
                let mut progressed = false;
                for s in strata {
                    if out.len() >= *total {
                        break;
                    }
                    if let Some(url) = s.pages.get(round) {
                        progressed |= take(&mut out, s, url);
                    }
                }
                round += 1;
                if !progressed && strata.iter().all(|s| round >= s.pages.len()) {
                    break;
                }
            }
        }
    }
    out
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
        assert!("0".parse::<SampleMode>().is_err());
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

    #[test]
    fn auto_takes_seeds_plus_three_per_stratum() {
        let s = strata();
        let seed = u("https://a.example/blog/p5");
        let picked = select(std::slice::from_ref(&seed), &s, &SampleMode::Auto);
        let count = |key: &str| picked.iter().filter(|p| p.stratum == key).count();
        assert_eq!(picked[0].url, seed);
        assert_eq!(picked[0].selected_as, "seed");
        // The seed counts toward its stratum's three.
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
    fn selection_is_deterministic_and_independent_of_input_order() {
        let a = select(&[], &strata(), &SampleMode::Auto);
        let mut reversed: Vec<(Url, String)> = Vec::new();
        for s in strata() {
            for p in s.pages.into_iter().rev() {
                reversed.push((p, s.key.split('#').nth(1).unwrap().to_string()));
            }
        }
        reversed.reverse();
        let b = select(&[], &build_strata(reversed), &SampleMode::Auto);
        assert_eq!(a, b);
    }

    #[test]
    fn n_pages_round_robin_over_strata() {
        let picked = select(&[], &strata(), &SampleMode::Pages(4));
        assert_eq!(picked.len(), 4);
        let mut keys: Vec<_> = picked.iter().map(|p| p.stratum.clone()).collect();
        keys.sort();
        keys.dedup();
        assert_eq!(
            keys.len(),
            3,
            "every stratum is represented before any gets a second page"
        );
        assert_eq!(select(&[], &strata(), &SampleMode::Pages(1000)).len(), 15);
    }

    #[test]
    fn all_takes_everything_and_expansion_skips_selected_pages() {
        let s = strata();
        assert_eq!(select(&[], &s, &SampleMode::All).len(), 15);
        let auto = select(&[], &s, &SampleMode::Auto);
        let selected: HashSet<String> = auto.iter().map(|p| p.url.to_string()).collect();
        let more = expansion(&s[0], &selected);
        assert_eq!(more.len(), 5);
        assert!(
            more.iter()
                .all(|m| m.selected_as == "expanded" && !selected.contains(m.url.as_str()))
        );
    }
}
