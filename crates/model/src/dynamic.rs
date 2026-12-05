//! Report types of the browser-based modules (performance, CSP, accessibility).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::Finding;

/// One lab measurement. Times are milliseconds; `None` when the browser did not report the metric.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PerfRun {
    pub ttfb_ms: Option<f64>,
    pub fcp_ms: Option<f64>,
    pub lcp_ms: Option<f64>,
    pub cls: Option<f64>,
    pub tbt_ms: Option<f64>,
    pub load_ms: Option<f64>,
    pub requests: u32,
    pub transfer_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WaterfallEntry {
    pub url: String,
    pub kind: String,
    pub start_ms: f64,
    pub duration_ms: f64,
    pub transfer_bytes: u64,
    pub protocol: Option<String>,
    pub render_blocking: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct LcpElement {
    pub tag: String,
    pub url: Option<String>,
    pub loading: Option<String>,
    pub fetchpriority: Option<String>,
    pub preloaded: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PagePerformance {
    /// `mobile` or `desktop`: the declared network and CPU profile.
    pub profile: String,
    /// Always "lab": measured in a throttled headless browser, never field data.
    pub data: String,
    pub runs: Vec<PerfRun>,
    /// Per-metric median of `runs`.
    pub median: PerfRun,
    /// Resource timeline of the run closest to the median LCP.
    pub waterfall: Vec<WaterfallEntry>,
    pub lcp_element: Option<LcpElement>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CspViolation {
    pub violated_directive: String,
    pub effective_directive: String,
    pub blocked: String,
    /// `enforce` or `report`.
    pub disposition: String,
    pub source_file: Option<String>,
    pub line: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PageCsp {
    pub enforced: Vec<String>,
    pub report_only: Vec<String>,
    pub meta: Vec<String>,
    /// Candidate policy injected as `Content-Security-Policy-Report-Only`.
    pub candidate: Option<String>,
    pub violations: Vec<CspViolation>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PageA11y {
    pub axe_version: String,
    pub violations: usize,
    pub incomplete: usize,
    pub passes: usize,
    pub inapplicable: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClickError {
    #[serde(rename = "type")]
    pub kind: String,
    pub message: String,
    pub source: Option<String>,
    pub line: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClickResult {
    pub selector: String,
    pub text: String,
    pub errors: Vec<ClickError>,
    #[serde(rename = "hashChange", default)]
    pub hash_change: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SkippedControl {
    pub selector: String,
    pub text: String,
    /// `destructive`, `excluded` or `limit`.
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PageInteractions {
    pub clicked: usize,
    /// Write requests that clicks tried to make and that were blocked.
    pub blocked: usize,
    pub results: Vec<ClickResult>,
    pub skipped: Vec<SkippedControl>,
}

/// How the pages of a dynamic run were chosen.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SelectionSummary {
    /// Seed of the random part: the same seed and history repeat the selection.
    pub seed: u64,
    /// Pages the sitemaps and seeds offered.
    pub universe: usize,
    /// Pages the sample may add on top of the mandatory ones.
    pub budget: usize,
    /// Most pages of the budget that may go to earlier failures.
    pub failed_quota: usize,
    pub mandatory: usize,
    pub failed: usize,
    pub random: usize,
    pub expanded: usize,
    /// Earlier failures that are no longer in the sitemaps.
    pub carried_missing: usize,
    pub include: Vec<String>,
    pub unmatched_include: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DynamicPage {
    pub url: String,
    pub final_url: Option<String>,
    pub status: Option<u16>,
    /// First path segment plus template fingerprint.
    pub stratum: String,
    /// `mandatory`, `failed`, `random` or `expanded`.
    pub selected_as: String,
    pub performance: Option<PagePerformance>,
    pub csp: Option<PageCsp>,
    pub a11y: Option<PageA11y>,
    /// The inspection load (CSP, axe, health) succeeded.
    #[serde(default)]
    pub inspected: bool,
    /// What was clicked on the page, and what was left alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interactions: Option<PageInteractions>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct InventoryEntry {
    pub host: String,
    pub registrable_domain: String,
    /// `first` or `third`, relative to the registrable domain of the pages.
    pub party: String,
    pub kinds: Vec<String>,
    /// `done` (loaded, or allowed by the policy), `pending` (blocked, or a
    /// violation was reported) or `unknown-needs-dynamic` (the static analysis
    /// cannot tell; only the static inventory produces this state).
    pub state: String,
    /// For `pending`: `enforce` or `report-only`.
    pub mode: Option<String>,
    pub requests: u32,
    pub transfer_bytes: u64,
    pub pages: Vec<String>,
    pub example_urls: Vec<String>,
    /// Static inventory: directives that refuse the entry (`pending`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directives: Vec<String>,
    /// Static inventory: where the entry was found in the HTML.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<InventoryEvidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct InventoryEvidence {
    pub page: String,
    pub url: String,
    pub element: String,
    pub line: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DynamicSummary {
    pub pages_requested: usize,
    pub pages_captured: usize,
    pub pages_failed: usize,
    pub findings_by_severity: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicReport {
    pub schema_version: u32,
    pub tool_version: String,
    pub profile: String,
    pub modules: Vec<String>,
    pub browser: String,
    pub summary: DynamicSummary,
    #[serde(default)]
    pub selection: SelectionSummary,
    pub pages: Vec<DynamicPage>,
    pub inventory: Vec<InventoryEntry>,
    pub findings: Vec<Finding>,
}

/// Median of the present values (mean of the two middle ones for an even count).
pub fn median(values: &[f64]) -> Option<f64> {
    let mut v: Vec<f64> = values.iter().copied().filter(|x| x.is_finite()).collect();
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.partial_cmp(b).expect("finite values are ordered"));
    let n = v.len();
    Some(if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    })
}

impl PerfRun {
    /// Per-metric median of several runs.
    pub fn median_of(runs: &[PerfRun]) -> PerfRun {
        let pick =
            |f: fn(&PerfRun) -> Option<f64>| median(&runs.iter().filter_map(f).collect::<Vec<_>>());
        PerfRun {
            ttfb_ms: pick(|r| r.ttfb_ms),
            fcp_ms: pick(|r| r.fcp_ms),
            lcp_ms: pick(|r| r.lcp_ms),
            cls: pick(|r| r.cls),
            tbt_ms: pick(|r| r.tbt_ms),
            load_ms: pick(|r| r.load_ms),
            requests: median(
                &runs
                    .iter()
                    .map(|r| f64::from(r.requests))
                    .collect::<Vec<_>>(),
            )
            .map_or(0, |v| v.round() as u32),
            transfer_bytes: median(
                &runs
                    .iter()
                    .map(|r| r.transfer_bytes as f64)
                    .collect::<Vec<_>>(),
            )
            .map_or(0, |v| v.round() as u64),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn medians() {
        assert_eq!(median(&[]), None);
        assert_eq!(median(&[3.0]), Some(3.0));
        assert_eq!(median(&[5.0, 1.0, 3.0]), Some(3.0));
        assert_eq!(median(&[4.0, 1.0, 2.0, 10.0]), Some(3.0));
        assert_eq!(median(&[f64::NAN, 2.0]), Some(2.0));
    }

    #[test]
    fn per_metric_median_ignores_missing_values() {
        let run = |lcp: Option<f64>, cls: f64| PerfRun {
            lcp_ms: lcp,
            cls: Some(cls),
            requests: 10,
            ..Default::default()
        };
        let m = PerfRun::median_of(&[
            run(Some(2000.0), 0.1),
            run(None, 0.3),
            run(Some(3000.0), 0.2),
        ]);
        assert_eq!(m.lcp_ms, Some(2500.0));
        assert_eq!(m.cls, Some(0.2));
        assert_eq!(m.requests, 10);
        assert_eq!(m.fcp_ms, None);
    }
}
