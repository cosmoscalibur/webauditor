//! Run history: one stable JSON file per run, and what later runs learn from it.
//!
//! Layout (see `docs/HISTORY.md`):
//!
//! ```text
//! <dir>/runs/<kind>/<YYYYMMDDTHHMMSSZ>-<kind>.json
//! ```
//!
//! File names sort chronologically. Every file carries `"schema":
//! "auditor-history/1"`; a reader refuses other schemas instead of guessing.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use auditor_model::{Finding, Severity, dynamic::SelectionSummary};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const SCHEMA: &str = "auditor-history/1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Links,
    Static,
    Dynamic,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Links => "links",
            Kind::Static => "static",
            Kind::Dynamic => "dynamic",
        }
    }
}

/// An error or high finding on a page: what makes a page a failing case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    pub rule_id: String,
    pub severity: Severity,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PageRecord {
    pub url: String,
    /// `crawl` for links and static runs; `mandatory`, `failed`, `random` or
    /// `expanded` for dynamic ones.
    pub category: String,
    /// `audited`, or `not-captured` when the browser could not load the page.
    /// A page that was not audited neither fails nor resolves.
    pub outcome: String,
    pub failures: Vec<Failure>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    pub pages_audited: usize,
    pub pages_failing: usize,
    pub findings_by_severity: BTreeMap<String, usize>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Run {
    pub schema: String,
    pub run_id: String,
    /// RFC 3339, UTC.
    pub started_at: String,
    pub finished_at: String,
    pub tool_version: String,
    pub kind: Kind,
    /// The inputs of the run, as given.
    pub parameters: BTreeMap<String, Value>,
    /// Dynamic runs only: how the pages were chosen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<SelectionSummary>,
    pub pages: Vec<PageRecord>,
    pub summary: Summary,
}

/// Pages of a finding: where it was seen, else the URL it is about.
fn finding_pages(f: &Finding) -> Vec<&str> {
    if f.occurrences.is_empty() {
        vec![f.url.as_str()]
    } else {
        let mut pages: Vec<&str> = f.occurrences.iter().map(|o| o.page.as_str()).collect();
        pages.sort_unstable();
        pages.dedup();
        pages
    }
}

/// Error and high findings per page. `page-not-captured` is not a failure of the page.
pub fn failures_by_page(findings: &[Finding]) -> BTreeMap<String, Vec<Failure>> {
    let mut out: BTreeMap<String, Vec<Failure>> = BTreeMap::new();
    for f in findings {
        if f.severity < Severity::High || f.rule_id == "page-not-captured" {
            continue;
        }
        for page in finding_pages(f) {
            let failure = Failure {
                rule_id: f.rule_id.clone(),
                severity: f.severity,
                summary: f.message.chars().take(160).collect(),
            };
            let list = out.entry(page.to_string()).or_default();
            if !list.contains(&failure) {
                list.push(failure);
            }
        }
    }
    out
}

/// `20261104T153012Z` from `2026-11-04T15:30:12Z`.
pub fn compact(timestamp: &str) -> String {
    timestamp
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect()
}

/// The current time as RFC 3339 UTC.
pub fn now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    rfc3339(secs)
}

pub fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Days since the epoch to a civil date (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

impl Run {
    pub fn new(kind: Kind, started_at: &str, finished_at: &str, tool_version: &str) -> Run {
        Run {
            schema: SCHEMA.into(),
            run_id: format!("{}-{}", compact(started_at), kind.as_str()),
            started_at: started_at.into(),
            finished_at: finished_at.into(),
            tool_version: tool_version.into(),
            kind,
            parameters: BTreeMap::new(),
            selection: None,
            pages: Vec::new(),
            summary: Summary::default(),
        }
    }

    /// Fills `pages` and `summary` from the audited pages and the findings of the run.
    /// `pages` are `(url, category, outcome)`.
    pub fn record(&mut self, pages: &[(String, String, String)], findings: &[Finding]) {
        let failing = failures_by_page(findings);
        self.pages = pages
            .iter()
            .map(|(url, category, outcome)| PageRecord {
                url: url.clone(),
                category: category.clone(),
                outcome: outcome.clone(),
                failures: failing.get(url).cloned().unwrap_or_default(),
            })
            .collect();
        self.pages.sort_by(|a, b| a.url.cmp(&b.url));
        self.summary.pages_audited = self.pages.iter().filter(|p| p.outcome == "audited").count();
        self.summary.pages_failing = self.pages.iter().filter(|p| !p.failures.is_empty()).count();
        self.summary.findings_by_severity.clear();
        for f in findings {
            *self
                .summary
                .findings_by_severity
                .entry(f.severity.as_str().into())
                .or_default() += 1;
        }
    }
}

/// Writes the run and returns its path. A name that is taken gets `-2`, `-3`, ...
pub fn write(dir: &Path, run: &Run) -> Result<PathBuf, String> {
    let folder = dir.join("runs").join(run.kind.as_str());
    fs::create_dir_all(&folder).map_err(|e| format!("cannot create {}: {e}", folder.display()))?;
    let mut path = folder.join(format!("{}.json", run.run_id));
    let mut n = 1;
    while path.exists() {
        n += 1;
        path = folder.join(format!("{}-{n}.json", run.run_id));
    }
    let text = serde_json::to_string_pretty(run).map_err(|e| e.to_string())? + "\n";
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, text).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    fs::rename(&tmp, &path).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(path)
}

/// The runs of one kind, oldest first, and a warning for every file that was skipped.
pub fn load(dir: &Path, kind: Kind) -> (Vec<Run>, Vec<String>) {
    let folder = dir.join("runs").join(kind.as_str());
    let mut files: Vec<PathBuf> = fs::read_dir(&folder)
        .map(|rd| {
            rd.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "json"))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    let (mut runs, mut warnings) = (Vec::new(), Vec::new());
    for f in files {
        let parsed = fs::read_to_string(&f)
            .map_err(|e| e.to_string())
            .and_then(|t| serde_json::from_str::<Run>(&t).map_err(|e| e.to_string()));
        match parsed {
            Ok(r) if r.schema == SCHEMA && r.kind == kind => runs.push(r),
            Ok(r) => warnings.push(format!(
                "{}: skipped (schema `{}`, kind `{}`)",
                f.display(),
                r.schema,
                r.kind.as_str()
            )),
            Err(e) => warnings.push(format!("{}: skipped ({e})", f.display())),
        }
    }
    runs.sort_by(|a, b| {
        a.started_at
            .cmp(&b.started_at)
            .then_with(|| a.run_id.cmp(&b.run_id))
    });
    (runs, warnings)
}

/// A page that failed and has not been audited clean since.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried {
    pub url: String,
    pub severity: Severity,
    /// Run in which it started failing.
    pub since: String,
    /// Runs in which it failed, counting from `since`.
    pub failing_runs: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Memory {
    pub carried: Vec<Carried>,
    /// Runs since each page was last audited (0 = in the latest run).
    pub age: BTreeMap<String, u32>,
}

/// Replays the runs in order. A page enters the failing set when an audit finds an
/// error or high finding on it and leaves it at the first audit that does not.
pub fn memory(runs: &[Run]) -> Memory {
    let mut carried: BTreeMap<String, Carried> = BTreeMap::new();
    let mut last: BTreeMap<String, usize> = BTreeMap::new();
    for (i, run) in runs.iter().enumerate() {
        for p in run.pages.iter().filter(|p| p.outcome == "audited") {
            last.insert(p.url.clone(), i);
            if let Some(worst) = p.failures.iter().map(|f| f.severity).max() {
                let c = carried.entry(p.url.clone()).or_insert_with(|| Carried {
                    url: p.url.clone(),
                    severity: worst,
                    since: run.run_id.clone(),
                    failing_runs: 0,
                });
                c.severity = worst;
                c.failing_runs += 1;
            } else {
                carried.remove(&p.url);
            }
        }
    }
    let newest = runs.len().saturating_sub(1);
    Memory {
        carried: carried.into_values().collect(),
        age: last
            .into_iter()
            .map(|(u, i)| (u, (newest - i) as u32))
            .collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auditor_model::Occurrence;
    use serde_json::json;

    fn finding(rule: &str, sev: Severity, url: &str, pages: &[&str]) -> Finding {
        Finding {
            rule_id: rule.into(),
            severity: sev,
            url: url.into(),
            message: "m".into(),
            fix: None,
            occurrences: pages
                .iter()
                .map(|p| Occurrence {
                    page: (*p).into(),
                    element: "a".into(),
                    attribute: String::new(),
                    line: None,
                    zone: None,
                    section: None,
                    text: None,
                })
                .collect(),
            evidence: json!({}),
        }
    }

    type PageSpec<'a> = (&'a str, &'a str, &'a [(&'a str, Severity)]);

    fn run(n: u32, pages: &[PageSpec]) -> Run {
        let mut r = Run::new(
            Kind::Dynamic,
            &rfc3339(1_800_000_000 + u64::from(n) * 86_400),
            "x",
            "0.1.0",
        );
        r.pages = pages
            .iter()
            .map(|(u, outcome, fails)| PageRecord {
                url: (*u).into(),
                category: "random".into(),
                outcome: (*outcome).into(),
                failures: fails
                    .iter()
                    .map(|(rule, s)| Failure {
                        rule_id: (*rule).into(),
                        severity: *s,
                        summary: String::new(),
                    })
                    .collect(),
            })
            .collect();
        r
    }

    #[test]
    fn time_formats_as_utc() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_800_000_000), "2027-01-15T08:00:00Z");
        assert_eq!(rfc3339(1_793_807_412 - 1200), "2026-11-04T15:30:12Z");
        assert_eq!(compact("2026-11-04T15:30:12Z"), "20261104T153012Z");
    }

    #[test]
    fn only_error_and_high_findings_make_a_page_fail() {
        let f = vec![
            finding("a", Severity::High, "https://s/1", &["https://s/1"]),
            finding("b", Severity::Warning, "https://s/2", &["https://s/2"]),
            finding(
                "page-not-captured",
                Severity::Error,
                "https://s/3",
                &["https://s/3"],
            ),
            finding(
                "broken-link",
                Severity::Error,
                "https://dead/x",
                &["https://s/1", "https://s/4"],
            ),
        ];
        let by = failures_by_page(&f);
        assert_eq!(
            by.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["https://s/1", "https://s/4"]
        );
        assert_eq!(by["https://s/1"].len(), 2);
    }

    #[test]
    fn a_failure_is_carried_until_the_first_audit_that_resolves_it() {
        let bad = [("a", Severity::High)];
        let runs = vec![
            run(
                0,
                &[
                    ("https://s/a", "audited", &bad),
                    ("https://s/b", "audited", &[]),
                ],
            ),
            // Not captured: neither fails nor resolves.
            run(
                1,
                &[
                    ("https://s/a", "not-captured", &[]),
                    ("https://s/c", "audited", &[("x", Severity::Error)]),
                ],
            ),
            run(2, &[("https://s/b", "audited", &[])]),
        ];
        let m = memory(&runs);
        let urls: Vec<&str> = m.carried.iter().map(|c| c.url.as_str()).collect();
        assert_eq!(urls, vec!["https://s/a", "https://s/c"]);
        assert_eq!(m.carried[0].failing_runs, 1);
        assert_eq!(m.age["https://s/b"], 0);
        assert_eq!(m.age["https://s/a"], 2);
        assert!(!m.age.contains_key("https://s/zzz"));
        // Audited clean later: resolved.
        let mut more = runs;
        more.push(run(3, &[("https://s/a", "audited", &[])]));
        assert_eq!(
            memory(&more)
                .carried
                .iter()
                .map(|c| c.url.as_str())
                .collect::<Vec<_>>(),
            vec!["https://s/c"]
        );
    }

    #[test]
    fn runs_are_written_with_stable_names_and_read_back_in_order() {
        let dir = std::env::temp_dir().join(format!("auditor-history-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut a = Run::new(
            Kind::Dynamic,
            "2026-11-04T10:00:00Z",
            "2026-11-04T10:05:00Z",
            "0.1.0",
        );
        a.parameters.insert("sample".into(), json!("auto"));
        a.record(
            &[("https://s/a".into(), "mandatory".into(), "audited".into())],
            &[finding(
                "x",
                Severity::High,
                "https://s/a",
                &["https://s/a"],
            )],
        );
        let p1 = write(&dir, &a).unwrap();
        assert_eq!(p1.file_name().unwrap(), "20261104T100000Z-dynamic.json");
        // The same second again does not overwrite.
        let p2 = write(&dir, &a).unwrap();
        assert_eq!(p2.file_name().unwrap(), "20261104T100000Z-dynamic-2.json");
        let mut b = Run::new(Kind::Dynamic, "2026-11-03T10:00:00Z", "x", "0.1.0");
        b.record(&[], &[]);
        write(&dir, &b).unwrap();
        // Another kind lives apart; a foreign file is skipped with a warning.
        write(
            &dir,
            &Run::new(Kind::Static, "2026-11-04T10:00:00Z", "x", "0.1.0"),
        )
        .unwrap();
        fs::write(dir.join("runs/dynamic/notes.json"), "{}").unwrap();
        let (runs, warnings) = load(&dir, Kind::Dynamic);
        assert_eq!(runs.len(), 3);
        assert_eq!(runs[0].started_at, "2026-11-03T10:00:00Z");
        assert_eq!(warnings.len(), 1);
        assert_eq!(
            runs[1].summary,
            Summary {
                pages_audited: 1,
                pages_failing: 1,
                findings_by_severity: [("high".to_string(), 1)].into()
            }
        );
        assert_eq!(runs[1].pages[0].failures[0].rule_id, "x");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_file_format_is_the_documented_one() {
        let mut r = Run::new(
            Kind::Links,
            "2026-11-04T10:00:00Z",
            "2026-11-04T10:01:00Z",
            "0.1.0",
        );
        r.parameters.insert("scope".into(), json!(["https://s"]));
        let v = serde_json::to_value(&r).unwrap();
        let mut keys: Vec<&str> = v.as_object().unwrap().keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "finished_at",
                "kind",
                "pages",
                "parameters",
                "run_id",
                "schema",
                "started_at",
                "summary",
                "tool_version"
            ]
        );
        assert_eq!(v["schema"], "auditor-history/1");
        assert_eq!(v["kind"], "links");
    }
}
