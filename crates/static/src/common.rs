//! Shared helpers of the static modules.

use auditor_model::{Finding, Occurrence, Severity};
use serde_json::Value;

pub fn finding(
    rule_id: &str,
    severity: Severity,
    url: &str,
    message: String,
    fix: Option<String>,
    occurrences: Vec<Occurrence>,
    evidence: Value,
) -> Finding {
    debug_assert!(
        auditor_model::rules::get(rule_id).is_some(),
        "rule `{rule_id}` is not documented in auditor_model::rules"
    );
    Finding {
        rule_id: rule_id.to_string(),
        severity,
        url: url.to_string(),
        message,
        fix,
        occurrences,
        evidence,
    }
}

pub fn occurrence(page: &str, element: &str, line: u64, snippet: String) -> Occurrence {
    Occurrence {
        page: page.to_string(),
        element: element.to_string(),
        attribute: String::new(),
        line: Some(line),
        zone: None,
        section: None,
        text: Some(snippet),
    }
}
