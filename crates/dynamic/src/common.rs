//! Shared helpers of the dynamic modules.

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

/// An occurrence that points at a whole page.
pub fn page_occurrence(page: &str, element: &str) -> Occurrence {
    Occurrence {
        page: page.to_string(),
        element: element.to_string(),
        attribute: String::new(),
        line: None,
        zone: None,
        section: None,
        text: None,
    }
}

/// `warn` and `high` are exclusive lower bounds.
pub fn grade(value: f64, warn: f64, high: f64) -> Option<Severity> {
    if value > high {
        Some(Severity::High)
    } else if value > warn {
        Some(Severity::Warning)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grading_uses_exclusive_bounds() {
        assert_eq!(grade(2500.0, 2500.0, 4000.0), None);
        assert_eq!(grade(2500.1, 2500.0, 4000.0), Some(Severity::Warning));
        assert_eq!(grade(4000.0, 2500.0, 4000.0), Some(Severity::Warning));
        assert_eq!(grade(4000.1, 2500.0, 4000.0), Some(Severity::High));
    }
}
