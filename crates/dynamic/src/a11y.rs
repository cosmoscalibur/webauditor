//! axe-core results as findings.

use auditor_model::{Finding, Occurrence, Severity, dynamic::PageA11y};
use serde_json::{Value, json};

use crate::common::{finding, page_occurrence};

pub fn severity_of(impact: &str) -> Severity {
    match impact {
        "critical" => Severity::Error,
        "serious" => Severity::High,
        "moderate" => Severity::Warning,
        _ => Severity::Low,
    }
}

pub fn summary(axe: &Value) -> PageA11y {
    PageA11y {
        axe_version: axe["version"].as_str().unwrap_or_default().to_string(),
        violations: axe["violations"].as_array().map_or(0, Vec::len),
        incomplete: axe["incomplete"].as_u64().unwrap_or(0) as usize,
        passes: axe["passes"].as_u64().unwrap_or(0) as usize,
        inapplicable: axe["inapplicable"].as_u64().unwrap_or(0) as usize,
    }
}

fn node_occurrence(page: &str, node: &Value) -> Occurrence {
    let target = node["target"]
        .as_array()
        .map(|t| {
            t.iter()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    Occurrence {
        element: target,
        text: node["html"].as_str().map(str::to_string),
        ..page_occurrence(page, "")
    }
}

pub fn findings(url: &str, axe: &Value) -> Vec<Finding> {
    axe["violations"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|v| {
                    let id = v["id"].as_str()?;
                    let impact = v["impact"].as_str().unwrap_or("minor");
                    let nodes = v["nodes"].as_array().cloned().unwrap_or_default();
                    let count = v["nodeCount"].as_u64().unwrap_or(nodes.len() as u64);
                    Some(finding(
                        &format!("a11y-{id}"),
                        severity_of(impact),
                        url,
                        format!(
                            "{} ({count} element{})",
                            v["help"].as_str().unwrap_or(id),
                            if count == 1 { "" } else { "s" }
                        ),
                        v["helpUrl"].as_str().map(|u| format!("See {u}")),
                        nodes.iter().map(|n| node_occurrence(url, n)).collect(),
                        json!({
                            "engine": "axe-core",
                            "impact": impact,
                            "tags": v["tags"],
                            "help_url": v["helpUrl"],
                            "node_count": count,
                            "nodes": nodes,
                        }),
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn axe() -> Value {
        json!({
            "version": "4.14.0",
            "violations": [
                {"id":"image-alt","impact":"critical","help":"Images must have alternative text","helpUrl":"https://dequeuniversity.com/rules/axe/4.14/image-alt",
                 "tags":["wcag2a"],"nodeCount":3,"nodes":[{"target":["img.hero"],"html":"<img class=\"hero\">","summary":"fix"}]},
                {"id":"region","impact":"moderate","help":"All content should be contained by landmarks","helpUrl":"u","tags":[],"nodes":[{"target":["div"],"html":"<div>"}]},
                {"id":"x","impact":null,"help":"h","helpUrl":"u","tags":[],"nodes":[]}
            ],
            "incomplete": 2, "passes": 40, "inapplicable": 9
        })
    }

    #[test]
    fn impact_maps_to_severity() {
        assert_eq!(severity_of("critical"), Severity::Error);
        assert_eq!(severity_of("serious"), Severity::High);
        assert_eq!(severity_of("moderate"), Severity::Warning);
        assert_eq!(severity_of("minor"), Severity::Low);
        assert_eq!(severity_of(""), Severity::Low);
    }

    #[test]
    fn violations_become_one_finding_per_axe_rule() {
        let f = findings("https://a.example/", &axe());
        assert_eq!(f.len(), 3);
        assert_eq!(
            (f[0].rule_id.as_str(), f[0].severity),
            ("a11y-image-alt", Severity::Error)
        );
        assert!(f[0].message.contains("(3 elements)"), "{}", f[0].message);
        assert_eq!(f[0].occurrences[0].element, "img.hero");
        assert_eq!(
            f[0].occurrences[0].text.as_deref(),
            Some("<img class=\"hero\">")
        );
        assert_eq!(
            f[0].evidence["help_url"],
            "https://dequeuniversity.com/rules/axe/4.14/image-alt"
        );
        assert_eq!(f[1].severity, Severity::Warning);
        assert_eq!(f[2].severity, Severity::Low);
        assert!(auditor_model::rules::get("a11y-image-alt").is_some());
    }

    #[test]
    fn summary_counts() {
        let s = summary(&axe());
        assert_eq!(
            (s.violations, s.incomplete, s.passes, s.inapplicable),
            (3, 2, 40, 9)
        );
        assert_eq!(s.axe_version, "4.14.0");
    }
}
