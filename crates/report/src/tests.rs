use super::*;
use serde_json::json;

fn finding(rule: &str, sev: &str, url: &str, msg: &str, occ: Vec<(&str, &str)>) -> Value {
    json!({
        "rule_id": rule, "severity": sev, "url": url, "message": msg, "fix": "Fix it.",
        "occurrences": occ.iter().map(|(p, e)| json!({"page": p, "element": e, "attribute": "", "line": 3, "text": "<a>"})).collect::<Vec<_>>(),
        "evidence": {}
    })
}

fn crawl(findings: Vec<Value>, pages: u64) -> Input {
    Input {
        name: "crawl".into(),
        value: json!({"tool_version": "9", "summary": {"pages_analyzed": pages, "urls_checked": 10, "verdicts": {"ok": 8, "broken": 2}}, "findings": findings}),
    }
}

fn footer(n: usize) -> Vec<Value> {
    (0..n)
        .map(|i| {
            let p = format!("https://s.example/{i}");
            finding(
                "a11y-static-link-name",
                "high",
                &p,
                "Links without an accessible name",
                vec![(&p, "footer > a.social")],
            )
        })
        .collect()
}

#[test]
fn the_same_element_on_many_pages_is_one_cause() {
    let m = build("T", "2026-01-01", &[crawl(footer(50), 100)], None);
    assert_eq!(m.groups.len(), 1);
    let g = &m.groups[0];
    assert_eq!((g.pages, g.findings), (50, 50));
    assert!((g.share - 0.5).abs() < 1e-9);
    assert_eq!(g.category, "Accessibility");
}

#[test]
fn reach_raises_priority_and_effort_lowers_it() {
    let narrow = build("T", "d", &[crawl(footer(1), 100)], None).groups[0].score;
    let wide = build("T", "d", &[crawl(footer(80), 100)], None).groups[0].score;
    assert!(wide > narrow);
    let big = build(
        "T",
        "d",
        &[crawl(
            vec![finding(
                "perf-lcp",
                "high",
                "https://s.example/",
                "LCP 5,100 ms",
                vec![],
            )],
            1,
        )],
        None,
    )
    .groups[0]
        .score;
    let small = build(
        "T",
        "d",
        &[crawl(
            vec![finding(
                "a11y-static-lang",
                "high",
                "https://s.example/",
                "no lang",
                vec![("https://s.example/", "html")],
            )],
            1,
        )],
        None,
    )
    .groups[0]
        .score;
    assert!(
        small > big,
        "a quick fix outranks a project at equal severity and reach"
    );
}

#[test]
fn link_findings_group_by_target_and_numbers_do_not_split_causes() {
    let a = finding(
        "broken-link",
        "error",
        "https://dead.example/x",
        "404",
        vec![("https://s.example/1", "a"), ("https://s.example/2", "a")],
    );
    let b = finding(
        "broken-link",
        "error",
        "https://dead.example/y",
        "404",
        vec![("https://s.example/1", "a")],
    );
    let m = build("T", "d", &[crawl(vec![a, b], 10)], None);
    assert_eq!(m.groups.len(), 2);
    assert_eq!(m.groups[0].pages, 2);
    let p1 = finding(
        "perf-lcp",
        "high",
        "https://s.example/1",
        "LCP 4,100 ms",
        vec![],
    );
    let p2 = finding(
        "perf-lcp",
        "high",
        "https://s.example/2",
        "LCP 6,900 ms",
        vec![],
    );
    assert_eq!(
        build("T", "d", &[crawl(vec![p1, p2], 2)], None)
            .groups
            .len(),
        1
    );
}

#[test]
fn a_baseline_marks_new_and_resolved_causes() {
    let old = [crawl(footer(5), 10)];
    let mut f = footer(5);
    f.push(finding(
        "a11y-static-lang",
        "high",
        "https://s.example/0",
        "no lang",
        vec![("https://s.example/0", "html")],
    ));
    let m = build("T", "d", &[crawl(f, 10)], Some(&old));
    assert!(m.has_baseline);
    assert_eq!(
        m.groups.iter().filter(|g| g.change == Some("new")).count(),
        1
    );
    assert!(m.resolved.is_empty());
    let m = build("T", "d", &[crawl(vec![], 10)], Some(&old));
    assert_eq!(m.resolved.len(), 1);
}

#[test]
fn output_is_deterministic_and_escaped() {
    let f = vec![finding(
        "a11y-static-lang",
        "high",
        "https://s.example/",
        "<script>alert(1)</script>",
        vec![("https://s.example/", "html")],
    )];
    let a = html::render(&build("A & B", "d", &[crawl(f.clone(), 1)], None));
    let b = html::render(&build("A & B", "d", &[crawl(f, 1)], None));
    assert_eq!(a, b);
    assert!(!a.contains("<script>alert"));
    assert!(a.contains("A &amp; B") && a.contains("&lt;script&gt;"));
    assert!(!a.contains("<script"), "the report carries no script");
}

#[test]
fn markdown_has_the_standard_sections() {
    let md = markdown::render(&build("T", "d", &[crawl(footer(3), 10)], None));
    for h in [
        "# T",
        "## Start here",
        "## Overview",
        "## Causes by section",
        "## Method and limits",
    ] {
        assert!(md.contains(h), "missing {h}");
    }
    assert!(md.contains("P1") || md.contains("P2"));
}

#[test]
fn dynamic_inputs_feed_performance_and_use_their_own_denominator() {
    let dynamic = Input {
        name: "dyn".into(),
        value: json!({"browser": "x", "summary": {"pages_captured": 4}, "pages": [{"url": "https://s.example/", "performance": {"median": {"lcp_ms": 5000.0, "requests": 80, "transfer_bytes": 2048000}}}],
            "inventory": [], "findings": [finding("perf-lcp", "high", "https://s.example/", "LCP 5,000 ms", vec![])]}),
    };
    let m = build("T", "d", &[crawl(vec![], 100), dynamic], None);
    assert_eq!(m.perf.len(), 1);
    assert_eq!(m.groups[0].of_pages, 4);
    assert!((m.groups[0].share - 0.25).abs() < 1e-9);
}

#[test]
fn dates_and_numbers_format() {
    assert_eq!(fmt_int(1234567), "1,234,567");
    assert_eq!(pct(0.004), "<1%");
    assert_eq!(pct(0.5), "50%");
    assert_eq!(today().len(), 10);
}

#[test]
fn the_start_list_does_not_fill_up_with_one_rule() {
    let f: Vec<Value> = (0..8)
        .map(|i| {
            finding(
                "broken-link",
                "error",
                &format!("https://dead.example/{i}"),
                "404",
                vec![("https://s.example/1", "a")],
            )
        })
        .chain(std::iter::once(finding(
            "a11y-static-lang",
            "high",
            "https://s.example/",
            "no lang",
            vec![("https://s.example/", "html")],
        )))
        .collect();
    let m = build("T", "d", &[crawl(f, 100)], None);
    let top = diverse(m.groups.iter(), 5, 2);
    assert_eq!(top.iter().filter(|g| g.rule_id == "broken-link").count(), 2);
    assert!(top.iter().any(|g| g.rule_id == "a11y-static-lang"));
    // A link cause says which link; it also has advice although the finding had none.
    let g = m
        .groups
        .iter()
        .find(|g| g.rule_id == "broken-link")
        .unwrap();
    assert!(g.subject.starts_with("https://dead.example/"));
}

fn dynamic_run(pages: &[(&str, &str)], findings: Vec<Value>) -> Input {
    Input {
        name: "dyn".into(),
        value: json!({
            "browser": "x",
            "summary": {"pages_captured": pages.len()},
            "selection": {"seed": 42, "universe": 100, "budget": 9, "failed_quota": 4, "mandatory": 1, "failed": 1, "random": 1, "expanded": 0, "include": ["path=/a"], "unmatched_include": ["path=/zzz"]},
            "pages": pages.iter().map(|(u, c)| json!({"url": u, "selected_as": c, "inspected": true,
                "interactions": {"clicked": 3, "blocked": 1, "results": [{"selector": "div", "text": "Copiar", "errors": [{"message": "x"}]}], "skipped": [{"reason": "destructive"}]}})).collect::<Vec<_>>(),
            "inventory": [],
            "findings": findings,
        }),
    }
}

#[test]
fn findings_on_random_pages_only_are_marked_and_coverage_is_summarized() {
    let fixed = finding(
        "a11y-image-alt",
        "error",
        "https://s.example/a",
        "img",
        vec![("https://s.example/a", "img")],
    );
    let random = finding(
        "a11y-label",
        "error",
        "https://s.example/r",
        "label",
        vec![("https://s.example/r", "input")],
    );
    let run = dynamic_run(
        &[
            ("https://s.example/a", "mandatory"),
            ("https://s.example/r", "random"),
        ],
        vec![fixed, random],
    );
    let m = build("T", "d", &[crawl(vec![], 10), run], None);
    let scope = |rule: &str| m.groups.iter().find(|g| g.rule_id == rule).unwrap().scope;
    assert_eq!(
        (scope("a11y-image-alt"), scope("a11y-label")),
        ("fixed", "random")
    );
    let d = m.coverage.dynamic.as_ref().unwrap();
    assert_eq!(
        (
            d.seed,
            d.pages_probed,
            d.controls_clicked,
            d.controls_failing,
            d.writes_blocked
        ),
        (42, 2, 6, 2, 2)
    );
    assert_eq!(d.controls_skipped["destructive"], 2);
    let html = html::render(&m);
    assert!(
        html.contains("Coverage of this run")
            && html.contains("<code>42</code>")
            && html.contains("path=/zzz")
    );
    assert!(markdown::render(&m).contains("random seed `42`"));
}

#[test]
fn absence_is_a_resolution_only_where_the_page_was_audited_again() {
    let bad = finding(
        "a11y-image-alt",
        "error",
        "https://s.example/a",
        "img",
        vec![("https://s.example/a", "img")],
    );
    let base = [dynamic_run(
        &[("https://s.example/a", "mandatory")],
        vec![bad],
    )];
    // Next run audited a different page: the cause is gone from the list but not resolved.
    let next = [dynamic_run(
        &[("https://s.example/other", "random")],
        vec![],
    )];
    let m = build("T", "d", &next, Some(&base));
    assert_eq!((m.resolved.len(), m.not_retested.len()), (0, 1));
    // Audited again and clean: resolved.
    let again = [dynamic_run(&[("https://s.example/a", "failed")], vec![])];
    let m = build("T", "d", &again, Some(&base));
    assert_eq!((m.resolved.len(), m.not_retested.len()), (1, 0));
}
