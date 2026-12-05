//! Markdown report: the same content as the HTML one, for tickets and pull requests.

use std::fmt::Write;

use auditor_model::Severity;

use crate::{Group, Model, diverse, effort_label, fmt_int, meta::severity_name, pct};

fn cell(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

fn bar(share: f64) -> String {
    let n = (share * 20.0).round() as usize;
    format!("{}{}", "█".repeat(n.min(20)), "░".repeat(20 - n.min(20)))
}

fn table(groups: &[&Group]) -> String {
    let mut s = String::from(
        "| # | Priority | Severity | What | Pages | Effort | Action |\n|---|---|---|---|---|---|---|\n",
    );
    for (i, g) in groups.iter().enumerate() {
        let _ = writeln!(
            s,
            "| {} | {} | {} | {} | {} ({}) | {} | {} |",
            i + 1,
            g.priority,
            severity_name(g.severity),
            if g.subject.is_empty() || g.subject == g.title {
                cell(&g.title)
            } else {
                format!("{}: {}", cell(&g.title), cell(&g.subject))
            },
            fmt_int(g.pages),
            pct(g.share),
            effort_label(g.effort),
            cell(g.fix.as_deref().unwrap_or(""))
        );
    }
    s
}

pub fn render(m: &Model) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "# {}\n\nGenerated {} · web auditor {} · {} pages crawled{}\n",
        m.title,
        m.generated,
        m.tool_version,
        fmt_int(m.crawl_pages),
        if m.dynamic_pages > 0 {
            format!(" · {} pages in a browser", fmt_int(m.dynamic_pages))
        } else {
            String::new()
        }
    );
    let total: usize = m.by_severity.values().sum();
    let _ = writeln!(
        o,
        "**{} root causes** · {} findings · {} priority-1 actions · {} quick wins{}\n",
        fmt_int(m.groups.len()),
        fmt_int(total),
        m.groups.iter().filter(|g| g.priority == "P1").count(),
        m.groups
            .iter()
            .filter(|g| g.effort == 1 && g.severity >= Severity::Warning)
            .count(),
        if m.has_baseline {
            format!(
                " · {} new · {} resolved",
                m.groups.iter().filter(|g| g.change == Some("new")).count(),
                m.resolved.len()
            )
        } else {
            String::new()
        }
    );
    o.push_str("Findings are grouped by root cause (same rule, same element or target, across pages) and ranked by severity × reach ÷ effort. P1 first.\n\n## Start here\n\n");
    let top: Vec<&Group> = diverse(m.groups.iter(), 10, 2);
    o.push_str(&table(&top));
    let quick: Vec<&Group> = diverse(
        m.groups.iter().filter(|g| {
            g.effort == 1 && g.severity >= Severity::Warning && !top.iter().any(|t| t.id == g.id)
        }),
        5,
        1,
    );
    if !quick.is_empty() {
        o.push_str("\n## Quick wins\n\n");
        o.push_str(&table(&quick));
    }
    if let Some(c) = &m.coverage.crawl {
        let _ = writeln!(
            o,
            "\n## Coverage of this run\n\nCrawl modules analyzed {} pages ({}).",
            fmt_int(c.analyzed),
            if c.targeted {
                format!("only pages matching {}", c.include.join(", "))
            } else {
                "every page the sitemaps list".into()
            }
        );
        for u in &c.unmatched_include {
            let _ = writeln!(o, "- no page matched `{u}`");
        }
    }
    if let Some(d) = &m.coverage.dynamic {
        let _ = writeln!(
            o,
            "\n## Coverage of the browser sample\n\n{} of {} candidate pages, random seed `{}`.\n",
            d.pages.len(),
            fmt_int(d.universe),
            d.seed
        );
        o.push_str("| Category | Pages | Why |\n|---|---|---|\n");
        let _ = writeln!(
            o,
            "| mandatory | {} | `--url` and `--include`, always |",
            d.mandatory
        );
        let _ = writeln!(
            o,
            "| failed | {} | failed earlier, not clean since; at most {} of {} |",
            d.failed, d.failed_quota, d.budget
        );
        let _ = writeln!(
            o,
            "| random | {} | random, least recently audited first |",
            d.random
        );
        let _ = writeln!(
            o,
            "| expanded | {} | their template's sample disagreed |",
            d.expanded
        );
        o.push_str("\nCompare runs on the mandatory and failed pages; findings seen only on random pages are marked `random`.\n");
        for u in &d.unmatched_include {
            let _ = writeln!(o, "- no page matched `{u}`");
        }
        if d.pages_probed > 0 {
            let _ = writeln!(
                o,
                "\nInteractions: {} pages probed, {} controls clicked ({} threw), {} left alone, {} write request(s) blocked.",
                d.pages_probed,
                d.controls_clicked,
                d.controls_failing,
                d.controls_skipped.values().sum::<usize>(),
                d.writes_blocked
            );
        }
    }
    o.push_str("\n## Overview\n\n```\n");
    for (k, v) in &m.by_severity {
        let _ = writeln!(
            o,
            "{k:<8} {:>7}  {}",
            fmt_int(*v),
            bar(*v as f64 / total.max(1) as f64)
        );
    }
    o.push_str("```\n\n| Section | Causes | Findings |\n|---|---|---|\n");
    for (k, c) in &m.by_category {
        let _ = writeln!(o, "| {k} | {} | {} |", c.causes, fmt_int(c.findings));
    }
    if m.has_baseline {
        let _ = writeln!(
            o,
            "\n## Changes since the previous run\n\n{} new, {} resolved.\n",
            m.groups.iter().filter(|g| g.change == Some("new")).count(),
            m.resolved.len()
        );
        for g in m.groups.iter().filter(|g| g.change == Some("new")).take(15) {
            let _ = writeln!(o, "- new: {} ({} pages)", g.title, fmt_int(g.pages));
        }
        for r in m.resolved.iter().take(30) {
            let _ = writeln!(o, "- resolved: {}", r.title);
        }
        if !m.not_retested.is_empty() {
            let _ = writeln!(
                o,
                "- {} earlier cause(s) not re-tested: their pages were not audited this run",
                m.not_retested.len()
            );
        }
    }
    o.push_str("\n## Causes by section\n");
    let mut cats: Vec<&'static str> = m.by_category.keys().copied().collect();
    cats.sort_by(|a, b| {
        m.by_category[b]
            .top_score
            .total_cmp(&m.by_category[a].top_score)
    });
    for c in cats {
        let _ = writeln!(o, "\n### {c}\n");
        for g in m.groups.iter().filter(|g| g.category == c).take(25) {
            let _ = writeln!(
                o,
                "#### {} {} — {}\n",
                g.priority,
                severity_name(g.severity),
                g.title
            );
            let _ = writeln!(
                o,
                "- Rule: `{}` · {} pages ({}) · {} findings · effort: {}",
                g.rule_id,
                fmt_int(g.pages),
                pct(g.share),
                fmt_int(g.findings),
                effort_label(g.effort)
            );
            let _ = writeln!(o, "- Seen as: {}", g.subject);
            if !g.why.is_empty() {
                let _ = writeln!(o, "- Why it matters: {}", g.why);
            }
            if let Some(f) = &g.fix {
                let _ = writeln!(o, "- **Action:** {f}");
            }
            for e in &g.examples {
                let line = e
                    .line
                    .filter(|l| *l > 0)
                    .map(|l| format!(" line {l}"))
                    .unwrap_or_default();
                let _ = writeln!(o, "- Where: `{}`{} on {}", e.element, line, e.page);
            }
            o.push('\n');
        }
    }
    if !m.perf.is_empty() {
        o.push_str("## Performance (lab, mobile profile)\n\n| Page | LCP s | FCP s | TTFB ms | TBT ms | CLS | Requests | KB |\n|---|---|---|---|---|---|---|---|\n");
        let f = |v: Option<f64>, d: f64, p: usize| {
            v.map_or(String::new(), |v| format!("{:.*}", p, v / d))
        };
        for p in &m.perf {
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                p.page,
                f(p.lcp_ms, 1000.0, 2),
                f(p.fcp_ms, 1000.0, 2),
                f(p.ttfb_ms, 1.0, 0),
                f(p.tbt_ms, 1.0, 0),
                f(p.cls, 1.0, 3),
                p.requests.unwrap_or(0),
                p.transfer_kb.unwrap_or(0)
            );
        }
        o.push('\n');
    }
    if !m.inventory.is_empty() {
        o.push_str("## Resource inventory\n\n| Host | Party | State | Types | Pages |\n|---|---|---|---|---|\n");
        for r in m
            .inventory
            .iter()
            .filter(|r| r.state != "done" || r.party == "third")
            .take(60)
        {
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} |",
                r.host,
                r.party,
                r.state,
                cell(&r.kinds),
                r.pages
            );
        }
        o.push('\n');
    }
    if !m.verdicts.is_empty() {
        let _ = writeln!(
            o,
            "## Link verification\n\n{}\n",
            m.verdicts
                .iter()
                .map(|(k, v)| format!("{k}: {}", fmt_int(*v)))
                .collect::<Vec<_>>()
                .join(" · ")
        );
    }
    o.push_str("## Method and limits\n\nCrawl modules cover every sitemap page; browser modules cover a sample per template and do not extrapolate. Static rules judge the served HTML without styles or scripts. Anti-bot answers stay `uncertain`; 10% are rechecked in a browser. Performance is lab data.\n");
    o
}
