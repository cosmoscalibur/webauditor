//! Self-contained HTML report: no scripts, no network, light and dark themes.

use std::fmt::Write;

use auditor_model::Severity;

use crate::{
    Group, Model, diverse, effort_label, fmt_int,
    meta::{severity_name, severity_weight},
    pct,
};

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            c => o.push(c),
        }
    }
    o
}

const SEVERITIES: [Severity; 5] = [
    Severity::Error,
    Severity::High,
    Severity::Warning,
    Severity::Low,
    Severity::Info,
];

const CSS: &str = r#"
:root{--bg:#fbfbf9;--fg:#1c1f24;--muted:#5b6270;--panel:#ffffff;--line:#dfe2e6;--accent:#2b5ea7;
--error:#b3261e;--high:#c2570c;--warning:#a8820a;--low:#5b7aa3;--info:#9aa3b0;--ok:#2f7d4f;color-scheme:light}
@media (prefers-color-scheme:dark){:root{--bg:#15181d;--fg:#e6e8eb;--muted:#9aa3b0;--panel:#1d2127;--line:#2e343c;--accent:#7fa8e6;
--error:#f0807a;--high:#f0a060;--warning:#d9b84a;--low:#8aa6cc;--info:#6c7684;--ok:#6fc08f;color-scheme:dark}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.55 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1080px;margin:0 auto;padding:32px max(16px,env(safe-area-inset-left,0px)) 64px}
h1{font-size:1.9rem;line-height:1.2;margin:0 0 4px;font-weight:650}
h2{font-size:1.25rem;margin:40px 0 8px;font-weight:650}
h3{font-size:1rem;margin:0}
p{margin:6px 0;max-width:72ch}
a{color:var(--accent)}
.muted{color:var(--muted)}.small{font-size:.85rem}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:20px 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:6px;padding:12px 14px;min-width:0}
.card b{display:block;font-size:1.7rem;line-height:1.15;font-variant-numeric:tabular-nums}
.tbl{overflow-x:auto;border:1px solid var(--line);border-radius:6px;background:var(--panel)}
table{border-collapse:collapse;width:100%;font-size:.86rem;font-variant-numeric:tabular-nums}
th,td{text-align:left;padding:7px 10px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-weight:600;color:var(--muted);white-space:nowrap}
tr:last-child td{border-bottom:0}
td.n,th.n{text-align:right}
.pill{display:inline-block;padding:0 8px;border-radius:99px;border:1px solid currentColor;font-size:.78rem;white-space:nowrap}
.pill.error,.sev-error{color:var(--error)}.pill.high,.sev-high{color:var(--high)}.pill.warning,.sev-warning{color:var(--warning)}
.pill.low,.sev-low{color:var(--low)}.pill.info,.sev-info{color:var(--info)}
.p1{color:var(--error);font-weight:650}.p2{color:var(--warning);font-weight:650}.p3{color:var(--muted)}
svg{display:block;max-width:100%;height:auto}svg text{fill:var(--muted);font-size:12px}
.f-error{fill:var(--error)}.f-high{fill:var(--high)}.f-warning{fill:var(--warning)}.f-low{fill:var(--low)}.f-info{fill:var(--info)}.f-ok{fill:var(--ok)}.f-accent{fill:var(--accent)}
.track{fill:var(--line)}
.legend{display:flex;flex-wrap:wrap;gap:6px 16px;margin-top:8px;font-size:.85rem;color:var(--muted)}
.sw{display:inline-block;width:.7rem;height:.7rem;border-radius:2px;margin-right:5px;vertical-align:-1px;background:currentColor}
details{background:var(--panel);border:1px solid var(--line);border-radius:6px;margin:8px 0}
summary{cursor:pointer;padding:10px 14px;display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
summary:focus-visible{outline:2px solid var(--accent)}
.body{padding:2px 14px 14px;border-top:1px solid var(--line)}
code,pre{font:12.5px/1.45 ui-monospace,Menlo,Consolas,monospace}
pre{background:var(--bg);border:1px solid var(--line);border-radius:4px;padding:8px;overflow-x:auto;margin:6px 0}
.kv{display:grid;grid-template-columns:max-content 1fr;gap:4px 14px;margin:10px 0}.kv dt{color:var(--muted)}.kv dd{margin:0;min-width:0;overflow-wrap:anywhere}
.fix{border-left:3px solid var(--accent);padding:2px 0 2px 10px;margin:10px 0}
.new{color:var(--error)}.gone{color:var(--ok)}
@media print{details{break-inside:avoid}details>*{display:block}}
"#;

fn pill(s: Severity) -> String {
    format!("<span class=\"pill {0}\">{0}</span>", severity_name(s))
}

fn prio(p: &str) -> String {
    format!("<span class=\"{}\">{p}</span>", p.to_ascii_lowercase())
}

fn severity_bar(m: &Model) -> String {
    let total: usize = m.by_severity.values().sum();
    if total == 0 {
        return String::new();
    }
    let w = 900.0;
    let mut x = 0.0;
    let mut svg =
        format!("<svg viewBox=\"0 0 {w} 34\" role=\"img\" aria-label=\"Findings by severity\">");
    let mut legend = String::new();
    for s in SEVERITIES {
        let n = *m.by_severity.get(severity_name(s)).unwrap_or(&0);
        if n == 0 {
            continue;
        }
        let seg = w * n as f64 / total as f64;
        let _ = write!(
            svg,
            "<rect class=\"f-{}\" x=\"{x:.1}\" y=\"0\" width=\"{:.1}\" height=\"30\" rx=\"3\"/>",
            severity_name(s),
            seg.max(2.0)
        );
        x += seg;
        let _ = write!(
            legend,
            "<span class=\"sev-{0}\"><i class=\"sw\"></i>{0}: {1}</span>",
            severity_name(s),
            fmt_int(n)
        );
    }
    svg.push_str("</svg>");
    format!("{svg}<div class=\"legend\">{legend}</div>")
}

fn bars(rows: &[(String, f64, String, &str)], max: f64) -> String {
    if rows.is_empty() {
        return String::new();
    }
    let (lw, bw, rh) = (300.0, 520.0, 24.0);
    let h = rows.len() as f64 * rh + 4.0;
    let mut svg = format!("<svg viewBox=\"0 0 {} {h}\" role=\"img\">", lw + bw + 90.0);
    for (i, (label, v, text, class)) in rows.iter().enumerate() {
        let y = i as f64 * rh;
        let label: String = if label.chars().count() > 44 {
            label.chars().take(43).collect::<String>() + "…"
        } else {
            label.clone()
        };
        let _ = write!(
            svg,
            "<text x=\"0\" y=\"{:.0}\">{}</text><rect class=\"track\" x=\"{lw}\" y=\"{:.0}\" width=\"{bw}\" height=\"12\" rx=\"3\"/><rect class=\"{class}\" x=\"{lw}\" y=\"{:.0}\" width=\"{:.1}\" height=\"12\" rx=\"3\"/><text x=\"{:.0}\" y=\"{:.0}\">{}</text>",
            y + 14.0,
            esc(&label),
            y + 5.0,
            y + 5.0,
            (bw * v / max.max(f64::EPSILON)).max(2.0).min(bw),
            lw + bw + 8.0,
            y + 14.0,
            esc(text)
        );
    }
    svg.push_str("</svg>");
    svg
}

fn action_row(rank: usize, g: &Group, with_change: bool) -> String {
    let mut change = match (with_change, g.change) {
        (true, Some("new")) => " <span class=\"new small\">new</span>".to_string(),
        _ => String::new(),
    };
    if g.scope != "crawl" {
        change.push_str(&format!(
            " <span class=\"muted small\">{} pages</span>",
            g.scope
        ));
    }
    format!(
        "<tr><td>{rank}</td><td>{}</td><td>{}</td><td><a href=\"#g-{}\">{}</a>{change}<div class=\"small\">{}</div><div class=\"muted small\">{}</div></td><td class=\"n\">{} <span class=\"muted\">({})</span></td><td>{}</td><td>{}</td></tr>",
        prio(g.priority),
        pill(g.severity),
        g.id,
        esc(&g.title),
        esc(&short(&g.subject)),
        esc(g.category),
        fmt_int(g.pages),
        pct(g.share),
        effort_label(g.effort),
        esc(g.fix.as_deref().unwrap_or("")),
    )
}

fn short(s: &str) -> String {
    if s.chars().count() > 110 {
        s.chars().take(109).collect::<String>() + "…"
    } else {
        s.to_string()
    }
}

fn actions_table(groups: &[&Group], with_change: bool) -> String {
    let mut s = String::from(
        "<div class=\"tbl\"><table><thead><tr><th>#</th><th>Priority</th><th>Severity</th><th>What</th><th class=\"n\">Pages</th><th>Effort</th><th>Action</th></tr></thead><tbody>",
    );
    for (i, g) in groups.iter().enumerate() {
        s.push_str(&action_row(i + 1, g, with_change));
    }
    s.push_str("</tbody></table></div>");
    s
}

fn group_details(g: &Group) -> String {
    let mut s = format!(
        "<details id=\"g-{}\"><summary>{} {} <strong>{}</strong><span class=\"muted small\">{} pages ({}) · {} findings · effort: {}</span></summary><div class=\"body\">",
        g.id,
        prio(g.priority),
        pill(g.severity),
        esc(&g.title),
        fmt_int(g.pages),
        pct(g.share),
        fmt_int(g.findings),
        effort_label(g.effort)
    );
    let _ = write!(
        s,
        "<dl class=\"kv\"><dt>Rule</dt><dd><code>{}</code></dd><dt>Seen as</dt><dd>{}</dd>",
        esc(&g.rule_id),
        esc(&g.subject)
    );
    if !g.why.is_empty() {
        let _ = write!(s, "<dt>Why it matters</dt><dd>{}</dd>", esc(&g.why));
    }
    s.push_str("</dl>");
    if let Some(fix) = &g.fix {
        let _ = write!(
            s,
            "<div class=\"fix\"><strong>Recommended action.</strong> {}</div>",
            esc(fix)
        );
    }
    if !g.examples.is_empty() {
        s.push_str("<h3>Where</h3>");
        for e in &g.examples {
            let line = e
                .line
                .filter(|l| *l > 0)
                .map(|l| format!(" line {l}"))
                .unwrap_or_default();
            let _ = write!(
                s,
                "<div class=\"small\"><code>{}</code>{} on {}</div>",
                esc(&e.element),
                line,
                esc(&e.page)
            );
            if !e.snippet.is_empty() {
                let _ = write!(s, "<pre>{}</pre>", esc(&e.snippet));
            }
        }
    }
    if g.pages > 1 {
        let list: Vec<String> = g.sample_pages.iter().map(|p| esc(p)).collect();
        let _ = write!(
            s,
            "<p class=\"small muted\">Sample of affected pages: {}{}</p>",
            list.join(", "),
            if g.pages > g.sample_pages.len() {
                ", …"
            } else {
                ""
            }
        );
    }
    s.push_str("</div></details>");
    s
}

fn coverage_section(m: &Model) -> String {
    let mut o = String::from("<h2>Coverage of this run</h2>");
    if let Some(c) = &m.coverage.crawl {
        let what = if c.targeted {
            format!(
                "only the pages matching {} (and <code>--url</code>)",
                c.include
                    .iter()
                    .map(|i| format!("<code>{}</code>", esc(i)))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        } else {
            "every page the sitemaps list".to_string()
        };
        let _ = write!(
            o,
            "<p>Crawl modules analyzed <strong>{}</strong> pages: {what}.</p>",
            fmt_int(c.analyzed)
        );
        if !c.unmatched_include.is_empty() {
            let _ = write!(
                o,
                "<p class=\"new\">No page matched: {}.</p>",
                c.unmatched_include
                    .iter()
                    .map(|i| esc(i))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    }
    if let Some(d) = &m.coverage.dynamic {
        let _ = write!(
            o,
            "<p>Browser modules audited <strong>{}</strong> of {} candidate pages. Random part seed: <code>{}</code> (the same seed and history repeat the selection).</p>",
            d.pages.len(),
            fmt_int(d.universe),
            d.seed
        );
        o.push_str("<div class=\"tbl\"><table><thead><tr><th>Category</th><th class=\"n\">Pages</th><th>Why they are in the sample</th></tr></thead><tbody>");
        let rows = [
            ("mandatory", d.mandatory, "Always audited: <code>--url</code> and <code>--include</code>.".to_string()),
            ("failed", d.failed, format!("Failed (error or high) in an earlier run and not audited clean since; at most {} of the {} pages the sample could add.", d.failed_quota, d.budget)),
            ("random", d.random, "Chosen at random, least recently audited first.".to_string()),
            ("expanded", d.expanded, "Added because the sampled pages of their template disagreed about a serious finding.".to_string()),
        ];
        for (name, n, why) in rows {
            let _ = write!(
                o,
                "<tr><td>{name}</td><td class=\"n\">{n}</td><td>{why}</td></tr>"
            );
        }
        o.push_str("</tbody></table></div>");
        let _ = write!(
            o,
            "<p class=\"small muted\">Compare runs on the mandatory and failed pages. A finding seen only on random pages is marked <em>random</em>: the next run may not look at those pages, so its absence is not a resolution.{}</p>",
            if d.carried_missing > 0 {
                format!(
                    " {} earlier failure(s) are no longer in the sitemaps.",
                    d.carried_missing
                )
            } else {
                String::new()
            }
        );
        if !d.unmatched_include.is_empty() {
            let _ = write!(
                o,
                "<p class=\"new\">No page matched: {}.</p>",
                d.unmatched_include
                    .iter()
                    .map(|i| esc(i))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        if d.pages_probed > 0 {
            let skipped: Vec<String> = d
                .controls_skipped
                .iter()
                .map(|(k, v)| format!("{v} {k}"))
                .collect();
            let _ = write!(
                o,
                "<p><strong>Interactions.</strong> {} pages probed, {} controls clicked ({} threw an error), {} left alone{}; {} write request(s) blocked. Clicks happen only on the browser sample.</p>",
                d.pages_probed,
                d.controls_clicked,
                d.controls_failing,
                d.controls_skipped.values().sum::<usize>(),
                if skipped.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", skipped.join(", "))
                },
                d.writes_blocked
            );
        }
    }
    o
}

pub fn render(m: &Model) -> String {
    let mut o = String::new();
    let _ = write!(
        o,
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>{}</title><style>{CSS}</style></head><body><main>",
        esc(&m.title)
    );
    let _ = write!(
        o,
        "<h1>{}</h1><p class=\"muted\">Generated {} · web auditor {} · {} pages crawled{}</p>",
        esc(&m.title),
        esc(&m.generated),
        esc(&m.tool_version),
        fmt_int(m.crawl_pages),
        if m.dynamic_pages > 0 {
            format!(" · {} pages in a browser", fmt_int(m.dynamic_pages))
        } else {
            String::new()
        }
    );

    let p1 = m.groups.iter().filter(|g| g.priority == "P1").count();
    let total: usize = m.by_severity.values().sum();
    let _ = write!(
        o,
        "<div class=\"cards\"><div class=\"card\"><b>{}</b>root causes</div><div class=\"card\"><b>{}</b>findings</div><div class=\"card\"><b class=\"p1\">{p1}</b>priority 1 actions</div><div class=\"card\"><b>{}</b>quick wins</div>",
        fmt_int(m.groups.len()),
        fmt_int(total),
        m.groups
            .iter()
            .filter(|g| g.effort == 1 && g.severity >= Severity::Warning)
            .count()
    );
    if m.has_baseline {
        let _ = write!(
            o,
            "<div class=\"card\"><b class=\"new\">{}</b>new</div><div class=\"card\"><b class=\"gone\">{}</b>resolved</div>",
            m.groups.iter().filter(|g| g.change == Some("new")).count(),
            m.resolved.len()
        );
    }
    o.push_str("</div>");

    o.push_str("<h2>How to read this report</h2><p>Findings are grouped by <strong>root cause</strong>: the same rule on the same element or target, across all pages. One footer icon without a name is one action, not one per page. Each cause is ranked by <em>impact over effort</em>: severity weighted by the share of pages affected, divided by the effort to fix it. <strong>P1</strong> is where to start, <strong>P2</strong> next, <strong>P3</strong> when convenient.</p>");

    o.push_str("<h2>Start here</h2>");
    let top: Vec<&Group> = diverse(m.groups.iter(), 10, 2);
    o.push_str(&actions_table(&top, m.has_baseline));
    let quick: Vec<&Group> = diverse(
        m.groups.iter().filter(|g| {
            g.effort == 1 && g.severity >= Severity::Warning && !top.iter().any(|t| t.id == g.id)
        }),
        5,
        1,
    );
    if !quick.is_empty() {
        o.push_str("<h2>Quick wins</h2><p>Low effort, at least warning severity, not already in the list above.</p>");
        o.push_str(&actions_table(&quick, m.has_baseline));
    }

    if m.coverage.crawl.is_some() || m.coverage.dynamic.is_some() {
        o.push_str(&coverage_section(m));
    }
    o.push_str("<h2>Overview</h2><h3>Findings by severity</h3>");
    o.push_str(&severity_bar(m));
    o.push_str("<h3 style=\"margin-top:24px\">Root causes by section</h3>");
    let max = m.by_category.values().map(|c| c.causes).max().unwrap_or(1) as f64;
    let rows: Vec<(String, f64, String, &str)> = m
        .by_category
        .iter()
        .map(|(k, c)| {
            (
                k.to_string(),
                c.causes as f64,
                format!("{} causes · {} findings", c.causes, fmt_int(c.findings)),
                "f-accent",
            )
        })
        .collect();
    o.push_str(&bars(&rows, max));
    o.push_str("<h3 style=\"margin-top:24px\">Widest causes (share of pages affected)</h3>");
    let mut wide: Vec<&Group> = m.groups.iter().filter(|g| g.of_pages > 1).collect();
    wide.sort_by(|a, b| {
        b.share
            .total_cmp(&a.share)
            .then_with(|| b.score.total_cmp(&a.score))
    });
    let rows: Vec<(String, f64, String, &str)> = wide
        .iter()
        .take(10)
        .map(|g| {
            (
                g.title.clone(),
                g.share,
                pct(g.share),
                match g.severity {
                    Severity::Error => "f-error",
                    Severity::High => "f-high",
                    Severity::Warning => "f-warning",
                    Severity::Low => "f-low",
                    Severity::Info => "f-info",
                },
            )
        })
        .collect();
    o.push_str(&bars(&rows, 1.0));

    if m.has_baseline {
        o.push_str("<h2>Changes since the previous run</h2>");
        let new: Vec<&Group> = m
            .groups
            .iter()
            .filter(|g| g.change == Some("new"))
            .collect();
        let _ = write!(
            o,
            "<p><span class=\"new\">{} new</span> · <span class=\"gone\">{} resolved</span> · {} persistent</p>",
            new.len(),
            m.resolved.len(),
            m.groups.len() - new.len()
        );
        if !new.is_empty() {
            o.push_str("<h3>New</h3>");
            o.push_str(&actions_table(
                &new.iter().take(15).copied().collect::<Vec<_>>(),
                false,
            ));
        }
        if !m.not_retested.is_empty() {
            let _ = write!(
                o,
                "<p class=\"muted\">{} earlier cause(s) are not in this run, but their pages were not audited this time, so they are not counted as resolved.</p>",
                m.not_retested.len()
            );
        }
        if !m.resolved.is_empty() {
            o.push_str("<h3>Resolved</h3><ul>");
            for r in m.resolved.iter().take(30) {
                let _ = write!(o, "<li class=\"gone\">{}</li>", esc(&r.title));
            }
            o.push_str("</ul>");
        }
    }

    o.push_str("<h2>All causes by section</h2>");
    let mut cats: Vec<&'static str> = m.by_category.keys().copied().collect();
    cats.sort_by(|a, b| {
        m.by_category[b]
            .top_score
            .total_cmp(&m.by_category[a].top_score)
    });
    for c in cats {
        let mut list: Vec<&Group> = m.groups.iter().filter(|g| g.category == c).collect();
        let n = list.len();
        let _ = write!(
            o,
            "<h3 style=\"margin-top:20px\">{} <span class=\"muted small\">{} causes</span></h3>",
            esc(c),
            n
        );
        list.truncate(25);
        for g in &list {
            o.push_str(&group_details(g));
        }
        if n > list.len() {
            let _ = write!(
                o,
                "<p class=\"muted small\">{} lower-ranked causes in this section are in the JSON output.</p>",
                n - list.len()
            );
        }
    }

    if !m.perf.is_empty() {
        o.push_str("<h2>Performance (lab)</h2><p>Median of the runs per page under the declared mobile profile. Lab data, not real users. LCP: good ≤ 2.5 s, poor &gt; 4 s.</p>");
        let max = m
            .perf
            .iter()
            .filter_map(|p| p.lcp_ms)
            .fold(4500.0_f64, f64::max);
        let rows: Vec<(String, f64, String, &str)> = m
            .perf
            .iter()
            .filter_map(|p| {
                p.lcp_ms.map(|v| {
                    (
                        p.page.replace("https://", ""),
                        v,
                        format!("{:.1} s", v / 1000.0),
                        if v > 4000.0 {
                            "f-error"
                        } else if v > 2500.0 {
                            "f-warning"
                        } else {
                            "f-ok"
                        },
                    )
                })
            })
            .collect();
        o.push_str(&bars(&rows, max));
        o.push_str("<div class=\"tbl\" style=\"margin-top:12px\"><table><thead><tr><th>Page</th><th class=\"n\">LCP s</th><th class=\"n\">FCP s</th><th class=\"n\">TTFB ms</th><th class=\"n\">TBT ms</th><th class=\"n\">CLS</th><th class=\"n\">Requests</th><th class=\"n\">KB</th></tr></thead><tbody>");
        let f = |v: Option<f64>, d: f64, p: usize| {
            v.map_or(String::new(), |v| format!("{:.*}", p, v / d))
        };
        for p in &m.perf {
            let _ = write!(
                o,
                "<tr><td>{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td><td class=\"n\">{}</td></tr>",
                esc(&p.page),
                f(p.lcp_ms, 1000.0, 2),
                f(p.fcp_ms, 1000.0, 2),
                f(p.ttfb_ms, 1.0, 0),
                f(p.tbt_ms, 1.0, 0),
                f(p.cls, 1.0, 3),
                p.requests.map_or(String::new(), |v| v.to_string()),
                p.transfer_kb.map_or(String::new(), |v| fmt_int(v as usize))
            );
        }
        o.push_str("</tbody></table></div>");
    }

    if !m.inventory.is_empty() {
        o.push_str("<h2>Resource inventory</h2><p><strong>done</strong>: allowed by the policy (or no policy). <strong>pending</strong>: the policy would block it. <strong>unknown-needs-dynamic</strong>: the HTML alone cannot tell.</p>");
        let mut counts = std::collections::BTreeMap::new();
        for r in &m.inventory {
            *counts
                .entry((r.state.as_str(), r.party.as_str()))
                .or_insert(0usize) += 1;
        }
        let _ = write!(
            o,
            "<p>{}</p>",
            counts
                .iter()
                .map(|((s, p), n)| format!("{n} {p}-party {s}"))
                .collect::<Vec<_>>()
                .join(" · ")
        );
        o.push_str("<div class=\"tbl\"><table><thead><tr><th>Host</th><th>Party</th><th>State</th><th>Types</th><th class=\"n\">Pages</th></tr></thead><tbody>");
        for r in m
            .inventory
            .iter()
            .filter(|r| r.state != "done" || r.party == "third")
            .take(60)
        {
            let _ = write!(
                o,
                "<tr><td>{}</td><td>{}</td><td>{}{}</td><td>{}</td><td class=\"n\">{}</td></tr>",
                esc(&r.host),
                esc(&r.party),
                esc(&r.state),
                if r.mode.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", esc(&r.mode))
                },
                esc(&r.kinds),
                r.pages
            );
        }
        o.push_str("</tbody></table></div>");
    }

    if !m.verdicts.is_empty() {
        o.push_str("<h2>Link verification</h2>");
        let tot: usize = m.verdicts.values().sum();
        let _ = write!(
            o,
            "<p>{} URLs checked.</p>",
            fmt_int(m.urls_checked.max(tot))
        );
        let rows: Vec<(String, f64, String, &str)> = m
            .verdicts
            .iter()
            .map(|(k, v)| {
                (
                    k.clone(),
                    *v as f64,
                    fmt_int(*v),
                    match k.as_str() {
                        "ok" => "f-ok",
                        "broken" | "denied" => "f-error",
                        "uncertain" => "f-warning",
                        _ => "f-info",
                    },
                )
            })
            .collect();
        let max = m.verdicts.values().copied().max().unwrap_or(1) as f64;
        o.push_str(&bars(&rows, max));
    }

    if !m.libraries.is_empty() {
        o.push_str("<h2>Script libraries detected</h2><div class=\"tbl\"><table><thead><tr><th>Library</th><th>Versions (pages)</th></tr></thead><tbody>");
        for (lib, vers) in &m.libraries {
            let v: Vec<String> = vers
                .iter()
                .map(|(v, n)| format!("{} ({})", esc(v), fmt_int(*n)))
                .collect();
            let _ = write!(o, "<tr><td>{}</td><td>{}</td></tr>", esc(lib), v.join(", "));
        }
        o.push_str("</tbody></table></div>");
    }

    o.push_str("<h2>Method and limits</h2><p>Crawl modules (links, static HTML analysis) cover every page in the sitemap; browser modules (performance, dynamic CSP, axe) cover a sample per template, so their counts do not extrapolate to the whole site. Static rules judge the served HTML without styles or scripts. Links that answer with an anti-bot block stay <em>uncertain</em>; a deterministic 10% sample is rechecked in a browser. Performance numbers are lab measurements under a throttled profile.</p>");
    let _ = write!(
        o,
        "<p class=\"small muted\">Priority score = severity weight ({}) × (1 + 4 × share of pages) ÷ effort. P1 ≥ 12, P2 ≥ 4.</p>",
        SEVERITIES
            .iter()
            .map(|s| format!("{} {}", severity_name(*s), severity_weight(*s)))
            .collect::<Vec<_>>()
            .join(", ")
    );
    o.push_str("</main></body></html>");
    o
}
