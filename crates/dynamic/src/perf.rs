//! Lab performance: metrics from the page, rules over metrics, DOM facts and network.

use auditor_browser::{PageCapture, Resource, classify::registrable_domain};
use auditor_model::{
    Finding, Severity,
    dynamic::{LcpElement, PagePerformance, PerfRun, WaterfallEntry, median},
};
use serde_json::{Value, json};
use url::Url;

use crate::common::{finding, grade, page_occurrence};

const MAX_WATERFALL: usize = 150;
const THIRD_PARTY_BYTES: u64 = 200 * 1024;
const THIRD_PARTY_REQUESTS: usize = 15;

fn num(v: &Value) -> Option<f64> {
    v.as_f64().filter(|x| x.is_finite())
}

/// One run's metrics from a performance capture; `None` if the page was not collected.
pub fn run_from_capture(c: &PageCapture) -> Option<PerfRun> {
    let page = c.page.as_ref()?;
    Some(PerfRun {
        ttfb_ms: num(&page["nav"]["ttfb"]),
        fcp_ms: num(&page["fcp"]),
        lcp_ms: num(&page["lcp"]),
        cls: num(&page["cls"]),
        tbt_ms: num(&page["tbt"]),
        load_ms: num(&page["nav"]["load"]).filter(|v| *v > 0.0),
        requests: c.resources.len() as u32,
        transfer_bytes: c.resources.iter().map(|r| r.encoded_bytes).sum(),
    })
}

pub fn waterfall(page: &Value) -> Vec<WaterfallEntry> {
    let mut out: Vec<WaterfallEntry> = page["resources"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|r| {
                    Some(WaterfallEntry {
                        url: r["name"].as_str()?.to_string(),
                        kind: r["type"].as_str().unwrap_or("other").to_string(),
                        start_ms: num(&r["start"])?,
                        duration_ms: num(&r["duration"]).unwrap_or(0.0),
                        transfer_bytes: num(&r["transfer"]).unwrap_or(0.0) as u64,
                        protocol: r["protocol"]
                            .as_str()
                            .filter(|p| !p.is_empty())
                            .map(str::to_string),
                        render_blocking: r["blocking"].as_bool().unwrap_or(false),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    out.sort_by(|a, b| a.start_ms.partial_cmp(&b.start_ms).expect("finite"));
    out.truncate(MAX_WATERFALL);
    out
}

pub fn lcp_element(page: &Value) -> Option<LcpElement> {
    let el = &page["lcpEl"];
    let tag = el["tag"].as_str()?.to_string();
    let url = el["url"]
        .as_str()
        .filter(|u| !u.is_empty())
        .map(str::to_string);
    let preloaded = url.as_deref().is_some_and(|u| {
        page["preloads"]
            .as_array()
            .is_some_and(|list| list.iter().any(|p| p["href"].as_str() == Some(u)))
    });
    Some(LcpElement {
        tag,
        url,
        loading: el["loading"].as_str().map(str::to_string),
        fetchpriority: el["fetchpriority"].as_str().map(str::to_string),
        preloaded,
    })
}

/// Whether two runs agree so well that a third adds nothing: LCP and FCP within 10%.
pub fn stable(runs: &[PerfRun]) -> bool {
    let close = |a: Option<f64>, b: Option<f64>| match (a, b) {
        (Some(a), Some(b)) => (a - b).abs() <= 0.1 * a.max(b),
        _ => false,
    };
    runs.len() == 2
        && close(runs[0].lcp_ms, runs[1].lcp_ms)
        && close(runs[0].fcp_ms, runs[1].fcp_ms)
}

/// Index of the run whose LCP is closest to the median LCP.
pub fn representative(runs: &[PerfRun]) -> usize {
    let lcps: Vec<f64> = runs.iter().filter_map(|r| r.lcp_ms).collect();
    let Some(m) = median(&lcps) else { return 0 };
    runs.iter()
        .enumerate()
        .filter_map(|(i, r)| r.lcp_ms.map(|l| (i, (l - m).abs())))
        .min_by(|a, b| a.1.partial_cmp(&b.1).expect("finite"))
        .map_or(0, |(i, _)| i)
}

fn lab_evidence(perf: &PagePerformance, value: f64, unit: &str) -> Value {
    json!({
        "value": value,
        "unit": unit,
        "profile": perf.profile,
        "runs": perf.runs.len(),
        "data": "lab",
    })
}

/// (rule id, value, warn above, high above, unit, name)
type Metric<'a> = (&'a str, Option<f64>, f64, f64, &'a str, &'a str);

/// Rules over the median metrics.
pub fn metric_findings(url: &str, perf: &PagePerformance) -> Vec<Finding> {
    let m = &perf.median;
    let table: [Metric; 5] = [
        (
            "perf-lcp",
            m.lcp_ms,
            2500.0,
            4000.0,
            "ms",
            "Largest Contentful Paint",
        ),
        (
            "perf-fcp",
            m.fcp_ms,
            1800.0,
            3000.0,
            "ms",
            "First Contentful Paint",
        ),
        (
            "perf-ttfb",
            m.ttfb_ms,
            800.0,
            1800.0,
            "ms",
            "Time to First Byte",
        ),
        (
            "perf-tbt",
            m.tbt_ms,
            200.0,
            600.0,
            "ms",
            "Total Blocking Time",
        ),
        ("perf-cls", m.cls, 0.1, 0.25, "", "Cumulative Layout Shift"),
    ];
    table
        .into_iter()
        .filter_map(|(rule, value, warn, high, unit, name)| {
            let value = value?;
            let severity = grade(value, warn, high)?;
            Some(finding(
                rule,
                severity,
                url,
                format!(
                    "{name} is {value:.2}{unit} (median of {} runs, {} profile, lab data)",
                    perf.runs.len(),
                    perf.profile
                ),
                None,
                vec![page_occurrence(url, "document")],
                lab_evidence(perf, value, if unit.is_empty() { "score" } else { unit }),
            ))
        })
        .collect()
}

/// Rules over what the page itself looks like (read from the representative run).
pub fn dom_findings(url: &str, page: &Value, lcp: Option<&LcpElement>) -> Vec<Finding> {
    let mut out = Vec::new();
    let here = |element: &str| vec![page_occurrence(url, element)];
    if let Some(el) = lcp.filter(|e| e.tag == "img") {
        if el.loading.as_deref() == Some("lazy") {
            out.push(finding(
                "perf-lcp-lazy",
                Severity::High,
                url,
                "The largest contentful paint is an image with loading=\"lazy\"".into(),
                Some("Remove loading=\"lazy\" from the above-the-fold image.".into()),
                here("img"),
                json!({ "lcp": el }),
            ));
        } else if el.fetchpriority.as_deref() != Some("high") && !el.preloaded {
            out.push(finding(
                "perf-lcp-priority",
                Severity::Low,
                url,
                "The LCP image has neither fetchpriority=\"high\" nor a preload".into(),
                Some("Add fetchpriority=\"high\" or <link rel=\"preload\" as=\"image\">.".into()),
                here("img"),
                json!({ "lcp": el }),
            ));
        }
    }
    let blocking: Vec<&str> = page["renderBlockingScripts"]
        .as_array()
        .map(|l| l.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if !blocking.is_empty() {
        out.push(finding(
            "perf-render-blocking",
            if blocking.len() >= 3 {
                Severity::Warning
            } else {
                Severity::Low
            },
            url,
            format!("{} script(s) in <head> block rendering", blocking.len()),
            Some("Add defer or async, or move them to the end of <body>.".into()),
            here("head script"),
            json!({ "scripts": blocking }),
        ));
    }
    let dims = page["imagesWithoutDimensions"]
        .as_array()
        .map_or(0, Vec::len);
    if dims > 0 {
        out.push(finding(
            "perf-image-dimensions",
            if dims > 5 { Severity::Warning } else { Severity::Low },
            url,
            format!("{dims} image(s) without width and height attributes"),
            Some("Set width and height (or aspect-ratio) so space is reserved.".into()),
            here("img"),
            json!({ "count": dims, "examples": page["imagesWithoutDimensions"].as_array().map(|l| l.iter().take(5).collect::<Vec<_>>()) }),
        ));
    }
    let fonts = &page["fonts"];
    if fonts["withoutDisplay"].as_u64().unwrap_or(0) > 0 {
        out.push(finding(
            "perf-font-display",
            Severity::Low,
            url,
            format!(
                "{} of {} @font-face rules have no font-display",
                fonts["withoutDisplay"], fonts["total"]
            ),
            Some("Add font-display: swap (or optional) to each @font-face.".into()),
            here("@font-face"),
            json!({ "fonts": fonts }),
        ));
    }
    out
}

/// Rules over the observed network: third-party weight and HTTP version.
pub fn network_findings(
    url: &str,
    final_url: Option<&Url>,
    resources: &[Resource],
) -> Vec<Finding> {
    let mut out = Vec::new();
    let page_domain = final_url.and_then(registrable_domain);
    let mut groups: std::collections::BTreeMap<String, (u64, usize)> = Default::default();
    let mut first_party_http1 = 0usize;
    for r in resources {
        let Ok(u) = Url::parse(&r.url) else { continue };
        if !matches!(u.scheme(), "http" | "https") {
            continue;
        }
        let domain = registrable_domain(&u).unwrap_or_default();
        if Some(&domain) == page_domain.as_ref() {
            if r.protocol.as_deref() == Some("http/1.1") {
                first_party_http1 += 1;
            }
        } else {
            let e = groups.entry(domain).or_default();
            e.0 += r.encoded_bytes;
            e.1 += 1;
        }
    }
    for (domain, (bytes, requests)) in groups {
        if bytes >= THIRD_PARTY_BYTES || requests >= THIRD_PARTY_REQUESTS {
            out.push(finding(
                "perf-third-party-weight",
                Severity::Warning,
                url,
                format!(
                    "{domain} transfers {} KB in {requests} requests",
                    bytes / 1024
                ),
                None,
                vec![page_occurrence(url, "network")],
                json!({ "third_party": domain, "bytes": bytes, "requests": requests }),
            ));
        }
    }
    let main_http1 = resources
        .iter()
        .find(|r| r.kind == "Document" && Some(r.url.as_str()) == final_url.map(Url::as_str))
        .is_some_and(|r| r.protocol.as_deref() == Some("http/1.1"));
    if main_http1 || first_party_http1 >= 5 {
        out.push(finding(
            "perf-http1",
            Severity::Low,
            url,
            format!(
                "{}{first_party_http1} own resource(s) served over HTTP/1.1",
                if main_http1 { "The document and " } else { "" }
            ),
            Some("Serve the site over HTTP/2 or HTTP/3.".into()),
            vec![page_occurrence(url, "network")],
            json!({ "main_document_http1": main_http1, "first_party_http1": first_party_http1 }),
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_agreeing_runs_are_stable() {
        let run = |lcp: f64, fcp: f64| PerfRun {
            lcp_ms: Some(lcp),
            fcp_ms: Some(fcp),
            ..Default::default()
        };
        assert!(stable(&[run(2000.0, 1000.0), run(2150.0, 1050.0)]));
        assert!(!stable(&[run(2000.0, 1000.0), run(2600.0, 1000.0)]));
        assert!(!stable(&[run(2000.0, 1000.0)]));
        assert!(!stable(&[PerfRun::default(), PerfRun::default()]));
    }

    fn perf(median: PerfRun) -> PagePerformance {
        PagePerformance {
            profile: "mobile".into(),
            data: "lab".into(),
            runs: vec![median.clone(); 3],
            median,
            waterfall: vec![],
            lcp_element: None,
        }
    }

    fn rules(f: &[Finding]) -> Vec<(&str, Severity)> {
        f.iter().map(|f| (f.rule_id.as_str(), f.severity)).collect()
    }

    #[test]
    fn metric_thresholds_grade_by_severity() {
        let p = perf(PerfRun {
            lcp_ms: Some(3000.0),
            fcp_ms: Some(1000.0),
            ttfb_ms: Some(2000.0),
            tbt_ms: Some(700.0),
            cls: Some(0.1),
            ..Default::default()
        });
        let f = metric_findings("https://a.example/", &p);
        assert_eq!(
            rules(&f),
            vec![
                ("perf-lcp", Severity::Warning),
                ("perf-ttfb", Severity::High),
                ("perf-tbt", Severity::High),
            ]
        );
        assert_eq!(f[0].evidence["data"], "lab");
        assert_eq!(f[0].evidence["profile"], "mobile");
        assert!(metric_findings("u", &perf(PerfRun::default())).is_empty());
    }

    #[test]
    fn run_metrics_come_from_the_page() {
        let c = PageCapture {
            page: Some(
                json!({"nav":{"ttfb":120.5,"load":900.0},"fcp":400.0,"lcp":800.0,"cls":0.02,"tbt":null}),
            ),
            resources: vec![
                Resource {
                    encoded_bytes: 1000,
                    ..Default::default()
                },
                Resource {
                    encoded_bytes: 500,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let r = run_from_capture(&c).unwrap();
        assert_eq!(
            (r.ttfb_ms, r.fcp_ms, r.lcp_ms, r.cls, r.tbt_ms),
            (Some(120.5), Some(400.0), Some(800.0), Some(0.02), None)
        );
        assert_eq!((r.requests, r.transfer_bytes), (2, 1500));
        assert!(run_from_capture(&PageCapture::default()).is_none());
    }

    #[test]
    fn representative_run_is_closest_to_the_median_lcp() {
        let run = |l: f64| PerfRun {
            lcp_ms: Some(l),
            ..Default::default()
        };
        assert_eq!(representative(&[run(5000.0), run(2000.0), run(2600.0)]), 2);
        assert_eq!(representative(&[]), 0);
    }

    #[test]
    fn dom_rules() {
        let page = json!({
            "renderBlockingScripts": ["a.js", "b.js", "c.js"],
            "imagesWithoutDimensions": [{"src":"x"},{"src":"y"}],
            "fonts": {"total": 4, "withoutDisplay": 2, "skippedSheets": 1},
            "preloads": [],
        });
        let lazy = LcpElement {
            tag: "img".into(),
            url: Some("https://a/x.png".into()),
            loading: Some("lazy".into()),
            fetchpriority: None,
            preloaded: false,
        };
        let f = dom_findings("https://a/", &page, Some(&lazy));
        assert_eq!(
            rules(&f),
            vec![
                ("perf-lcp-lazy", Severity::High),
                ("perf-render-blocking", Severity::Warning),
                ("perf-image-dimensions", Severity::Low),
                ("perf-font-display", Severity::Low),
            ]
        );
        let plain = LcpElement {
            tag: "img".into(),
            url: None,
            loading: None,
            fetchpriority: None,
            preloaded: false,
        };
        assert_eq!(
            rules(&dom_findings("u", &json!({}), Some(&plain))),
            vec![("perf-lcp-priority", Severity::Low)]
        );
        let prioritized = LcpElement {
            fetchpriority: Some("high".into()),
            ..plain.clone()
        };
        assert!(dom_findings("u", &json!({}), Some(&prioritized)).is_empty());
        let text = LcpElement {
            tag: "h1".into(),
            ..plain
        };
        assert!(dom_findings("u", &json!({}), Some(&text)).is_empty());
    }

    #[test]
    fn lcp_element_knows_when_it_is_preloaded() {
        let page = json!({"lcpEl": {"tag":"img","url":"https://a/x.png","loading":null,"fetchpriority":null},
                          "preloads": [{"href":"https://a/x.png","as":"image"}]});
        assert!(lcp_element(&page).unwrap().preloaded);
        assert!(lcp_element(&json!({"lcpEl": {"tag": null}})).is_none());
    }

    #[test]
    fn network_rules_group_third_parties_and_flag_http1() {
        let res = |url: &str, kind: &str, bytes: u64, proto: &str| Resource {
            url: url.into(),
            kind: kind.into(),
            encoded_bytes: bytes,
            protocol: Some(proto.into()),
            ..Default::default()
        };
        let mut resources = vec![res("https://www.a.example/", "Document", 10, "http/1.1")];
        resources.push(res(
            "https://tracker.example/t.js",
            "Script",
            150 * 1024,
            "h2",
        ));
        resources.push(res(
            "https://cdn.tracker.example/u.js",
            "Script",
            100 * 1024,
            "h2",
        ));
        resources.push(res("https://small.example/s.js", "Script", 1024, "h2"));
        let f = network_findings(
            "https://www.a.example/",
            Url::parse("https://www.a.example/").ok().as_ref(),
            &resources,
        );
        assert_eq!(
            rules(&f),
            vec![
                ("perf-third-party-weight", Severity::Warning),
                ("perf-http1", Severity::Low)
            ]
        );
        assert_eq!(f[0].evidence["third_party"], "tracker.example");
        assert_eq!(f[0].evidence["requests"], 2);
    }

    #[test]
    fn waterfall_is_sorted_and_tolerant() {
        let page = json!({"resources": [
            {"name":"b","type":"script","start":20.0,"duration":5.0,"transfer":10,"protocol":"h2","blocking":true},
            {"name":"a","type":"css","start":1.0,"duration":2.0,"transfer":0,"protocol":"","blocking":false},
            {"type":"img","start":3.0},
        ]});
        let w = waterfall(&page);
        assert_eq!(
            w.iter().map(|e| e.url.as_str()).collect::<Vec<_>>(),
            vec!["a", "b"]
        );
        assert!(w[1].render_blocking);
        assert_eq!(w[0].protocol, None);
    }
}
