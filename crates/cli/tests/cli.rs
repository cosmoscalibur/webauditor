use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::Path,
    process::{Command, Output},
    thread,
};

/// Minimal HTTP/1.1 server: enough for the CLI to audit a tiny site.
fn serve() -> String {
    serve_with("")
}

/// `other` is the base URL used by the `/links-out` page.
fn serve_with(other: &str) -> String {
    let other = other.to_string();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let site = base.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let site = site.clone();
            let other = other.clone();
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let mut parts = request.lines().next().unwrap_or("").split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let (status, ctype, body) = match path.split('?').next().unwrap_or("") {
                    "/sitemap.xml" => (
                        200,
                        "application/xml",
                        format!(
                            "<urlset><url><loc>{site}/page</loc></url>\n<url><loc>{site}/draft/x</loc></url></urlset>"
                        ),
                    ),
                    "/page" => (
                        200,
                        "text/html",
                        "<a href=\"/ok\">ok</a><a href=\"/missing\">missing</a>".to_string(),
                    ),
                    "/static-page" => (
                        200,
                        "text/html",
                        "<!doctype html><html><head><title>t</title><script src=\"https://cdn.example/a.js\"></script></head>\n<body><main><img src=\"/a.png\"><a href=\"/ok\">Leer más</a></main></body></html>".to_string(),
                    ),
                    "/js-page" if request.to_ascii_lowercase().contains("if-none-match: \"v1\"") => {
                        (304, "text/html", String::new())
                    }
                    "/js-page" => (
                        200,
                        "text/html",
                        "<script src=\"/js/jquery-3.5.1.min.js\"></script><script src=\"https://cdn.example/jquery/3.6.0/jquery.min.js\"></script><script src=\"/a.js\"></script><script src=\"/a.js\"></script>".to_string(),
                    ),
                    "/clean" => (200, "text/html", "<a href=\"/ok\">ok</a>".to_string()),
                    "/blocked" => (403, "text/plain", String::new()),
                    // Answers only to what a browser sends for a navigation.
                    "/browser-only" => {
                        if request
                            .to_ascii_lowercase()
                            .contains("sec-fetch-dest: document")
                        {
                            (200, "text/html", "ok".to_string())
                        } else {
                            (403, "text/plain", String::new())
                        }
                    }
                    "/links-browser" => (
                        200,
                        "text/html",
                        format!(
                            "<a href=\"{other}/browser-only?a=1\">a</a><a href=\"{other}/browser-only?a=2\">b</a>"
                        ),
                    ),
                    "/links-out" => (
                        200,
                        "text/html",
                        format!(
                            "<a href=\"{other}/blocked\">b</a><a href=\"{other}/browser-only\">c</a>"
                        ),
                    ),
                    "/ok" | "/draft/x" => (200, "text/html", "ok".to_string()),
                    _ => (404, "text/plain", String::new()),
                };
                let extra = if path.starts_with("/static-page") {
                    "Content-Security-Policy: script-src 'self'\r\n"
                } else if path.starts_with("/js-page") {
                    "ETag: \"v1\"\r\n"
                } else {
                    ""
                };
                let head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                if method != "HEAD" {
                    let _ = stream.write_all(body.as_bytes());
                }
            });
        }
    });
    base
}

fn auditor(args: &[&str], dir: Option<&Path>) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_auditor"));
    cmd.args(args);
    for var in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    ] {
        cmd.env_remove(var);
    }
    if let Some(dir) = dir {
        cmd.current_dir(dir);
    }
    cmd.output().unwrap()
}

fn json(out: &Output) -> serde_json::Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}: {} (stderr: {})",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn rules(report: &serde_json::Value) -> Vec<String> {
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["rule_id"].as_str().unwrap().to_string())
        .collect()
}

#[test]
fn reports_broken_and_denied_and_exits_1() {
    let base = serve();
    let out = auditor(
        &[
            "links",
            "--scope",
            &base,
            "--sitemap",
            &format!("{base}/sitemap.xml"),
            "--deny",
            "/draft/**",
            "--ignore-robots",
        ],
        None,
    );
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = json(&out);
    assert_eq!(report["schema_version"], 1);
    let found = rules(&report);
    assert!(found.contains(&"broken-link".to_string()), "{found:?}");
    assert!(found.contains(&"denied-reference".to_string()), "{found:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("audited 1 pages"), "{stderr}");
}

#[test]
fn clean_site_exits_0_and_fail_on_is_honored() {
    let base = serve();
    let out = auditor(
        &[
            "links",
            "--scope",
            &base,
            "--url",
            &format!("{base}/clean"),
            "--ignore-robots",
        ],
        None,
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let out = auditor(
        &[
            "links",
            "--scope",
            &base,
            "--url",
            &format!("{base}/page"),
            "--ignore-robots",
            "--fail-on",
            "high",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn missing_robots_txt_is_skipped_not_broken() {
    let base = serve();
    let out = auditor(
        &["links", "--scope", &base, "--url", &format!("{base}/clean")],
        None,
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = json(&out);
    let robots = report["links"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["url"].as_str().unwrap().ends_with("/robots.txt"))
        .unwrap();
    assert_eq!(robots["verdict"], "skipped");
    assert_eq!(report["summary"]["verdicts"].get("broken"), None);
}

#[test]
fn output_file_and_config_file() {
    let base = serve();
    let dir = std::env::temp_dir().join(format!("auditor-cli-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("auditor.toml"),
        format!(
            "[scope]\norigins = [\"{base}\"]\n[seeds]\nsitemaps = [\"{base}/sitemap.xml\"]\n[run]\nignore_robots = true\n[severity]\nbroken-link = \"low\"\n[[lists.deny]]\npath = \"/draft/**\"\nreason = \"drafts\"\n"
        ),
    )
    .unwrap();
    let out = auditor(
        &["links", "--output", "report.json", "--fail-on", "error"],
        Some(&dir),
    );
    // broken-link downgraded to low, denied-reference stays error.
    assert_eq!(
        out.status.code(),
        Some(1),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.stdout.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("report.json")).unwrap()).unwrap();
    let broken = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["rule_id"] == "broken-link")
        .unwrap();
    assert_eq!(broken["severity"], "low");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn scope_and_seeds_are_required() {
    let out = auditor(&["links", "--url", "http://127.0.0.1:1/"], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("scope is explicit"));
    let out = auditor(&["links", "--scope", "http://127.0.0.1:1"], None);
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("nothing to audit"));
}

#[test]
fn lists_check_flags_entries_in_both_lists() {
    let out = auditor(
        &[
            "lists",
            "check",
            "--allow",
            "a.example",
            "--deny",
            "b.example",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(0));
    let out = auditor(
        &[
            "lists",
            "check",
            "--allow",
            "a.example",
            "--deny",
            "a.example",
        ],
        None,
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stdout).contains("host=a.example"));
    let out = auditor(&["lists", "check", "--deny", "regex:("], None);
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn explain_describes_rules() {
    let out = auditor(&["explain", "uncertain-link"], None);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("allow list"));
    assert_eq!(auditor(&["explain"], None).status.code(), Some(0));
    assert_eq!(auditor(&["explain", "nope"], None).status.code(), Some(2));
}

#[test]
fn browser_recheck_is_skipped_with_a_reason_when_the_browser_path_is_wrong() {
    let external = serve();
    let base = serve_with(&external.replace("127.0.0.1", "localhost"));
    let out = auditor(
        &[
            "links",
            "--scope",
            &base,
            "--url",
            &format!("{base}/links-out"),
            "--ignore-robots",
            "--browser-path",
            "/nonexistent/chrome",
        ],
        None,
    );
    let report = json(&out);
    let recheck = &report["browser_recheck"];
    assert_eq!(recheck["status"], "skipped");
    assert!(
        recheck["reason"].as_str().unwrap().contains("not a file"),
        "{recheck}"
    );
    assert_eq!(recheck["uncertain_external"], 2);
    assert!(rules(&report).contains(&"uncertain-link".to_string()));
}

#[test]
fn browser_recheck_resolves_links_only_a_browser_can_fetch() {
    if auditor_browser::detect::find(None).is_err() {
        eprintln!("skipped: no browser installed");
        return;
    }
    let external = serve();
    let base = serve_with(&external.replace("127.0.0.1", "localhost"));
    let out = auditor(
        &[
            "links",
            "--scope",
            &base,
            "--url",
            &format!("{base}/links-browser"),
            "--ignore-robots",
        ],
        None,
    );
    let report = json(&out);
    let recheck = &report["browser_recheck"];
    // Both links answer 403 to the plain client; ceil(10%) of 2 = 1 is rechecked.
    assert_eq!(recheck["status"], "done", "{recheck}");
    assert_eq!(recheck["uncertain_external"], 2);
    assert_eq!(recheck["sample_size"], 1);
    assert_eq!(recheck["resolved_ok"], 1);
    let confirmed = report["links"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|l| l["reason"] == "confirmed-by-browser" && l["verdict"] == "ok")
        .count();
    assert_eq!(confirmed, 1);
    // One finding is left: the link that was not in the sample.
    let uncertain = rules(&report)
        .iter()
        .filter(|r| *r == "uncertain-link")
        .count();
    assert_eq!(uncertain, 1);
}

#[test]
fn dynamic_audits_a_page_in_the_browser() {
    if auditor_browser::detect::find(None).is_err() {
        eprintln!("skipped: no browser installed");
        return;
    }
    let base = serve();
    let out = auditor(
        &[
            "dynamic",
            "--url",
            &format!("{base}/clean"),
            "--sample",
            "1",
            "--only",
            "a11y,csp",
            "--profile",
            "desktop",
            "--fail-on",
            "high",
        ],
        None,
    );
    let report = json(&out);
    assert_eq!(report["modules"], serde_json::json!(["csp", "a11y"]));
    assert_eq!(
        report["summary"]["pages_captured"],
        1,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let found = rules(&report);
    assert!(
        found.contains(&"a11y-html-has-lang".to_string()),
        "{found:?}"
    );
    assert!(found.contains(&"csp-absent".to_string()), "{found:?}");
    // `html-has-lang` is serious (high), so the threshold is reached.
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn explain_documents_every_axe_rule_with_one_entry() {
    let out = auditor(&["explain", "a11y-image-alt"], None);
    assert_eq!(out.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&out.stdout).contains("axe-core"));
}

#[test]
fn static_reports_a11y_and_the_csp_inventory_without_checking_links() {
    let base = serve();
    let page = format!("{base}/static-page");
    let out = auditor(&["static", "--scope", &base, "--url", &page], None);
    let report = json(&out);
    let ids = rules(&report);
    for id in [
        "a11y-static-lang",
        "a11y-static-img-alt",
        "a11y-static-link-generic",
        "csp-static-blocked",
    ] {
        assert!(ids.iter().any(|r| r == id), "missing {id}: {ids:?}");
    }
    // Links are not verified in this mode.
    assert!(!ids.iter().any(|r| r == "broken-link"));
    let entries = report["modules"]["inventory"]["entries"]
        .as_array()
        .unwrap();
    let cdn = entries.iter().find(|e| e["host"] == "cdn.example").unwrap();
    assert_eq!(cdn["state"], "pending");
    assert_eq!(cdn["mode"], "enforce");
    assert_eq!(cdn["evidence"][0]["line"], 1);
    // High-severity findings exist, the default threshold is error: img-alt is an error.
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn static_modules_can_be_selected_and_a_candidate_policy_is_report_only() {
    let base = serve();
    let page = format!("{base}/ok");
    let dir = std::env::temp_dir().join(format!("auditor-static-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let csp = dir.join("csp.txt");
    fs::write(&csp, "# candidate\nimg-src 'none'\n").unwrap();
    let page2 = format!("{base}/static-page");
    let out = auditor(
        &[
            "static",
            "--scope",
            &base,
            "--url",
            &page,
            "--url",
            &page2,
            "--only",
            "inventory",
            "--csp-file",
            csp.to_str().unwrap(),
            "--fail-on",
            "high",
        ],
        None,
    );
    let report = json(&out);
    let ids = rules(&report);
    assert!(!ids.iter().any(|r| r.starts_with("a11y-")));
    let entries = report["modules"]["inventory"]["entries"]
        .as_array()
        .unwrap();
    let own = entries.iter().find(|e| e["host"] == "127.0.0.1").unwrap();
    assert_eq!(own["state"], "pending");
    assert_eq!(own["mode"], "report-only");
    // Candidate-only findings are low: below the high threshold.
    let low = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| f["rule_id"] == "csp-static-blocked")
        .all(|f| f["severity"] == "low" || f["evidence"]["disposition"] == "enforce");
    assert!(low);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn static_reports_repeated_scripts() {
    let base = serve();
    let page = format!("{base}/js-page");
    let out = auditor(
        &[
            "static",
            "--scope",
            &base,
            "--url",
            &page,
            "--only",
            "scripts",
            "--fail-on",
            "high",
        ],
        None,
    );
    let ids = rules(&json(&out));
    assert!(ids.iter().any(|r| r == "js-duplicate-library"), "{ids:?}");
    assert!(ids.iter().any(|r| r == "js-duplicate-url"), "{ids:?}");
    assert_eq!(out.status.code(), Some(1));
}

#[test]
fn report_groups_findings_and_renders_every_format() {
    let base = serve();
    let page = format!("{base}/static-page");
    let dir = std::env::temp_dir().join(format!("auditor-report-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let input = dir.join("static.json");
    let out = auditor(
        &[
            "static",
            "--scope",
            &base,
            "--url",
            &page,
            "-o",
            input.to_str().unwrap(),
        ],
        None,
    );
    assert!(out.status.code().is_some());
    let html = auditor(
        &[
            "report",
            "-i",
            input.to_str().unwrap(),
            "--title",
            "Fixture",
        ],
        None,
    );
    let html = String::from_utf8_lossy(&html.stdout);
    assert!(
        html.starts_with("<!doctype html>")
            && html.contains("Fixture")
            && html.contains("Start here")
    );
    let md = auditor(
        &["report", "-i", input.to_str().unwrap(), "--format", "md"],
        None,
    );
    assert!(String::from_utf8_lossy(&md.stdout).contains("## Start here"));
    let model = json(&auditor(
        &["report", "-i", input.to_str().unwrap(), "--format", "json"],
        None,
    ));
    assert!(!model["groups"].as_array().unwrap().is_empty());
    // Against itself as baseline nothing is new and nothing is resolved.
    let diff = json(&auditor(
        &[
            "report",
            "-i",
            input.to_str().unwrap(),
            "--baseline",
            input.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
    ));
    assert_eq!(diff["resolved"].as_array().unwrap().len(), 0);
    assert!(
        diff["groups"]
            .as_array()
            .unwrap()
            .iter()
            .all(|g| g["change"] == "persistent")
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_page_cache_revalidates_instead_of_downloading_again() {
    let base = serve();
    let page = format!("{base}/js-page");
    let dir = std::env::temp_dir().join(format!("auditor-pagecache-{}", std::process::id()));
    let run = || {
        json(&auditor(
            &[
                "static",
                "--scope",
                &base,
                "--url",
                &page,
                "--only",
                "scripts",
                "--cache",
                dir.to_str().unwrap(),
                "--fail-on",
                "error",
            ],
            None,
        ))
    };
    let first = run();
    assert_eq!(first["modules"]["cache"]["fetched"], 1);
    let second = run();
    assert_eq!(second["modules"]["cache"]["revalidated_304"], 1);
    assert_eq!(second["modules"]["cache"]["fetched"], 0);
    // The analysis of the cached copy is identical.
    assert_eq!(rules(&first), rules(&second));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn include_limits_static_to_the_requested_pages_and_reports_unmatched_patterns() {
    let base = serve();
    let sitemap = format!("{base}/sitemap.xml");
    let out = auditor(
        &[
            "static",
            "--scope",
            &base,
            "--sitemap",
            &sitemap,
            "--only",
            "html",
            "--include",
            "/page",
            "--include",
            "/nothing/**",
            "--fail-on",
            "error",
        ],
        None,
    );
    let report = json(&out);
    let pages: Vec<String> = report["modules"]["pages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap().to_string())
        .collect();
    assert_eq!(pages, vec![format!("{base}/page")]);
    assert_eq!(report["modules"]["selection"]["targeted"], true);
    assert_eq!(
        report["modules"]["selection"]["unmatched_include"][0],
        "path=/nothing/**"
    );
    assert!(rules(&report).iter().any(|r| r == "include-unmatched"));

    // Without include the whole sitemap is analyzed.
    let all = json(&auditor(
        &[
            "static",
            "--scope",
            &base,
            "--sitemap",
            &sitemap,
            "--only",
            "html",
        ],
        None,
    ));
    assert_eq!(all["modules"]["pages"].as_array().unwrap().len(), 2);

    // A path that no sitemap lists is audited when it is named exactly.
    let named = json(&auditor(
        &[
            "static",
            "--scope",
            &base,
            "--include",
            "/static-page",
            "--only",
            "html",
        ],
        None,
    ));
    assert_eq!(named["modules"]["pages"][0], format!("{base}/static-page"));
}

#[test]
fn every_run_leaves_one_stable_history_file() {
    let base = serve();
    let page = format!("{base}/static-page");
    let dir = std::env::temp_dir().join(format!("auditor-hist-cli-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let out = auditor(
        &[
            "static",
            "--scope",
            &base,
            "--url",
            &page,
            "--history",
            dir.to_str().unwrap(),
        ],
        None,
    );
    assert!(out.status.code().is_some());
    let files: Vec<_> = fs::read_dir(dir.join("runs/static"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(files.len(), 1);
    let name = files[0].file_name().unwrap().to_str().unwrap().to_string();
    assert!(name.ends_with("Z-static.json"), "{name}");
    let run: serde_json::Value = serde_json::from_slice(&fs::read(&files[0]).unwrap()).unwrap();
    assert_eq!(run["schema"], "auditor-history/1");
    assert_eq!(run["kind"], "static");
    assert_eq!(run["parameters"]["command"], "static");
    assert_eq!(run["pages"][0]["url"], page);
    assert_eq!(run["pages"][0]["category"], "crawl");
    // The page has an image without alt text (an error): it is recorded as a failure.
    let failures = run["pages"][0]["failures"].as_array().unwrap();
    assert!(
        failures
            .iter()
            .any(|f| f["rule_id"] == "a11y-static-img-alt"),
        "{failures:?}"
    );
    assert!(run["summary"]["pages_failing"].as_u64().unwrap() >= 1);
    let _ = fs::remove_dir_all(&dir);
}
