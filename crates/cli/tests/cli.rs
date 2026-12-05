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
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let site = base.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let site = site.clone();
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..n]).into_owned();
                let mut parts = request.lines().next().unwrap_or("").split_whitespace();
                let method = parts.next().unwrap_or("");
                let path = parts.next().unwrap_or("");
                let (status, ctype, body) = match path {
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
                    "/clean" => (200, "text/html", "<a href=\"/ok\">ok</a>".to_string()),
                    "/ok" | "/draft/x" => (200, "text/html", "ok".to_string()),
                    _ => (404, "text/plain", String::new()),
                };
                let head = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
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
    serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&out.stdout)))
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
