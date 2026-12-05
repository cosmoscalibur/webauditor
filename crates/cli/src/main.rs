//! `auditor`: command-line web auditor.

mod config;

use std::{fs, path::PathBuf, process::ExitCode, sync::Arc};

use auditor_browser::{ChromiumOptions, ChromiumRechecker, detect};
use auditor_model::{Report, Severity, rules};
use auditor_net::{
    audit::{AuditConfig, run},
    client::load_pem_certs,
    recheck::{Rechecker, Unavailable},
};
use auditor_policy::{Policy, Scope, normalize};
use clap::{Args, Parser, Subcommand};
use config::{Loaded, build_include, build_lists, load, parse_http_url};

#[derive(Parser)]
#[command(name = "auditor", version, about = "Local-first web auditor")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Verify links and sitemap entries of a site.
    Links(LinksArgs),
    /// Audit pages in a browser: lab performance, CSP and accessibility.
    Dynamic(DynamicArgs),
    /// Audit the served HTML without a browser: static accessibility rules and the static CSP inventory.
    Static(StaticArgs),
    /// Build a standard report (HTML, Markdown or JSON) from audit reports.
    Report(ReportArgs),
    /// Allow/deny list tooling.
    Lists {
        #[command(subcommand)]
        command: ListsCommand,
    },
    /// Describe a rule.
    Explain {
        /// Rule id, e.g. `broken-link`. Omit to list all rules.
        rule_id: Option<String>,
    },
}

#[derive(Subcommand)]
enum ListsCommand {
    /// Validate the allow/deny lists (syntax, entries present in both lists).
    Check(ListsArgs),
}

#[derive(Args)]
struct ListsArgs {
    /// Config file (default: ./auditor.toml when present).
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Allow entry: host, URL glob, /path glob or regex:<re>. Repeatable.
    #[arg(long)]
    allow: Vec<String>,
    /// Deny entry, same syntax as --allow. Repeatable.
    #[arg(long)]
    deny: Vec<String>,
}

/// Which pages to cover and where to keep the record of the run.
#[derive(Args, Clone, Default)]
struct SelectArgs {
    /// Pages to audit, always: `/path/**`, `https://host/page`, `regex:<re>` or a host.
    /// Same syntax as `--allow`. With sitemaps they are matched against the pages listed
    /// there; with `static` and `links` only these pages (and `--url`) are then analyzed.
    /// Repeatable.
    #[arg(long)]
    include: Vec<String>,
    /// File with one include pattern per line (`#` comments).
    #[arg(long)]
    include_file: Option<PathBuf>,
    /// Directory where each run leaves one JSON file; `dynamic` reads it to retest earlier failures.
    #[arg(long)]
    history: Option<PathBuf>,
}

#[derive(Args)]
struct LinksArgs {
    #[command(flatten)]
    select: SelectArgs,
    #[command(flatten)]
    lists: ListsArgs,
    /// Origin of the audited site, e.g. https://example.org. Repeatable. Required.
    #[arg(long)]
    scope: Vec<String>,
    /// Sitemap URL (urlset or sitemapindex). Repeatable.
    #[arg(long)]
    sitemap: Vec<String>,
    /// Page URL to analyze. Repeatable.
    #[arg(long)]
    url: Vec<String>,
    /// Do not request URLs outside the scope.
    #[arg(long)]
    no_external: bool,
    /// Do not honor robots.txt of the scope.
    #[arg(long)]
    ignore_robots: bool,
    /// Maximum number of HTTP requests.
    #[arg(long)]
    budget: Option<u64>,
    /// PEM file with an extra trusted CA certificate.
    #[arg(long)]
    cacert: Option<PathBuf>,
    /// Directory that keeps fetched pages between runs; unchanged pages are not downloaded again.
    #[arg(long)]
    cache: Option<PathBuf>,
    /// Chromium, Chrome or Edge used to recheck `uncertain` links
    /// (default: AUDITOR_BROWSER, then PATH, then standard install locations).
    #[arg(long)]
    browser_path: Option<PathBuf>,
    /// Extra browser command-line flag. Repeatable.
    #[arg(long)]
    browser_flag: Vec<String>,
    /// Exit with status 1 when a finding has at least this severity.
    #[arg(long, default_value = "error")]
    fail_on: Severity,
    /// Write the JSON report to this file instead of stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum ReportFormat {
    Html,
    Md,
    Json,
}

#[derive(Args)]
struct ReportArgs {
    /// JSON report from `links`, `static` or `dynamic`. Repeatable: the reports are merged.
    #[arg(short, long, required = true)]
    input: Vec<PathBuf>,
    /// Reports of the previous run, to mark causes as new, persistent or resolved. Repeatable.
    #[arg(long)]
    baseline: Vec<PathBuf>,
    /// Title of the report.
    #[arg(long, default_value = "Web audit")]
    title: String,
    #[arg(long, value_enum, default_value = "html")]
    format: ReportFormat,
    /// Write the report to this file instead of stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
}

fn read_inputs(paths: &[PathBuf]) -> Result<Vec<auditor_report::Input>, String> {
    paths
        .iter()
        .map(|p| {
            let text =
                fs::read_to_string(p).map_err(|e| format!("cannot read {}: {e}", p.display()))?;
            let value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", p.display()))?;
            Ok(auditor_report::Input {
                name: p.display().to_string(),
                value,
            })
        })
        .collect()
}

fn report(args: ReportArgs) -> Result<ExitCode, String> {
    let inputs = read_inputs(&args.input)?;
    let baseline = if args.baseline.is_empty() {
        None
    } else {
        Some(read_inputs(&args.baseline)?)
    };
    let model = auditor_report::build(
        &args.title,
        &auditor_report::today(),
        &inputs,
        baseline.as_deref(),
    );
    let out = match args.format {
        ReportFormat::Html => auditor_report::html::render(&model),
        ReportFormat::Md => auditor_report::markdown::render(&model),
        ReportFormat::Json => {
            serde_json::to_string_pretty(&model).map_err(|e| e.to_string())? + "\n"
        }
    };
    match &args.output {
        Some(path) => {
            fs::write(path, out).map_err(|e| format!("cannot write {}: {e}", path.display()))?
        }
        None => print!("{out}"),
    }
    eprintln!(
        "{} root causes from {} finding(s)",
        model.groups.len(),
        model.groups.iter().map(|g| g.findings).sum::<usize>()
    );
    Ok(ExitCode::SUCCESS)
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum StaticModule {
    A11y,
    Inventory,
    Scripts,
    Html,
    Anchors,
}

#[derive(Args)]
struct StaticArgs {
    #[command(flatten)]
    select: SelectArgs,
    /// Config file (default: ./auditor.toml when present).
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Origin of the audited site, e.g. https://example.org. Repeatable. Required.
    #[arg(long)]
    scope: Vec<String>,
    /// Sitemap URL (urlset or sitemapindex). Repeatable.
    #[arg(long)]
    sitemap: Vec<String>,
    /// Page URL to analyze. Repeatable.
    #[arg(long)]
    url: Vec<String>,
    /// Do not honor robots.txt of the scope.
    #[arg(long)]
    ignore_robots: bool,
    /// Modules to run.
    #[arg(long, value_delimiter = ',', default_values = ["a11y", "inventory", "scripts", "html", "anchors"])]
    only: Vec<StaticModule>,
    /// Candidate CSP evaluated as report-only against every page.
    #[arg(long)]
    csp_file: Option<PathBuf>,
    /// JSON file with extra rules for scripts that need a feature on the page:
    /// `[{"id": "chat", "url": "chat.example/w.js", "markers": ["data-chat"]}]`.
    #[arg(long)]
    script_rules: Option<PathBuf>,
    /// PEM file with an extra trusted CA certificate.
    #[arg(long)]
    cacert: Option<PathBuf>,
    /// Directory that keeps fetched pages between runs; unchanged pages are not downloaded again.
    #[arg(long)]
    cache: Option<PathBuf>,
    /// Exit with status 1 when a finding has at least this severity.
    #[arg(long, default_value = "error")]
    fail_on: Severity,
    /// Write the JSON report to this file instead of stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
}

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum Module {
    Perf,
    Csp,
    A11y,
    Health,
    Interact,
}

#[derive(Clone, Copy, clap::ValueEnum)]
enum ProfileArg {
    Mobile,
    Desktop,
}

#[derive(Args)]
struct DynamicArgs {
    #[command(flatten)]
    select: SelectArgs,
    /// Config file (default: ./auditor.toml when present).
    #[arg(short, long)]
    config: Option<PathBuf>,
    /// Page URL to audit; always included. Repeatable.
    #[arg(long)]
    url: Vec<String>,
    /// Sitemap URL to draw pages from. Repeatable.
    #[arg(long)]
    sitemap: Vec<String>,
    /// `auto` (three pages per template), `all`, a number of pages, or `none` (only the
    /// mandatory pages). Default: `auto`, or `none` when `--include` is given.
    /// Mandatory pages (`--url`, `--include`) are always audited and count toward it; earlier
    /// failures take up to half of the rest, and random pages fill the remainder.
    #[arg(long)]
    sample: Option<auditor_dynamic::sampling::SampleMode>,
    /// Seed of the random part of the sample (default: a new one, recorded in the report).
    #[arg(long)]
    seed: Option<u64>,
    /// Most controls clicked per page by the `interact` module.
    #[arg(long)]
    interact_max: Option<usize>,
    /// Do not click controls whose text, id, classes or link contain this (or `regex:<re>`).
    /// Repeatable.
    #[arg(long)]
    interact_exclude: Vec<String>,
    /// Modules to run.
    #[arg(long, value_delimiter = ',', default_values = ["perf", "csp", "a11y", "health", "interact"])]
    only: Vec<Module>,
    /// Network and CPU profile of the performance runs.
    #[arg(long, value_enum, default_value = "mobile")]
    profile: ProfileArg,
    /// Performance runs per page (the report carries the median).
    #[arg(long, default_value_t = 3)]
    runs: usize,
    /// Candidate CSP evaluated as report-only on every page.
    #[arg(long)]
    csp_file: Option<PathBuf>,
    /// PEM file with an extra trusted CA certificate (for the sitemap and template probes).
    #[arg(long)]
    cacert: Option<PathBuf>,
    /// Chromium, Chrome or Edge to use.
    #[arg(long)]
    browser_path: Option<PathBuf>,
    /// Extra browser command-line flag. Repeatable.
    #[arg(long)]
    browser_flag: Vec<String>,
    /// Exit with status 1 when a finding has at least this severity.
    #[arg(long, default_value = "error")]
    fail_on: Severity,
    /// Write the JSON report to this file instead of stdout.
    #[arg(short, long)]
    output: Option<PathBuf>,
}

fn main() -> ExitCode {
    match real_main() {
        Ok(code) => code,
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(2)
        }
    }
}

fn real_main() -> Result<ExitCode, String> {
    match Cli::parse().command {
        Command::Links(args) => links(args),
        Command::Dynamic(args) => dynamic(args),
        Command::Static(args) => static_audit(args),
        Command::Report(args) => report(args),
        Command::Lists {
            command: ListsCommand::Check(args),
        } => lists_check(args),
        Command::Explain { rule_id } => explain(rule_id),
    }
}

fn explain(rule_id: Option<String>) -> Result<ExitCode, String> {
    match rule_id {
        None => {
            for r in rules::RULES {
                println!("{:<22} {:<8} {}", r.id, r.severity, r.summary);
            }
        }
        Some(id) => {
            let r = rules::get(&id).ok_or_else(|| {
                format!(
                    "unknown rule `{id}`; known rules: {}",
                    rules::RULES
                        .iter()
                        .map(|r| r.id)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })?;
            println!(
                "{} (default severity: {})\n\n{}\n\n{}",
                r.id, r.severity, r.summary, r.explanation
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

fn lists_check(args: ListsArgs) -> Result<ExitCode, String> {
    let loaded = load(args.config.as_deref())?;
    let lists = build_lists(&loaded, &args.allow, &args.deny)?;
    println!(
        "{} allow entries, {} deny entries",
        lists.allow.len(),
        lists.deny.len()
    );
    let overlaps = lists.overlaps();
    for label in &overlaps {
        println!("warning: `{label}` is in both lists; deny wins");
    }
    Ok(if overlaps.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn audit_config(args: &LinksArgs, loaded: &Loaded) -> Result<AuditConfig, String> {
    let cfg = &loaded.config;
    let origins: Vec<String> = args
        .scope
        .iter()
        .chain(&cfg.scope.origins)
        .cloned()
        .collect();
    if origins.is_empty() {
        return Err("the scope is explicit: pass --scope <origin> or set [scope].origins".into());
    }
    let origin_urls = origins
        .iter()
        .map(|o| {
            parse_http_url(o, "scope origin").and_then(|u| {
                normalize(u.as_str()).ok_or_else(|| format!("invalid scope origin `{o}`"))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let scope = Scope::new(origin_urls.clone());
    let lists = build_lists(loaded, &args.lists.allow, &args.lists.deny)?;
    let mut audit = AuditConfig::new(Arc::new(Policy::new(lists, scope)));
    audit.include = build_include(
        loaded,
        &args.select.include,
        args.select.include_file.as_deref(),
        &origin_urls,
    )?;
    audit.progress = Some(Arc::new(|line| eprintln!("{line}")));
    for s in args.sitemap.iter().chain(&cfg.seeds.sitemaps) {
        audit.sitemaps.push(parse_http_url(s, "sitemap")?);
    }
    for p in args.url.iter().chain(&cfg.seeds.pages) {
        audit.pages.push(parse_http_url(p, "page")?);
    }
    if audit.sitemaps.is_empty()
        && audit.pages.is_empty()
        && audit.include.literal_urls().is_empty()
    {
        return Err(
            "nothing to audit: pass --sitemap, --url or an exact --include, or set [seeds]".into(),
        );
    }
    audit.no_external = args.no_external || cfg.run.no_external;
    audit.ignore_robots = args.ignore_robots || cfg.run.ignore_robots;
    audit.verifier.request_budget = args.budget.or(cfg.run.budget);
    audit.severity_overrides = cfg.severity.clone();
    let cacert = args.cacert.clone().or_else(|| {
        cfg.run.cacert.as_ref().map(|p| {
            if p.is_absolute() {
                p.clone()
            } else {
                loaded.base.join(p)
            }
        })
    });
    if let Some(path) = cacert {
        let pem = fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        audit.client.extra_roots = load_pem_certs(&pem)?;
    }
    if let Some(dir) = &args.cache {
        audit.cache = Some(Arc::new(auditor_net::cache::PageCache::open(dir)?));
    }
    Ok(audit)
}

fn make_rechecker(args: &LinksArgs, loaded: &Loaded) -> Box<dyn Rechecker> {
    let explicit = args.browser_path.clone().or_else(|| {
        loaded.config.run.browser_path.as_ref().map(|p| {
            if p.is_absolute() {
                p.clone()
            } else {
                loaded.base.join(p)
            }
        })
    });
    match detect::find(explicit.as_deref()) {
        Ok(binary) => {
            let mut opts = ChromiumOptions::new(binary);
            opts.extra_flags = loaded
                .config
                .run
                .browser_flags
                .iter()
                .chain(&args.browser_flag)
                .cloned()
                .collect();
            Box::new(ChromiumRechecker::new(opts))
        }
        Err(reason) => Box::new(Unavailable(reason)),
    }
}

fn links(args: LinksArgs) -> Result<ExitCode, String> {
    let loaded = load(args.lists.config.as_deref())?;
    let audit = audit_config(&args, &loaded)?;
    let started = auditor_history::now_rfc3339();
    let rechecker = make_rechecker(&args, &loaded);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let report = runtime.block_on(run(audit, rechecker.as_ref()))?;
    drop(rechecker); // stops the browser, if one was started
    if let Some(dir) = history_dir(&args.select.history, &loaded) {
        let params = [
            ("command", serde_json::json!("links")),
            ("scope", strings(&args.scope)),
            ("sitemaps", strings(&args.sitemap)),
            ("urls", strings(&args.url)),
            ("include", strings(&args.select.include)),
            ("no_external", serde_json::json!(args.no_external)),
            ("ignore_robots", serde_json::json!(args.ignore_robots)),
            ("budget", serde_json::json!(args.budget)),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        save_history(
            &dir,
            auditor_history::Kind::Links,
            &started,
            params,
            &crawl_pages(&report),
            None,
            &report.findings,
        )?;
    }

    let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    match &args.output {
        Some(path) => fs::write(path, json + "\n")
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?,
        None => println!("{json}"),
    }
    print_summary(&report);
    let failing = report.max_severity().is_some_and(|s| s >= args.fail_on);
    Ok(if failing {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn print_summary(report: &Report) {
    let s = &report.summary;
    eprintln!(
        "audited {} pages, {} URLs, {} requests",
        s.pages_analyzed, s.urls_checked, s.requests
    );
    let verdicts: Vec<String> = s.verdicts.iter().map(|(k, v)| format!("{k}={v}")).collect();
    eprintln!("verdicts: {}", verdicts.join(" "));
    let sev: Vec<String> = s
        .findings_by_severity
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    eprintln!(
        "findings: {}",
        if sev.is_empty() {
            "none".into()
        } else {
            sev.join(" ")
        }
    );
    let r = &report.browser_recheck;
    if r.status == "done" {
        eprintln!(
            "browser recheck: {} of {} uncertain URLs sampled, {} resolved ok, {} resolved broken",
            r.sample_size, r.uncertain_external, r.resolved_ok, r.resolved_broken
        );
    } else if r.uncertain_external > 0 {
        eprintln!(
            "browser recheck skipped ({}); {} uncertain URLs remain unchecked",
            r.reason.as_deref().unwrap_or("unavailable"),
            r.uncertain_external
        );
    }
}

fn dynamic(args: DynamicArgs) -> Result<ExitCode, String> {
    let loaded = load(args.config.as_deref())?;
    let cfg = &loaded.config;
    let binary = detect::find(
        args.browser_path
            .clone()
            .or_else(|| {
                cfg.run.browser_path.as_ref().map(|p| {
                    if p.is_absolute() {
                        p.clone()
                    } else {
                        loaded.base.join(p)
                    }
                })
            })
            .as_deref(),
    )?;
    let mut browser = ChromiumOptions::new(binary);
    browser.extra_flags = cfg
        .run
        .browser_flags
        .iter()
        .chain(&args.browser_flag)
        .cloned()
        .collect();
    let mut audit = auditor_dynamic::DynamicConfig::new(browser);
    for u in args.url.iter().chain(&cfg.seeds.pages) {
        audit.urls.push(parse_http_url(u, "page")?);
    }
    for u in args.sitemap.iter().chain(&cfg.seeds.sitemaps) {
        audit.sitemaps.push(parse_http_url(u, "sitemap")?);
    }
    // The scope of path patterns: the origins of what is audited.
    let mut origins: Vec<url::Url> = audit
        .sitemaps
        .iter()
        .chain(&audit.urls)
        .filter_map(|u| normalize(&u.origin().ascii_serialization()))
        .collect();
    origins.sort();
    origins.dedup();
    audit.include = build_include(
        &loaded,
        &args.select.include,
        args.select.include_file.as_deref(),
        &origins,
    )?;
    audit.sample = args.sample.clone().unwrap_or(if audit.include.is_empty() {
        auditor_dynamic::sampling::SampleMode::Auto
    } else {
        auditor_dynamic::sampling::SampleMode::None
    });
    audit.seed = args.seed;
    if let Some(n) = args.interact_max.or(cfg.interact.max) {
        audit.interact_max = n;
    }
    audit.interact_exclude = cfg
        .interact
        .exclude
        .iter()
        .chain(&args.interact_exclude)
        .cloned()
        .collect();
    if let Some(dir) = history_dir(&args.select.history, &loaded) {
        let (runs, warnings) = auditor_history::load(&dir, auditor_history::Kind::Dynamic);
        for w in warnings {
            eprintln!("history: {w}");
        }
        let memory = auditor_history::memory(&runs);
        eprintln!(
            "history: {} earlier run(s), {} page(s) still failing",
            runs.len(),
            memory.carried.len()
        );
        audit.memory = auditor_dynamic::sampling::Memory {
            carried: memory
                .carried
                .iter()
                .map(|c| auditor_dynamic::sampling::CarriedPage {
                    url: c.url.clone(),
                    severity: c.severity,
                    failing_runs: c.failing_runs,
                })
                .collect(),
            age: memory.age.into_iter().collect(),
        };
    }
    let started = auditor_history::now_rfc3339();
    audit.perf = args.only.contains(&Module::Perf);
    audit.csp = args.only.contains(&Module::Csp);
    audit.a11y = args.only.contains(&Module::A11y);
    audit.health = args.only.contains(&Module::Health);
    audit.interact = args.only.contains(&Module::Interact);
    audit.profile = match args.profile {
        ProfileArg::Mobile => auditor_browser::Profile::Mobile,
        ProfileArg::Desktop => auditor_browser::Profile::Desktop,
    };
    audit.runs = args.runs.max(1);
    if let Some(path) = &args.csp_file {
        audit.candidate_csp = Some(read_policy(path)?);
    }
    audit.severity_overrides = cfg.severity.clone();
    let cacert = args.cacert.clone().or_else(|| {
        cfg.run.cacert.as_ref().map(|p| {
            if p.is_absolute() {
                p.clone()
            } else {
                loaded.base.join(p)
            }
        })
    });
    if let Some(path) = cacert {
        let pem = fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        audit.client.extra_roots = load_pem_certs(&pem)?;
    }
    audit.progress = Some(Arc::new(|line| eprintln!("{line}")));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let sample_label = audit.sample.to_string();
    let report = runtime.block_on(auditor_dynamic::run(audit))?;
    if let Some(dir) = history_dir(&args.select.history, &loaded) {
        let only: Vec<String> = args
            .only
            .iter()
            .filter_map(|m| clap::ValueEnum::to_possible_value(m).map(|v| v.get_name().to_string()))
            .collect();
        let params = [
            ("command", serde_json::json!("dynamic")),
            ("urls", strings(&args.url)),
            ("sitemaps", strings(&args.sitemap)),
            ("include", strings(&args.select.include)),
            ("sample", serde_json::json!(sample_label)),
            ("seed", serde_json::json!(report.selection.seed)),
            ("only", strings(&only)),
            ("profile", serde_json::json!(report.profile)),
            ("runs", serde_json::json!(args.runs)),
            ("interact_max", serde_json::json!(args.interact_max)),
            ("interact_exclude", strings(&args.interact_exclude)),
            (
                "csp_file",
                serde_json::json!(args.csp_file.as_ref().map(|p| p.display().to_string())),
            ),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        let pages: Vec<(String, String, String)> = report
            .pages
            .iter()
            .map(|p| {
                (
                    p.url.clone(),
                    p.selected_as.clone(),
                    if p.performance.is_some() || p.inspected {
                        "audited"
                    } else {
                        "not-captured"
                    }
                    .to_string(),
                )
            })
            .collect();
        save_history(
            &dir,
            auditor_history::Kind::Dynamic,
            &started,
            params,
            &pages,
            Some(report.selection.clone()),
            &report.findings,
        )?;
    }
    let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    match &args.output {
        Some(path) => fs::write(path, json + "\n")
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?,
        None => println!("{json}"),
    }
    let s = &report.summary;
    eprintln!(
        "audited {} pages ({} captured, {} failed) with {} on {}",
        s.pages_requested,
        s.pages_captured,
        s.pages_failed,
        report.modules.join("+"),
        report.browser
    );
    let sev: Vec<String> = s
        .findings_by_severity
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    eprintln!(
        "findings: {}",
        if sev.is_empty() {
            "none".into()
        } else {
            sev.join(" ")
        }
    );
    let failing = report
        .findings
        .iter()
        .map(|f| f.severity)
        .max()
        .is_some_and(|m| m >= args.fail_on);
    Ok(if failing {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn read_policy(path: &std::path::Path) -> Result<String, String> {
    let text =
        fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect::<Vec<_>>()
        .join(" "))
}

fn static_audit(args: StaticArgs) -> Result<ExitCode, String> {
    let loaded = load(args.config.as_deref())?;
    let links = LinksArgs {
        select: args.select.clone(),
        lists: ListsArgs {
            config: args.config.clone(),
            allow: Vec::new(),
            deny: Vec::new(),
        },
        scope: args.scope.clone(),
        sitemap: args.sitemap.clone(),
        url: args.url.clone(),
        no_external: true,
        ignore_robots: args.ignore_robots,
        budget: None,
        cacert: args.cacert.clone(),
        cache: args.cache.clone(),
        browser_path: None,
        browser_flag: Vec::new(),
        fail_on: args.fail_on,
        output: None,
    };
    let mut audit = audit_config(&links, &loaded)?;
    let started = auditor_history::now_rfc3339();
    // Only the pages are fetched; links are not verified.
    audit.verify_links = false;
    if args.only.contains(&StaticModule::A11y) {
        audit.analyzers.push(Arc::new(auditor_static::A11yAnalyzer));
    }
    if args.only.contains(&StaticModule::Inventory) {
        let candidate = args.csp_file.as_deref().map(read_policy).transpose()?;
        audit
            .analyzers
            .push(Arc::new(auditor_static::InventoryAnalyzer::new(
                candidate.as_deref(),
            )));
    }
    if args.only.contains(&StaticModule::Anchors) {
        audit
            .analyzers
            .push(Arc::new(auditor_static::AnchorsAnalyzer::default()));
    }
    if args.only.contains(&StaticModule::Html) {
        audit
            .analyzers
            .push(Arc::new(auditor_static::HtmlAnalyzer::default()));
    }
    if args.only.contains(&StaticModule::Scripts) {
        let extra = match &args.script_rules {
            Some(path) => serde_json::from_str(
                &fs::read_to_string(path)
                    .map_err(|e| format!("cannot read {}: {e}", path.display()))?,
            )
            .map_err(|e| format!("{}: {e}", path.display()))?,
            None => Vec::new(),
        };
        audit
            .analyzers
            .push(Arc::new(auditor_static::ScriptsAnalyzer::new(extra)));
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let report = runtime.block_on(run(audit, &auditor_net::recheck::NoBrowser))?;
    if let Some(dir) = history_dir(&args.select.history, &loaded) {
        let only: Vec<String> = args
            .only
            .iter()
            .filter_map(|m| clap::ValueEnum::to_possible_value(m).map(|v| v.get_name().to_string()))
            .collect();
        let params = [
            ("command", serde_json::json!("static")),
            ("scope", strings(&args.scope)),
            ("sitemaps", strings(&args.sitemap)),
            ("urls", strings(&args.url)),
            ("include", strings(&args.select.include)),
            ("only", strings(&only)),
            (
                "csp_file",
                serde_json::json!(args.csp_file.as_ref().map(|p| p.display().to_string())),
            ),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
        save_history(
            &dir,
            auditor_history::Kind::Static,
            &started,
            params,
            &crawl_pages(&report),
            None,
            &report.findings,
        )?;
    }
    let json = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    match &args.output {
        Some(path) => fs::write(path, json + "\n")
            .map_err(|e| format!("cannot write {}: {e}", path.display()))?,
        None => println!("{json}"),
    }
    eprintln!("audited {} pages statically", report.summary.pages_analyzed);
    let sev: Vec<String> = report
        .summary
        .findings_by_severity
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect();
    eprintln!(
        "findings: {}",
        if sev.is_empty() {
            "none".into()
        } else {
            sev.join(" ")
        }
    );
    let failing = report.max_severity().is_some_and(|s| s >= args.fail_on);
    Ok(if failing {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

/// `--history`, else `[run].history` of the config file.
fn history_dir(arg: &Option<PathBuf>, loaded: &Loaded) -> Option<PathBuf> {
    arg.clone().or_else(|| {
        loaded.config.run.history.as_ref().map(|p| {
            if p.is_absolute() {
                p.clone()
            } else {
                loaded.base.join(p)
            }
        })
    })
}

fn strings(values: &[String]) -> serde_json::Value {
    serde_json::json!(values)
}

/// Pages a crawl run analyzed, as history records.
fn crawl_pages(report: &Report) -> Vec<(String, String, String)> {
    report
        .modules
        .get("pages")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
        .filter_map(|u| u.as_str())
        .map(|u| (u.to_string(), "crawl".to_string(), "audited".to_string()))
        .collect()
}

fn save_history(
    dir: &std::path::Path,
    kind: auditor_history::Kind,
    started: &str,
    parameters: std::collections::BTreeMap<String, serde_json::Value>,
    pages: &[(String, String, String)],
    selection: Option<auditor_model::dynamic::SelectionSummary>,
    findings: &[auditor_model::Finding],
) -> Result<(), String> {
    let mut run = auditor_history::Run::new(
        kind,
        started,
        &auditor_history::now_rfc3339(),
        env!("CARGO_PKG_VERSION"),
    );
    run.parameters = parameters;
    run.selection = selection;
    run.record(pages, findings);
    let path = auditor_history::write(dir, &run)?;
    eprintln!("history: {}", path.display());
    Ok(())
}
