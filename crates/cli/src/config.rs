//! `auditor.toml` and the merge of file, list files and command-line values.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use auditor_model::{Severity, rules};
use auditor_policy::{Lists, RawEntry, parse_list_file, parse_shorthand};
use serde::Deserialize;
use url::Url;

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub scope: ScopeCfg,
    #[serde(default)]
    pub seeds: SeedsCfg,
    #[serde(default)]
    pub lists: ListsCfg,
    /// Per-rule severity override.
    #[serde(default)]
    pub severity: BTreeMap<String, Severity>,
    #[serde(default)]
    pub run: RunCfg,
    #[serde(default)]
    pub select: SelectCfg,
    #[serde(default)]
    pub interact: InteractCfg,
}

/// Pages an audit must cover; the entries use the same syntax as `--allow`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectCfg {
    #[serde(default)]
    pub include: Vec<String>,
    pub include_file: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InteractCfg {
    pub max: Option<usize>,
    /// Controls whose text, id, classes or link contain one of these (or match `regex:<re>`)
    /// are not clicked.
    #[serde(default)]
    pub exclude: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeCfg {
    #[serde(default)]
    pub origins: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedsCfg {
    #[serde(default)]
    pub sitemaps: Vec<String>,
    #[serde(default)]
    pub pages: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListsCfg {
    #[serde(default)]
    pub allow: Vec<RawEntry>,
    #[serde(default)]
    pub deny: Vec<RawEntry>,
    pub allow_file: Option<PathBuf>,
    pub deny_file: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunCfg {
    #[serde(default)]
    pub no_external: bool,
    #[serde(default)]
    pub ignore_robots: bool,
    pub budget: Option<u64>,
    pub cacert: Option<PathBuf>,
    /// Directory that keeps one JSON file per run (see docs/HISTORY.md).
    pub history: Option<PathBuf>,
    /// Chromium, Chrome or Edge for the recheck of `uncertain` links.
    pub browser_path: Option<PathBuf>,
    /// Extra browser command-line flags (e.g. for TLS-inspecting environments).
    #[serde(default)]
    pub browser_flags: Vec<String>,
}

pub struct Loaded {
    pub config: Config,
    /// Directory against which relative paths of the file are resolved.
    pub base: PathBuf,
}

/// Loads `path`, or `./auditor.toml` when it exists, or an empty config.
pub fn load(path: Option<&Path>) -> Result<Loaded, String> {
    let path = match path {
        Some(p) => Some(p.to_path_buf()),
        None => {
            let default = PathBuf::from("auditor.toml");
            default.exists().then_some(default)
        }
    };
    let Some(path) = path else {
        return Ok(Loaded {
            config: Config::default(),
            base: PathBuf::from("."),
        });
    };
    let text =
        fs::read_to_string(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let config: Config =
        toml::from_str(&text).map_err(|e| format!("invalid {}: {e}", path.display()))?;
    for rule in config.severity.keys() {
        if rules::get(rule).is_none() {
            return Err(format!(
                "{}: [severity] names unknown rule `{rule}` (see `auditor explain`)",
                path.display()
            ));
        }
    }
    let base = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    Ok(Loaded { config, base })
}

fn resolve(base: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base.join(p)
    }
}

/// Merges inline entries, list files and `--allow`/`--deny` values.
pub fn build_lists(
    loaded: &Loaded,
    cli_allow: &[String],
    cli_deny: &[String],
) -> Result<Lists, String> {
    let cfg = &loaded.config.lists;
    let mut allow = cfg.allow.clone();
    let mut deny = cfg.deny.clone();
    for (file, target) in [(&cfg.allow_file, &mut allow), (&cfg.deny_file, &mut deny)] {
        if let Some(file) = file {
            let path = resolve(&loaded.base, file);
            let text = fs::read_to_string(&path)
                .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
            target.extend(parse_list_file(&text));
        }
    }
    for (values, target) in [(cli_allow, &mut allow), (cli_deny, &mut deny)] {
        for v in values {
            target.push(parse_shorthand(v).ok_or_else(|| format!("empty list pattern `{v}`"))?);
        }
    }
    Lists::from_raw(&allow, &deny)
}

/// `--include` values, the config's `[select]` and the include file, as one set of patterns.
pub fn build_include(
    loaded: &Loaded,
    cli: &[String],
    cli_file: Option<&Path>,
    origins: &[Url],
) -> Result<auditor_policy::Include, String> {
    let cfg = &loaded.config.select;
    let mut lines: Vec<String> = cfg.include.clone();
    lines.extend(cli.iter().cloned());
    let files = cfg
        .include_file
        .iter()
        .map(|f| resolve(&loaded.base, f))
        .chain(cli_file.map(Path::to_path_buf));
    for path in files {
        let text = fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        lines.extend(
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(str::to_string),
        );
    }
    let scope = auditor_policy::Scope::new(
        origins
            .iter()
            .filter_map(|u| auditor_policy::normalize(u.as_str()))
            .collect(),
    );
    auditor_policy::Include::from_shorthand(&lines, scope)
}

pub fn parse_http_url(raw: &str, what: &str) -> Result<Url, String> {
    let url = Url::parse(raw).map_err(|e| format!("{what} `{raw}`: {e}"))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(format!("{what} `{raw}` must be an http or https URL"));
    }
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_config() {
        let cfg: Config = toml::from_str(
            r#"
[scope]
origins = ["https://example.org"]
[seeds]
sitemaps = ["https://example.org/sitemap.xml"]
[run]
no_external = true
budget = 500
[severity]
redirect = "info"
[[lists.allow]]
host = "www.instagram.com"
reason = "rejects bots"
[[lists.deny]]
path = "/draft/**"
severity = "high"
"#,
        )
        .unwrap();
        assert_eq!(cfg.scope.origins.len(), 1);
        assert!(cfg.run.no_external);
        assert_eq!(cfg.run.budget, Some(500));
        assert_eq!(cfg.severity["redirect"], Severity::Info);
        let lists = Lists::from_raw(&cfg.lists.allow, &cfg.lists.deny).unwrap();
        assert_eq!((lists.allow.len(), lists.deny.len()), (1, 1));
    }

    #[test]
    fn unknown_keys_are_rejected() {
        assert!(toml::from_str::<Config>("[scope]\norigin = []").is_err());
        assert!(toml::from_str::<Config>("[[lists.allow]]\nhosts = \"x\"").is_err());
    }

    #[test]
    fn merges_inline_entries_files_and_cli_values() {
        let dir = std::env::temp_dir().join(format!("auditor-cfg-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("deny.txt"),
            "# old partner\n*.old.example  # ended\n",
        )
        .unwrap();
        let loaded = Loaded {
            config: toml::from_str(
                "[lists]\ndeny_file = \"deny.txt\"\n[[lists.allow]]\nhost = \"a.example\"\n",
            )
            .unwrap(),
            base: dir.clone(),
        };
        let lists = build_lists(&loaded, &["b.example".into()], &["/draft/**".into()]).unwrap();
        assert_eq!(lists.allow.len(), 2);
        assert_eq!(lists.deny.len(), 2);
        assert_eq!(lists.deny[0].reason.as_deref(), Some("ended"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn http_urls_only() {
        assert!(parse_http_url("https://example.org/x", "sitemap").is_ok());
        assert!(parse_http_url("ftp://example.org/x", "sitemap").is_err());
        assert!(parse_http_url("example.org", "sitemap").is_err());
    }
}
