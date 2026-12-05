# webauditor

Local-first web auditor. See [`docs/PLAN.md`](docs/PLAN.md) for the design; section 13 lists what is implemented.

## Link verification

```sh
cargo build --release
target/release/auditor links \
  --scope https://example.org \
  --sitemap https://example.org/sitemap.xml \
  --deny '/draft/**' \
  --output report.json
```

- Every URL of the sitemap and every reference in its pages is verified once. The JSON report holds findings (with page, line, zone, section and link text), every request made, and the verdict of every URL.
- Verdicts: `ok`, `redirect`, `broken`, `uncertain` (third-party answers that may be antibot, see `auditor explain uncertain-link`), `skipped`, `denied`.
- `allow` entries skip verification of known false positives; `deny` entries report any matching URL in the sitemap or in page references. Entries live in `auditor.toml` (`[[lists.allow]]`, `[[lists.deny]]`), in files (`allow_file`, `deny_file`) or on the command line.
- Exit status: `0` no finding at or above `--fail-on` (default `error`), `1` otherwise, `2` usage or configuration error.

```toml
# auditor.toml
[scope]
origins = ["https://example.org"]

[seeds]
sitemaps = ["https://example.org/sitemap.xml"]

[[lists.allow]]
host   = "www.instagram.com"
reason = "rejects automated requests; verified manually"

[[lists.deny]]
path   = "/draft/**"
reason = "drafts must not be published"

[severity]
redirect = "info"
```

A sample (10%, at least one) of the `uncertain` third-party links is rechecked with a real Chromium, Chrome or Edge when one is installed (`--browser-path`, `AUDITOR_BROWSER`, or found on `PATH`); the browser is never downloaded. Only the main document is loaded. The report states how many links were sampled and how many the browser resolved.

`auditor explain` lists every rule; `auditor lists check` validates the lists.

## Browser audits

```sh
auditor dynamic --sitemap https://example.org/sitemap.xml            # perf, csp, a11y
auditor dynamic --url https://example.org/ --only a11y,csp --sample 1
auditor dynamic --sitemap ... --profile desktop --runs 5 --csp-file candidate-policy.txt -o dynamic.json

# No browser: static a11y rules and the CSP resource inventory of the served HTML
auditor static --scope https://example.org --sitemap https://example.org/sitemap.xml
auditor static --scope https://example.org --url https://example.org/ --only inventory --csp-file candidate-policy.txt
auditor static --scope https://example.org --sitemap https://example.org/sitemap.xml --cache .auditor-cache   # unchanged pages are not downloaded again

# Specific pages, static and dynamic (patterns use the allow/deny syntax; sample defaults to none)
auditor static  --scope https://example.org --sitemap https://example.org/sitemap.xml --include '/pricing' --include '/blog/**'
auditor dynamic --sitemap https://example.org/sitemap.xml --include '/pricing' --include '/blog/**'

# Keep a record of every run; the next dynamic run retests earlier failures first and fills the rest at random
auditor dynamic --sitemap https://example.org/sitemap.xml --history .auditor-history          # --seed N repeats the random part
auditor dynamic --url https://example.org/ --interact-exclude 'regex:^(buy|checkout)' --interact-max 15

# One standard report from the JSON files above: root causes, priorities, charts
auditor report -i links.json -i static.json -i dynamic.json --title "Example" -o report.html
auditor report -i static.json --format md -o report.md --baseline previous-static.json
```

Needs Chromium, Chrome or Edge (never downloaded). Pages are chosen by template: the seeds plus three pages per path segment and template (`--sample auto`), a number of pages, or `all`. Per page:

- **Performance** (lab data, never field data): LCP, FCP, TTFB, CLS, TBT and a waterfall, median of `--runs` under a declared `mobile` or `desktop` network and CPU profile; findings `perf-*`.
- **CSP**: served policies, violations reported by the browser, a resource inventory (`done`/`pending`, first or third party), unused allowances, and an optional candidate policy evaluated as report-only.
- **Accessibility**: axe-core, one finding per failed rule (`a11y-<rule>`).

`auditor explain` documents every rule.

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
```
