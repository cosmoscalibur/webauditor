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

## Development

```sh
cargo test --workspace
cargo clippy --workspace --all-targets
```
