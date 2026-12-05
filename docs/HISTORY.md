# Run history format

`--history <dir>` (or `[run] history` in `auditor.toml`) makes every run of `links`, `static` and
`dynamic` leave one JSON file. `dynamic` also reads the directory to retest earlier failures.
The layout and the files are stable and meant to be parsed by other tools, committed to git or
shared between machines.

## Layout

```text
<dir>/
  runs/
    links/    20261104T101500Z-links.json
    static/   20261104T102200Z-static.json
    dynamic/  20261104T103000Z-dynamic.json
```

- One file per run. The name is `<started_at compact UTC>-<kind>.json`, so names sort
  chronologically. A name that is already taken gets `-2`, `-3`, ...
- Files are written whole (temporary file, then rename) and are never edited afterwards.
- Nothing else lives under `runs/`. A file that does not parse, has another `schema` or sits in the
  wrong folder is skipped with a warning; it is never deleted or rewritten.

## File

```json
{
  "schema": "auditor-history/1",
  "run_id": "20261104T103000Z-dynamic",
  "started_at": "2026-11-04T10:30:00Z",
  "finished_at": "2026-11-04T10:41:12Z",
  "tool_version": "0.1.0",
  "kind": "dynamic",
  "parameters": { "command": "dynamic", "sitemaps": ["https://example.org/sitemap.xml"], "sample": "auto", "seed": 123, "only": ["perf", "csp"] },
  "selection": {
    "seed": 123, "universe": 1200, "budget": 30, "failed_quota": 15,
    "mandatory": 2, "failed": 5, "random": 23, "expanded": 0,
    "carried_missing": 0, "include": [], "unmatched_include": []
  },
  "pages": [
    {
      "url": "https://example.org/a", "category": "failed", "outcome": "audited",
      "failures": [ { "rule_id": "a11y-image-alt", "severity": "error", "summary": "Images must have alternate text (2 elements)" } ]
    }
  ],
  "summary": { "pages_audited": 30, "pages_failing": 6, "findings_by_severity": { "error": 4, "high": 9, "warning": 31 } }
}
```

| Field | Meaning |
|---|---|
| `schema` | `auditor-history/1`. A reader must refuse any other value. A change that adds fields keeps the number; a change that removes or reinterprets a field raises it. |
| `run_id` | Same as the file name without `.json` (and without any `-2` suffix). |
| `started_at`, `finished_at` | RFC 3339, UTC, second precision. |
| `kind` | `links`, `static` or `dynamic`. |
| `parameters` | The inputs of the run as given (scope, sitemaps, urls, include patterns, sample, seed, modules, profile, runs, interaction limits, CSP file path). Keys depend on `kind`; `command` is always present. |
| `selection` | Dynamic runs only; same fields as `selection` in the dynamic report. |
| `pages[].category` | `crawl` for links and static runs. For dynamic runs: `mandatory`, `failed`, `random` or `expanded`. |
| `pages[].outcome` | `audited`, or `not-captured` when the browser could not load the page. |
| `pages[].failures` | Error and high findings on the page (`page-not-captured` is not one). Pages are sorted by URL. |

## Failing pages and when they stop failing

A page is a **failure** when an audit of it produced an error or high finding. Replaying the dynamic
runs in order:

1. An audited page with failures enters the failing set (or stays in it).
2. An audited page without failures leaves it: the first run that finds it clean resolves it.
3. A page that was not audited (`not-captured`, or not in that run's sample) changes nothing.

The next dynamic run puts failing pages in the sample before random ones, up to half of the pages
the sample may add, worst severity and longest-failing first. The rest is chosen at random across
the page templates, preferring pages audited longest ago, with the seed recorded in `selection.seed`.
Mandatory pages (`--url`, `--include`) are always in and do not use that budget.

## Reading it from other tools

Everything needed to validate a run is in the file: group `pages` by `category` to compare only
what was mandatory or retested, and compare `failures` by `rule_id` between consecutive files of the
same `kind`.
