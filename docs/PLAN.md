# Web auditor in Rust — work plan

Brief for a new session in a new repository. Self-contained: it assumes no access to the repo where it was drafted.

- **Language rule:** every artifact of the project (code comments, CLI output, docs, rule texts, README) is written in **English**. This plan is in Spanish only because it was drafted in a Spanish-language session.
- **Nature:** open source, general-purpose, not tied to any site or provider. **No default hosts.**
- **Local-first:** no remote integrations, no API keys, no accounts. The only optional download is `auditor db update` (public vulnerability database).

---

## 1. Goal

A command-line web auditor that evaluates content, security, performance and SEO of one URL or a whole site, **locally**, including staging, private and `localhost` targets. Output is structured (JSON) so that an agent or a person can write up findings without re-querying the site.

Targets: Linux, Windows, macOS (x86_64 + aarch64 on macOS). Native only: **no WASM, no browser extension**.

## 2. Non-goals (decided, do not reopen without a reason)

- Remote integrations of any kind: PostHog, Search Console, Bing Webmaster, MDN Observatory, securityheaders.com, OSV online, CrUX.
- Field (real-user) data. Performance is **lab only**.
- Validation of whether Google/Bing indexed a URL. Indexability is a **local verdict** only; this limit must be stated in docs and output.
- Resource classification by category (ad / analytics / cdn…). Reason: third-party-web is MIT, but its last dated update seen was 2024-07-01 and its data license is not declared separately. The inventory is **general** (see 6.2). May return later as a separate, opt-in feature.
- Lighthouse (Node) as a dependency.
- Embedding or auto-downloading browsers by default.
- Antibot evasion: no captcha solving, no fingerprint spoofing, no stealth plugins, no proxy/IP rotation, no vendor-specific handling. The only measures are the browser-style User-Agent on every request and the 10% browser recheck of `uncertain` links (see 6.4).

## 3. Execution modes

| Mode | Uses | Covers |
|---|---|---|
| `static` (base) | HTTP + HTML parsing | Everything visible in responses; suitable for full-site sweeps |
| `dynamic` | Chromium via CDP, **sampled** (Firefox dropped: one backend) | Runtime resources, effective CSP and violations, lab Web Vitals, axe-core |

`--url <u>` applies both modes to a single page. If no browser is found, `dynamic` is skipped and the report says so explicitly.

## 4. Non-public targets (design requirement, not an extra)

- Auth: custom headers, cookies, basic auth, browser session state.
- TLS: custom CA; explicit `--insecure`.
- Network: `--resolve host:port:ip` (curl style), proxy.
- `localhost` and private ranges are valid targets.
- Scope is **explicit** (no default). Redirects leaving scope are not followed during crawl. External links are verified with a single request and never crawled.
- Outbound traffic is limited to: the scope, external links being checked, and third-party resources downloaded to measure them. `--no-external` skips the last two.
- Politeness: honors `robots.txt` by default (override needs an explicit flag), browser-style User-Agent plus an `X-Auditor` identification header (see 6.4), conservative rate limit and backoff. External hosts get their own per-host concurrency and rate limit (1–2 requests in flight), honor `Retry-After`, and trip a circuit breaker after repeated uncertain answers (see 6.4).
- TLS verification: link verification never skips it; a certificate failure is reported as `broken` (`tls-*`). `--insecure` exists only so content analysis (crawl, headers, HTML, JS audit) can proceed on targets with invalid certificates, e.g. staging; the validation error is still recorded and reported once per host (see 6.4).

## 5. Sampling (default `--sample auto`)

- Strata: first path segment + template fingerprint (hash of the set of script/CSS URLs + DOM skeleton).
- Pick k pages per stratum (default 3) plus the seed URLs.
- **Adaptive:** if a stratum's sample shows a problem, expand to the whole stratum.
- `--budget` caps time and requests. Static modules always run on `all`; browser modules run on the sample unless `--url` or `--sample all`.
- Flags: `--sample auto|N|all`, `--only <modules>`.

## 6. Modules

| Module | Content | Default scope |
|---|---|---|
| Headers | Local grading with versioned rules: HSTS, CSP, `frame-ancestors`/XFO, Referrer-Policy, Permissions-Policy, COOP/COEP/CORP, cookie flags, `Cache-Control`, `Server`/`X-Powered-By`. Rules take securityheaders.com and MDN Observatory as *documented reference only* (never called) | Home + one page per template |
| Resource inventory | See 6.2 | Static: global. Dynamic: sample |
| Broken links/resources | Internal and external, missing `#fragment` anchors, `mailto`/`tel`, redirect chains and loops, TLS errors. Verdicts `ok`/`redirect`/`broken`/`uncertain` (the last covers third-party answers that may be antibot; 10% are rechecked in a browser, see 6.4). Keep per finding: page, section, zone (menu/footer/body), link text, verdict | Global |
| Protocol (transport) | `http://` references, whether `https` works when the `http` link fails, mixed content, scheme downgrades in redirects, scope reachable over plain HTTP, scheme mismatches (see 6.4) | Global |
| Allow/deny lists | `allow` skips link verification of known false positives; `deny` reports patterns found in the sitemap and in page references (see 6.5) | Links, sitemap, references |
| HTML integrity | Parser errors: unclosed `<script>`/`<style>`/comment, duplicate ids, invalid nesting | Global |
| Repeated JS | Duplicate URL, same library in different versions/CDNs, same hash under different URLs, **scripts loaded without their feature** (editable rules file `library → HTML markers`; see 10) | Global |
| JS audit | Detect library + version (name, URL, content regex, retire.js-style) and match the embedded retire.js database. Flags EOL, known-vulnerable versions, undetectable versions. **Subject to license check (phase 0)** | Unique per script URL |
| Compression | Real `Content-Encoding` vs local recompression (gzip/brotli/zstd). Uncompressed resources, missing brotli, unminified JS/CSS (heuristic), legacy-format or oversized images (bytes/pixel; displayed size in dynamic), weak `Cache-Control` | Unique per resource; images sampled |
| Performance (lab) | LCP, CLS, TBT, TTFB, FCP, waterfall, render-blocking scripts (no `async`/`defer`), heavy third parties, LCP image with `loading=lazy`, missing `fetchpriority`/`preload`, missing `width`/`height`, `font-display`, HTTP/2-3. Median of N runs (default 3) with a declared network/CPU profile (`mobile`, `desktop`). web.dev thresholds are **indicative**, always labelled `lab`. INP and user interactions are **out of scope** (decided 2026-10-26); TBT is the responsiveness proxy | Sample per template, or `--url` |
| a11y | Own static rules + axe-core injected in dynamic mode: alt, labels, accessible names, contrast, landmarks, `lang`, heading order, focus, invalid ARIA | Static: global. axe: sample |
| Indexability (local) | Per-URL verdict: status, `noindex` in meta and `X-Robots-Tag`, robots.txt block, canonical, redirects, near-empty content/soft-404 | Global |
| Sitemap | `sitemapindex`; 50k URLs / 50 MB limits; URLs that redirect/4xx/5xx/`noindex`/non-canonical; host or scheme mismatch; invalid `lastmod`; indexable pages missing from sitemap; orphans; click depth | Global |
| On-page SEO | See 6.3 | Global (comes from HTML) |

### 6.1 Browser layer

- Own trait `Browser` with declared capabilities (`supports_throttling`, `supports_layout_shift`, …). Rules needing a missing capability are **skipped and reported as skipped**.
- Backend: Chromium/Chrome/Edge via **CDP direct (no chromedriver)**. Firefox was dropped by the owner (2026-10-26): everything runs on Chromium.
- Performance metrics need CDP throttling and the Layout Instability API, both Chromium features.
- Candidate library: **rustenium** (MIT; WebDriver BiDi + CDP; Chrome and Firefox). Per its listing, Chrome uses chromedriver for BiDi and connects directly only for CDP → for Chrome always use CDP. Unverified: raw/arbitrary CDP commands and events, Firefox BiDi without geckodriver, maturity (version 1.1.10 seen; no history/usage checked).
- Fallback for raw CDP: **cdp-lite** (MIT, minimal Tokio CDP client). Not needed after the spike.
- **Spike result** (`docs/SPIKE-BROWSER.md`, recommendation pending owner confirmation): rustenium over CDP passes acceptance items 1–4 (no chromedriver, no download when the binary path is given); Firefox over BiDi without geckodriver passes item 5 with a workaround. Recommended: rustenium for Chromium now and Firefox in phase 7, one backend for the link recheck and the dynamic modules. browser_oxide is not recommended: its purpose is stealth fingerprinting (conflicts with section 2), it has no plain `http`, no custom CA, no HTTP status on `Page`, and it failed to navigate reliably in the spike.
- Browser is **never bundled**: auto-detected or `--browser-path`. Verify that rustenium's browser auto-download can be disabled.

### 6.2 Resource inventory: `done` / `pending`

Question answered: *which resources does the page use, and which are still missing from its policy?*

- **Observed from:** static HTML; network captured via CDP on the sample; CSP violations of the dynamic load (`securitypolicyviolation`).
- **Policy evaluated:** by default the one **served** by the page (header or `<meta>`, enforced and Report-Only). With `--csp-file`, a **candidate** policy (validate on staging/localhost before deploying).
- **Evaluator:** a real CSP3 evaluator, not a string match, in an isolated crate with its own test suite:
  - resource type → governing directive (script→`script-src-elem`, fetch/XHR→`connect-src`, iframe→`frame-src`, …) with fallback to `script-src`/`default-src`;
  - scheme, wildcards (`*.host`), port, path, `'self'`, `data:`/`blob:`, nonce/hash, `'strict-dynamic'`;
  - several policies: the resource must pass **all**; `Report-Only` is evaluated separately.
- **States:** `done` (allowed), `pending` (not allowed), `unknown-needs-dynamic` (static mode cannot conclude, e.g. `connect-src`). Each entry carries the policy mode (enforce / report-only); a `pending` under Report-Only is a *potential* violation.
- **Per resource:** host, eTLD+1 (via `psl`), first/third party relative to scope, resource type, required directive, pages where it appears, evidence (URL, element, line).
- **Hygiene:** `unused-allowance` flags allowed hosts never observed. *Candidate only*. The static variant judges only directives whose resources are all visible in the HTML (script, style, img, media, frame, object); `default-src`, `connect-src`, `font-src` and `worker-src` need the dynamic capture.
- **Lists (6.5):** the inventory does not use `allow`. `deny` matches among the extracted references are reported as `denied-reference`, independent of the CSP verdict.

### 6.3 On-page SEO rules

- **Headings:** exactly one H1 (flag 0 or many); **pages where every heading is an H1** (main vs. secondary indistinguishable); same H1 across many pages (e.g. logo/site name as H1 in the template); H1 inside `header`/`nav`/`footer`; skipped levels; empty headings or image-only without `alt`; headings used for styling; H1 vs `<title>` entirely divergent (low severity).
- **Metadata:** missing/duplicate/too-long title and description (approximate pixel width, not characters), `lang`, `viewport`, charset, Open Graph, Twitter Cards, favicon.
- **Canonical:** multiple, relative, to non-200, cross-domain, outside `<head>`; meta robots vs `X-Robots-Tag` conflict.
- **hreflang:** valid codes, reciprocity, `x-default`.
- **Structured data:** JSON-LD parses and has required properties for common types.
- **Links/images:** generic link text, internal links to redirects or `nofollow`, images without `alt`, URL duplicates by case/trailing slash/params, duplicate content (hash + simhash), thin content, click depth.
- **`robots.txt`:** valid syntax; accidental blocking of CSS/JS or sitemap paths.

### 6.4 Link verification, protocol and antibot responses

Verification runs once per unique normalized URL (host lowercased, IDNA, default port, fragment and trailing dot stripped); the verdict is shared by every page that uses it. It covers sitemap URLs and every reference extracted from pages. External checks count against `--budget`; `--no-external` skips them.

**Fixed behavior.** There are no per-host or per-run variations and no flags that change how a link is judged. The user controls only which modules run (`--only`), the allow/deny lists (6.5) and the scope/auth options of section 4.

- All requests use one browser-style User-Agent from the first attempt (a current Chrome stable string, refreshed with each release). An `X-Auditor: webauditor/<version>` header lets site operators still tell auditor traffic apart in their logs. `robots.txt` is evaluated under the `*` group.
- Requests are kept to the minimum: one per unique URL, no User-Agent retries.

**Pipeline**

1. Lists (6.5): `deny` match → `denied`, no request. `allow` match → `skipped`, no request.
2. `HEAD`. If the answer is 403/405/501 or the connection is reset, one `GET` follows (headers only; the body is not read). This is a method fallback: many servers reject `HEAD`.
3. Transient failures (timeout, 429, 5xx) are retried at most twice, with exponential backoff and jitter, honoring `Retry-After`.
4. Classify (table below).
5. `http://` URL with verdict `broken` or `uncertain` → one `https://` request (see Protocol checks).
6. After all URLs are verified: browser recheck of a sample of `uncertain` ones (below).

**Expected outcomes and verdicts**

A healthy link answers 2xx or a redirect; a dead link answers "not found" or fails in a clear way. Anything else is not conclusive: a third party may be rejecting the auditor (antibot/antiscraping) or may really be failing. Classification uses only status and error, nothing else.

| Final outcome | Verdict |
|---|---|
| 2xx | `ok` |
| 3xx chain ending in a classified outcome | that outcome, plus a `redirect` finding (low) for 301/308 (update the link), loops, long chains and `https`→`http` hops |
| 404, 410, 500, 502, 504, DNS NXDOMAIN, connection refused, TLS errors (`tls-expired`, `tls-hostname-mismatch`, `tls-untrusted`) | `broken` |
| anything else: 401, 403, 405 after `GET`, 429 after backoff, 503, non-standard codes (e.g. 999), timeouts, DNS SERVFAIL, circuit open | `uncertain` |
| allow match / `--no-external` | `skipped` |
| deny match | `denied` |

- Scope hosts have no `uncertain`: our own server answering anything but 2xx/3xx is `broken` (status shown). The uncertain class exists because third parties are outside the auditor's control.
- `uncertain` is severity `info`, so it stays below the default CI threshold (per-rule severity can change that). The finding states the observed status or error and a ready-to-paste `[[lists.allow]]` entry.
- Circuit breaker: after 5 consecutive `uncertain` answers from one external host, its remaining URLs in this run are `uncertain (host-circuit-open)` without requests.

**Browser recheck of `uncertain` results (10% sample)**

Purpose: find out whether `uncertain` answers come from the plain HTTP client being rejected rather than from the link being bad, and report a measured rate instead of a guess.

- Sample: `ceil(10%)` of the `uncertain` external URLs (so at least one when any exist), chosen deterministically by ordering on a hash of the normalized URL with a fixed salt. Repeated runs pick the same URLs.
- Browser: Chromium via CDP, the primary backend (section 6.1). Firefox only when it is the only browser found and phase 7 is done. The headless default User-Agent is replaced by the same browser-style string used everywhere, also for requests made outside the page (favicon).
- Only the main document is loaded: scripts are disabled, every other resource type is refused, and loading stops when the main response arrives. The classification is the static table plus Chromium's `net::ERR_*` names; a final document on another registrable domain stays `uncertain` (challenge and interstitial pages live on third-party hosts).
- The browser is located with `--browser-path`, `[run] browser_path`, `AUDITOR_BROWSER`, `PATH`, then standard install locations; it is never downloaded. If none is found, or it fails to start, the report says why and the links stay `uncertain`. `--browser-flag` / `[run] browser_flags` add Chromium flags (for example in TLS-inspecting environments).
- Each sampled URL is loaded once; the final status of the main document is classified with the same table. If the outcome is expected, the verdict becomes `ok` or `broken` with evidence `confirmed-by-browser`; otherwise it stays `uncertain`. Results are not propagated to other URLs of the same host.
- The report states: "browser recheck: N of M uncertain URLs sampled, K resolved ok, J resolved broken". That ratio tells the user how many of the remaining `uncertain` entries are probably false positives and worth allow-listing.
- Runs in any execution mode because it is part of link verification, and counts against `--budget`. No browser found → skipped, and the report says so.

**Protocol checks**

- `http-outdated`: runs only when an `http://` reference **fails** (`broken` or `uncertain`). It targets old links that still point to `http` after the site moved to `https`. The auditor requests the same host, path and query over `https://` once, with the same pipeline and classification. If that request is `ok` (directly or after redirects), the finding replaces the plain verdict for the URL: fix = change the scheme; evidence = both requests; severity warning. If `https` also fails, the original verdict stays and nothing is added. There is no content comparison: the `http` version failed, so there is nothing to compare, and a successful `https` answer is the evidence. Known limit: a parked or catch-all host could answer 2xx with unrelated content.
- `insecure-link` (static, no request): any `http://` reference to a host that is not loopback or private. Severity: high for script/iframe/CSS on an `https` page (active mixed content), warning for images/media, low for `<a href>`. Whether `https` works is only checked when the `http` URL fails (`http-outdated`).
- **Mixed content:** static detection in HTML (`src`, `srcset`, `<link>`, `<form action>`) and CSS `url()`; dynamic mode confirms with browser-reported blocked/upgraded requests (capability-gated).
- **Scope level:** scope reachable over `http://` without redirect to `https://`; scheme mismatch in canonical, `og:url`, hreflang and sitemap `loc`. Loopback and private-range targets are never flagged for `http`.
- **Certificates:** expired, hostname mismatch, untrusted or incomplete chain for any `https` reference; scope hosts also get `cert-expiring` (14 days). Link verification never skips TLS validation. When `--insecure` is on (content analysis only, section 4), the validation error is still recorded and reported once per host while the request proceeds.
- **Other schemes:** `ftp:`, `file:`, `data:` and `javascript:` in `href` are flagged.

### 6.5 Allow/deny lists

Two lists with different jobs.

- **`allow` — skip verification of known false positives.** The link verifier makes no request for a matching URL and reports it as `skipped`. Typical case: a link to Instagram that works in a browser but that Instagram rejects when the auditor asks; a previous run reported it `uncertain`. Allowing it saves the request and removes the recurring noise.
- **`deny` — report patterns that must not appear.** Any match is `denied-reference` (default severity `error`). Typical cases: a `/draft/**` page that ended up in the sitemap; a link to a site the organization no longer wants to reference.

**Where each applies**

- `allow`: only the link verifier's requests (6.4, including the `https` request of `http-outdated`). A sitemap URL or page on `allow` gets no request at all, so its own references are not analyzed. Static findings about the reference itself (e.g. mixed content) are unaffected. No other module consults `allow`: JS audit, compression, performance, a11y and SEO still fetch and analyze those resources.
- `deny`: pattern matching only, **no requests**, against: sitemap `loc` URLs (including those reached through a `sitemapindex`), in-scope URLs found by the crawl, and every reference extracted from pages (`a`, `link`, `script`, `img`/`srcset`, `source`, `iframe`, `form action`, meta refresh, canonical, `og:*`, hreflang, CSS `url()`). Evidence: matched entry, `reason`, and where it was found (sitemap file and line, or page, element and line).
- Allow/deny for JS audit (by library name or version) and for other modules is **not defined here**; see section 11.

**Entries** (`auditor.toml`; one matcher per entry; `reason` is free text shown in reports):

```toml
[[lists.allow]]
host   = "www.instagram.com"
reason = "rejects automated requests; verified manually"

[[lists.allow]]
url    = "https://www.w3.org/TR/**"

[[lists.deny]]
path   = "/draft/**"                 # relative to scope
reason = "drafts must not be published"

[[lists.deny]]
host     = "*.old-partner.example"
reason   = "relationship ended"
severity = "error"                   # default
```

Matchers: `host` (exact, or `*.` for subdomains), `url` (glob on the normalized absolute URL), `path` (glob relative to scope), `regex` (linear-time engine). URLs are normalized before matching. If a URL matches both lists, `deny` wins.

**Tooling**

- `auditor lists check` validates syntax and reports entries present in both lists.
- Entries can also come from files referenced in `auditor.toml` (one entry per line, `#` comments) so lists can be shared across projects.
- Different from `[scope] exclude`: exclude means "do not crawl, parse or report this URL"; allow only skips link verification, deny only reports.

## 7. Architecture

```text
auditor/
  crates/
    model/    Finding, Severity, Evidence, versioned JSON schema
    html/     parsing; static SEO/a11y/integrity rules
    csp/      CSP3 parser + evaluator (isolated, own test suite)
    policy/   URL normalization + allow/deny matcher (shared by net, html rules, inventory)
    net/      crawler (reqwest + tokio + rustls), robots, per-host rate limit + circuit breaker, disk cache, link verifier, auth/TLS/resolve
    browser/  trait Browser; rustenium backends (CDP / BiDi), cdp-lite if the spike requires
    vulndb/   embedded retire.js reader + `db update`
    cli/      clap; `auditor.toml`
  data/       rules, library markers, vulnerability DB snapshot
```

- **Config:** `auditor.toml` (scope, auth, sampling, budget, per-rule severity, `[lists]`). Credentials only via environment variables, never in the file.
- **Output:** JSON is the source of truth (versioned schema). Each `Finding` has `rule_id`, severity, affected pages, **reproducible evidence**, explanation, suggested fix. Also JSONL streaming, CSV, SARIF (CI). `auditor explain <rule_id>` documents each rule. The JSON must carry enough evidence for an agent to write the finding without re-querying the site.
- **Exit codes:** configurable severity threshold, for CI.
- **Build:** linux (gnu + musl), windows (msvc), macOS (x86_64 + aarch64); `rustls`, no mandatory C libs; CI matrix on native runners; publish binaries.

## 8. Testing

- Rules: unit tests with good/bad HTML pairs per rule.
- CSP: dedicated suite (directive fallback, spec cases, Report-Only, multiple policies).
- E2E: a fixtures site served locally with known defects + JSON golden files; browser tests only where Chromium exists in CI.
- Cross-platform CI matrix on the 3 OSes.
- Behaviors to preserve from the prior scripts (see 10): each becomes a test case.
- Link fixtures server: `HEAD`→405, 403, 429 with `Retry-After`, 503, non-standard 999, timeout, 404/410/500, redirect chains and loops; request counting to assert one request per unique URL and no User-Agent retries.
- Protocol fixtures: `http` URL fails + `https` ok (`http-outdated`); `http` ok (no `https` request); both fail (original verdict only); local CA with expired, hostname-mismatch and untrusted certificates, with and without `--insecure`.
- Lists: normalization (case, port, trailing dot, IDNA), `deny` over sitemap URLs/page references/crawled URLs, `allow` producing no request, precedence.
- Browser recheck: deterministic 10% selection (including the at-least-one rule), verdict update, skipped-without-browser report.

## 9. Phases and acceptance criteria

| # | Phase | Done when |
|---|---|---|
| 0 | **Pre-checks** (a) license of the retire.js database — if not open source, drop the JS audit; (b) rustenium spike (done, see `docs/SPIKE-BROWSER.md`); (c) rustenium builds on the 3 OSes (Linux only so far) | Written verdict per item; backend chosen |
| 0d | **Third-party rejection check:** against a few well-known hosts that reject automated requests, record the statuses returned to the static client (browser-style User-Agent) and to a real browser | Written verdict on the `uncertain` status set and on the usefulness of the browser recheck; observed statuses added as fixtures |
| 1 | **Core:** `Finding` model, config, CLI, `static` crawler with cache, auth/TLS/resolve | Crawl a local fixtures site incl. an authenticated page and a `--resolve` target; `policy` crate (normalization, allow/deny, `lists check`) green; per-host rate limit and circuit breaker tested |
| 2 | **Headers + CSP evaluator** | CSP suite green; headers report on fixtures matches golden |
| 3 | **Inventory `done`/`pending`** (static) | Fixture with a known policy yields expected `done`/`pending`/`unknown-needs-dynamic` |
| 4 | **Links, HTML integrity, local indexability, sitemap, SEO** | Every rule in 6.3 has a passing good/bad test; link verdict taxonomy, protocol checks (6.4) and list semantics (6.5) pass their fixtures |
| 5 | **Repeated JS, JS audit, compression** | Preserved behaviors (10) reproduced as tests |
| 6 | **`dynamic` on Chromium (CDP):** runtime resources, CSP violations, lab Web Vitals, axe-core, full dynamic inventory, browser recheck of `uncertain` links (6.4) | Median of N runs stable within a stated tolerance on fixtures |
| 7 | ~~Firefox via BiDi~~ — dropped (owner decision, 2026-10-26) | — |
| 8 | **Operations:** `diff` between runs (new/resolved), SARIF, binary releases | Release workflow produces 3-OS binaries |

### Spike (phase 0b): rustenium acceptance list

1. Chrome over **CDP directly, without chromedriver**.
2. Arbitrary CDP commands and event subscription.
3. Network and CPU throttling (`Network.emulateNetworkConditions`, `Emulation.setCPUThrottlingRate`).
4. Full resource capture and CSP violation events.
5. Firefox over BiDi **without geckodriver**.

Fail (2) or (3) → use cdp-lite for CDP. Fail (5) → Firefox becomes later/optional. Either way modules depend only on the `Browser` trait.

## 10. Reference behaviors from the prior (Python/bash) tooling

The scripts that motivated this tool (not available in the new repo). Reproduce as tests; generalize the site-specific parts into data files.

- **Broken links:** inventory from `sitemap.xml` (handles `sitemapindex`); finds broken links and media; per row: `type, broken_url, error, affected_page, section, zone, text`.
- **Scripts loaded without their feature:** per page, if a third-party script is loaded and none of its **HTML markers** appear, the download is waste. Seed rules (library → script URL fragment → markers):
  - Twitter widgets → `platform.twitter.com/widgets.js` → `twitter-tweet`, `twitter-timeline`
  - CommonNinja → `cdn.commoninja.com` → `commonninja`
  - Finsweet cmsslider → `attributes-cmsslider` → `fs-cmsslider`
  - DeBounce → `cdn.debounce.io` → `type="email"`
  - Disqus `count.js` → `disqus.com/count.js` → `disqus-comment-count`, `disqus_thread`
  - jQuery pjax → `jquery.pjax` → `pjax(`, `data-pjax`, `$.pjax`
  - save-URL-params script → `sup-save-url-parameters` → `<form`
  - WebFont loader → `webfont/1.6.26/webfont.js` → `WebFont.load`
- **Duplicated scripts:** same URL repeated on a page (the browser dedupes the download but not parse/execution).
- **Duplicate jQuery:** a page loading two jQuery copies (e.g. a platform-bundled one plus a CDN one) can wipe plugins registered on the first, breaking AJAX features. Detect: more than one jQuery instance on a page.
- **Unclosed `<script>`:** breaks execution of everything that follows; generalize to HTML integrity checks.
- **CSP reference:** a CSP-vs-observed-resource comparison was done by hand; modules 6.2 formalize it.

## 11. Open decisions for the new session

1. **License of the project** (suggested: MIT/Apache-2.0 dual) — depends on phase 0(a) and on the MPL-2.0 terms of axe-core when embedded.
2. **Project name** — not decided.
3. **Resource classification** — currently out of v1; revisit only as a separate opt-in feature with dated, visibly-versioned data.
4. **Browser backend** — spike done: rustenium for Chromium (CDP) and later Firefox (BiDi); cdp-lite not needed; browser_oxide not recommended (`docs/SPIKE-BROWSER.md`). Pending owner confirmation, including whether a stealth backend should exist at all as an off-by-default feature.
5. **Allow/deny for other modules** — undefined. JS audit lists would be keyed by library name and version (not by URL); performance, compression and inventory may need their own. Design when phase 5 starts; until then no module besides link verification and `deny` reference matching consults the lists.

## 12. Facts verified vs. not verified

Verified (web search, this session): rustenium is MIT and covers BiDi + CDP for Chrome/Firefox; per its listing Chrome BiDi goes through chromedriver while CDP is direct; cdp-lite is MIT; third-party-web repo is MIT with last dated data update 2024-07-01.

**Verified by the browser spike:** rustenium raw CDP commands and events, throttling, CSP issue events, Chromium without chromedriver, Firefox BiDi without geckodriver (with a context workaround), all on Linux only.

**Not verified:** rustenium on Windows and macOS; retire.js database license; current Firefox CDP/BiDi status; MPL-2.0 implications for embedding axe-core beyond shipping the unmodified file with its license; whether the "expected outcomes" set in 6.4 (which statuses count as `broken` vs `uncertain`) fits real third parties; whether a browser-style User-Agent from the first request and the 10% browser recheck resolve a meaningful share of `uncertain` links.

## 13. Implementation status

Implemented (workspace in `crates/`, with unit, fixture and real-browser tests):

- `model`: `Finding`, `Severity` (info < low < warning < high < error), `LinkRecord`, versioned JSON `Report`, rule documentation (`auditor explain`).
- `policy`: URL normalization, allow/deny matchers (`host`, `url`, `path`, `regex`), scope, list files and shorthand.
- `html`: tokenizer-based reference extraction with line, zone, section and link text; reference resolution (`<base>`, relative, protocol-relative).
- `net`: HTTP client (rustls + ring, bundled web PKI roots plus `--cacert`), verification pipeline of 6.4 (HEAD→GET fallback, retries, manual redirects, per-host gate, circuit breaker, request budget), TLS error classification, `http-outdated`, `insecure-link`, `scheme-mismatch`, `scope-plain-http`, sitemap and sitemapindex parsing, `robots.txt` for scope pages, deterministic 10% recheck selection and the `Rechecker` trait.
- `browser`: Chromium over CDP through rustenium as the recheck backend (`ChromiumRechecker`): binary detection, dedicated thread with panic containment, main-document-only loading, classification of `ERR_*` names and the cross-domain rule. Workaround for a rustenium 1.1.15 bug: the resource-type filter of `on_request_with_options` is ignored on the first registration, so documents are continued explicitly.
- `csp`: CSP parser, directive fallback chains, URL-source matching (host, scheme, wildcard, port, path, `'self'`) and an evaluator (`PolicySet`): nonces, hashes (also against `integrity`), `'unsafe-inline'`, `'strict-dynamic'`, several policies at once (all enforced must allow; Report-Only judged apart). In dynamic mode the browser stays the judge of what is blocked; the evaluator serves the static inventory.
- `html` also has a small DOM (`dom::parse`, html5ever tree builder with source lines, selectors, snippets) for rules that need structure.
- `static` (`auditor static`, no browser; analyzers that plug into the crawl through `net::analyze::PageAnalyzer`, so links are not verified in this mode):
  - **a11y**: 25 own rules `a11y-static-*` over the served HTML (language and title, alt text, link, button, input and frame names, labels, heading order, landmarks, ARIA roles, attributes and id references, `aria-hidden` on focusable elements, positive `tabindex`, viewport zoom, captions, delayed refresh, `marquee`, SVG names). What needs layout or computed styles (contrast, focus order, computed roles) stays with axe in `auditor dynamic`. Evidence: selector, line, opening tag, WCAG criterion.
  - **CSP inventory** (6.2): every script, stylesheet, image, media, frame, object, manifest, preload, form action, base, inline block and `style`/`on*` attribute of the served HTML evaluated against the served policies (headers and `<meta>`) or a candidate (`--csp-file`, report-only). States `done`, `pending` (enforce or report-only, with the refusing directive) and `unknown-needs-dynamic` (preload without a usable `as`, `url()` in CSS). Findings `csp-static-blocked`, `csp-absent` (one per run) and the static `unused-allowance`. Aggregation is order independent.
- `dynamic` (`auditor dynamic`, phase 6 of the plan, Chromium only):
  - **Sampling** (section 5): strata = first path segment + template fingerprint (skeleton of the first four levels plus script and stylesheet URLs), learned by fetching up to 12 pages per segment; `auto` = seeds + 3 pages per stratum, `N`, `all`; a stratum is expanded by up to 10 pages (one round) when its sampled pages (at least two) disagree about high or error findings: a problem every page shares belongs to the template and is already characterized, a page-specific one suggests more in the rest of the stratum. Deterministic.
  - **Performance** (lab): LCP, FCP, TTFB, CLS (session windows), TBT (Long Tasks after FCP), load, waterfall, median of N runs (default 3) under a declared `mobile` (4x CPU, 1.6 Mbps, 150 ms) or `desktop` profile with the cache disabled. Rules `perf-*`: thresholds (indicative, labelled lab), render-blocking scripts, lazy or unprioritized LCP image, images without dimensions, `@font-face` without `font-display`, heavy third parties, HTTP/1.1.
  - **CSP**: served policies (headers and `<meta>`), violations reported by the browser (`securitypolicyviolation` and `Audits` issues) grouped by disposition and directive, a resource inventory with `done`/`pending` per host (first or third party), `unused-allowance` candidates, and `--csp-file`: a candidate policy injected as `Content-Security-Policy-Report-Only` on every document (the response is fulfilled again, because Chromium ignores header overrides on a continued response).
  - **a11y**: axe-core 4.14.0 (MPL-2.0, embedded unmodified with its license, `crates/browser/data`) run in the loaded page; one rule id per axe rule (`a11y-<id>`), severity from the axe impact.
- `static` also holds (2026-10-27):
  - **JS repeated** (`scripts` analyzer): `js-duplicate-url`, `js-duplicate-library` (library recognised from the script URL: file name, CDN path, `@version`, `?ver=`; two jQuery copies are high, including the Webflow bundle plus a CDN `slim` build), `js-unused-script` (script URL fragment → markers; embedded rules from section 10, extendable with `--script-rules`) and `js-version-drift` across pages. Not done: the same content hash under different URLs (needs downloading scripts) and the JS audit with a vulnerability database (license check pending).
  - **Cheap HTML and header rules** (`html` analyzer): `html-target-blank`, `sec-sri-missing`, `html-render-blocking-script`, `html-img-dimensions`, `html-lcp-lazy`, `html-mixed-content`, `seo-description-missing`, `seo-canonical-missing`, `seo-h1-missing|multiple`, `seo-noindex`, duplicated titles and descriptions, and per-crawl `header-hsts|nosniff|referrer-policy|frame-protection` findings. Not done from 6.3: title/description length in pixels, hreflang, structured data.
- `static` also holds the **anchors** analyzer (2026-11-04): `broken-anchor` (a `#id` link whose target does not exist on the page, or on another audited page once the crawl ends; `#top`, `#!`, `#/` and text directives are ignored) and `html-empty-anchor` (a `#` or `javascript:void(0)` link that nothing on the page seems to handle: no role, ARIA state, `data-*`, `onclick`, builder widget class, or inline script naming its id or classes). Motivated by real pages whose call-to-action buttons pointed to `#`.
- `dynamic` health also **clicks controls** (`runtime-click-error`): up to 25 visible buttons, `role=button` elements, topmost pointer-cursor elements and `#` links per page, after axe, reporting the errors each click raises. Narrow exception to "interactions out of scope" (INP and scripted user flows stay out): side effects are blocked while it runs (non-GET fetch/XHR, beacons, `window.open`, form submits), forms are not touched and controls that look destructive (log out, delete, pay, submit, download) are skipped. A typical case: a copy button whose handler assumes the clicked element sits inside a wrapper it is not in, and throws `Cannot set properties of null` on every click.
- **Page selection, history and interactions** (2026-11-04):
  - `--include` (also `--include-file` and `[select]`): pages to audit, with the syntax of the allow/deny lists (host, URL glob, `/path/**`, `regex:`). For `static` and `links` only the matching pages (plus `--url`) are analyzed and only their references verified; an entry that names one page exactly is audited even when no sitemap lists it; a pattern that matches nothing is reported (`include-unmatched`). For `dynamic` the matching pages are *mandatory* and the sample defaults to `none` (override with `--sample`).
  - **Browser sampling** has three categories: *mandatory* (`--url`, `--include`), *failed* (pages whose last audit had error or high findings, until an audit finds them clean; at most half of the pages the sample may add) and *random* (the rest, spread over the page templates, least recently audited first, ties broken by a seed). The seed (`--seed`, or a fresh one) and the counts are recorded in the report (`selection`), so a run can be repeated. Template expansion works as before.
  - **History** (`--history <dir>`, [docs/HISTORY.md](HISTORY.md)): one stable, versioned JSON file per run with parameters, selection and failures per page; `dynamic` replays it to find the failing pages.
  - **Interactions** are their own module, `interact` (default on), and run only on the browser sample: `--interact-max`, `--interact-exclude` (substring or `regex:`), `[interact]` in the config. Each page records what was clicked and what was skipped and why (`destructive`, `excluded`, `limit`).
  - **Report**: a coverage section (categories, seed, interactions), dynamic causes marked `fixed` or `random`, and a baseline cause counts as resolved only if its pages were audited again (otherwise it is listed as not re-tested).
- `net`: page cache (`--cache <dir>` on `links` and `static`): a page is reused without a request when the sitemap `<lastmod>` predates the fetch and the copy is under a week old; otherwise a conditional request (`ETag`, `Last-Modified`) and a 304 reuses it. Hit counts go to `modules.cache`.
- `dynamic` also holds: **runtime health** (`health` module): uncaught errors and rejections, `console.error`, failed or 4xx/5xx subresources, oversized images, layout shift sources (`perf-cls-source`), unused JS (precise coverage) and CSS (rule usage), the browser's mixed-content and deprecation issues. A pool of browsers (about half the cores, at most four) inspects pages in parallel; performance runs always happen first and alone, and stop at two runs when LCP and FCP agree within 10%. Not done: third-party cookies; keyboard and focus checks are interactions and stay out of scope.
- `report` (`auditor report`): turns the JSON of `links`, `static` and `dynamic` into one standard document, HTML (self-contained, light and dark, SVG charts, no scripts), Markdown or JSON. Findings are grouped by **root cause** (rule plus element selector or target URL, across pages), scored severity × (1 + 4 × share of pages) ÷ effort, banded P1/P2/P3, with quick wins, per-section details (why it matters, action, where), performance, inventory, links and libraries sections, and `--baseline` to mark causes new, persistent or resolved. Effort and section per rule live in `crates/report/src/meta.rs`. English only.
- `cli`: `auditor links`, `auditor dynamic`, `auditor static`, `auditor lists check`, `auditor explain`, `auditor.toml`, `--fail-on` exit code, per-rule severity overrides.
- Progress lines on stderr; page bodies are not retained (references are extracted as each page arrives). Sampled resident memory on a sitemap of roughly two thousand pages: 715 MB and growing before the change, 46 to 112 MB at comparable points after it (not a measured peak).
- `host-unverified`: URLs skipped by the circuit breaker are reported once per host instead of once per URL.
- Found by running it on two real sites: `<link rel="preconnect">` hints are not references, and the Cloudflare `/cdn-cgi/l/email-protection` link is skipped (both caused hundreds of false `broken-link` findings).

Not implemented yet:

- `--insecure` for content analysis, auth (headers, cookies), `--resolve`, proxy options other than the environment variables.
- Gzip sitemaps, `mailto`/`tel` syntax checks, JSON-LD URLs, charset detection (bodies are decoded as UTF-8).
- Of section 6: everything except link verification, protocol checks, lists and the three dynamic modules above (headers grading, JS audit, compression, SEO, sitemap rules, indexability).
- Out of scope by decision: INP and any module driven by user interactions.
- `scope-plain-http` has unit coverage of its building blocks only: its request targets public hostnames, which the fixtures cannot reach.
