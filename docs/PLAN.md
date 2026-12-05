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
- Antibot **evasion**: no browser-fingerprint spoofing, no captcha solving, no stealth plugins, no rotating proxies/IPs. Antibot responses are **detected and classified**, never bypassed (see 6.4).

## 3. Execution modes

| Mode | Uses | Covers |
|---|---|---|
| `static` (base) | HTTP + HTML parsing | Everything visible in responses; suitable for full-site sweeps |
| `dynamic` | Chromium via CDP, **sampled**; Firefox via WebDriver BiDi if the spike allows | Runtime resources, effective CSP and violations, lab Web Vitals, axe-core |

`--url <u>` applies both modes to a single page. If no browser is found, `dynamic` is skipped and the report says so explicitly.

## 4. Non-public targets (design requirement, not an extra)

- Auth: custom headers, cookies, basic auth, browser session state.
- TLS: custom CA; explicit `--insecure`.
- Network: `--resolve host:port:ip` (curl style), proxy.
- `localhost` and private ranges are valid targets.
- Scope is **explicit** (no default). Redirects leaving scope are not followed during crawl. External links are verified with a single request and never crawled.
- Outbound traffic is limited to: the scope, external links being checked, and third-party resources downloaded to measure them. `--no-external` skips the last two.
- Politeness: honors `robots.txt` by default (override needs an explicit flag), identifiable User-Agent, conservative rate limit and backoff. External hosts get their own per-host concurrency and rate limit (default 1–2 requests in flight), honor `Retry-After`, and trip a circuit breaker on repeated blocks (see 6.4).
- TLS verification: `--insecure` applies to **scope hosts only**. External links always keep verification so certificate problems stay reportable (see 6.4).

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
| Broken links/resources | Internal and external, missing `#fragment` anchors, `mailto`/`tel`, redirect chains and loops, TLS errors. Verdict taxonomy that separates `broken` from `blocked-antibot`/`unverified` (see 6.4). Keep per finding: page, section, zone (menu/footer/body), link text, verdict, confidence | Global |
| Protocol (transport) | `http://` references and whether an `https` equivalent exists, mixed content, scheme downgrades in redirects, scope reachable over plain HTTP, scheme mismatches (see 6.4) | Global |
| Allow/deny lists | Cross-cutting policy: allow = trust, skip requests; deny = report every reference as an error (see 6.5) | Links, inventory, sitemap, redirects |
| HTML integrity | Parser errors: unclosed `<script>`/`<style>`/comment, duplicate ids, invalid nesting | Global |
| Repeated JS | Duplicate URL, same library in different versions/CDNs, same hash under different URLs, **scripts loaded without their feature** (editable rules file `library → HTML markers`; see 10) | Global |
| JS audit | Detect library + version (name, URL, content regex, retire.js-style) and match the embedded retire.js database. Flags EOL, known-vulnerable versions, undetectable versions. **Subject to license check (phase 0)** | Unique per script URL |
| Compression | Real `Content-Encoding` vs local recompression (gzip/brotli/zstd). Uncompressed resources, missing brotli, unminified JS/CSS (heuristic), legacy-format or oversized images (bytes/pixel; displayed size in dynamic), weak `Cache-Control` | Unique per resource; images sampled |
| Performance (lab) | LCP, CLS, TBT, TTFB, FCP, waterfall, render-blocking scripts (no `async`/`defer`), heavy third parties, LCP image with `loading=lazy`, missing `fetchpriority`/`preload`, missing `width`/`height`, `font-display`, HTTP/2-3. Median of N runs (default 3) with a declared network/CPU profile (`mobile`, `desktop`). web.dev thresholds are **indicative**, always labelled `lab`. INP only with interactions defined in config; TBT as default proxy | Sample per template, or `--url` |
| a11y | Own static rules + axe-core injected in dynamic mode: alt, labels, accessible names, contrast, landmarks, `lang`, heading order, focus, invalid ARIA | Static: global. axe: sample |
| Indexability (local) | Per-URL verdict: status, `noindex` in meta and `X-Robots-Tag`, robots.txt block, canonical, redirects, near-empty content/soft-404 | Global |
| Sitemap | `sitemapindex`; 50k URLs / 50 MB limits; URLs that redirect/4xx/5xx/`noindex`/non-canonical; host or scheme mismatch; invalid `lastmod`; indexable pages missing from sitemap; orphans; click depth | Global |
| On-page SEO | See 6.3 | Global (comes from HTML) |

### 6.1 Browser layer

- Own trait `Browser` with declared capabilities (`supports_throttling`, `supports_layout_shift`, …). Rules needing a missing capability are **skipped and reported as skipped**.
- Backends: Chromium/Chrome/Edge via **CDP direct (no chromedriver)**; Firefox via **WebDriver BiDi direct (no geckodriver)**.
- Canonical performance metrics are **Chromium only**: throttling is a CDP feature, CLS (Layout Instability API) is not supported in Firefox.
- Candidate library: **rustenium** (MIT; WebDriver BiDi + CDP; Chrome and Firefox). Per its listing, Chrome uses chromedriver for BiDi and connects directly only for CDP → for Chrome always use CDP. Unverified: raw/arbitrary CDP commands and events, Firefox BiDi without geckodriver, maturity (version 1.1.10 seen; no history/usage checked).
- Fallback for raw CDP: **cdp-lite** (MIT, minimal Tokio CDP client).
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
- **Hygiene:** `unused-allowance` flags allowed hosts never observed. *Candidate only*: static mode cannot see `connect-src`/`frame-src`.
- **Lists (6.5):** `deny` matches are reported as `denied-reference` regardless of CSP state. `allow` matches are still listed (observation is free) but marked `trusted` and never requested by the auditor (no measurement, no JS audit fetch); those modules report `skipped (allowlisted)` for them. Allow never changes the `done`/`pending` CSP verdict. Optional `--strict-inventory`: any third-party host neither in the policy nor in `allow` yields `unlisted-host` (closed-world mode, off by default).

### 6.3 On-page SEO rules

- **Headings:** exactly one H1 (flag 0 or many); **pages where every heading is an H1** (main vs. secondary indistinguishable); same H1 across many pages (e.g. logo/site name as H1 in the template); H1 inside `header`/`nav`/`footer`; skipped levels; empty headings or image-only without `alt`; headings used for styling; H1 vs `<title>` entirely divergent (low severity).
- **Metadata:** missing/duplicate/too-long title and description (approximate pixel width, not characters), `lang`, `viewport`, charset, Open Graph, Twitter Cards, favicon.
- **Canonical:** multiple, relative, to non-200, cross-domain, outside `<head>`; meta robots vs `X-Robots-Tag` conflict.
- **hreflang:** valid codes, reciprocity, `x-default`.
- **Structured data:** JSON-LD parses and has required properties for common types.
- **Links/images:** generic link text, internal links to redirects or `nofollow`, images without `alt`, URL duplicates by case/trailing slash/params, duplicate content (hash + simhash), thin content, click depth.
- **`robots.txt`:** valid syntax; accidental blocking of CSS/JS or sitemap paths.

### 6.4 Link verification, protocol and antibot responses

Verification runs once per unique normalized URL (host lowercased, IDNA, default port, fragment and trailing dot stripped). The verdict is cached on disk and referenced from every page that uses the URL. External checks count against `--budget`; `--no-external` skips them.

**Pipeline**

1. Lists (6.5): `deny` → finding, no request. `allow` → `skipped`, no request.
2. `HEAD`; on 403/405/501 or connection reset, retry once with `GET` (headers plus a capped body read, default 64 KiB, enough for antibot fingerprints and soft-404 detection).
3. Retry transient failures (timeouts, 5xx, 429) with exponential backoff and jitter, honoring `Retry-After`.
4. Classify into a verdict.

**Verdicts** (every `Finding` also carries `confidence`: `confirmed` | `likely` | `inconclusive`)

| Verdict | Meaning | Default severity |
|---|---|---|
| `ok` | final 2xx | — |
| `redirect` | chain resolved; flags 301/308 (update the link), chains over N hops, loops, `https`→`http` hops | low |
| `broken` | 404/410, NXDOMAIN, connection refused; subtypes `tls-expired`, `tls-hostname-mismatch`, `tls-untrusted` | error (TLS: warning) |
| `forbidden` | 401/403 on a **scope** host (our own server answered) | warning |
| `server-error` | 5xx after retries, no antibot fingerprint | warning, `likely` |
| `blocked-antibot` | antibot fingerprint matched | info, **never counted as broken** |
| `rate-limited` | 429 persisting after backoff | info |
| `unverified` | external 401/403 without fingerprint, non-standard codes (e.g. 999), timeouts, SERVFAIL, circuit open | info, `inconclusive` |
| `skipped` | allowlisted, `--no-external`, robots | — |
| `denied` | deny-list match | error |

`blocked-antibot`, `rate-limited` and `unverified` do **not** fail the CI threshold unless `fail_on_unverified = true`.

**Antibot detection** — editable `data/antibot.toml`, each rule = vendor + any-of signals:

- status (403, 429, 503, 202, non-standard 999);
- headers (e.g. `cf-mitigated: challenge`, `x-datadome`, `x-sucuri-id`, `x-amzn-waf-action`);
- cookies (e.g. `_abck`, `incap_ses_*`/`visid_incap_*`, `datadome`, `_px*`);
- body markers (e.g. "Just a moment…", `/cdn-cgi/challenge-platform/`, `captcha-delivery.com`, `px-captcha`, reCAPTCHA/hCaptcha/Turnstile scripts in a near-empty body).

The seed list is **from memory and unverified** (see 12): validate against captured real responses in phase 0 and ship the corpus as test fixtures.

**Escalation for `blocked-antibot`** (best effort, no evasion):

- Per-host circuit breaker: after N consecutive blocks/429s from a host, stop probing it for this run; remaining URLs become `unverified (host-circuit-open)`.
- Optional `--recheck-blocked` (default off, needs a browser): re-check once per host in the `dynamic` browser under budget. The browser does not hide automation and may still be challenged; a success turns the verdict to `ok`, otherwise it stays `blocked-antibot`.
- Cross-run memory: verdict cache with TTL (default 7 days for `ok`/`blocked-antibot`; `broken` is re-checked every run). `diff` reports a URL that went from `ok` to `blocked-antibot` as *changed verdict*, not as a new error.
- Per-host overrides: `[links.hosts."example.com"]` with `on_antibot = "ignore" | "report" | "error"`, `method`, `headers`, `timeout`, `max_rps`.

**Protocol checks**

- `insecure-link`: any `http://` reference to a non-loopback, non-private host. Probe once per unique URL: the `https://` equivalent (same host, path and query), using the pipeline above.
  - *Equivalent* means: final 2xx; final URL is `https` on the same registrable domain (www/non-www tolerated); valid TLS; same content-type class; no soft-404/parked-domain/login-wall fingerprint (baseline probe of a random path on the host). `--strict-equivalence` adds a size/hash comparison for scripts, CSS, fonts and images.
  - `https-available`: fix = rewrite the scheme; evidence = probed URL, status, final URL. Severity: active resource (script, iframe, CSS) high; passive resource (image, media) medium; `<a href>` low.
  - `https-redirects-elsewhere` / `https-unavailable`: nothing to fix by scheme; low/info so the team can decide.
  - `https-probe-inconclusive`: the probe hit an antibot response or timeout.
  - If the `http://` URL itself redirects to `https://`: `http-redirects-to-https`; fix = link to the final URL (no extra probe).
- **Mixed content:** static detection in HTML (`src`, `srcset`, `<link>`, `<form action>`) and CSS `url()`; dynamic mode confirms via browser-reported blocked/upgraded requests (capability-gated). Never silenced by `allow` (6.5).
- **Scope level:** scope reachable on `http://` without redirect to `https://` (non-loopback); scheme mismatch in canonical, `og:url`, hreflang, sitemap `loc`. Disabled for `localhost`/private scopes unless `--require-https`.
- **Certificates:** for https references, report expired / hostname mismatch / untrusted or incomplete chain. Scope hosts also get `cert-expiring` (default 14 days).
- **Other schemes:** `ftp:`, `file:`, `data:` and `javascript:` in `href` are flagged; `mailto`/`tel` syntax as before.

### 6.5 Allow/deny lists

Two lists, one engine (`policy` crate), applied across modules. Naming: `allow`/`deny` in code, config, CLI and docs.

| | Links / protocol | Inventory (6.2) | Sitemap / crawl |
|---|---|---|---|
| `allow` | no request; verdict `skipped (allowlisted)`; no network-derived finding | listed as `trusted`; never requested | sitemap URLs on allow are not verified |
| `deny` | no request; every reference reported `denied-reference` (default `error`) | `denied-reference` regardless of CSP | `denied-url-published` for in-scope URLs found by crawl or sitemap |

**Entry schema** (`auditor.toml`; exactly one matcher per entry):

```toml
[[lists.allow]]
url        = "https://www.w3.org/TR/**"      # glob on the normalized absolute URL
reason     = "stable standards URLs"
applies_to = ["links", "inventory"]          # default: both
expires    = "2027-06-30"                    # optional
rules      = []                              # extra rule_ids to silence; default none

[[lists.deny]]
host     = "*.old-partner.example"           # also: prefix, regex (linear-time engine)
reason   = "relationship ended"
severity = "error"                           # default

[[lists.deny]]
path   = "/draft"                            # scope-relative; literal path enables probing
probe  = true
reason = "drafts must not be published"
```

**Rules**

- Match on the normalized URL. Matcher kinds: `host` (exact or `*.` wildcard), `url` (glob), `prefix`, `path` (scope-relative glob), `regex`.
- Precedence: **deny > allow > default**. `lists check` warns on overlaps.
- Match points: every extracted reference (`a`, `link`, `script`, `img`/`srcset`, `source`, `iframe`, `form action`, meta refresh, canonical, `og:*`, hreflang, JSON-LD URLs, CSS `url()`, sitemap `loc`, robots `Sitemap`). `deny` also matches **every redirect hop** (a neutral link that ends on a denied host is reported with its chain). `allow` matches the reference URL only, never hops.
- `allow` silences only network-derived verdicts (broken, https probe, antibot, skipped measurement). Static findings about the reference itself (mixed content, insecure scheme) stay unless the entry lists them in `rules`: allow means "I trust the target", not "I accept the reference".
- `deny` with `probe = true` and a **literal** path: `GET` scope root + path. 2xx → `denied-url-published` (error); 401/403 → info; 404 → nothing. Compared against a random-path baseline to avoid false positives on SPAs and catch-all 200s. Honors robots/politeness like any scope request. Only literal paths can be probed; unlinked drafts at unlisted paths are not discoverable.
- Transparency: the report always contains a `lists` section: skips per entry, `deny` hits, `unused-list-entry` (never matched in this run, info), `expired-list-entry` (warning). An allowlist never hides silently.
- Sources: `auditor.toml`; `--allow`/`--deny <pattern>` (repeatable, shorthand host/glob); `--allow-file`/`--deny-file` (one entry per line, `#` comments) for lists shared across projects. All merged. `auditor lists check` lints (invalid regex, overlaps, expired, unused).
- Not the same as `[scope] exclude`: exclude means "do not crawl, parse or report this URL"; allow/deny act on verification and reporting of references. Documented in `auditor explain lists`.

## 7. Architecture

```text
auditor/
  crates/
    model/    Finding, Severity, Evidence, versioned JSON schema
    html/     parsing; static SEO/a11y/integrity rules
    csp/      CSP3 parser + evaluator (isolated, own test suite)
    policy/   URL normalization + allow/deny matcher (shared by net, html rules, inventory)
    net/      crawler (reqwest + tokio + rustls), robots, per-host rate limit + circuit breaker, disk cache, verdict cache, link verifier, antibot classifier, auth/TLS/resolve
    browser/  trait Browser; rustenium backends (CDP / BiDi), cdp-lite if the spike requires
    vulndb/   embedded retire.js reader + `db update`
    cli/      clap; `auditor.toml`
  data/       rules, library markers, antibot fingerprints (antibot.toml), vulnerability DB snapshot
```

- **Config:** `auditor.toml` (scope, auth, sampling, budget, per-rule severity, `[lists]`, `[links.hosts]`). Credentials only via environment variables, never in the file.
- **Output:** JSON is the source of truth (versioned schema). Each `Finding` has `rule_id`, severity, `confidence` (`confirmed`/`likely`/`inconclusive`), affected pages, **reproducible evidence**, explanation, suggested fix. Also JSONL streaming, CSV, SARIF (CI). `auditor explain <rule_id>` documents each rule. The JSON must carry enough evidence for an agent to write the finding without re-querying the site.
- **Exit codes:** configurable severity threshold, for CI.
- **Build:** linux (gnu + musl), windows (msvc), macOS (x86_64 + aarch64); `rustls`, no mandatory C libs; CI matrix on native runners; publish binaries.

## 8. Testing

- Rules: unit tests with good/bad HTML pairs per rule.
- CSP: dedicated suite (directive fallback, spec cases, Report-Only, multiple policies).
- E2E: a fixtures site served locally with known defects + JSON golden files; browser tests only where Chromium exists in CI.
- Cross-platform CI matrix on the 3 OSes.
- Behaviors to preserve from the prior scripts (see 10): each becomes a test case.
- Link fixtures server: `HEAD`→405, Cloudflare-like challenge (403/503 + markers), 429 with `Retry-After`, non-standard 999, 200 soft-404, parked-domain page, redirect to another host.
- Protocol fixtures: http/https pairs (equivalent; https redirects elsewhere; https soft-404; https unavailable); local CA with expired, hostname-mismatch and untrusted certificates.
- Lists: precedence, normalization (case, port, trailing dot, IDNA), deny on redirect hop, allow not matching hops, `expires`, `unused-list-entry`, probe against an SPA catch-all baseline.

## 9. Phases and acceptance criteria

| # | Phase | Done when |
|---|---|---|
| 0 | **Pre-checks** (a) license of the retire.js database — if not open source, drop the JS audit; (b) rustenium spike; (c) rustenium builds on the 3 OSes | Written verdict per item; backend chosen |
| 0d | **Antibot corpus:** capture real challenge/block responses (headers, cookies, bodies) from the vendors in `data/antibot.toml` | Each seed fingerprint is marked verified or unverified; corpus stored as fixtures |
| 1 | **Core:** `Finding` model, config, CLI, `static` crawler with cache, auth/TLS/resolve | Crawl a local fixtures site incl. an authenticated page and a `--resolve` target; `policy` crate (normalization, allow/deny, `lists check`) green; per-host rate limit and circuit breaker tested |
| 2 | **Headers + CSP evaluator** | CSP suite green; headers report on fixtures matches golden |
| 3 | **Inventory `done`/`pending`** (static) | Fixture with a known policy yields expected `done`/`pending`/`unknown-needs-dynamic` |
| 4 | **Links, HTML integrity, local indexability, sitemap, SEO** | Every rule in 6.3 has a passing good/bad test; link verdict taxonomy, protocol checks (6.4) and list semantics (6.5) pass their fixtures |
| 5 | **Repeated JS, JS audit, compression** | Preserved behaviors (10) reproduced as tests |
| 6 | **`dynamic` on Chromium (CDP):** runtime resources, CSP violations, lab Web Vitals, axe-core, full dynamic inventory, opt-in `--recheck-blocked` | Median of N runs stable within a stated tolerance on fixtures |
| 7 | **Firefox via BiDi** (a11y + resources) — only if spike item (e) passes | Same fixtures pass on Firefox for supported capabilities |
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
4. **Rustenium vs cdp-lite for Chromium** — default: rustenium if the spike passes, otherwise cdp-lite; rustenium stays the candidate for Firefox.
5. **Link verification defaults** — proposed: `--recheck-blocked` off; `--insecure` scoped to scope hosts; https equivalence = status + domain + content-type + soft-404 fingerprint (no byte comparison unless `--strict-equivalence`); `allow` does not silence mixed content. Confirm or change.

## 12. Facts verified vs. not verified

Verified (web search, this session): rustenium is MIT and covers BiDi + CDP for Chrome/Firefox; per its listing Chrome BiDi goes through chromedriver while CDP is direct; cdp-lite is MIT; third-party-web repo is MIT with last dated data update 2024-07-01.

**Not verified:** rustenium raw-CDP surface and maturity (docs.rs unreachable from the session); Firefox BiDi without geckodriver; retire.js database license; current Firefox CDP/BiDi status; MPL-2.0 implications for embedding axe-core; every antibot signature in 6.4 (header, cookie and body-marker names are from memory, vendors change them); whether a headless browser recheck resolves a meaningful share of `blocked-antibot` cases.
