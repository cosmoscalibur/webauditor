# Spike: browser backend (rustenium vs browser_oxide)

Phase 0b of the plan, extended with the link-verification use case. Code in `spikes/` (not part of the workspace). Everything below was measured in one session on one machine: 4 vCPU, 15 GB RAM, Linux, a datacenter IP behind a TLS-inspecting egress proxy, Chromium 153 and Firefox 158. Sample sizes are small; treat the comparisons as indications, not statistics.

## Verdict

**Single backend: `rustenium` driving Chromium over CDP**, for the link recheck and for the modules that need a browser. Firefox over WebDriver BiDi (also `rustenium`) stays the optional second backend of phase 7. **`browser_oxide` is not recommended** as a backend, neither as the link recheck nor as a hybrid, for the reasons in "browser_oxide" below. The owner confirmed rustenium on 2026-10-26; it is implemented in `crates/browser`. The evidence behind the choice follows.

## Acceptance list of the plan (rustenium 1.1.15, MIT)

| # | Item | Result |
|---|---|---|
| 1 | Chrome over CDP **without chromedriver** | Pass. `enable_bidi: false, enable_cdp: true` plus `chrome_executable_path`: no chromedriver process, no download (the download only runs when the path is `None`). Launch 1.2 s. |
| 2 | Arbitrary CDP commands and events | Pass. Every protocol command has a typed binding (`rustenium-cdp-definitions`); `send_command_extended` adds fields the bindings lack; events arrive as raw JSON (`add_event_handler`). |
| 3 | Network and CPU throttling | Pass. `Emulation.setCPUThrottlingRate` and `Network.emulateNetworkConditionsByRule` accepted by Chromium 153; the same page went from 238 ms to 546 ms. The legacy `Network.emulateNetworkConditions` has no typed binding. |
| 4 | Resource capture and CSP violation events | Pass. `Network.responseReceived` listed the 3 subresources; `Audits.issueAdded` produced 2 `ContentSecurityPolicyIssue` for a page with `script-src 'self'; img-src 'self'`; `Network.loadingFailed` carried `blockedReason: csp`. |
| 5 | Firefox over BiDi **without geckodriver** | Pass with a workaround. Firefox 158.0.1 launched in 2.2 s with no geckodriver; `network.responseCompleted` gave 200/404/403 and the 302→301→200 chain. The initial tab is never reported (the library learns contexts from `contextCreated` events that fired before it subscribed), so `navigate` panics until `create_context(false)` is called once. |

Also verified: the main-document status, the redirect count (`requestWillBeSent.redirectResponse`) and navigation errors (`net::ERR_NAME_NOT_RESOLVED`, `net::ERR_UNSAFE_PORT`, `NS_ERROR_UNKNOWN_HOST` on Firefox) are all observable. The default Chromium User-Agent contains `HeadlessChrome`; `Emulation.setUserAgentOverride` replaces it.

Weak points of rustenium:

- Failures **panic** (`ChromeBrowser::new` returns no `Result`; a missing binary panics inside the library; `navigate` on Firefox unwraps the active context). Run every browser job in a spawned task and treat `JoinError::is_panic` as "backend unavailable". Our own browser detection must run before.
- 117 crates, 2.5 minutes for a clean debug build (the generated CDP definitions dominate), 9.6 MB release binary for the spike.
- 10 months old, 21 releases, about 40k downloads, last release the day before this spike. The `rustenium-identity` stealth overlay is GPL-3.0 and must not be used.

## browser_oxide 0.1.3 (MIT OR Apache-2.0)

A from-scratch engine (V8 through `deno_core`, own DOM/CSS/layout, BoringSSL with a Chrome-matched TLS/JA4 fingerprint). Its stated purpose is anti-bot scraping: it presents a spoofed identity (`chrome_148_macos` on a Linux host) and reports "118 of 126 commercially protected sites" rendered. Its README restricts use to sites "where you have legitimate authorization to access", and asks users to respect terms, robots policy and rate limits.

Findings:

1. **Conflicts with the plan.** Section 2 excludes fingerprint spoofing and vendor-specific antibot handling. Using it makes the auditor impersonate a browser and an operating system on third-party hosts that never authorized it.
2. **No plain `http://`.** Every request starts a TLS handshake: `http://` URLs fail with `WRONG_VERSION_NUMBER`. `http-outdated` and every `http` link are out of reach.
3. **No custom CA, no way to relax verification.** Only the Mozilla root set is trusted. It cannot run behind a TLS-inspecting proxy or against a private CA. The spike used a vendored copy patched to read `BROWSER_OXIDE_EXTRA_CA` (`spikes/oxide/vendor`).
4. **`Page` does not expose the HTTP status**, only HTML, title and a heuristic `ChallengeVerdict`. The status is available from `net::HttpClient::get_follow` (final status and URL, no redirect chain, errors as strings).
5. **`Page::navigate` was unusable here.** `example.com` (528 bytes): peak RSS 13.6 GB, then SIGKILL (presumably the OOM killer) after 41 s, reproduced twice. two real sites returned `verdict=pass` after 27 to 30 s each (the navigation deadlines expire before it settles). The README states 141 to 244 ms and 49 MB; the cause here is unknown (environment or library).
6. **Footprint.** Several minutes for a clean release build on 4 cores (not timed; a rebuild of the vendored crate alone took 46 s), 66 MB example binary (the auditor is 11 MB), 338 crates, Rust 1.91, `!Send` engine (a dedicated thread and `LocalSet`), BoringSSL through cmake/clang. Three releases in four months, about 300 downloads, "research-grade, pre-1.0".

## Comparison on real links

The corpus is the 28 distinct `uncertain` third-party URLs found by auditing two real sites (one URL per host and status). Static client = the auditor's `reqwest` pipeline with a browser User-Agent: all 28 are `uncertain` by construction. One request per URL and tool.

| Tool | Final 2xx on the same site | Other 2xx finals | Blocked or failed |
|---|---|---|---|
| browser_oxide `HttpClient` (stealth TLS, no JS) | 10 | 2 with an empty body, 1 redirect to a login page on another site | 15 (11 × 403, 1 × 999, 3 connection or DNS errors) |
| Chromium via rustenium (stock, User-Agent override only) | 14 | 4 challenge pages (3 Cloudflare Turnstile, 1 DataDome captcha), 3 finals on another domain (a social-network login, a search engine, one unidentified host) | 7 (3 are tunnel or reset errors of the spike machine) |

- Chromium reached more hosts than the stealth engine, with no impersonation. Neither dominates: each engine cleanly reached a few hosts the other did not (two for browser_oxide, five for Chromium).
- A status-only classification of a browser result is wrong in the 4 challenge cases. **Rule for the recheck**: if the final document's registrable domain differs from the requested one, the verdict stays `uncertain`.
- On a smaller list of 10 well-known sites, the static client, browser_oxide and Chromium disagreed on different hosts (for some hosts the static client got 200 where browser_oxide got 403, for others only Chromium got through). Results also depend on the egress IP; a datacenter IP is the worst case.
- Per-URL time: browser_oxide `HttpClient` 110 to 1300 ms, Chromium 400 to 2100 ms.

## Recommendation: one backend, no hybrid

- The Chromium backend covers both uses: the sampled link recheck (section 6.4) and the dynamic modules (section 6). A second engine would add 66 MB, a second build toolchain, a second error taxonomy and a thread model of its own, to resolve two more URLs out of 28, with the ethical and policy conflict above.
- If the owner still wants a stealth path, add it as a `Rechecker` implementation behind a Cargo feature that is off by default, documented as a change to non-goal 2. Preconditions: upstream support for custom CAs and plain `http`, and a reproduction of the memory failure. The `Rechecker` trait is the seam.
- Next implementation steps once confirmed: a `browser` crate with the `Browser` trait and the Chromium backend; the recheck classifier (main-document status, `ERR_*` mapping to the verdict table, cross-domain rule); detection of the browser binary (`--browser-path`, standard install locations); Firefox in phase 7 with the context workaround.

## Reproduce

```sh
python3 spikes/fixtures/server.py 18080 &
cd spikes/rustenium && cargo run --bin spike-rustenium          # Chromium, CDP only
cd spikes/rustenium && cargo run --bin firefox                  # Firefox, BiDi only
cd spikes/rustenium && cargo run --bin chrome_links -- URL...   # status per URL
cd spikes/oxide && cargo run --release --example links -- URL...
```

Paths to Chromium and Firefox are constants at the top of each file. `--ignore-certificate-errors` in `chrome_links` and `BROWSER_OXIDE_EXTRA_CA` exist only because the spike machine sits behind a TLS-inspecting proxy.
