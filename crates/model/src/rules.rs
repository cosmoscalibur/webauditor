//! Documentation of every rule, served by `auditor explain <rule_id>`.

use crate::Severity;

pub struct Rule {
    pub id: &'static str,
    pub severity: Severity,
    pub summary: &'static str,
    pub explanation: &'static str,
}

pub const RULES: &[Rule] = &[
    Rule {
        id: "broken-link",
        severity: Severity::Error,
        summary: "A link or sitemap entry points to something that does not exist.",
        explanation: "The URL answered 404, 410, 500, 502 or 504, the host does not exist (NXDOMAIN), the connection was refused, or the redirect chain loops or is too long. Server errors are retried twice before they are reported. On hosts of the audited scope, any status other than 2xx/3xx is reported here. `evidence` holds every request made and the redirect chain. `preconnect` and `dns-prefetch` link hints are not references, and the Cloudflare email-protection link (`/cdn-cgi/l/email-protection`) is skipped because scripts rewrite it.",
    },
    Rule {
        id: "tls-error",
        severity: Severity::Warning,
        summary: "The certificate of an https URL failed validation.",
        explanation: "Subtypes: `tls-expired`, `tls-hostname-mismatch`, `tls-untrusted` (unknown issuer or incomplete chain). Link verification never skips TLS validation. A certificate can be trusted for the run with `--cacert`. Note that some browsers repair an incomplete chain by downloading the missing intermediate certificate, so visitors may not notice a `tls-untrusted` server that curl and other clients reject.",
    },
    Rule {
        id: "uncertain-link",
        severity: Severity::Info,
        summary: "A third party answered in a way that neither proves nor disproves the link.",
        explanation: "Statuses such as 401, 403, 405, 429, 503 or 999, timeouts and resolver failures on external hosts may come from antibot or antiscraping protection or from a real failure. Check the link once in a browser; if it works, add its host or URL to the allow list (the finding contains a ready-to-paste entry) so it is not requested again. A sample of these links is rechecked in a real browser when a browser backend is available.",
    },
    Rule {
        id: "host-unverified",
        severity: Severity::Info,
        summary: "Many URLs of one host were not requested because the host kept answering `uncertain`.",
        explanation: "After five consecutive `uncertain` answers from an external host the auditor stops requesting it for the rest of the run, so as not to hammer a host that rejects it. The remaining URLs of that host are listed in one finding instead of one per URL; every URL keeps its own record in `links` with subtype `host-circuit-open`. If the host works in a browser, add it to the allow list.",
    },
    Rule {
        id: "http-outdated",
        severity: Severity::Warning,
        summary: "An `http://` link fails, but the same URL over `https://` works.",
        explanation: "Usually an old link that still points to `http` after the target moved to `https`. The https URL is only requested when the http one fails. No content comparison is made: the http version failed, so a successful https answer is the evidence.",
    },
    Rule {
        id: "insecure-link",
        severity: Severity::Low,
        summary: "A reference uses `http://`.",
        explanation: "Severity rises on an https page: high for active content (script, stylesheet, iframe, form action) and warning for passive content (images, media, og: images), because browsers block or flag mixed content. Anchors stay low. Loopback and private-range hosts are never reported.",
    },
    Rule {
        id: "scheme-mismatch",
        severity: Severity::Warning,
        summary: "A sitemap, canonical, hreflang or og: URL of the audited site uses a different scheme than the scope.",
        explanation: "For example `http://` URLs in the sitemap of an https site.",
    },
    Rule {
        id: "scope-plain-http",
        severity: Severity::Warning,
        summary: "The audited site answers over plain http without redirecting to https.",
        explanation: "One request to `http://<host>/` per scope origin that uses default ports. Loopback and private hosts are skipped.",
    },
    Rule {
        id: "redirect",
        severity: Severity::Low,
        summary: "A link goes through a permanent redirect (301/308).",
        explanation: "Link directly to the final URL.",
    },
    Rule {
        id: "redirect-chain-long",
        severity: Severity::Low,
        summary: "A link goes through more than three redirects.",
        explanation: "Link directly to the final URL.",
    },
    Rule {
        id: "redirect-downgrade",
        severity: Severity::Warning,
        summary: "A redirect goes from https to http.",
        explanation: "The chain leaves a secure connection.",
    },
    Rule {
        id: "denied-reference",
        severity: Severity::Error,
        summary: "A URL matches an entry of the deny list.",
        explanation: "Matched without any request against sitemap `<loc>` entries, in-scope URLs found by the crawl and every reference extracted from pages. The severity can be set per entry. Typical uses: a `/draft/**` page that was published, or a site that must no longer be referenced.",
    },
    Rule {
        id: "unsupported-scheme",
        severity: Severity::Low,
        summary: "An `href` uses `ftp:`, `file:`, `data:` or `javascript:`.",
        explanation: "These links cannot be verified and are rarely intended.",
    },
    Rule {
        id: "invalid-url",
        severity: Severity::Warning,
        summary: "A sitemap `<loc>` is not a valid http(s) URL.",
        explanation: "The entry is ignored.",
    },
    Rule {
        id: "perf-lcp",
        severity: Severity::Warning,
        summary: "Largest Contentful Paint is slow (lab).",
        explanation: "Median of the runs under the declared profile. Indicative thresholds from web.dev: above 2.5 s is warning, above 4 s is high. Lab data in a throttled headless browser, never field data.",
    },
    Rule {
        id: "perf-fcp",
        severity: Severity::Warning,
        summary: "First Contentful Paint is slow (lab).",
        explanation: "Indicative thresholds: above 1.8 s is warning, above 3 s is high.",
    },
    Rule {
        id: "perf-cls",
        severity: Severity::Warning,
        summary: "Cumulative Layout Shift is high (lab).",
        explanation: "Largest session window of layout shifts without recent input. Indicative thresholds: above 0.1 is warning, above 0.25 is high. Missing image dimensions and late-loading fonts are the usual causes.",
    },
    Rule {
        id: "perf-tbt",
        severity: Severity::Warning,
        summary: "Total Blocking Time is high (lab).",
        explanation: "Sum of the part of each long task above 50 ms that starts after First Contentful Paint (Long Tasks API). It stands in for INP, which needs real interactions. Indicative thresholds: above 200 ms is warning, above 600 ms is high.",
    },
    Rule {
        id: "perf-ttfb",
        severity: Severity::Warning,
        summary: "Time to First Byte is slow (lab).",
        explanation: "Indicative thresholds: above 0.8 s is warning, above 1.8 s is high.",
    },
    Rule {
        id: "perf-render-blocking",
        severity: Severity::Low,
        summary: "Scripts in the head block rendering.",
        explanation: "Classic `<script src>` in `<head>` without `async` or `defer`. Warning when there are three or more.",
    },
    Rule {
        id: "perf-lcp-lazy",
        severity: Severity::High,
        summary: "The LCP image is lazy-loaded.",
        explanation: "`loading=\"lazy\"` delays the image that is the largest contentful paint. Remove it for above-the-fold images.",
    },
    Rule {
        id: "perf-lcp-priority",
        severity: Severity::Low,
        summary: "The LCP image has no fetch priority hint or preload.",
        explanation: "Add `fetchpriority=\"high\"` or a `<link rel=\"preload\" as=\"image\">` for the LCP image.",
    },
    Rule {
        id: "perf-image-dimensions",
        severity: Severity::Low,
        summary: "Images without `width` and `height`.",
        explanation: "The browser cannot reserve space before the image loads, which causes layout shifts. Warning when there are more than five.",
    },
    Rule {
        id: "perf-font-display",
        severity: Severity::Low,
        summary: "`@font-face` rules without `font-display`.",
        explanation: "Only same-origin stylesheets can be inspected; cross-origin ones are counted as skipped in the evidence.",
    },
    Rule {
        id: "perf-third-party-weight",
        severity: Severity::Warning,
        summary: "A third party transfers a lot of data or makes many requests.",
        explanation: "At least 200 KB or 15 requests from one registrable domain other than the page's. Measured in the capture used for the CSP inventory.",
    },
    Rule {
        id: "perf-http1",
        severity: Severity::Low,
        summary: "The page or many of its own resources are served over HTTP/1.1.",
        explanation: "HTTP/2 or HTTP/3 multiplex requests; HTTP/1.1 queues them.",
    },
    Rule {
        id: "csp-violation",
        severity: Severity::High,
        summary: "The browser reported a Content Security Policy violation.",
        explanation: "Reported by the browser itself while loading the page, grouped by disposition, directive and blocked source. `enforce` means the resource was blocked (high); `report` comes from a Report-Only policy or from a candidate policy given with `--csp-file` and is only a potential violation (low).",
    },
    Rule {
        id: "csp-absent",
        severity: Severity::Info,
        summary: "The page is served without a Content Security Policy.",
        explanation: "Neither a header nor a `<meta http-equiv>` policy was found. The resource inventory is still produced.",
    },
    Rule {
        id: "unused-allowance",
        severity: Severity::Info,
        summary: "A host allowed by the CSP was not requested by any audited page.",
        explanation: "Candidate only: it compares the allowed host sources with the resources observed on the sampled pages (the static variant only judges directives whose resources are all visible in the HTML: script, style, img, media, frame and object), so hosts used by pages or paths that were not visited look unused. Matching ignores nonces, hashes and `'strict-dynamic'`.",
    },
    Rule {
        id: "a11y-static-lang",
        severity: Severity::High,
        summary: "The `<html>` element has no valid `lang` attribute.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 3.1.1. Screen readers use the language to pick pronunciation. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-title",
        severity: Severity::High,
        summary: "The page has no `<title>`, or it is empty.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 2.4.2. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-img-alt",
        severity: Severity::Error,
        summary: "Images without an `alt` attribute.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 1.1.1. `alt=\"\"` marks a decorative image and is accepted, as are `role=presentation` and `role=none`. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-img-alt-filename",
        severity: Severity::Low,
        summary: "Alt text that looks like a file name or a camera name.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 1.1.1. Heuristic: `.jpg`-style endings without spaces, or `IMG_`/`DSC` names. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-link-name",
        severity: Severity::High,
        summary: "Links without an accessible name.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 2.4.4. The name comes from `aria-label`, `aria-labelledby`, the text or image alt text inside, or `title`. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-link-generic",
        severity: Severity::Low,
        summary: "Links whose text does not say where they go.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 2.4.4. A fixed list of Spanish and English phrases (\"read more\", \"leer más\", \"click here\"...). Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-button-name",
        severity: Severity::Error,
        summary: "Buttons without an accessible name.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 4.1.2. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-input-image-alt",
        severity: Severity::Error,
        summary: "`<input type=image>` without alt text.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 1.1.1. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-form-label",
        severity: Severity::Error,
        summary: "Form controls without a label.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 1.3.1. Accepted: `label[for]`, a wrapping `label`, `aria-label`, `aria-labelledby`, `title`, or a non-empty `placeholder` (as axe does). Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-heading-order",
        severity: Severity::Warning,
        summary: "A heading level jumps more than one level down.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 1.3.1. Going back up any number of levels is fine. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-heading-empty",
        severity: Severity::Low,
        summary: "Headings without content.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 2.4.6. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-main-landmark",
        severity: Severity::Warning,
        summary: "The page has no `main` landmark.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 1.3.1. `<main>` or `role=main`. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-main-multiple",
        severity: Severity::Warning,
        summary: "The page has more than one visible `main` landmark.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 1.3.1. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-iframe-title",
        severity: Severity::High,
        summary: "Frames without a title.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 4.1.2. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-aria-role",
        severity: Severity::Error,
        summary: "`role` values that ARIA 1.2 does not define.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 4.1.2. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-aria-attribute",
        severity: Severity::Error,
        summary: "`aria-*` attributes that ARIA 1.2 does not define.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 4.1.2. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-aria-reference",
        severity: Severity::Error,
        summary: "ARIA references to ids that do not exist in the page.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 1.3.1. Covers `aria-labelledby`, `aria-describedby`, `aria-controls` and the other id-reference attributes. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-aria-hidden-focusable",
        severity: Severity::High,
        summary: "Focusable elements inside `aria-hidden=true`.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 4.1.2. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-duplicate-id",
        severity: Severity::Warning,
        summary: "Duplicate ids that a label or ARIA attribute points to.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 4.1.1 (obsolete in WCAG 2.2, kept because the reference becomes ambiguous). Duplicates nobody points to are not reported. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-tabindex",
        severity: Severity::High,
        summary: "Positive `tabindex` values.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 2.4.3. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-viewport-zoom",
        severity: Severity::High,
        summary: "The viewport meta tag prevents zooming.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 1.4.4. `user-scalable=no` or `maximum-scale` below 2. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-video-captions",
        severity: Severity::High,
        summary: "Videos without a captions or subtitles track.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 1.2.2. Only `<video>` with no `<track kind=captions|subtitles>`; embedded players in frames need a manual check. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-meta-refresh",
        severity: Severity::High,
        summary: "The page refreshes or redirects after a delay.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 2.2.1. A refresh with delay 0 is accepted. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-motion",
        severity: Severity::High,
        summary: "Obsolete `<marquee>` or `<blink>` elements.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 2.2.2. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "a11y-static-svg-name",
        severity: Severity::High,
        summary: "`svg[role=img]` without a name.",
        explanation: "Static check on the HTML as served (`auditor static`); no styles or scripts are applied, so hidden-by-CSS content is not judged. WCAG 1.1.1. Evidence lists up to ten nodes with selector, line and opening tag.",
    },
    Rule {
        id: "csp-static-blocked",
        severity: Severity::High,
        summary: "The page's Content Security Policy would block a resource or inline code found in its HTML.",
        explanation: "Static inventory: every `script`, `link`, `img`, `iframe`, inline block and attribute in the served HTML is evaluated against the policies of the response (and `<meta>`). `enforce` means an enforced policy refuses it (high); `report-only` comes from a Report-Only policy or the candidate given with `--csp-file` (low). Resources that scripts add at run time are not visible here; see `auditor dynamic`.",
    },
    Rule {
        id: "js-duplicate-url",
        severity: Severity::Warning,
        summary: "The same script URL is loaded more than once on a page.",
        explanation: "The browser downloads it once but parses and runs it each time.",
    },
    Rule {
        id: "js-duplicate-library",
        severity: Severity::Warning,
        summary: "The same library is loaded from more than one URL on a page (high for jQuery).",
        explanation: "Recognised from the script URL (file name, CDN path, `@version` or `?ver=`). Two copies make the second replace the global and drop what was registered on the first, even at the same version; a `slim` and a full build count as different. Evidence lists the URLs and versions.",
    },
    Rule {
        id: "js-unused-script",
        severity: Severity::Low,
        summary: "A script is loaded on a page where its feature does not appear.",
        explanation: "Rules map a script URL fragment to markers that must appear in the page (`crates/static/data/script-markers.json`, extendable with `--script-rules`). The download and execution are waste when none is present.",
    },
    Rule {
        id: "js-version-drift",
        severity: Severity::Warning,
        summary: "One library appears in several versions across the site.",
        explanation: "Aggregated over the audited pages: usually a template that was updated on some pages only.",
    },
    Rule {
        id: "html-target-blank",
        severity: Severity::Low,
        summary: "Links open a new tab without `rel=noopener`.",
        explanation: "Only external links count. Modern browsers imply `noopener`, so this matters for older ones and for `window.opener` on `noreferrer`-less policies.",
    },
    Rule {
        id: "sec-sri-missing",
        severity: Severity::Low,
        summary: "A third-party script or stylesheet has no `integrity` hash.",
        explanation: "Subresource Integrity stops a compromised CDN from changing what the page runs. Third party means another registrable domain than the page.",
    },
    Rule {
        id: "html-render-blocking-script",
        severity: Severity::Warning,
        summary: "A script in `<head>` blocks rendering.",
        explanation: "Parser-blocking scripts (no `async`, `defer` or `type=module`) delay first paint. Static counterpart of `perf-render-blocking`.",
    },
    Rule {
        id: "html-img-dimensions",
        severity: Severity::Low,
        summary: "Images without `width` and `height` attributes.",
        explanation: "The browser cannot reserve space before the image loads, so the layout shifts. Static counterpart of `perf-image-dimensions`.",
    },
    Rule {
        id: "html-lcp-lazy",
        severity: Severity::Warning,
        summary: "The first image in the document is lazy-loaded.",
        explanation: "It is usually the largest contentful paint element, and lazy loading delays it. Heuristic: the first visible `<img>` outside `<head>`. Static counterpart of `perf-lcp-lazy`.",
    },
    Rule {
        id: "html-mixed-content",
        severity: Severity::High,
        summary: "An https page references http resources.",
        explanation: "Active content (scripts, stylesheets, frames, objects) is blocked by browsers (high); passive content (images, media) is loaded with a warning (warning).",
    },
    Rule {
        id: "seo-description-missing",
        severity: Severity::Low,
        summary: "The page has no meta description.",
        explanation: "Search engines build snippets from it.",
    },
    Rule {
        id: "seo-canonical-missing",
        severity: Severity::Low,
        summary: "The page has no canonical URL.",
        explanation: "Without `<link rel=canonical>` duplicates of the page (parameters, trailing slashes) compete with it.",
    },
    Rule {
        id: "seo-h1-missing",
        severity: Severity::Warning,
        summary: "The page has no visible, non-empty `<h1>`.",
        explanation: "The main heading states the topic to users and crawlers.",
    },
    Rule {
        id: "seo-h1-multiple",
        severity: Severity::Low,
        summary: "The page has more than one `<h1>`.",
        explanation: "Evidence lists the extra headings.",
    },
    Rule {
        id: "seo-noindex",
        severity: Severity::Info,
        summary: "The page asks not to be indexed.",
        explanation: "From `<meta name=robots|googlebot>` or the `X-Robots-Tag` header. Reported so unintended `noindex` (a staging leftover) is visible.",
    },
    Rule {
        id: "seo-title-duplicate",
        severity: Severity::Low,
        summary: "The same title is used on several pages.",
        explanation: "Aggregated across the crawl; the 50 most repeated titles are listed.",
    },
    Rule {
        id: "seo-description-duplicate",
        severity: Severity::Low,
        summary: "The same meta description is used on several pages.",
        explanation: "Aggregated across the crawl; the 50 most repeated descriptions are listed.",
    },
    Rule {
        id: "header-hsts-missing",
        severity: Severity::Warning,
        summary: "https pages are served without `Strict-Transport-Security`.",
        explanation: "One finding for the crawl, with the number of pages. Without it, the first visit and downgrade attacks are not protected.",
    },
    Rule {
        id: "header-nosniff-missing",
        severity: Severity::Low,
        summary: "Pages are served without `X-Content-Type-Options: nosniff`.",
        explanation: "One finding for the crawl, with the number of pages.",
    },
    Rule {
        id: "header-referrer-policy-missing",
        severity: Severity::Low,
        summary: "Pages are served without a `Referrer-Policy`.",
        explanation: "One finding for the crawl. Browsers default to `strict-origin-when-cross-origin`, but an explicit policy is stable.",
    },
    Rule {
        id: "header-frame-protection-missing",
        severity: Severity::Warning,
        summary: "Pages can be framed by any site.",
        explanation: "Neither `X-Frame-Options` nor a CSP `frame-ancestors` directive was sent; the page is open to clickjacking.",
    },
    Rule {
        id: "runtime-js-exception",
        severity: Severity::High,
        summary: "The page throws uncaught errors or unhandled promise rejections.",
        explanation: "Captured by listeners installed before any page script runs. Evidence has message, file and line. Errors in third-party scripts count: they still break features.",
    },
    Rule {
        id: "runtime-console-error",
        severity: Severity::Warning,
        summary: "The page calls `console.error`.",
        explanation: "Applications log recoverable problems this way; each message is worth reading.",
    },
    Rule {
        id: "runtime-subresource-error",
        severity: Severity::Warning,
        summary: "A subresource failed to load or answered 4xx/5xx.",
        explanation: "Blocked-by-policy requests are not counted (see `csp-violation`). High when a same-site script, stylesheet, frame or API call answers 4xx/5xx; warning for the rest, including requests that never got an answer (they may be the audit machine's network, so repeat from another network before acting).",
    },
    Rule {
        id: "runtime-image-oversized",
        severity: Severity::Low,
        summary: "An image is much larger than it is displayed.",
        explanation: "Natural width more than twice the rendered width (at the device pixel ratio) and at least 200,000 wasted pixels. Warning from three images.",
    },
    Rule {
        id: "perf-cls-source",
        severity: Severity::Info,
        summary: "Elements that caused layout shifts.",
        explanation: "Adds the shifting elements to a CLS value: the first three nodes of each shift of at least 0.01, measured in the unthrottled inspection load. Reported when the shifts add up to 0.05.",
    },
    Rule {
        id: "runtime-js-unused",
        severity: Severity::Low,
        summary: "A script leaves most of its code unused after load.",
        explanation: "Precise coverage over the load: at least 50 KB unused and at least half of the file. Code used only after interaction counts as unused, so this is a lead, not a verdict.",
    },
    Rule {
        id: "runtime-css-unused",
        severity: Severity::Low,
        summary: "A stylesheet leaves most of its rules unused after load.",
        explanation: "Bytes of the stylesheet not covered by a rule that matched an element during the load: at least 30 KB and at least 60% of the file. Comments and whitespace count as unused; rules for interactions or other pages too.",
    },
    Rule {
        id: "runtime-mixed-content",
        severity: Severity::High,
        summary: "The browser reported mixed content.",
        explanation: "From the browser's own issue log. High when a resource was blocked, warning when it loaded with a warning; automatic upgrades to https are not reported.",
    },
    Rule {
        id: "runtime-deprecation",
        severity: Severity::Low,
        summary: "The page uses browser features that are deprecated.",
        explanation: "From the browser's own issue log; the evidence names the features.",
    },
    Rule {
        id: "broken-anchor",
        severity: Severity::Warning,
        summary: "A link points to an anchor (`#id`) that does not exist.",
        explanation: "Checked against the ids and `<a name>` of the page; for links to other pages of the crawl, against that page's ids once the crawl finishes. Fragments that routers or text directives use (`#!`, `#/`, `#:~:`) and `#top` are ignored. Links to pages outside the crawl cannot be checked.",
    },
    Rule {
        id: "html-empty-anchor",
        severity: Severity::Warning,
        summary: "A link goes to `#` (or `javascript:void(0)`) and nothing on the page seems to handle it.",
        explanation: "Heuristic: the link has no role, ARIA state, `data-*` attribute, `onclick`, page-builder widget class, and no inline script names its id or classes. A script loaded from a file may still handle it, so check the click; if it does nothing, point the link to a section or make it a real button.",
    },
    Rule {
        id: "runtime-click-error",
        severity: Severity::High,
        summary: "Clicking a button or link throws a script error.",
        explanation: "Found by clicking up to 25 visible buttons, role=button elements, pointer-cursor elements and `#` links on the loaded page, one after another. Side effects are blocked while it runs: non-GET requests, beacons, `window.open` and form submissions never leave the page, and elements that look destructive (log out, delete, pay, submit, download) are skipped. Evidence names the element and the error.",
    },
    Rule {
        id: "include-unmatched",
        severity: Severity::Info,
        summary: "An `--include` pattern matched no page.",
        explanation: "Patterns are matched against the sitemap pages and the `--url` pages; an entry that names one page exactly (a URL, or a path under the scope) is audited even when no sitemap lists it.",
    },
    Rule {
        id: "a11y-<axe-rule>",
        severity: Severity::Warning,
        summary: "An accessibility rule of axe-core failed.",
        explanation: "One rule id per axe rule, `a11y-` plus the axe id (for example `a11y-image-alt`). Severity follows the axe impact: minor is low, moderate is warning, serious is high, critical is error. `evidence` lists up to ten failing nodes with selector and HTML, and the help URL. axe-core runs in the loaded page; checks that need human review (`incomplete`) are only counted.",
    },
    Rule {
        id: "page-not-captured",
        severity: Severity::Warning,
        summary: "The browser could not load the page.",
        explanation: "Navigation error, timeout or browser failure; the evidence names it.",
    },
    Rule {
        id: "invalid-sitemap",
        severity: Severity::Error,
        summary: "A sitemap could not be parsed.",
        explanation: "The document is not valid XML or its root is neither `urlset` nor `sitemapindex`. Gzip-compressed sitemaps are not supported yet.",
    },
];

pub fn get(id: &str) -> Option<&'static Rule> {
    RULES
        .iter()
        .find(|r| r.id == id)
        // Every axe rule shares one documentation entry.
        .or_else(|| {
            id.starts_with("a11y-")
                .then(|| RULES.iter().find(|r| r.id == "a11y-<axe-rule>"))
                .flatten()
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_unique() {
        let mut ids: Vec<_> = RULES.iter().map(|r| r.id).collect();
        ids.sort_unstable();
        let n = ids.len();
        ids.dedup();
        assert_eq!(n, ids.len());
    }
}
