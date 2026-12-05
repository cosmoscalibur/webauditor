//! JavaScript injected into audited pages.

/// Installed before any page script runs, on every navigation. Records the
/// performance entries and CSP violations that cannot be read afterwards.
pub const INIT_SCRIPT: &str = r#"
(() => {
  if (window.__auditor) return;
  const a = (window.__auditor = {
    lcp: null, lcpEl: null, clsSession: { value: 0, first: 0, last: 0 }, clsMax: 0,
    fcp: null, longtasks: [], violations: [],
  });
  const observe = (type, onEntries) => {
    try {
      new PerformanceObserver((list) => onEntries(list.getEntries())).observe({ type, buffered: true });
    } catch (e) {}
  };
  observe('largest-contentful-paint', (entries) => {
    for (const e of entries) {
      a.lcp = e.startTime;
      const el = e.element;
      a.lcpEl = {
        tag: el ? el.tagName.toLowerCase() : null,
        url: e.url || null,
        loading: el ? el.getAttribute('loading') : null,
        fetchpriority: el ? el.getAttribute('fetchpriority') : null,
      };
    }
  });
  observe('layout-shift', (entries) => {
    for (const e of entries) {
      if (e.hadRecentInput) continue;
      const s = a.clsSession;
      if (s.value && e.startTime - s.last < 1000 && e.startTime - s.first < 5000) {
        s.value += e.value;
        s.last = e.startTime;
      } else {
        s.value = e.value;
        s.first = s.last = e.startTime;
      }
      if (s.value > a.clsMax) a.clsMax = s.value;
    }
  });
  observe('paint', (entries) => {
    for (const e of entries) if (e.name === 'first-contentful-paint') a.fcp = e.startTime;
  });
  observe('longtask', (entries) => {
    for (const e of entries) a.longtasks.push([e.startTime, e.duration]);
  });
  document.addEventListener('securitypolicyviolation', (e) => {
    a.violations.push({
      violated: e.violatedDirective, effective: e.effectiveDirective, blocked: e.blockedURI,
      disposition: e.disposition, sourceFile: e.sourceFile || null, line: e.lineNumber || null,
    });
  });
  window.__auditorCollect = () => {
    const nav = performance.getEntriesByType('navigation')[0] || {};
    const resources = performance.getEntriesByType('resource').map((r) => ({
      name: r.name, type: r.initiatorType, start: r.startTime, duration: r.duration,
      transfer: r.transferSize, protocol: r.nextHopProtocol, blocking: r.renderBlockingStatus === 'blocking',
    }));
    const noDims = [...document.images]
      .filter((i) => !i.hasAttribute('width') || !i.hasAttribute('height'))
      .map((i) => ({ src: (i.currentSrc || i.src || '').slice(0, 200), html: i.outerHTML.slice(0, 200) }));
    const blockingScripts = [...document.querySelectorAll('head script[src]:not([async]):not([defer]):not([type=module])')]
      .map((s) => s.src);
    let fontFaces = 0, fontNoDisplay = 0, skipped = 0;
    for (const sheet of document.styleSheets) {
      let rules;
      try { rules = sheet.cssRules; } catch (e) { skipped++; continue; }
      for (const r of rules) {
        if (r.type === 5) {
          fontFaces++;
          if (!r.style.getPropertyValue('font-display')) fontNoDisplay++;
        }
      }
    }
    const preloads = [...document.querySelectorAll('link[rel~=preload]')]
      .map((l) => ({ href: l.href, as: l.getAttribute('as') }));
    const meta = [...document.querySelectorAll('meta[http-equiv]')]
      .filter((m) => m.httpEquiv.toLowerCase() === 'content-security-policy')
      .map((m) => m.content);
    let tbt = null;
    if (a.fcp !== null) {
      tbt = 0;
      for (const [start, duration] of a.longtasks) if (start >= a.fcp) tbt += Math.max(0, duration - 50);
    }
    return JSON.stringify({
      nav: { ttfb: nav.responseStart, load: nav.loadEventEnd, protocol: nav.nextHopProtocol },
      fcp: a.fcp, lcp: a.lcp, lcpEl: a.lcpEl, cls: a.clsMax, tbt,
      resources, imagesWithoutDimensions: noDims, renderBlockingScripts: blockingScripts,
      fonts: { total: fontFaces, withoutDisplay: fontNoDisplay, skippedSheets: skipped },
      preloads, meta, violations: a.violations,
    });
  };
})();
"#;

/// axe-core (MPL-2.0), unmodified. See `data/README.md`.
pub const AXE: &str = include_str!("../data/axe.min.js");

pub const AXE_VERSION: &str = include_str!("../data/AXE-VERSION");

/// Runs axe and returns a compact JSON summary.
pub const AXE_RUN: &str = r#"
axe.run(document, { resultTypes: ['violations', 'incomplete', 'passes', 'inapplicable'] }).then((r) =>
  JSON.stringify({
    version: axe.version,
    violations: r.violations.map((v) => ({
      id: v.id, impact: v.impact, help: v.help, helpUrl: v.helpUrl, tags: v.tags,
      nodes: v.nodes.slice(0, 10).map((n) => ({
        target: n.target, html: (n.html || '').slice(0, 300), summary: n.failureSummary || '',
      })),
      nodeCount: v.nodes.length,
    })),
    incomplete: r.incomplete.length, passes: r.passes.length, inapplicable: r.inapplicable.length,
  })
)
"#;
