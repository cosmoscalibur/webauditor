//! JavaScript injected into audited pages.

/// Installed before any page script runs, on every navigation. Records the
/// performance entries and CSP violations that cannot be read afterwards.
pub const INIT_SCRIPT: &str = r#"
(() => {
  if (window.__auditor) return;
  const a = (window.__auditor = {
    lcp: null, lcpEl: null, clsSession: { value: 0, first: 0, last: 0 }, clsMax: 0,
    fcp: null, longtasks: [], violations: [], errors: [], shifts: [],
  });
  const brief = (v) => String(v && v.message ? v.message : v).slice(0, 300);
  const addError = (e) => { if (a.errors.length < 30) a.errors.push(e); };
  window.addEventListener('error', (ev) => {
    // Resource load errors are reported through the network log, not here.
    if (ev.target && ev.target !== window) return;
    addError({ type: 'exception', message: brief(ev.error || ev.message), source: ev.filename || null, line: ev.lineno || null });
  });
  window.addEventListener('unhandledrejection', (ev) => addError({ type: 'rejection', message: brief(ev.reason), source: null, line: null }));
  for (const level of ['error']) {
    const original = console[level];
    console[level] = function (...args) {
      addError({ type: 'console', message: args.map(brief).join(' ').slice(0, 300), source: null, line: null });
      return original.apply(this, args);
    };
  }
  const describe = (n) => {
    if (!n || !n.tagName) return null;
    let s = n.tagName.toLowerCase();
    if (n.id) s += '#' + n.id; else if (n.classList && n.classList[0]) s += '.' + n.classList[0];
    return s;
  };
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
      if (e.value >= 0.01 && a.shifts.length < 10) {
        a.shifts.push({ value: e.value, at: e.startTime, nodes: (e.sources || []).map((s) => describe(s.node)).filter(Boolean).slice(0, 3) });
      }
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
    const oversized = [...document.images]
      .filter((i) => i.complete && i.naturalWidth > 0)
      .map((i) => {
        const w = i.getBoundingClientRect().width * (window.devicePixelRatio || 1);
        return { src: (i.currentSrc || i.src || '').slice(0, 200), natural: i.naturalWidth, naturalH: i.naturalHeight, rendered: Math.round(w), w };
      })
      .filter((i) => i.w >= 16 && i.natural / i.w > 2 && i.natural * i.naturalH - i.w * (i.w * i.naturalH / i.natural) > 200000)
      .map(({ w, ...rest }) => rest)
      .slice(0, 20);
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
      preloads, meta, violations: a.violations, errors: a.errors, shifts: a.shifts, oversized,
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

/// Limits of the click probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeConfig {
    pub max_clicks: usize,
    /// Case-insensitive substrings, or `regex:<re>`, matched against a control's
    /// text, id, classes, selector and link; matching controls are not clicked.
    pub exclude: Vec<String>,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        ProbeConfig {
            max_clicks: 25,
            exclude: Vec::new(),
        }
    }
}

/// Clicks a bounded number of safe-looking controls and reports the script
/// errors each click raised, and what it left alone. Side effects are blocked.
pub fn probe_script(cfg: &ProbeConfig) -> String {
    let config = serde_json::json!({ "max": cfg.max_clicks, "exclude": cfg.exclude });
    PROBE.replacen("__CONFIG__", &config.to_string(), 1)
}

const PROBE: &str = r#"
(async () => {
  const CFG = __CONFIG__;
  const a = window.__auditor;
  if (!a) return JSON.stringify({ clicked: 0, results: [], skipped: [], blocked: 0 });
  const danger = /(log ?out|sign ?out|cerrar sesi|salir|delete|eliminar|borrar|remove|quitar|pagar|\bpay\b|comprar|\bbuy\b|checkout|submit|enviar|download|descargar|unsubscribe|cancel|compartir|\bshare\b)/i;
  const excluded = CFG.exclude.map((e) => (e.startsWith('regex:') ? new RegExp(e.slice(6), 'i') : e.toLowerCase()));
  const isExcluded = (hay) => excluded.some((e) => (typeof e === 'string' ? hay.toLowerCase().includes(e) : e.test(hay)));
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  // Nothing may leave the page while the controls are exercised.
  const blocked = [];
  const origFetch = window.fetch;
  window.fetch = function (input, init) {
    const m = ((init && init.method) || (input && input.method) || 'GET').toUpperCase();
    if (m !== 'GET' && m !== 'HEAD') { blocked.push(m); return new Promise(() => {}); }
    return origFetch.apply(this, arguments);
  };
  const origOpen = XMLHttpRequest.prototype.open, origSend = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.open = function (m) { this.__m = String(m || 'GET').toUpperCase(); return origOpen.apply(this, arguments); };
  XMLHttpRequest.prototype.send = function () {
    if (this.__m && this.__m !== 'GET' && this.__m !== 'HEAD') { blocked.push(this.__m); return; }
    return origSend.apply(this, arguments);
  };
  navigator.sendBeacon = () => true;
  window.open = () => null;
  document.addEventListener('submit', (e) => e.preventDefault(), true);
  const describe = (n) => {
    const part = (e) => {
      let s = e.tagName.toLowerCase();
      if (e.id) return s + '#' + e.id;
      if (e.classList && e.classList[0]) s += '.' + e.classList[0];
      return s;
    };
    const parts = []; let e = n;
    for (let i = 0; e && e.tagName && i < 3; i++, e = e.parentElement) parts.unshift(part(e));
    return parts.join(' > ');
  };
  const visible = (el) => {
    const r = el.getBoundingClientRect();
    const cs = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && cs.visibility !== 'hidden' && cs.display !== 'none';
  };
  const label = (el) => (el.getAttribute('aria-label') || el.textContent || el.getAttribute('title') || '').replace(/\s+/g, ' ').trim().slice(0, 60);
  const seen = new Set(), picked = [], skipped = [];
  const skip = (el, text, reason) => { if (skipped.length < 40) skipped.push({ selector: describe(el), text, reason }); };
  for (const el of document.querySelectorAll('body *')) {
    const tag = el.tagName.toLowerCase();
    if (['script', 'style', 'svg', 'path', 'input', 'select', 'textarea', 'option', 'form', 'iframe'].includes(tag)) continue;
    let candidate = false;
    if (tag === 'a') {
      const href = (el.getAttribute('href') || '').trim();
      candidate = href === '#' || href.startsWith('#') || /^javascript:/i.test(href);
    } else if (tag === 'button' || el.getAttribute('role') === 'button') {
      candidate = true;
    } else {
      const cs = getComputedStyle(el);
      // The topmost element showing a pointer cursor is the one that handles the click.
      candidate = cs.cursor === 'pointer' && !(el.parentElement && getComputedStyle(el.parentElement).cursor === 'pointer');
    }
    if (!candidate || el.disabled || el.closest('form, nav a, [aria-hidden=true]') || !visible(el)) continue;
    if ((el.getAttribute('type') || '').match(/^(submit|reset)$/i)) continue;
    const text = label(el);
    const fingerprint = describe(el) + '|' + text.slice(0, 30);
    if (seen.has(fingerprint)) continue;
    seen.add(fingerprint);
    const hay = [text, el.id, el.className, describe(el), el.getAttribute('href') || ''].join(' ');
    if (danger.test(hay)) { skip(el, text, 'destructive'); continue; }
    if (isExcluded(hay)) { skip(el, text, 'excluded'); continue; }
    if (picked.length >= CFG.max) { skip(el, text, 'limit'); continue; }
    picked.push([el, text]);
  }
  const results = [];
  for (const [el, text] of picked) {
    const before = a.errors.length, hash = location.hash;
    try { el.click(); } catch (e) { a.errors.push({ type: 'exception', message: String(e && e.message || e).slice(0, 300), source: null, line: null }); }
    await sleep(150);
    results.push({
      selector: describe(el), text,
      errors: a.errors.slice(before).map((e) => ({ type: e.type, message: e.message, source: e.source, line: e.line })),
      hashChange: location.hash !== hash ? location.hash : null,
    });
  }
  return JSON.stringify({ clicked: picked.length, skipped, blocked: blocked.length, results });
})()
"#;
