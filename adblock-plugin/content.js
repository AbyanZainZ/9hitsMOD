// Runs in ISOLATED world on top-level http(s) pages: keeps 9Hits timer untouched,
// opens a 2nd background tab (Ctrl+Left-Click equivalent) from Tab 1, then stops loading & blanks DOM.
(() => {
  if (window !== window.top) return;
  const host = (location.hostname || '').toLowerCase();
  if (host === 'localhost' || host === '127.0.0.1' || host === '9hits.com' || host.endsWith('.9hits.com')) {
    return;
  }

  const BLANK_STYLE_ID = 'nh-blank-style';
  const AD_HOST_RE = /(doubleclick|googlesyndication|googleadservices|adnxs|popads|popcash|propellerads|adsterra|hilltopads|exoclick|juicyads|trafficjunky|mgid|taboola|outbrain|monetag|onclkds|clickadu|admaven|adcash|galaksion|richads|1dlvai|cpx24|vafvafnotif|asdfix)/i;

  const ensureBlankStyle = () => {
    if (document.getElementById(BLANK_STYLE_ID)) return;
    const style = document.createElement('style');
    style.id = BLANK_STYLE_ID;
    style.textContent =
      'html, body { background: #ffffff !important; color: transparent !important; overflow: hidden !important; }' +
      'body, body * { visibility: hidden !important; opacity: 0 !important; }' +
      'video, audio, img, iframe, canvas, svg, object, embed { display: none !important; }';
    (document.head || document.documentElement)?.appendChild(style);
  };
  ensureBlankStyle();

  const rootDomain = (h) => {
    const parts = h.toLowerCase().split('.').filter(Boolean);
    return parts.length >= 2 ? parts.slice(-2).join('.') : h.toLowerCase();
  };

  const pickExtraUrl = () => {
    const curRoot = rootDomain(location.hostname);
    const curBase = location.origin + location.pathname + location.search;
    const links = Array.from(document.querySelectorAll('a[href]'));
    let externalFallback = null;

    for (const a of links) {
      const rawHref = (a.getAttribute('href') || '').trim();
      if (!rawHref || rawHref.startsWith('#') || /^(javascript|mailto|tel|data|blob):/i.test(rawHref)) {
        continue;
      }
      try {
        const u = new URL(a.href, location.href);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') continue;
        if (AD_HOST_RE.test(u.hostname)) continue;
        const clean = u.origin + u.pathname + u.search;
        if (clean === curBase) continue;
        if (/\/(logout|signout|log-out|sign-out)\b/i.test(u.pathname)) continue;

        if (u.hostname === location.hostname || rootDomain(u.hostname) === curRoot) {
          return u.href;
        }
        if (!externalFallback) externalFallback = u.href;
      } catch {
        // ignore invalid href
      }
    }

    if (externalFallback) return externalFallback;
    if (location.pathname && location.pathname !== '/') {
      return location.origin + '/';
    }
    return null;
  };

  let stopped = false;
  const stopAndBlank = () => {
    if (stopped) return;
    stopped = true;
    try { window.stop(); } catch {}
    try { window.dispatchEvent(new CustomEvent('nh-stop-observer')); } catch {}
    try {
      ensureBlankStyle();
      const nodes = document.querySelectorAll('script, iframe, video, audio, source, img, object, embed, link[rel="stylesheet"]');
      for (const el of nodes) el.remove();
      if (document.body) document.body.replaceChildren();
    } catch {}
  };

  let isChildTab = false;
  let finalized = false;

  const finalizePage = () => {
    if (finalized) return;
    finalized = true;
    if (!isChildTab) {
      const extraUrl = pickExtraUrl();
      if (extraUrl) {
        chrome.runtime.sendMessage({ action: 'openExtraTab', extraUrl, pageUrl: location.href }).catch(() => {});
      }
    }
    // Slight tick so runtime.sendMessage flushes cleanly before halting document load
    setTimeout(stopAndBlank, 30);
  };

  chrome.runtime
    .sendMessage({ action: 'pageInit', url: location.href })
    .then((resp) => {
      if (resp && resp.isChildTab) {
        isChildTab = true;
        if (document.readyState !== 'loading') finalizePage();
      }
    })
    .catch(() => {});

  if (document.readyState === 'interactive' || document.readyState === 'complete') {
    setTimeout(finalizePage, 100);
  } else {
    document.addEventListener('DOMContentLoaded', () => finalizePage(), { once: true });
    setTimeout(finalizePage, 1200);
  }
})();
