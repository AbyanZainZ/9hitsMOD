// Runs in MAIN world at document_start to hide visuals and block popups/media before page scripts execute.
(() => {
  const host = (location.hostname || '').toLowerCase();
  if (host === 'localhost' || host === '127.0.0.1' || host === '9hits.com' || host.endsWith('.9hits.com')) {
    return;
  }

  const BLANK_STYLE_ID = 'nh-blank-style';
  const injectBlankStyle = () => {
    if (document.getElementById(BLANK_STYLE_ID)) return;
    const style = document.createElement('style');
    style.id = BLANK_STYLE_ID;
    style.textContent =
      'html, body { background: #ffffff !important; color: transparent !important; overflow: hidden !important; }' +
      'body, body * { visibility: hidden !important; opacity: 0 !important; }' +
      'video, audio, img, iframe, canvas, svg, object, embed { display: none !important; }';
    (document.head || document.documentElement)?.appendChild(style);
  };
  injectBlankStyle();

  const noop = () => {};
  try {
    Object.defineProperty(window, 'open', {
      configurable: true,
      writable: true,
      value: () => null
    });
  } catch {}
  try { window.alert = noop; } catch {}
  try { window.confirm = () => false; } catch {}
  try { window.prompt = () => null; } catch {}
  try {
    Object.defineProperty(window, 'onbeforeunload', {
      configurable: true,
      get: () => null,
      set: noop
    });
  } catch {}

  try {
    if (window.Notification) {
      Notification.requestPermission = () => Promise.resolve('denied');
    }
  } catch {}

  try {
    HTMLMediaElement.prototype.play = function () {
      try {
        this.muted = true;
        this.pause();
      } catch {}
      return Promise.resolve();
    };
    HTMLMediaElement.prototype.load = noop;
  } catch {}

  try {
    window.Audio = function () {
      return { play: () => Promise.resolve(), pause: noop, load: noop, muted: true };
    };
  } catch {}

  const stripNode = (node) => {
    if (!node || node.nodeType !== 1) return;
    const tag = node.tagName;
    if (tag === 'VIDEO' || tag === 'AUDIO' || tag === 'SOURCE' || tag === 'OBJECT' || tag === 'EMBED') {
      try { node.removeAttribute('src'); node.remove(); } catch {}
    } else if (tag === 'IFRAME') {
      try { node.src = 'about:blank'; node.remove(); } catch {}
    } else if (tag === 'IMG') {
      try { node.removeAttribute('src'); node.removeAttribute('srcset'); } catch {}
    }
  };

  try {
    const obs = new MutationObserver((mutations) => {
      if (!document.getElementById(BLANK_STYLE_ID)) injectBlankStyle();
      for (const m of mutations) {
        for (const n of m.addedNodes) stripNode(n);
      }
    });
    obs.observe(document.documentElement || document, { childList: true, subtree: true });
    window.addEventListener('nh-stop-observer', () => obs.disconnect(), { once: true });
  } catch {}
})();
