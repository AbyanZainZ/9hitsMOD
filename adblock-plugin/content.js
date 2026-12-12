// Make page visually blank without breaking 9Hits timer or page scripts
const blankStyle = document.createElement('style');
blankStyle.textContent = 'html, body { background: #ffffff !important; } body { visibility: hidden !important; } video, audio { display: none !important; }';
(document.head || document.documentElement).appendChild(blankStyle);

// Mute and suppress video/audio play() without breaking player prototypes
try {
  HTMLMediaElement.prototype.play = function () {
    this.muted = true;
    return Promise.resolve();
  };
} catch {}

if (window === window.top && !location.href.startsWith('chrome://')) {
  chrome.runtime.sendMessage({ url: location.href }).catch(() => {});

  // Pick one same-host link after DOM loads and ask background to open tab #2 (max 2 tabs)
  const openSecondTab = () => {
    setTimeout(() => {
      const links = Array.from(document.querySelectorAll('a[href]'));
      const candidate = links.find((a) => {
        try {
          const u = new URL(a.href, location.href);
          return (
            (u.protocol === 'http:' || u.protocol === 'https:') &&
            u.hostname === location.hostname &&
            u.href !== location.href &&
            !u.hash
          );
        } catch {
          return false;
        }
      });
      if (candidate) {
        chrome.runtime.sendMessage({ extraUrl: candidate.href }).catch(() => {});
      }
    }, 1500);
  };

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', openSecondTab, { once: true });
  } else {
    openSecondTab();
  }
}
