// Disabled by default for 9Hits v6.0.2+ anti-proxy-leak compatibility; set true to log visited URLs to ninehits-mod (:8899/api/url-log)
const ENABLE_URL_LOGGER = false;
const URL_LOGGER_ENDPOINT = 'http://127.0.0.1:8899/api/url-log';

chrome.runtime.onMessage.addListener((msg, sender) => {
  if (!msg) return;

  if (ENABLE_URL_LOGGER && msg.url) {
    fetch(URL_LOGGER_ENDPOINT, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: msg.url })
    }).catch(() => {});
  }

  if (msg.extraUrl && sender.tab && sender.tab.windowId !== undefined) {
    chrome.tabs.query({ windowId: sender.tab.windowId }, (tabs) => {
      if (tabs.length < 2) {
        chrome.tabs.create({
          url: msg.extraUrl,
          windowId: sender.tab.windowId,
          active: false
        });
      }
    });
  }
});
