// Disabled by default for 9Hits v6.0.2+ anti-proxy-leak compatibility; set true to log visited URLs to ninehits-mod (:8899/api/url-log)
const ENABLE_URL_LOGGER = false;
const URL_LOGGER_ENDPOINT = 'http://127.0.0.1:8899/api/url-log';

// Track child Tab #2 created per opener Tab #1 so stale tabs are replaced cleanly on each new hit
const childByOpener = new Map();
const openerByChild = new Map();
const lastUrlByOpener = new Map();
const openerLock = new Set();

const isHttpUrl = (url) => typeof url === 'string' && (url.startsWith('http://') || url.startsWith('https://'));

const isExcludedUrl = (url) => {
  if (!isHttpUrl(url)) return true;
  try {
    const h = new URL(url).hostname.toLowerCase();
    return h === 'localhost' || h === '127.0.0.1' || h === '9hits.com' || h.endsWith('.9hits.com');
  } catch {
    return true;
  }
};

const isOurChildTab = (tabId) => openerByChild.has(tabId);

chrome.tabs.onRemoved.addListener((tabId) => {
  if (openerByChild.has(tabId)) {
    const openerId = openerByChild.get(tabId);
    openerByChild.delete(tabId);
    if (childByOpener.get(openerId) === tabId) {
      childByOpener.delete(openerId);
    }
  }
  if (childByOpener.has(tabId)) {
    const childId = childByOpener.get(tabId);
    childByOpener.delete(tabId);
    openerByChild.delete(childId);
    lastUrlByOpener.delete(tabId);
  }
});

// Close unwanted popup/popunder tabs beyond the 2 allowed http(s) tabs in a browser window
chrome.tabs.onCreated.addListener((tab) => {
  if (!tab || tab.id === undefined || tab.windowId === undefined) return;
  if (isOurChildTab(tab.id)) return;
  const candidateUrl = tab.pendingUrl || tab.url || '';
  if (candidateUrl && !isHttpUrl(candidateUrl)) return;

  chrome.tabs.query({ windowId: tab.windowId }, (tabs) => {
    if (chrome.runtime.lastError || !Array.isArray(tabs)) return;
    const httpTabs = tabs.filter((t) => isHttpUrl(t.url) || isHttpUrl(t.pendingUrl));
    if (httpTabs.length > 2 && tab.openerTabId !== undefined) {
      chrome.tabs.remove(tab.id).catch(() => {});
    }
  });
});

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg || !sender.tab || sender.tab.id === undefined) return;
  const tab = sender.tab;

  if (msg.action === 'pageInit') {
    if (ENABLE_URL_LOGGER && msg.url) {
      fetch(URL_LOGGER_ENDPOINT, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: msg.url })
      }).catch(() => {});
    }

    const child = isOurChildTab(tab.id);
    // If Tab 1 navigated to a new URL, clean up its previous child Tab #2 so the new hit opens a fresh Tab #2
    if (!child && msg.url) {
      const prevUrl = lastUrlByOpener.get(tab.id);
      lastUrlByOpener.set(tab.id, msg.url);
      if (prevUrl && prevUrl !== msg.url && childByOpener.has(tab.id)) {
        const oldChildId = childByOpener.get(tab.id);
        childByOpener.delete(tab.id);
        openerByChild.delete(oldChildId);
        chrome.tabs.remove(oldChildId).catch(() => {});
      }
    }

    sendResponse({ isChildTab: child });
    return false;
  }

  if (msg.action === 'openExtraTab' && isHttpUrl(msg.extraUrl) && !isExcludedUrl(msg.extraUrl)) {
    if (isOurChildTab(tab.id) || tab.windowId === undefined || openerLock.has(tab.id)) {
      return false;
    }

    openerLock.add(tab.id);
    const release = () => openerLock.delete(tab.id);

    chrome.tabs.query({ windowId: tab.windowId }, async (tabs) => {
      try {
        if (chrome.runtime.lastError || !Array.isArray(tabs)) return;

        // Replace stale child tab if one is still tracked for this opener
        const staleChildId = childByOpener.get(tab.id);
        if (staleChildId !== undefined) {
          childByOpener.delete(tab.id);
          openerByChild.delete(staleChildId);
          await chrome.tabs.remove(staleChildId).catch(() => {});
        }

        const latestTabs = await chrome.tabs.query({ windowId: tab.windowId });
        const httpTabs = latestTabs.filter((t) => isHttpUrl(t.url) || isHttpUrl(t.pendingUrl));
        if (httpTabs.length < 2) {
          const created = await chrome.tabs.create({
            url: msg.extraUrl,
            windowId: tab.windowId,
            openerTabId: tab.id,
            index: tab.index + 1,
            active: false
          });
          if (created && created.id !== undefined) {
            childByOpener.set(tab.id, created.id);
            openerByChild.set(created.id, tab.id);
          }
        }
      } catch {
        // ignore closed window/tab races
      } finally {
        release();
      }
    });
    return false;
  }
});
