const DEFAULT_API_BASE = "http://127.0.0.1:8000";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({
    id: "truthshield-check-link",
    title: "TruthShield AI: Check if this link is safe",
    contexts: ["link"],
  });
  chrome.contextMenus.create({
    id: "truthshield-check-text",
    title: "TruthShield AI: Check if this text is real or fake",
    contexts: ["selection"],
  });
});

async function getApiBase() {
  const { apiBase } = await chrome.storage.sync.get({ apiBase: DEFAULT_API_BASE });
  return (apiBase || DEFAULT_API_BASE).replace(/\/$/, "");
}

function setBadge(riskLevel) {
  if (riskLevel === "high") {
    chrome.action.setBadgeText({ text: "RISK" });
    chrome.action.setBadgeBackgroundColor({ color: "#ea580c" });
  } else if (riskLevel === "medium") {
    chrome.action.setBadgeText({ text: "WARN" });
    chrome.action.setBadgeBackgroundColor({ color: "#ff9933" });
  } else {
    chrome.action.setBadgeText({ text: "OK" });
    chrome.action.setBadgeBackgroundColor({ color: "#0ea5e9" });
  }
}

async function notify(title, message) {
  chrome.notifications.create({
    type: "basic",
    iconUrl: "icons/icon128.png",
    title,
    message,
    priority: 2,
  });
}

chrome.contextMenus.onClicked.addListener(async (info) => {
  const apiBase = await getApiBase();
  try {
    let res;
    if (info.menuItemId === "truthshield-check-link" && info.linkUrl) {
      res = await fetch(`${apiBase}/api/url/check`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          url: info.linkUrl,
          live_check: true,
          save_to_history: true,
        }),
      });
    } else if (info.menuItemId === "truthshield-check-text" && info.selectionText) {
      res = await fetch(`${apiBase}/api/agent/analyze`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          text: info.selectionText,
          content_type: "auto",
          live_url_check: true,
          save_to_history: true,
        }),
      });
    } else {
      return;
    }

    if (!res.ok) {
      throw new Error(`API returned HTTP ${res.status}`);
    }
    const data = await res.json();
    await chrome.storage.local.set({ lastResult: data, lastError: null });
    setBadge(data.risk_level);
    await notify(`TruthShield AI — ${data.verdict}`, data.intimation_message || data.summary);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Could not reach TruthShield AI API.";
    await chrome.storage.local.set({ lastError: msg });
    await notify("TruthShield AI Error", `${msg} (Check API URL in extension popup.)`);
  }
});
