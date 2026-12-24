const DEFAULT_API_BASE = "http://127.0.0.1:8000";
const DEFAULT_WEB_BASE = "http://localhost:3000";

const checkCurrentTabBtn = document.getElementById("checkCurrentTab");
const analyzeBtn = document.getElementById("analyzeBtn");
const openWebBtn = document.getElementById("openWebBtn");
const inputBox = document.getElementById("inputBox");
const statusEl = document.getElementById("status");
const resultCard = document.getElementById("resultCard");
const alertBanner = document.getElementById("alertBanner");
const verdictPill = document.getElementById("verdictPill");
const riskScore = document.getElementById("riskScore");
const summaryText = document.getElementById("summaryText");
const findingsList = document.getElementById("findingsList");
const apiBaseInput = document.getElementById("apiBaseInput");
const webBaseInput = document.getElementById("webBaseInput");
const saveSettingsBtn = document.getElementById("saveSettings");
const themeToggleBtn = document.getElementById("themeToggle");

function applyExtTheme(dark) {
  document.body.classList.toggle("dark", dark);
  if (themeToggleBtn) {
    themeToggleBtn.textContent = dark ? "☀" : "☾";
    themeToggleBtn.title = dark ? "Switch to light mode" : "Switch to dark mode";
  }
}

if (themeToggleBtn) {
  themeToggleBtn.addEventListener("click", async () => {
    const nextDark = !document.body.classList.contains("dark");
    applyExtTheme(nextDark);
    await chrome.storage.sync.set({ theme: nextDark ? "dark" : "light" });
  });
}

function setStatus(message, isError = false) {
  statusEl.textContent = message;
  statusEl.classList.remove("hidden");
  statusEl.classList.toggle("error", isError);
}

function clearStatus() {
  statusEl.classList.add("hidden");
}

function renderResult(data) {
  clearStatus();
  resultCard.classList.remove("hidden");

  alertBanner.className = `alert-banner alert-${data.risk_level}`;
  alertBanner.textContent = data.intimation_message || data.verdict;

  verdictPill.textContent = `${data.verdict} (${data.content_type})`;
  riskScore.textContent = `Risk ${data.risk_score}/100`;
  summaryText.textContent = data.summary;

  findingsList.innerHTML = "";
  const urlFindings =
    data.url_checks && data.url_checks.length > 0
      ? data.url_checks[0].findings
      : [];
  const signalTitles = (data.signals || []).map((s) => `${s.title}: ${s.evidence}`);
  const combined = [...urlFindings, ...signalTitles].slice(0, 4);

  for (const item of combined) {
    const li = document.createElement("li");
    li.textContent = item;
    findingsList.appendChild(li);
  }

  if (data.risk_level === "high") {
    chrome.action.setBadgeText({ text: "RISK" });
    chrome.action.setBadgeBackgroundColor({ color: "#ea580c" });
  } else if (data.risk_level === "medium") {
    chrome.action.setBadgeText({ text: "WARN" });
    chrome.action.setBadgeBackgroundColor({ color: "#ff9933" });
  } else {
    chrome.action.setBadgeText({ text: "OK" });
    chrome.action.setBadgeBackgroundColor({ color: "#0ea5e9" });
  }
}

async function getConfig() {
  const cfg = await chrome.storage.sync.get({
    apiBase: DEFAULT_API_BASE,
    webBase: DEFAULT_WEB_BASE,
  });
  return {
    apiBase: (cfg.apiBase || DEFAULT_API_BASE).replace(/\/$/, ""),
    webBase: (cfg.webBase || DEFAULT_WEB_BASE).replace(/\/$/, ""),
  };
}

async function callApi(endpoint, body) {
  const { apiBase } = await getConfig();
  setStatus("Analyzing with TruthShield AI...");
  checkCurrentTabBtn.disabled = true;
  analyzeBtn.disabled = true;
  try {
    const res = await fetch(`${apiBase}${endpoint}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    if (!res.ok) {
      throw new Error(`API error (${res.status}). Is FastAPI running at ${apiBase}?`);
    }
    const data = await res.json();
    await chrome.storage.local.set({ lastResult: data, lastError: null });
    renderResult(data);
  } catch (err) {
    const msg =
      err instanceof Error
        ? err.message
        : `Could not reach TruthShield API at ${apiBase}.`;
    setStatus(msg, true);
  } finally {
    checkCurrentTabBtn.disabled = false;
    analyzeBtn.disabled = false;
  }
}

checkCurrentTabBtn.addEventListener("click", async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  if (!tab?.url || !/^https?:/i.test(tab.url)) {
    setStatus("Open an http:// or https:// webpage to scan its URL.", true);
    return;
  }
  await callApi("/api/url/check", {
    url: tab.url,
    live_check: true,
    save_to_history: true,
  });
});

analyzeBtn.addEventListener("click", async () => {
  const value = inputBox.value.trim();
  if (!value) {
    setStatus("Paste a URL, email, or text snippet first.", true);
    return;
  }
  const looksLikeUrl = /^https?:\/\/\S+$/i.test(value) || (/^[^\s]+\.[^\s]{2,}$/.test(value) && !value.includes(" "));
  if (looksLikeUrl) {
    await callApi("/api/url/check", {
      url: value,
      live_check: true,
      save_to_history: true,
    });
  } else {
    await callApi("/api/agent/analyze", {
      text: value,
      content_type: "auto",
      live_url_check: true,
      save_to_history: true,
    });
  }
});

openWebBtn.addEventListener("click", async () => {
  const { webBase } = await getConfig();
  chrome.tabs.create({ url: webBase });
});

saveSettingsBtn.addEventListener("click", async () => {
  await chrome.storage.sync.set({
    apiBase: apiBaseInput.value.trim() || DEFAULT_API_BASE,
    webBase: webBaseInput.value.trim() || DEFAULT_WEB_BASE,
  });
  setStatus("Saved server settings.");
});

(async () => {
  const cfg = await getConfig();
  apiBaseInput.value = cfg.apiBase;
  webBaseInput.value = cfg.webBase;

  const { theme } = await chrome.storage.sync.get({ theme: "light" });
  applyExtTheme(theme === "dark");

  const { lastResult, lastError } = await chrome.storage.local.get([
    "lastResult",
    "lastError",
  ]);
  if (lastResult) renderResult(lastResult);
  if (lastError) setStatus(lastError, true);
})();
