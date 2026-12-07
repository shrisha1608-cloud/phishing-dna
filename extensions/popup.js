let latest = null;
let cachedData = null;
const $ = id => document.getElementById(id);

async function currentTab() {
  return (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
}

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

function isGmail(tab) {
  try {
    const host = new URL(tab?.url || "").hostname;
    return host === "mail.google.com" || host.endsWith(".mail.google.com");
  } catch {
    return false;
  }
}

async function loadSettings() {
  try {
    const res = await chrome.runtime.sendMessage({ type: "GET_SETTINGS" });
    if (res?.ok && res.settings) {
      $("optDns").checked = Boolean(res.settings.dnsLookupsEnabled);
      $("optRdap").checked = Boolean(res.settings.rdapEnabled);
    }
  } catch {}
}

async function saveSettings() {
  try {
    await chrome.runtime.sendMessage({
      type: "SET_SETTINGS",
      settings: {
        dnsLookupsEnabled: $("optDns").checked,
        rdapEnabled: $("optRdap").checked
      }
    });
    $("status").textContent = "Lookup settings saved. Re-run Analyze Email to apply.";
  } catch {}
}

async function extract() {
  const tab = await currentTab();
  try {
    const data = await chrome.tabs.sendMessage(tab.id, {
      type: "EXTRACT_EMAIL",
      message_index: $("messageSelect").value === "" ? undefined : Number($("messageSelect").value)
    });
    if (data?.source_hint === "error" && isGmail(tab)) data.content_script_unavailable = true;
    return data;
  } catch {
    return {
      sender: "",
      subject: tab?.title || "",
      body: "",
      links: [],
      link_texts: [],
      attachments: [],
      raw_headers: "",
      source_hint: "fallback",
      content_script_unavailable: isGmail(tab)
    };
  }
}

function setLoading(v) {
  $("analyze").disabled = v;
  $("loading").classList.toggle("hidden", !v);
}

function showError(msg) {
  const el = $("error");
  el.textContent = msg;
  el.classList.remove("hidden");
}

function showContentScriptError() {
  $("contentScriptError").classList.remove("hidden");
}

function updateGauge(score) {
  const ring = $("scoreRing");
  if (!ring) return;
  const circumference = 2 * Math.PI * 50;
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  ring.style.strokeDashoffset = String(circumference * (1 - clamped / 100));
  ring.className.baseVal = "ring-fill " + (clamped >= 55 ? "bad" : clamped >= 25 ? "warn" : "good");
}

function renderAuthMini(auth) {
  const a = auth || {};
  const badge = (label, val) => {
    const v = String(val || "NOT_EXPOSED").toUpperCase();
    const cls = v === "PASS" ? "good" : v === "FAIL" ? "bad" : v === "SOFTFAIL" ? "warn" : "muted";
    return `<span class="mini-pill ${cls}" title="${esc(label)}: ${esc(v)}">${esc(label)}</span>`;
  };
  return badge("SPF", a.spf) + badge("DKIM", a.dkim) + badge("DMARC", a.dmarc);
}

function updateFileBadge() {
  const file = $("emlFile").files?.[0];
  if (file) {
    $("fileName").textContent = file.name;
    $("fileBadge").classList.remove("hidden");
  } else {
    $("fileName").textContent = "";
    $("fileBadge").classList.add("hidden");
  }
}

async function analyze() {
  $("error").classList.add("hidden");
  $("status").textContent = "";
  setLoading(true);
  let headerFetchError = "";

  try {
    const data = cachedData ? { ...cachedData } : await extract();
    cachedData = null;

    const file = $("emlFile").files?.[0];
    if (file) {
      if (file.size > 1_000_000) throw new Error(".eml file exceeds the 1 MB limit.");
      data.raw_eml = await file.text();
    }

    const pasted = $("rawHeaders").value.trim();
    if (pasted) data.raw_headers = pasted;

    if (data.content_script_unavailable && !file && !pasted) {
      showContentScriptError();
      return;
    }

    if (file || pasted) {
      $("contentScriptError").classList.add("hidden");
    } else if (!data.raw_headers && data.permmsgid) {
      const tab = await currentTab();
      try {
        const original = await chrome.runtime.sendMessage({
          type: "FETCH_GMAIL_ORIGINAL",
          permmsgid: data.permmsgid,
          tabId: tab?.id,
          tabUrl: tab?.url
        });
        if (original?.ok && original.raw_headers) {
          data.raw_headers = original.raw_headers;
        } else if (original?.error) {
          headerFetchError = original.error;
        }
      } catch (err) {
        headerFetchError = String(err?.message || err);
      }
    }

    const response = await chrome.runtime.sendMessage({
      type: "ANALYZE_EMAIL",
      payload: data
    });
    if (!response?.ok) {
      throw new Error(response?.error || "Local analysis engine failed.");
    }

    latest = response.analysis;

    const displaySender = latest.email?.sender || data.sender || "Sender not extracted";
    const displaySubject = latest.email?.subject || data.subject || "Subject not extracted";
    $("context").textContent = `${displaySender} · ${displaySubject}`;

    $("result").classList.remove("hidden");
    $("score").textContent = String(latest.risk_score);
    updateGauge(latest.risk_score);

    const v = $("verdict");
    v.textContent = latest.verdict;
    v.className = "verdict-badge " + (latest.risk_score >= 55 ? "bad" : latest.risk_score >= 25 ? "warn" : "good");
    $("confidence").textContent = `${latest.confidence}% confidence`;

    $("spamScore").textContent = `${latest.spam_score}/100`;
    $("classification").textContent = (latest.classification || "--").replaceAll("_", " ");

    const originIp = latest.network?.earliest_public_ip || latest.network?.source_ip || latest.network?.source_ips?.[0];
    $("originIp").textContent = originIp || "Headers needed";
    $("originIp").title = originIp ? `Detected origin IP: ${originIp}` : "Supply raw headers or .eml for SMTP source IP";

    $("authMini").innerHTML = renderAuthMini(latest.authentication);

    const scored = (latest.indicators || []).filter(i => i.points > 0).slice(0, 3);
    $("evidence").innerHTML = scored.length
      ? scored.map(i => `
          <div class="evidence sev-${esc((i.severity || "info").toLowerCase())}">
            <b>${esc(i.id)}</b>
            <span>${esc(i.evidence)}</span>
            <em>+${i.points}</em>
          </div>`).join("")
      : '<div class="muted">No phishing risk indicators fired for this message.</div>';

    if (data.raw_eml) {
      $("status").textContent = "Analyzed uploaded .eml locally with full headers & attachments.";
    } else if (data.raw_headers) {
      $("status").textContent = originIp
        ? `Raw headers analyzed locally · Origin IP ${originIp} captured.`
        : "Raw authentication & transport headers analyzed locally.";
    } else {
      $("status").textContent = headerFetchError
        ? "Raw headers unavailable automatically. Paste Show original headers or load .eml."
        : "Analyzed visible Gmail content locally. Expand fallback for raw headers/.eml.";
    }
  } catch (e) {
    showError(e.message || "Analysis failed. Check the message and try again.");
    console.error(e);
  } finally {
    setLoading(false);
  }
}

$("analyze").onclick = analyze;
$("optDns").addEventListener("change", saveSettings);
$("optRdap").addEventListener("change", saveSettings);

$("reloadGmail").onclick = async () => {
  const tab = await currentTab();
  if (tab?.id) chrome.tabs.reload(tab.id);
};

$("dashboard").onclick = async () => {
  if (!latest) {
    showError("Analyze this email first.");
    return;
  }
  const tab = await currentTab();
  try {
    await chrome.sidePanel.open({ windowId: tab.windowId });
  } catch {
    showError("Could not open the SOC analysis panel.");
  }
};

async function setTheme(theme) {
  document.documentElement.classList.toggle("dark", theme === "dark");
  await chrome.storage.local.set({ theme, themeVersion: 10 });
  $("theme").textContent = theme === "dark" ? "☾" : "☀";
}

$("theme").onclick = async () => {
  const isDark = document.documentElement.classList.contains("dark");
  await setTheme(isDark ? "light" : "dark");
};

$("emlFile").addEventListener("change", updateFileBadge);
$("clearFile").addEventListener("click", () => {
  $("emlFile").value = "";
  updateFileBadge();
});

const dropZone = $("dropZone");
dropZone?.addEventListener("dragover", e => {
  e.preventDefault();
  dropZone.classList.add("dragging");
});
dropZone?.addEventListener("dragleave", () => dropZone.classList.remove("dragging"));
dropZone?.addEventListener("drop", e => {
  e.preventDefault();
  dropZone.classList.remove("dragging");
  const file = e.dataTransfer.files?.[0];
  if (file && file.name.toLowerCase().endsWith(".eml")) {
    const transfer = new DataTransfer();
    transfer.items.add(file);
    $("emlFile").files = transfer.files;
    updateFileBadge();
  } else {
    showError("Drop a .eml file to analyze it.");
  }
});

(async () => {
  const st = await chrome.storage.local.get(["theme", "themeVersion"]);
  await setTheme(st.themeVersion === 10 && st.theme ? st.theme : "light");
  await loadSettings();

  try {
    const d = await extract();
    cachedData = d;
    $("context").textContent = `${d.sender || "Sender not extracted"} · ${d.subject || "Subject not extracted"}`;
    if (d.content_script_unavailable) {
      showContentScriptError();
      return;
    }
    if (d.message_options?.length > 1) {
      const picker = $("messagePicker");
      picker.classList.remove("hidden");
      $("messageSelect").innerHTML = d.message_options
        .map(x => `<option value="${x.index}">${esc(x.sender)} — ${esc(x.preview)}</option>`)
        .join("");
      $("messageSelect").value = d.selected_message_index;
      $("messageSelect").onchange = async () => {
        cachedData = null;
        cachedData = await extract();
        $("context").textContent = `${cachedData.sender || "Sender not extracted"} · ${cachedData.subject || "Subject not extracted"}`;
      };
    }
    if (d.sender || d.body || d.subject) {
      setTimeout(() => analyze(), 150);
    }
  } catch {
    showError("Could not read the open email. Open an expanded Gmail message or use the header/.eml fallback.");
  }
})();
