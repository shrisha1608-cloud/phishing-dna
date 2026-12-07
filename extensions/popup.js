let latest = null;
let cachedData = null;
let lastDiagnostics = null;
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

function logWorkerFailure(step, reason) {
  chrome.runtime.sendMessage({ type: "LOG_FAILURE", step, reason }).catch(() => {});
}

function createEmptyDiagnostics() {
  return {
    version: chrome.runtime.getManifest?.().version || "11.0.0",
    timestamp: new Date().toISOString(),
    steps: [
      { id: 1, label: "Content script responded on this tab", status: "SKIP", reason: "Not run yet" },
      { id: 2, label: "Open message found (data-message-id)", status: "SKIP", reason: "Not run yet" },
      { id: 3, label: "Sender, subject and body extracted", status: "SKIP", reason: "Not run yet" },
      { id: 4, label: "Gmail ik token read from main world", status: "SKIP", reason: "Not run yet" },
      { id: 5, label: "Show original fetch", status: "SKIP", reason: "Not run yet" },
      { id: 6, label: "Raw headers parsed (Received hops)", status: "SKIP", reason: "Not run yet" },
      { id: 7, label: "Origin IP source used", status: "SKIP", reason: "Not run yet" }
    ]
  };
}

function setDiagStep(diag, stepNum, status, reason) {
  const step = diag.steps.find(s => s.id === stepNum);
  if (step) {
    step.status = status;
    step.reason = reason;
  }
  if (status === "FAIL") {
    logWorkerFailure(`Step ${stepNum} (${step?.label || "Diagnostic"})`, reason);
  }
}

function renderDiagnostics(diag) {
  lastDiagnostics = diag;
  const el = $("diagList");
  if (!el || !diag) return;
  el.innerHTML = diag.steps.map(s => {
    const cls = s.status === "PASS" ? "pass" : s.status === "FAIL" ? "fail" : "skip";
    return `<div class="diag-row">
      <span class="diag-badge ${cls}">${esc(s.status)}</span>
      <div class="diag-text">
        <b>${s.id}. ${esc(s.label)}</b>
        <span>${esc(s.reason)}</span>
      </div>
    </div>`;
  }).join("");
}

function formatDiagnosticsPlainText(diag) {
  if (!diag) return "Phishing DNA Diagnostics: no run recorded yet.";
  const lines = [
    `Phishing DNA Diagnostics (v${diag.version})`,
    `Timestamp: ${diag.timestamp}`,
    "---"
  ];
  for (const s of diag.steps) {
    lines.push(`${s.id}. [${s.status}] ${s.label}: ${s.reason}`);
  }
  return lines.join("\n");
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
  const gmailTab = isGmail(tab);
  try {
    const data = await chrome.tabs.sendMessage(tab.id, {
      type: "EXTRACT_EMAIL",
      message_index: $("messageSelect").value === "" ? undefined : Number($("messageSelect").value)
    });
    if (data?.source_hint === "error" && gmailTab) data.content_script_unavailable = true;
    data._tab_is_gmail = gmailTab;
    data._content_script_responded = data?.source_hint !== "error";
    return data;
  } catch (err) {
    return {
      sender: "",
      subject: tab?.title || "",
      body: "",
      links: [],
      link_texts: [],
      attachments: [],
      raw_headers: "",
      permmsgid: "",
      source_hint: "fallback",
      content_script_unavailable: gmailTab,
      _tab_is_gmail: gmailTab,
      _content_script_responded: false,
      _extract_error: String(err?.message || "No receiver on tab")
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
  const diag = createEmptyDiagnostics();

  try {
    const data = cachedData ? { ...cachedData } : await extract();
    cachedData = null;

    // Step 1: Content script response
    if (data._content_script_responded) {
      setDiagStep(diag, 1, "PASS", `Responded (source=${data.source_hint || "unknown"})`);
    } else if (data._tab_is_gmail) {
      setDiagStep(diag, 1, "FAIL", `No response on Gmail tab (${data._extract_error || "reload Gmail tab"})`);
    } else {
      setDiagStep(diag, 1, "FAIL", "Active tab is not Gmail or content script is not injected");
    }

    // Step 2: Open message (data-message-id)
    const msgIdLen = String(data.permmsgid || "").trim().length;
    if (msgIdLen > 0) {
      setDiagStep(diag, 2, "PASS", `data-message-id present (length ${msgIdLen})`);
    } else {
      setDiagStep(diag, 2, "FAIL", "No expanded message with data-message-id found");
    }

    // Step 3: Sender, subject, body lengths (never content)
    const sLen = String(data.sender || "").length;
    const subLen = String(data.subject || "").length;
    const bLen = String(data.body || "").length;
    const extractedOk = sLen > 0 && bLen > 0;
    setDiagStep(
      diag, 3,
      extractedOk ? "PASS" : "FAIL",
      `sender=${sLen} chars, subject=${subLen} chars, body=${bLen} chars`
    );

    const file = $("emlFile").files?.[0];
    if (file) {
      if (file.size > 1_000_000) throw new Error(".eml file exceeds the 1 MB limit.");
      data.raw_eml = await file.text();
    }

    const pasted = $("rawHeaders").value.trim();
    if (pasted) data.raw_headers = pasted;

    if (data.content_script_unavailable && !file && !pasted) {
      setDiagStep(diag, 4, "FAIL", "Skipped because content script did not respond");
      setDiagStep(diag, 5, "FAIL", "Skipped because content script did not respond");
      setDiagStep(diag, 6, "FAIL", "0 Received hops (analysis not run)");
      setDiagStep(diag, 7, "FAIL", "None");
      renderDiagnostics(diag);
      showContentScriptError();
      return;
    }

    if (file || pasted) {
      $("contentScriptError").classList.add("hidden");
      setDiagStep(diag, 4, "SKIP", file ? "Skipped (.eml file uploaded)" : "Skipped (manual headers pasted)");
      setDiagStep(diag, 5, "SKIP", file ? "Skipped (.eml file uploaded)" : "Skipped (manual headers pasted)");
    } else if (!data.raw_headers && data.permmsgid) {
      const tab = await currentTab();
      try {
        const original = await chrome.runtime.sendMessage({
          type: "FETCH_GMAIL_ORIGINAL",
          permmsgid: data.permmsgid,
          tabId: tab?.id,
          tabUrl: tab?.url
        });
        const fd = original?.diag || {};

        // Step 4: Gmail ik token
        if (fd.ik_found) {
          setDiagStep(diag, 4, "PASS", `Read via ${fd.ik_source} (length ${fd.ik_length})`);
        } else {
          setDiagStep(diag, 4, "FAIL", "ik token not found in main world");
        }

        // Step 5: Show original fetch
        const fetchSummary = `path=${fd.fetch_path || "N/A"}, HTTP ${fd.http_status ?? "N/A"}, content-type=${fd.content_type || "N/A"}`;
        if (original?.ok && original.raw_headers) {
          data.raw_headers = original.raw_headers;
          setDiagStep(diag, 5, "PASS", fetchSummary);
        } else {
          headerFetchError = original?.error || "Show original fetch failed";
          setDiagStep(diag, 5, "FAIL", `${fetchSummary} — ${headerFetchError}`);
        }
      } catch (err) {
        headerFetchError = String(err?.message || err);
        setDiagStep(diag, 4, "FAIL", "Service worker message failed");
        setDiagStep(diag, 5, "FAIL", `Fetch error: ${headerFetchError}`);
      }
    } else {
      setDiagStep(diag, 4, "FAIL", "Skipped — no data-message-id to fetch Show original");
      setDiagStep(diag, 5, "FAIL", "Skipped — no data-message-id to fetch Show original");
    }

    const response = await chrome.runtime.sendMessage({
      type: "ANALYZE_EMAIL",
      payload: data
    });
    if (!response?.ok) {
      throw new Error(response?.error || "Local analysis engine failed.");
    }

    latest = response.analysis;

    // Step 6: Raw headers parsed (Received hops)
    const hopCount = (latest.network?.hops || []).length;
    setDiagStep(
      diag, 6,
      hopCount > 0 ? "PASS" : "FAIL",
      hopCount > 0
        ? `${hopCount} Received hop(s) found`
        : "0 Received hops found (raw headers missing or lacked Received lines)"
    );

    // Step 7: Origin IP source used
    const originSource = latest.network?.origin_ip_source || "none";
    setDiagStep(
      diag, 7,
      originSource !== "none" ? "PASS" : "FAIL",
      originSource !== "none"
        ? `Origin IP obtained from ${originSource}`
        : "None (no public origin IP found in headers)"
    );

    renderDiagnostics(diag);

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
        ? "Raw headers unavailable automatically. Expand Troubleshooting for details or paste headers."
        : "Analyzed visible Gmail content locally. Expand fallback for raw headers/.eml.";
    }
  } catch (e) {
    renderDiagnostics(diag);
    logWorkerFailure("Popup analyze()", String(e?.message || e));
    showError(e.message || "Analysis failed. Check the message and try again.");
    console.error(e);
  } finally {
    setLoading(false);
  }
}

$("analyze").onclick = analyze;
$("optDns").addEventListener("change", saveSettings);
$("optRdap").addEventListener("change", saveSettings);

$("copyDiag").addEventListener("click", async () => {
  const text = formatDiagnosticsPlainText(lastDiagnostics);
  await navigator.clipboard.writeText(text);
  const btn = $("copyDiag");
  const orig = btn.textContent;
  btn.textContent = "Copied!";
  setTimeout(() => { btn.textContent = orig; }, 1400);
});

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
      const diag = createEmptyDiagnostics();
      setDiagStep(diag, 1, "FAIL", `No response on Gmail tab (${d._extract_error || "reload Gmail tab"})`);
      setDiagStep(diag, 2, "FAIL", "Unavailable — content script did not respond");
      setDiagStep(diag, 3, "FAIL", "sender=0 chars, subject=0 chars, body=0 chars");
      setDiagStep(diag, 4, "FAIL", "Skipped — content script did not respond");
      setDiagStep(diag, 5, "FAIL", "Skipped — content script did not respond");
      setDiagStep(diag, 6, "FAIL", "0 Received hops");
      setDiagStep(diag, 7, "FAIL", "None");
      renderDiagnostics(diag);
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
  } catch (err) {
    logWorkerFailure("Popup init", String(err?.message || err));
    showError("Could not read the open email. Open an expanded Gmail message or use the header/.eml fallback.");
  }
})();
