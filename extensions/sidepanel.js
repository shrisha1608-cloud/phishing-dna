let data = null;
const $ = id => document.getElementById(id);

const defang = value => {
  const s = String(value ?? "");
  if (/^https?:\/\//i.test(s)) {
    return s.replace(/^https?:/i, m => (m.toLowerCase() === "https:" ? "hxxps" : "hxxp") + "[:]").replace(/\./g, "[.]");
  }
  return s.includes(":") ? s.replace(/:/g, "[:]") : s.replace(/\./g, "[.]");
};

function activateTab(name) {
  document.querySelectorAll("[data-panel]").forEach(x => x.classList.toggle("hidden", x.dataset.panel !== name));
  document.querySelectorAll("[data-tab]").forEach(x => x.classList.toggle("active", x.dataset.tab === name));
}
document.querySelectorAll("[data-tab]").forEach(b => b.addEventListener("click", () => activateTab(b.dataset.tab)));

const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
}[c]));

function pills(items) {
  return items?.length
    ? items.map(x => `<span class="pill">${esc(x)} <button class="copy-one" type="button" data-copy="${esc(x)}" aria-label="Copy IOC">Copy</button></span>`).join("")
    : '<span class="muted">None</span>';
}

const DNA_INFO = {
  "Impersonation": {
    title: "Brand / Sender Impersonation",
    desc: "Measures how strongly the sender or linked domains resemble a known brand while not matching an official domain.",
    source: "Sender-domain and URL brand-similarity signals.",
    action: "Compare the registered domain with the expected official domain."
  },
  "Credential Harvesting": {
    title: "Credential Harvesting",
    desc: "Measures account, login, password, OTP, and verification language.",
    source: "Sender, subject, visible message text, and sensitive URL paths.",
    action: "Do not enter credentials through a message link. Open the service independently."
  },
  "Social Engineering": {
    title: "Social Engineering",
    desc: "Measures pressure, threats, urgency, and financial context.",
    source: "Urgency, threat, and financial-context indicators.",
    action: "Slow the decision down and independently verify the request."
  },
  "Domain Manipulation": {
    title: "Domain Manipulation",
    desc: "Measures look-alike spelling and domain deception.",
    source: "Registered-domain comparison and character similarity.",
    action: "Check the registered domain, not only the visible brand name."
  },
  "URL Risk": {
    title: "URL Risk",
    desc: "Measures structural URL characteristics without visiting the destination.",
    source: "Extracted URLs, nested destinations, DNS, and URL structure.",
    action: "Treat suspicious URLs as untrusted and do not open them."
  },
  "Attachment Risk": {
    title: "Attachment Risk",
    desc: "Measures active or executable attachment types.",
    source: "Attachment metadata exposed by the mail client.",
    action: "Quarantine risky files and analyze them in an approved sandbox."
  },
  "Spam / Bulk Signal": {
    title: "Spam / Bulk Classification",
    desc: "Separates unwanted/bulk marketing behavior from phishing risk. A high spam score does not mean a message is malicious.",
    source: "Unsubscribe, bulk headers, promotional language, and campaign patterns.",
    action: "Use organizational spam policy. Escalate only when phishing evidence is also present."
  },
  "Authentication Confidence": {
    title: "Authentication Confidence",
    desc: "Summarizes available SPF/DKIM/DMARC evidence when raw headers are supplied.",
    source: "Authentication-Results, ARC headers, and Gmail mailed-by/signed-by context.",
    action: "Prefer aligned SPF/DKIM/DMARC evidence. Never treat unavailable headers as a pass."
  }
};

function dnaDetails(key, value, d) {
  const matching = (d.indicators || []).filter(i => {
    const id = i.id || "";
    if (key === "Impersonation" || key === "Domain Manipulation") return /BRAND|SENDER_BRAND|LOOKALIKE|DISPLAY_NAME/.test(id);
    if (key === "Credential Harvesting") return /CREDENTIAL|SENSITIVE_PATH/.test(id);
    if (key === "Social Engineering") return /URGENCY|THREAT|FINANCIAL/.test(id);
    if (key === "URL Risk") return /HTTP|IP_HOST|URL_|LONG_URL|SHORTENER|SUBDOMAIN|SENSITIVE_PATH|AT_SYMBOL|PRIVATE_DESTINATION|LINK_TEXT/.test(id);
    if (key === "Attachment Risk") return /ATTACHMENT|ARCHIVE|MACRO/.test(id);
    if (key === "Spam / Bulk Signal") return /SPAM|BULK|UNSUBSCRIBE|MARKETING/.test(id);
    if (key === "Authentication Confidence") return /SPF|DKIM|DMARC|AUTH_|MAILED_BY|SIGNED_BY/.test(id);
    return false;
  });
  const info = DNA_INFO[key] || {
    title: key,
    desc: "Signal strength calculated from available evidence.",
    source: "Phishing DNA analysis engine.",
    action: "Review the evidence before making a security decision."
  };
  return `<div class="dna-detail">
    <div class="detail-head"><b>${esc(info.title)}</b><span>${value}% signal strength</span></div>
    <p>${esc(info.desc)}</p>
    <div class="detail-grid">
      <div><label>DATA SOURCE</label><span>${esc(info.source)}</span></div>
      <div><label>WHAT FIRED</label><span>${matching.length ? matching.map(x => esc(x.id)).join(", ") : "No direct scoring indicator fired."}</span></div>
      <div><label>RECOMMENDED CHECK</label><span>${esc(info.action)}</span></div>
    </div>
  </div>`;
}

function updateHeroGauge(score) {
  const ring = $("heroRing");
  if (!ring) return;
  const circumference = 2 * Math.PI * 50;
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  ring.style.strokeDashoffset = String(circumference * (1 - clamped / 100));
  ring.className.baseVal = "ring-fill " + (clamped >= 55 ? "bad" : clamped >= 25 ? "warn" : "good");
}

function authClass(val) {
  const v = String(val || "").toUpperCase();
  if (v === "PASS" || v === "ALIGNED") return "good";
  if (v === "FAIL" || v === "MISMATCH") return "bad";
  if (v === "SOFTFAIL" || v === "NEUTRAL") return "warn";
  return "";
}

function render(d) {
  $("loading").classList.add("hidden");
  $("content").classList.remove("hidden");

  if (d.incident_id) {
    $("incidentSubtitle").textContent = `Incident ${d.incident_id} · Explainable SOC Triage`;
  }

  $("score").textContent = String(d.risk_score);
  updateHeroGauge(d.risk_score);
  $("verdict").textContent = d.verdict;

  const vb = $("verdict");
  vb.className = "verdict-badge " + (d.risk_score >= 55 ? "bad" : d.risk_score >= 25 ? "warn" : "good");

  $("spamScore").textContent = `${d.spam_score}/100`;
  $("classification").textContent = (d.classification || "--").replaceAll("_", " ");
  $("confidence").textContent = `${d.confidence ?? 0}%`;

  const originIp = d.network?.earliest_public_ip || d.network?.source_ip || d.network?.source_ips?.[0];
  $("heroIp").textContent = originIp || "Not exposed";

  $("sender").textContent = d.email.sender;
  $("senderDomain").textContent = d.email.sender_domain;
  $("subject").textContent = d.email.subject;

  const missingText = (d.confidence_missing || []).length
    ? ` Missing evidence: ${d.confidence_missing.join(", ")}.`
    : "";
  $("explanation").textContent = `${d.recommended_action || "No strong signal fired."}${missingText}`;

  const scoringCount = (d.indicators || []).filter(i => i.points > 0).length;
  $("badgeEvidence").textContent = String(scoringCount);
  $("badgeNetwork").textContent = String((d.network?.hops || []).length || (d.network?.source_ips || []).length);

  const extractedCount = d.url_count_extracted ?? d.urls.length;
  const uniqueCount = d.url_count_unique ?? d.urls.length;

  $("urls").innerHTML = d.urls.length
    ? `<div class="artifact-summary">
         <b>${uniqueCount} unique URL pattern${uniqueCount === 1 ? "" : "s"}</b>
         <span>${extractedCount} links extracted. Repeated tracking links are collapsed for scoring.</span>
       </div>` +
      d.urls.map(u => `<div class="artifact">
        <b>${esc(defang(u.url))}</b>
        <span>${esc(defang(u.host || "unknown"))} · destination IP(s): ${esc((u.destination_ips || []).map(defang).join(", ") || "not resolved")}</span>
        ${u.tracking_redirect ? `<small>↪ Tracking redirect${u.trusted_nested_target ? " · trusted nested destination" : ""}${u.nested_targets?.[0]?.registered_domain ? ` · ${esc(u.nested_targets[0].registered_domain)}` : ""}</small>` : ""}
        ${u.brand_matches?.length ? `<small class="${u.brand_matches[0].official ? "" : "warn-text"}">Brand signal: ${esc(u.brand_matches[0].brand)} · ${u.brand_matches[0].score}%${u.brand_matches[0].official ? " (official)" : " (lookalike)"}</small>` : ""}
      </div>`).join("")
    : "<div class='muted'>No links extracted from this message.</div>";

  const severity = $("severityFilter")?.value || "ALL";
  const filteredIndicators = (d.indicators || []).filter(i => severity === "ALL" || i.severity === severity);
  $("indicators").innerHTML = filteredIndicators.length
    ? filteredIndicators.map(i =>
        `<div class="indicator sev-${esc(i.severity.toLowerCase())}">
          <div>
            <span class="severity ${esc(i.severity.toLowerCase())}">${esc(i.severity)}</span>
            <b>${esc(i.id)}</b>
            <p>${esc(i.evidence)}</p>
          </div>
          <strong class="${i.points ? "pts-badge" : "info-badge"}">${i.points ? `+${i.points}` : "INFO"}</strong>
        </div>`
      ).join("")
    : '<div class="muted">No indicators match this severity filter.</div>';

  $("dna").innerHTML = Object.entries(d.threat_dna || {}).map(([k, v]) => {
    const barCls = k === "Authentication Confidence"
      ? (v >= 70 ? "good" : "warn")
      : (v >= 65 ? "bad" : v >= 30 ? "warn" : "good");
    return `<details class="dna-row">
      <summary>
        <span class="dna-name">${esc(k)}</span>
        <div class="bar"><i class="${barCls}" style="width:${v}%"></i></div>
        <b>${v}%</b>
      </summary>
      ${dnaDetails(k, v, d)}
    </details>`;
  }).join("");

  const i = d.iocs || {};
  $("iocs").innerHTML = `
    <div class="ioc-group"><label>EMAILS</label><div>${pills(i.emails)}</div></div>
    <div class="ioc-group"><label>DOMAINS</label><div>${pills((i.domains || []).map(defang))}</div></div>
    <div class="ioc-group"><label>URLS</label><div>${pills((i.urls || []).map(defang))}</div></div>
    <div class="ioc-group"><label>SOURCE IPs</label><div>${pills((i.source_ips || []).map(defang))}</div></div>
    <div class="ioc-group"><label>DESTINATION IPs</label><div>${pills((i.destination_ips || []).map(defang))}</div></div>
    <div class="ioc-group"><label>SENDER-DOMAIN DNS IPs</label><div>${pills((i.sender_domain_ips || []).map(defang))}</div></div>
    <div class="ioc-group"><label>KEYWORDS</label><div>${pills(i.keywords)}</div></div>
    <div class="ioc-group"><label>ATTACHMENTS</label><div>${pills(i.attachments)}</div></div>
  `;

  const source = d.network.source_ips || [];
  const dns = d.network.sender_domain_ips || [];
  const dest = d.network.destination_ips || [];
  const ipEnrichment = d.network.ip_enrichment || {};
  const ipClass = d.network.ip_classifications || {};

  $("network").innerHTML = `
    ${d.network.earliest_public_ip
      ? `<div class="ip-highlight">
           <div class="ip-highlight-head">
             <label>EARLIEST PUBLIC ORIGIN IP</label>
             <button class="copy-one" type="button" data-copy="${esc(defang(d.network.earliest_public_ip))}">Copy</button>
           </div>
           <code>${esc(defang(d.network.earliest_public_ip))}</code>
           <span>Best network-origin clue available from the supplied header chain; not proof of attacker identity.</span>
         </div>`
      : ""
    }

    <div class="network-block source">
      <div class="network-title">
        <span>SOURCE / RECEIVED IPs</span>
        <span class="tag">${source.length ? source.length + " FOUND" : "NOT EXPOSED"}</span>
      </div>
      ${source.length
        ? source.map(x => `<div class="ip-row">
             <code>${esc(defang(x))}</code>
             <span class="ip-class ${esc(ipClass[x] || "unknown")}">${esc(ipClass[x] || "unknown")}</span>
             <span>From supplied mail headers</span>
           </div>`).join("")
        : "<div class='network-empty'>Unavailable from rendered Gmail. Open Gmail's “Show original” and paste raw headers or upload an .eml file to obtain SMTP source-IP evidence.</div>"
      }
      ${(d.network.hops || []).length
        ? `<div class="hop-chain">
             <label class="hop-label">SMTP RECEIVED CHAIN (${d.network.hops.length} HOP${d.network.hops.length === 1 ? "" : "S"})</label>
             ${d.network.hops.map((h, idx) => `<div class="hop">
               <div class="hop-head">
                 <b>Hop ${idx + 1}</b>
                 <span class="hop-route">${esc(h.from_host || "unknown host")} → ${esc(h.by_host || "receiving host")}</span>
               </div>
               <span class="mono">${esc((h.ips || []).map(defang).join(", ") || "no IP in hop")}</span>
               <small>${esc(h.protocol || "protocol not exposed")} · ${esc(h.timestamp || "timestamp unavailable")}${h.delay_from_previous_seconds != null ? ` · +${h.delay_from_previous_seconds}s delay` : ""}</small>
             </div>`).join("")}
           </div>`
        : ""
      }
      <p class="note">${esc(d.network.source_ip_note)}</p>
    </div>

    <div class="network-block">
      <div class="network-title">
        <span>SENDER-DOMAIN DNS</span>
        <span class="tag">${dns.length ? dns.length + " IP(s)" : "NOT RESOLVED"}</span>
      </div>
      ${dns.length
        ? dns.map(x => `<div class="ip-row"><code>${esc(defang(x))}</code><span>DNS resolution of ${esc(defang(d.email.sender_domain))}</span></div>`).join("")
        : "<div class='network-empty'>DNS lookups are off by default (enable with PHISHING_DNA_DNS=1) or no address resolved.</div>"
      }
    </div>

    <div class="network-block">
      <div class="network-title">
        <span>URL DESTINATION IP</span>
        <span class="tag">${dest.length ? dest.length + " IP(s)" : "NONE"}</span>
      </div>
      ${dest.length
        ? dest.map(x => `<div class="ip-row"><code>${esc(defang(x))}</code><span>Resolved from URL host, not attacker-source proof</span></div>`).join("")
        : "<div class='network-empty'>No URL destination IP was resolved.</div>"
      }
    </div>

    <div class="network-block">
      <div class="network-title">
        <span>IP REGISTRATION CONTEXT</span>
        <span class="tag">${Object.keys(ipEnrichment).length ? "RDAP" : "NOT CHECKED"}</span>
      </div>
      ${Object.keys(ipEnrichment).length
        ? Object.entries(ipEnrichment).map(([ip, info]) =>
            `<div class="ip-row"><code>${esc(defang(ip))}</code><span>${esc(info.name || info.status || "No network name")}${info.country ? ` · ${esc(info.country)}` : ""}${info.cidr ? ` · ${esc(info.cidr)}` : ""}</span></div>`
          ).join("")
        : "<div class='network-empty'>Optional IP RDAP is disabled (enable with PHISHING_DNA_RDAP=1) or no public IP was available.</div>"
      }
    </div>

    <div class="network-method">
      <label>ATTRIBUTION METHOD</label>
      <p><b>Source IP:</b> raw Received &amp; Received-SPF/Authentication-Results headers only.</p>
      <p><b>DNS IP:</b> sender-domain DNS resolution.</p>
      <p><b>Destination IP:</b> URL-host DNS resolution.</p>
      <p class="note">Network infrastructure is not automatically the attacker's physical location or identity.</p>
    </div>
  `;

  const a = d.authentication || {};
  $("auth").innerHTML = `
    <div class="auth-grid">
      <div><label>SPF</label><b class="${authClass(a.spf)}">${esc(a.spf)}</b></div>
      <div><label>DKIM</label><b class="${authClass(a.dkim)}">${esc(a.dkim)}</b></div>
      <div><label>DMARC</label><b class="${authClass(a.dmarc)}">${esc(a.dmarc)}</b></div>
      <div><label>ALIGNMENT</label><b class="${authClass(a.alignment)}">${esc(a.alignment)}</b></div>
    </div>
    <p><b>mailed-by:</b> ${esc(a.mailed_by || "Not exposed")}</p>
    <p><b>signed-by:</b> ${esc(a.signed_by || "Not exposed")}</p>
    <p class="note">${esc(a.notes)}</p>
  `;

  const rd = d.domain_intelligence?.rdap || {};
  $("domainIntel").innerHTML = `
    <div class="auth-grid">
      <div><label>DOMAIN</label><b>${esc(d.domain_intelligence?.sender_domain || "Not extracted")}</b></div>
      <div><label>RDAP STATUS</label><b>${esc(rd.status || "not checked")}</b></div>
      <div><label>REGISTRATION AGE</label><b>${rd.age_days != null ? esc(rd.age_days + " days") : "Not available"}</b></div>
      <div><label>REGISTRATION DATE</label><b>${esc(rd.created || "Not available")}</b></div>
      <div><label>REGISTRAR</label><b>${esc(rd.registrar || "Not available")}</b></div>
    </div>
    <p class="note">RDAP lookup is optional (PHISHING_DNA_RDAP=1) and never visits the sender website. Lookup failure is not treated as malicious.</p>
  `;

  $("campaign").innerHTML = `<b>${esc(d.campaign.status)}</b><p class="note">${esc(d.campaign.note)}</p>`;

  $("legitimacy").innerHTML = (d.legitimacy_evidence || []).map(x =>
    `<div class="evidence sev-info"><b>✓ BENIGN CONTEXT</b><span>${esc(x)}</span></div>`
  ).join("") || `<div class="muted">No benign-context evidence observed.</div>`;

  $("action").innerHTML = `<strong>${esc(d.verdict)}</strong><br>${esc(d.recommended_action)}`;

  document.querySelectorAll(".copy-one").forEach(btn => {
    btn.addEventListener("click", async () => {
      await navigator.clipboard.writeText(btn.dataset.copy || "");
      const orig = btn.textContent;
      btn.textContent = "Copied!";
      setTimeout(() => { btn.textContent = orig; }, 1200);
      showStatus("IOC copied to clipboard.");
    });
  });
}

async function setTheme(theme) {
  document.documentElement.classList.toggle("dark", theme === "dark");
  await chrome.storage.local.set({ theme, themeVersion: 10 });
  $("theme").textContent = theme === "dark" ? "☾" : "☀";
}

$("theme").onclick = async () => {
  const dark = document.documentElement.classList.contains("dark");
  await setTheme(dark ? "light" : "dark");
};

$("download").onclick = async () => {
  if (!data) {
    showStatus("No analysis loaded.");
    return;
  }
  try {
    showStatus("Generating professional SOC incident report…");
    const raw = await chrome.storage.local.get("lastRequest");
    const req = raw.lastRequest || {
      sender: data.email.sender,
      subject: data.email.subject,
      body: data.email.body_preview,
      links: data.iocs.urls,
      attachments: data.attachments,
      page_url: "",
      page_title: "",
      raw_headers: "",
      mailed_by: data.authentication.mailed_by,
      signed_by: data.authentication.signed_by
    };
    const r = await fetch("http://127.0.0.1:8000/report", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ analysis: data, email: req })
    });
    if (!r.ok) throw new Error("Report failed");
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    await chrome.downloads.download({
      url,
      filename: `PhishingDNA/${data.incident_id}-incident-report.pdf`,
      saveAs: true
    });
    setTimeout(() => URL.revokeObjectURL(url), 30000);
    showStatus("SOC incident PDF report generated.");
  } catch (e) {
    showStatus("Report generation failed. Verify the backend is running.");
    console.error(e);
  }
};

function showStatus(msg) {
  const el = $("status");
  el.textContent = msg;
  el.classList.remove("hidden");
  setTimeout(() => el.classList.add("hidden"), 4000);
}

async function load() {
  const x = await chrome.storage.local.get(["latest", "theme", "themeVersion"]);
  await setTheme(x.themeVersion === 10 && x.theme ? x.theme : "light");

  if (x.latest) {
    data = x.latest;
    render(data);
  } else {
    $("loading").classList.add("hidden");
    $("content").classList.remove("hidden");
    $("status").textContent = "Open Gmail and run Analyze Email from the popup first.";
  }
}

$("severityFilter")?.addEventListener("change", () => data && render(data));

function downloadBlob(filename, blob) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

function exportIocs() {
  const value = { ...(data?.iocs || {}) };
  for (const key of ["domains", "urls", "source_ips", "destination_ips", "sender_domain_ips"]) {
    value[key] = (value[key] || []).map(defang);
  }
  return value;
}

$("copyIocs")?.addEventListener("click", async () => {
  await navigator.clipboard.writeText(JSON.stringify(exportIocs(), null, 2));
  showStatus("All defanged IOCs copied.");
});

$("exportJson")?.addEventListener("click", () => {
  downloadBlob("phishing-dna-iocs.json", new Blob([JSON.stringify(exportIocs(), null, 2)], { type: "application/json" }));
});

$("exportCsv")?.addEventListener("click", () => {
  const rows = [["type", "value"], ...Object.entries(exportIocs()).flatMap(([k, vs]) => (vs || []).map(v => [k, v]))];
  const csv = rows.map(r => r.map(v => '"' + String(v).replaceAll('"', '""') + '"').join(",")).join("\r\n");
  downloadBlob("phishing-dna-iocs.csv", new Blob([csv], { type: "text/csv" }));
});

load();
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.latest?.newValue) {
    data = changes.latest.newValue;
    render(data);
  }
});
