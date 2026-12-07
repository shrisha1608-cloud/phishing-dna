const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
}[c]));

const defang = value => {
  const s = String(value ?? "");
  if (/^https?:\/\//i.test(s)) {
    return s.replace(/^https?:/i, m => (m.toLowerCase() === "https:" ? "hxxps" : "hxxp") + "[:]").replace(/\./g, "[.]");
  }
  return s.includes(":") ? s.replace(/:/g, "[:]") : s.replace(/\./g, "[.]");
};

function renderReport(d) {
  document.title = `${d.incident_id} — Phishing DNA SOC Report`;
  const i = d.iocs || {};
  const net = d.network || {};
  const auth = d.authentication || {};
  const rdap = d.domain_intelligence?.rdap || {};

  const urlRows = (d.urls || []).length
    ? d.urls.map(u => {
        const bm = u.brand_matches?.[0];
        const brand = bm ? `${bm.brand} ${bm.score}%` : "—";
        const note = u.trusted_nested_target ? "<br><span style='color:#059669'>Trusted tracking redirect</span>" : "";
        return `<tr>
          <td>${esc(defang(u.url))}${note}</td>
          <td>${esc(u.host || "—")}</td>
          <td>${esc((u.destination_ips || []).map(defang).join(", ") || "Not resolved")}</td>
          <td>${esc(brand)}</td>
        </tr>`;
      }).join("")
    : `<tr><td>No HTTP(S) links extracted.</td><td>—</td><td>—</td><td>—</td></tr>`;

  const indRows = (d.indicators || []).map(ind => `<tr>
    <td><b>${esc(ind.severity)}</b></td>
    <td>${esc(ind.id)}</td>
    <td>${esc(ind.evidence)}</td>
    <td>${ind.points > 0 ? `+${ind.points}` : "INFO"}</td>
  </tr>`).join("");

  const dnaRows = Object.entries(d.threat_dna || {}).map(([k, v]) => `<tr><td>${esc(k)}</td><td><b>${v}%</b></td></tr>`).join("");

  const netRows = [];
  for (const ip of net.received_ips || []) {
    netRows.push(["Received", defang(ip), net.ip_classifications?.[ip] || "unknown"]);
  }
  for (const ip of net.trusted_client_ips || []) {
    if (!(net.received_ips || []).includes(ip)) {
      netRows.push(["Auth Client-IP", defang(ip), net.ip_classifications?.[ip] || "unknown"]);
    }
  }
  for (const ip of net.client_ip_headers || []) {
    netRows.push(["Client Header (forgeable)", defang(ip), "client_header"]);
  }
  for (const ip of net.sender_domain_ips || []) {
    netRows.push(["Sender DNS", defang(ip), "dns_resolution"]);
  }
  for (const ip of net.destination_ips || []) {
    netRows.push(["URL Destination", defang(ip), "destination"]);
  }
  const netRowsHtml = netRows.length
    ? netRows.map(([t, ip, c]) => `<tr><td>${esc(t)}</td><td><code>${esc(ip)}</code></td><td>${esc(c)}</td></tr>`).join("")
    : `<tr><td>—</td><td>No IP evidence available</td><td>—</td></tr>`;

  document.getElementById("reportRoot").innerHTML = `
    <h1>PHISHING DNA</h1>
    <div class="sub">EXPLAINABLE EMAIL SECURITY • STANDALONE SOC INCIDENT REPORT</div>

    <table class="summary-table">
      <tr>
        <td>RISK</td><td>${esc(d.risk_score)}/100</td>
        <td>PHISHING VERDICT</td><td>${esc(d.verdict)}</td>
      </tr>
      <tr>
        <td>SPAM / BULK</td><td>${esc(d.spam_score)}/100</td>
        <td>CLASSIFICATION</td><td>${esc((d.classification || "").replaceAll("_", " "))}</td>
      </tr>
      <tr>
        <td>INCIDENT ID</td><td>${esc(d.incident_id)}</td>
        <td>CONFIDENCE</td><td>${esc(d.confidence ?? "—")}%</td>
      </tr>
    </table>

    ${d.risk_score >= 55 ? `<div class="alert">⚠ This message exhibits significant phishing risk indicators. Immediate quarantine and investigation are recommended.</div>` : ""}

    <h2>01 • EMAIL CONTEXT</h2>
    <div class="kv">
      <p><b>Sender:</b> ${esc(d.email?.sender)}</p>
      <p><b>Sender domain:</b> ${esc(d.email?.sender_domain)}</p>
      <p><b>Subject:</b> ${esc(d.email?.subject)}</p>
      <p><b>Mailed-by:</b> ${esc(auth.mailed_by || "Not exposed")}</p>
      <p><b>Signed-by:</b> ${esc(auth.signed_by || "Not exposed")}</p>
    </div>

    <h2>02 • AUTHENTICATION</h2>
    <table>
      <tr><th>SPF</th><td>${esc(auth.spf)}</td><th>DKIM</th><td>${esc(auth.dkim)}</td></tr>
      <tr><th>DMARC</th><td>${esc(auth.dmarc)}</td><th>ALIGNMENT</th><td>${esc(auth.alignment)}</td></tr>
    </table>
    <p class="small">Authentication results are never fabricated. Rendered Gmail may expose only mailed-by/signed-by; full SPF/DKIM/DMARC requires raw headers.</p>

    <h2>03 • INVESTIGATED ARTIFACTS</h2>
    <table>
      <thead><tr><th>URL / PATTERN</th><th>HOST</th><th>DESTINATION IP(S)</th><th>BRAND / NOTE</th></tr></thead>
      <tbody>
        ${urlRows}
        <tr><td>${esc(d.url_count_extracted)} extracted links → ${esc(d.url_count_unique)} unique host/path patterns</td><td>—</td><td>—</td><td>Deduplicated for scoring</td></tr>
      </tbody>
    </table>

    <h2>04 • EVIDENCE &amp; INDICATORS</h2>
    <table>
      <thead><tr><th>SEVERITY</th><th>INDICATOR</th><th>EVIDENCE</th><th>PTS</th></tr></thead>
      <tbody>${indRows}</tbody>
    </table>

    <h2>05 • THREAT DNA</h2>
    <table>
      <thead><tr><th>SIGNAL</th><th>STRENGTH</th></tr></thead>
      <tbody>${dnaRows}</tbody>
    </table>

    <h2>06 • INDICATORS OF COMPROMISE (DEFANGED)</h2>
    <div class="kv">
      <p><b>Emails:</b> ${esc((i.emails || []).join(", ") || "None")}</p>
      <p><b>Domains:</b> ${esc((i.domains || []).map(defang).join(", ") || "None")}</p>
      <p><b>URLs:</b> ${esc((i.urls || []).map(defang).join(", ") || "None")}</p>
      <p><b>Source IPs:</b> ${esc((i.source_ips || []).map(defang).join(", ") || "Unavailable from rendered Gmail")}</p>
      <p><b>Destination IPs:</b> ${esc((i.destination_ips || []).map(defang).join(", ") || "None")}</p>
      <p><b>Sender-domain DNS IPs:</b> ${esc((i.sender_domain_ips || []).map(defang).join(", ") || "Not resolved")}</p>
      <p><b>Keywords:</b> ${esc((i.keywords || []).join(", ") || "None")}</p>
      <p><b>Attachments:</b> ${esc((i.attachments || []).join(", ") || "None")}</p>
    </div>

    <h2>07 • DOMAIN INTELLIGENCE</h2>
    <pre>${esc(JSON.stringify(rdap, null, 2))}</pre>

    <h2>08 • NETWORK ATTRIBUTION</h2>
    <p class="small">${esc(net.source_ip_note)}</p>
    <table>
      <thead><tr><th>TYPE</th><th>IP ADDRESS</th><th>CLASSIFICATION</th></tr></thead>
      <tbody>${netRowsHtml}</tbody>
    </table>

    <h2>09 • LEGITIMACY / BENIGN CONTEXT</h2>
    <div class="kv">
      ${(d.legitimacy_evidence || []).map(x => `<p>• ${esc(x)}</p>`).join("") || "<p>No benign-context evidence was observed.</p>"}
    </div>

    <h2>10 • RECOMMENDED SECURITY ACTION</h2>
    <p>${esc(d.recommended_action)}</p>
    <p class="small">Generated locally by Phishing DNA (standalone Chrome MV3 extension). Risk score is explainable and based only on available evidence. Spam/marketing score is intentionally separate from phishing risk. A low score does not prove safety.</p>

    <div class="footer">
      <span>PHISHING DNA • CONFIDENTIAL SOC ARTIFACT</span>
      <span>Generated ${esc(d.created || new Date().toISOString())}</span>
    </div>
  `;
}

document.getElementById("printBtn").addEventListener("click", () => window.print());
document.getElementById("closeBtn").addEventListener("click", () => window.close());

chrome.storage.local.get("latest").then(({ latest }) => {
  if (latest) renderReport(latest);
  else document.getElementById("reportRoot").innerHTML = "<p>No analysis found. Run Analyze Email in the Phishing DNA popup first.</p>";
});
