/** Parse SPF, DKIM, DMARC, and alignment strictly from supplied headers. */
import { unfoldHeaders } from "./network.js";
import { registeredDomain } from "./psl.js";
import { parseAddr } from "./utils.js";

const PASSFAIL_RE = /\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/gi;

export function parseAuthentication(headers, senderDomain, mailedBy = "", signedBy = "") {
  const msg = unfoldHeaders(headers || "");
  const result = {
    spf: "NOT_EXPOSED",
    dkim: "NOT_EXPOSED",
    dmarc: "NOT_EXPOSED",
    alignment: "NOT_ASSESSED",
    mail_from: "",
    dkim_domain: "",
    header_from: senderDomain || "",
    evidence: [],
    raw_available: Boolean(headers),
    mailed_by: mailedBy || "",
    signed_by: signedBy || "",
    notes: "SPF/DKIM/DMARC values are copied only from supplied headers. Gmail mailed-by/signed-by are not authentication results."
  };

  const fromAddr = parseAddr(msg.get("From", ""));
  if (fromAddr && fromAddr.includes("@")) {
    result.header_from = fromAddr.split("@").pop().toLowerCase().replace(/^\.+|\.+$/g, "");
  }

  const receivedSpf = msg.getAll("Received-SPF");
  const records = [
    ...msg.getAll("Authentication-Results"),
    ...msg.getAll("ARC-Authentication-Results"),
    ...receivedSpf
  ];

  for (const line of records) {
    const strLine = String(line);
    result.evidence.push(strLine.slice(0, 500));
    const low = strLine.toLowerCase();

    for (const match of low.matchAll(PASSFAIL_RE)) {
      const proto = match[1].toLowerCase();
      const value = match[2].toUpperCase();
      if (result[proto] === "NOT_EXPOSED") result[proto] = value;
    }

    if (receivedSpf.includes(line) && result.spf === "NOT_EXPOSED") {
      const status = low.match(/^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b/);
      if (status) result.spf = status[1].toUpperCase();
    }

    const fm = low.match(/\bsmtp\.mailfrom\s*=\s*<?([^;>\s]+)/);
    if (fm) result.mail_from = fm[1].toLowerCase();

    const dm = low.match(/\bd=([^;>\s]+)/);
    if (dm && !result.dkim_domain) result.dkim_domain = dm[1].toLowerCase();

    const rc = low.match(/\bclient-ip\s*=\s*\[?([^\];\s]+)/);
    if (rc && !result.client_ip) result.client_ip = rc[1];
  }

  if (!result.mail_from) {
    const rp = parseAddr(msg.get("Return-Path", ""));
    if (rp) result.mail_from = rp.toLowerCase();
  }

  const headerReg = registeredDomain(result.header_from);
  const mailDomain = result.mail_from.includes("@") ? result.mail_from.split("@").pop() : result.mail_from;
  const mailAligned = Boolean(headerReg && registeredDomain(mailDomain) === headerReg && result.spf === "PASS");
  const dkimAligned = Boolean(headerReg && registeredDomain(result.dkim_domain) === headerReg && result.dkim === "PASS");
  const dmarcPass = result.dmarc === "PASS";

  if (dmarcPass) {
    result.alignment = "ALIGNED";
  } else if (mailAligned || dkimAligned) {
    result.alignment = "ALIGNED";
  } else if (["spf", "dkim", "dmarc"].some(k => result[k] !== "NOT_EXPOSED")) {
    result.alignment = "MISMATCH";
  }

  return result;
}
