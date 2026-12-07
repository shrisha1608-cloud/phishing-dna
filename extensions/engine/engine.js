/**
 * Core scoring engine: separates phishing risk from spam/bulk signals.
 * Preserves 100% parity with backend/engine.py indicator IDs, scores, and classification logic.
 */
import {
  BRANDS, URGENCY, CREDENTIALS, FINANCIAL, SPAM_WORDS, BULK_HEADERS,
  RISKY_ATTACHMENTS, PHISHING_HIGH, PHISHING_MEDIUM, SPAM_HIGH
} from "./config.js";
import { clean, extractUrls, uniq, titleCase, escapeRegex, parseAddr, sha1Hex } from "./utils.js";
import { registeredDomain } from "./psl.js";
import {
  analyzeUrl, canonicalUrlKey, trustedOrgForDomain, brandMatches, resolveAll
} from "./url_analyzer.js";
import { parseAuthentication } from "./auth_parser.js";
import { parseHeaderIpEvidence, classifyIp, unfoldHeaders } from "./network.js";
import { rdapDomainInfo, rdapIpInfo } from "./intel.js";
import { parseEml } from "./eml_parser.js";

const MARKETING_PHRASES = [
  "unsubscribe", "newsletter", "special offer", "exclusive offer", "shop now", "save up to",
  "limited time offer", "register now", "join us", "webinar", "event invitation",
  "promotion", "promotional", "discount", "sale", "giveaway", "competition", "contest",
  "campaign", "updates", "announcement", "weekly digest", "monthly digest", "deal of the day",
  "flash sale", "clearance event", "loyalty program", "rewards program"
];

export function hasMarketingIntent(text) {
  const t = String(text || "").toLowerCase();
  return [...new Set(MARKETING_PHRASES.filter(x => t.includes(x)))].sort();
}

export function classifyMessage(phishingScore, spamScore, _benignContext, authPass) {
  if (phishingScore >= PHISHING_MEDIUM && spamScore >= SPAM_HIGH) {
    return [
      "SPAM_AND_PHISHING", "HIGH • PHISHING + BULK", "HIGH",
      "Quarantine and investigate. The message has phishing evidence and also shows bulk/spam characteristics. Preserve IOCs and correlate related mail."
    ];
  }
  if (phishingScore >= PHISHING_HIGH) {
    return [
      "LIKELY_PHISHING", "HIGH • BLOCK / INVESTIGATE", "HIGH",
      "Quarantine the message, preserve IOCs, block or investigate malicious domains/URLs, and search telemetry for related activity."
    ];
  }
  if (phishingScore >= PHISHING_MEDIUM) {
    return [
      "SUSPICIOUS", "MEDIUM • INVESTIGATE", "MEDIUM",
      "Hold for analyst review. Verify authentication, inspect exact destinations, and correlate IOCs before trusting the message."
    ];
  }
  if (spamScore >= SPAM_HIGH) {
    return [
      "LIKELY_SPAM", "LOW • SPAM / BULK", "LOW",
      "Treat as bulk/spam or marketing based on the available evidence. Apply organizational spam policy; escalate only if additional phishing evidence appears."
    ];
  }
  if (authPass && phishingScore < 25) {
    return [
      "LIKELY_LEGITIMATE", "LOW • LIKELY LEGITIMATE", "LOW",
      "No strong phishing signal fired. Available sender, destination, and/or authentication evidence is consistent with a legitimate message."
    ];
  }
  return [
    "LOW_RISK", "LOW • REVIEW", "LOW",
    "No strong malicious signal was observed from the available evidence. Verify important requests independently before trusting them."
  ];
}

function addIndicator(indicators, score, ident, sev, evidence, pts) {
  indicators.push([ident, sev, evidence, pts]);
  return score + pts;
}

function addrDomain(addr) {
  return addr && addr.includes("@") ? addr.split("@").pop().toLowerCase().replace(/^\.+|\.+$/g, "") : "";
}

export async function analyzeEmailPayload(payload = {}, opts = {}) {
  let req = { ...payload };
  if (req.raw_eml) {
    const parsed = parseEml(req.raw_eml);
    for (const [k, v] of Object.entries(req)) {
      if (k !== "raw_eml" && v && (!parsed[k] || (Array.isArray(parsed[k]) && parsed[k].length === 0))) {
        parsed[k] = v;
      }
    }
    req = parsed;
  }
  return buildAnalysis(req, opts);
}

export async function buildAnalysis(req = {}, opts = {}) {
  const sender = clean(req.sender || "");
  const subject = clean(req.subject || "");
  const body = clean(req.body || "");
  const text = [sender, subject, body].join(" ").toLowerCase();
  const rawHeaders = String(req.raw_headers || "").slice(0, 200_000);

  const rawUrls = [...(req.links || []).filter(Boolean), ...extractUrls(body)];
  const urls = uniq(rawUrls);

  // Deduplicate by canonical key
  const uniqueKeys = [];
  const uniqueUrls = [];
  for (const u of urls) {
    const k = canonicalUrlKey(u);
    if (!uniqueKeys.includes(k)) {
      uniqueKeys.push(k);
      uniqueUrls.push(u);
    }
  }

  const indicators = [];
  let score = 0;

  // Sender parsing
  let senderDomain = "";
  const senderMatch = sender.match(/[\w.+-]+@([\w.-]+\.[A-Za-z]{2,})/);
  if (senderMatch) {
    senderDomain = senderMatch[1].toLowerCase().replace(/\.+$/, "");
  } else if (sender) {
    score = addIndicator(indicators, score, "SENDER_FORMAT", "MEDIUM",
      "Sender does not look like a normal email address.", 8);
  }

  const senderOrg = trustedOrgForDomain(senderDomain);
  const senderMatches = senderDomain ? brandMatches(senderDomain) : [];
  for (const bm of senderMatches.slice(0, 2)) {
    if (bm.official) {
      indicators.push(["KNOWN_OFFICIAL_DOMAIN", "INFO",
        `Sender domain ${senderDomain} matches the known official domain for ${bm.brand}.`, 0]);
    } else if (bm.score >= 78) {
      score = addIndicator(indicators, score, "SENDER_BRAND_SPOOF", "CRITICAL",
        `Sender domain resembles ${bm.brand} (${bm.score}% similarity) but is not ${bm.official_domain}.`, 28);
    }
  }

  // Text signals
  const phraseHit = phrase => new RegExp(`(?<!\\w)${escapeRegex(phrase.toLowerCase())}(?!\\w)`).test(text);
  const urgency = [...new Set(URGENCY.filter(phraseHit))].sort();
  const cred = [...new Set(CREDENTIALS.filter(phraseHit))].sort();
  if (/(?<!\w)otp(?!\w)/.test(text)) cred.push("otp");
  const fin = [...new Set(FINANCIAL.filter(phraseHit))].sort();
  const spamWords = [...new Set(SPAM_WORDS.filter(phraseHit))].sort();
  const bulkHeaderHits = BULK_HEADERS.filter(x => rawHeaders.toLowerCase().includes(x));
  const unsubscribePresent = /\bunsubscribe\b/i.test(body) || rawHeaders.toLowerCase().includes("list-unsubscribe");

  if (urgency.length) {
    score = addIndicator(indicators, score, "URGENCY_LANGUAGE", "HIGH",
      `Urgency/threat language detected: ${urgency.slice(0, 10).join(", ")}.`,
      Math.min(22, 7 + 3 * urgency.length));
  }
  if (cred.length) {
    score = addIndicator(indicators, score, "CREDENTIAL_REQUEST", "HIGH",
      `Credential/account-verification language detected: ${cred.slice(0, 10).join(", ")}.`,
      Math.min(22, 6 + 3 * cred.length));
  }
  if (fin.length) {
    score = addIndicator(indicators, score, "FINANCIAL_CONTEXT", "MEDIUM",
      `Financial/account language detected: ${fin.slice(0, 10).join(", ")}.`,
      Math.min(10, 3 + 2 * fin.length));
  }

  // URL analysis (parallel)
  const urlResults = uniqueUrls.length
    ? await Promise.all(uniqueUrls.map(u => analyzeUrl(u, opts)))
    : [];

  const urlFired = new Set();
  const dedupIdents = new Set([
    "LONG_URL", "DEEP_SUBDOMAIN", "INSECURE_HTTP", "SENSITIVE_PATH", "URL_SHORTENER",
    "BRAND_LOOKALIKE", "IP_HOST", "URL_CREDENTIALS", "AT_SYMBOL", "SUSPICIOUS_TLD"
  ]);
  for (const ur of urlResults) {
    for (const x of ur.indicators) {
      const ident = x[0];
      if (dedupIdents.has(ident) && urlFired.has(ident)) continue;
      if (x[3] > 0) urlFired.add(ident);
      score = addIndicator(indicators, score, x[0], x[1], x[2], x[3]);
    }
  }

  if (urls.length > uniqueUrls.length) {
    indicators.push(["REPEATED_URL_PATTERN", "INFO",
      `${urls.length} links were extracted but collapsed to ${uniqueUrls.length} unique host/path patterns for scoring.`, 0]);
  }
  if (!urls.length) {
    indicators.push(["NO_LINKS", "INFO", "No HTTP(S) links were extracted from the message body.", 0]);
  }

  // Attachments
  const attachmentDetails = [];
  for (const a of req.attachments || []) {
    const name = clean(String(a?.name || ""));
    const low = name.toLowerCase();
    const detail = {
      name,
      type: a?.type || "unknown",
      size: a?.size ?? null,
      sha256: a?.sha256 ?? null
    };
    const extParts = low.split(".");
    const doubleExt = extParts.length >= 3 &&
      ["exe", "scr", "js", "hta", "bat", "cmd", "com", "pif"].includes(extParts[extParts.length - 1]) &&
      ["pdf", "doc", "docx", "xls", "xlsx", "jpg", "png"].includes(extParts[extParts.length - 2]);
    const archiveNested = /\.(zip|7z|rar|iso)$/.test(low);
    const htmlAttachment = /\.(htm|html|shtml)$/.test(low) || detail.type === "text/html";

    if (RISKY_ATTACHMENTS.some(ext => low.endsWith(ext)) || doubleExt) {
      score = addIndicator(indicators, score, "DANGEROUS_ATTACHMENT", "HIGH",
        `Attachment has an active, executable, or deceptive double extension: ${name}.`, 22);
      detail.risk = "HIGH";
    } else if (htmlAttachment) {
      score = addIndicator(indicators, score, "HTML_ATTACHMENT", "HIGH",
        `HTML attachment can render active content: ${name}.`, 16);
      detail.risk = "HIGH";
    } else if (a?.nested_archive) {
      score = addIndicator(indicators, score, "ARCHIVE_IN_ARCHIVE", "HIGH",
        `Archive contains another archive: ${name}.`, 12);
      detail.risk = "HIGH";
    } else if (a?.macro_content || /\.(docm|xlsm|pptm|dotm|xlam)$/.test(low)) {
      score = addIndicator(indicators, score, "MACRO_DOCUMENT", "HIGH",
        `Attachment may contain Office macro content: ${name}.`, 16);
      detail.risk = "HIGH";
    } else if (archiveNested) {
      score = addIndicator(indicators, score, "ARCHIVE_ATTACHMENT", "MEDIUM",
        `Archive attachment was supplied; contents were not inspected: ${name}.`, 5);
      detail.risk = "MEDIUM";
    } else if (name) {
      detail.risk = "LOW";
      indicators.push(["ATTACHMENT_PRESENT", "INFO", `Attachment detected: ${name}.`, 0]);
    }
    attachmentDetails.push(detail);
  }

  // Authentication
  const auth = parseAuthentication(rawHeaders, senderDomain, req.mailed_by || "", req.signed_by || "");
  if (rawHeaders) {
    for (const proto of ["spf", "dkim", "dmarc"]) {
      const val = auth[proto];
      if (val === "FAIL") {
        score = addIndicator(indicators, score, `${proto.toUpperCase()}_FAIL`, "HIGH",
          `Raw mail headers report ${proto.toUpperCase()}=fail.`, 18);
      } else if (val === "PASS") {
        indicators.push([`${proto.toUpperCase()}_PASS`, "INFO",
          `Raw mail headers report ${proto.toUpperCase()}=pass.`, 0]);
      }
    }
    if (auth.alignment === "MISMATCH") {
      score = addIndicator(indicators, score, "AUTH_ALIGNMENT_MISMATCH", "HIGH",
        "The authenticated mail domain does not align with the visible From domain.", 16);
    } else if (auth.alignment === "ALIGNED") {
      indicators.push(["AUTH_ALIGNMENT_ALIGNED", "INFO",
        "Authentication domains align with the visible From domain.", 0]);
    }
  }
  if (!rawHeaders || ["spf", "dkim", "dmarc"].every(p => auth[p] === "NOT_EXPOSED")) {
    indicators.push(["AUTHENTICATION_UNAVAILABLE", "INFO",
      "No SPF/DKIM/DMARC verdict is available in supplied raw headers; sender trust remains unverified.", 0]);
  }

  // Header relationship checks
  const parsedHeaders = unfoldHeaders(rawHeaders);
  const fromAddr = parseAddr(parsedHeaders.get("From", sender)).toLowerCase();
  const replyAddr = parseAddr(parsedHeaders.get("Reply-To", "")).toLowerCase();
  const returnAddr = parseAddr(parsedHeaders.get("Return-Path", "")).toLowerCase();

  if (replyAddr && fromAddr && addrDomain(replyAddr) !== addrDomain(fromAddr)) {
    score = addIndicator(indicators, score, "REPLY_TO_MISMATCH", "HIGH",
      "Reply-To domain differs from From and can redirect replies.", 12);
  }
  if (returnAddr && fromAddr && registeredDomain(addrDomain(returnAddr)) !== registeredDomain(addrDomain(fromAddr))) {
    score = addIndicator(indicators, score, "RETURN_PATH_MISMATCH", "LOW",
      "Return-Path domain differs from visible From; common in relays, so this is contextual only.", 3);
  }

  const senderName = clean(req.sender_name || "");
  const nameBrand = Object.keys(BRANDS).find(b => senderName.toLowerCase().includes(b.toLowerCase()));
  if (nameBrand && senderDomain && !senderMatches.some(m => m.brand.toLowerCase() === nameBrand && m.official)) {
    score = addIndicator(indicators, score, "DISPLAY_NAME_IMPERSONATION", "HIGH",
      `Display name references ${titleCase(nameBrand)} but sender domain is not an official match.`, 16);
  }

  let mismatchCount = 0;
  for (const item of req.link_texts || []) {
    const label = clean(item?.text || "");
    const href = item?.href || "";
    const m = label.match(/(?:https?:\/\/)?([a-z0-9.-]+\.[a-z]{2,})/i);
    if (m) {
      try {
        const hrefHost = new URL(href.includes("://") ? href : `https://${href}`).hostname.toLowerCase();
        if (hrefHost && m[1].toLowerCase() !== hrefHost) mismatchCount++;
      } catch {}
    }
  }
  if (mismatchCount) {
    score = addIndicator(indicators, score, "LINK_TEXT_MISMATCH", "HIGH",
      `${mismatchCount} visible link label(s) name a different host than their href.`,
      Math.min(18, 10 + 4 * mismatchCount));
  }

  const rawEml = String(req.raw_eml || "");
  if (rawEml && /<img\b[^>]*(?:width=["']?1|height=["']?1|display\s*:\s*none)/i.test(rawEml)) {
    score = addIndicator(indicators, score, "HIDDEN_TRACKING_IMAGE", "LOW",
      "HTML contains an image sized or styled like a tracking pixel.", 3);
  }
  if (rawEml && !body && /<img\b/i.test(rawEml)) {
    score = addIndicator(indicators, score, "IMAGE_ONLY_EMAIL", "MEDIUM",
      "Message appears to rely on images with little or no extracted text.", 7);
  }
  if (rawEml && /<img\b[^>]*(?:alt|title|src)\s*=\s*["'][^"']*\bqr(?:[ -]?code)?\b/i.test(rawEml)) {
    score = addIndicator(indicators, score, "QR_CODE_IMAGE", "MEDIUM",
      "Image metadata suggests a QR code; its contents were not decoded.", 5);
  }

  // Network / IP evidence
  const ipEvidence = parseHeaderIpEvidence(rawHeaders);
  const sourceIps = uniq([...ipEvidence.received_ips, ...ipEvidence.trusted_client_ips]);
  const resolver = opts.resolveAllImpl || resolveAll;
  const senderDnsIps = await resolver(senderDomain, opts);
  const destinationIps = uniq(urlResults.flatMap(u => u.destination_ips || []));

  const rdapIpFn = opts.rdapIpImpl || rdapIpInfo;
  const enrichmentTargets = uniq([...sourceIps, ...destinationIps].filter(ip => classifyIp(ip) === "public"));
  const ipEnrichment = {};
  if (enrichmentTargets.length && opts.rdapEnabled) {
    const enriched = await Promise.all(enrichmentTargets.map(ip => rdapIpFn(ip, opts)));
    enrichmentTargets.forEach((ip, idx) => { ipEnrichment[ip] = enriched[idx]; });
  }

  if (sourceIps.length) {
    indicators.push(["SOURCE_IP_AVAILABLE", "INFO",
      "IP addresses were extracted from supplied Received headers. The earliest public hop is shown separately and is not automatically the attacker identity.", 0]);
  } else {
    indicators.push(["SOURCE_IP_UNAVAILABLE", "INFO",
      "Original SMTP source IP is not exposed by rendered Gmail content. Raw Received headers are required.", 0]);
  }

  // Domain intelligence
  const rdapDomainFn = opts.rdapDomainImpl || rdapDomainInfo;
  const rdap = senderDomain ? await rdapDomainFn(registeredDomain(senderDomain), opts) : { status: "not_applicable" };
  if (rdap?.status === "ok" && Number.isInteger(rdap.age_days)) {
    if (rdap.age_days <= 30) {
      score = addIndicator(indicators, score, "NEW_DOMAIN", "HIGH",
        `Sender domain registration age is approximately ${rdap.age_days} days.`, 12);
    } else if (rdap.age_days <= 180) {
      score = addIndicator(indicators, score, "RECENT_DOMAIN", "MEDIUM",
        `Sender domain registration age is approximately ${rdap.age_days} days.`, 5);
    } else {
      indicators.push(["ESTABLISHED_DOMAIN", "INFO",
        `Sender domain registration age is approximately ${rdap.age_days} days.`, 0]);
    }
  }

  // Spam / Bulk dimension (independent from phishing)
  let spamScore = 0;
  const marketingHits = hasMarketingIntent(text);
  if (unsubscribePresent) {
    spamScore += 35;
    indicators.push(["UNSUBSCRIBE_SIGNAL", "INFO",
      "An unsubscribe mechanism or List-Unsubscribe header was detected; common in legitimate bulk mail.", 0]);
  }
  if (bulkHeaderHits.length) {
    spamScore += Math.min(30, 12 * bulkHeaderHits.length);
    indicators.push(["BULK_MAIL_HEADER", "INFO",
      `Bulk/list-mail metadata was detected: ${bulkHeaderHits.join(", ")}.`, 0]);
  }
  if (marketingHits.length) {
    spamScore += Math.min(30, 5 * marketingHits.length);
    indicators.push(["MARKETING_INTENT", "INFO",
      `Marketing/bulk intent cues detected: ${marketingHits.slice(0, 8).join(", ")}.`, 0]);
  }
  if (senderOrg) spamScore += 5;
  const trustedUrlCount = urlResults.filter(u => u.trusted_nested_target || trustedOrgForDomain(u.host || "")).length;
  if (urlResults.length >= 4 && trustedUrlCount === urlResults.length) spamScore += 10;
  spamScore = Math.min(100, spamScore);

  if (spamScore >= SPAM_HIGH) {
    indicators.push(["BULK_MARKETING_PATTERN", "INFO",
      `Message has a ${spamScore}/100 spam/bulk signal based on independent marketing, unsubscribe, bulk-header, and campaign cues. This is separate from phishing risk.`, 0]);
  }

  // Legitimacy evidence
  const trustedTarget = urlResults.some(u => u.trusted_nested_target);
  const officialLink = urlResults.some(u => u.host && trustedOrgForDomain(u.host));
  const positiveAuth = (auth.dmarc === "PASS" && auth.alignment === "ALIGNED") ||
    (auth.alignment === "ALIGNED" && (auth.spf === "PASS" || auth.dkim === "PASS"));

  const legitimacyEvidence = [];
  if (senderOrg) {
    legitimacyEvidence.push(`Sender domain ${senderDomain} is in the local trusted organization set for ${titleCase(senderOrg)}.`);
    indicators.push(["TRUSTED_ORG_FLOW", "INFO",
      `Sender domain aligns with the known ${titleCase(senderOrg)} organization evidence set.`, 0]);
  }
  if (trustedTarget) {
    legitimacyEvidence.push("At least one embedded tracking URL decodes to a trusted organization destination without opening it.");
  }
  if (officialLink) {
    legitimacyEvidence.push("At least one direct URL uses a trusted organization domain.");
  }
  if (positiveAuth) {
    legitimacyEvidence.push("At least one supplied SPF/DKIM/DMARC authentication result passed.");
    indicators.push(["AUTHENTICATED_SENDER", "INFO", "At least one supplied authentication result passed.", 0]);
  }
  if (unsubscribePresent) {
    legitimacyEvidence.push("An unsubscribe mechanism is present, which is common in legitimate bulk mail and newsletters.");
  }
  if (!sourceIps.length) {
    legitimacyEvidence.push("Origin IP unavailable from rendered Gmail; this is neutral and is not treated as proof of safety.");
  }

  // Deduplicate indicators
  const seen = new Set();
  const cleanInds = [];
  for (const ind of indicators) {
    if (!seen.has(ind[0])) {
      seen.add(ind[0]);
      cleanInds.push(ind);
    }
  }
  score = Math.max(0, Math.min(100, score));

  // Classification
  const benignContext = legitimacyEvidence.length > 0;
  const [classification, verdict, severity, action] = classifyMessage(score, spamScore, benignContext, positiveAuth);

  // Threat DNA
  const allBrandScores = [
    ...senderMatches,
    ...urlResults.flatMap(u => u.brand_matches || [])
  ].filter(m => !m.official).map(m => m.score);
  const maxBrand = allBrandScores.length ? Math.max(...allBrandScores) : 0;

  const dna = {
    "Impersonation": Math.min(100, Math.max(0, maxBrand)),
    "Credential Harvesting": Math.min(100, cred.length * 15),
    "Social Engineering": Math.min(100, urgency.length * 13 + fin.length * 4),
    "Domain Manipulation": Math.min(100, Math.max(0, maxBrand)),
    "URL Risk": Math.min(100, Math.round(urlResults.reduce((s, u) => s + u.score, 0) / Math.max(1, urlResults.length))),
    "Attachment Risk": attachmentDetails.some(a => a.risk === "HIGH") ? 100 : attachmentDetails.some(a => a.risk === "MEDIUM") ? 45 : 0,
    "Spam / Bulk Signal": spamScore,
    "Authentication Confidence": (auth.dmarc === "PASS" && auth.dkim === "PASS") ? 100 : positiveAuth ? 70 : 0
  };

  const now = new Date();
  const stamp = now.toISOString().replace(/[-:]/g, "").replace("T", "-").slice(0, 15);
  const hash6 = (await sha1Hex(`${sender}${subject}${req.page_url || ""}`)).slice(0, 6);

  const presentCount = [Boolean(rawHeaders), urls.length > 0, Boolean(sender)].filter(Boolean).length;
  const scoringIndCount = cleanInds.filter(i => i[3] > 0).length;
  const confidence = Math.min(95, 35 + Math.min(25, presentCount) + Math.min(35, scoringIndCount * 7));

  const confidenceMissing = [
    ["raw authentication headers", Boolean(rawHeaders)],
    ["complete message body", Boolean(body)],
    ["attachment contents", attachmentDetails.length === 0 || Boolean(rawEml)]
  ].filter(([, present]) => !present).map(([label]) => label);

  return {
    incident_id: `PH-${stamp}-${hash6}`,
    created: now.toISOString(),
    risk_score: score,
    spam_score: spamScore,
    verdict,
    severity,
    confidence,
    confidence_missing: confidenceMissing,
    classification,
    recommended_action: action,
    email: {
      sender: sender || "Not extracted",
      sender_domain: senderDomain || "Not extracted",
      subject: subject || "Not extracted",
      body_preview: body.slice(0, 1800),
      sender_name: req.sender_name || "Not exposed",
      mailed_by: req.mailed_by || "Not exposed",
      signed_by: req.signed_by || "Not exposed"
    },
    urls: urlResults,
    url_count_extracted: urls.length,
    url_count_unique: urlResults.length,
    attachments: attachmentDetails,
    indicators: cleanInds.map(([id, sev, evidence, points]) => ({ id, severity: sev, evidence, points })),
    iocs: {
      emails: sender.includes("@") ? [sender] : [],
      domains: uniq([...(senderDomain ? [senderDomain] : []), ...urlResults.map(u => u.host).filter(Boolean)]),
      urls: urlResults.map(u => u.url),
      source_ips: sourceIps,
      destination_ips: destinationIps,
      sender_domain_ips: senderDnsIps,
      keywords: uniq([...urgency, ...cred, ...fin, ...spamWords]),
      attachments: (req.attachments || []).map(a => clean(String(a?.name || ""))).filter(Boolean)
    },
    network: {
      source_ips: sourceIps,
      source_ip: ipEvidence.origin_ip,
      origin_ip_source: ipEvidence.origin_ip_source || "none",
      hops: ipEvidence.hops,
      trusted_client_ips: ipEvidence.trusted_client_ips,
      client_ip_claims: ipEvidence.client_ip_claims,
      received_ips: ipEvidence.received_ips,
      public_received_ips: ipEvidence.public_received_ips,
      private_received_ips: ipEvidence.private_received_ips,
      client_ip_headers: ipEvidence.client_ip_headers,
      earliest_public_ip: ipEvidence.earliest_public_ip,
      source_ip_note: "Source IP evidence comes only from supplied raw headers. The earliest public Received hop is a network clue, not proof of attacker identity.",
      sender_domain_ips: senderDnsIps,
      destination_ips: destinationIps,
      ip_enrichment: ipEnrichment,
      ip_classifications: ipEvidence.ip_classifications
    },
    authentication: { ...auth, notes: auth.notes || "" },
    domain_intelligence: { sender_domain: senderDomain || "", rdap },
    threat_dna: dna,
    campaign: {
      status: "LOCAL SESSION",
      related: [],
      note: "All analysis runs locally in your browser without an external cross-tenant campaign database."
    },
    legitimacy_evidence: legitimacyEvidence,
    decision_logic: {
      phishing_score_basis: "Positive security indicators add points; benign context is shown separately and does not erase strong phishing evidence.",
      spam_score_basis: "Spam/bulk signals are intentionally separate from phishing risk.",
      important_limit: "A trusted-looking sender without aligned authentication is unverified. No verdict is a guarantee.",
      legitimacy_rule: "Only aligned DMARC pass or aligned SPF/DKIM pass can support a likely legitimate verdict."
    }
  };
}
