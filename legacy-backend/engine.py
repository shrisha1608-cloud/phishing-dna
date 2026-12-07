"""Core scoring engine: separates phishing risk from spam/bulk signals."""
import re
import hashlib
from concurrent.futures import ThreadPoolExecutor
import ipaddress
from email.parser import Parser
from email.utils import parseaddr
from urllib.parse import urlparse
from datetime import datetime, timezone
from typing import Dict, List, Any, Tuple

from config import (
    URGENCY, CREDENTIALS, FINANCIAL, SPAM_WORDS, BULK_HEADERS,
    RISKY_ATTACHMENTS, PHISHING_HIGH, PHISHING_MEDIUM, SPAM_HIGH
)
from utils import clean, extract_urls
from url_analyzer import (
    analyze_url, canonical_url_key, trusted_org_for_domain,
    registered_domain, brand_matches, resolve_all
)
from auth_parser import parse_authentication
from network import parse_header_ip_evidence
from intel import rdap_domain_info, rdap_ip_info


def has_marketing_intent(text: str) -> List[str]:
    t = (text or "").lower()
    marketing_phrases = [
        "unsubscribe", "newsletter", "special offer", "exclusive offer", "shop now", "save up to",
        "limited time offer", "register now", "join us", "webinar", "event invitation",
        "promotion", "promotional", "discount", "sale", "giveaway", "competition", "contest",
        "campaign", "updates", "announcement", "weekly digest", "monthly digest", "deal of the day",
        "flash sale", "clearance event", "loyalty program", "rewards program"
    ]
    return sorted({x for x in marketing_phrases if x in t})


def classify_message(
    phishing_score: int, spam_score: int,
    benign_context: bool, auth_pass: bool,
    sender_org: str, url_results: List[Dict[str, Any]]
) -> Tuple[str, str, str, str]:
    if phishing_score >= PHISHING_MEDIUM and spam_score >= SPAM_HIGH:
        return (
            "SPAM_AND_PHISHING", "HIGH • PHISHING + BULK", "HIGH",
            "Quarantine and investigate. The message has phishing evidence and also shows bulk/spam characteristics. Preserve IOCs and correlate related mail."
        )
    if phishing_score >= PHISHING_HIGH:
        return (
            "LIKELY_PHISHING", "HIGH • BLOCK / INVESTIGATE", "HIGH",
            "Quarantine the message, preserve IOCs, block or investigate malicious domains/URLs, and search telemetry for related activity."
        )
    if phishing_score >= PHISHING_MEDIUM:
        return (
            "SUSPICIOUS", "MEDIUM • INVESTIGATE", "MEDIUM",
            "Hold for analyst review. Verify authentication, inspect exact destinations, and correlate IOCs before trusting the message."
        )
    if spam_score >= SPAM_HIGH:
        return (
            "LIKELY_SPAM", "LOW • SPAM / BULK", "LOW",
            "Treat as bulk/spam or marketing based on the available evidence. Apply organizational spam policy; escalate only if additional phishing evidence appears."
        )
    if auth_pass and phishing_score < 25:
        return (
            "LIKELY_LEGITIMATE", "LOW • LIKELY LEGITIMATE", "LOW",
            "No strong phishing signal fired. Available sender, destination, and/or authentication evidence is consistent with a legitimate message."
        )
    return (
        "LOW_RISK", "LOW • REVIEW", "LOW",
        "No strong malicious signal was observed from the available evidence. Verify important requests independently before trusting them."
    )


def add_indicator(indicators: List, score: int, ident: str, sev: str, evidence: str, pts: int) -> int:
    indicators.append((ident, sev, evidence, pts))
    return score + pts


def build_analysis(req: Dict[str, Any]) -> Dict[str, Any]:
    sender = clean(req.get("sender", ""))
    subject = clean(req.get("subject", ""))
    body = clean(req.get("body", ""))
    text = " ".join([sender, subject, body]).lower()
    raw_urls = [u for u in req.get("links", []) if u] + extract_urls(body)
    urls = list(dict.fromkeys(raw_urls))

    # Deduplicate by canonical key
    unique_keys, unique_urls = [], []
    for u in urls:
        k = canonical_url_key(u)
        if k not in unique_keys:
            unique_keys.append(k)
            unique_urls.append(u)

    indicators = []
    score = 0

    # Sender parsing
    sender_domain = ""
    m = re.search(r"[\w.+-]+@([\w.-]+\.[A-Za-z]{2,})", sender)
    if m:
        sender_domain = m.group(1).lower().rstrip(".")
    elif sender:
        score = add_indicator(indicators, score, "SENDER_FORMAT", "MEDIUM",
                              "Sender does not look like a normal email address.", 8)

    sender_org = trusted_org_for_domain(sender_domain)
    sender_matches = brand_matches(sender_domain) if sender_domain else []
    for bm in sender_matches[:2]:
        if bm["official"]:
            indicators.append(("KNOWN_OFFICIAL_DOMAIN", "INFO",
                f"Sender domain {sender_domain} matches the known official domain for {bm['brand']}.", 0))
        elif bm["score"] >= 78:
            score = add_indicator(indicators, score, "SENDER_BRAND_SPOOF", "CRITICAL",
                f"Sender domain resembles {bm['brand']} ({bm['score']}% similarity) but is not {bm['official_domain']}.", 28)

    # Text signals
    def phrase_hit(phrase):
        return bool(re.search(r"(?<!\w)" + re.escape(phrase.lower()) + r"(?!\w)", text))
    urgency = sorted({x for x in URGENCY if phrase_hit(x)})
    cred = sorted({x for x in CREDENTIALS if phrase_hit(x)})
    if re.search(r"(?<!\w)otp(?!\w)", text): cred.append("otp")
    fin = sorted({x for x in FINANCIAL if phrase_hit(x)})
    spam_words = sorted({x for x in SPAM_WORDS if phrase_hit(x)})
    bulk_header_hits = [x for x in BULK_HEADERS if x in (req.get("raw_headers") or "").lower()]
    unsubscribe_present = bool(
        re.search(r"(?i)\bunsubscribe\b", body) or
        "list-unsubscribe" in (req.get("raw_headers") or "").lower()
    )

    if urgency:
        score = add_indicator(indicators, score, "URGENCY_LANGUAGE", "HIGH",
            "Urgency/threat language detected: " + ", ".join(urgency[:10]) + ".",
            min(22, 7 + 3 * len(urgency)))
    if cred:
        score = add_indicator(indicators, score, "CREDENTIAL_REQUEST", "HIGH",
            "Credential/account-verification language detected: " + ", ".join(cred[:10]) + ".",
            min(22, 6 + 3 * len(cred)))
    if fin:
        score = add_indicator(indicators, score, "FINANCIAL_CONTEXT", "MEDIUM",
            "Financial/account language detected: " + ", ".join(fin[:10]) + ".",
            min(10, 3 + 2 * len(fin)))

    # URL analysis
    if unique_urls:
        with ThreadPoolExecutor(max_workers=min(8, len(unique_urls)), thread_name_prefix="url-analysis") as pool:
            url_results = list(pool.map(analyze_url, unique_urls))
    else:
        url_results = []
    url_fired = set()
    for ur in url_results:
        for x in ur["indicators"]:
            ident = x[0]
            # Deduplicate structural signals across URLs
            if ident in {"LONG_URL", "DEEP_SUBDOMAIN", "INSECURE_HTTP", "SENSITIVE_PATH", "URL_SHORTENER", "BRAND_LOOKALIKE"} and ident in url_fired:
                continue
            if ident in {"IP_HOST", "URL_CREDENTIALS", "AT_SYMBOL", "SUSPICIOUS_TLD"} and ident in url_fired:
                continue
            if x[3] > 0:
                url_fired.add(ident)
            score = add_indicator(indicators, score, *x)

    if len(urls) > len(unique_urls):
        indicators.append(("REPEATED_URL_PATTERN", "INFO",
            f"{len(urls)} links were extracted but collapsed to {len(unique_urls)} unique host/path patterns for scoring.", 0))
    if not urls:
        indicators.append(("NO_LINKS", "INFO", "No HTTP(S) links were extracted from the message body.", 0))

    # Attachments
    attachment_details = []
    for a in req.get("attachments", []):
        name = clean(str(a.get("name", "")))
        low = name.lower()
        detail = {
            "name": name,
            "type": a.get("type") or "unknown",
            "size": a.get("size"),
            "sha256": a.get("sha256")
        }
        ext_parts = low.split(".")
        double_ext = len(ext_parts) >= 3 and ext_parts[-1] in {"exe", "scr", "js", "hta", "bat", "cmd", "com", "pif"} and ext_parts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png"}
        archive_nested = low.endswith((".zip", ".7z", ".rar", ".iso"))
        html_attachment = low.endswith((".htm", ".html", ".shtml")) or detail["type"] == "text/html"
        if low.endswith(RISKY_ATTACHMENTS) or double_ext:
            score = add_indicator(indicators, score, "DANGEROUS_ATTACHMENT", "HIGH",
                f"Attachment has an active, executable, or deceptive double extension: {name}.", 22)
            detail["risk"] = "HIGH"
        elif html_attachment:
            score = add_indicator(indicators, score, "HTML_ATTACHMENT", "HIGH", f"HTML attachment can render active content: {name}.", 16)
            detail["risk"] = "HIGH"
        elif a.get("nested_archive"):
            score = add_indicator(indicators, score, "ARCHIVE_IN_ARCHIVE", "HIGH", f"Archive contains another archive: {name}.", 12)
            detail["risk"] = "HIGH"
        elif a.get("macro_content") or low.endswith((".docm", ".xlsm", ".pptm", ".dotm", ".xlam")):
            score = add_indicator(indicators, score, "MACRO_DOCUMENT", "HIGH", f"Attachment may contain Office macro content: {name}.", 16)
            detail["risk"] = "HIGH"
        elif archive_nested:
            score = add_indicator(indicators, score, "ARCHIVE_ATTACHMENT", "MEDIUM", f"Archive attachment was supplied; contents were not inspected: {name}.", 5)
            detail["risk"] = "MEDIUM"
        elif name:
            detail["risk"] = "LOW"
            indicators.append(("ATTACHMENT_PRESENT", "INFO", f"Attachment detected: {name}.", 0))
        attachment_details.append(detail)

    # Authentication
    auth = parse_authentication(
        req.get("raw_headers", ""), sender_domain,
        req.get("mailed_by", ""), req.get("signed_by", "")
    )
    if req.get("raw_headers"):
        for proto in ["spf", "dkim", "dmarc"]:
            val = auth[proto]
            if val == "FAIL":
                score = add_indicator(indicators, score, f"{proto.upper()}_FAIL", "HIGH",
                    f"Raw mail headers report {proto.upper()}=fail.", 18)
            elif val == "PASS":
                indicators.append((f"{proto.upper()}_PASS", "INFO",
                    f"Raw mail headers report {proto.upper()}=pass.", 0))
        if auth["alignment"] == "MISMATCH":
            score = add_indicator(indicators, score, "AUTH_ALIGNMENT_MISMATCH", "HIGH",
                "The authenticated mail domain does not align with the visible From domain.", 16)
        elif auth["alignment"] == "ALIGNED":
            indicators.append(("AUTH_ALIGNMENT_ALIGNED", "INFO",
                "Authentication domains align with the visible From domain.", 0))
    if not req.get("raw_headers") or all(auth[p] == "NOT_EXPOSED" for p in ("spf", "dkim", "dmarc")):
        indicators.append(("AUTHENTICATION_UNAVAILABLE", "INFO", "No SPF/DKIM/DMARC verdict is available in supplied raw headers; sender trust remains unverified.", 0))

    # Header relationship checks: compare parsed addresses and visible link labels without following links.
    parsed_headers = Parser().parsestr(req.get("raw_headers", "") or "", headersonly=True)
    from_addr = parseaddr(parsed_headers.get("From", sender))[1].lower()
    reply_addr = parseaddr(parsed_headers.get("Reply-To", ""))[1].lower()
    return_addr = parseaddr(parsed_headers.get("Return-Path", ""))[1].lower()
    def addr_domain(addr): return addr.rsplit("@", 1)[-1].lower().strip(".") if "@" in addr else ""
    if reply_addr and from_addr and addr_domain(reply_addr) != addr_domain(from_addr):
        score = add_indicator(indicators, score, "REPLY_TO_MISMATCH", "HIGH", "Reply-To domain differs from From and can redirect replies.", 12)
    if return_addr and from_addr and registered_domain(addr_domain(return_addr)) != registered_domain(addr_domain(from_addr)):
        score = add_indicator(indicators, score, "RETURN_PATH_MISMATCH", "LOW", "Return-Path domain differs from visible From; common in relays, so this is contextual only.", 3)
    sender_name = clean(req.get("sender_name", ""))
    name_brand = next((b for b in __import__("config").BRANDS if b.lower() in sender_name.lower()), None)
    if name_brand and sender_domain and not any(m["brand"].lower() == name_brand and m["official"] for m in sender_matches):
        score = add_indicator(indicators, score, "DISPLAY_NAME_IMPERSONATION", "HIGH", f"Display name references {name_brand.title()} but sender domain is not an official match.", 16)
    mismatch_count = 0
    for item in req.get("link_texts", []):
        label, href = clean(item.get("text", "")), item.get("href", "")
        match = re.search(r"(?i)(?:https?://)?([a-z0-9.-]+\.[a-z]{2,})", label)
        if match and urlparse(href if "://" in href else "https://" + href).hostname and match.group(1).lower() != urlparse(href if "://" in href else "https://" + href).hostname.lower(): mismatch_count += 1
    if mismatch_count:
        score = add_indicator(indicators, score, "LINK_TEXT_MISMATCH", "HIGH", f"{mismatch_count} visible link label(s) name a different host than their href.", min(18, 10 + 4 * mismatch_count))
    if req.get("raw_eml") and re.search(r"(?is)<img\b[^>]*(?:width=[\"']?1|height=[\"']?1|display\s*:\s*none)", req["raw_eml"]):
        score = add_indicator(indicators, score, "HIDDEN_TRACKING_IMAGE", "LOW", "HTML contains an image sized or styled like a tracking pixel.", 3)
    if req.get("raw_eml") and not body and re.search(r"(?is)<img\b", req["raw_eml"]):
        score = add_indicator(indicators, score, "IMAGE_ONLY_EMAIL", "MEDIUM", "Message appears to rely on images with little or no extracted text.", 7)
    if req.get("raw_eml") and re.search(r"(?is)<img\b[^>]*(?:alt|title|src)\s*=\s*[\"'][^\"']*\bqr(?:[ -]?code)?\b", req["raw_eml"]):
        score = add_indicator(indicators, score, "QR_CODE_IMAGE", "MEDIUM", "Image metadata suggests a QR code; its contents were not decoded.", 5)

    # Network / IP evidence
    ip_evidence = parse_header_ip_evidence(req.get("raw_headers", ""))
    source_ips = list(dict.fromkeys(ip_evidence["received_ips"] + ip_evidence["trusted_client_ips"]))
    sender_dns_ips = resolve_all(sender_domain)
    destination_ips = list(dict.fromkeys([ip for u in url_results for ip in u["destination_ips"]]))
    from network import classify_ip
    enrichment_targets = list(dict.fromkeys(ip for ip in source_ips + destination_ips if classify_ip(ip) == "public"))
    if enrichment_targets:
        with ThreadPoolExecutor(max_workers=min(8, len(enrichment_targets)), thread_name_prefix="ip-rdap") as pool:
            ip_enrichment = dict(zip(enrichment_targets, pool.map(rdap_ip_info, enrichment_targets)))
    else:
        ip_enrichment = {}

    if source_ips:
        indicators.append(("SOURCE_IP_AVAILABLE", "INFO",
            "IP addresses were extracted from supplied Received headers. The earliest public hop is shown separately and is not automatically the attacker identity.", 0))
    else:
        indicators.append(("SOURCE_IP_UNAVAILABLE", "INFO",
            "Original SMTP source IP is not exposed by rendered Gmail content. Raw Received headers are required.", 0))

    # Domain intelligence
    rdap = rdap_domain_info(registered_domain(sender_domain)) if sender_domain else {"status": "not_applicable"}
    if rdap.get("status") == "ok" and isinstance(rdap.get("age_days"), int):
        if rdap["age_days"] <= 30:
            score = add_indicator(indicators, score, "NEW_DOMAIN", "HIGH",
                f"Sender domain registration age is approximately {rdap['age_days']} days.", 12)
        elif rdap["age_days"] <= 180:
            score = add_indicator(indicators, score, "RECENT_DOMAIN", "MEDIUM",
                f"Sender domain registration age is approximately {rdap['age_days']} days.", 5)
        else:
            indicators.append(("ESTABLISHED_DOMAIN", "INFO",
                f"Sender domain registration age is approximately {rdap['age_days']} days.", 0))

    # Spam / Bulk dimension (independent from phishing)
    spam_score = 0
    marketing_hits = has_marketing_intent(text)
    if unsubscribe_present:
        spam_score += 35
        indicators.append(("UNSUBSCRIBE_SIGNAL", "INFO",
            "An unsubscribe mechanism or List-Unsubscribe header was detected; common in legitimate bulk mail.", 0))
    if bulk_header_hits:
        spam_score += min(30, 12 * len(bulk_header_hits))
        indicators.append(("BULK_MAIL_HEADER", "INFO",
            "Bulk/list-mail metadata was detected: " + ", ".join(bulk_header_hits) + ".", 0))
    if marketing_hits:
        spam_score += min(30, 5 * len(marketing_hits))
        indicators.append(("MARKETING_INTENT", "INFO",
            "Marketing/bulk intent cues detected: " + ", ".join(marketing_hits[:8]) + ".", 0))
    if sender_org:
        spam_score += 5
    trusted_url_count = sum(1 for u in url_results if u.get("trusted_nested_target") or trusted_org_for_domain(u.get("host", "")))
    if len(url_results) >= 4 and trusted_url_count == len(url_results):
        spam_score += 10
    spam_score = min(100, spam_score)
    if spam_score >= SPAM_HIGH:
        indicators.append(("BULK_MARKETING_PATTERN", "INFO",
            f"Message has a {spam_score}/100 spam/bulk signal based on independent marketing, unsubscribe, bulk-header, and campaign cues. This is separate from phishing risk.", 0))

    # Legitimacy evidence
    trusted_target = any(u.get("trusted_nested_target") for u in url_results)
    official_link = any(trusted_org_for_domain(u.get("host", "")) for u in url_results if u.get("host"))
    positive_auth = auth.get("dmarc") == "PASS" and auth.get("alignment") == "ALIGNED" or (auth.get("alignment") == "ALIGNED" and (auth.get("spf") == "PASS" or auth.get("dkim") == "PASS"))
    legitimacy_evidence = []
    if sender_org:
        legitimacy_evidence.append(f"Sender domain {sender_domain} is in the local trusted organization set for {sender_org.title()}.")
        indicators.append(("TRUSTED_ORG_FLOW", "INFO",
            f"Sender domain aligns with the known {sender_org.title()} organization evidence set.", 0))
    if trusted_target:
        legitimacy_evidence.append("At least one embedded tracking URL decodes to a trusted organization destination without opening it.")
    if official_link:
        legitimacy_evidence.append("At least one direct URL uses a trusted organization domain.")
    if positive_auth:
        legitimacy_evidence.append("At least one supplied SPF/DKIM/DMARC authentication result passed.")
        indicators.append(("AUTHENTICATED_SENDER", "INFO", "At least one supplied authentication result passed.", 0))
    if unsubscribe_present:
        legitimacy_evidence.append("An unsubscribe mechanism is present, which is common in legitimate bulk mail and newsletters.")
    if not source_ips:
        legitimacy_evidence.append("Origin IP unavailable from rendered Gmail; this is neutral and is not treated as proof of safety.")

    # Deduplicate indicators
    seen, clean_inds = set(), []
    for i in indicators:
        if i[0] not in seen:
            seen.add(i[0])
            clean_inds.append(i)
    score = max(0, min(100, score))

    # Classification
    benign_context = bool(legitimacy_evidence)
    classification, verdict, severity, action = classify_message(
        score, spam_score, benign_context, positive_auth, sender_org, url_results
    )

    # Threat DNA
    brand_scores = [m["score"] for m in sender_matches + [m for u in url_results for m in u["brand_matches"]] if not m["official"]]
    dna = {
        "Impersonation": min(100, max(0, max(brand_scores or [0]))),
        "Credential Harvesting": min(100, len(cred) * 15),
        "Social Engineering": min(100, len(urgency) * 13 + len(fin) * 4),
        "Domain Manipulation": min(100, max(0, max(brand_scores or [0]))),
        "URL Risk": min(100, round(sum(u["score"] for u in url_results) / max(1, len(url_results)))),
        "Attachment Risk": 100 if any(a.get("risk") == "HIGH" for a in attachment_details) else 45 if any(a.get("risk") == "MEDIUM" for a in attachment_details) else 0,
        "Spam / Bulk Signal": spam_score,
        "Authentication Confidence": (100 if auth["dmarc"] == "PASS" and auth["dkim"] == "PASS" else 70 if positive_auth else 0)
    }

    email_obj = {
        "sender": sender or "Not extracted",
        "sender_domain": sender_domain or "Not extracted",
        "subject": subject or "Not extracted",
        "body_preview": body[:1800],
        "sender_name": req.get("sender_name", "") or "Not exposed",
        "mailed_by": req.get("mailed_by", "") or "Not exposed",
        "signed_by": req.get("signed_by", "") or "Not exposed"
    }

    iocs = {
        "emails": [sender] if "@" in sender else [],
        "domains": list(dict.fromkeys(
            ([sender_domain] if sender_domain else []) + [u["host"] for u in url_results if u["host"]]
        )),
        "urls": [u["url"] for u in url_results],
        "source_ips": source_ips,
        "destination_ips": destination_ips,
        "sender_domain_ips": sender_dns_ips,
        "keywords": list(dict.fromkeys(urgency + cred + fin + spam_words)),
        "attachments": [clean(str(a.get("name"))) for a in req.get("attachments", []) if a.get("name")]
    }

    return {
        "incident_id": "PH-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-") + hashlib.sha1((sender + subject + req.get("page_url", "")).encode()).hexdigest()[:6],
        "created": datetime.now(timezone.utc).isoformat(),
        "risk_score": score,
        "spam_score": spam_score,
        "verdict": verdict,
        "severity": severity,
        "confidence": min(95, 35 + min(25, len([x for x in [req.get("raw_headers"), bool(urls), bool(sender)] if x])) + min(35, sum(1 for i in clean_inds if i[3] > 0) * 7)),
        "confidence_missing": [label for label, present in [
            ("raw authentication headers", bool(req.get("raw_headers"))),
            ("complete message body", bool(body)),
            ("attachment contents", not attachment_details or bool(req.get("raw_eml")))
        ] if not present],
        "classification": classification,
        "recommended_action": action,
        "email": email_obj,
        "urls": url_results,
        "url_count_extracted": len(urls),
        "url_count_unique": len(url_results),
        "attachments": attachment_details,
        "indicators": [{"id": a, "severity": b, "evidence": c, "points": d} for a, b, c, d in clean_inds],
        "iocs": iocs,
        "network": {
            "source_ips": source_ips,
            "source_ip": ip_evidence.get("origin_ip"),
            "hops": ip_evidence.get("hops", []),
            "trusted_client_ips": ip_evidence.get("trusted_client_ips", []),
            "client_ip_claims": ip_evidence.get("client_ip_claims", []),
            "received_ips": ip_evidence.get("received_ips", []),
            "public_received_ips": ip_evidence.get("public_received_ips", []),
            "private_received_ips": ip_evidence.get("private_received_ips", []),
            "client_ip_headers": ip_evidence.get("client_ip_headers", []),
            "earliest_public_ip": ip_evidence.get("earliest_public_ip"),
            "source_ip_note": "Source IP evidence comes only from supplied raw headers. The earliest public Received hop is a network clue, not proof of attacker identity.",
            "sender_domain_ips": sender_dns_ips,
            "destination_ips": destination_ips,
            "ip_enrichment": ip_enrichment,
            "ip_classifications": ip_evidence.get("ip_classifications", {})
        },
        "authentication": {**auth, "notes": auth.get("notes", "")},
        "domain_intelligence": {"sender_domain": sender_domain or "", "rdap": rdap},
        "threat_dna": dna,
        "campaign": {"status": "LOCAL SESSION", "related": [], "note": "This offline build does not assume an external cross-tenant campaign database."},
        "legitimacy_evidence": legitimacy_evidence,
        "decision_logic": {
            "phishing_score_basis": "Positive security indicators add points; benign context is shown separately and does not erase strong phishing evidence.",
            "spam_score_basis": "Spam/bulk signals are intentionally separate from phishing risk.",
            "important_limit": "A trusted-looking sender without aligned authentication is unverified. No verdict is a guarantee.",
            "legitimacy_rule": "Only aligned DMARC pass or aligned SPF/DKIM pass can support a likely legitimate verdict."
        }
    }
