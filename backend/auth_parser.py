"""Parse authentication values from supplied headers only."""
import re
from typing import Any, Dict
from email.parser import Parser
from email.utils import parseaddr
from url_analyzer import registered_domain

PASSFAIL = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I)

def parse_authentication(headers: str, sender_domain: str, mailed_by: str = "", signed_by: str = "") -> Dict[str, Any]:
    msg = Parser().parsestr(headers or "", headersonly=True)
    result = {"spf":"NOT_EXPOSED", "dkim":"NOT_EXPOSED", "dmarc":"NOT_EXPOSED",
        "alignment":"NOT_ASSESSED", "mail_from":"", "dkim_domain":"", "header_from":sender_domain or "",
        "evidence":[], "raw_available":bool(headers), "mailed_by":mailed_by or "", "signed_by":signed_by or "",
        "notes":"SPF/DKIM/DMARC values are copied only from supplied headers. Gmail mailed-by/signed-by are not authentication results."}
    from_addr = parseaddr(str(msg.get("From", "")))[1]
    if from_addr and "@" in from_addr: result["header_from"] = from_addr.rsplit("@", 1)[1].lower().strip(".")
    records = msg.get_all("Authentication-Results", [])
    records += msg.get_all("ARC-Authentication-Results", [])
    received_spf = msg.get_all("Received-SPF", [])
    records += received_spf
    for line in records:
        result["evidence"].append(str(line)[:500])
        low = str(line).lower()
        for proto, value in PASSFAIL.findall(low):
            if result[proto.lower()] == "NOT_EXPOSED": result[proto.lower()] = value.upper()
        if line in received_spf and result["spf"] == "NOT_EXPOSED":
            status = re.match(r"\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b", low)
            if status: result["spf"] = status.group(1).upper()
        fm = re.search(r"\bsmtp\.mailfrom\s*=\s*<?([^;>\s]+)", low)
        if fm: result["mail_from"] = fm.group(1).lower()
        dm = re.search(r"\bd=([^;>\s]+)", low)
        if dm and not result["dkim_domain"]: result["dkim_domain"] = dm.group(1).lower()
        rc = re.search(r"\bclient-ip\s*=\s*\[?([^] ;]+)", low)
        if rc: result.setdefault("client_ip", rc.group(1))
    if not result["mail_from"]:
        rp = parseaddr(str(msg.get("Return-Path", "")))[1]
        if rp: result["mail_from"] = rp.lower()
    header_reg = registered_domain(result["header_from"])
    mail_domain = result["mail_from"].rsplit("@", 1)[-1] if "@" in result["mail_from"] else result["mail_from"]
    mail_aligned = bool(header_reg and registered_domain(mail_domain) == header_reg and result["spf"] == "PASS")
    dkim_aligned = bool(header_reg and registered_domain(result["dkim_domain"]) == header_reg and result["dkim"] == "PASS")
    dmarc_pass = result["dmarc"] == "PASS"
    if dmarc_pass:
        result["alignment"] = "ALIGNED"
    elif mail_aligned or dkim_aligned:
        result["alignment"] = "ALIGNED"
    elif any(result[k] != "NOT_EXPOSED" for k in ("spf", "dkim", "dmarc")):
        result["alignment"] = "MISMATCH"
    return result
