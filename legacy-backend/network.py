"""Parse RFC mail transport hops without trusting forgeable header claims."""
import email
import ipaddress
import re
from datetime import datetime
from email.parser import Parser
from typing import Any, Dict, List
from utils import valid_ip

IP_RE = re.compile(r"(?<![\w:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}:[0-9a-f:]{2,})(?![\w:])", re.I)
INTERNAL_ID_RE = re.compile(r"^\s*by\s+(?:2002:|\[[0-9a-f:]+\]|\d{1,3}(?:\.\d{1,3}){3})", re.I)

def unfold_headers(headers: str):
    return Parser().parsestr(headers or "", headersonly=True)

def classify_ip(ip: str) -> str:
    try:
        obj = ipaddress.ip_address(ip)
        if obj.is_global:
            return "public"
        if obj.is_loopback: return "loopback"
        if obj.is_link_local: return "link_local"
        if obj.is_multicast: return "multicast"
        if obj.is_unspecified: return "unspecified"
        if obj in ipaddress.ip_network("100.64.0.0/10") or (obj.version == 6 and obj in ipaddress.ip_network("fc00::/7")):
            return "shared_or_ula"
        documentation = [ipaddress.ip_network(x) for x in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
        if obj.version == 6: documentation.append(ipaddress.ip_network("2001:db8::/32"))
        if any(obj in net for net in documentation): return "documentation"
        if obj.is_private: return "private"
        if obj.is_reserved: return "reserved_or_documentation"
        return "non_global"
    except ValueError:
        return "unknown"

def _valid_ips(text):
    text = re.sub(r"(?i)\bIPv6:", "", text or "")
    return list(dict.fromkeys(x for x in IP_RE.findall(text) if valid_ip(x)))

def _parse_date(value):
    if not value: return None
    try:
        from email.utils import parsedate_to_datetime
        return parsedate_to_datetime(value)
    except Exception: return None

def parse_header_ip_evidence(headers: str) -> Dict[str, Any]:
    msg = unfold_headers(headers)
    received = msg.get_all("Received", [])
    hops, chain_ips, classifications = [], [], {}
    times = []
    for idx, raw in enumerate(received):
        # Ignore all IPs in the by-side and Gmail's internal 2002 IDs.
        left = re.split(r"\s+by\s+", raw, maxsplit=1, flags=re.I)[0]
        ips = _valid_ips(left)
        from_match = re.search(r"\bfrom\s+(.+?)(?=\s+(?:\[|\(|by\s)|$)", left, re.I)
        helo = from_match.group(1).strip() if from_match else ""
        bracketed = re.search(r"\[([^\]]+)\]", left)
        bracket_value = re.sub(r"(?i)^IPv6:", "", bracketed.group(1).strip()) if bracketed else ""
        bracket_ip = bracket_value if valid_ip(bracket_value) else None
        by_part = re.split(r"\s+by\s+", raw, maxsplit=1, flags=re.I)
        by_host = ""
        if len(by_part) > 1:
            by_host = re.split(r"\s+(?:with|via|id|for|;)", by_part[1], maxsplit=1, flags=re.I)[0].strip().split()[0:1]
            by_host = by_host[0] if by_host else ""
        proto_m = re.search(r"\bwith\s+([A-Z0-9._-]+)", raw, re.I)
        date_m = re.search(r";\s*(.+)$", raw)
        dt = _parse_date(date_m.group(1).strip()) if date_m else None
        public_ips = [ip for ip in ips if classify_ip(ip) == "public"]
        hop = {"index": idx, "from_host": helo, "helo": helo, "bracketed_ip": bracket_ip,
               "ips": ips, "public_ips": public_ips, "by_host": by_host,
               "protocol": proto_m.group(1) if proto_m else "", "timestamp": dt.isoformat() if dt else None,
               "raw": raw[:1200], "delay_from_previous_seconds": None}
        if dt: times.append((idx, dt))
        for ip in ips:
            classifications[ip] = classify_ip(ip)
            if ip not in chain_ips: chain_ips.append(ip)
        hops.append(hop)
    # Received fields are newest first; calculate between adjacent parseable stamps.
    for pos, hop in enumerate(hops):
        next_times = [(i, t) for i, t in times if i > hop["index"]]
        current = _parse_date(hop.get("timestamp"))
        if current and next_times:
            hop["delay_from_previous_seconds"] = max(0, int((current - next_times[0][1]).total_seconds()))

    # Higher-quality client-ip evidence from receiver-authored authentication headers.
    trusted_clients = []
    for value in msg.get_all("Received-SPF", []):
        m = re.search(r"\bclient-ip\s*=\s*\[?([^\]\s;),]+)", value, re.I)
        if m:
            ip = re.sub(r"(?i)^IPv6:", "", m.group(1).strip("[](),;"))
            if valid_ip(ip): trusted_clients.append(ip)
        for m in re.finditer(r"designates\s+\[?([^\]\s;),]+)\]?\s+as\s+permitted\s+sender", value, re.I):
            ip = re.sub(r"(?i)^IPv6:", "", m.group(1).strip("[](),;"))
            if valid_ip(ip): trusted_clients.append(ip)
    for value in msg.get_all("Authentication-Results", []):
        for m in re.finditer(r"\b(?:smtp\.client-ip|client-ip)\s*=\s*\[?([^\]\s;),]+)", value, re.I):
            ip = re.sub(r"(?i)^IPv6:", "", m.group(1).strip("[](),;"))
            if valid_ip(ip): trusted_clients.append(ip)
        for m in re.finditer(r"designates\s+\[?([^\]\s;),]+)\]?\s+as\s+permitted\s+sender", value, re.I):
            ip = re.sub(r"(?i)^IPv6:", "", m.group(1).strip("[](),;"))
            if valid_ip(ip): trusted_clients.append(ip)
    trusted_clients = list(dict.fromkeys(trusted_clients))
    for ip in trusted_clients:
        if ip not in classifications:
            classifications[ip] = classify_ip(ip)

    claims = []
    for name in ("X-Originating-IP", "X-Sender-IP", "X-Client-IP", "Client-IP"):
        for value in msg.get_all(name, []):
            for ip in _valid_ips(value):
                if ip not in classifications: classifications[ip] = classify_ip(ip)
                claims.append({"header": name, "ip": ip, "trust": "forgeable_claim"})
    public = [ip for ip in chain_ips if classify_ip(ip) == "public"]
    origin = next((ip for ip in trusted_clients if classify_ip(ip) == "public"), None)
    if not origin:
        # First public sender-side IP recorded by the trusted receiving edge is the best chain clue.
        origin = next((ip for h in hops for ip in h["public_ips"]), None)
    return {"received_ips": chain_ips, "public_received_ips": public,
            "private_received_ips": [ip for ip in chain_ips if classify_ip(ip) != "public"],
            "client_ip_headers": list(dict.fromkeys(c["ip"] for c in claims)), "client_ip_claims": claims,
            "trusted_client_ips": trusted_clients, "origin_ip": origin, "earliest_public_ip": origin,
            "hops": hops, "ip_classifications": classifications}
