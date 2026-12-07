"""Domain intelligence: RDAP lookups with caching. Never treat failure as malicious."""
import requests
from datetime import datetime, timezone
from typing import Dict, Any
from utils import valid_ip, ttl_cache
from config import RDAP_TIMEOUT, RDAP_ENABLED


@ttl_cache(maxsize=128, ttl=300)
def rdap_domain_info(domain: str) -> Dict[str, Any]:
    """Optional free RDAP lookup. Only queries the RDAP service; never visits the target domain."""
    if not domain or valid_ip(domain) or not RDAP_ENABLED:
        return {"status": "not_applicable"}
    try:
        r = requests.get(
            f"https://rdap.org/domain/{domain}",
            timeout=RDAP_TIMEOUT,
            headers={"User-Agent": "PhishingDNA/9.0", "Accept": "application/json"}
        )
        if not r.ok:
            return {"status": "unavailable", "http_status": r.status_code}
        data = r.json()
        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", [])}
        created = events.get("registration") or events.get("registered") or events.get("creation")
        age_days = None
        if created:
            try:
                age_days = max(0, (datetime.now(timezone.utc) - datetime.fromisoformat(created.replace("Z", "+00:00"))).days)
            except Exception:
                pass
        registrar = None
        for entity in data.get("entities", []):
            if "registrar" not in entity.get("roles", []):
                continue
            registrar = entity.get("handle")
            vcard = entity.get("vcardArray", [])
            if len(vcard) > 1:
                registrar = next((entry[3] for entry in vcard[1] if len(entry) > 3 and entry[0] == "fn"), registrar)
            break
        return {
            "status": "ok",
            "created": created,
            "age_days": age_days,
            "registrar": registrar,
            "rdap_url": f"https://rdap.org/domain/{domain}"
        }
    except requests.exceptions.Timeout:
        return {"status": "unavailable", "error": "RDAP lookup timed out"}
    except Exception as ex:
        return {"status": "unavailable", "error": str(ex)[:160]}


@ttl_cache(maxsize=256, ttl=300)
def rdap_ip_info(ip: str) -> Dict[str, Any]:
    """Optional network registration context for an IP; never contacts the IP itself."""
    if not ip or not valid_ip(ip) or not RDAP_ENABLED:
        return {"status": "not_checked"}
    try:
        r = requests.get(
            f"https://rdap.org/ip/{ip}", timeout=RDAP_TIMEOUT,
            headers={"User-Agent": "PhishingDNA/10.0", "Accept": "application/json"}
        )
        if not r.ok:
            return {"status": "unavailable", "http_status": r.status_code}
        data = r.json()
        cidr = None
        ranges = data.get("cidr0_cidrs", [])
        if ranges:
            item = ranges[0]
            cidr = f"{item.get('v4prefix') or item.get('v6prefix')}/{item.get('length')}"
        return {
            "status": "ok", "name": data.get("name"),
            "country": data.get("country"), "cidr": cidr,
            "start_address": data.get("startAddress"), "end_address": data.get("endAddress")
        }
    except requests.exceptions.Timeout:
        return {"status": "unavailable", "error": "IP RDAP lookup timed out"}
    except Exception as ex:
        return {"status": "unavailable", "error": str(ex)[:160]}
