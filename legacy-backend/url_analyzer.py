"""URL analysis: parsing, deduplication, DNS resolution, brand matching."""
import re
import socket
from concurrent.futures import ThreadPoolExecutor, TimeoutError
import ipaddress
from urllib.parse import urlparse, unquote, parse_qs, urlencode, urlunparse
from typing import List, Dict, Any, Optional
import tldextract

_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
_DNS_POOL = ThreadPoolExecutor(max_workers=8, thread_name_prefix="phishing-dna-dns")

from config import (
    BRANDS, TRUSTED_ORGS, SHORTENERS, SUSPICIOUS_TLDS, TRACKING_PARAMS, DNS_TIMEOUT, DNS_LOOKUPS_ENABLED
)
from utils import valid_ip, normalize_brand, ttl_cache


def registered_domain(host: str) -> str:
    e = _EXTRACTOR(host or "")
    return ".".join(x for x in [e.domain, e.suffix] if x)


def similarity(a: str, b: str) -> int:
    a, b = normalize_brand(a), normalize_brand(b)
    if not a or not b: return 0
    row = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        nxt = [i]
        for j, cb in enumerate(b, 1): nxt.append(min(nxt[-1] + 1, row[j] + 1, row[j-1] + (ca != cb)))
        row = nxt
    distance = row[-1]
    return round((1 - distance / max(len(a), len(b))) * 100)


def brand_matches(host: str) -> List[Dict[str, Any]]:
    host = (host or "").lower().strip(".")
    if not host: return []
    try: unicode_host = host.encode("ascii").decode("idna") if host.startswith("xn--") or ".xn--" in host else host
    except Exception: unicode_host = host
    labels = [x for x in unicode_host.split(".") if x]
    e = _EXTRACTOR(host)
    dom, reg = e.domain, registered_domain(host)
    out = []
    lure_words = {"login", "verify", "secure", "account", "support", "alert", "billing", "wallet", "auth", "confirm", "update", "security", "payment", "track", "delivery"}
    for brand, officials in BRANDS.items():
        if reg in officials:
            out.append({"brand":brand.title(), "score":100, "official":True, "official_domain":reg, "reason":"Known official registered domain"})
            continue
        b = normalize_brand(brand.replace(" ", ""))
        best = 0
        for label in labels:
            normalized = normalize_brand(label.replace("-", ""))
            # Minimum label length avoids tiny-label coincidences; homoglyphs are normalized by IDNA + map.
            if len(normalized) >= max(4, len(b)-1):
                best = max(best, similarity(normalized, b))
                if b in normalized and normalized != b: best = max(best, 86)
        brand_in_subdomain = any(b in normalize_brand(label.replace("-", "")) for label in labels[:-2])
        combosquat = any(b in normalize_brand(label.replace("-", "")) and any(lure in label for lure in lure_words) for label in labels)
        if brand_in_subdomain: best = max(best, 88)
        if combosquat: best = max(best, 90)
        try:
            scripts = {"latin" if "LATIN" in __import__("unicodedata").name(ch, "") else "other" for ch in unicode_host if ch.isalpha()}
            mixed_script = len(scripts) > 1
        except Exception: mixed_script = False
        if mixed_script and any(b in normalize_brand(label) for label in labels): best = max(best, 88)
        if best >= 72:
            why = "Brand in deceptive subdomain" if brand_in_subdomain else "Brand and lure word combined" if combosquat else "Look-alike domain label"
            out.append({"brand":brand.title(), "score":best, "official":False, "official_domain":officials[0], "reason":why, "mixed_script":mixed_script})
    return sorted(out, key=lambda x:x["score"], reverse=True)


def trusted_org_for_domain(domain: str) -> Optional[str]:
    reg = registered_domain(domain)
    for org, domains in TRUSTED_ORGS.items():
        if reg in domains:
            return org
    return None


def decode_nested_urls(value: str) -> List[str]:
    """Recover URLs embedded in tracking/redirect parameters without following them."""
    found = []
    current = value or ""
    for _ in range(4):
        for m in re.finditer(r"(?i)https?://", current):
            tail = current[m.start():]
            tail = re.split(r"""[\s<>"']+""", tail, maxsplit=1)[0].rstrip(".,);]}")
            if tail and tail not in found:
                found.append(tail)
        decoded = unquote(current)
        if decoded == current:
            break
        current = decoded
    return found


def strip_tracking_params(url: str) -> str:
    """Remove known tracking parameters to improve deduplication."""
    try:
        parsed = urlparse(url)
        if not parsed.query:
            return url
        qs = parse_qs(parsed.query, keep_blank_values=True)
        filtered = {k: v for k, v in qs.items() if k.lower() not in TRACKING_PARAMS}
        new_query = urlencode(filtered, doseq=True)
        return urlunparse(parsed._replace(query=new_query))
    except Exception:
        return url


def canonical_url_key(url: str) -> str:
    """Create a deduplication key for a URL."""
    try:
        url = strip_tracking_params(url)
        outer = urlparse(url if re.match(r"(?i)^https?://", url) else "http://" + url)
        outer_host = (outer.hostname or "").lower().rstrip(".")
        nested = decode_nested_urls(url)
        # Prefer the final embedded destination if it is a different host.
        for n in nested:
            nu = urlparse(n)
            nh = (nu.hostname or "").lower().rstrip(".")
            if nh and nh != outer_host:
                return f"{nh}{(nu.path or '/').rstrip('/') or '/'}"
        path = (outer.path or "/").rstrip("/") or "/"
        return f"{outer_host}{path}"
    except Exception:
        return (url or "").lower()


@ttl_cache(maxsize=256, ttl=300)
def resolve_all(host: str) -> List[str]:
    """Resolve only when enabled; isolate blocking getaddrinfo behind a real future timeout."""
    if not host or not DNS_LOOKUPS_ENABLED:
        return []
    if valid_ip(host):
        return [host]
    future = _DNS_POOL.submit(socket.getaddrinfo, host, None, 0, socket.SOCK_STREAM)
    try:
        results = list(dict.fromkeys(x[4][0] for x in future.result(timeout=DNS_TIMEOUT)))
        return results
    except TimeoutError:
        future.cancel()
        return []
    except Exception:
        return []


def analyze_url(url: str) -> Dict[str, Any]:
    """Analyze a single URL for structural risk indicators."""
    out = {
        "url": url, "host": "", "scheme": "", "destination_ips": [],
        "destination_ip": None, "indicators": [], "score": 0,
        "brand_matches": [], "redirects_not_followed": True,
        "nested_urls": [], "nested_targets": [], "tracking_redirect": False,
        "trusted_nested_target": False, "reputation": {"status": "not_checked"}
    }
    try:
        u = urlparse(url if re.match(r"(?i)^https?://", url) else "http://" + url)
        host = (u.hostname or "").lower().strip(".")
        scheme = u.scheme.lower()
        out.update(host=host, scheme=scheme)

        nested = [x for x in decode_nested_urls(url) if x.rstrip("/") != url.rstrip("/")]
        out["nested_urls"] = nested[:10]
        nested_targets = []
        for n in nested:
            nu = urlparse(n)
            nh = (nu.hostname or "").lower().strip(".")
            if nh:
                nested_targets.append({
                    "url": n, "host": nh,
                    "registered_domain": registered_domain(nh),
                    "trusted_org": trusted_org_for_domain(nh)
                })
        out["nested_targets"] = nested_targets[:10]
        trusted_nested = next((x for x in nested_targets if x["trusted_org"]), None)
        out["trusted_nested_target"] = bool(trusted_nested)
        out["tracking_redirect"] = bool(nested_targets) and (
            "/lo/" in (u.path or "").lower() or
            host in {"awstruck.me", "clicks.aweber.com", "click.mailchimp.com", "trk.example"}
        )
        marketing_tracker = out["tracking_redirect"] and out["trusted_nested_target"]

        if marketing_tracker:
            out["indicators"].append((
                "TRUSTED_MARKETING_REDIRECT", "INFO",
                f"Tracking link embeds a destination under {trusted_nested['registered_domain']}; decoded locally, not opened.", 0
            ))
        else:
            if scheme == "http":
                out["score"] += 8
                out["indicators"].append(("INSECURE_HTTP", "MEDIUM", "The link uses HTTP instead of HTTPS.", 8))
            if valid_ip(host):
                out["score"] += 18
                out["indicators"].append(("IP_HOST", "HIGH", "The URL uses a raw IP address instead of a normal domain.", 18))
            if u.username or u.password:
                out["score"] += 20
                out["indicators"].append(("URL_CREDENTIALS", "HIGH", "The URL contains embedded user information.", 20))
            if len(url) > 180:
                out["score"] += 7
                out["indicators"].append(("LONG_URL", "MEDIUM", "The URL is unusually long and may hide its destination.", 7))
            e = _EXTRACTOR(host)
            reg = registered_domain(host)
            if e.suffix in SUSPICIOUS_TLDS:
                out["score"] += 8
                out["indicators"].append(("SUSPICIOUS_TLD", "MEDIUM", f"The .{e.suffix} top-level domain is commonly abused.", 8))
            if reg in SHORTENERS or host in SHORTENERS:
                out["score"] += 12
                out["indicators"].append(("URL_SHORTENER", "MEDIUM", "A URL-shortening service hides the final destination.", 12))
            if len([x for x in e.subdomain.split(".") if x]) >= 3:
                out["score"] += 5
                out["indicators"].append(("DEEP_SUBDOMAIN", "LOW", "The host contains multiple subdomain levels.", 5))
            path = (u.path + "?" + u.query).lower()
            if any(x in path for x in ["/login", "/verify", "/signin", "/account", "password", "secure", "/unlock", "/auth", "/confirm"]):
                out["score"] += 7
                out["indicators"].append(("SENSITIVE_PATH", "MEDIUM", "The URL path suggests account or credential activity.", 7))
            if "@" in url:
                out["score"] += 8
                out["indicators"].append(("AT_SYMBOL", "MEDIUM", "The URL contains @, which can obscure the actual host.", 8))
            out["brand_matches"] = brand_matches(host)
            for bm in out["brand_matches"][:2]:
                if not bm["official"] and bm["score"] >= 78:
                    pts = 24
                    out["score"] += pts
                    out["indicators"].append(("BRAND_LOOKALIKE", "HIGH",
                        f"The domain resembles {bm['brand']} ({bm['score']}% similarity) but is not {bm['official_domain']}.", pts))

        out["destination_ips"] = resolve_all(host)
        out["destination_ip"] = out["destination_ips"][0] if out["destination_ips"] else None
        if any(ipaddress.ip_address(x).is_private for x in out["destination_ips"] if valid_ip(x)):
            out["indicators"].append(("PRIVATE_DESTINATION", "INFO", "The destination resolves to a private/local address.", 0))
    except Exception as ex:
        out["indicators"].append(("URL_PARSE_ERROR", "LOW", f"Could not fully parse URL: {ex}", 0))
    return out
