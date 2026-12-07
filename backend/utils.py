"""Shared utilities, text processing, and caching."""
import re
import html
import hashlib
import functools
import time
import threading
from typing import Callable, Any


def clean(s: str) -> str:
    """Normalize whitespace and unescape HTML entities."""
    return re.sub(r"\s+", " ", html.unescape(s or "")).strip()


def extract_urls(text: str) -> list:
    """Extract HTTP(S) URLs from raw text."""
    found = re.findall(r"""(?i)\b(?:https?://|www\.)[^\s<>"']+""", text or "")
    return list(dict.fromkeys(x.rstrip(".,);]}") for x in found))


def valid_ip(s: str) -> bool:
    """Validate IPv4 or IPv6 address."""
    import ipaddress
    try:
        ipaddress.ip_address(s)
        return True
    except Exception:
        return False


def ttl_cache(maxsize: int = 128, ttl: int = 300):
    """Simple in-memory TTL cache decorator."""
    cache = {}
    lock = threading.RLock()
    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args, **kwargs):
            key = hashlib.sha256(str(args + tuple(sorted(kwargs.items()))).encode()).hexdigest()
            now = time.time()
            with lock:
                if key in cache:
                    value, expiry = cache[key]
                    if now < expiry:
                        return value
            result = func(*args, **kwargs)
            with lock:
                cache[key] = (result, now + ttl)
                if len(cache) > maxsize:
                    oldest = min(cache, key=lambda k: cache[k][1])
                    del cache[oldest]
            return result
        def clear():
            with lock:
                cache.clear()
        wrapper.cache = cache
        wrapper.clear = clear
        return wrapper
    return decorator


def normalize_brand(s: str) -> str:
    """Leet-speak normalization for brand similarity."""
    homoglyphs = {"а":"a", "ɑ":"a", "с":"c", "ԁ":"d", "е":"e", "ҽ":"e", "һ":"h", "і":"i", "ӏ":"l", "м":"m", "ո":"n", "о":"o", "р":"p", "զ":"q", "г":"r", "ѕ":"s", "т":"t", "υ":"u", "ѵ":"v", "х":"x", "у":"y"}
    return (s or "").lower().translate(str.maketrans({
        "0":"o", "1":"l", "3":"e", "4":"a", "5":"s", "6":"g", "7":"t", "8":"b", "9":"g", **homoglyphs
    }))
