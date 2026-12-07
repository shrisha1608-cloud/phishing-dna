"""Centralized configuration with environment overrides."""
import os
from typing import Set, Dict, List
from pathlib import Path
import json

# ── Server ──
HOST = os.getenv("PHISHING_DNA_HOST", "127.0.0.1")
PORT = int(os.getenv("PHISHING_DNA_PORT", "8000"))
CORS_ORIGINS = [x.strip() for x in os.getenv("PHISHING_DNA_CORS", "").split(",") if x.strip()]
API_KEY = os.getenv("PHISHING_DNA_API_KEY", "")

# ── Scoring Thresholds ──
PHISHING_HIGH = int(os.getenv("PHISHING_HIGH", "80"))
PHISHING_MEDIUM = int(os.getenv("PHISHING_MEDIUM", "55"))
SPAM_HIGH = int(os.getenv("SPAM_HIGH", "60"))

# Brand data is maintained in brands.json so analysts can review and extend it.
BRAND_DATA = json.loads((Path(__file__).with_name("brands.json")).read_text(encoding="utf-8"))
BRANDS: Dict[str, List[str]] = BRAND_DATA["brands"]
TRUSTED_ORGS: Dict[str, Set[str]] = {k: set(v) for k, v in BRAND_DATA["trusted_orgs"].items()}

# ── Keyword Lists ──
URGENCY: List[str] = [
    "urgent", "immediately", "act now", "final warning", "suspended", "suspension",
    "expire", "expired", "within 24 hours", "within 48 hours", "last chance",
    "verify now", "action required", "failure to act", "limited account access",
    "time is running out", "last warning", "account locked", "security alert",
    "unusual activity", "confirm immediately", "update required", "verify today"
]

CREDENTIALS: List[str] = [
    "password", "passcode", "login", "log in", "sign in", "signin", "verify your identity",
    "username", "credential", "security code", "one-time password", "confirm your password",
    "reset your password", "unlock your account", "verify account", "authentication required",
    "validate your credentials", "re-authenticate", "session expired", "login again"
]

FINANCIAL: List[str] = [
    "payment", "invoice", "bank", "credit card", "debit card", "refund", "transaction",
    "wallet", "billing", "money", "transfer", "credit", "debit", "account balance",
    "₹", "upi", "beneficiary", "wire transfer", "swift", "iban", "routing number",
    "tax refund", "hmrc", "customs fee", "import duty"
]

SPAM_WORDS: List[str] = [
    "unsubscribe", "newsletter", "promotion", "promotional", "offer", "discount", "sale",
    "deal", "campaign", "webinar", "event", "register now", "limited offer", "sponsored",
    "marketing", "updates", "announcement", "contest", "competition", "quiz", "reward",
    "giveaway", "free entry", "click here", "buy now", "order now", "shop now",
    "exclusive deal", "flash sale", "clearance", "special price"
]

BULK_HEADERS: List[str] = [
    "list-unsubscribe", "list-id", "precedence: bulk", "precedence: list",
    "auto-submitted: auto-generated", "x-campaign", "x-mailer: bulk"
]

SHORTENERS: Set[str] = {
    "bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "buff.ly", "cutt.ly",
    "shorturl.at", "rebrand.ly", "bl.ink", "rb.gy", "short.link", "t.ly"
}

SUSPICIOUS_TLDS: Set[str] = {
    "zip", "mov", "click", "top", "xyz", "tk", "gq", "work", "country",
    "support", "rest", "cf", "ml", "ga", "buzz", "club", "online", "site"
}

RISKY_ATTACHMENTS: tuple = (
    ".xlsm", ".xlam", ".docm", ".dotm", ".exe", ".js", ".vbs", ".scr",
    ".lnk", ".iso", ".hta", ".jar", ".bat", ".cmd", ".ps1", ".msi",
    ".dll", ".com", ".pif", ".reg", ".wsf"
)

# ── Network ──
RDAP_TIMEOUT = float(os.getenv("RDAP_TIMEOUT", "3.0"))
DNS_TIMEOUT = float(os.getenv("DNS_TIMEOUT", "2.0"))
DNS_LOOKUPS_ENABLED = os.getenv("PHISHING_DNA_DNS", "false").lower() in {"1", "true", "yes"}
RDAP_ENABLED = os.getenv("PHISHING_DNA_RDAP", "false").lower() in {"1", "true", "yes"}
CACHE_TTL = int(os.getenv("CACHE_TTL", "300"))  # 5 minutes

# ── URL Deduplication ──
TRACKING_PARAMS: Set[str] = {
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
    "fbclid", "gclid", "ttclid", "msclkid", "dclid", "zanpid", "wickedid",
    "ref", "referrer", "source", "medium", "campaign", "clickid", "trackid",
    "s", "si", "spmid", "share_source", "share_medium"
}
