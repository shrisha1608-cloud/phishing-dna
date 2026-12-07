/** Centralized configuration, thresholds, brand lists, and keyword sets. */

export const PHISHING_HIGH = 80;
export const PHISHING_MEDIUM = 55;
export const SPAM_HIGH = 60;

export const RDAP_TIMEOUT_MS = 3000;
export const DNS_TIMEOUT_MS = 2000;
export const CACHE_TTL_MS = 300_000; // 5 minutes

export const DEFAULT_SETTINGS = Object.freeze({
  dnsLookupsEnabled: false,
  rdapEnabled: false,
  dohEndpoint: "https://cloudflare-dns.com/dns-query"
});

export const BRANDS = {
  paypal: [
    "paypal.com", "paypal.me", "paypal.co.uk", "paypal.ca",
    "paypal.de", "paypal.fr", "paypal.com.au"
  ],
  microsoft: [
    "microsoft.com", "microsoftonline.com", "live.com", "outlook.com",
    "office.com", "microsoft365.com", "office365.com", "azure.com",
    "windows.com", "xbox.com", "sharepoint.com"
  ],
  google: [
    "google.com", "google.co.in", "gmail.com", "youtube.com",
    "google.co.uk", "google.com.au", "google.de", "google.fr", "google.ca"
  ],
  apple: [
    "apple.com", "icloud.com", "me.com", "apple.co.uk",
    "apple.com.au", "apple.ca", "apple.de", "apple.fr"
  ],
  amazon: [
    "amazon.com", "amazon.in", "amazon.co.uk", "amazon.ca",
    "amazon.com.au", "amazon.de", "amazon.fr", "amazon.co.jp",
    "amazon.es", "amazon.it"
  ],
  netflix: ["netflix.com"],
  docusign: ["docusign.com", "docusign.net"],
  dropbox: ["dropbox.com"],
  linkedin: ["linkedin.com"],
  instagram: ["instagram.com"],
  facebook: ["facebook.com", "meta.com"],
  github: ["github.com"],
  sbi: ["sbi.co.in", "sbi.bank.in"],
  unstop: ["unstop.com", "unstop.email"],
  hsbc: ["hsbc.com", "hsbc.co.uk"],
  chase: ["chase.com"],
  "wells fargo": ["wellsfargo.com"],
  hdfc: ["hdfcbank.com", "hdfc.com"],
  icici: ["icicibank.com"],
  axis: ["axisbank.com"],
  paytm: ["paytm.com"],
  phonepe: ["phonepe.com"],
  irctc: ["irctc.co.in"],
  aadhaar: ["uidai.gov.in"],
  "income tax": ["incometax.gov.in"],
  "india post": ["indiapost.gov.in"],
  dhl: ["dhl.com"],
  fedex: ["fedex.com"]
};

export const TRUSTED_ORGS = {
  microsoft: new Set(["microsoft.com", "microsoftonline.com", "live.com", "outlook.com"]),
  google: new Set(["google.com", "google.co.in", "gmail.com", "youtube.com"]),
  sbi: new Set(["sbi.co.in", "sbi.bank.in"]),
  unstop: new Set(["unstop.com", "unstop.email"])
};

export const URGENCY = [
  "urgent", "immediately", "act now", "final warning", "suspended", "suspension",
  "expire", "expired", "within 24 hours", "within 48 hours", "last chance",
  "verify now", "action required", "failure to act", "limited account access",
  "time is running out", "last warning", "account locked", "security alert",
  "unusual activity", "confirm immediately", "update required", "verify today"
];

export const CREDENTIALS = [
  "password", "passcode", "login", "log in", "sign in", "signin", "verify your identity",
  "username", "credential", "security code", "one-time password", "confirm your password",
  "reset your password", "unlock your account", "verify account", "authentication required",
  "validate your credentials", "re-authenticate", "session expired", "login again"
];

export const FINANCIAL = [
  "payment", "invoice", "bank", "credit card", "debit card", "refund", "transaction",
  "wallet", "billing", "money", "transfer", "credit", "debit", "account balance",
  "₹", "upi", "beneficiary", "wire transfer", "swift", "iban", "routing number",
  "tax refund", "hmrc", "customs fee", "import duty"
];

export const SPAM_WORDS = [
  "unsubscribe", "newsletter", "promotion", "promotional", "offer", "discount", "sale",
  "deal", "campaign", "webinar", "event", "register now", "limited offer", "sponsored",
  "marketing", "updates", "announcement", "contest", "competition", "quiz", "reward",
  "giveaway", "free entry", "click here", "buy now", "order now", "shop now",
  "exclusive deal", "flash sale", "clearance", "special price"
];

export const BULK_HEADERS = [
  "list-unsubscribe", "list-id", "precedence: bulk", "precedence: list",
  "auto-submitted: auto-generated", "x-campaign", "x-mailer: bulk"
];

export const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "is.gd", "ow.ly", "buff.ly", "cutt.ly",
  "shorturl.at", "rebrand.ly", "bl.ink", "rb.gy", "short.link", "t.ly"
]);

export const SUSPICIOUS_TLDS = new Set([
  "zip", "mov", "click", "top", "xyz", "tk", "gq", "work", "country",
  "support", "rest", "cf", "ml", "ga", "buzz", "club", "online", "site"
]);

export const RISKY_ATTACHMENTS = [
  ".xlsm", ".xlam", ".docm", ".dotm", ".exe", ".js", ".vbs", ".scr",
  ".lnk", ".iso", ".hta", ".jar", ".bat", ".cmd", ".ps1", ".msi",
  ".dll", ".com", ".pif", ".reg", ".wsf"
];

export const TRACKING_PARAMS = new Set([
  "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content",
  "fbclid", "gclid", "ttclid", "msclkid", "dclid", "zanpid", "wickedid",
  "ref", "referrer", "source", "medium", "campaign", "clickid", "trackid",
  "s", "si", "spmid", "share_source", "share_medium"
]);
