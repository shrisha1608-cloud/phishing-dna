# Phishing DNA

**100% Standalone Explainable Email Security & SOC Triage — Chrome Extension (Manifest V3)**

Phishing DNA is a privacy-first, zero-backend Chrome extension for real-time Gmail triage and Security Operations Center (SOC) investigations. Everything runs locally inside the extension's Manifest V3 service worker — **no Python installation, no local server, and no external API keys required**.

Instead of a black-box "Safe / Unsafe" label, Phishing DNA breaks every email into **8 Threat DNA dimensions**, separates **phishing risk** from **spam/bulk marketing signals**, parses **RFC `Received` hop chains & origin IPs**, verifies **SPF/DKIM/DMARC alignment**, inspects **`.eml` attachments & links statically**, and generates **defanged IOCs & print-friendly PDF incident reports**.

---

## Install (Zero Backend Required)

1. Open Chrome and navigate to `chrome://extensions`.
2. Enable **Developer mode** (top-right toggle).
3. Click **Load unpacked** and select the **`extensions`** folder (the folder containing `manifest.json`).
4. Open an email in **Gmail** (`https://mail.google.com`) — reload the Gmail tab once if it was already open — and click the **Phishing DNA** icon in your toolbar.

> **Tip:** If Gmail restricts automatic *Show original* header retrieval for a message, expand **Paste raw headers or load .eml** in the popup to paste original RFC822 headers or drag-and-drop a saved `.eml` file.

---

## Privacy Model

- **100% Local Analysis by Default:** Email content, raw headers, `.eml` files, URL structural analysis, brand/homoglyph detection, attachment/ZIP inspection, authentication parsing, and Threat DNA scoring all run **entirely inside your browser** with zero network requests.
- **Zero Link Detonation:** Message URLs and nested tracking redirects are decoded statically. Phishing DNA **never** visits, requests, or follows any URL found in an email.
- **Optional External Lookups (OFF by default):** You can opt in via **Settings · Optional Network Lookups** in the popup:
  1. **DNS-over-HTTPS (DoH):** Sends sender and URL domain names to `https://cloudflare-dns.com/dns-query` to resolve `A`/`AAAA` IP addresses.
  2. **RDAP Domain & IP Context:** Sends the sender's registered domain and public IPs to `https://rdap.org` for domain registration age, registrar, and IP network allocation metadata (cached in `chrome.storage.session`).
- **Minimal Host Permissions:** The extension requests host permissions only for `mail.google.com` (Gmail header/DOM triage), `rdap.org` (optional RDAP), and `cloudflare-dns.com` (optional DoH).

---

## Key Features

| Capability | Description |
| --- | --- |
| **Dual Risk Scoring** | Independent `Phishing Risk (0–100)` and `Spam / Bulk (0–100)` scores with explicit confidence & missing-evidence reporting. |
| **8-Dimension Threat DNA** | Expandable breakdown across *Impersonation*, *Credential Harvesting*, *Social Engineering*, *Domain Manipulation*, *URL Risk*, *Attachment Risk*, *Spam / Bulk Signal*, and *Authentication Confidence*. |
| **Gmail Integration + `.eml` Fallback** | Multi-message thread picker, automatic *Show original* RFC822 header retrieval (supporting `/mail/u/N/` accounts), plus manual header paste and drag-and-drop `.eml` parsing. |
| **Network Hop & IP Attribution** | Parses RFC 5322 `Received` chains and receiver-authored `Received-SPF` / `Authentication-Results` `client-ip`, classifies IPv4/IPv6 ranges (`public`, `private`, `loopback`, `shared_or_ula`, `documentation`), and highlights the earliest public origin IP. |
| **Auth Alignment Verification** | Extracts `SPF`, `DKIM`, and `DMARC` results strictly from supplied headers and verifies domain alignment against the visible `From` header. |
| **Brand Lookalike & Homoglyph Detection** | Offline bundled Public Suffix List, Punycode/IDNA decoding, Levenshtein similarity, leet-speak & Cyrillic homoglyph normalization, and combosquatting detection. |
| **Static Attachment Inspection** | Flags risky executable/script extensions, deceptive double extensions, HTML attachments, and (for `.eml` uploads) nested archives and Office macro streams (`vbaProject.bin`). |
| **SOC Dashboard & Standalone PDF Report** | Chrome Side Panel dashboard with Dark/Light themes, defanged IOC copy (`hxxps[:]//`, `[.]`), JSON/CSV export, and a built-in print-friendly A4 SOC Incident Report (`report.html`). |

---

## Architecture

```mermaid
flowchart LR
    A["Gmail Tab (content.js)"] -->|DOM + permmsgid| B["Popup & Side Panel UI"]
    B -->|ANALYZE_EMAIL / FETCH_GMAIL_ORIGINAL| C["MV3 Service Worker (background.js)"]
    C --> D["extensions/engine/ ES Modules"]
    D --> E["eml_parser · network · auth_parser"]
    D --> F["psl · url_analyzer · engine"]
    D -.->|Optional, OFF by default| G["DoH (cloudflare-dns.com) & RDAP (rdap.org)"]
    B --> H["Standalone Print-to-PDF Report (report.html)"]
```

---

## Project Structure

```text
Phishing_DNA/
├── extensions/                  # <-- Load this folder in chrome://extensions
│   ├── manifest.json            # Chrome Manifest V3 (ES module service worker)
│   ├── background.js            # Service worker running the analysis engine
│   ├── content.js               # Gmail & generic webmail DOM extractor
│   ├── popup.html / popup.js    # Quick triage popup + optional lookup settings
│   ├── sidepanel.html / .js     # Full SOC investigation dashboard
│   ├── report.html / report.js  # Print-friendly standalone SOC PDF report
│   ├── styles.css               # Light & Dark SOC stylesheet
│   ├── icons/                   # Extension icons (16, 48, 128 px)
│   └── engine/                  # Pure-JS ES module analysis engine
│       ├── config.js            # Thresholds, brands, trusted orgs, keyword lists
│       ├── utils.js             # HTML unescaping, IPv4/IPv6 parser, homoglyphs
│       ├── psl.js               # Offline Public Suffix List & registered domain
│       ├── network.js           # RFC Received hop parser & IP classification
│       ├── auth_parser.js       # SPF / DKIM / DMARC & alignment parser
│       ├── url_analyzer.js      # Brand lookalike, nested URLs, dedup, optional DoH
│       ├── eml_parser.js        # RFC 5322 / MIME / ZIP attachment parser
│       ├── intel.js             # Optional RDAP lookups + session storage cache
│       └── engine.js            # Scoring, spam vs phishing, Threat DNA, IOCs
├── tests/
│   ├── engine.test.js           # Node built-in test suite (node --test)
│   └── test_analysis.py         # Legacy Python test reference
├── legacy-backend/              # Original Python FastAPI backend (reference only)
└── package.json
```

---

## Running Tests

Requires **Node.js 20+** (zero npm dependencies required):

```powershell
node --test tests/engine.test.js
```

---

## Limitations

- **Headers can be forged** before a trusted receiving server appends its own `Received` and `Authentication-Results` records. Origin attribution is a best-effort network clue, not proof of attacker identity or physical location.
- **`X-Originating-IP` / `X-Client-IP`** headers are explicitly labeled as forgeable claims.
- **Gmail `mailed-by` and `signed-by`** labels are contextual only and are never treated as verified SPF/DKIM/DMARC passes.
- **Offline PSL snapshot:** The bundled Public Suffix List covers standard TLDs and common multi-part ccTLDs/hosting suffixes; niche suffixes can be added to `extensions/engine/psl.js`.
- **Advisory tool:** A low score reflects the absence of detected risk signals in the available evidence and does not guarantee safety.
