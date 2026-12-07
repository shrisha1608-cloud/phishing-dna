# Phishing DNA

**Explainable Email Security & SOC Triage — Chrome Extension (Manifest V3) + Local FastAPI Engine**

Phishing DNA is a privacy-first, explainable email security analyzer built for real-time Gmail triage and Security Operations Center (SOC) investigations. Instead of giving a black-box "Safe / Unsafe" label, Phishing DNA breaks every email down into **8 Threat DNA dimensions**, separates **phishing risk** from **spam/bulk marketing signals**, extracts **SMTP hop chains & origin IPs**, verifies **SPF/DKIM/DMARC alignment**, and exports **defanged IOCs & PDF incident reports** — all locally without ever visiting or clicking a single link in the email.

---

## Why Phishing DNA?

- **Explainable by design:** Every single point in the `0–100` risk score maps to a concrete, human-readable indicator and evidence string.
- **Phishing vs. Spam Separation:** Legitimate newsletters and bulk marketing emails are scored on a separate `Spam / Bulk` axis so they do not trigger false-positive phishing alerts.
- **Zero Link Detonation:** Message URLs and nested tracking redirects are decoded and analyzed statically on your machine. The engine **never** requests, follows, or opens any URL from an email.
- **Accurate SMTP & IP Attribution:** Automatically retrieves Gmail's **Show original** RFC822 headers (supporting multi-account `/mail/u/N/` sessions), parses `Received` hop chains, separates public vs. private/CGNAT/documentation IPs, and extracts receiver-authored `Received-SPF` / `Authentication-Results` `client-ip` values.
- **SOC-Ready Artifacts:** One-click defanged IOC copy (`hxxps[:]//`, `[.]`), JSON/CSV IOC exports, and automated multi-section **PDF Incident Reports**.

---

## Key Features

| Capability | Description |
| --- | --- |
| **Dual Risk Scoring** | Independent `Phishing Risk (0–100)` and `Spam / Bulk (0–100)` scores with explicit confidence & missing-evidence tracking. |
| **8-Dimension Threat DNA** | Interactive breakdown across *Impersonation*, *Credential Harvesting*, *Social Engineering*, *Domain Manipulation*, *URL Risk*, *Attachment Risk*, *Spam / Bulk Signal*, and *Authentication Confidence*. |
| **Gmail Integration + Fallback** | Works directly on `mail.google.com` with multi-message thread picking, automatic *Show original* header fetch, plus manual raw-header paste and drag-and-drop `.eml` upload. |
| **Network Hop & IP Attribution** | Parses RFC `Received` chains, computes inter-hop delays, classifies IPv4/IPv6 ranges (`public`, `private`, `loopback`, `shared_or_ula`, `documentation`), and highlights the earliest public origin IP. |
| **Auth Alignment Verification** | Extracts `SPF`, `DKIM`, and `DMARC` results strictly from supplied headers (never fabricating passes) and checks domain alignment against the visible `From` header. |
| **Brand Lookalike & Homoglyph Detection** | Uses Levenshtein similarity, IDNA/Punycode decoding, leet-speak & Cyrillic homoglyph normalization, and combosquatting detection against configurable `brands.json`. |
| **Static Attachment Inspection** | Flags risky executable/script extensions, deceptive double extensions, HTML attachments, and (for `.eml` uploads) nested archives and Office macro streams (`vbaProject.bin`). |
| **Dark & Light SOC Dashboard** | Modern Chrome Popup with radial risk gauge, live backend status, Origin IP & Auth badges, plus a full Chrome Side Panel investigation dashboard. |

---

## Architecture

```mermaid
flowchart LR
    A["Gmail Tab (content.js)"] -->|Extract DOM & permmsgid| B["Popup & Side Panel UI"]
    B -->|FETCH_GMAIL_ORIGINAL| C["MV3 Service Worker (background.js)"]
    C -->|Show Original RFC822 Headers| B
    B -->|POST /analyze & /report| D["Local FastAPI Backend (127.0.0.1:8000)"]
    D --> E["Scoring Engine & Threat DNA"]
    D --> F["RFC Received & IP Parser"]
    D --> G["Auth Alignment Parser"]
    D --> H["Static URL & Brand Analyzer"]
    D --> I["PDF Report Generator"]
```

---

## Project Structure

```text
Phishing_DNA/
├── backend/
│   ├── main.py            # FastAPI server, CORS, .eml parser, API routes
│   ├── engine.py          # Core phishing + spam scoring & Threat DNA engine
│   ├── network.py         # RFC Received hop parser & IP classification
│   ├── auth_parser.py     # SPF / DKIM / DMARC & alignment parser
│   ├── url_analyzer.py    # Static URL, nested redirect, homoglyph & brand matching
│   ├── intel.py           # Optional RDAP domain & IP registration lookup (cached)
│   ├── report.py          # ReportLab SOC PDF incident report generator
│   ├── config.py          # Environment config, thresholds, keyword sets
│   ├── brands.json        # Brand domains & trusted organization mapping
│   ├── models.py          # Pydantic request/response schemas
│   ├── utils.py           # Shared utilities, TTL cache, homoglyph normalization
│   └── requirements.txt   # Python dependencies
├── extensions/            # <-- Load this folder in chrome://extensions
│   ├── manifest.json      # Chrome Manifest V3 configuration
│   ├── background.js      # MV3 service worker (Gmail Show Original + Side Panel)
│   ├── content.js         # Gmail & generic webmail DOM extractor
│   ├── popup.html / .js   # Quick triage popup with risk gauge, IP & auth pills
│   ├── sidepanel.html/.js # Full SOC investigation dashboard & IOC/PDF exports
│   ├── setup.html         # Local backend setup helper page
│   ├── styles.css         # Light & Dark mode stylesheet
│   └── icons/             # Extension icons (16x16, 48x48, 128x128)
└── tests/
    └── test_analysis.py   # Pytest suite covering headers, IPs, auth, scoring & EML
```

---

## Quick Start

### 1. Start the Local Backend

Requires **Python 3.10+**.

```powershell
cd backend
python -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

The API runs locally at `http://127.0.0.1:8000`.

#### Optional Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `PHISHING_DNA_DNS` | `false` | Set to `1` to enable bounded-thread DNS resolution for sender/URL hosts. |
| `PHISHING_DNA_RDAP` | `false` | Set to `1` to enable optional RDAP domain age & IP network registration lookups. |
| `PHISHING_DNA_API_KEY` | *(empty)* | Set to require an `X-API-Key` header on analysis and report routes. |
| `PHISHING_DNA_HOST` / `PORT` | `127.0.0.1` / `8000` | Bind address and port for the FastAPI server. |

### 2. Load the Chrome Extension

1. Make sure the backend is running (`python main.py`).
2. Open Chrome and navigate to `chrome://extensions`.
3. Enable **Developer mode** (top-right toggle).
4. Click **Load unpacked** and select the **`extensions`** folder (the folder containing `manifest.json`).
5. Open any email in **Gmail** (`https://mail.google.com`), reload the Gmail tab once if it was already open, and click the **Phishing DNA** icon in your toolbar.
6. View instant triage in the popup (Risk Gauge, Origin IP, Auth status, Top Evidence) or click **Open Full SOC Dashboard** for the complete Side Panel analysis and PDF report export.

> **Tip:** If Gmail restricts automatic *Show original* fetching for a message, expand **Paste raw headers or load .eml** in the popup to paste original headers or drag-and-drop a saved `.eml` file.

---

## API Endpoints

| Method & Path | Description |
| --- | --- |
| `GET /` | Health check and feature metadata. |
| `POST /analyze` | Analyze JSON email payload (supports `raw_headers` and `raw_eml`). |
| `POST /analyze/eml` | Analyze raw `.eml` bytes directly (up to 1 MB). |
| `POST /analyze/headers` | Analyze pasted raw RFC822 headers as plain text or JSON. |
| `POST /report` | Generate a downloadable SOC Incident Report PDF. |

---

## Running Tests

From the project root:

```powershell
backend\.venv\Scripts\python.exe -m pytest -q
```

---

## Security Principles & Limitations

- **Headers can be forged** before a trusted receiving server appends its own `Received` and `Authentication-Results` records. Origin attribution represents the best-effort network hop clue, not legal proof of attacker identity or physical location.
- **`X-Originating-IP` / `X-Client-IP`** headers are explicitly marked as forgeable claims.
- **Gmail's `mailed-by` and `signed-by`** UI labels are shown for context only and are never treated as verified SPF/DKIM/DMARC passes.
- **No dynamic execution:** Attachment bytes are never executed, and links are never visited. Nested archive and macro checks run only when full `.eml` bytes are supplied.
- **Advisory tool:** A low score reflects the absence of detected risk signals in the available evidence and is not a guarantee of safety.
