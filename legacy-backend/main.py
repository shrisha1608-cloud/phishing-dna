"""Phishing DNA API."""
import json
import logging
import re
import time
import io
import zipfile
from email import policy
from email.parser import BytesParser
from html import unescape
from typing import Any, Dict

from fastapi import FastAPI, Request, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from config import HOST, PORT, CORS_ORIGINS, API_KEY
from models import EmailRequest
from engine import build_analysis
from report import generate_pdf

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logger = logging.getLogger("phishing_dna")
MAX_REQUEST_BYTES = 1_200_000
MAX_EML_BYTES = 1_000_000
app = FastAPI(title="Phishing DNA API", version="10.0.0", description="Explainable email security analysis.")
app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS,
    allow_origin_regex=r"^chrome-extension://[a-p]{32}$", allow_credentials=False,
    allow_methods=["POST", "GET"], allow_headers=["Content-Type", "X-API-Key"])

@app.middleware("http")
async def request_limits_and_auth(request: Request, call_next):
    start = time.monotonic()
    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_REQUEST_BYTES:
        return JSONResponse({"detail": "Request exceeds 1 MB limit"}, status_code=413)
    if API_KEY and request.method != "OPTIONS" and request.url.path in ("/analyze", "/analyze/eml", "/analyze/headers", "/report") and request.headers.get("x-api-key", "") != API_KEY:
        logger.warning(json.dumps({"event":"unauthorized", "path":request.url.path}))
        return JSONResponse({"detail":"Invalid or missing API key"}, status_code=401)
    response = await call_next(request)
    logger.info(json.dumps({"event":"request", "method":request.method, "path":request.url.path,
        "status":response.status_code, "duration_ms":round((time.monotonic()-start)*1000,1)}))
    return response

def _message_from_eml(raw: bytes) -> Dict[str, Any]:
    if len(raw) > MAX_EML_BYTES: raise HTTPException(413, "Message exceeds 1 MB limit")
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    body_parts, links, attachments, link_texts = [], [], [], []
    for part in msg.walk():
        if part.is_multipart(): continue
        filename = part.get_filename()
        if filename:
            payload = part.get_payload(decode=True) or b""
            detail = {"name":filename, "type":part.get_content_type(), "size":len(payload)}
            if filename.lower().endswith((".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk")):
                try:
                    with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                        names = archive.namelist()
                        detail["nested_archive"] = any(n.lower().endswith((".zip", ".7z", ".rar")) for n in names)
                        detail["macro_content"] = any("vbaproject.bin" in n.lower() for n in names)
                except (zipfile.BadZipFile, OSError): pass
            attachments.append(detail)
        elif part.get_content_type() == "text/plain":
            try: body_parts.append(part.get_content())
            except Exception: pass
        elif part.get_content_type() == "text/html":
            try:
                html = part.get_content()
                body_parts.append(unescape(re.sub(r"<[^>]+>", " ", html)))
                links.extend(re.findall(r"(?i)href=[\"'](https?://[^\"']+)", html))
                for match in re.finditer(r"(?is)<a\b[^>]*href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", html):
                    label = unescape(re.sub(r"<[^>]+>", " ", match.group(2))).strip()
                    if match.group(1).lower().startswith("http"):
                        link_texts.append({"text":label, "href":match.group(1)})
            except Exception: pass
    raw_headers = "\n".join(f"{k}: {v}" for k,v in msg.items())
    return {"sender":str(msg.get("From", "")), "subject":str(msg.get("Subject", "")),
        "body":"\n".join(body_parts)[:200000], "links":list(dict.fromkeys(links)),
        "attachments":attachments, "link_texts":link_texts, "raw_eml":raw.decode("utf-8", errors="replace"), "raw_headers":raw_headers, "source_hint":"eml-upload"}

def _analyze(payload: EmailRequest):
    req = payload.model_dump()
    if req.get("raw_eml"):
        parsed = _message_from_eml(req["raw_eml"].encode("utf-8", errors="replace"))
        for k, v in req.items():
            if k != "raw_eml" and v and not parsed.get(k):
                parsed[k] = v
        req = parsed
    return build_analysis(req)

@app.get("/")
def root():
    return {"name":"Phishing DNA", "status":"online", "version":"10.0.0",
            "features":["explainable-risk", "separate-spam-score", "raw-eml-analysis", "received-hop-attribution"]}

@app.post("/analyze")
def analyze(req: EmailRequest):
    try: return _analyze(req)
    except HTTPException: raise
    except Exception as exc:
        logger.exception("Analysis failed")
        raise HTTPException(status_code=500, detail="Analysis failed; see backend logs") from exc

@app.post("/analyze/eml")
async def analyze_eml(request: Request):
    raw = await request.body()
    if len(raw) > MAX_REQUEST_BYTES: raise HTTPException(413, "Message exceeds 1 MB limit")
    try: return build_analysis(_message_from_eml(raw))
    except HTTPException: raise
    except Exception as exc: raise HTTPException(400, "Unable to parse .eml message") from exc

@app.post("/analyze/headers")
async def analyze_headers(request: Request):
    raw = await request.body()
    if len(raw) > 200_000: raise HTTPException(413, "Headers exceed 200 KB limit")
    try:
        data = json.loads(raw) if request.headers.get("content-type", "").startswith("application/json") else {"raw_headers":raw.decode("utf-8", errors="replace")}
        return build_analysis(EmailRequest(**data).model_dump())
    except Exception as exc: raise HTTPException(400, "Send raw headers as text or JSON with raw_headers") from exc

@app.post("/report")
def report(request: Dict[str, Any]):
    try:
        analysis = request.get("analysis")
        if not isinstance(analysis, dict):
            email_req = EmailRequest(**request.get("email", request))
            analysis = _analyze(email_req)
        return generate_pdf(analysis, request.get("email", {}))
    except Exception as exc:
        logger.exception("Report generation failed")
        raise HTTPException(status_code=400, detail="Report payload is invalid") from exc

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host=HOST, port=PORT)
