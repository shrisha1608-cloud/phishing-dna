"""Pydantic models for request/response validation."""
from pydantic import BaseModel, Field, field_validator
from typing import List, Dict, Any, Optional


class AttachmentMeta(BaseModel):
    name: str = ""
    type: Optional[str] = None
    size: Optional[int] = None
    sha256: Optional[str] = None


class EmailRequest(BaseModel):
    sender: str = ""
    subject: str = ""
    body: str = ""
    links: List[str] = Field(default_factory=list)
    attachments: List[AttachmentMeta] = Field(default_factory=list)
    raw_headers: str = ""
    page_url: str = ""
    page_title: str = ""
    sender_name: str = ""
    mailed_by: str = ""
    signed_by: str = ""
    source_hint: str = ""
    raw_eml: str = ""
    link_texts: List[Dict[str, str]] = Field(default_factory=list)

    @field_validator("body", "raw_headers", mode="before")
    @classmethod
    def clamp_length(cls, v):
        if isinstance(v, str) and len(v) > 200_000:
            return v[:200_000]
        return v or ""

    @field_validator("raw_eml", mode="before")
    @classmethod
    def clamp_eml(cls, v):
        return v[:1_000_000] if isinstance(v, str) else (v or "")


class UrlResult(BaseModel):
    url: str
    host: str = ""
    scheme: str = ""
    destination_ips: List[str] = Field(default_factory=list)
    destination_ip: Optional[str] = None
    indicators: List[tuple] = Field(default_factory=list)
    score: int = 0
    brand_matches: List[Dict[str, Any]] = Field(default_factory=list)
    redirects_not_followed: bool = True
    nested_urls: List[str] = Field(default_factory=list)
    nested_targets: List[Dict[str, Any]] = Field(default_factory=list)
    tracking_redirect: bool = False
    trusted_nested_target: bool = False
    reputation: Dict[str, Any] = Field(default_factory=dict)


class Indicator(BaseModel):
    id: str
    severity: str
    evidence: str
    points: int


class AuthenticationResult(BaseModel):
    spf: str = "NOT_EXPOSED"
    dkim: str = "NOT_EXPOSED"
    dmarc: str = "NOT_EXPOSED"
    alignment: str = "NOT_ASSESSED"
    mail_from: str = ""
    dkim_domain: str = ""
    header_from: str = ""
    evidence: List[str] = Field(default_factory=list)
    raw_available: bool = False
    mailed_by: str = ""
    signed_by: str = ""
    notes: str = ""


class NetworkEvidence(BaseModel):
    source_ips: List[str] = Field(default_factory=list)
    source_ip: Optional[str] = None
    received_ips: List[str] = Field(default_factory=list)
    public_received_ips: List[str] = Field(default_factory=list)
    private_received_ips: List[str] = Field(default_factory=list)
    client_ip_headers: List[str] = Field(default_factory=list)
    trusted_client_ips: List[str] = Field(default_factory=list)
    client_ip_claims: List[Dict[str, Any]] = Field(default_factory=list)
    hops: List[Dict[str, Any]] = Field(default_factory=list)
    ip_classifications: Dict[str, str] = Field(default_factory=dict)
    ip_enrichment: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    earliest_public_ip: Optional[str] = None
    source_ip_note: str = ""
    sender_domain_ips: List[str] = Field(default_factory=list)
    destination_ips: List[str] = Field(default_factory=list)


class DomainIntel(BaseModel):
    sender_domain: str = ""
    rdap: Dict[str, Any] = Field(default_factory=dict)


class IOCs(BaseModel):
    emails: List[str] = Field(default_factory=list)
    domains: List[str] = Field(default_factory=list)
    urls: List[str] = Field(default_factory=list)
    source_ips: List[str] = Field(default_factory=list)
    destination_ips: List[str] = Field(default_factory=list)
    sender_domain_ips: List[str] = Field(default_factory=list)
    keywords: List[str] = Field(default_factory=list)
    attachments: List[str] = Field(default_factory=list)


class AnalysisResponse(BaseModel):
    incident_id: str
    created: str
    risk_score: int
    spam_score: int
    verdict: str
    severity: str
    confidence: int = 0
    confidence_missing: List[str] = Field(default_factory=list)
    classification: str
    recommended_action: str
    email: Dict[str, Any]
    urls: List[Dict[str, Any]]
    url_count_extracted: int
    url_count_unique: int
    attachments: List[Dict[str, Any]]
    indicators: List[Dict[str, Any]]
    iocs: Dict[str, Any]
    network: Dict[str, Any]
    authentication: Dict[str, Any]
    domain_intelligence: Dict[str, Any]
    threat_dna: Dict[str, int]
    campaign: Dict[str, Any]
    legitimacy_evidence: List[str]
    decision_logic: Dict[str, str]
