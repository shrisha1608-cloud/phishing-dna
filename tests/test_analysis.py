import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "legacy-backend"))

import pytest
import engine
from auth_parser import parse_authentication
from network import classify_ip, parse_header_ip_evidence
import intel

@pytest.fixture(autouse=True)
def no_external_lookups(monkeypatch):
    monkeypatch.setattr(engine, "resolve_all", lambda host: [])
    monkeypatch.setattr(engine, "rdap_domain_info", lambda domain: {"status":"disabled"})

GMAIL = """Delivered-To: analyst@example.net
Received: from mail-oi1-f174.google.com (mail-oi1-f174.google.com. [142.250.72.14]) by mx.google.com with ESMTPS id 2002:a05:620a:1a8b:b0:7a0:2f8e:abcd; Mon, 02 Dec 2024 10:00:00 -0800
Received-SPF: pass (google.com: domain of sender@example.com designates 142.250.72.14 as permitted sender) client-ip=142.250.72.14;
Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com
From: Sender <sender@example.com>
Subject: Hello
"""
OFFICE365 = """Received: from DB8PR04MB (2603:10a6:10:25::12) by AM7PR04MB with Microsoft SMTP Server; Mon, 02 Dec 2024 18:00:00 +0000
Received: from mail.example.org (203.0.113.40) by DB8PR04MB with HTTPS; Mon, 02 Dec 2024 17:59:00 +0000
Authentication-Results: spf=pass smtp.mailfrom=example.org; dkim=pass header.d=example.org; dmarc=pass header.from=example.org
From: Team <team@example.org>
"""
POSTFIX = """Received: from outbound.example.net (outbound.example.net [45.77.12.34]) by mx.receiver.test (Postfix) with ESMTPS id A1B2C3; Mon, 02 Dec 2024 12:00:00 +0000
Received: from laptop (unknown [10.0.0.4]) by outbound.example.net (Postfix) with ESMTP; Mon, 02 Dec 2024 11:59:00 +0000
From: admin@example.net
"""

@pytest.mark.parametrize("headers,expected", [(GMAIL,"142.250.72.14"),(OFFICE365,"2603:10a6:10:25::12"),(POSTFIX,"45.77.12.34")])
def test_received_origin(headers, expected):
    evidence=parse_header_ip_evidence(headers)
    assert evidence["origin_ip"] == expected
    assert evidence["hops"]

def test_ignores_by_side_and_classifies_special_ranges():
    evidence=parse_header_ip_evidence("Received: from relay.example [45.77.12.34] by 2002:a05:620a::123 with ESMTP; Mon, 02 Dec 2024 12:00:00 +0000\n")
    assert "2002:a05:620a::123" not in evidence["received_ips"]
    assert classify_ip("100.64.0.1") == "shared_or_ula"
    assert classify_ip("192.0.2.1") == "documentation"
    assert classify_ip("fc00::1") == "shared_or_ula"
    v6=parse_header_ip_evidence("Received: from relay.example (relay.example [IPv6:2606:4700:4700::1111]) by mx.test with ESMTP; Mon, 02 Dec 2024 12:00:00 +0000\n")
    assert v6["origin_ip"] == "2606:4700:4700::1111"

def test_authentication_alignment_is_explicit():
    parsed=parse_authentication(GMAIL,"example.com")
    assert parsed["spf"] == "PASS" and parsed["dkim"] == "PASS" and parsed["dmarc"] == "PASS"
    assert parsed["alignment"] == "ALIGNED"
    attacker=parse_authentication("From: CEO <ceo@victim.com>\nAuthentication-Results: mx; spf=pass smtp.mailfrom=attacker.test", "victim.com")
    assert attacker["alignment"] == "MISMATCH"
    unaligned=engine.build_analysis({"sender":"CEO <ceo@victim.com>","subject":"Update","body":"Your requested update is ready.","raw_headers":"From: CEO <ceo@victim.com>\nAuthentication-Results: mx; spf=pass smtp.mailfrom=attacker.com"})
    assert unaligned["classification"] != "LIKELY_LEGITIMATE"
    assert "At least one supplied SPF/DKIM/DMARC authentication result passed." not in unaligned["legitimacy_evidence"]

def test_phishing_verdict_for_brand_impersonation():
    result=engine.build_analysis({"sender":"PayPal Security <alerts@paypal-account.com>", "sender_name":"PayPal Security", "subject":"Urgent: account suspended", "body":"Verify your account and confirm your password immediately at https://paypal-account.com/login", "raw_headers":"From: PayPal Security <alerts@paypal-account.com>\nAuthentication-Results: mx; spf=fail; dkim=fail; dmarc=fail"})
    assert result["classification"] in {"SUSPICIOUS","LIKELY_PHISHING"}
    assert result["risk_score"] >= 55

def test_aligned_newsletter_is_legitimate_and_spam_is_separate():
    result=engine.build_analysis({"sender":"News <news@example.com>","subject":"Weekly newsletter and special offer","body":"Newsletter. Shop now and save today. Unsubscribe here.","raw_headers":"From: News <news@example.com>\nAuthentication-Results: mx; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com\nList-Unsubscribe: <mailto:leave@example.com>\nList-ID: weekly.example.com"})
    assert result["classification"] == "LIKELY_SPAM"
    assert result["spam_score"] > 0
    assert result["risk_score"] < 55
    assert result["confidence"] > 0

def test_trusted_looking_from_without_auth_is_unverified():
    result=engine.build_analysis({"sender":"Google Support <support@gmail.com>","subject":"Hello","body":"Here is your requested document."})
    assert result["classification"] != "LIKELY_LEGITIMATE"
    assert result["authentication"]["spf"] == "NOT_EXPOSED"

def test_threat_dna_has_no_baseline():
    result=engine.build_analysis({})
    assert result["threat_dna"]["Credential Harvesting"] == 0
    assert result["threat_dna"]["Social Engineering"] == 0



def test_ip_rdap_uses_network_metadata_and_caches(monkeypatch):
    class Response:
        ok = True
        def json(self):
            return {"name":"Example Hosting", "country":"US", "startAddress":"8.8.8.0", "endAddress":"8.8.8.255", "cidr0_cidrs":[{"v4prefix":"8.8.8.0", "length":24}]}
    monkeypatch.setattr(intel, "RDAP_ENABLED", True)
    monkeypatch.setattr(intel.requests, "get", lambda *args, **kwargs: Response())
    intel.rdap_ip_info.clear()
    info=intel.rdap_ip_info("8.8.8.8")
    assert info["status"] == "ok" and info["name"] == "Example Hosting"
    assert info["country"] == "US" and info["cidr"] == "8.8.8.0/24"
    intel.rdap_ip_info.clear()


def test_trusted_client_ip_surfaces_when_received_lacks_ip():
    headers = (
        "Received: from internal-relay by mx.google.com with ESMTPS; Mon, 02 Dec 2024 10:00:00 +0000\n"
        "Received-SPF: pass (google.com: domain of a@example.com designates 198.51.100.22 as permitted sender) client-ip=8.8.4.4;\n"
        "From: Alerts <a@example.com>\n"
    )
    res = engine.build_analysis({"sender": "a@example.com", "subject": "Test", "body": "Hello", "raw_headers": headers})
    assert "8.8.4.4" in res["network"]["source_ips"]
    assert res["network"]["earliest_public_ip"] == "8.8.4.4"
    assert res["network"]["ip_classifications"]["8.8.4.4"] == "public"
    assert "attachment contents" not in res["confidence_missing"]


def test_raw_eml_takes_precedence_over_dom_fields():
    import main
    from models import EmailRequest
    eml = (
        "From: Real Phisher <bad@paypal-verify.example>\r\n"
        "Subject: Urgent account suspension\r\n"
        "Received: from evil.host ([93.184.216.34]) by mx.example.net with ESMTP; Mon, 02 Dec 2024 10:00:00 +0000\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n\r\n"
        "Verify your password immediately."
    )
    req = EmailRequest(sender="dom-sender@gmail.com", subject="DOM Subject", body="DOM body", raw_eml=eml)
    res = main._analyze(req)
    assert "paypal-verify.example" in res["email"]["sender"]
    assert res["email"]["subject"] == "Urgent account suspension"
    assert "93.184.216.34" in res["network"]["source_ips"]
