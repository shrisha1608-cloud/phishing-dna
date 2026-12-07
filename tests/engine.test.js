import test from "node:test";
import assert from "node:assert/strict";

import { classifyIp, parseHeaderIpEvidence } from "../extensions/engine/network.js";
import { parseAuthentication } from "../extensions/engine/auth_parser.js";
import { buildAnalysis, analyzeEmailPayload } from "../extensions/engine/engine.js";
import { rdapIpInfo, clearIntelCache } from "../extensions/engine/intel.js";
import { resolveAll, clearDnsCache, brandMatches } from "../extensions/engine/url_analyzer.js";
import { registeredDomain } from "../extensions/engine/psl.js";

const GMAIL = `Delivered-To: analyst@example.net
Received: from mail-oi1-f174.google.com (mail-oi1-f174.google.com. [142.250.72.14]) by mx.google.com with ESMTPS id 2002:a05:620a:1a8b:b0:7a0:2f8e:abcd; Mon, 02 Dec 2024 10:00:00 -0800
Received-SPF: pass (google.com: domain of sender@example.com designates 142.250.72.14 as permitted sender) client-ip=142.250.72.14;
Authentication-Results: mx.google.com; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com
From: Sender <sender@example.com>
Subject: Hello
`;

const OFFICE365 = `Received: from DB8PR04MB (2603:10a6:10:25::12) by AM7PR04MB with Microsoft SMTP Server; Mon, 02 Dec 2024 18:00:00 +0000
Received: from mail.example.org (203.0.113.40) by DB8PR04MB with HTTPS; Mon, 02 Dec 2024 17:59:00 +0000
Authentication-Results: spf=pass smtp.mailfrom=example.org; dkim=pass header.d=example.org; dmarc=pass header.from=example.org
From: Team <team@example.org>
`;

const POSTFIX = `Received: from outbound.example.net (outbound.example.net [45.77.12.34]) by mx.receiver.test (Postfix) with ESMTPS id A1B2C3; Mon, 02 Dec 2024 12:00:00 +0000
Received: from laptop (unknown [10.0.0.4]) by outbound.example.net (Postfix) with ESMTP; Mon, 02 Dec 2024 11:59:00 +0000
From: admin@example.net
`;

test("received origin IP extraction for Gmail, Office 365, and Postfix", () => {
  for (const [label, headers, expected] of [
    ["GMAIL", GMAIL, "142.250.72.14"],
    ["OFFICE365", OFFICE365, "2603:10a6:10:25::12"],
    ["POSTFIX", POSTFIX, "45.77.12.34"]
  ]) {
    const evidence = parseHeaderIpEvidence(headers);
    assert.equal(evidence.origin_ip, expected, `${label} origin_ip mismatch`);
    assert.ok(evidence.hops.length > 0, `${label} should have hops`);
  }
});

test("ignores by-side IPs and classifies special-use IPv4/IPv6 ranges", () => {
  const evidence = parseHeaderIpEvidence(
    "Received: from relay.example [45.77.12.34] by 2002:a05:620a::123 with ESMTP; Mon, 02 Dec 2024 12:00:00 +0000\n"
  );
  assert.ok(!evidence.received_ips.includes("2002:a05:620a::123"));
  assert.equal(classifyIp("100.64.0.1"), "shared_or_ula");
  assert.equal(classifyIp("192.0.2.1"), "documentation");
  assert.equal(classifyIp("fc00::1"), "shared_or_ula");
  assert.equal(classifyIp("127.0.0.1"), "loopback");
  assert.equal(classifyIp("10.0.0.1"), "private");
  assert.equal(classifyIp("142.250.72.14"), "public");
  assert.equal(classifyIp("2606:4700:4700::1111"), "public");

  const v6 = parseHeaderIpEvidence(
    "Received: from relay.example (relay.example [IPv6:2606:4700:4700::1111]) by mx.test with ESMTP; Mon, 02 Dec 2024 12:00:00 +0000\n"
  );
  assert.equal(v6.origin_ip, "2606:4700:4700::1111");
});

test("authentication alignment is explicit", async () => {
  const parsed = parseAuthentication(GMAIL, "example.com");
  assert.equal(parsed.spf, "PASS");
  assert.equal(parsed.dkim, "PASS");
  assert.equal(parsed.dmarc, "PASS");
  assert.equal(parsed.alignment, "ALIGNED");

  const attacker = parseAuthentication(
    "From: CEO <ceo@victim.com>\nAuthentication-Results: mx; spf=pass smtp.mailfrom=attacker.test",
    "victim.com"
  );
  assert.equal(attacker.alignment, "MISMATCH");

  const unaligned = await buildAnalysis({
    sender: "CEO <ceo@victim.com>",
    subject: "Update",
    body: "Your requested update is ready.",
    raw_headers: "From: CEO <ceo@victim.com>\nAuthentication-Results: mx; spf=pass smtp.mailfrom=attacker.com"
  });
  assert.notEqual(unaligned.classification, "LIKELY_LEGITIMATE");
  assert.ok(!unaligned.legitimacy_evidence.includes("At least one supplied SPF/DKIM/DMARC authentication result passed."));
});

test("phishing verdict for brand impersonation", async () => {
  const result = await buildAnalysis({
    sender: "PayPal Security <alerts@paypal-account.com>",
    sender_name: "PayPal Security",
    subject: "Urgent: account suspended",
    body: "Verify your account and confirm your password immediately at https://paypal-account.com/login",
    raw_headers: "From: PayPal Security <alerts@paypal-account.com>\nAuthentication-Results: mx; spf=fail; dkim=fail; dmarc=fail"
  });
  assert.ok(["SUSPICIOUS", "LIKELY_PHISHING"].includes(result.classification));
  assert.ok(result.risk_score >= 55);
  assert.ok(result.indicators.some(i => i.id === "SENDER_BRAND_SPOOF"));
  assert.ok(result.indicators.some(i => i.id === "SPF_FAIL"));
});

test("aligned newsletter is LIKELY_SPAM and spam is scored separately", async () => {
  const result = await buildAnalysis({
    sender: "News <news@example.com>",
    subject: "Weekly newsletter and special offer",
    body: "Newsletter. Shop now and save today. Unsubscribe here.",
    raw_headers: "From: News <news@example.com>\nAuthentication-Results: mx; spf=pass smtp.mailfrom=example.com; dkim=pass header.d=example.com; dmarc=pass header.from=example.com\nList-Unsubscribe: <mailto:leave@example.com>\nList-ID: weekly.example.com"
  });
  assert.equal(result.classification, "LIKELY_SPAM");
  assert.ok(result.spam_score > 0);
  assert.ok(result.risk_score < 55);
  assert.ok(result.confidence > 0);
});

test("trusted-looking From without auth is unverified", async () => {
  const result = await buildAnalysis({
    sender: "Google Support <support@gmail.com>",
    subject: "Hello",
    body: "Here is your requested document."
  });
  assert.notEqual(result.classification, "LIKELY_LEGITIMATE");
  assert.equal(result.authentication.spf, "NOT_EXPOSED");
});

test("Threat DNA has zero baseline on empty input", async () => {
  const result = await buildAnalysis({});
  assert.equal(result.threat_dna["Credential Harvesting"], 0);
  assert.equal(result.threat_dna["Social Engineering"], 0);
  assert.equal(result.risk_score, 0);
});

test("IP RDAP uses network metadata and caches responses", async () => {
  await clearIntelCache();
  let calls = 0;
  const mockFetch = async () => {
    calls++;
    return {
      ok: true,
      async json() {
        return {
          name: "Example Hosting",
          country: "US",
          startAddress: "8.8.8.0",
          endAddress: "8.8.8.255",
          cidr0_cidrs: [{ v4prefix: "8.8.8.0", length: 24 }]
        };
      }
    };
  };
  const info1 = await rdapIpInfo("8.8.8.8", { rdapEnabled: true, fetchImpl: mockFetch });
  const info2 = await rdapIpInfo("8.8.8.8", { rdapEnabled: true, fetchImpl: mockFetch });
  assert.equal(info1.status, "ok");
  assert.equal(info1.name, "Example Hosting");
  assert.equal(info1.country, "US");
  assert.equal(info1.cidr, "8.8.8.0/24");
  assert.equal(calls, 1, "Second lookup should be served from cache");
  await clearIntelCache();
});

test("trusted client-ip surfaces when Received lacks an IP", async () => {
  const headers =
    "Received: from internal-relay by mx.google.com with ESMTPS; Mon, 02 Dec 2024 10:00:00 +0000\n" +
    "Received-SPF: pass (google.com: domain of a@example.com designates 198.51.100.22 as permitted sender) client-ip=8.8.4.4;\n" +
    "From: Alerts <a@example.com>\n";
  const res = await buildAnalysis({ sender: "a@example.com", subject: "Test", body: "Hello", raw_headers: headers });
  assert.ok(res.network.source_ips.includes("8.8.4.4"));
  assert.equal(res.network.earliest_public_ip, "8.8.4.4");
  assert.equal(res.network.ip_classifications["8.8.4.4"], "public");
  assert.ok(!res.confidence_missing.includes("attachment contents"));
});

test("raw .eml takes precedence over DOM-scraped fields", async () => {
  const eml = [
    "From: Real Phisher <bad@paypal-verify.example>",
    "Subject: Urgent account suspension",
    "Received: from evil.host ([93.184.216.34]) by mx.example.net with ESMTP; Mon, 02 Dec 2024 10:00:00 +0000",
    "Content-Type: text/plain; charset=utf-8",
    "",
    "Verify your password immediately."
  ].join("\r\n");

  const res = await analyzeEmailPayload({
    sender: "dom-sender@gmail.com",
    subject: "DOM Subject",
    body: "DOM body",
    raw_eml: eml
  });
  assert.ok(res.email.sender.includes("paypal-verify.example"));
  assert.equal(res.email.subject, "Urgent account suspension");
  assert.ok(res.network.source_ips.includes("93.184.216.34"));
});

test("DoH DNS is OFF by default and resolves via fetch when enabled", async () => {
  clearDnsCache();
  assert.deepEqual(await resolveAll("example.com"), []);
  const mockFetch = async url => ({
    ok: true,
    async json() {
      return url.includes("type=A") && !url.includes("AAAA")
        ? { Answer: [{ type: 1, data: "93.184.216.34" }] }
        : { Answer: [] };
    }
  });
  const ips = await resolveAll("example.com", { dnsLookupsEnabled: true, fetchImpl: mockFetch });
  assert.deepEqual(ips, ["93.184.216.34"]);
  clearDnsCache();
});

test("bundled PSL handles multi-part ccTLDs and brand lookalikes", () => {
  assert.equal(registeredDomain("online.sbi.co.in"), "sbi.co.in");
  assert.equal(registeredDomain("login.paypal.co.uk"), "paypal.co.uk");
  assert.equal(registeredDomain("secure.paypal-login.co.uk"), "paypal-login.co.uk");
  const matches = brandMatches("secure.paypal-login.co.uk");
  assert.ok(matches.length > 0 && matches[0].brand === "Paypal" && matches[0].official === false);
});

test("origin_ip_source distinguishes Received-SPF, Authentication-Results, and Received hop", async () => {
  assert.equal(parseHeaderIpEvidence(GMAIL).origin_ip_source, "Received-SPF client-ip");
  assert.equal(parseHeaderIpEvidence(OFFICE365).origin_ip_source, "Received hop");
  assert.equal(parseHeaderIpEvidence(POSTFIX).origin_ip_source, "Received hop");

  const authResultsOnly =
    "Authentication-Results: mx.example.com; spf=pass smtp.client-ip=93.184.216.34\n" +
    "From: Sender <s@example.com>\n";
  const res = await buildAnalysis({ sender: "s@example.com", subject: "Hi", body: "Test", raw_headers: authResultsOnly });
  assert.equal(res.network.origin_ip_source, "Authentication-Results");
  assert.equal(res.network.earliest_public_ip, "93.184.216.34");
});
