/**
 * Parse RFC 5322 mail transport hops without trusting forgeable header claims.
 * Implements IPv4 and IPv6 special-use / is-global classification matching Python ipaddress.
 */
import { parseIpv4, parseIpv6, validIp, uniq } from "./utils.js";

const IP_RE = /(?<![\w:])(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4}:[0-9a-f:]{2,})(?![\w:])/gi;

function inV4Cidr(ipNum, baseStr, prefixLen) {
  const base = parseIpv4(baseStr);
  if (base === null) return false;
  const mask = prefixLen === 0 ? 0 : (0xffffffff << (32 - prefixLen)) >>> 0;
  return ((ipNum & mask) >>> 0) === ((base & mask) >>> 0);
}

function inV6Cidr(ipBig, baseStr, prefixLen) {
  const base = parseIpv6(baseStr);
  if (base === null) return false;
  const shift = BigInt(128 - prefixLen);
  return (ipBig >> shift) === (base >> shift);
}

/**
 * Classify an IPv4 or IPv6 address matching Python's network.classify_ip().
 */
export function classifyIp(ip) {
  const v4 = parseIpv4(ip);
  if (v4 !== null) {
    // Check special ranges matching Python ipaddress.IPv4Address
    if (inV4Cidr(v4, "127.0.0.0", 8)) return "loopback";
    if (inV4Cidr(v4, "169.254.0.0", 16)) return "link_local";
    if (inV4Cidr(v4, "224.0.0.0", 4)) return "multicast";
    if (v4 === 0) return "unspecified";
    if (inV4Cidr(v4, "100.64.0.0", 10)) return "shared_or_ula";
    if (
      inV4Cidr(v4, "192.0.2.0", 24) ||
      inV4Cidr(v4, "198.51.100.0", 24) ||
      inV4Cidr(v4, "203.0.113.0", 24)
    ) {
      return "documentation";
    }
    if (
      inV4Cidr(v4, "0.0.0.0", 8) ||
      inV4Cidr(v4, "10.0.0.0", 8) ||
      inV4Cidr(v4, "172.16.0.0", 12) ||
      inV4Cidr(v4, "192.168.0.0", 16) ||
      inV4Cidr(v4, "192.0.0.0", 24) ||
      inV4Cidr(v4, "198.18.0.0", 15) ||
      inV4Cidr(v4, "255.255.255.255", 32)
    ) {
      return "private";
    }
    if (inV4Cidr(v4, "240.0.0.0", 4)) return "reserved_or_documentation";
    return "public";
  }

  const v6 = parseIpv6(ip);
  if (v6 !== null) {
    if (v6 === 1n) return "loopback";
    if (v6 === 0n) return "unspecified";
    if (inV6Cidr(v6, "fe80::", 10)) return "link_local";
    if (inV6Cidr(v6, "ff00::", 8)) return "multicast";
    if (inV6Cidr(v6, "fc00::", 7)) return "shared_or_ula";
    if (inV6Cidr(v6, "2001:db8::", 32)) return "documentation";
    if (
      inV6Cidr(v6, "::ffff:0:0", 96) ||
      inV6Cidr(v6, "100::", 64) ||
      inV6Cidr(v6, "2001:2::", 48) ||
      inV6Cidr(v6, "2001:10::", 28) ||
      inV6Cidr(v6, "2002::", 16) ||
      inV6Cidr(v6, "fec0::", 10)
    ) {
      return "private";
    }
    // Global unicast (2000::/3 excluding documentation & private special blocks above)
    if (inV6Cidr(v6, "2000::", 3)) return "public";
    return "private";
  }

  return "unknown";
}

export function isPrivateIp(ip) {
  const cls = classifyIp(ip);
  return cls === "private" || cls === "loopback" || cls === "link_local" || cls === "shared_or_ula" || cls === "unspecified";
}

/**
 * Unfold RFC 5322 headers (stops at blank line, mirrors Python Parser().parsestr(..., headersonly=True)).
 */
export function unfoldHeaders(rawHeaders) {
  const text = String(rawHeaders || "").replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  // Header section ends at the first empty line
  const splitIdx = text.indexOf("\n\n");
  const headerBlock = splitIdx >= 0 ? text.slice(0, splitIdx) : text;

  const entries = [];
  for (const line of headerBlock.split("\n")) {
    if (/^[ \t]+/.test(line) && entries.length > 0) {
      entries[entries.length - 1][1] += " " + line.trim();
    } else {
      const colon = line.indexOf(":");
      if (colon > 0) {
        const name = line.slice(0, colon).trim();
        const value = line.slice(colon + 1).trim();
        entries.push([name, value]);
      }
    }
  }

  return {
    entries,
    get(name, fallback = "") {
      const low = name.toLowerCase();
      const found = entries.find(([k]) => k.toLowerCase() === low);
      return found ? found[1] : fallback;
    },
    getAll(name) {
      const low = name.toLowerCase();
      return entries.filter(([k]) => k.toLowerCase() === low).map(([, v]) => v);
    }
  };
}

function validIpsInText(text) {
  const cleaned = String(text || "").replace(/\bIPv6:/gi, "");
  const matches = cleaned.match(IP_RE) || [];
  return uniq(matches.filter(x => validIp(x)));
}

function parseDate(value) {
  if (!value) return null;
  const cleaned = String(value).replace(/\s*\([^)]*\)\s*$/, "").trim();
  const ms = Date.parse(cleaned);
  return Number.isNaN(ms) ? null : new Date(ms);
}

export function parseHeaderIpEvidence(headers) {
  const msg = unfoldHeaders(headers);
  const received = msg.getAll("Received");
  const hops = [];
  const chainIps = [];
  const classifications = {};
  const times = [];

  for (let idx = 0; idx < received.length; idx++) {
    const raw = received[idx];
    // Ignore all IPs in the by-side and Gmail's internal 2002 IDs.
    const byParts = raw.split(/\s+by\s+/i);
    const left = byParts[0] || "";
    const ips = validIpsInText(left);

    const fromMatch = left.match(/\bfrom\s+(.+?)(?=\s+(?:\[|\(|by\s)|$)/i);
    const helo = fromMatch ? fromMatch[1].trim() : "";

    const bracketed = left.match(/\[([^\]]+)\]/);
    const bracketVal = bracketed ? bracketed[1].trim().replace(/^IPv6:/i, "") : "";
    const bracketIp = validIp(bracketVal) ? bracketVal : null;

    let byHost = "";
    if (byParts.length > 1) {
      const rest = byParts.slice(1).join(" by ");
      const token = rest.split(/\s+(?:with|via|id|for|;)/i)[0].trim().split(/\s+/)[0];
      byHost = token || "";
    }

    const protoMatch = raw.match(/\bwith\s+([A-Z0-9._-]+)/i);
    const dateMatch = raw.match(/;\s*(.+)$/);
    const dt = dateMatch ? parseDate(dateMatch[1].trim()) : null;
    const publicIps = ips.filter(ip => classifyIp(ip) === "public");

    const hop = {
      index: idx,
      from_host: helo,
      helo,
      bracketed_ip: bracketIp,
      ips,
      public_ips: publicIps,
      by_host: byHost,
      protocol: protoMatch ? protoMatch[1] : "",
      timestamp: dt ? dt.toISOString() : null,
      raw: raw.slice(0, 1200),
      delay_from_previous_seconds: null
    };

    if (dt) times.push([idx, dt]);
    for (const ip of ips) {
      classifications[ip] = classifyIp(ip);
      if (!chainIps.includes(ip)) chainIps.push(ip);
    }
    hops.push(hop);
  }

  // Received fields are newest first; calculate delay between adjacent parseable timestamps.
  for (const hop of hops) {
    const nextTimes = times.filter(([i]) => i > hop.index);
    const current = hop.timestamp ? new Date(hop.timestamp) : null;
    if (current && nextTimes.length > 0) {
      hop.delay_from_previous_seconds = Math.max(0, Math.trunc((current.getTime() - nextTimes[0][1].getTime()) / 1000));
    }
  }

  // Higher-quality client-ip evidence from receiver-authored authentication headers.
  const trustedClients = [];
  const trustedSourceMap = new Map();
  const stripIp = s => String(s || "").replace(/^[\[\](),;]+|[\[\](),;]+$/g, "").replace(/^IPv6:/i, "");
  const recordTrusted = (ip, source) => {
    if (!validIp(ip)) return;
    trustedClients.push(ip);
    if (!trustedSourceMap.has(ip)) trustedSourceMap.set(ip, source);
  };

  for (const value of msg.getAll("Received-SPF")) {
    const m = value.match(/\bclient-ip\s*=\s*\[?([^\]\s;),]+)/i);
    if (m) recordTrusted(stripIp(m[1]), "Received-SPF client-ip");
    for (const dm of value.matchAll(/designates\s+\[?([^\]\s;),]+)\]?\s+as\s+permitted\s+sender/gi)) {
      recordTrusted(stripIp(dm[1]), "Received-SPF client-ip");
    }
  }

  for (const value of msg.getAll("Authentication-Results")) {
    for (const m of value.matchAll(/\b(?:smtp\.client-ip|client-ip)\s*=\s*\[?([^\]\s;),]+)/gi)) {
      recordTrusted(stripIp(m[1]), "Authentication-Results");
    }
    for (const dm of value.matchAll(/designates\s+\[?([^\]\s;),]+)\]?\s+as\s+permitted\s+sender/gi)) {
      recordTrusted(stripIp(dm[1]), "Authentication-Results");
    }
  }

  const dedupTrusted = uniq(trustedClients);
  for (const ip of dedupTrusted) {
    if (!(ip in classifications)) classifications[ip] = classifyIp(ip);
  }

  const claims = [];
  for (const name of ["X-Originating-IP", "X-Sender-IP", "X-Client-IP", "Client-IP"]) {
    for (const value of msg.getAll(name)) {
      for (const ip of validIpsInText(value)) {
        if (!(ip in classifications)) classifications[ip] = classifyIp(ip);
        claims.push({ header: name, ip, trust: "forgeable_claim" });
      }
    }
  }

  const publicIps = chainIps.filter(ip => classifyIp(ip) === "public");
  let origin = dedupTrusted.find(ip => classifyIp(ip) === "public") || null;
  let originSource = origin ? (trustedSourceMap.get(origin) || "Received-SPF client-ip") : "none";
  if (!origin) {
    for (const h of hops) {
      if (h.public_ips.length > 0) {
        origin = h.public_ips[0];
        originSource = "Received hop";
        break;
      }
    }
  }

  return {
    received_ips: chainIps,
    public_received_ips: publicIps,
    private_received_ips: chainIps.filter(ip => classifyIp(ip) !== "public"),
    client_ip_headers: uniq(claims.map(c => c.ip)),
    client_ip_claims: claims,
    trusted_client_ips: dedupTrusted,
    origin_ip: origin,
    origin_ip_source: originSource,
    earliest_public_ip: origin,
    hops,
    ip_classifications: classifications
  };
}
