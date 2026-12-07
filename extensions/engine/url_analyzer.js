/**
 * Static URL analysis: parsing, nested URL decoding, tracking param dedup,
 * brand/typosquat/combosquat/homoglyph matching, and optional DNS-over-HTTPS (OFF by default).
 */
import {
  BRANDS, TRUSTED_ORGS, SHORTENERS, SUSPICIOUS_TLDS, TRACKING_PARAMS,
  DNS_TIMEOUT_MS, CACHE_TTL_MS, DEFAULT_SETTINGS
} from "./config.js";
import { extractDomainParts, registeredDomain } from "./psl.js";
import { validIp, normalizeBrand, titleCase, uniq } from "./utils.js";
import { isPrivateIp } from "./network.js";

const dnsCache = new Map();

/** Minimal RFC 3492 Punycode decoder for xn-- IDNA labels. */
function decodePunycodeLabel(input) {
  const base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700, initialBias = 72;
  let n = 128, i = 0, bias = initialBias;
  const output = [];
  const delim = input.lastIndexOf("-");
  let idx = 0;
  if (delim > 0) {
    for (let j = 0; j < delim; j++) output.push(input.charCodeAt(j));
    idx = delim + 1;
  }
  const adapt = (delta, numPoints, firstTime) => {
    delta = firstTime ? Math.floor(delta / damp) : delta >> 1;
    delta += Math.floor(delta / numPoints);
    let k = 0;
    while (delta > ((base - tMin) * tMax) >> 1) {
      delta = Math.floor(delta / (base - tMin));
      k += base;
    }
    return k + Math.floor(((base - tMin + 1) * delta) / (delta + skew));
  };
  const digitVal = cp => {
    if (cp >= 48 && cp <= 57) return cp - 22;
    if (cp >= 65 && cp <= 90) return cp - 65;
    if (cp >= 97 && cp <= 122) return cp - 97;
    return base;
  };
  while (idx < input.length) {
    const oldI = i;
    let w = 1;
    for (let k = base; ; k += base) {
      if (idx >= input.length) return input;
      const digit = digitVal(input.charCodeAt(idx++));
      if (digit >= base) return input;
      i += digit * w;
      const t = k <= bias ? tMin : k >= bias + tMax ? tMax : k - bias;
      if (digit < t) break;
      w *= base - t;
    }
    const len = output.length + 1;
    bias = adapt(i - oldI, len, oldI === 0);
    n += Math.floor(i / len);
    i %= len;
    output.splice(i++, 0, n);
  }
  try {
    return String.fromCodePoint(...output);
  } catch {
    return input;
  }
}

function decodeIdnaHost(host) {
  return host.split(".").map(label =>
    label.startsWith("xn--") ? decodePunycodeLabel(label.slice(4)) : label
  ).join(".");
}

export function similarity(a, b) {
  const s1 = normalizeBrand(a);
  const s2 = normalizeBrand(b);
  if (!s1 || !s2) return 0;
  let row = Array.from({ length: s2.length + 1 }, (_, i) => i);
  for (let i = 1; i <= s1.length; i++) {
    const nxt = [i];
    for (let j = 1; j <= s2.length; j++) {
      const cost = s1[i - 1] !== s2[j - 1] ? 1 : 0;
      nxt.push(Math.min(nxt[j - 1] + 1, row[j] + 1, row[j - 1] + cost));
    }
    row = nxt;
  }
  const distance = row[row.length - 1];
  return Math.round((1 - distance / Math.max(s1.length, s2.length)) * 100);
}

const LURE_WORDS = [
  "login", "verify", "secure", "account", "support", "alert", "billing",
  "wallet", "auth", "confirm", "update", "security", "payment", "track", "delivery"
];

function hasMixedScript(unicodeHost) {
  let hasLatin = false;
  let hasOther = false;
  for (const ch of unicodeHost) {
    if (/\p{L}/u.test(ch)) {
      if (/\p{Script=Latin}/u.test(ch)) hasLatin = true;
      else hasOther = true;
    }
  }
  return hasLatin && hasOther;
}

export function brandMatches(rawHost) {
  const host = String(rawHost || "").toLowerCase().trim().replace(/^\.+|\.+$/g, "");
  if (!host) return [];
  const unicodeHost = host.includes("xn--") ? decodeIdnaHost(host) : host;
  const labels = unicodeHost.split(".").filter(Boolean);
  const reg = registeredDomain(host);
  const out = [];
  const mixedScript = hasMixedScript(unicodeHost);

  for (const [brand, officials] of Object.entries(BRANDS)) {
    if (officials.includes(reg)) {
      out.push({
        brand: titleCase(brand),
        score: 100,
        official: true,
        official_domain: reg,
        reason: "Known official registered domain"
      });
      continue;
    }
    const b = normalizeBrand(brand.replace(/\s+/g, ""));
    let best = 0;
    for (const label of labels) {
      const normalized = normalizeBrand(label.replace(/-/g, ""));
      if (normalized.length >= Math.max(4, b.length - 1)) {
        best = Math.max(best, similarity(normalized, b));
        if (normalized.includes(b) && normalized !== b) best = Math.max(best, 86);
      }
    }
    const brandInSubdomain = labels.slice(0, -2).some(l => normalizeBrand(l.replace(/-/g, "")).includes(b));
    const combosquat = labels.some(l =>
      normalizeBrand(l.replace(/-/g, "")).includes(b) && LURE_WORDS.some(w => l.includes(w))
    );
    if (brandInSubdomain) best = Math.max(best, 88);
    if (combosquat) best = Math.max(best, 90);
    if (mixedScript && labels.some(l => normalizeBrand(l).includes(b))) best = Math.max(best, 88);

    if (best >= 72) {
      const why = brandInSubdomain
        ? "Brand in deceptive subdomain"
        : combosquat
          ? "Brand and lure word combined"
          : "Look-alike domain label";
      out.push({
        brand: titleCase(brand),
        score: best,
        official: false,
        official_domain: officials[0],
        reason: why,
        mixed_script: mixedScript
      });
    }
  }
  return out.sort((a, b) => b.score - a.score);
}

export function trustedOrgForDomain(domain) {
  const reg = registeredDomain(domain);
  for (const [org, domains] of Object.entries(TRUSTED_ORGS)) {
    if (domains.has(reg)) return org;
  }
  return null;
}

export function decodeNestedUrls(value) {
  const found = [];
  let current = String(value || "");
  for (let pass = 0; pass < 4; pass++) {
    for (const m of current.matchAll(/https?:\/\//gi)) {
      let tail = current.slice(m.index);
      tail = tail.split(/[\s<>"']+/)[0].replace(/[.,);\]}]+$/, "");
      if (tail && !found.includes(tail)) found.push(tail);
    }
    let decoded;
    try {
      decoded = decodeURIComponent(current);
    } catch {
      decoded = current.replace(/%([0-9A-Fa-f]{2})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
    }
    if (decoded === current) break;
    current = decoded;
  }
  return found;
}

export function stripTrackingParams(url) {
  try {
    const parsed = new URL(url);
    if (!parsed.search) return url;
    const kept = [];
    for (const [k, v] of parsed.searchParams.entries()) {
      if (!TRACKING_PARAMS.has(k.toLowerCase())) kept.push([k, v]);
    }
    parsed.search = "";
    for (const [k, v] of kept) parsed.searchParams.append(k, v);
    return parsed.toString();
  } catch {
    return url;
  }
}

export function canonicalUrlKey(rawUrl) {
  try {
    const url = stripTrackingParams(rawUrl);
    const outer = new URL(/^https?:\/\//i.test(url) ? url : `http://${url}`);
    const outerHost = (outer.hostname || "").toLowerCase().replace(/\.+$/, "");
    const nested = decodeNestedUrls(url);
    for (const n of nested) {
      try {
        const nu = new URL(n);
        const nh = (nu.hostname || "").toLowerCase().replace(/\.+$/, "");
        if (nh && nh !== outerHost) {
          const npath = (nu.pathname || "/").replace(/\/+$/, "") || "/";
          return `${nh}${npath}`;
        }
      } catch {}
    }
    const path = (outer.pathname || "/").replace(/\/+$/, "") || "/";
    return `${outerHost}${path}`;
  } catch {
    return String(rawUrl || "").toLowerCase();
  }
}

/**
 * Optional DNS-over-HTTPS (DoH) resolution. OFF by default.
 * Queries A and AAAA records via JSON DoH endpoint with timeout and session/memory cache.
 */
export async function resolveAll(host, opts = {}) {
  const {
    dnsLookupsEnabled = false,
    dohEndpoint = DEFAULT_SETTINGS.dohEndpoint,
    fetchImpl = globalThis.fetch,
    timeoutMs = DNS_TIMEOUT_MS
  } = opts;

  if (!host || !dnsLookupsEnabled) return [];
  if (validIp(host)) return [host];

  const key = `doh:${host.toLowerCase()}`;
  const now = Date.now();
  const cached = dnsCache.get(key);
  if (cached && now < cached.expiry) return cached.value;

  const queryType = async type => {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
      const url = `${dohEndpoint}?name=${encodeURIComponent(host)}&type=${type}`;
      const res = await fetchImpl(url, {
        method: "GET",
        headers: { Accept: "application/dns-json" },
        signal: controller.signal
      });
      if (!res.ok) return [];
      const data = await res.json();
      return (data.Answer || [])
        .filter(a => (a.type === 1 || a.type === 28) && validIp(a.data))
        .map(a => a.data);
    } catch {
      return [];
    } finally {
      clearTimeout(timer);
    }
  };

  const [v4, v6] = await Promise.all([queryType("A"), queryType("AAAA")]);
  const ips = uniq([...v4, ...v6]);
  dnsCache.set(key, { value: ips, expiry: now + CACHE_TTL_MS });
  if (dnsCache.size > 256) dnsCache.delete(dnsCache.keys().next().value);
  return ips;
}

export function clearDnsCache() {
  dnsCache.clear();
}

export async function analyzeUrl(url, opts = {}) {
  const out = {
    url,
    host: "",
    scheme: "",
    destination_ips: [],
    destination_ip: null,
    indicators: [],
    score: 0,
    brand_matches: [],
    redirects_not_followed: true,
    nested_urls: [],
    nested_targets: [],
    tracking_redirect: false,
    trusted_nested_target: false,
    reputation: { status: "not_checked" }
  };

  try {
    const u = new URL(/^https?:\/\//i.test(url) ? url : `http://${url}`);
    const host = (u.hostname || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/^\.+|\.+$/g, "");
    const scheme = u.protocol.replace(":", "").toLowerCase();
    out.host = host;
    out.scheme = scheme;

    const nested = decodeNestedUrls(url).filter(x => x.replace(/\/+$/, "") !== url.replace(/\/+$/, ""));
    out.nested_urls = nested.slice(0, 10);
    const nestedTargets = [];
    for (const n of nested) {
      try {
        const nu = new URL(n);
        const nh = (nu.hostname || "").toLowerCase().replace(/^\.+|\.+$/g, "");
        if (nh) {
          nestedTargets.push({
            url: n,
            host: nh,
            registered_domain: registeredDomain(nh),
            trusted_org: trustedOrgForDomain(nh)
          });
        }
      } catch {}
    }
    out.nested_targets = nestedTargets.slice(0, 10);
    const trustedNested = nestedTargets.find(x => x.trusted_org) || null;
    out.trusted_nested_target = Boolean(trustedNested);
    out.tracking_redirect = nestedTargets.length > 0 && (
      (u.pathname || "").toLowerCase().includes("/lo/") ||
      ["awstruck.me", "clicks.aweber.com", "click.mailchimp.com", "trk.example"].includes(host)
    );
    const marketingTracker = out.tracking_redirect && out.trusted_nested_target;

    if (marketingTracker) {
      out.indicators.push([
        "TRUSTED_MARKETING_REDIRECT", "INFO",
        `Tracking link embeds a destination under ${trustedNested.registered_domain}; decoded locally, not opened.`, 0
      ]);
    } else {
      if (scheme === "http") {
        out.score += 8;
        out.indicators.push(["INSECURE_HTTP", "MEDIUM", "The link uses HTTP instead of HTTPS.", 8]);
      }
      if (validIp(host)) {
        out.score += 18;
        out.indicators.push(["IP_HOST", "HIGH", "The URL uses a raw IP address instead of a normal domain.", 18]);
      }
      if (u.username || u.password) {
        out.score += 20;
        out.indicators.push(["URL_CREDENTIALS", "HIGH", "The URL contains embedded user information.", 20]);
      }
      if (url.length > 180) {
        out.score += 7;
        out.indicators.push(["LONG_URL", "MEDIUM", "The URL is unusually long and may hide its destination.", 7]);
      }
      const parts = extractDomainParts(host);
      const reg = registeredDomain(host);
      if (SUSPICIOUS_TLDS.has(parts.suffix)) {
        out.score += 8;
        out.indicators.push(["SUSPICIOUS_TLD", "MEDIUM", `The .${parts.suffix} top-level domain is commonly abused.`, 8]);
      }
      if (SHORTENERS.has(reg) || SHORTENERS.has(host)) {
        out.score += 12;
        out.indicators.push(["URL_SHORTENER", "MEDIUM", "A URL-shortening service hides the final destination.", 12]);
      }
      if (parts.subdomain.split(".").filter(Boolean).length >= 3) {
        out.score += 5;
        out.indicators.push(["DEEP_SUBDOMAIN", "LOW", "The host contains multiple subdomain levels.", 5]);
      }
      const path = `${u.pathname}${u.search}`.toLowerCase();
      if (["/login", "/verify", "/signin", "/account", "password", "secure", "/unlock", "/auth", "/confirm"].some(x => path.includes(x))) {
        out.score += 7;
        out.indicators.push(["SENSITIVE_PATH", "MEDIUM", "The URL path suggests account or credential activity.", 7]);
      }
      if (url.includes("@")) {
        out.score += 8;
        out.indicators.push(["AT_SYMBOL", "MEDIUM", "The URL contains @, which can obscure the actual host.", 8]);
      }
      out.brand_matches = brandMatches(host);
      for (const bm of out.brand_matches.slice(0, 2)) {
        if (!bm.official && bm.score >= 78) {
          const pts = 24;
          out.score += pts;
          out.indicators.push([
            "BRAND_LOOKALIKE", "HIGH",
            `The domain resembles ${bm.brand} (${bm.score}% similarity) but is not ${bm.official_domain}.`, pts
          ]);
        }
      }
    }

    const resolver = opts.resolveAllImpl || resolveAll;
    out.destination_ips = await resolver(host, opts);
    out.destination_ip = out.destination_ips[0] || null;
    if (out.destination_ips.some(x => validIp(x) && isPrivateIp(x))) {
      out.indicators.push(["PRIVATE_DESTINATION", "INFO", "The destination resolves to a private/local address.", 0]);
    }
  } catch (ex) {
    out.indicators.push(["URL_PARSE_ERROR", "LOW", `Could not fully parse URL: ${ex?.message || ex}`, 0]);
  }

  return out;
}
