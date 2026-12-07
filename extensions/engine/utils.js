/** Shared utilities, HTML unescaping, IP validation, and homoglyph normalization. */

export function decodeHtmlEntities(str) {
  return String(str ?? "")
    .replace(/&#x([0-9a-f]+);/gi, (_, hex) => {
      try { return String.fromCodePoint(parseInt(hex, 16)); } catch { return _; }
    })
    .replace(/&#(\d+);/g, (_, dec) => {
      try { return String.fromCodePoint(parseInt(dec, 10)); } catch { return _; }
    })
    .replace(/&lt;/gi, "<")
    .replace(/&gt;/gi, ">")
    .replace(/&quot;/gi, '"')
    .replace(/&apos;|&#39;/gi, "'")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&");
}

export function clean(s) {
  return decodeHtmlEntities(s || "").replace(/\s+/g, " ").trim();
}

export function uniq(arr) {
  return [...new Set(arr || [])];
}

export function titleCase(s) {
  return String(s || "").replace(/\b\w/g, c => c.toUpperCase());
}

export function escapeRegex(s) {
  return String(s || "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

export function extractUrls(text) {
  const found = (text || "").match(/\b(?:https?:\/\/|www\.)[^\s<>"']+/gi) || [];
  const cleaned = found.map(x => x.replace(/[.,);\]}]+$/, ""));
  return uniq(cleaned.filter(Boolean));
}

export function parseIpv4(s) {
  if (typeof s !== "string") return null;
  const trimmed = s.trim();
  if (!/^\d{1,3}(?:\.\d{1,3}){3}$/.test(trimmed)) return null;
  const parts = trimmed.split(".");
  let num = 0;
  for (const p of parts) {
    if (p.length > 1 && p.startsWith("0")) return null;
    const n = Number(p);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    num = (num * 256) + n;
  }
  return num >>> 0;
}

export function parseIpv6(s) {
  if (typeof s !== "string") return null;
  let str = s.trim();
  if (!str.includes(":")) return null;
  // Strip zone index if any is not valid in RFC header IPs
  if (str.includes("%")) return null;

  // Handle IPv4-embedded suffix (e.g. ::ffff:192.0.2.128)
  const lastColon = str.lastIndexOf(":");
  if (str.includes(".")) {
    const v4Part = str.slice(lastColon + 1);
    const v4 = parseIpv4(v4Part);
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    str = `${str.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const doubleColonParts = str.split("::");
  if (doubleColonParts.length > 2) return null;

  let groups = [];
  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(":") : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(":") : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill("0"), ...right];
  } else {
    groups = str.split(":");
    if (groups.length !== 8) return null;
  }

  let val = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    val = (val << 16n) | BigInt(parseInt(g, 16));
  }
  return val;
}

export function validIp(s) {
  return parseIpv4(s) !== null || parseIpv6(s) !== null;
}

const HOMOGLYPHS = {
  "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "6": "g", "7": "t", "8": "b", "9": "g",
  "а": "a", "ɑ": "a", "с": "c", "ԁ": "d", "е": "e", "ҽ": "e", "һ": "h",
  "і": "i", "ӏ": "l", "м": "m", "ո": "n", "о": "o", "р": "p", "զ": "q",
  "г": "r", "ѕ": "s", "т": "t", "υ": "u", "ѵ": "v", "х": "x", "у": "y"
};

export function normalizeBrand(s) {
  let out = "";
  for (const ch of String(s || "").toLowerCase()) {
    out += HOMOGLYPHS[ch] ?? ch;
  }
  return out;
}

/** Extract email address from an RFC 5322 header value (mirrors Python email.utils.parseaddr(s)[1]). */
export function parseAddr(value) {
  const s = String(value || "").trim();
  if (!s) return "";
  const angle = s.match(/<([^<>\s]+@[^<>\s]+)>/);
  if (angle) return angle[1].trim();
  const plain = s.match(/([A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,})/i);
  return plain ? plain[1].trim() : "";
}

export async function sha1Hex(text) {
  const data = new TextEncoder().encode(String(text || ""));
  if (globalThis.crypto?.subtle) {
    const buf = await globalThis.crypto.subtle.digest("SHA-1", data);
    return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
  }
  // Fallback non-crypto deterministic hash if subtle is unavailable
  let h = 0x811c9dc5;
  for (const b of data) {
    h ^= b;
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, "0");
}
