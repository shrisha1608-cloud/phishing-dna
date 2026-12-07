/**
 * Optional RDAP domain & IP intelligence via fetch with AbortController timeouts
 * and TTL caching in chrome.storage.session (with in-memory fallback for tests).
 * Never treats lookup failure as malicious.
 */
import { RDAP_TIMEOUT_MS, CACHE_TTL_MS } from "./config.js";
import { validIp } from "./utils.js";

const memoryCache = new Map();

async function getCached(cacheKey) {
  const now = Date.now();
  const mem = memoryCache.get(cacheKey);
  if (mem && now < mem.expiry) return mem.value;

  try {
    if (globalThis.chrome?.storage?.session) {
      const stored = await chrome.storage.session.get(cacheKey);
      const entry = stored?.[cacheKey];
      if (entry && now < entry.expiry) {
        memoryCache.set(cacheKey, entry);
        return entry.value;
      }
    }
  } catch {}
  return null;
}

async function setCached(cacheKey, value, ttlMs = CACHE_TTL_MS) {
  const entry = { value, expiry: Date.now() + ttlMs };
  memoryCache.set(cacheKey, entry);
  if (memoryCache.size > 256) {
    const oldestKey = memoryCache.keys().next().value;
    memoryCache.delete(oldestKey);
  }
  try {
    if (globalThis.chrome?.storage?.session) {
      await chrome.storage.session.set({ [cacheKey]: entry });
    }
  } catch {}
}

export async function clearIntelCache() {
  memoryCache.clear();
  try {
    if (globalThis.chrome?.storage?.session) {
      const all = await chrome.storage.session.get(null);
      const keys = Object.keys(all || {}).filter(k => k.startsWith("rdap:"));
      if (keys.length) await chrome.storage.session.remove(keys);
    }
  } catch {}
}

async function fetchJsonWithTimeout(url, timeoutMs, fetchImpl) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetchImpl(url, {
      method: "GET",
      headers: { Accept: "application/json" },
      signal: controller.signal
    });
    return resp;
  } finally {
    clearTimeout(timer);
  }
}

export async function rdapDomainInfo(domain, opts = {}) {
  const { rdapEnabled = false, fetchImpl = globalThis.fetch, timeoutMs = RDAP_TIMEOUT_MS } = opts;
  if (!domain || validIp(domain) || !rdapEnabled) {
    return { status: "not_applicable" };
  }

  const cacheKey = `rdap:domain:${domain.toLowerCase()}`;
  const cached = await getCached(cacheKey);
  if (cached) return cached;

  let result;
  try {
    const r = await fetchJsonWithTimeout(`https://rdap.org/domain/${encodeURIComponent(domain)}`, timeoutMs, fetchImpl);
    if (!r.ok) {
      result = { status: "unavailable", http_status: r.status };
    } else {
      const data = await r.json();
      const events = Object.fromEntries((data.events || []).map(e => [e.eventAction, e.eventDate]));
      const created = events.registration || events.registered || events.creation || null;
      let ageDays = null;
      if (created) {
        const ms = Date.parse(created);
        if (!Number.isNaN(ms)) {
          ageDays = Math.max(0, Math.floor((Date.now() - ms) / 86_400_000));
        }
      }
      let registrar = null;
      for (const entity of data.entities || []) {
        if (!(entity.roles || []).includes("registrar")) continue;
        registrar = entity.handle || null;
        const vcard = entity.vcardArray || [];
        if (Array.isArray(vcard) && vcard.length > 1 && Array.isArray(vcard[1])) {
          const fnEntry = vcard[1].find(e => Array.isArray(e) && e.length > 3 && e[0] === "fn");
          if (fnEntry) registrar = fnEntry[3];
        }
        break;
      }
      result = {
        status: "ok",
        created,
        age_days: ageDays,
        registrar,
        rdap_url: `https://rdap.org/domain/${domain}`
      };
    }
  } catch (err) {
    result = err?.name === "AbortError"
      ? { status: "unavailable", error: "RDAP lookup timed out" }
      : { status: "unavailable", error: String(err?.message || err).slice(0, 160) };
  }

  await setCached(cacheKey, result);
  return result;
}

export async function rdapIpInfo(ip, opts = {}) {
  const { rdapEnabled = false, fetchImpl = globalThis.fetch, timeoutMs = RDAP_TIMEOUT_MS } = opts;
  if (!ip || !validIp(ip) || !rdapEnabled) {
    return { status: "not_checked" };
  }

  const cacheKey = `rdap:ip:${ip.toLowerCase()}`;
  const cached = await getCached(cacheKey);
  if (cached) return cached;

  let result;
  try {
    const r = await fetchJsonWithTimeout(`https://rdap.org/ip/${encodeURIComponent(ip)}`, timeoutMs, fetchImpl);
    if (!r.ok) {
      result = { status: "unavailable", http_status: r.status };
    } else {
      const data = await r.json();
      let cidr = null;
      const ranges = data.cidr0_cidrs || [];
      if (ranges.length > 0) {
        const item = ranges[0];
        cidr = `${item.v4prefix || item.v6prefix}/${item.length}`;
      }
      result = {
        status: "ok",
        name: data.name ?? null,
        country: data.country ?? null,
        cidr,
        start_address: data.startAddress ?? null,
        end_address: data.endAddress ?? null
      };
    }
  } catch (err) {
    result = err?.name === "AbortError"
      ? { status: "unavailable", error: "IP RDAP lookup timed out" }
      : { status: "unavailable", error: String(err?.message || err).slice(0, 160) };
  }

  await setCached(cacheKey, result);
  return result;
}
