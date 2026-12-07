import { analyzeEmailPayload } from "./engine/engine.js";
import { DEFAULT_SETTINGS } from "./engine/config.js";
import { decodeHtmlEntities } from "./engine/utils.js";

chrome.runtime.onInstalled.addListener(() => {
  chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: false }).catch(() => {});
});

async function getSettings() {
  try {
    const stored = await chrome.storage.local.get("settings");
    return { ...DEFAULT_SETTINGS, ...(stored?.settings || {}) };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

function extractRawFromShowOriginal(raw) {
  const text = String(raw || "");
  if (!text.trim()) return "";
  if (/^(?:Delivered-To|Received|Return-Path|ARC-Seal|From|MIME-Version):/im.test(text.slice(0, 400)) && !/^\s*<!doctype|^\s*<html/i.test(text)) {
    return text;
  }
  const preIdMatch = text.match(/<pre\b[^>]*\bid=["']raw_message_text["'][^>]*>([\s\S]*?)<\/pre>/i);
  const preAnyMatch = preIdMatch || text.match(/<pre\b[^>]*>([\s\S]*?)<\/pre>/i);
  if (preAnyMatch) {
    return decodeHtmlEntities(preAnyMatch[1].replace(/<[^>]+>/g, ""));
  }
  return "";
}

function gmailAccountBaseUrl(tabUrl) {
  try {
    const u = new URL(tabUrl || "https://mail.google.com/mail/u/0/");
    const match = u.pathname.match(/^(\/mail\/(?:u\/\d+|b\/[^/]+)\/)/);
    return `${u.origin}${match ? match[1] : "/mail/u/0/"}`;
  } catch {
    return "https://mail.google.com/mail/u/0/";
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "OPEN_DASHBOARD") {
    chrome.sidePanel.open({
      windowId: message.windowId || sender.tab?.windowId || chrome.windows.WINDOW_ID_CURRENT
    })
      .then(() => sendResponse({ ok: true }))
      .catch(err => sendResponse({ ok: false, error: String(err) }));
    return true;
  }

  if (message?.type === "GET_SETTINGS") {
    getSettings()
      .then(settings => sendResponse({ ok: true, settings }))
      .catch(err => sendResponse({ ok: false, error: String(err) }));
    return true;
  }

  if (message?.type === "SET_SETTINGS") {
    (async () => {
      try {
        const current = await getSettings();
        const next = {
          ...current,
          dnsLookupsEnabled: Boolean(message.settings?.dnsLookupsEnabled),
          rdapEnabled: Boolean(message.settings?.rdapEnabled)
        };
        await chrome.storage.local.set({ settings: next });
        sendResponse({ ok: true, settings: next });
      } catch (err) {
        sendResponse({ ok: false, error: String(err) });
      }
    })();
    return true;
  }

  if (message?.type === "ANALYZE_EMAIL") {
    (async () => {
      try {
        const settings = await getSettings();
        const payload = message.payload || {};
        const analysis = await analyzeEmailPayload(payload, {
          dnsLookupsEnabled: settings.dnsLookupsEnabled,
          rdapEnabled: settings.rdapEnabled,
          dohEndpoint: settings.dohEndpoint
        });
        await chrome.storage.local.set({ latest: analysis, lastRequest: payload });
        sendResponse({ ok: true, analysis });
      } catch (err) {
        sendResponse({ ok: false, error: String(err?.message || err) });
      }
    })();
    return true;
  }

  if (message?.type === "FETCH_GMAIL_ORIGINAL") {
    const tabId = message.tabId || sender.tab?.id;
    const tabUrl = message.tabUrl || sender.tab?.url;
    if (!tabId) {
      sendResponse({ ok: false, error: "No active Gmail tab available." });
      return false;
    }

    (async () => {
      try {
        const [{ result: ikToken }] = await chrome.scripting.executeScript({
          target: { tabId },
          world: "MAIN",
          func: () => {
            const candidates = [];
            try { candidates.push(new URL(location.href).searchParams.get("ik")); } catch {}
            try { if (typeof window.GM_ID_KEY === "string") candidates.push(window.GM_ID_KEY); } catch {}
            try { if (Array.isArray(window.GLOBALS)) candidates.push(window.GLOBALS[9]); } catch {}
            try {
              for (const e of performance.getEntriesByType("resource")) {
                const m = e.name.match(/[?&]ik=([^&]+)/);
                if (m) candidates.push(decodeURIComponent(m[1]));
              }
            } catch {}
            return candidates.find(x => typeof x === "string" && /^[a-zA-Z0-9_-]{6,}$/.test(x)) || "";
          }
        });

        const cleanPermMsgId = String(message.permmsgid || "").trim().replace(/^#/, "");
        if (!ikToken || !cleanPermMsgId) {
          throw new Error("Gmail Show Original token or message ID was unavailable.");
        }

        const base = gmailAccountBaseUrl(tabUrl);
        const url = new URL(base);
        url.searchParams.set("ik", ikToken);
        url.searchParams.set("view", "om");
        url.searchParams.set("permmsgid", cleanPermMsgId);

        const response = await fetch(url.toString(), { credentials: "include" });
        if (!response.ok) {
          throw new Error("Gmail Show original returned HTTP " + response.status);
        }

        const rawHtml = await response.text();
        const extracted = extractRawFromShowOriginal(rawHtml);
        if (!extracted || !/^(?:Received|Delivered-To|Return-Path|Authentication-Results|From):/im.test(extracted)) {
          throw new Error("Gmail Show original response did not contain raw RFC822 headers.");
        }

        sendResponse({ ok: true, raw_headers: extracted.slice(0, 200000) });
      } catch (e) {
        sendResponse({ ok: false, error: String(e?.message || e) });
      }
    })();
    return true;
  }
});
