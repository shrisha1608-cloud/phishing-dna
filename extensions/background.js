import { analyzeEmailPayload } from "./engine/engine.js";
import { DEFAULT_SETTINGS } from "./engine/config.js";
import { decodeHtmlEntities } from "./engine/utils.js";

chrome.runtime.onInstalled.addListener(() => {
  chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: false }).catch(err => {
    console.warn("[Phishing DNA] Failed to configure sidePanel behavior:", err);
  });
});

async function getSettings() {
  try {
    const stored = await chrome.storage.local.get("settings");
    return { ...DEFAULT_SETTINGS, ...(stored?.settings || {}) };
  } catch (err) {
    console.warn("[Phishing DNA] Failed to read settings from chrome.storage.local:", err);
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
    return { origin: u.origin, basePath: match ? match[1] : "/mail/u/0/" };
  } catch {
    return { origin: "https://mail.google.com", basePath: "/mail/u/0/" };
  }
}

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "LOG_FAILURE") {
    console.warn(`[Phishing DNA] ${message.step || "Client"} failed: ${message.reason || "Unknown error"}`);
    sendResponse({ ok: true });
    return false;
  }

  if (message?.type === "OPEN_DASHBOARD") {
    chrome.sidePanel.open({
      windowId: message.windowId || sender.tab?.windowId || chrome.windows.WINDOW_ID_CURRENT
    })
      .then(() => sendResponse({ ok: true }))
      .catch(err => {
        console.error("[Phishing DNA] Failed to open side panel:", err);
        sendResponse({ ok: false, error: String(err) });
      });
    return true;
  }

  if (message?.type === "GET_SETTINGS") {
    getSettings()
      .then(settings => sendResponse({ ok: true, settings }))
      .catch(err => {
        console.error("[Phishing DNA] GET_SETTINGS failed:", err);
        sendResponse({ ok: false, error: String(err) });
      });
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
        console.error("[Phishing DNA] SET_SETTINGS failed:", err);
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
        console.error("[Phishing DNA] ANALYZE_EMAIL failed:", err);
        sendResponse({ ok: false, error: String(err?.message || err) });
      }
    })();
    return true;
  }

  if (message?.type === "FETCH_GMAIL_ORIGINAL") {
    const tabId = message.tabId || sender.tab?.id;
    const tabUrl = message.tabUrl || sender.tab?.url;
    const { origin, basePath } = gmailAccountBaseUrl(tabUrl);
    const sanitizedPath = `${basePath}?view=om&permmsgid=[redacted]`;

    const diag = {
      ik_found: false,
      ik_source: "none",
      ik_length: 0,
      fetch_path: sanitizedPath,
      http_status: null,
      content_type: "",
      headers_extracted: false
    };

    if (!tabId) {
      const errMsg = "No active Gmail tab ID available for Show original fetch.";
      console.warn("[Phishing DNA] FETCH_GMAIL_ORIGINAL failed:", errMsg);
      sendResponse({ ok: false, error: errMsg, diag });
      return false;
    }

    (async () => {
      try {
        const [{ result: ikInfo }] = await chrome.scripting.executeScript({
          target: { tabId },
          world: "MAIN",
          func: () => {
            const tries = [];
            try { tries.push(["url", new URL(location.href).searchParams.get("ik")]); } catch {}
            try { if (typeof window.GM_ID_KEY === "string") tries.push(["GM_ID_KEY", window.GM_ID_KEY]); } catch {}
            try { if (Array.isArray(window.GLOBALS)) tries.push(["GLOBALS[9]", window.GLOBALS[9]]); } catch {}
            try {
              for (const e of performance.getEntriesByType("resource")) {
                const m = e.name.match(/[?&]ik=([^&]+)/);
                if (m) {
                  tries.push(["performance", decodeURIComponent(m[1])]);
                  break;
                }
              }
            } catch {}
            const valid = tries.find(([, val]) => typeof val === "string" && /^[a-zA-Z0-9_-]{6,}$/.test(val));
            return valid ? { token: valid[1], source: valid[0] } : { token: "", source: "none" };
          }
        });

        const ikToken = ikInfo?.token || "";
        diag.ik_found = Boolean(ikToken);
        diag.ik_source = ikInfo?.source || "none";
        diag.ik_length = ikToken.length;

        const cleanPermMsgId = String(message.permmsgid || "").trim().replace(/^#/, "");
        if (!ikToken) {
          throw new Error("Gmail ik token was not found in the main world.");
        }
        if (!cleanPermMsgId) {
          throw new Error("Gmail data-message-id (permmsgid) was unavailable.");
        }

        const url = new URL(`${origin}${basePath}`);
        url.searchParams.set("ik", ikToken);
        url.searchParams.set("view", "om");
        url.searchParams.set("permmsgid", cleanPermMsgId);

        const response = await fetch(url.toString(), { credentials: "include" });
        diag.http_status = response.status;
        diag.content_type = response.headers.get("content-type") || "";

        if (!response.ok) {
          throw new Error(`Gmail Show original returned HTTP ${response.status} on ${sanitizedPath}`);
        }

        const rawHtml = await response.text();
        const extracted = extractRawFromShowOriginal(rawHtml);
        if (!extracted || !/^(?:Received|Delivered-To|Return-Path|Authentication-Results|From):/im.test(extracted)) {
          throw new Error(`Show original response (HTTP ${response.status}, ${diag.content_type || "unknown content-type"}) did not contain RFC822 headers.`);
        }

        diag.headers_extracted = true;
        sendResponse({ ok: true, raw_headers: extracted.slice(0, 200000), diag });
      } catch (e) {
        const errMsg = String(e?.message || e);
        console.warn("[Phishing DNA] FETCH_GMAIL_ORIGINAL failed:", errMsg, diag);
        sendResponse({ ok: false, error: errMsg, diag });
      }
    })();
    return true;
  }
});
