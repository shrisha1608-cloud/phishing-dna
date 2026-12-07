/**
 * Pure-JS RFC 5322 / MIME .eml parser for Chrome MV3 service workers (no DOMParser).
 * Handles header unfolding, multipart walking, base64/quoted-printable decoding,
 * HTML link extraction, attachment metadata, and ZIP central-directory inspection.
 */
import { unfoldHeaders } from "./network.js";
import { decodeHtmlEntities, uniq } from "./utils.js";

const MAX_EML_BYTES = 1_000_000;

function decodeQuotedPrintable(str) {
  return String(str || "")
    .replace(/=\r?\n/g, "")
    .replace(/=([0-9A-Fa-f]{2})/g, (_, hex) => String.fromCharCode(parseInt(hex, 16)));
}

function decodeBase64ToBytes(b64) {
  const clean = String(b64 || "").replace(/[^A-Za-z0-9+/=]/g, "");
  try {
    const bin = atob(clean);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  } catch {
    return new Uint8Array(0);
  }
}

function bytesToText(bytes) {
  try {
    return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
  } catch {
    return "";
  }
}

/** Decode RFC 2047 encoded-word header values (=?UTF-8?B?...?= or =?UTF-8?Q?...?=). */
function decodeHeaderValue(val) {
  return String(val || "").replace(/=\?([^?]+)\?([BQ])\?([^?]*)\?=/gi, (_, _cs, enc, text) => {
    if (enc.toUpperCase() === "B") return bytesToText(decodeBase64ToBytes(text));
    return decodeQuotedPrintable(text.replace(/_/g, " "));
  });
}

/** Extract filenames from ZIP local file headers (0x04034b50) without executing or decompressing. */
function inspectZipEntries(bytes) {
  const names = [];
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let offset = 0;
  while (offset + 30 <= bytes.length) {
    if (view.getUint32(offset, true) === 0x04034b50) {
      const compSize = view.getUint32(offset + 18, true);
      const nameLen = view.getUint16(offset + 26, true);
      const extraLen = view.getUint16(offset + 28, true);
      const nameStart = offset + 30;
      if (nameStart + nameLen <= bytes.length) {
        names.push(bytesToText(bytes.subarray(nameStart, nameStart + nameLen)));
      }
      const next = nameStart + nameLen + extraLen + compSize;
      offset = next > offset ? next : offset + 4;
    } else {
      offset++;
    }
  }
  return names;
}

function parseContentType(ctHeader) {
  const str = String(ctHeader || "text/plain");
  const mimeType = str.split(";")[0].trim().toLowerCase() || "text/plain";
  const boundaryMatch = str.match(/boundary\s*=\s*(?:"([^"]+)"|([^;\s]+))/i);
  const nameMatch = str.match(/name\s*=\s*(?:"([^"]+)"|([^;\s]+))/i);
  return {
    mimeType,
    boundary: boundaryMatch ? (boundaryMatch[1] || boundaryMatch[2]) : "",
    name: nameMatch ? decodeHeaderValue(nameMatch[1] || nameMatch[2]) : ""
  };
}

function getFilename(headers) {
  const cd = headers.get("Content-Disposition", "");
  const cdMatch = cd.match(/filename\*?\s*=\s*(?:"([^"]+)"|([^;\s]+))/i);
  if (cdMatch) return decodeHeaderValue((cdMatch[1] || cdMatch[2]).replace(/^utf-8''/i, ""));
  const ct = parseContentType(headers.get("Content-Type", ""));
  return ct.name || "";
}

function splitHeaderAndBody(rawPart) {
  const norm = String(rawPart || "").replace(/\r\n/g, "\n");
  const idx = norm.indexOf("\n\n");
  if (idx < 0) return { headerText: norm, bodyText: "" };
  return { headerText: norm.slice(0, idx), bodyText: norm.slice(idx + 2) };
}

function walkPart(rawPart, acc) {
  const { headerText, bodyText } = splitHeaderAndBody(rawPart);
  const headers = unfoldHeaders(headerText);
  const ct = parseContentType(headers.get("Content-Type", "text/plain"));
  const cte = headers.get("Content-Transfer-Encoding", "").toLowerCase().trim();

  if (ct.mimeType.startsWith("multipart/") && ct.boundary) {
    const delim = `--${ct.boundary}`;
    const chunks = bodyText.split(delim);
    for (let i = 1; i < chunks.length; i++) {
      const chunk = chunks[i];
      if (chunk.startsWith("--")) break;
      const trimmed = chunk.replace(/^\n/, "");
      if (trimmed.trim()) walkPart(trimmed, acc);
    }
    return;
  }

  const filename = getFilename(headers);
  if (filename) {
    const bytes = cte === "base64"
      ? decodeBase64ToBytes(bodyText)
      : new TextEncoder().encode(cte === "quoted-printable" ? decodeQuotedPrintable(bodyText) : bodyText);
    const detail = { name: filename, type: ct.mimeType, size: bytes.length };
    if (/\.(zip|docx|xlsx|pptx|jar|apk)$/i.test(filename) && bytes.length >= 30) {
      const names = inspectZipEntries(bytes);
      detail.nested_archive = names.some(n => /\.(zip|7z|rar)$/i.test(n));
      detail.macro_content = names.some(n => n.toLowerCase().includes("vbaproject.bin"));
    }
    acc.attachments.push(detail);
    return;
  }

  let decodedText = bodyText;
  if (cte === "base64") decodedText = bytesToText(decodeBase64ToBytes(bodyText));
  else if (cte === "quoted-printable") decodedText = decodeQuotedPrintable(bodyText);

  if (ct.mimeType === "text/plain") {
    acc.bodyParts.push(decodedText);
  } else if (ct.mimeType === "text/html") {
    acc.bodyParts.push(decodeHtmlEntities(decodedText.replace(/<[^>]+>/g, " ")));
    for (const m of decodedText.matchAll(/href=["'](https?:\/\/[^"']+)/gi)) {
      acc.links.push(m[1]);
    }
    for (const m of decodedText.matchAll(/<a\b[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi)) {
      const label = decodeHtmlEntities(m[2].replace(/<[^>]+>/g, " ")).trim();
      if (/^https?:/i.test(m[1])) {
        acc.linkTexts.push({ text: label, href: m[1] });
      }
    }
  }
}

export function parseEml(rawEmlText) {
  const raw = String(rawEmlText || "");
  if (raw.length > MAX_EML_BYTES) {
    throw new Error("Message exceeds 1 MB limit");
  }
  const { headerText } = splitHeaderAndBody(raw);
  const topHeaders = unfoldHeaders(headerText);

  const acc = { bodyParts: [], links: [], attachments: [], linkTexts: [] };
  walkPart(raw, acc);

  const rawHeaders = topHeaders.entries.map(([k, v]) => `${k}: ${v}`).join("\n");
  return {
    sender: decodeHeaderValue(topHeaders.get("From", "")),
    subject: decodeHeaderValue(topHeaders.get("Subject", "")),
    body: acc.bodyParts.join("\n").slice(0, 200_000),
    links: uniq(acc.links),
    attachments: acc.attachments,
    link_texts: acc.linkTexts,
    raw_eml: raw,
    raw_headers: rawHeaders,
    source_hint: "eml-upload"
  };
}
