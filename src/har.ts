import {
  isAlreadyRedacted,
  redactionMarker,
  safeDecodeURIComponent,
  scrubSensitiveValue,
  scrubText
} from "./detectors.js";
import { ReceiptTracker } from "./receipt.js";
import type { ScrubResult } from "./types.js";

export class InvalidHarError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "InvalidHarError";
  }
}

const SCHEME_AUTH_HEADERS = new Set(["authorization", "proxy-authorization"]);

const FULL_VALUE_AUTH_HEADERS = new Set([
  "x-api-key",
  "api-key",
  "x-auth-token",
  "x-access-token",
  "x-session-token",
  "x-csrf-token",
  "x-xsrf-token",
  "x-amz-security-token",
  "www-authenticate",
  "proxy-authenticate"
]);

const URL_HEADERS = new Set(["location", "referer", "content-location"]);

const KNOWN_AUTH_SCHEMES = new Set([
  "bearer",
  "basic",
  "token",
  "digest",
  "apikey",
  "negotiate",
  "aws4-hmac-sha256"
]);

const SENSITIVE_QUERY_PARAM_RE =
  /^(?:token|access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token|session[-_]?token|csrf[-_]?token|api[-_]?key|apikey|client[-_]?secret|secret|password|passwd|pwd|sig|signature|x[-_]?amz[-_]?signature|x[-_]?amz[-_]?security[-_]?token|x[-_]?amz[-_]?credential|session[-_]?id|sessionid|private[-_]?key)$/i;

const SENSITIVE_BODY_KEY_RE =
  /^(?:password|passwd|pwd|new[-_]?password|old[-_]?password|current[-_]?password|secret|client[-_]?secret|api[-_]?secret|webhook[-_]?secret|signing[-_]?secret|token|access[-_]?token|refresh[-_]?token|id[-_]?token|auth[-_]?token|session[-_]?token|csrf[-_]?token|api[-_]?key|apikey|private[-_]?key|aws[-_]?secret[-_]?access[-_]?key|card[-_]?number|cc[-_]?number|pan|cvv|cvc|cvv2|security[-_]?code|pin|ssn)$/i;

const URL_BASIC_AUTH_RE = /^((?:https?|wss?):\/\/)([^/?#\s:@]+:[^/?#\s@]+)@/i;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function scrubQueryPairs(
  rawQuery: string,
  tracker: ReceiptTracker,
  fallbackCategory: "query_param" | "body_secret" = "query_param"
): string {
  if (!rawQuery) {
    return rawQuery;
  }
  const parts = rawQuery.split("&");
  const scrubbedParts = parts.map((part) => {
    if (!part) {
      return part;
    }
    const eqIdx = part.indexOf("=");
    if (eqIdx === -1) {
      return scrubUrlComponentValue(part, tracker);
    }
    const rawKey = part.slice(0, eqIdx);
    const rawVal = part.slice(eqIdx + 1);
    const decodedKey = safeDecodeURIComponent(rawKey.replace(/\+/g, " ")).trim();
    const isSensitiveName =
      SENSITIVE_QUERY_PARAM_RE.test(decodedKey) ||
      (fallbackCategory === "body_secret" && SENSITIVE_BODY_KEY_RE.test(decodedKey));

    if (isSensitiveName) {
      const normalizedVal =
        fallbackCategory === "body_secret" ? rawVal.replace(/\+/g, " ") : rawVal;
      return `${rawKey}=${scrubSensitiveValue(normalizedVal, fallbackCategory, tracker, decodedKey)}`;
    }
    return `${rawKey}=${scrubUrlComponentValue(rawVal, tracker)}`;
  });
  return scrubbedParts.join("&");
}

function scrubUrlComponentValue(rawVal: string, tracker: ReceiptTracker): string {
  if (!rawVal || isAlreadyRedacted(rawVal)) {
    return rawVal;
  }
  const before = tracker.totalRedactions;
  const direct = scrubText(rawVal, tracker);
  if (tracker.totalRedactions > before) {
    return direct;
  }
  if (rawVal.includes("%")) {
    const decoded = safeDecodeURIComponent(rawVal);
    if (decoded !== rawVal) {
      const decodedScrubbed = scrubText(decoded, tracker);
      if (tracker.totalRedactions > before) {
        return decodedScrubbed;
      }
    }
  }
  return rawVal;
}

export function scrubUrl(rawUrl: string, tracker: ReceiptTracker): string {
  if (!rawUrl || isAlreadyRedacted(rawUrl)) {
    return rawUrl;
  }

  let url = rawUrl;

  // Scrub HTTP/WS user:password@ basic auth embedded in URL
  url = url.replace(URL_BASIC_AUTH_RE, (full, prefix: string, creds: string) => {
    if (creds.includes("[REDACTED:")) {
      return full;
    }
    tracker.record("auth_header");
    return `${prefix}${redactionMarker("auth_header")}@`;
  });

  let hashPart = "";
  const hashIdx = url.indexOf("#");
  if (hashIdx !== -1) {
    hashPart = url.slice(hashIdx + 1);
    url = url.slice(0, hashIdx);
  }

  let queryPart = "";
  const hasQuery = url.includes("?");
  const queryIdx = url.indexOf("?");
  if (queryIdx !== -1) {
    queryPart = url.slice(queryIdx + 1);
    url = url.slice(0, queryIdx);
  }

  const scrubbedBase = scrubUrlComponentValue(url, tracker);
  const scrubbedQuery = hasQuery ? `?${scrubQueryPairs(queryPart, tracker, "query_param")}` : "";

  let scrubbedHash = "";
  if (hashIdx !== -1) {
    if (hashPart.includes("=")) {
      scrubbedHash = `#${scrubQueryPairs(hashPart, tracker, "query_param")}`;
    } else {
      scrubbedHash = `#${scrubUrlComponentValue(hashPart, tracker)}`;
    }
  }

  return `${scrubbedBase}${scrubbedQuery}${scrubbedHash}`;
}

function scrubAuthHeaderValue(
  rawValue: string,
  headerName: string,
  tracker: ReceiptTracker
): string {
  const trimmed = rawValue.trim();
  if (!trimmed || isAlreadyRedacted(trimmed)) {
    return rawValue;
  }

  if (SCHEME_AUTH_HEADERS.has(headerName)) {
    const schemeMatch = /^([A-Za-z0-9-]+)(\s+)([\s\S]+)$/.exec(trimmed);
    if (schemeMatch) {
      const scheme = schemeMatch[1];
      const credential = schemeMatch[3];
      if (
        scheme !== undefined &&
        credential !== undefined &&
        KNOWN_AUTH_SCHEMES.has(scheme.toLowerCase())
      ) {
        if (isAlreadyRedacted(credential)) {
          return rawValue;
        }
        return `${scheme} ${scrubSensitiveValue(credential, "auth_header", tracker, headerName)}`;
      }
    }
  }

  return scrubSensitiveValue(rawValue, "auth_header", tracker, headerName);
}

function scrubCookieHeaderValue(rawValue: string, tracker: ReceiptTracker): string {
  if (!rawValue.trim()) {
    return rawValue;
  }
  const segments = rawValue.split(";");
  const scrubbed = segments.map((segment) => {
    const eqIdx = segment.indexOf("=");
    if (eqIdx === -1) {
      return scrubText(segment, tracker);
    }
    const namePart = segment.slice(0, eqIdx);
    const valPart = segment.slice(eqIdx + 1);
    if (!valPart.trim() || isAlreadyRedacted(valPart)) {
      return segment;
    }
    return `${namePart}=${scrubSensitiveValue(valPart, "cookie", tracker, namePart.trim())}`;
  });
  return scrubbed.join(";");
}

function scrubSingleSetCookieLine(line: string, tracker: ReceiptTracker): string {
  if (!line.trim()) {
    return line;
  }
  const segments = line.split(";");
  const first = segments[0];
  if (first === undefined) {
    return line;
  }
  const eqIdx = first.indexOf("=");
  if (eqIdx === -1) {
    return scrubText(line, tracker);
  }
  const namePart = first.slice(0, eqIdx);
  const valPart = first.slice(eqIdx + 1);
  const scrubbedFirst =
    !valPart.trim() || isAlreadyRedacted(valPart)
      ? first
      : `${namePart}=${scrubSensitiveValue(valPart, "cookie", tracker, namePart.trim())}`;

  const rest = segments.slice(1).map((attr) => scrubText(attr, tracker));
  return [scrubbedFirst, ...rest].join(";");
}

function scrubSetCookieHeaderValue(rawValue: string, tracker: ReceiptTracker): string {
  return rawValue
    .split(/\r?\n/)
    .map((line) => scrubSingleSetCookieLine(line, tracker))
    .join("\n");
}

function scrubHeadersArray(headers: unknown, tracker: ReceiptTracker): void {
  if (!Array.isArray(headers)) {
    return;
  }
  for (const item of headers) {
    if (!isRecord(item)) {
      continue;
    }
    const rawName = typeof item["name"] === "string" ? item["name"] : "";
    const rawVal = item["value"];
    if (typeof rawVal !== "string" || rawVal.length === 0) {
      continue;
    }
    const lowerName = rawName.trim().toLowerCase();
    // Strip HTTP/2 pseudo-header colon if any custom header, handle :path
    if (lowerName === ":path") {
      item["value"] = scrubUrl(rawVal, tracker);
    } else if (SCHEME_AUTH_HEADERS.has(lowerName) || FULL_VALUE_AUTH_HEADERS.has(lowerName)) {
      item["value"] = scrubAuthHeaderValue(rawVal, lowerName, tracker);
    } else if (lowerName === "cookie") {
      item["value"] = scrubCookieHeaderValue(rawVal, tracker);
    } else if (lowerName === "set-cookie") {
      item["value"] = scrubSetCookieHeaderValue(rawVal, tracker);
    } else if (URL_HEADERS.has(lowerName)) {
      item["value"] = scrubUrl(rawVal, tracker);
    } else {
      item["value"] = scrubText(rawVal, tracker);
    }
  }
}

function scrubCookiesArray(cookies: unknown, tracker: ReceiptTracker): void {
  if (!Array.isArray(cookies)) {
    return;
  }
  for (const cookie of cookies) {
    if (!isRecord(cookie)) {
      continue;
    }
    const name = typeof cookie["name"] === "string" ? cookie["name"] : undefined;
    const val = cookie["value"];
    if (typeof val === "string" && val.trim().length > 0 && !isAlreadyRedacted(val)) {
      cookie["value"] = scrubSensitiveValue(val, "cookie", tracker, name);
    }
  }
}

function scrubQueryStringArray(queryString: unknown, tracker: ReceiptTracker): void {
  if (!Array.isArray(queryString)) {
    return;
  }
  for (const param of queryString) {
    if (!isRecord(param)) {
      continue;
    }
    const name = typeof param["name"] === "string" ? param["name"].trim() : "";
    const val = param["value"];
    if (typeof val !== "string" || val.length === 0) {
      continue;
    }
    if (SENSITIVE_QUERY_PARAM_RE.test(name)) {
      param["value"] = scrubSensitiveValue(val, "query_param", tracker, name);
    } else {
      param["value"] = scrubUrlComponentValue(val, tracker);
    }
  }
}

function scrubPostParamsArray(params: unknown, tracker: ReceiptTracker): void {
  if (!Array.isArray(params)) {
    return;
  }
  for (const param of params) {
    if (!isRecord(param)) {
      continue;
    }
    const name = typeof param["name"] === "string" ? param["name"].trim() : "";
    const val = param["value"];
    if (typeof val !== "string" || val.length === 0) {
      continue;
    }
    if (SENSITIVE_BODY_KEY_RE.test(name) || SENSITIVE_QUERY_PARAM_RE.test(name)) {
      param["value"] = scrubSensitiveValue(val, "body_secret", tracker, name);
    } else {
      param["value"] = scrubBodyText(val, undefined, tracker);
    }
  }
}

function detectJsonIndent(rawJson: string): string | number | undefined {
  const match = /\r?\n([ \t]+)"/.exec(rawJson);
  if (!match || match[1] === undefined) {
    return undefined;
  }
  return match[1];
}

function scrubJsonValue(value: unknown, tracker: ReceiptTracker): unknown {
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (
      (trimmed.startsWith("{") && trimmed.endsWith("}")) ||
      (trimmed.startsWith("[") && trimmed.endsWith("]"))
    ) {
      const nested = tryScrubJsonText(value, tracker);
      if (nested !== undefined) {
        return nested;
      }
    }
    if (/^(?:https?|wss?):\/\//i.test(trimmed)) {
      return scrubUrl(value, tracker);
    }
    return scrubText(value, tracker);
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubJsonValue(item, tracker));
  }
  if (isRecord(value)) {
    const out: Record<string, unknown> = {};
    for (const [key, val] of Object.entries(value)) {
      if (SENSITIVE_BODY_KEY_RE.test(key.trim())) {
        if (typeof val === "string") {
          out[key] =
            val.trim().length === 0
              ? val
              : scrubSensitiveValue(val, "body_secret", tracker, key);
        } else if (typeof val === "number") {
          tracker.record("body_secret");
          out[key] = redactionMarker("body_secret");
        } else if (val === null || val === undefined || typeof val === "boolean") {
          out[key] = val;
        } else {
          out[key] = scrubJsonValue(val, tracker);
        }
      } else {
        out[key] = scrubJsonValue(val, tracker);
      }
    }
    return out;
  }
  return value;
}

function tryScrubJsonText(rawText: string, tracker: ReceiptTracker): string | undefined {
  const trimmed = rawText.trim();
  if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) {
    return undefined;
  }
  try {
    const parsed: unknown = JSON.parse(trimmed);
    const before = tracker.totalRedactions;
    const scrubbed = scrubJsonValue(parsed, tracker);
    if (tracker.totalRedactions === before) {
      return rawText;
    }
    const indent = detectJsonIndent(rawText);
    return JSON.stringify(scrubbed, null, indent);
  } catch {
    return undefined;
  }
}

function isBinaryMimeType(mimeType: string | undefined): boolean {
  if (!mimeType) {
    return false;
  }
  const lower = mimeType.toLowerCase().split(";")[0]?.trim() ?? "";
  if (lower === "image/svg+xml") {
    return false;
  }
  if (
    lower.startsWith("image/") ||
    lower.startsWith("audio/") ||
    lower.startsWith("video/") ||
    lower.startsWith("font/")
  ) {
    return true;
  }
  return (
    lower === "application/octet-stream" ||
    lower === "application/pdf" ||
    lower === "application/zip" ||
    lower === "application/gzip" ||
    lower === "application/wasm"
  );
}

function looksLikeFormUrlEncoded(text: string, mimeType: string | undefined): boolean {
  if (mimeType && mimeType.toLowerCase().includes("application/x-www-form-urlencoded")) {
    return true;
  }
  if (text.includes("\n") || text.includes("\r") || /\s/.test(text)) {
    return false;
  }
  return /^[A-Za-z0-9_.%+-]+=[^&]*(?:&[A-Za-z0-9_.%+-]+=[^&]*)*$/.test(text);
}

export function scrubBodyText(
  rawText: string,
  mimeType: string | undefined,
  tracker: ReceiptTracker
): string {
  if (!rawText) {
    return rawText;
  }

  const jsonScrubbed = tryScrubJsonText(rawText, tracker);
  if (jsonScrubbed !== undefined) {
    return jsonScrubbed;
  }

  if (looksLikeFormUrlEncoded(rawText, mimeType)) {
    return scrubQueryPairs(rawText, tracker, "body_secret");
  }

  return scrubText(rawText, tracker);
}

function scrubResponseContent(content: Record<string, unknown>, tracker: ReceiptTracker): void {
  const text = content["text"];
  if (typeof text !== "string" || text.length === 0) {
    return;
  }
  const mimeType = typeof content["mimeType"] === "string" ? content["mimeType"] : undefined;
  const encoding = typeof content["encoding"] === "string" ? content["encoding"].toLowerCase() : "";

  if (encoding === "base64") {
    if (isBinaryMimeType(mimeType)) {
      return;
    }
    try {
      const buf = Buffer.from(text, "base64");
      const decoded = buf.toString("utf8");
      if (decoded.includes("\uFFFD")) {
        return;
      }
      const before = tracker.totalRedactions;
      const scrubbedDecoded = scrubBodyText(decoded, mimeType, tracker);
      if (tracker.totalRedactions > before) {
        content["text"] = Buffer.from(scrubbedDecoded, "utf8").toString("base64");
      }
      return;
    } catch {
      return;
    }
  }

  content["text"] = scrubBodyText(text, mimeType, tracker);
}

function scrubHarEntry(entry: unknown, tracker: ReceiptTracker): void {
  if (!isRecord(entry)) {
    return;
  }

  const request = entry["request"];
  if (isRecord(request)) {
    if (typeof request["url"] === "string") {
      request["url"] = scrubUrl(request["url"], tracker);
    }
    scrubHeadersArray(request["headers"], tracker);
    scrubCookiesArray(request["cookies"], tracker);
    scrubQueryStringArray(request["queryString"], tracker);

    const postData = request["postData"];
    if (isRecord(postData)) {
      const mimeType =
        typeof postData["mimeType"] === "string" ? postData["mimeType"] : undefined;
      scrubPostParamsArray(postData["params"], tracker);
      if (typeof postData["text"] === "string" && postData["text"].length > 0) {
        postData["text"] = scrubBodyText(postData["text"], mimeType, tracker);
      }
    }
  }

  const response = entry["response"];
  if (isRecord(response)) {
    if (typeof response["redirectURL"] === "string" && response["redirectURL"].length > 0) {
      response["redirectURL"] = scrubUrl(response["redirectURL"], tracker);
    }
    scrubHeadersArray(response["headers"], tracker);
    scrubCookiesArray(response["cookies"], tracker);

    const content = response["content"];
    if (isRecord(content)) {
      scrubResponseContent(content, tracker);
    }
  }

  const wsMessages = entry["_webSocketMessages"];
  if (Array.isArray(wsMessages)) {
    for (const msg of wsMessages) {
      if (isRecord(msg) && typeof msg["data"] === "string" && msg["data"].length > 0) {
        msg["data"] = scrubBodyText(msg["data"], undefined, tracker);
      }
    }
  }
}

function parseHarJsonSafely(rawContent: string): Record<string, unknown> {
  const strippedBom = rawContent.charCodeAt(0) === 0xfeff ? rawContent.slice(1) : rawContent;
  let parsed: unknown;
  try {
    parsed = JSON.parse(strippedBom);
  } catch (err) {
    // Sanitize V8 JSON SyntaxError so raw file snippets are never echoed
    const msg = err instanceof Error ? err.message : "";
    const posMatch = /\bat position (\d+)\b/.exec(msg);
    const locationSuffix =
      posMatch && posMatch[1] !== undefined ? ` at byte offset ${posMatch[1]}` : "";
    throw new InvalidHarError(`Invalid HAR JSON syntax${locationSuffix}.`);
  }

  if (!isRecord(parsed) || !isRecord(parsed["log"]) || !Array.isArray(parsed["log"]["entries"])) {
    throw new InvalidHarError(
      "Input JSON is not a valid HAR archive (missing log.entries array)."
    );
  }

  return parsed;
}

export function scrubHar(rawContent: string): ScrubResult {
  const har = parseHarJsonSafely(rawContent);
  const tracker = new ReceiptTracker();

  const log = har["log"] as Record<string, unknown>;
  const pages = log["pages"];
  if (Array.isArray(pages)) {
    for (const page of pages) {
      if (isRecord(page) && typeof page["title"] === "string") {
        if (/^(?:https?|wss?):\/\//i.test(page["title"].trim())) {
          page["title"] = scrubUrl(page["title"], tracker);
        } else {
          page["title"] = scrubText(page["title"], tracker);
        }
      }
    }
  }

  const entries = log["entries"] as unknown[];
  for (const entry of entries) {
    scrubHarEntry(entry, tracker);
  }

  const indent = detectJsonIndent(rawContent) ?? 2;
  const outputJson = `${JSON.stringify(har, null, indent)}\n`;

  return {
    content: outputJson,
    format: "har",
    entriesScanned: entries.length,
    totalRedactions: tracker.totalRedactions,
    counts: tracker.toCounts()
  };
}
