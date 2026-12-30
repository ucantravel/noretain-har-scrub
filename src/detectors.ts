import { ReceiptTracker } from "./receipt.js";
import type { RedactionCategory } from "./types.js";

const ALREADY_REDACTED_RE = /^\[REDACTED:[A-Z0-9_]+\]$/;
const CONTAINS_ONLY_REDACTED_RE = /^(?:Bearer|Basic|Token|Digest|ApiKey)\s+\[REDACTED:[A-Z0-9_]+\]$/i;

export function redactionMarker(category: RedactionCategory): string {
  return `[REDACTED:${category.toUpperCase()}]`;
}

export function isAlreadyRedacted(value: string): boolean {
  const trimmed = value.trim();
  return ALREADY_REDACTED_RE.test(trimmed) || CONTAINS_ONLY_REDACTED_RE.test(trimmed);
}

export function passesLuhn(digits: string): boolean {
  if (!/^\d{13,19}$/.test(digits)) {
    return false;
  }
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let digit = digits.charCodeAt(i) - 48;
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) {
        digit -= 9;
      }
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function matchesMajorCardIin(digits: string): boolean {
  const len = digits.length;
  const p2 = Number(digits.slice(0, 2));
  const p3 = Number(digits.slice(0, 3));
  const p4 = Number(digits.slice(0, 4));
  const p6 = Number(digits.slice(0, 6));

  // Visa: starts with 4 (13, 16, or 19 digits)
  if (digits.startsWith("4") && (len === 13 || len === 16 || len === 19)) {
    return true;
  }
  // Mastercard: 51-55 or 2221-2720 (16 digits)
  if (((p2 >= 51 && p2 <= 55) || (p4 >= 2221 && p4 <= 2720)) && len === 16) {
    return true;
  }
  // American Express: 34 or 37 (15 digits)
  if ((p2 === 34 || p2 === 37) && len === 15) {
    return true;
  }
  // Diners Club: 300-305, 36, 38-39 (14-16 digits)
  if (((p3 >= 300 && p3 <= 305) || p2 === 36 || p2 === 38 || p2 === 39) && len >= 14 && len <= 16) {
    return true;
  }
  // Discover: 6011, 65, 644-649, 622126-622925 (16-19 digits)
  if (
    (digits.startsWith("6011") ||
      p2 === 65 ||
      (p3 >= 644 && p3 <= 649) ||
      (p6 >= 622126 && p6 <= 622925)) &&
    len >= 16 &&
    len <= 19
  ) {
    return true;
  }
  // JCB: 3528-3589 (16-19 digits)
  if (p4 >= 3528 && p4 <= 3589 && len >= 16 && len <= 19) {
    return true;
  }
  return false;
}

export function isValidPanCandidate(candidate: string): boolean {
  const hasSpace = candidate.includes(" ");
  const hasHyphen = candidate.includes("-");
  if (hasSpace && hasHyphen) {
    return false;
  }
  if (hasSpace || hasHyphen) {
    const sep = hasSpace ? " " : "-";
    const groups = candidate.split(sep);
    for (const group of groups) {
      if (!/^\d{3,6}$/.test(group)) {
        return false;
      }
    }
  }
  const digits = candidate.replace(/[ -]/g, "");
  if (digits.length < 13 || digits.length > 19) {
    return false;
  }
  if (/^(\d)\1+$/.test(digits)) {
    return false;
  }
  if (!matchesMajorCardIin(digits)) {
    return false;
  }
  return passesLuhn(digits);
}

export function isValidJwt(token: string): boolean {
  const parts = token.split(".");
  if (parts.length !== 3 && parts.length !== 5) {
    return false;
  }
  const headerSeg = parts[0];
  const secondSeg = parts[1];
  if (!headerSeg || secondSeg === undefined) {
    return false;
  }
  try {
    const rawHeader = Buffer.from(headerSeg, "base64url").toString("utf8");
    const parsed: unknown = JSON.parse(rawHeader);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return false;
    }
    const obj = parsed as Record<string, unknown>;
    const hasJwsField =
      typeof obj["alg"] === "string" ||
      typeof obj["typ"] === "string" ||
      typeof obj["kid"] === "string" ||
      typeof obj["enc"] === "string";
    if (!hasJwsField) {
      return false;
    }
    if (parts.length === 3) {
      const rawPayload = Buffer.from(secondSeg, "base64url").toString("utf8");
      const trimmedPayload = rawPayload.trim();
      if (!trimmedPayload.startsWith("{")) {
        return false;
      }
      const parsedPayload: unknown = JSON.parse(trimmedPayload);
      return typeof parsedPayload === "object" && parsedPayload !== null;
    }
    return true;
  } catch {
    return false;
  }
}

export function shannonEntropy(input: string): number {
  if (input.length === 0) {
    return 0;
  }
  const freq = new Map<string, number>();
  for (const ch of input) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function isHighEntropySecretValue(value: string): boolean {
  const trimmed = value.trim();
  if (trimmed.length < 24 || trimmed.length > 512) {
    return false;
  }
  if (/\s/.test(trimmed) || isAlreadyRedacted(trimmed)) {
    return false;
  }
  // Exclude plain URLs without credentials, file paths, UUIDs, booleans, hostnames
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed)) {
    return false;
  }
  if (
    trimmed.startsWith("/") ||
    trimmed.startsWith("./") ||
    trimmed.startsWith("../") ||
    /^[A-Za-z]:\\/.test(trimmed)
  ) {
    return false;
  }
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(trimmed)) {
    return false;
  }
  // Purely alphabetical words with underscores/hyphens/dots (like feature names or class names)
  if (/^[A-Za-z._-]+$/.test(trimmed)) {
    return false;
  }

  const isHex = /^[0-9a-fA-F]{32,}$/.test(trimmed);
  const entropy = shannonEntropy(trimmed);
  if (isHex) {
    return entropy >= 3.2;
  }

  const hasLower = /[a-z]/.test(trimmed);
  const hasUpper = /[A-Z]/.test(trimmed);
  const hasDigit = /[0-9]/.test(trimmed);
  const classes = Number(hasLower) + Number(hasUpper) + Number(hasDigit);

  return classes >= 2 && entropy >= 4.1;
}

const PEM_PRIVATE_KEY_RE =
  /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:\\r|\\n|[\s\S])*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/g;

const DB_URI_WITH_CREDS_RE =
  /\b((?:postgres(?:ql)?|mongodb(?:\+srv)?|redis(?:s)?|mysql|mariadb|amqp(?:s)?):\/\/)([^\s"'<>@/\\]*:[^\s"'<>@/\\]+)@(?=[A-Za-z0-9.\-[\]])/gi;

const JWT_CANDIDATE_RE =
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}(?:\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)?\b/g;

const STRIPE_KEY_RE =
  /\b(?:(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{20,})\b/g;

const GITHUB_PAT_RE =
  /\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b/g;

const AWS_ACCESS_KEY_RE = /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g;

const SLACK_TOKEN_RE =
  /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/[A-Za-z0-9]{16,}|\b(?:xoxe\.xox[bp]-[0-9]-[A-Za-z0-9-]+|xox[baprs]-[0-9A-Za-z-]{10,})\b/g;

const PAN_CANDIDATE_RE = /(?<![A-Za-z0-9._-])(?:\d[ -]?){12,18}\d(?![A-Za-z0-9._-])/g;

/**
 * Scans arbitrary text for all high-precision secret patterns in priority order
 * and replaces matches with [REDACTED:<CATEGORY>].
 */
export function scrubText(input: string, tracker: ReceiptTracker): string {
  if (!input || isAlreadyRedacted(input)) {
    return input;
  }

  let out = input;

  // 1. PEM Private Keys (multiline or \n-escaped)
  out = out.replace(PEM_PRIVATE_KEY_RE, () => {
    tracker.record("pem_private_key");
    return redactionMarker("pem_private_key");
  });

  // 2. Database / Cache URIs with credentials
  out = out.replace(DB_URI_WITH_CREDS_RE, (full, schemePrefix: string, creds: string) => {
    if (creds.includes("[REDACTED:")) {
      return full;
    }
    const colonIdx = creds.indexOf(":");
    if (colonIdx === -1) {
      return full;
    }
    const passwordPart = creds.slice(colonIdx + 1);
    if (passwordPart.length === 0) {
      return full;
    }
    tracker.record("db_uri");
    return `${schemePrefix}${redactionMarker("db_uri")}@`;
  });

  // 3. JSON Web Tokens (verified JOSE header + JSON payload)
  out = out.replace(JWT_CANDIDATE_RE, (candidate) => {
    if (!isValidJwt(candidate)) {
      return candidate;
    }
    tracker.record("jwt");
    return redactionMarker("jwt");
  });

  // 4. Stripe Secret, Restricted, and Webhook Keys
  out = out.replace(STRIPE_KEY_RE, () => {
    tracker.record("stripe_key");
    return redactionMarker("stripe_key");
  });

  // 5. GitHub Personal Access Tokens (classic & fine-grained)
  out = out.replace(GITHUB_PAT_RE, () => {
    tracker.record("github_pat");
    return redactionMarker("github_pat");
  });

  // 6. AWS Access Key IDs
  out = out.replace(AWS_ACCESS_KEY_RE, () => {
    tracker.record("aws_key");
    return redactionMarker("aws_key");
  });

  // 7. Slack Tokens and Incoming Webhook URLs
  out = out.replace(SLACK_TOKEN_RE, () => {
    tracker.record("slack_token");
    return redactionMarker("slack_token");
  });

  // 8. Luhn-valid Payment Card Numbers (PANs)
  out = out.replace(PAN_CANDIDATE_RE, (candidate) => {
    if (!isValidPanCandidate(candidate)) {
      return candidate;
    }
    tracker.record("pan");
    return redactionMarker("pan");
  });

  return out;
}

export function safeDecodeURIComponent(raw: string): string {
  if (!raw.includes("%")) {
    return raw;
  }
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

/**
 * Redacts a known-sensitive value slot completely while preferring specific
 * secret classification (e.g. stripe_key, jwt, db_uri) when recognized.
 */
export function scrubSensitiveValue(
  rawValue: string,
  fallbackCategory: RedactionCategory,
  tracker: ReceiptTracker,
  keyHint?: string
): string {
  const trimmed = rawValue.trim();
  if (trimmed.length === 0 || isAlreadyRedacted(trimmed)) {
    return rawValue;
  }

  // AWS secret access key paired by key name
  if (keyHint && /^aws[-_]?secret[-_]?access[-_]?key$/i.test(keyHint.trim())) {
    tracker.record("aws_key");
    return redactionMarker("aws_key");
  }

  // If value is a database URI: scrub embedded credentials if present,
  // or leave credential-free URI intact when key is a URI/URL config var.
  const probeDbTracker = new ReceiptTracker();
  const dbScrubbed = rawValue.replace(
    DB_URI_WITH_CREDS_RE,
    (full, schemePrefix: string, creds: string) => {
      if (creds.includes("[REDACTED:")) {
        return full;
      }
      const colonIdx = creds.indexOf(":");
      if (colonIdx === -1 || creds.slice(colonIdx + 1).length === 0) {
        return full;
      }
      probeDbTracker.record("db_uri");
      return `${schemePrefix}${redactionMarker("db_uri")}@`;
    }
  );
  if (probeDbTracker.totalRedactions > 0) {
    tracker.record("db_uri", probeDbTracker.totalRedactions);
    // Also scrub any query params or extra tokens after host
    return scrubText(dbScrubbed, tracker);
  }

  // Check if value (raw or URL-decoded) contains a specific high-precision token
  const probeTracker = new ReceiptTracker();
  const decoded = safeDecodeURIComponent(trimmed);
  scrubText(decoded, probeTracker);
  const specific = probeTracker.firstCategory();
  if (specific !== undefined) {
    const counts = probeTracker.toCounts();
    for (const [cat, count] of Object.entries(counts)) {
      if (count !== undefined && count > 0) {
        tracker.record(cat as RedactionCategory, count);
      }
    }
    return redactionMarker(specific);
  }

  tracker.record(fallbackCategory);
  return redactionMarker(fallbackCategory);
}
