import {
  isAlreadyRedacted,
  isHighEntropySecretValue,
  redactionMarker,
  scrubSensitiveValue,
  scrubText
} from "./detectors.js";
import { scrubUrl } from "./har.js";
import { ReceiptTracker } from "./receipt.js";
import type { ScrubResult } from "./types.js";

const NON_SECRET_KEY_SUFFIX_RE =
  /(?:^|[-_])(?:PUBLIC|PRIMARY|FOREIGN|SORT|PARTITION|CACHE|ROUTING)[-_]KEY$/i;

const SENSITIVE_ENV_KEY_RE =
  /(?:^|[-_])(?:SECRETS?|TOKENS?|PASSWORDS?|PASSWD|PWD|PASS|API[-_]?KEY|APIKEY|PRIVATE[-_]?KEY|ACCESS[-_]?KEY|SECRET[-_]?KEY|CLIENT[-_]?KEY|SIGNING[-_]?KEY|ENCRYPTION[-_]?KEY|MASTER[-_]?KEY|LICENSE[-_]?KEY|WEBHOOK[-_]?KEY|AUTH[-_]?KEY|AUTH[-_]?TOKEN|CREDENTIALS?|COOKIES?|SESSION[-_]?SECRET|SALT|PEPPER|CONNECTION[-_]?STRING|CONN[-_]?STR|SSN|CVV|CVC)(?:$|[-_0-9])/i;

const GENERIC_KEY_NAME_RE = /(?:^KEY$|[-_]KEY$)/i;

const URI_CONFIG_KEY_RE = /(?:^|[-_])(?:URL|URI|DSN|ENDPOINT)$/i;

export function isSensitiveEnvKey(keyName: string): boolean {
  const key = keyName.trim();
  if (!key) {
    return false;
  }
  if (NON_SECRET_KEY_SUFFIX_RE.test(key) || /^PUBLIC_KEY$/i.test(key)) {
    return false;
  }
  if (SENSITIVE_ENV_KEY_RE.test(key)) {
    return true;
  }
  if (GENERIC_KEY_NAME_RE.test(key)) {
    return true;
  }
  return false;
}

function findClosingQuoteIndex(text: string, quoteChar: string): number {
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === "\\" && quoteChar !== "'") {
      i += 1;
      continue;
    }
    if (ch === quoteChar) {
      return i;
    }
  }
  return -1;
}

function splitUnquotedValueAndComment(rawRest: string): { value: string; trailing: string } {
  // In dotenv, inline comments on unquoted values begin with whitespace followed by #
  const match = /^([\s\S]*?)(\s+#[\s\S]*)$/.exec(rawRest);
  if (!match || match[1] === undefined || match[2] === undefined) {
    return { value: rawRest.trim(), trailing: "" };
  }
  return {
    value: match[1].trim(),
    trailing: match[2]
  };
}

function scrubEnvScalarValue(
  keyName: string,
  innerValue: string,
  tracker: ReceiptTracker
): string {
  const trimmed = innerValue.trim();
  if (trimmed.length === 0 || isAlreadyRedacted(trimmed)) {
    return innerValue;
  }

  // If key is sensitive, wipe whole value while classifying specific token types
  if (isSensitiveEnvKey(keyName)) {
    return scrubSensitiveValue(innerValue, "env_secret", tracker, keyName);
  }

  // If key is a URL/URI/DSN variable (e.g. DATABASE_URL, REDIS_URL, WEBHOOK_URL):
  // scrub embedded user:pass@ credentials or query tokens, keep credential-free host URLs intact
  if (URI_CONFIG_KEY_RE.test(keyName)) {
    const before = tracker.totalRedactions;
    const scrubbed = /^(?:https?|wss?):\/\//i.test(trimmed)
      ? scrubUrl(innerValue, tracker)
      : scrubText(innerValue, tracker);
    if (tracker.totalRedactions > before) {
      return scrubbed;
    }
    // If not a valid URI scheme (e.g. an opaque token placed in *_URL), check entropy
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) && isHighEntropySecretValue(trimmed)) {
      tracker.record("high_entropy_secret");
      return redactionMarker("high_entropy_secret");
    }
    return innerValue;
  }

  // For any other variable: scan HTTP(S)/WS(S) URLs or known high-precision tokens first, then high-entropy blobs
  const before = tracker.totalRedactions;
  const textScrubbed = /^(?:https?|wss?):\/\//i.test(trimmed)
    ? scrubUrl(innerValue, tracker)
    : scrubText(innerValue, tracker);
  if (tracker.totalRedactions > before) {
    return textScrubbed;
  }

  if (isHighEntropySecretValue(trimmed)) {
    tracker.record("high_entropy_secret");
    return redactionMarker("high_entropy_secret");
  }

  return innerValue;
}

function scrubCommentLine(line: string, tracker: ReceiptTracker): string {
  // Handle commented-out assignments such as `# OLD_API_KEY=secret123`
  const commentedAssign = /^(\s*#\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_.-]*)(\s*=\s*)([\s\S]*)$/.exec(
    line
  );
  if (
    commentedAssign &&
    commentedAssign[1] !== undefined &&
    commentedAssign[2] !== undefined &&
    commentedAssign[3] !== undefined &&
    commentedAssign[4] !== undefined
  ) {
    const prefix = commentedAssign[1];
    const key = commentedAssign[2];
    const eq = commentedAssign[3];
    const rawVal = commentedAssign[4].trim();
    if (rawVal.length > 0) {
      const quote =
        (rawVal.startsWith('"') && rawVal.endsWith('"')) ||
        (rawVal.startsWith("'") && rawVal.endsWith("'")) ||
        (rawVal.startsWith("`") && rawVal.endsWith("`"))
          ? rawVal[0]
          : undefined;
      if (quote && rawVal.length >= 2) {
        const inner = rawVal.slice(1, -1);
        return `${prefix}${key}${eq}${quote}${scrubEnvScalarValue(key, inner, tracker)}${quote}`;
      }
      return `${prefix}${key}${eq}${scrubEnvScalarValue(key, rawVal, tracker)}`;
    }
  }
  return scrubText(line, tracker);
}

const ENV_ASSIGNMENT_RE = /^(\s*(?:export\s+)?)([A-Za-z_][A-Za-z0-9_.-]*)(\s*=\s*)([\s\S]*)$/;

export function scrubEnv(rawContent: string): ScrubResult {
  const strippedBom = rawContent.charCodeAt(0) === 0xfeff ? rawContent.slice(1) : rawContent;
  const lineEnding = strippedBom.includes("\r\n") ? "\r\n" : "\n";
  const lines = strippedBom.split(/\r?\n/);
  const tracker = new ReceiptTracker();
  const outLines: string[] = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i] ?? "";
    const trimmed = line.trim();

    if (trimmed.length === 0) {
      outLines.push(line);
      continue;
    }

    if (trimmed.startsWith("#")) {
      outLines.push(scrubCommentLine(line, tracker));
      continue;
    }

    const assignMatch = ENV_ASSIGNMENT_RE.exec(line);
    if (
      !assignMatch ||
      assignMatch[1] === undefined ||
      assignMatch[2] === undefined ||
      assignMatch[3] === undefined ||
      assignMatch[4] === undefined
    ) {
      outLines.push(scrubText(line, tracker));
      continue;
    }

    const prefix = assignMatch[1];
    const key = assignMatch[2];
    const eq = assignMatch[3];
    const rest = assignMatch[4];
    const firstChar = rest[0];

    if (firstChar === '"' || firstChar === "'" || firstChar === "`") {
      const afterOpen = rest.slice(1);
      const closeIdx = findClosingQuoteIndex(afterOpen, firstChar);
      if (closeIdx !== -1) {
        const innerVal = afterOpen.slice(0, closeIdx);
        const trailing = afterOpen.slice(closeIdx + 1);
        const scrubbedVal = scrubEnvScalarValue(key, innerVal, tracker);
        const scrubbedTrailing = trailing.trim() ? scrubText(trailing, tracker) : trailing;
        outLines.push(`${prefix}${key}${eq}${firstChar}${scrubbedVal}${firstChar}${scrubbedTrailing}`);
        continue;
      }

      // Multiline quoted value (e.g. multiline PEM private key in .env)
      const collected: string[] = [afterOpen];
      let trailingAfterClose = "";
      let closed = false;
      while (i + 1 < lines.length) {
        i += 1;
        const nextLine = lines[i] ?? "";
        const nextCloseIdx = findClosingQuoteIndex(nextLine, firstChar);
        if (nextCloseIdx !== -1) {
          collected.push(nextLine.slice(0, nextCloseIdx));
          trailingAfterClose = nextLine.slice(nextCloseIdx + 1);
          closed = true;
          break;
        }
        collected.push(nextLine);
      }

      const fullInner = collected.join(lineEnding);
      const scrubbedInner = scrubEnvScalarValue(key, fullInner, tracker);
      const closingQuote = closed ? firstChar : "";
      const scrubbedTrailing = trailingAfterClose.trim()
        ? scrubText(trailingAfterClose, tracker)
        : trailingAfterClose;
      outLines.push(
        `${prefix}${key}${eq}${firstChar}${scrubbedInner}${closingQuote}${scrubbedTrailing}`
      );
      continue;
    }

    const { value, trailing } = splitUnquotedValueAndComment(rest);
    const scrubbedVal = scrubEnvScalarValue(key, value, tracker);
    const scrubbedTrailing = trailing.trim() ? scrubText(trailing, tracker) : trailing;
    outLines.push(`${prefix}${key}${eq}${scrubbedVal}${scrubbedTrailing}`);
  }

  return {
    content: outLines.join(lineEnding),
    format: "env",
    totalRedactions: tracker.totalRedactions,
    counts: tracker.toCounts()
  };
}
