import path from "node:path";
import { scrubEnv } from "./env.js";
import { InvalidHarError, scrubHar } from "./har.js";
import type { InputFormat, ScrubOptions, ScrubResult } from "./types.js";

export {
  isAlreadyRedacted,
  isHighEntropySecretValue,
  isValidJwt,
  isValidPanCandidate,
  passesLuhn,
  redactionMarker,
  scrubText,
  shannonEntropy
} from "./detectors.js";
export { isSensitiveEnvKey, scrubEnv } from "./env.js";
export { InvalidHarError, scrubBodyText, scrubHar, scrubUrl } from "./har.js";
export {
  buildReceipt,
  formatReceiptJson,
  formatReceiptTable,
  ReceiptTracker
} from "./receipt.js";
export {
  REDACTION_CATEGORIES,
  type InputFormat,
  type RedactionCategory,
  type RedactionReceipt,
  type ScrubOptions,
  type ScrubResult
} from "./types.js";

export function detectInputFormat(
  filePath: string | undefined,
  content: string,
  explicitFormat?: InputFormat
): InputFormat {
  if (explicitFormat === "har" || explicitFormat === "env") {
    return explicitFormat;
  }

  if (filePath) {
    const base = path.basename(filePath).toLowerCase();
    const ext = path.extname(filePath).toLowerCase();
    if (ext === ".har" || ext === ".json") {
      return "har";
    }
    if (ext === ".env" || base === ".env" || base.startsWith(".env.") || base.endsWith(".env")) {
      return "env";
    }
  }

  const stripped = (content.charCodeAt(0) === 0xfeff ? content.slice(1) : content).trimStart();
  if (stripped.startsWith("{")) {
    return "har";
  }
  return "env";
}

export function computeDefaultOutputPath(inputPath: string, format: InputFormat): string {
  const dir = path.dirname(inputPath);
  const base = path.basename(inputPath);

  if (base.toLowerCase() === ".env") {
    return path.join(dir, ".env.scrubbed");
  }
  if (base.toLowerCase().startsWith(".env.")) {
    return path.join(dir, `${base}.scrubbed`);
  }

  const ext = path.extname(base);
  if (ext.length > 0) {
    const stem = base.slice(0, -ext.length);
    return path.join(dir, `${stem}.scrubbed${ext}`);
  }

  return path.join(dir, `${base}.scrubbed.${format}`);
}

export function scrubContent(
  content: string,
  filePath?: string,
  options?: ScrubOptions
): ScrubResult {
  const format = detectInputFormat(filePath, content, options?.format);
  if (format === "har") {
    return scrubHar(content);
  }
  return scrubEnv(content);
}
