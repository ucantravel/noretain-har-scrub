import { expect } from "vitest";

const ALPHANUM = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const UPPER_ALPHANUM = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
const HEX = "0123456789abcdef";

/**
 * Deterministic runtime generator so zero static secret literals exist in source or git history.
 */
export function makeChars(length: number, seed: number, alphabet = ALPHANUM): string {
  let state = (seed >>> 0) || 1;
  let out = "";
  for (let i = 0; i < length; i += 1) {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    const idx = state % alphabet.length;
    out += alphabet[idx] ?? "a";
  }
  return out;
}

export function synthStripeLiveKey(seed = 11): string {
  return ["sk", "live", makeChars(26, seed)].join("_");
}

export function synthStripeWebhookSecret(seed = 12): string {
  return ["wh", "sec_", makeChars(28, seed)].join("");
}

export function synthGithubClassicPat(seed = 21): string {
  return ["gh", "p_", makeChars(38, seed)].join("");
}

export function synthGithubFineGrainedPat(seed = 22): string {
  return ["github", "pat", makeChars(22, seed), makeChars(36, seed + 1)].join("_");
}

export function synthAwsAccessKeyId(seed = 31): string {
  return ["AK", "IA", makeChars(16, seed, UPPER_ALPHANUM)].join("");
}

export function synthAwsSecretKey(seed = 32): string {
  return makeChars(40, seed, `${ALPHANUM}/+`);
}

export function synthSlackBotToken(seed = 41): string {
  return ["xo", "xb", "-482910394812-738291039481-", makeChars(24, seed)].join("");
}

export function synthSlackWebhookUrl(seed = 42): string {
  const t = `T${makeChars(8, seed, UPPER_ALPHANUM)}`;
  const b = `B${makeChars(8, seed + 1, UPPER_ALPHANUM)}`;
  const s = makeChars(24, seed + 2);
  return ["https://hooks", "slack.com/services", t, b, s].join("/").replace("hooks/", "hooks.");
}

export function synthJwt(seed = 51): string {
  const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT", kid: `k${seed}` })).toString(
    "base64url"
  );
  const payload = Buffer.from(
    JSON.stringify({
      sub: `usr_${makeChars(10, seed)}`,
      scope: "admin:write",
      iat: 1767000000
    })
  ).toString("base64url");
  const sig = makeChars(32, seed + 7, `${ALPHANUM}_-`);
  return `${header}.${payload}.${sig}`;
}

export function synthPemPrivateKey(seed = 61, kind = "RSA"): string {
  const begin = ["-----BE", "GIN ", kind ? `${kind} ` : "", "PRI", "VATE KEY-----"].join("");
  const body1 = Buffer.from(makeChars(48, seed)).toString("base64");
  const body2 = Buffer.from(makeChars(48, seed + 1)).toString("base64");
  const end = ["-----E", "ND ", kind ? `${kind} ` : "", "PRI", "VATE KEY-----"].join("");
  return [begin, body1, body2, end].join("\n");
}

export function synthDbUri(
  scheme: "postgresql" | "mongodb+srv" | "redis",
  seed = 71
): { uri: string; password: string } {
  const password = makeChars(18, seed);
  const user = scheme === "redis" ? "" : "app_admin";
  const host =
    scheme === "mongodb+srv"
      ? "cluster0.internal.example.net/prod"
      : scheme === "redis"
        ? "cache.internal.example.net:6379/0"
        : "db.internal.example.net:5432/core";
  return {
    uri: `${scheme}://${user}:${password}@${host}`,
    password
  };
}

export function computeLuhnCheckDigit(stemDigits: string): string {
  let sum = 0;
  let shouldDouble = true;
  for (let i = stemDigits.length - 1; i >= 0; i -= 1) {
    let d = stemDigits.charCodeAt(i) - 48;
    if (shouldDouble) {
      d *= 2;
      if (d > 9) {
        d -= 9;
      }
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  const check = (10 - (sum % 10)) % 10;
  return String(check);
}

export function synthValidPan(stemWithoutCheck = "453275627182938"): string {
  return `${stemWithoutCheck}${computeLuhnCheckDigit(stemWithoutCheck)}`;
}

export function synthInvalidPan(stemWithoutCheck = "453275627182938"): string {
  const validCheck = Number(computeLuhnCheckDigit(stemWithoutCheck));
  const wrongCheck = (validCheck + 1) % 10;
  return `${stemWithoutCheck}${wrongCheck}`;
}

export function synthHighEntropyHex(seed = 81): string {
  return makeChars(40, seed, HEX);
}

export function synthHighEntropyMixed(seed = 82): string {
  return `aZ9${makeChars(37, seed)}`;
}

export function assertZeroEcho(output: string, rawSecrets: string[]): void {
  for (const secret of rawSecrets) {
    expect(secret.length).toBeGreaterThanOrEqual(6);
    expect(output).not.toContain(secret);
    // Also ensure core tail segments never appear partially echoed
    if (secret.length >= 16 && !secret.includes("\n")) {
      const tail = secret.slice(-10);
      expect(output).not.toContain(tail);
    }
  }
}
