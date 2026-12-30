import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { runCli } from "../src/cli.js";
import type { RedactionReceipt } from "../src/types.js";
import {
  assertZeroEcho,
  makeChars,
  synthDbUri,
  synthGithubClassicPat,
  synthJwt,
  synthStripeLiveKey,
  synthValidPan
} from "./helpers.js";

function captureCli(argv: string[]): { code: number; stdout: string; stderr: string } {
  let stdout = "";
  let stderr = "";
  const code = runCli(argv, {
    stdout: (s) => {
      stdout += s;
    },
    stderr: (s) => {
      stderr += s;
    }
  });
  return { code, stdout, stderr };
}

describe("CLI end-to-end behavior, receipts, zero-echo guarantee, and exit codes", () => {
  let tmpDir: string;

  beforeEach(() => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "noretain-har-scrub-test-"));
  });

  afterEach(() => {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it("writes <name>.scrubbed.har by default and prints a zero-echo table receipt", () => {
    const stripe = synthStripeLiveKey(401);
    const jwt = synthJwt(402);
    const cookieVal = makeChars(24, 403);
    const pan = synthValidPan("453267891234567");

    const harPath = path.join(tmpDir, "session.har");
    const expectedOutPath = path.join(tmpDir, "session.scrubbed.har");

    fs.writeFileSync(
      harPath,
      JSON.stringify({
        log: {
          version: "1.2",
          entries: [
            {
              request: {
                method: "POST",
                url: `https://api.example.com/pay?api_key=${stripe}`,
                headers: [
                  { name: "Authorization", value: `Bearer ${jwt}` },
                  { name: "Cookie", value: `sid=${cookieVal}` }
                ],
                queryString: [{ name: "api_key", value: stripe }],
                cookies: [{ name: "sid", value: cookieVal }],
                postData: {
                  mimeType: "application/json",
                  text: JSON.stringify({ card: pan })
                }
              },
              response: {
                status: 200,
                headers: [],
                cookies: [],
                content: { mimeType: "application/json", text: '{"ok":true}' }
              }
            }
          ]
        }
      }),
      "utf8"
    );

    const { code, stdout, stderr } = captureCli([harPath]);

    expect(code).toBe(0);
    expect(stderr).toBe("");
    expect(fs.existsSync(expectedOutPath)).toBe(true);

    const scrubbedHar = fs.readFileSync(expectedOutPath, "utf8");
    const secrets = [stripe, jwt, cookieVal, pan];

    // Strict zero-echo across receipt stdout, stderr, AND output HAR
    assertZeroEcho(stdout, secrets);
    assertZeroEcho(stderr, secrets);
    assertZeroEcho(scrubbedHar, secrets);

    expect(stdout).toContain("noretain-har-scrub Redaction Receipt");
    expect(stdout).toContain("stripe_key");
    expect(stdout).toContain("jwt");
    expect(stdout).toContain("cookie");
    expect(stdout).toContain("pan");
    expect(stdout).toContain("Total Redactions");
  });

  it("supports --stdout and --json receipt on stderr without corrupting stdout", () => {
    const gh = synthGithubClassicPat(410);
    const db = synthDbUri("postgresql", 411);
    const envPath = path.join(tmpDir, ".env");

    fs.writeFileSync(
      envPath,
      `GITHUB_TOKEN=${gh}\nDATABASE_URL=${db.uri}\nPORT=4000\n`,
      "utf8"
    );

    const { code, stdout, stderr } = captureCli([envPath, "--stdout", "--json"]);

    expect(code).toBe(0);
    assertZeroEcho(stdout, [gh, db.password]);
    assertZeroEcho(stderr, [gh, db.password]);

    expect(stdout).toContain("GITHUB_TOKEN=[REDACTED:GITHUB_PAT]");
    expect(stdout).toContain("DATABASE_URL=postgresql://[REDACTED:DB_URI]@");
    expect(stdout).toContain("PORT=4000");

    const receipt = JSON.parse(stderr) as RedactionReceipt;
    expect(receipt.tool).toBe("noretain-har-scrub");
    expect(receipt.format).toBe("env");
    expect(receipt.output).toBe("stdout");
    expect(receipt.totalRedactions).toBe(2);
    expect(receipt.counts).toEqual({
      github_pat: 1,
      db_uri: 1
    });
  });

  it("writes .env.scrubbed for dotfiles and supports custom -o output and --quiet", () => {
    const secret = makeChars(24, 420);
    const dotEnvPath = path.join(tmpDir, ".env");
    fs.writeFileSync(dotEnvPath, `API_SECRET=${secret}\n`, "utf8");

    const res1 = captureCli([dotEnvPath, "--quiet"]);
    expect(res1.code).toBe(0);
    expect(res1.stdout).toBe("");
    const defaultDotEnvOut = path.join(tmpDir, ".env.scrubbed");
    expect(fs.existsSync(defaultDotEnvOut)).toBe(true);
    assertZeroEcho(fs.readFileSync(defaultDotEnvOut, "utf8"), [secret]);

    const customOut = path.join(tmpDir, "nested", "clean.env");
    const res2 = captureCli([dotEnvPath, "-o", customOut, "--json"]);
    expect(res2.code).toBe(0);
    expect(fs.existsSync(customOut)).toBe(true);
    const receipt = JSON.parse(res2.stdout) as RedactionReceipt;
    expect(receipt.output).toBe(customOut);
  });

  it("returns proper exit codes for --help, --version, usage errors, missing files, and invalid HARs", () => {
    const helpRes = captureCli(["--help"]);
    expect(helpRes.code).toBe(0);
    expect(helpRes.stdout).toContain("Usage:");

    const verRes = captureCli(["--version"]);
    expect(verRes.code).toBe(0);
    expect(verRes.stdout.trim()).toBe("1.0.0");

    // Missing input arg -> exit 2
    expect(captureCli([]).code).toBe(2);

    // Unknown flag -> exit 2
    expect(captureCli(["--unknown-flag"]).code).toBe(2);

    // Conflicting --stdout and --output -> exit 2
    expect(captureCli(["a.har", "--stdout", "-o", "b.har"]).code).toBe(2);

    // Invalid --format -> exit 2
    expect(captureCli(["a.har", "--format", "xml"]).code).toBe(2);

    // Missing file -> exit 1
    const missingRes = captureCli([path.join(tmpDir, "does-not-exist.har")]);
    expect(missingRes.code).toBe(1);
    expect(missingRes.stderr).toContain("Input file not found");

    // Directory instead of file -> exit 1
    expect(captureCli([tmpDir]).code).toBe(1);

    // Malformed HAR containing a secret -> exit 1 with zero secret echo in stderr
    const secretInCorruptHar = synthStripeLiveKey(499);
    const corruptHarPath = path.join(tmpDir, "corrupt.har");
    fs.writeFileSync(corruptHarPath, `{bad_json: "${secretInCorruptHar}"`, "utf8");
    const corruptRes = captureCli([corruptHarPath]);
    expect(corruptRes.code).toBe(1);
    assertZeroEcho(corruptRes.stderr, [secretInCorruptHar]);
    assertZeroEcho(corruptRes.stdout, [secretInCorruptHar]);
  });

  it("enforces zero runtime dependencies, zero README em-dashes, and executes built dist/cli.js cleanly", () => {
    const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
    const pkgJson = JSON.parse(
      fs.readFileSync(path.join(repoRoot, "package.json"), "utf8")
    ) as Record<string, unknown>;
    expect(pkgJson["dependencies"]).toBeUndefined();
    expect(pkgJson["license"]).toBe("MIT");

    const readme = fs.readFileSync(path.join(repoRoot, "README.md"), "utf8");
    expect(readme).not.toContain("\u2014");
    expect(readme).toContain("https://noretain.com/tools/");
    expect(readme).toContain("https://noretain.com");

    const builtCli = path.join(repoRoot, "dist", "cli.js");
    if (fs.existsSync(builtCli)) {
      const tok = synthStripeLiveKey(555);
      const envFile = path.join(tmpDir, "prod.env");
      fs.writeFileSync(envFile, `STRIPE_KEY=${tok}\n`, "utf8");

      const out = execFileSync(process.execPath, [builtCli, envFile, "--json"], {
        encoding: "utf8"
      });
      assertZeroEcho(out, [tok]);
      const scrubbedOutPath = path.join(tmpDir, "prod.scrubbed.env");
      expect(fs.existsSync(scrubbedOutPath)).toBe(true);
      assertZeroEcho(fs.readFileSync(scrubbedOutPath, "utf8"), [tok]);
    }
  });
});
