import { describe, expect, it } from "vitest";
import { scrubEnv } from "../src/index.js";
import {
  assertZeroEcho,
  makeChars,
  synthAwsAccessKeyId,
  synthAwsSecretKey,
  synthDbUri,
  synthGithubClassicPat,
  synthHighEntropyMixed,
  synthJwt,
  synthPemPrivateKey,
  synthSlackBotToken,
  synthStripeLiveKey,
  synthValidPan
} from "./helpers.js";

describe(".env scrubber", () => {
  it("scrubs secrets, multiline PEMs, DB URIs, URL tokens, high-entropy values, and commented-out secrets while preserving safe config", () => {
    const stripe = synthStripeLiveKey(301);
    const gh = synthGithubClassicPat(302);
    const awsId = synthAwsAccessKeyId(303);
    const awsSecret = synthAwsSecretKey(304);
    const slack = synthSlackBotToken(305);
    const jwt = synthJwt(306);
    const pem = synthPemPrivateKey(307, "RSA");
    const pg = synthDbUri("postgresql", 308);
    const mongo = synthDbUri("mongodb+srv", 309);
    const redis = synthDbUri("redis", 310);
    const pan = synthValidPan("411122223333444");
    const appSecret = `sec_${makeChars(16, 311)}`;
    const webhookQueryTok = makeChars(22, 312);
    const highEntropy = synthHighEntropyMixed(313);
    const commentedOldSecret = makeChars(20, 314);

    const envInput = [
      "# Application Settings",
      "NODE_ENV=production",
      "PORT=3000",
      "LOG_LEVEL=info",
      "APP_URL=https://app.example.com",
      "LOCAL_REDIS_URL=redis://127.0.0.1:6379",
      "PUBLIC_KEY=ssh-ed25519-public-identifier",
      "",
      "# Credentials and Secrets",
      `APP_SECRET=${appSecret} # inline comment stays`,
      `export STRIPE_SECRET_KEY="${stripe}"`,
      `GITHUB_TOKEN='${gh}'`,
      `AWS_ACCESS_KEY_ID=${awsId}`,
      `AWS_SECRET_ACCESS_KEY=${awsSecret}`,
      `SLACK_BOT_TOKEN=${slack}`,
      `SERVICE_JWT=${jwt}`,
      `DATABASE_URL="${pg.uri}"`,
      `MONGODB_URI=${mongo.uri}`,
      `REDIS_URL=${redis.uri}`,
      `WEBHOOK_URL=https://hooks.example.com/ingest?token=${webhookQueryTok}&env=prod`,
      `TEST_CARD_NUMBER="${pan}"`,
      `UNLABELED_BLOB=${highEntropy}`,
      `PRIVATE_KEY="${pem}"`,
      `# OLD_API_SECRET=${commentedOldSecret}`
    ].join("\r\n");

    const result = scrubEnv(envInput);

    expect(result.format).toBe("env");
    // Preserves CRLF line endings
    expect(result.content).toContain("\r\n");

    assertZeroEcho(result.content, [
      stripe,
      gh,
      awsId,
      awsSecret,
      slack,
      jwt,
      pg.password,
      mongo.password,
      redis.password,
      pan,
      appSecret,
      webhookQueryTok,
      highEntropy,
      commentedOldSecret
    ]);
    expect(result.content).not.toContain("PRIVATE KEY-----");

    // Non-secret config remains intact
    expect(result.content).toContain("NODE_ENV=production");
    expect(result.content).toContain("PORT=3000");
    expect(result.content).toContain("APP_URL=https://app.example.com");
    expect(result.content).toContain("LOCAL_REDIS_URL=redis://127.0.0.1:6379");
    expect(result.content).toContain("PUBLIC_KEY=ssh-ed25519-public-identifier");
    expect(result.content).toContain("# inline comment stays");

    // Specific markers & structure preserved
    expect(result.content).toContain('export STRIPE_SECRET_KEY="[REDACTED:STRIPE_KEY]"');
    expect(result.content).toContain("GITHUB_TOKEN='[REDACTED:GITHUB_PAT]'");
    expect(result.content).toContain("AWS_ACCESS_KEY_ID=[REDACTED:AWS_KEY]");
    expect(result.content).toContain("AWS_SECRET_ACCESS_KEY=[REDACTED:AWS_KEY]");
    expect(result.content).toContain(
      'DATABASE_URL="postgresql://[REDACTED:DB_URI]@db.internal.example.net:5432/core"'
    );
    expect(result.content).toContain(
      "WEBHOOK_URL=https://hooks.example.com/ingest?token=[REDACTED:QUERY_PARAM]&env=prod"
    );
    expect(result.content).toContain('PRIVATE_KEY="[REDACTED:PEM_PRIVATE_KEY]"');
    expect(result.content).toContain("# OLD_API_SECRET=[REDACTED:ENV_SECRET]");

    // Idempotency
    const second = scrubEnv(result.content);
    expect(second.totalRedactions).toBe(0);
    expect(second.content).toBe(result.content);
  });
});
