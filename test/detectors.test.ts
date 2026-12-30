import { describe, expect, it } from "vitest";
import { ReceiptTracker, scrubText } from "../src/index.js";
import {
  assertZeroEcho,
  synthAwsAccessKeyId,
  synthDbUri,
  synthGithubClassicPat,
  synthGithubFineGrainedPat,
  synthInvalidPan,
  synthJwt,
  synthPemPrivateKey,
  synthSlackBotToken,
  synthSlackWebhookUrl,
  synthStripeLiveKey,
  synthStripeWebhookSecret,
  synthValidPan
} from "./helpers.js";

describe("high-precision secret detectors", () => {
  it("detects and redacts all supported token families without leaking values", () => {
    const stripe = synthStripeLiveKey(101);
    const stripeWh = synthStripeWebhookSecret(102);
    const ghClassic = synthGithubClassicPat(103);
    const ghFine = synthGithubFineGrainedPat(104);
    const awsId = synthAwsAccessKeyId(105);
    const slackBot = synthSlackBotToken(106);
    const slackHook = synthSlackWebhookUrl(107);
    const jwt = synthJwt(108);
    const pem = synthPemPrivateKey(109, "EC");
    const pg = synthDbUri("postgresql", 110);
    const mongo = synthDbUri("mongodb+srv", 111);
    const redis = synthDbUri("redis", 112);
    const visaSpaced = synthValidPan("453289102938475").replace(/(\d{4})(?=\d)/g, "$1 ");
    const amexHyphen = (() => {
      const raw = synthValidPan("37828224631000");
      return `${raw.slice(0, 4)}-${raw.slice(4, 10)}-${raw.slice(10)}`;
    })();

    const payload = [
      `stripe=${stripe}`,
      `webhook=${stripeWh}`,
      `gh1=${ghClassic}`,
      `gh2=${ghFine}`,
      `aws=${awsId}`,
      `slack1=${slackBot}`,
      `slack2=${slackHook}`,
      `jwt=${jwt}`,
      `pem=${pem}`,
      `pg=${pg.uri}`,
      `mongo=${mongo.uri}`,
      `redis=${redis.uri}`,
      `visa=${visaSpaced}`,
      `amex=${amexHyphen}`
    ].join("\n");

    const tracker = new ReceiptTracker();
    const scrubbed = scrubText(payload, tracker);

    assertZeroEcho(scrubbed, [
      stripe,
      stripeWh,
      ghClassic,
      ghFine,
      awsId,
      slackBot,
      slackHook,
      jwt,
      pg.password,
      mongo.password,
      redis.password,
      visaSpaced,
      amexHyphen
    ]);

    expect(scrubbed).not.toContain("PRIVATE KEY-----");
    expect(scrubbed).toContain("postgresql://[REDACTED:DB_URI]@db.internal.example.net:5432/core");
    expect(scrubbed).toContain(
      "mongodb+srv://[REDACTED:DB_URI]@cluster0.internal.example.net/prod"
    );
    expect(scrubbed).toContain("redis://[REDACTED:DB_URI]@cache.internal.example.net:6379/0");

    expect(tracker.toCounts()).toEqual({
      stripe_key: 2,
      github_pat: 2,
      aws_key: 1,
      slack_token: 2,
      jwt: 1,
      pem_private_key: 1,
      db_uri: 3,
      pan: 2
    });

    // Idempotency check: second pass produces 0 redactions
    const secondTracker = new ReceiptTracker();
    const secondPass = scrubText(scrubbed, secondTracker);
    expect(secondPass).toBe(scrubbed);
    expect(secondTracker.totalRedactions).toBe(0);
  });

  it("avoids false positives on timestamps, invalid Luhn numbers, UUIDs, non-JWTs, and credential-free URIs", () => {
    const invalidCard = synthInvalidPan("453289102938475");
    const nonJwtBase64 = "eyJub3Rhald0SGVhZGVyIjoxMjN9.eyJmb28iOiJiYXIifQ.c2lnbmF0dXJlMTIz";
    const mixedSeparatorsCard = (() => {
      const raw = synthValidPan("453289102938475");
      return `${raw.slice(0, 4)}-${raw.slice(4, 8)} ${raw.slice(8, 12)}-${raw.slice(12)}`;
    })();

    const benign = [
      "timestamp_ms=1767019283741",
      `invalid_luhn=${invalidCard}`,
      `mixed_sep=${mixedSeparatorsCard}`,
      "uuid=550e8400-e29b-41d4-a716-446655440000",
      `non_jwt=${nonJwtBase64}`,
      "local_pg=postgresql://localhost:5432/analytics",
      "local_redis=redis://127.0.0.1:6379/0",
      "all_fours=4444444444444444"
    ].join("\n");

    const tracker = new ReceiptTracker();
    const scrubbed = scrubText(benign, tracker);

    expect(tracker.totalRedactions).toBe(0);
    expect(scrubbed).toBe(benign);
  });
});
