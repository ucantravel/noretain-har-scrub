import { describe, expect, it } from "vitest";
import { InvalidHarError, scrubHar } from "../src/index.js";
import {
  assertZeroEcho,
  makeChars,
  synthAwsAccessKeyId,
  synthDbUri,
  synthGithubClassicPat,
  synthJwt,
  synthPemPrivateKey,
  synthSlackBotToken,
  synthStripeLiveKey,
  synthValidPan
} from "./helpers.js";

describe("HAR scrubber", () => {
  it("scrubs headers, Cookie/Set-Cookie, cookies[], URLs, queryString[], POST bodies, base64 responses, and WebSockets", () => {
    const jwt = synthJwt(201);
    const apiKey = makeChars(28, 202);
    const authToken = makeChars(26, 203);
    const sessionCookie = makeChars(32, 204);
    const setCookieVal = makeChars(30, 205);
    const queryToken = makeChars(24, 206);
    const querySig = makeChars(24, 207);
    const password = `Pw!${makeChars(16, 208)}`;
    const stripeKey = synthStripeLiveKey(209);
    const pan = synthValidPan("542523343010990");
    const ghPat = synthGithubClassicPat(210);
    const awsKey = synthAwsAccessKeyId(211);
    const slackTok = synthSlackBotToken(212);
    const db = synthDbUri("postgresql", 213);
    const pem = synthPemPrivateKey(214, "RSA");
    const base64RefreshToken = makeChars(34, 215);

    const base64JsonPayload = Buffer.from(
      JSON.stringify({
        ok: true,
        refresh_token: base64RefreshToken,
        billingKey: stripeKey,
        dbConn: db.uri
      }),
      "utf8"
    ).toString("base64");

    // 1x1 PNG header bytes to verify binary base64 payloads are left untouched
    const binaryPngBase64 = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).toString(
      "base64"
    );

    const harObject = {
      log: {
        version: "1.2",
        creator: { name: "Chrome DevTools", version: "132.0" },
        entries: [
          {
            startedDateTime: "2026-12-29T12:00:00.000Z",
            time: 42,
            request: {
              method: "POST",
              url: `https://api.example.com/v1/checkout?token=${queryToken}&page=1&sig=${querySig}`,
              httpVersion: "HTTP/2.0",
              headers: [
                { name: "Authorization", value: `Bearer ${jwt}` },
                { name: "X-Api-Key", value: apiKey },
                { name: "X-Auth-Token", value: authToken },
                { name: "Cookie", value: `sid=${sessionCookie}; theme=dark` },
                { name: "Referer", value: `https://app.example.com/pay?access_token=${queryToken}` },
                { name: "X-Debug-Trace", value: `gh=${ghPat}` },
                { name: "Content-Type", value: "application/json" }
              ],
              queryString: [
                { name: "token", value: queryToken },
                { name: "page", value: "1" },
                { name: "sig", value: querySig }
              ],
              cookies: [
                { name: "sid", value: sessionCookie },
                { name: "theme", value: "dark" }
              ],
              postData: {
                mimeType: "application/json",
                text: JSON.stringify({
                  email: "buyer@example.com",
                  password,
                  card: pan,
                  cvv: 842,
                  nested: JSON.stringify({ client_secret: authToken, aws: awsKey })
                })
              }
            },
            response: {
              status: 200,
              statusText: "OK",
              httpVersion: "HTTP/2.0",
              redirectURL: `https://app.example.com/done?api_key=${apiKey}`,
              headers: [
                {
                  name: "Set-Cookie",
                  value: `session_id=${setCookieVal}; Path=/; HttpOnly; Secure; SameSite=Lax`
                },
                { name: "Content-Type", value: "application/json" }
              ],
              cookies: [{ name: "session_id", value: setCookieVal, httpOnly: true }],
              content: {
                size: 256,
                mimeType: "application/json",
                encoding: "base64",
                text: base64JsonPayload
              }
            },
            _webSocketMessages: [
              {
                type: "send",
                data: JSON.stringify({ event: "auth", slack: slackTok, key: pem })
              }
            ]
          },
          {
            startedDateTime: "2026-12-29T12:00:01.000Z",
            time: 15,
            request: {
              method: "POST",
              url: "https://api.example.com/oauth/token",
              headers: [{ name: "Content-Type", value: "application/x-www-form-urlencoded" }],
              queryString: [],
              cookies: [],
              postData: {
                mimeType: "application/x-www-form-urlencoded",
                params: [
                  { name: "grant_type", value: "password" },
                  { name: "password", value: password }
                ],
                text: `grant_type=password&password=${encodeURIComponent(password)}`
              }
            },
            response: {
              status: 200,
              statusText: "OK",
              headers: [],
              cookies: [],
              content: {
                size: 8,
                mimeType: "image/png",
                encoding: "base64",
                text: binaryPngBase64
              }
            }
          }
        ]
      }
    };

    const result = scrubHar(JSON.stringify(harObject, null, 2));

    expect(result.format).toBe("har");
    expect(result.entriesScanned).toBe(2);
    expect(result.totalRedactions).toBeGreaterThan(15);

    assertZeroEcho(result.content, [
      jwt,
      apiKey,
      authToken,
      sessionCookie,
      setCookieVal,
      queryToken,
      querySig,
      password,
      stripeKey,
      pan,
      ghPat,
      awsKey,
      slackTok,
      db.password,
      base64RefreshToken
    ]);
    expect(result.content).not.toContain("PRIVATE KEY-----");

    // Also decode the base64 response content in entry 0 and assert zero secrets remain inside
    const parsedOut = JSON.parse(result.content) as typeof harObject;
    const entry0 = parsedOut.log.entries[0]!;
    expect(entry0.request.url).toBe(
      "https://api.example.com/v1/checkout?token=[REDACTED:QUERY_PARAM]&page=1&sig=[REDACTED:QUERY_PARAM]"
    );
    expect(entry0.request.headers[0]?.value).toBe("Bearer [REDACTED:JWT]");
    expect(entry0.response.headers[0]?.value).toBe(
      "session_id=[REDACTED:COOKIE]; Path=/; HttpOnly; Secure; SameSite=Lax"
    );

    const decodedBase64Resp = Buffer.from(entry0.response.content.text, "base64").toString("utf8");
    assertZeroEcho(decodedBase64Resp, [base64RefreshToken, stripeKey, db.password]);
    expect(decodedBase64Resp).toContain("[REDACTED:BODY_SECRET]");
    expect(decodedBase64Resp).toContain("[REDACTED:STRIPE_KEY]");
    expect(decodedBase64Resp).toContain("postgresql://[REDACTED:DB_URI]@");

    // Binary image payload in entry 1 is preserved byte-for-byte
    const entry1 = parsedOut.log.entries[1]!;
    expect(entry1.response.content.text).toBe(binaryPngBase64);
    expect(entry1.request.postData.text).toBe("grant_type=password&password=[REDACTED:BODY_SECRET]");

    // Idempotency check on already-scrubbed HAR
    const rescrub = scrubHar(result.content);
    expect(rescrub.totalRedactions).toBe(0);
  });

  it("sanitizes JSON SyntaxError messages so malformed inputs never echo raw secrets", () => {
    const leakedToken = synthStripeLiveKey(299);
    expect(() => scrubHar(`not-json-${leakedToken}`)).toThrow(InvalidHarError);
    try {
      scrubHar(`not-json-${leakedToken}`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      expect(msg).not.toContain(leakedToken);
    }
  });

  it("rejects valid JSON that is missing log.entries", () => {
    expect(() => scrubHar(JSON.stringify({ hello: "world" }))).toThrow(InvalidHarError);
  });
});
