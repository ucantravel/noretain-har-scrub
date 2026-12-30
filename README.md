# noretain-har-scrub

Local, zero-dependency CLI to scrub session cookies, auth headers, tokens, API keys, database URIs, private keys, and payment card numbers from `.har` and `.env` files before attaching them to Zendesk, Jira, or GitHub support tickets.

Runs 100% locally in memory on Node.js 20+ standard library modules with zero runtime dependencies and zero network calls.

## 10-Second Quickstart

Scrub a browser HAR capture (writes `session.scrubbed.har` and prints a zero-echo redaction receipt):

```bash
npx noretain-har-scrub session.har
```

Scrub a `.env` file (writes `.env.scrubbed` or `production.scrubbed.env`):

```bash
npx noretain-har-scrub .env
npx noretain-har-scrub production.env
```

Stream scrubbed output to `stdout` (receipt is written to `stderr` so pipelines stay valid JSON/dotenv):

```bash
npx noretain-har-scrub session.har --stdout > clean.har
```

Emit a machine-readable JSON receipt for CI or pre-upload scripts:

```bash
npx noretain-har-scrub session.har --json
```

## Example Redaction Receipt

`noretain-har-scrub` never prints raw or partially masked secret values to your terminal logs. It only reports category counts:

```text
noretain-har-scrub Redaction Receipt
Input:   session.har (HAR)
Output:  session.scrubbed.har
Entries: 48

Secret Type                       Category ID  Count
--------------------------------  -----------  -----
HTTP Auth / API Key Header        auth_header      3
HTTP Cookie / Set-Cookie          cookie          14
Sensitive URL Query Param         query_param      2
Sensitive Body / Form Field       body_secret      2
Stripe Secret / Webhook Key       stripe_key       1
JSON Web Token (JWT)              jwt              4
Payment Card Number (Luhn PAN)    pan              1
--------------------------------  -----------  -----
Total Redactions                                  27
```

## Why HAR and .env Captures Leak Credentials

When support teams ask for a DevTools `.har` export to reproduce a bug, browsers record the entire active HTTP session across every request in the tab:

- `Cookie` and `Set-Cookie` headers alongside duplicate `request.cookies[]` and `response.cookies[]` arrays (allowing immediate session hijacking until tokens expire or are revoked).
- `Authorization`, `Proxy-Authorization`, `X-Api-Key`, `X-Auth-Token`, and CSRF headers.
- Query string and OAuth redirect tokens (`token=`, `api_key=`, `access_token=`, `sig=`) duplicated in `request.url`, `request.queryString[]`, `Referer`, `Location`, and `response.redirectURL`.
- Request POST payloads (`application/json` and `application/x-www-form-urlencoded`), base64-encoded JSON/text HTTP responses, and `_webSocketMessages` frames.

Manual find-and-replace misses base64-encoded response bodies, URL-encoded parameters, and duplicated HAR arrays. `noretain-har-scrub` parses the structure directly and preserves non-sensitive status codes, timings, headers, cookie attributes (`HttpOnly`, `Secure`, `SameSite`, `Path`), and hostnames so the scrubbed file still loads cleanly in Chrome, Edge, and Firefox DevTools.

## What Gets Scrubbed

### Structural HAR and .env Locations

| Target | Scrubbed Fields | Preserved Context |
| --- | --- | --- |
| HTTP Headers | `Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `Api-Key`, `X-Auth-Token`, `X-Access-Token`, `X-Session-Token`, `X-CSRF-Token`, `X-XSRF-Token`, `X-Amz-Security-Token` | Auth scheme (`Bearer`, `Basic`), cookie names, `Set-Cookie` attributes (`Path`, `HttpOnly`, `Secure`, `SameSite`), non-sensitive headers |
| HAR Cookie Arrays | `request.cookies[].value`, `response.cookies[].value` | Cookie names, domain, path, flags |
| URLs & Query Params | `token`, `api_key`, `apikey`, `access_token`, `refresh_token`, `id_token`, `auth_token`, `client_secret`, `secret`, `password`, `sig`, `signature`, `x-amz-signature`, `x-amz-security-token`, `session_id`, inline `https://user:pass@` | Hostname, path, non-sensitive query params (`page=1&limit=50`) |
| Request & Response Bodies | JSON keys & form fields (`password`, `client_secret`, `access_token`, `refresh_token`, `api_key`, `private_key`, `card_number`, `cvv`, `pin`, `ssn`), nested JSON strings, base64-encoded text/JSON responses, `_webSocketMessages` | JSON structure, indentation, binary image/font payloads |
| `.env` Files | Sensitive variable names (`*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `*_KEY`, `*_AUTH*`, etc.), multiline quoted keys, commented-out `# OLD_SECRET=...` lines, unlabeled high-entropy tokens | Comments, blank lines, quotes, `export` prefixes, CRLF/LF endings, safe config (`PORT`, `NODE_ENV`, `APP_URL`) |

### High-Precision Pattern & Checksum Detectors

Applied across all headers, URLs, bodies, WebSocket messages, and `.env` values:

- **Stripe Keys (`stripe_key`):** Secret (`sk_live_`, `sk_test_`), restricted (`rk_live_`, `rk_test_`), and webhook signing secrets (`whsec_`).
- **GitHub PATs (`github_pat`):** Classic tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) and fine-grained tokens (`github_pat_`).
- **AWS Credentials (`aws_key`):** Access Key IDs (`AKIA`, `ASIA`, `ABIA`, `ACCA`) and paired `AWS_SECRET_ACCESS_KEY` values.
- **Slack (`slack_token`):** Bot, user, app, and configuration tokens (`xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-`, `xoxe.`) and incoming webhook URLs.
- **JSON Web Tokens (`jwt`):** Base64url tokens verified in memory against valid JSON JOSE headers (`alg`, `typ`, `kid`, `enc`) to avoid false positives on random base64 strings.
- **PEM Private Keys (`pem_private_key`):** Multiline and `\n`-escaped RSA, EC, DSA, OPENSSH, and PKCS#8 private key blocks.
- **Database & Cache URIs (`db_uri`):** Embedded `user:password@` credentials in `postgresql://`, `postgres://`, `mongodb://`, `mongodb+srv://`, `redis://`, `rediss://`, `mysql://`, `mariadb://`, and `amqp://` URIs (host, port, and database name are preserved; credential-free localhost URIs are left untouched).
- **Payment Card Numbers (`pan`):** Major card network BIN/IIN ranges (Visa, Mastercard, American Express, Discover, Diners Club, JCB) validated with strict Luhn mod-10 checksums and separator rules so HAR millisecond timestamps and UUIDs do not trigger false positives.

## CLI Reference

```text
Usage:
  npx noretain-har-scrub <file.har|file.env> [options]

Options:
  --stdout             Write scrubbed content to stdout (receipt goes to stderr)
  -o, --output <path>  Write scrubbed content to a custom output file path
  --json               Print the redaction receipt as JSON
  --format <har|env>   Force parser format (auto-detected from filename/content)
  -q, --quiet          Suppress the redaction receipt
  -h, --help           Show help message
  -v, --version        Show CLI version

Exit Codes:
  0  Scrubbed successfully
  1  File I/O or HAR parse error
  2  Invalid CLI arguments
```

## Programmatic API

You can also import `noretain-har-scrub` as an ESM library in Node.js 20+ or TypeScript:

```ts
import { scrubHar, scrubEnv, scrubContent } from "noretain-har-scrub";

const harResult = scrubHar(rawHarJson);
console.log(harResult.totalRedactions, harResult.counts);
// harResult.content contains valid scrubbed HAR JSON

const envResult = scrubEnv(rawDotEnv);
// envResult.content contains scrubbed .env content
```

## Security Guarantees

- **Zero Egress:** No `fetch`, `http`, `https`, `net`, `dns`, or child-process network calls exist anywhere in the codebase. Every byte stays in local RAM.
- **Zero Runtime Dependencies:** Built strictly on Node.js 20+ built-in modules (`node:fs`, `node:path`, `node:process`, `node:url`) to eliminate transitive supply-chain risk.
- **Zero-Echo Receipts & Errors:** Neither redaction receipts nor JSON parse error messages echo raw secret substrings to `stdout` or `stderr`.
- **Idempotent Output:** Running `noretain-har-scrub` a second time on an already-scrubbed file produces `0` additional redactions.
- **Scope Note:** Binary image/video payloads and application-specific internal identifiers (such as customer emails or order IDs in custom JSON fields) are preserved for debugging; review scrubbed files if you also need to remove non-secret PII.

## Browser Tool and Automated Support Desk Redaction

- **Prefer a browser UI without installing Node?** Use the free, client-side, zero-egress HAR and `.env` scrubber in your browser at [https://noretain.com/tools/](https://noretain.com/tools/).
- **Running a support team where customers still upload unscrubbed `.har` captures, `.env` files, and screenshots?** [NoRetain](https://noretain.com) provides automated, permanent redaction for Zendesk tickets and attachments before sensitive data lingers in your helpdesk.

## License

MIT. See [LICENSE](./LICENSE).
