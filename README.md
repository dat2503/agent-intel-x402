# Agent Intel x402

[![dat2503/agent-intel-x402 MCP server](https://glama.ai/mcp/servers/dat2503/agent-intel-x402/badges/score.svg)](https://glama.ai/mcp/servers/dat2503/agent-intel-x402) [![Glama MCP Connector Score](https://glama.ai/mcp/connectors/studio.valoire.api/agent-intel-x402/badges/score.svg)](https://glama.ai/mcp/connectors/studio.valoire.api/agent-intel-x402)

Production pay-per-call **AI agent intelligence API & Streamable HTTP MCP server** running on Cloudflare Workers using the **x402** HTTP payment protocol (USDC on Base mainnet, `eip155:8453`).

- **Live Deployment:** `https://api.valoire.studio` (fallback: `https://agent-intel-x402.g63-perseus1.workers.dev`)
- **Glama MCP Server:** [dat2503/agent-intel-x402 on Glama](https://glama.ai/mcp/servers/dat2503/agent-intel-x402) (browse tools, quality score, and test online via [MCP Inspector](https://glama.ai/mcp/inspector))
- **Glama MCP Connector:** [Glama MCP Connector](https://glama.ai/mcp/connectors/studio.valoire.api/agent-intel-x402)
- **Network:** Base Mainnet (`eip155:8453`)
- **Asset:** USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`, 6 decimals)
- **PayTo:** `0x0Eae54a6ecDb26597C6451e31A8706A55181Fbf0`
- **Facilitator:** `https://x402.org/facilitator` (configurable via `FACILITATOR_URL`)

---

## Pricing & Endpoints

### Free Discovery & Health Endpoints (`HTTP 200`)

| Endpoint | Description |
| :--- | :--- |
| `GET /` | Landing page (HTML by default, JSON with `Accept: application/json`) |
| `GET /health` | Health check with network & `payTo` |
| `GET /openapi.json` | OpenAPI 3.1.0 specification with `x-payment-info` and `402` responses |
| `GET /llms.txt` | Concise machine-readable guide for AI agents |
| `GET /.well-known/agent.json` | Agent Card manifest with skills, schemas, and x402 pricing |
| `GET /.well-known/x402` | x402scan origin discovery fan-out document |
| `GET /.well-known/x402.json` | Structured x402 Bazaar discovery manifest |
| `POST /v1/payment-preflight` | Free local check of a merchant's x402 402 challenge against your expected network, asset, recipient, resource, and maximum USDC spend |
| `POST /mcp` | Streamable HTTP JSON-RPC 2.0 MCP server (`initialize` & `tools/list` are free; `tools/call` is x402-gated) |

### Paid x402 Endpoints (Base USDC)

| Endpoint | MCP Tool | Price (USDC) | Atomic Units | Capabilities |
| :--- | :--- | :---: | :---: | :--- |
| `GET /v1/site-audit?url=<https://...>` | `site_audit` | **$0.01** | `10000` | TTFB, redirect chain, security headers (HSTS/CSP/XFO/XCTO/Referrer-Policy), HTML/OG/JSON-LD metadata, `robots.txt` / `llms.txt` / `sitemap.xml` probes, AI-crawler readiness score (0–100) |
| `GET /v1/markdown?url=<https://...>` | `url_to_markdown` | **$0.005** | `5000` | Strips scripts/styles/nav/footer boilerplate, converts main HTML to clean Markdown, extracts title, description, word count, and deduplicated outbound links |
| `GET /v1/dns-whois?domain=<example.com>` | `dns_whois` | **$0.005** | `5000` | Cloudflare DoH (`A`, `AAAA`, `MX`, `TXT`, `NS`, `CAA`, `_dmarc`), SPF & DMARC parsing, RDAP registrar/status/dates, and email-security score (0–100) |
| `GET /v1/github-repo-intel?repo=<owner/repo>` | `github_repo_intel` | **$0.01** | `10000` | Public GitHub repository due-diligence snapshot: stars, forks, open issues, license, primary language, recent commits/releases, freshness/activity tier, and risk signals |
| `GET /v1/token-check?address=<0x...>&chain=base` | `token_check` | **$0.01** | `10000` | Base mainnet RPC bytecode + ERC-20 `name`/`symbol`/`decimals`/`totalSupply` + live DexScreener Base pairs, liquidity USD, 24h volume, price, and automated risk flags |
| `GET /v1/x402-preflight?url=<https://...>` | `x402_preflight` | **$0.003** | `3000` | Pre-flight probe of external URL/x402 endpoints: SSRF-safe redirect tracking (up to 5 hops), HSTS/CSP headers, HTTP 402 `PAYMENT-REQUIRED` / JSON challenge decoding (network, asset, `payTo`, USD price), and verdict/warnings |
| `GET /v1/tx-receipt?tx=<0x64hex>[&expectedTo=<0x40hex>][&expectedMinUsdc=<n>]` | `tx_receipt` | **$0.005** | `5000` | Verifies Base mainnet (`eip155:8453`) transaction receipt & confirmations via RPC, decodes native Base USDC `Transfer` logs, and optionally asserts `expectedTo` and `expectedMinUsdc` |
| `POST /v1/prompt-guard` / `GET /v1/prompt-guard?text=<...>` | `prompt_guard` | **$0.003** | `3000` | Deterministic (<5 ms) AI-agent safety scanner detecting prompt injection, hidden/bidi/tag Unicode spoofing, exposed API keys/private keys/JWTs, and SSRF/local URLs; returns `verdict`, `riskScore`, `findings[]`, and `sanitizedText` |
| `GET /v1/company-enrich?domain=<domain_or_url>` | `company_enrich` | **$0.015** | `15000` | Zero-key company enrichment via live homepage HTML/headers + Cloudflare DoH: extracts company profile, OpenGraph & JSON-LD Organization metadata, hosting/CDN/framework/email/analytics tech stack, public social profiles, contact emails, key links (`/pricing`, `/about`, `/careers`, `/docs`, `/blog`), and confidence score (accepts `url` as alias) |
| `GET /v1/polymarket-snapshot?q=<term>\|slug=<slug>[&limit=5]` | `polymarket_snapshot` | **$0.003** | `3000` | Live public Polymarket prediction market snapshot via the Gamma API (zero API key): returns title, slug, active/closed status, outcome prices & probabilities, 24h volume, total liquidity, spread, end date, and canonical Polymarket URL (up to 10 markets) |
| `GET /v1/x402-decode?header=<base64_or_json>` | `x402_decode` | **$0.002** | `2000` | Deterministic x402 header & EIP-3009 authorization decoder/diagnostics: detects v1/v2 `PAYMENT-REQUIRED` vs `PAYMENT-SIGNATURE`/`X-PAYMENT`, parses scheme, CAIP-2 chain ID, asset, `payTo`, atomic & human-readable USDC amount, `validAfter`/`validBefore` expiry status, nonce format, and structural validation warnings/errors |

---

## Usage Examples

### Free payment preflight before signing

First collect a merchant's unpaid HTTP 402 JSON body or its `PAYMENT-REQUIRED` header. The check is local: it makes no request to the merchant, needs no wallet or signature, and costs nothing. Set `expectedPayTo` from a recipient your agent already trusts; do not copy it blindly from the challenge.
The spend ceiling is denominated in six-decimal Base mainnet USDC; other chains and assets are rejected.

```bash
curl -s https://api.valoire.studio/v1/payment-preflight \
  -H 'Content-Type: application/json' \
  -d '{
    "paymentRequired": "{\"x402Version\":2,\"accepts\":[{\"scheme\":\"exact\",\"network\":\"eip155:8453\",\"asset\":\"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913\",\"payTo\":\"0x1111111111111111111111111111111111111111\",\"amount\":\"5000\",\"resource\":\"https://merchant.example/pay\"}]}",
    "maxUsdc": "0.005",
    "expectedNetwork": "eip155:8453",
    "expectedAsset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    "expectedPayTo": "0x1111111111111111111111111111111111111111",
    "expectedResource": "https://merchant.example/pay"
  }'
```

This synthetic example returns `decision: "allow"` and one eligible option. A wrong recipient, wrong chain or token, changed resource, malformed challenge, or amount above `maxUsdc` returns `decision: "block"` with reason codes. The decision only checks challenge structure and your supplied policy; it does not authenticate a merchant or approve a spend.

After an actual payment, `afterPayment.urlTemplate` points to the existing paid `tx_receipt` tool ($0.005 USDC). Insert the transaction hash, selected recipient, and selected USDC amount. Keep the returned `preflightId` in that URL to link preflight and receipt usage. Worker logs contain that random ID, the decision, option count, and request status; they do not log the challenge, URL, transaction hash, or wallet address. A settled receipt check can still return `not_found` or a failed assertion, so these counts do not measure successful purchases.

The response also includes `paidTools.x402Preflight` ($0.003 USDC) and `paidTools.txReceipt` ($0.005 USDC) URL templates. Carry `preflightId` into either paid route and pass it as an optional field on a later free `POST /v1/payment-preflight` to measure repeat use. Structured `payment_funnel` Worker logs record `route`, `stage`, `status`, and the random ID: `free_visit` for a successful first free check, `repeat_free_visit` when the caller reuses an ID, `payment_required` for a 402 on either linked paid route, and `paid_settlement` only for a 200 with an x402 settlement response header. Group by route and distinct ID; repeat usage is the distinct IDs with more than one free event. These are service usage metrics, not verified merchant purchases. Invalid free requests appear in `request_completed` logs with their route and status but have no ID. Historical events before this instrumentation cannot be reconstructed from these stages.


### Offline quote → receipt reconciliation (synthetic)

Run `node examples/offline-reconcile.mjs` with Node.js 18+. It uses only built-in Node modules and fixed local objects shaped like `/v1/x402-preflight` and `/v1/tx-receipt` responses. It makes no network request or payment. The quote is a **proposed $39 Workers pack**, not a live route or checkout: `39000000` USDC atomic units = `39.000000` USDC. [Register interest in the proposed pack](https://github.com/dat2503/agent-intel-x402/issues/new?title=Interest%3A%20%2439%20Workers%20pack) by opening a GitHub issue.

The example compares `scheme`, `network`, native Base USDC `asset`, `payTo`, transaction status, three confirmations, and the sum of matching recipient `usdcTransfers[].amountRaw` using `BigInt`. Its synthetic preflight verdict is `warn` with `PRICE_EXCEEDS_1_USD`, matching the current probe threshold. Its fixtures show a pending receipt (`not_found`), wrong recipient plus short amount (`38000000`), a one-unit shortfall (`38999999`), a match (`39000000`), then a duplicate transaction. A `not_found` receipt stays pending for a later check; it does not prove failure. Duplicate detection is local to this run and must be backed by durable, atomic storage keyed by transaction hash and purchase intent in a real integration.

These paid endpoints themselves cost `3000` and `5000` atomic USDC units respectively when called live. Preflight's `verdict` reports probe warnings, not authorization to pay. The receipt endpoint checks Base RPC and native USDC Transfer logs and offers `expectedTo` / `expectedMinUsdc` assertions; it does not bind a transaction to an offer, buyer, order, or x402 settlement. The sample handles that separate reconciliation step but is not a payment verifier. It does not verify signatures, facilitator settlement, refund status, finality beyond the chosen confirmation threshold, or delivery of a pack. Never treat a transfer alone as proof of an x402 purchase.

**14-day measurement proposal:** Enroll opt-in clients on day 0, assign a random per-install ID, and keep only keyed hashes of the ID and normalized external provider endpoint, using a key held for that cohort's 14-day observation window. Record day bucket, challenge seen, successful paid call reported by the client, receipt reconciliation state, and repeat use on day 2–14. Deduplicate locally by transaction hash, send only a keyed hash server-side, discard raw URLs, wallet addresses, payloads and transaction hashes immediately, and delete event data and the cohort key at the end of day 14. Report the number of distinct opt-in client–external provider pairs with reconciled paid calls and the share with repeat use within 14 days, including cohort size and missing-data rate. This requires client consent and a separately implemented collector; the current API has no such telemetry. The full population of external paid pairs, users who never opt in, payment outcomes at other facilitators, cross-device repeat use, and actual pack purchases are **unobservable** from this service alone. Do not present these as measured figures.

### 1. Discover Payment Requirements (`HTTP 402`)

```bash
curl -i "https://api.valoire.studio/v1/site-audit?url=https://example.com"
```

Unpaid requests return `HTTP 402 Payment Required` with both a JSON `accepts` array (including `extra.bazaar` metadata for CDP Bazaar / x402scan) and a base64-encoded `PAYMENT-REQUIRED` header.

### 2. Pay & Call with x402

Sign an EIP-3009 Base USDC authorization matching the `accepts[0]` requirements and pass the base64-encoded JSON payload in `X-PAYMENT` (or `PAYMENT-SIGNATURE`):

```bash
curl "https://api.valoire.studio/v1/site-audit?url=https://example.com" \
  -H "X-PAYMENT: <base64-encoded-x402-payment-payload>"
```

On success, the Worker verifies via `${FACILITATOR_URL}/verify`, executes the intelligence lookup, settles via `${FACILITATOR_URL}/settle`, and returns `HTTP 200` JSON with the settlement receipt in `X-PAYMENT-RESPONSE`.

### 3. Streamable HTTP MCP Server (`POST /mcp`)

Free tool discovery:

```bash
curl -X POST "https://api.valoire.studio/mcp" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
```

Calling a tool (returns `HTTP 402` if `X-PAYMENT` / `PAYMENT-SIGNATURE` is omitted):

```bash
curl -X POST "https://api.valoire.studio/mcp" \
  -H "Content-Type: application/json" \
  -H "X-PAYMENT: <base64-encoded-x402-payment-payload>" \
  -d '{
    "jsonrpc": "2.0",
    "id": 2,
    "method": "tools/call",
    "params": {
      "name": "dns_whois",
      "arguments": { "domain": "cloudflare.com" }
    }
  }'
```

---

## Architecture & Security

- **Runtime:** Cloudflare Workers (`compatibility_date: 2026-12-09`, `nodejs_compat`, Workers Logs + Traces observability enabled).
- **Router:** Lightweight [Hono](https://hono.dev/) application (`src/app.ts`) wired to `ExportedHandler<Env>` in `src/index.ts`.
- **Strict SSRF Protection (`src/lib/security.ts`):**
  - Only `http:` and `https:` schemes allowed; embedded credentials rejected.
  - Blocks `localhost`, `*.localhost`, `*.local`, `*.internal`, `127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16` (cloud metadata), `::1`, IPv6 ULA/link-local/IPv4-mapped private addresses, and numeric/hex IP obfuscations.
  - Manual redirect following (max 5 hops) re-validates every `Location` target against the SSRF policy.
  - Invalid/SSRF inputs are rejected with `HTTP 400` before payment verification or settlement.
- **Bounded Streaming Reads (`src/lib/fetch.ts`):** Remote HTML/text fetches stream through `ReadableStream.getReader()` and hard-cap body reads at **512 KB**, cancelling the stream early to prevent Worker memory exhaustion.
- **No Unauthenticated Production Bypass:** Every paid route verifies and settles against `FACILITATOR_URL`; tests inject a mock fetcher only at the `createApp({ fetcher })` boundary.

### Project Structure

```text
src/
  index.ts                  # Cloudflare Worker ExportedHandler<Env> entrypoint
  app.ts                    # Hono router, CORS, structured logs, paid & free routes
  lib/
    catalog.ts              # Single source of truth for all 11 endpoints & schemas
    fetch.ts                # SSRF-checked redirect follower & 512 KB bounded reader
    security.ts             # SSRF guard + URL/domain/repo/EVM/tx/text validators
    x402.ts                 # x402 402 builder, Bazaar metadata, /verify & /settle client
  routes/
    discovery.ts            # /, /openapi.json, /llms.txt, /.well-known/{agent.json,x402,x402.json}
    mcp.ts                  # Streamable HTTP JSON-RPC 2.0 MCP server
  services/
    siteAudit.ts            # /v1/site-audit
    markdown.ts             # /v1/markdown
    dnsWhois.ts             # /v1/dns-whois
    githubRepoIntel.ts      # /v1/github-repo-intel
    tokenCheck.ts           # /v1/token-check
    x402Preflight.ts        # /v1/x402-preflight
    txReceipt.ts            # /v1/tx-receipt
    promptGuard.ts          # /v1/prompt-guard
    companyEnrich.ts        # /v1/company-enrich
    polymarketSnapshot.ts   # /v1/polymarket-snapshot
    x402Decode.ts           # /v1/x402-decode
test/
  app.test.ts               # Discovery, 402, facilitator verify/settle, SSRF, MCP tests
  services.test.ts          # HTML-to-Markdown, SPF/DMARC scoring, robots & cap tests
```

---

## Local Development & Deployment

```bash
npm install
npx wrangler types
npx tsc --noEmit
npm test
npx wrangler dev
npx wrangler deploy
```

## License

MIT
