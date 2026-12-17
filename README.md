# Agent Intel x402

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-dat2503-agent-intel-x402-8e7e7285/badge.svg)](https://www.tensorblock.co/mcp/servers/github-dat2503-agent-intel-x402-8e7e7285)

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
