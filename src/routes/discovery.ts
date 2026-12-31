import {
  DEFAULT_CANONICAL_ORIGIN,
  DEFAULT_GITHUB_REPO_URL,
  DEFAULT_GLAMA_BADGE_URL,
  DEFAULT_GLAMA_CONNECTOR_URL,
  PAID_ENDPOINTS,
  SERVICE_NAME,
  SERVICE_VERSION,
} from "../lib/catalog";
import { buildPaymentRequirements, type X402Config } from "../lib/x402";

export function resolveRequestOrigin(
  rawUrl?: string | null,
  fallback: string = DEFAULT_CANONICAL_ORIGIN,
): string {
  const candidate = rawUrl?.trim();
  if (!candidate) {
    return fallback;
  }
  try {
    const parsed = new URL(candidate);
    if (
      (parsed.protocol === "https:" || parsed.protocol === "http:") &&
      parsed.origin &&
      parsed.origin !== "null"
    ) {
      return parsed.origin.replace(/\/+$/, "");
    }
  } catch {
    // Fall back to default canonical origin
  }
  return fallback;
}

export function buildLandingJson(
  origin: string | undefined,
  config: X402Config,
  githubRepoUrl = DEFAULT_GITHUB_REPO_URL,
): Record<string, unknown> {
  const resolvedOrigin = resolveRequestOrigin(origin);
  return {
    service: SERVICE_NAME,
    version: SERVICE_VERSION,
    url: resolvedOrigin,
    description:
      "Pay-per-call AI agent intelligence API & MCP server on Cloudflare Workers using the x402 HTTP payment protocol (USDC on Base mainnet).",
    payment: {
      protocol: "x402",
      x402Version: 2,
      scheme: "exact",
      network: config.network,
      asset: config.asset,
      currency: "USDC",
      decimals: 6,
      payTo: config.payTo,
      facilitatorUrl: config.facilitatorUrl,
    },
    discovery: {
      freePaymentPreflight: `${resolvedOrigin}/v1/payment-preflight`,
      health: `${resolvedOrigin}/health`,
      openapi: `${resolvedOrigin}/openapi.json`,
      llmsTxt: `${resolvedOrigin}/llms.txt`,
      agentCard: `${resolvedOrigin}/.well-known/agent.json`,
      x402Discovery: `${resolvedOrigin}/.well-known/x402`,
      x402Manifest: `${resolvedOrigin}/.well-known/x402.json`,
      mcp: `${resolvedOrigin}/mcp`,
      github: githubRepoUrl,
      glama: DEFAULT_GLAMA_CONNECTOR_URL,
    },
    endpoints: PAID_ENDPOINTS.map((ep) => ({
      id: ep.id,
      name: ep.name,
      method: ep.method,
      path: ep.path,
      url: `${resolvedOrigin}${ep.path}`,
      example: `${resolvedOrigin}${ep.path}${ep.exampleQuery}`,
      priceUsd: ep.priceUsd,
      maxAmountRequired: ep.maxAmountRequired,
      description: ep.description,
      inputSchema: ep.inputSchema,
    })),
  };
}

function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function buildLandingHtml(
  origin: string | undefined,
  config: X402Config,
  githubRepoUrl = DEFAULT_GITHUB_REPO_URL,
): string {
  const resolvedOrigin = resolveRequestOrigin(origin);
  const rows = PAID_ENDPOINTS.map(
    (ep) => `
      <tr>
        <td><code>${ep.method} ${escapeHtml(ep.path)}</code></td>
        <td><strong>${escapeHtml(ep.priceUsd)}</strong> <span class="muted">(${escapeHtml(ep.maxAmountRequired)} atomic)</span></td>
        <td>${escapeHtml(ep.description)}</td>
        <td><code>${escapeHtml(ep.exampleQuery)}</code></td>
      </tr>`,
  ).join("\n");

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Agent Intel x402 — Pay-Per-Call AI Agent Intelligence API &amp; MCP Server</title>
  <meta name="description" content="Production pay-per-call AI agent intelligence API &amp; MCP server on Cloudflare Workers using x402 USDC payments on Base mainnet." />
  <link rel="canonical" href="${escapeHtml(resolvedOrigin)}/" />
  <style>
    :root {
      color-scheme: dark;
      --bg: #0b0f17;
      --card: #121826;
      --border: #1f293d;
      --text: #e6edf7;
      --muted: #93a4bd;
      --accent: #38bdf8;
      --green: #34d399;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.6;
      padding: 2rem 1rem 4rem;
    }
    .container { max-width: 1020px; margin: 0 auto; }
    .badges {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      gap: 0.6rem;
      margin-bottom: 0.75rem;
    }
    .badge {
      display: inline-block;
      padding: 0.25rem 0.65rem;
      border-radius: 999px;
      font-size: 0.8rem;
      font-weight: 600;
      background: rgba(52, 211, 153, 0.14);
      color: var(--green);
      border: 1px solid rgba(52, 211, 153, 0.35);
    }
    .glama-badge {
      display: inline-flex;
      align-items: center;
      line-height: 0;
    }
    .glama-badge img {
      display: block;
      height: 24px;
      width: auto;
    }
    h1 { font-size: 2.1rem; margin: 0 0 0.5rem; letter-spacing: -0.02em; }
    h2 { font-size: 1.25rem; margin: 2rem 0 0.75rem; }
    p.lead { color: var(--muted); max-width: 760px; margin: 0 0 1.25rem; }
    .links { display: flex; flex-wrap: wrap; gap: 0.6rem; margin: 1.25rem 0 2rem; }
    .links a {
      color: var(--accent);
      text-decoration: none;
      padding: 0.45rem 0.8rem;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 8px;
      font-size: 0.9rem;
    }
    .links a:hover { border-color: var(--accent); }
    .card {
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1.15rem 1.25rem;
      margin-bottom: 1.25rem;
      overflow-x: auto;
    }
    table { width: 100%; border-collapse: collapse; font-size: 0.92rem; }
    th, td { text-align: left; padding: 0.75rem 0.6rem; border-bottom: 1px solid var(--border); vertical-align: top; }
    th { color: var(--muted); font-weight: 600; font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.04em; }
    tr:last-child td { border-bottom: none; }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 0.85em;
      background: rgba(255, 255, 255, 0.06);
      padding: 0.12rem 0.35rem;
      border-radius: 4px;
    }
    pre {
      margin: 0;
      padding: 0.9rem 1rem;
      background: #070a10;
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow-x: auto;
      font-size: 0.85rem;
    }
    pre code { background: none; padding: 0; }
    .muted { color: var(--muted); font-size: 0.85em; }
    .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 0.75rem; }
    .meta-item { background: #0d1320; border: 1px solid var(--border); border-radius: 8px; padding: 0.75rem; }
    .meta-item .label { font-size: 0.75rem; text-transform: uppercase; color: var(--muted); }
    .meta-item .val { font-family: ui-monospace, monospace; font-size: 0.82rem; word-break: break-all; margin-top: 0.25rem; }
  </style>
</head>
<body>
  <div class="container">
    <div class="badges">
      <span class="badge">LIVE • x402 USDC on Base Mainnet (${escapeHtml(config.network)})</span>
      <a class="glama-badge" href="${escapeHtml(DEFAULT_GLAMA_CONNECTOR_URL)}" target="_blank" rel="noopener">
        <img src="${escapeHtml(DEFAULT_GLAMA_BADGE_URL)}" alt="Agent Intel x402 Glama MCP Connector Score" width="110" height="20" />
      </a>
    </div>
    <h1>Agent Intel x402</h1>
    <p class="lead">
      Pay-per-call AI agent intelligence API &amp; Streamable HTTP MCP server running on Cloudflare Workers.
      Zero API keys or subscriptions — pay per request in Base USDC via the <strong>x402</strong> protocol.
    </p>

    <div class="links">
      <a href="/llms.txt#free-payment-preflight">Free x402 payment preflight</a>
      <a href="/health">GET /health</a>
      <a href="/openapi.json">GET /openapi.json</a>
      <a href="/llms.txt">GET /llms.txt</a>
      <a href="/.well-known/agent.json">GET /.well-known/agent.json</a>
      <a href="/.well-known/x402">GET /.well-known/x402</a>
      <a href="/.well-known/x402.json">GET /.well-known/x402.json</a>
      <a href="${escapeHtml(githubRepoUrl)}" target="_blank" rel="noopener">GitHub Repo ↗</a>
      <a href="${escapeHtml(DEFAULT_GLAMA_CONNECTOR_URL)}">Glama MCP Connector</a>
    </div>

    <div class="card">
      <div class="meta-grid">
        <div class="meta-item">
          <div class="label">Network</div>
          <div class="val">${escapeHtml(config.network)} (Base Mainnet)</div>
        </div>
        <div class="meta-item">
          <div class="label">Asset (USDC)</div>
          <div class="val">${escapeHtml(config.asset)}</div>
        </div>
        <div class="meta-item">
          <div class="label">Pay To</div>
          <div class="val">${escapeHtml(config.payTo)}</div>
        </div>
        <div class="meta-item">
          <div class="label">Facilitator</div>
          <div class="val">${escapeHtml(config.facilitatorUrl)}</div>
        </div>
      </div>
    </div>

    <h2>Free payment preflight for agents</h2>
    <div class="card">
      <p>Before signing an x402 payment, POST the merchant's 402 challenge and your expected network, token, recipient, and maximum USDC spend to <code>/v1/payment-preflight</code>. The JSON decision lists every payment option and why it matches or fails your policy. No wallet, signature, payment, or external fetch is needed.</p>
      <pre><code>curl -s ${escapeHtml(resolvedOrigin)}/v1/payment-preflight \\
  -H "Content-Type: application/json" \\
  -d '{"paymentRequired":"&lt;base64 PAYMENT-REQUIRED header or JSON 402 body&gt;","maxUsdc":"0.01","expectedNetwork":"eip155:8453","expectedAsset":"${escapeHtml(config.asset)}","expectedPayTo":"&lt;trusted merchant address&gt;"}'</code></pre>
      <p>After paying, use the response's <code>afterPayment.urlTemplate</code> for the paid <code>tx_receipt</code> check. <a href="/llms.txt">Agent guide and exact examples</a>.</p>
    </div>

    <h2>Paid Intelligence Endpoints</h2>
    <div class="card">
      <table>
        <thead>
          <tr>
            <th>Endpoint</th>
            <th>Price (USDC)</th>
            <th>Capabilities</th>
            <th>Example Query</th>
          </tr>
        </thead>
        <tbody>
          ${rows}
        </tbody>
      </table>
    </div>

    <h2>Quickstart (curl + x402)</h2>
    <div class="card">
      <pre><code># 1. Inspect HTTP 402 payment requirements for any endpoint
curl -i "${escapeHtml(resolvedOrigin)}/v1/site-audit?url=https://example.com"

# 2. Retry with a signed x402 payment payload (base64 JSON)
curl "${escapeHtml(resolvedOrigin)}/v1/site-audit?url=https://example.com" \\
  -H "PAYMENT-SIGNATURE: &lt;base64-encoded-x402-payment&gt;"

# 3. Free MCP tool discovery (Streamable HTTP JSON-RPC 2.0)
curl -X POST "${escapeHtml(resolvedOrigin)}/mcp" \\
  -H "Content-Type: application/json" \\
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'</code></pre>
    </div>
  </div>
</body>
</html>`;
}

export function buildLlmsTxt(
  origin: string | undefined,
  config: X402Config,
  githubRepoUrl = DEFAULT_GITHUB_REPO_URL,
): string {
  const resolvedOrigin = resolveRequestOrigin(origin);
  const endpointLines = PAID_ENDPOINTS.map(
    (ep) =>
      `- ${ep.method} ${resolvedOrigin}${ep.path}${ep.exampleQuery}\n` +
      `  Price: ${ep.priceUsd} USDC (${ep.maxAmountRequired} atomic units, 6 decimals)\n` +
      `  MCP Tool: ${ep.id}\n` +
      `  Description: ${ep.description}`,
  ).join("\n\n");

  return `# Agent Intel x402 (${resolvedOrigin})

> Pay-per-call AI agent intelligence API & MCP server on Cloudflare Workers using the x402 HTTP payment protocol (USDC on Base mainnet).

## Payment Configuration (x402)
- Protocol: x402 (scheme: exact)
- Network: ${config.network} (Base Mainnet)
- Asset: ${config.asset} (USDC, 6 decimals)
- PayTo: ${config.payTo}
- Facilitator: ${config.facilitatorUrl}

## How to Pay
1. Call any paid GET endpoint (or POST /mcp with method "tools/call") without payment to receive HTTP 402 Payment Required with the JSON \`accepts\` array and \`PAYMENT-REQUIRED\` header.
2. Sign an EIP-3009 USDC authorization for \`accepts[0].amount\` to \`payTo\` on \`${config.network}\`.
3. Retry the exact request with header \`PAYMENT-SIGNATURE: <base64-json-payload>\`.
4. Receive HTTP 200 JSON plus \`PAYMENT-RESPONSE\` settlement receipt header.

## Free Discovery Endpoints
- POST ${resolvedOrigin}/v1/payment-preflight (free, local challenge versus spend-policy check; no wallet or payment)
- GET ${resolvedOrigin}/ (HTML docs; pass Accept: application/json for JSON)
- GET ${resolvedOrigin}/health
- GET ${resolvedOrigin}/openapi.json
- GET ${resolvedOrigin}/llms.txt
- GET ${resolvedOrigin}/.well-known/agent.json
- GET ${resolvedOrigin}/.well-known/x402
- GET ${resolvedOrigin}/.well-known/x402.json
- POST ${resolvedOrigin}/mcp (JSON-RPC 2.0: initialize & tools/list are free; tools/call uses x402)

## Free Payment Preflight
1. Request a merchant's paid endpoint without a payment header and capture the JSON 402 body or PAYMENT-REQUIRED header. Do not include a signed payment payload.
2. POST ${resolvedOrigin}/v1/payment-preflight with JSON: {"paymentRequired":"<JSON 402 body or base64 header>","maxUsdc":"0.01","expectedNetwork":"eip155:8453","expectedAsset":"${config.asset}","expectedPayTo":"<recipient independently trusted by your agent>","expectedResource":"<optional exact URL>"}.
3. Inspect decision, reasons, and each option. Only a structurally valid option matching your stated policy yields allow. This is a local policy check, not merchant authentication or payment authorization.
4. After a payment, follow afterPayment.urlTemplate for the paid tx_receipt tool ($0.005 USDC). Keep preflightId in that request to measure the preflight-to-receipt funnel anonymously. The receipt check is limited to Base USDC transfers; reconcile the payment with your own order separately.

## Paid Endpoints
${endpointLines}

## Source
- GitHub: ${githubRepoUrl}
`;
}

export function buildAgentJson(
  origin: string | undefined,
  config: X402Config,
  githubRepoUrl = DEFAULT_GITHUB_REPO_URL,
): Record<string, unknown> {
  const resolvedOrigin = resolveRequestOrigin(origin);
  return {
    name: SERVICE_NAME,
    version: SERVICE_VERSION,
    description:
      "Pay-per-call AI agent intelligence API & MCP server on Cloudflare Workers powered by x402 USDC micropayments on Base mainnet.",
    url: resolvedOrigin,
    documentationUrl: `${resolvedOrigin}/llms.txt`,
    repository: githubRepoUrl,
    protocol: {
      http: resolvedOrigin,
      mcp: `${resolvedOrigin}/mcp`,
      x402Manifest: `${resolvedOrigin}/.well-known/x402.json`,
    },
    capabilities: {
      streaming: false,
      mcp: true,
      x402: true,
    },
    payment: {
      protocol: "x402",
      x402Version: 2,
      scheme: "exact",
      network: config.network,
      asset: config.asset,
      currency: "USDC",
      payTo: config.payTo,
      facilitatorUrl: config.facilitatorUrl,
    },
    freeTools: [{ id: "payment_preflight_free", method: "POST", url: `${resolvedOrigin}/v1/payment-preflight`, description: "Check a merchant x402 402 challenge against an agent's spend policy before signing or paying; returns an anonymous ID to link a later paid tx_receipt check." }],
    skills: PAID_ENDPOINTS.map((ep) => ({
      id: ep.id,
      name: ep.name,
      description: ep.description,
      http: {
        method: ep.method,
        path: ep.path,
        url: `${resolvedOrigin}${ep.path}`,
        example: `${resolvedOrigin}${ep.path}${ep.exampleQuery}`,
      },
      pricing: {
        priceUsd: ep.priceUsd,
        maxAmountRequired: ep.maxAmountRequired,
        asset: config.asset,
        network: config.network,
        payTo: config.payTo,
      },
      inputSchema: ep.inputSchema,
      outputDescription: ep.outputDescription,
      outputSchema: ep.outputSchema,
    })),
  };
}

export function buildX402ManifestJson(
  origin: string | undefined,
  config: X402Config,
): Record<string, unknown> {
  const resolvedOrigin = resolveRequestOrigin(origin);
  return {
    x402Version: 2,
    service: SERVICE_NAME,
    version: SERVICE_VERSION,
    url: resolvedOrigin,
    network: config.network,
    asset: config.asset,
    payTo: config.payTo,
    facilitatorUrl: config.facilitatorUrl,
    resources: PAID_ENDPOINTS.map((ep) => {
      const resourceUrl = `${resolvedOrigin}${ep.path}`;
      return {
        id: ep.id,
        name: ep.name,
        method: ep.method,
        path: ep.path,
        example: `${resourceUrl}${ep.exampleQuery}`,
        priceUsd: ep.priceUsd,
        maxAmountRequired: ep.maxAmountRequired,
        description: ep.description,
        inputSchema: ep.inputSchema,
        outputDescription: ep.outputDescription,
        ...buildPaymentRequirements(ep, resourceUrl, config),
      };
    }),
  };
}

function parseUsdAmount(priceUsd: string): string {
  return priceUsd.replace(/^\$/, "").trim();
}

export function buildOpenApiJson(
  origin: string | undefined,
  config: X402Config,
): Record<string, unknown> {
  const resolvedOrigin = resolveRequestOrigin(origin);
  const paths: Record<string, unknown> = {
    "/v1/payment-preflight": {
      post: {
        operationId: "payment_preflight_free",
        summary: "Free x402 payment challenge and spend-policy preflight",
        description: "Locally checks a 402 challenge against a caller-supplied Base mainnet USDC ceiling, recipient, and optional exact resource. Only eip155:8453 and the canonical Base USDC asset are supported. It does not fetch the merchant or authorize payment. Returns an anonymous preflightId for receipt-funnel measurement.",
        security: [],
        requestBody: { required: true, content: { "application/json": { schema: { type: "object", required: ["paymentRequired", "maxUsdc", "expectedNetwork", "expectedAsset", "expectedPayTo"], properties: { paymentRequired: { type: "string", description: "JSON 402 body or base64 PAYMENT-REQUIRED header" }, maxUsdc: { type: "string", description: "Maximum allowed USDC, up to 6 decimals" }, expectedNetwork: { type: "string", example: "eip155:8453" }, expectedAsset: { type: "string", example: config.asset }, expectedPayTo: { type: "string" }, expectedResource: { type: "string", description: "Optional exact resource URL" } } } } } },
        responses: { "200": { description: "Decision, option-level reasons, anonymous preflightId, and paid receipt next step." }, "400": { description: "Invalid input." } },
      },
    },
    "/health": {
      get: {
        operationId: "health",
        summary: "Service Health Check",
        description: "Returns service status and x402 payment configuration.",
        security: [],
        responses: {
          "200": {
            description: "Service health metadata.",
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    status: { type: "string", example: "ok" },
                    service: { type: "string", example: SERVICE_NAME },
                    network: { type: "string", example: config.network },
                    payTo: { type: "string", example: config.payTo },
                  },
                  required: ["status", "service", "network", "payTo"],
                },
              },
            },
          },
        },
      },
    },
  };

  for (const ep of PAID_ENDPOINTS) {
    const parameters = Object.entries(ep.inputSchema.properties).map(
      ([paramName, propSchema]) => {
        const { description, ...schemaRest } = propSchema;
        return {
          name: paramName,
          in: "query",
          required: ep.inputSchema.required.includes(paramName),
          ...(typeof description === "string" ? { description } : {}),
          schema: schemaRest,
        };
      },
    );

    const pathItem: Record<string, unknown> = {
      get: {
        operationId: ep.id,
        summary: ep.name,
        description: ep.description,
        security: [],
        "x-payment-info": {
          protocols: ["x402"],
          price: {
            mode: "fixed",
            currency: "USD",
            amount: parseUsdAmount(ep.priceUsd),
          },
        },
        parameters,
        responses: {
          "200": {
            description: ep.outputDescription,
            content: {
              "application/json": {
                schema: ep.outputSchema,
              },
            },
          },
          "402": {
            description: `Payment Required (${ep.priceUsd} USDC on Base mainnet via x402).`,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    x402Version: { type: "integer", const: 2 },
                    resource: { type: "object", required: ["url"], properties: { url: { type: "string", format: "uri" } } },
                    error: { type: "string" },
                    accepts: {
                      type: "array",
                      items: { type: "object" },
                    },
                  },
                  required: ["x402Version", "resource", "accepts"],
                },
              },
            },
          },
        },
      },
    };

    if (ep.additionalMethods?.includes("POST")) {
      pathItem.post = {
        operationId: `${ep.id}_post`,
        summary: `${ep.name} (POST)`,
        description: ep.description,
        security: [],
        "x-payment-info": {
          protocols: ["x402"],
          price: {
            mode: "fixed",
            currency: "USD",
            amount: parseUsdAmount(ep.priceUsd),
          },
        },
        requestBody: {
          required: true,
          content: {
            "application/json": {
              schema: ep.inputSchema,
            },
          },
        },
        responses: {
          "200": {
            description: ep.outputDescription,
            content: {
              "application/json": {
                schema: ep.outputSchema,
              },
            },
          },
          "402": {
            description: `Payment Required (${ep.priceUsd} USDC on Base mainnet via x402).`,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  properties: {
                    x402Version: { type: "integer", const: 2 },
                    resource: { type: "object", required: ["url"], properties: { url: { type: "string", format: "uri" } } },
                    error: { type: "string" },
                    accepts: {
                      type: "array",
                      items: { type: "object" },
                    },
                  },
                  required: ["x402Version", "resource", "accepts"],
                },
              },
            },
          },
        },
      };
    }

    paths[ep.path] = pathItem;
  }

  return {
    openapi: "3.1.0",
    info: {
      title: "Agent Intel x402 API",
      version: SERVICE_VERSION,
      description:
        "Pay-per-call AI agent intelligence API & MCP server on Cloudflare Workers using the x402 HTTP payment protocol (USDC on Base mainnet).",
      contact: {
        name: "Agent Intel x402",
        url: DEFAULT_GITHUB_REPO_URL,
      },
      "x-guidance":
        `POST /v1/payment-preflight is free and checks a 402 challenge against the caller's spend policy. Other /v1/* endpoints require x402 Base USDC payment (${config.network}, payTo ${config.payTo}). ` +
        `Call any paid endpoint without payment to receive HTTP 402 with payment requirements, then retry with a signed X-PAYMENT or PAYMENT-SIGNATURE header. No API key is required.`,
    },
    servers: [{ url: resolvedOrigin }],
    security: [],
    paths,
  };
}

export function buildWellKnownX402Json(
  origin: string | undefined,
  config: X402Config,
): Record<string, unknown> {
  const resolvedOrigin = resolveRequestOrigin(origin);
  return {
    version: 1,
    resources: PAID_ENDPOINTS.map((ep) => `${resolvedOrigin}${ep.path}`),
    instructions:
      `Pay-per-call AI agent intelligence API powered by x402 (USDC on Base mainnet ${config.network}, payTo ${config.payTo}). ` +
      `Call any resource URL without payment to receive HTTP 402 Payment Required with x402 payment requirements, or inspect ${resolvedOrigin}/openapi.json for OpenAPI 3.1.0 schemas and pricing.`,
  };
}
