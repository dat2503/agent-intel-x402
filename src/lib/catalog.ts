export type ToolId =
  | "site_audit"
  | "url_to_markdown"
  | "dns_whois"
  | "github_repo_intel"
  | "token_check"
  | "x402_preflight"
  | "tx_receipt"
  | "prompt_guard"
  | "company_enrich"
  | "polymarket_snapshot"
  | "x402_decode";

export interface PaidEndpointSpec {
  id: ToolId;
  name: string;
  path: string;
  method: "GET";
  additionalMethods?: readonly ("POST")[];
  priceUsd: string;
  maxAmountRequired: string; // USDC atomic units (6 decimals)
  description: string;
  exampleQuery: string;
  inputSchema: {
    type: "object";
    properties: Record<string, Record<string, unknown>>;
    required: string[];
    additionalProperties: false;
  };
  outputDescription: string;
  outputSchema: Record<string, unknown>;
}

export const SERVICE_NAME = "agent-intel-x402";
export const SERVICE_VERSION = "1.0.0";
export const DEFAULT_CANONICAL_ORIGIN = "https://api.valoire.studio";
export const DEFAULT_PAY_TO = "0x0Eae54a6ecDb26597C6451e31A8706A55181Fbf0";
export const DEFAULT_NETWORK = "eip155:8453";
export const DEFAULT_USDC_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const DEFAULT_FACILITATOR_URL = "https://x402.org/facilitator";
export const DEFAULT_BASE_RPC_URL = "https://mainnet.base.org";
export const DEFAULT_GITHUB_REPO_URL =
  "https://github.com/dat2503/agent-intel-x402";
export const DEFAULT_GLAMA_CONNECTOR_URL =
  "https://glama.ai/mcp/connectors/studio.valoire.api/agent-intel-x402";
export const DEFAULT_GLAMA_BADGE_URL =
  "https://glama.ai/mcp/connectors/studio.valoire.api/agent-intel-x402/badges/score.svg";

export const PAID_ENDPOINTS: readonly PaidEndpointSpec[] = [
  {
    id: "site_audit",
    name: "Site & AI-Crawler Audit",
    path: "/v1/site-audit",
    method: "GET",
    priceUsd: "$0.01",
    maxAmountRequired: "10000",
    description:
      "Audits a public URL for TTFB, redirect chain, security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy), HTML/OpenGraph/JSON-LD metadata, robots.txt, llms.txt, sitemap.xml, and AI-crawler readiness score (0-100).",
    exampleQuery: "?url=https://example.com",
    inputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          format: "uri",
          description: "Public http:// or https:// URL to audit.",
        },
      },
      required: ["url"],
      additionalProperties: false,
    },
    outputDescription:
      "JSON audit report containing HTTP status, TTFB, redirectChain, securityHeaders, metadata, discoveryFiles (robots.txt, llms.txt, sitemap.xml), securityScore, and aiCrawlerReadiness (0-100).",
    outputSchema: {
      type: "object",
      properties: {
        requestedUrl: { type: "string" },
        finalUrl: { type: "string" },
        status: { type: "number" },
        ttfbMs: { type: "number" },
        redirectChain: { type: "array" },
        securityHeaders: { type: "object" },
        securityScore: { type: "number" },
        metadata: { type: "object" },
        discoveryFiles: { type: "object" },
        aiCrawlerReadiness: { type: "object" },
      },
    },
  },
  {
    id: "url_to_markdown",
    name: "Clean URL to Markdown",
    path: "/v1/markdown",
    method: "GET",
    priceUsd: "$0.005",
    maxAmountRequired: "5000",
    description:
      "Fetches a public URL with SSRF protection and 512 KB cap, strips scripts/styles/nav/footer boilerplate, converts main HTML into clean LLM-ready Markdown, and returns title, description, word count, and deduplicated outbound links.",
    exampleQuery: "?url=https://example.com",
    inputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          format: "uri",
          description: "Public http:// or https:// URL to convert to Markdown.",
        },
      },
      required: ["url"],
      additionalProperties: false,
    },
    outputDescription:
      "JSON object with finalUrl, title, description, markdown, wordCount, charCount, truncated, and deduplicated outboundLinks.",
    outputSchema: {
      type: "object",
      properties: {
        requestedUrl: { type: "string" },
        finalUrl: { type: "string" },
        title: { type: ["string", "null"] },
        description: { type: ["string", "null"] },
        markdown: { type: "string" },
        wordCount: { type: "number" },
        charCount: { type: "number" },
        truncated: { type: "boolean" },
        outboundLinks: { type: "array", items: { type: "string" } },
      },
    },
  },
  {
    id: "dns_whois",
    name: "DNS, RDAP & Email Security Intel",
    path: "/v1/dns-whois",
    method: "GET",
    priceUsd: "$0.005",
    maxAmountRequired: "5000",
    description:
      "Queries Cloudflare DoH for A, AAAA, MX, TXT, NS, CAA, and _dmarc records, parses SPF and DMARC policies, retrieves RDAP registrar/status/date metadata, and computes an email-security score (0-100).",
    exampleQuery: "?domain=cloudflare.com",
    inputSchema: {
      type: "object",
      properties: {
        domain: {
          type: "string",
          description: "Public domain name (e.g. cloudflare.com).",
        },
      },
      required: ["domain"],
      additionalProperties: false,
    },
    outputDescription:
      "JSON report with DNS records, parsed SPF & DMARC policies, RDAP registration/expiry/registrar details, and emailSecurityScore (0-100).",
    outputSchema: {
      type: "object",
      properties: {
        domain: { type: "string" },
        records: { type: "object" },
        spf: { type: "object" },
        dmarc: { type: "object" },
        rdap: { type: "object" },
        emailSecurityScore: { type: "number" },
        emailSecurityBreakdown: { type: "object" },
      },
    },
  },
  {
    id: "github_repo_intel",
    name: "GitHub Repository Due-Diligence",
    path: "/v1/github-repo-intel",
    method: "GET",
    priceUsd: "$0.01",
    maxAmountRequired: "10000",
    description:
      "Retrieves public GitHub repository metadata, recent commits, and releases to generate a structured engineering due-diligence snapshot with freshness, activity tier, and risk signals.",
    exampleQuery: "?repo=cloudflare/workers-sdk",
    inputSchema: {
      type: "object",
      properties: {
        repo: {
          type: "string",
          description: "GitHub repository in owner/repo format (e.g. cloudflare/workers-sdk).",
        },
      },
      required: ["repo"],
      additionalProperties: false,
    },
    outputDescription:
      "JSON engineering due-diligence snapshot including stars, forks, openIssues, license, primaryLanguage, pushedAt freshness, activityTier, recentCommits, recentReleases, and riskSignals.",
    outputSchema: {
      type: "object",
      properties: {
        repo: { type: "string" },
        metrics: { type: "object" },
        timestamps: { type: "object" },
        activityTier: { type: "string" },
        recentCommits: { type: "array" },
        recentReleases: { type: "array" },
        riskSignals: { type: "array", items: { type: "string" } },
      },
    },
  },
  {
    id: "token_check",
    name: "Base Token Contract & Liquidity Check",
    path: "/v1/token-check",
    method: "GET",
    priceUsd: "$0.01",
    maxAmountRequired: "10000",
    description:
      "Inspects an EVM token address on Base mainnet via RPC bytecode & ERC-20 metadata calls plus live DexScreener Base pairs, liquidity USD, 24h volume, price, and automated risk flags.",
    exampleQuery: "?address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913&chain=base",
    inputSchema: {
      type: "object",
      properties: {
        address: {
          type: "string",
          pattern: "^0x[0-9a-fA-F]{40}$",
          description: "20-byte EVM contract address (0x...).",
        },
        chain: {
          type: "string",
          enum: ["base"],
          default: "base",
          description: "Target chain (currently `base`).",
        },
      },
      required: ["address"],
      additionalProperties: false,
    },
    outputDescription:
      "JSON token report with on-chain bytecode presence, ERC-20 name/symbol/decimals/totalSupply, DexScreener Base pairs, liquidityUsd, volume24hUsd, priceUsd, riskFlags, and riskLevel.",
    outputSchema: {
      type: "object",
      properties: {
        address: { type: "string" },
        chain: { type: "string" },
        contract: { type: "object" },
        market: { type: "object" },
        riskFlags: { type: "array", items: { type: "string" } },
        riskLevel: { type: "string" },
      },
    },
  },
  {
    id: "x402_preflight",
    name: "x402 Endpoint Pre-Flight Check",
    path: "/v1/x402-preflight",
    method: "GET",
    priceUsd: "$0.003",
    maxAmountRequired: "3000",
    description:
      "Pre-flight probes a public URL/x402 endpoint with SSRF protection, follows up to 5 redirects, captures latency and HSTS/CSP headers, decodes HTTP 402 PAYMENT-REQUIRED challenges (network, asset, payTo, USD price), and flags safety/pricing warnings.",
    exampleQuery: "?url=https://api.valoire.studio/v1/site-audit",
    inputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          format: "uri",
          description: "Public http:// or https:// URL to pre-flight check.",
        },
      },
      required: ["url"],
      additionalProperties: false,
    },
    outputDescription:
      "JSON pre-flight report with verdict (pass/warn/fail), warnings, redirectChain, securityHeaders, parsed x402 challenge, and latencyMs.",
    outputSchema: {
      type: "object",
      properties: {
        requestedUrl: { type: "string" },
        finalUrl: { type: "string" },
        status: { type: "number" },
        isX402: { type: "boolean" },
        verdict: { type: "string", enum: ["pass", "warn", "fail"] },
        warnings: { type: "array", items: { type: "string" } },
        redirectChain: { type: "array" },
        securityHeaders: { type: "object" },
        x402: { type: ["object", "null"] },
        latencyMs: { type: "number" },
      },
    },
  },
  {
    id: "tx_receipt",
    name: "Base USDC Transaction Receipt Verifier",
    path: "/v1/tx-receipt",
    method: "GET",
    priceUsd: "$0.005",
    maxAmountRequired: "5000",
    description:
      "Verifies a finalized Base mainnet (eip155:8453) transaction via RPC, computes confirmations and status, decodes native Base USDC Transfer logs, and optionally asserts expectedTo recipient and expectedMinUsdc amount.",
    exampleQuery:
      "?tx=0x0000000000000000000000000000000000000000000000000000000000000000",
    inputSchema: {
      type: "object",
      properties: {
        tx: {
          type: "string",
          pattern: "^0x[0-9a-fA-F]{64}$",
          description: "32-byte Base mainnet transaction hash (0x + 64 hex chars).",
        },
        expectedTo: {
          type: "string",
          pattern: "^0x[0-9a-fA-F]{40}$",
          description: "Optional expected USDC recipient address (0x + 40 hex chars).",
        },
        expectedMinUsdc: {
          type: "number",
          minimum: 0,
          description: "Optional minimum expected USDC amount (e.g. 0.01).",
        },
        preflightId: {
          type: "string",
          pattern: "^[0-9a-fA-F-]{36}$",
          description: "Optional anonymous ID from free payment preflight. Links preflight and receipt request counts in Worker logs; it does not affect verification.",
        },
      },
      required: ["tx"],
      additionalProperties: false,
    },
    outputDescription:
      "JSON Base mainnet receipt report with status, blockNumber, confirmations, gasUsed, decoded usdcTransfers, totalUsdcTransferred, and optional assertionPassed/assertionDetails.",
    outputSchema: {
      type: "object",
      properties: {
        txHash: { type: "string" },
        chain: { type: "string" },
        network: { type: "string" },
        status: { type: "string", enum: ["success", "reverted", "not_found"] },
        blockNumber: { type: ["number", "null"] },
        latestBlockNumber: { type: ["number", "null"] },
        confirmations: { type: "number" },
        from: { type: ["string", "null"] },
        to: { type: ["string", "null"] },
        gasUsed: { type: ["number", "null"] },
        usdcTransfers: { type: "array" },
        totalUsdcTransferred: { type: "number" },
        assertionPassed: { type: ["boolean", "null"] },
        assertionDetails: { type: ["object", "null"] },
      },
    },
  },
  {
    id: "prompt_guard",
    name: "Prompt Injection & Unicode Safety Guard",
    path: "/v1/prompt-guard",
    method: "GET",
    additionalMethods: ["POST"],
    priceUsd: "$0.003",
    maxAmountRequired: "3000",
    description:
      "Fast deterministic AI-agent safety scanner for untrusted text/HTML/JSON before LLM ingestion: detects prompt injection, invisible/bidi/tag Unicode spoofing, exposed API keys/private keys/JWTs, and SSRF/local URLs, returning riskScore (0-100) and sanitizedText.",
    exampleQuery: "?text=Hello+world",
    inputSchema: {
      type: "object",
      properties: {
        text: {
          type: "string",
          description: "Untrusted text, HTML, or JSON payload to scan (max 100,000 chars).",
        },
      },
      required: ["text"],
      additionalProperties: false,
    },
    outputDescription:
      "JSON safety report with verdict (safe/warn/block), riskScore (0-100), findings[], sanitizedText (invisible/bidi chars stripped), and scan stats.",
    outputSchema: {
      type: "object",
      properties: {
        verdict: { type: "string", enum: ["safe", "warn", "block"] },
        riskScore: { type: "number" },
        findings: { type: "array" },
        sanitizedText: { type: "string" },
        stats: { type: "object" },
      },
    },
  },
  {
    id: "company_enrich",
    name: "Company & Domain Enrichment",
    path: "/v1/company-enrich",
    method: "GET",
    priceUsd: "$0.015",
    maxAmountRequired: "15000",
    description:
      "Enriches a company domain or URL using live homepage HTML, headers, and Cloudflare DoH: extracts company profile, OpenGraph & JSON-LD Organization metadata, hosting/CDN/framework/email/analytics tech stack, public social profiles, contact emails, key links (/pricing, /about, /careers, /docs, /blog), and confidence score.",
    exampleQuery: "?domain=valoire.studio",
    inputSchema: {
      type: "object",
      properties: {
        domain: {
          type: "string",
          description:
            "Public company domain or URL (e.g. stripe.com or https://www.stripe.com/pricing). Alias: `url`.",
        },
        url: {
          type: "string",
          format: "uri",
          description: "Optional alias for `domain` accepting a full http/https URL or domain.",
        },
      },
      required: ["domain"],
      additionalProperties: false,
    },
    outputDescription:
      "Structured JSON company profile with metadata, jsonLdOrganization, techStack (hostingCdn, frameworks, emailProviders, marketingAnalyticsPayments), socialProfiles, contactEmails, keyLinks, dns, confidence, signals, and enrichedAt timestamp.",
    outputSchema: {
      type: "object",
      properties: {
        domain: { type: "string" },
        requestedInput: { type: "string" },
        company: { type: "object" },
        website: { type: "object" },
        jsonLdOrganization: { type: ["object", "null"] },
        techStack: { type: "object" },
        socialProfiles: { type: "object" },
        contactEmails: { type: "array", items: { type: "string" } },
        keyLinks: { type: "object" },
        dns: { type: "object" },
        confidence: { type: "object" },
        signals: { type: "object" },
        enrichedAt: { type: "string" },
      },
    },
  },
  {
    id: "polymarket_snapshot",
    name: "Polymarket Live Prediction Market Snapshot",
    path: "/v1/polymarket-snapshot",
    method: "GET",
    priceUsd: "$0.003",
    maxAmountRequired: "3000",
    description:
      "Fetches live public Polymarket prediction market data via the Gamma API by search term (`q`) or event/market `slug` (up to 10 markets) and returns an agent-ready JSON snapshot with title, slug, active/closed status, outcome probabilities/prices, 24h volume, liquidity, spread, end date, and canonical Polymarket URL.",
    exampleQuery: "?q=bitcoin&limit=5",
    inputSchema: {
      type: "object",
      properties: {
        q: {
          type: "string",
          description: "Search term to match Polymarket markets (required if `slug` is omitted).",
        },
        slug: {
          type: "string",
          description: "Exact Polymarket market or event slug (required if `q` is omitted).",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 10,
          default: 5,
          description: "Maximum number of markets to return (default 5, max 10).",
        },
      },
      required: [],
      additionalProperties: false,
    },
    outputDescription:
      "JSON Polymarket snapshot containing query metadata, source URL, market count, normalized markets[] (title, slug, status, outcomes with price/probabilityPct, volume24hUsd, liquidityUsd, spread, endDate, canonical url), and fetchedAt timestamp.",
    outputSchema: {
      type: "object",
      properties: {
        query: { type: "object" },
        source: { type: "string" },
        count: { type: "number" },
        markets: { type: "array" },
        fetchedAt: { type: "string" },
      },
    },
  },
  {
    id: "x402_decode",
    name: "x402 Header & EIP-3009 Authorization Decoder",
    path: "/v1/x402-decode",
    method: "GET",
    priceUsd: "$0.002",
    maxAmountRequired: "2000",
    description:
      "Deterministic decoder and diagnostic validator for base64 or JSON x402 headers (v1/v2 PAYMENT-REQUIRED, PAYMENT-SIGNATURE, X-PAYMENT, and EIP-3009 authorizations): parses scheme, CAIP-2 network/chain ID, asset contract, payTo, atomic & human-readable USDC amount, validAfter/validBefore expiration status, nonce format, and structural warnings/errors.",
    exampleQuery: "?header=eyJ4NDAyVmVyc2lvbiI6MX0=",
    inputSchema: {
      type: "object",
      properties: {
        header: {
          type: "string",
          description:
            "Base64, base64url, or raw JSON string from a PAYMENT-REQUIRED, PAYMENT-SIGNATURE, or X-PAYMENT HTTP header.",
        },
      },
      required: ["header"],
      additionalProperties: false,
    },
    outputDescription:
      "JSON diagnostic report with valid boolean, detected format/encoding, x402Version, scheme, network/CAIP-2 chain info, asset, payTo, atomic & USDC amount, accepts[], EIP-3009 authorization timing/nonce diagnostics, signature info, errors[], and warnings[].",
    outputSchema: {
      type: "object",
      properties: {
        valid: { type: "boolean" },
        format: { type: "string" },
        encoding: { type: "string" },
        headerBytes: { type: "number" },
        x402Version: { type: ["number", "null"] },
        scheme: { type: ["string", "null"] },
        network: { type: ["string", "null"] },
        chain: { type: "object" },
        asset: { type: ["string", "null"] },
        isNativeBaseUsdc: { type: "boolean" },
        payTo: { type: ["string", "null"] },
        amount: { type: "object" },
        resource: { type: ["string", "null"] },
        accepts: { type: "array" },
        authorization: { type: ["object", "null"] },
        signature: { type: ["object", "null"] },
        errors: { type: "array", items: { type: "string" } },
        warnings: { type: "array", items: { type: "string" } },
        evaluatedAt: { type: "string" },
      },
    },
  },
] as const;

export function getEndpointById(id: string): PaidEndpointSpec | undefined {
  return PAID_ENDPOINTS.find((e) => e.id === id);
}

export function getEndpointByPath(path: string): PaidEndpointSpec | undefined {
  return PAID_ENDPOINTS.find((e) => e.path === path);
}
