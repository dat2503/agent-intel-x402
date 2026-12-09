export type ToolId =
  | "site_audit"
  | "url_to_markdown"
  | "dns_whois"
  | "github_repo_intel"
  | "token_check";

export interface PaidEndpointSpec {
  id: ToolId;
  name: string;
  path: string;
  method: "GET";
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
] as const;

export function getEndpointById(id: string): PaidEndpointSpec | undefined {
  return PAID_ENDPOINTS.find((e) => e.id === id);
}

export function getEndpointByPath(path: string): PaidEndpointSpec | undefined {
  return PAID_ENDPOINTS.find((e) => e.path === path);
}
