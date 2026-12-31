import {
  DEFAULT_BASE_RPC_URL,
  getEndpointById,
  PAID_ENDPOINTS,
  SERVICE_NAME,
  SERVICE_VERSION,
  type ToolId,
} from "../lib/catalog";
import type { FetchLike } from "../lib/fetch";
import {
  validateDomain,
  validateDomainOrUrl,
  validateEvmAddress,
  validateGithubRepo,
  validateNonNegativeNumber,
  validatePolymarketLimit,
  validatePolymarketQuery,
  validatePolymarketSlug,
  validatePromptText,
  validatePublicHttpUrl,
  validateTokenChain,
  validateTxHash,
  validateX402HeaderInput,
  ValidationError,
} from "../lib/security";
import {
  buildPaymentRequiredResponse,
  buildPaymentRequirements,
  extractPaymentHeader,
  settleX402Payment,
  verifyX402Payment,
  type RuntimeEnv,
  type X402Config,
} from "../lib/x402";
import { runCompanyEnrich } from "../services/companyEnrich";
import { runDnsWhois } from "../services/dnsWhois";
import { runGithubRepoIntel, UpstreamHttpError } from "../services/githubRepoIntel";
import { runUrlToMarkdown } from "../services/markdown";
import { runPolymarketSnapshot } from "../services/polymarketSnapshot";
import { runPromptGuard } from "../services/promptGuard";
import { runSiteAudit } from "../services/siteAudit";
import { runTokenCheck } from "../services/tokenCheck";
import { runTxReceiptCheck } from "../services/txReceipt";
import { runX402Decode } from "../services/x402Decode";
import { runX402Preflight } from "../services/x402Preflight";

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

const MCP_PROTOCOL_VERSION = "2025-03-26";

function jsonRpcResponse(
  id: string | number | null,
  result: unknown,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id,
      result,
    }),
    {
      status: 200,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
        ...extraHeaders,
      },
    },
  );
}

function jsonRpcError(
  id: string | number | null,
  code: number,
  message: string,
  httpStatus = 200,
  data?: unknown,
): Response {
  return new Response(
    JSON.stringify({
      jsonrpc: "2.0",
      id,
      error: data !== undefined ? { code, message, data } : { code, message },
    }),
    {
      status: httpStatus,
      headers: {
        "Content-Type": "application/json; charset=utf-8",
      },
    },
  );
}

function validateToolArguments(
  toolId: ToolId,
  args: Record<string, unknown>,
  requireAll: boolean,
): void {
  switch (toolId) {
    case "site_audit":
    case "url_to_markdown":
    case "x402_preflight": {
      const rawUrl = args.url;
      if (rawUrl === undefined || rawUrl === null || rawUrl === "") {
        if (requireAll) {
          throw new ValidationError("Missing required argument `url`.", "MISSING_PARAM");
        }
        return;
      }
      if (typeof rawUrl !== "string") {
        throw new ValidationError("Argument `url` must be a string.", "INVALID_URL");
      }
      validatePublicHttpUrl(rawUrl);
      return;
    }
    case "dns_whois": {
      const rawDomain = args.domain;
      if (rawDomain === undefined || rawDomain === null || rawDomain === "") {
        if (requireAll) {
          throw new ValidationError("Missing required argument `domain`.", "MISSING_PARAM");
        }
        return;
      }
      if (typeof rawDomain !== "string") {
        throw new ValidationError("Argument `domain` must be a string.", "INVALID_DOMAIN");
      }
      validateDomain(rawDomain);
      return;
    }
    case "github_repo_intel": {
      const rawRepo = args.repo;
      if (rawRepo === undefined || rawRepo === null || rawRepo === "") {
        if (requireAll) {
          throw new ValidationError("Missing required argument `repo`.", "MISSING_PARAM");
        }
        return;
      }
      if (typeof rawRepo !== "string") {
        throw new ValidationError("Argument `repo` must be a string.", "INVALID_REPO");
      }
      validateGithubRepo(rawRepo);
      return;
    }
    case "token_check": {
      const rawAddress = args.address;
      if (rawAddress !== undefined && rawAddress !== null && rawAddress !== "") {
        if (typeof rawAddress !== "string") {
          throw new ValidationError("Argument `address` must be a string.", "INVALID_ADDRESS");
        }
        validateEvmAddress(rawAddress);
      } else if (requireAll) {
        throw new ValidationError("Missing required argument `address`.", "MISSING_PARAM");
      }
      if (args.chain !== undefined && args.chain !== null && args.chain !== "") {
        if (typeof args.chain !== "string") {
          throw new ValidationError("Argument `chain` must be a string.", "INVALID_CHAIN");
        }
        validateTokenChain(args.chain);
      }
      return;
    }
    case "tx_receipt": {
      const rawTx = args.tx;
      if (rawTx !== undefined && rawTx !== null && rawTx !== "") {
        if (typeof rawTx !== "string") {
          throw new ValidationError("Argument `tx` must be a string.", "INVALID_TX_HASH");
        }
        validateTxHash(rawTx);
      } else if (requireAll) {
        throw new ValidationError("Missing required argument `tx`.", "MISSING_PARAM");
      }
      if (
        args.expectedTo !== undefined &&
        args.expectedTo !== null &&
        args.expectedTo !== ""
      ) {
        if (typeof args.expectedTo !== "string") {
          throw new ValidationError(
            "Argument `expectedTo` must be a string.",
            "INVALID_ADDRESS",
          );
        }
        validateEvmAddress(args.expectedTo);
      }
      if (
        args.expectedMinUsdc !== undefined &&
        args.expectedMinUsdc !== null &&
        args.expectedMinUsdc !== ""
      ) {
        if (
          typeof args.expectedMinUsdc !== "number" &&
          typeof args.expectedMinUsdc !== "string"
        ) {
          throw new ValidationError(
            "Argument `expectedMinUsdc` must be a number.",
            "INVALID_NUMBER",
          );
        }
        validateNonNegativeNumber(args.expectedMinUsdc, "expectedMinUsdc");
      }
      return;
    }
    case "prompt_guard": {
      const rawText = args.text;
      if (rawText === undefined || rawText === null || rawText === "") {
        if (requireAll) {
          throw new ValidationError("Missing required argument `text`.", "MISSING_PARAM");
        }
        return;
      }
      if (typeof rawText !== "string") {
        throw new ValidationError("Argument `text` must be a string.", "INVALID_INPUT");
      }
      validatePromptText(rawText);
      return;
    }
    case "company_enrich": {
      const rawInput =
        args.domain !== undefined && args.domain !== null && args.domain !== ""
          ? args.domain
          : args.url;
      if (rawInput === undefined || rawInput === null || rawInput === "") {
        if (requireAll) {
          throw new ValidationError(
            "Missing required argument `domain` (or alias `url`).",
            "MISSING_PARAM",
          );
        }
        return;
      }
      if (typeof rawInput !== "string") {
        throw new ValidationError(
          "Argument `domain` (or `url`) must be a string.",
          "INVALID_DOMAIN",
        );
      }
      validateDomainOrUrl(rawInput);
      return;
    }
    case "polymarket_snapshot": {
      const rawQ = args.q;
      const rawSlug = args.slug;
      const rawLimit = args.limit;
      const hasQ = rawQ !== undefined && rawQ !== null && rawQ !== "";
      const hasSlug = rawSlug !== undefined && rawSlug !== null && rawSlug !== "";

      if (hasQ) {
        if (typeof rawQ !== "string") {
          throw new ValidationError("Argument `q` must be a string.", "INVALID_QUERY");
        }
        validatePolymarketQuery(rawQ);
      }
      if (hasSlug) {
        if (typeof rawSlug !== "string") {
          throw new ValidationError("Argument `slug` must be a string.", "INVALID_SLUG");
        }
        validatePolymarketSlug(rawSlug);
      }
      if (rawLimit !== undefined && rawLimit !== null && rawLimit !== "") {
        if (typeof rawLimit !== "number" && typeof rawLimit !== "string") {
          throw new ValidationError(
            "Argument `limit` must be an integer between 1 and 10.",
            "INVALID_LIMIT",
          );
        }
        validatePolymarketLimit(rawLimit);
      }
      if (requireAll && !hasQ && !hasSlug) {
        throw new ValidationError(
          "Provide at least one argument: `q` (search term) or `slug` (Polymarket market/event slug).",
          "MISSING_PARAM",
        );
      }
      return;
    }
    case "x402_decode": {
      const rawHeader = args.header;
      if (rawHeader === undefined || rawHeader === null || rawHeader === "") {
        if (requireAll) {
          throw new ValidationError("Missing required argument `header`.", "MISSING_PARAM");
        }
        return;
      }
      if (typeof rawHeader !== "string") {
        throw new ValidationError("Argument `header` must be a string.", "INVALID_INPUT");
      }
      validateX402HeaderInput(rawHeader);
      return;
    }
  }
}

async function executeTool(
  toolId: ToolId,
  args: Record<string, unknown>,
  env: RuntimeEnv,
  fetcher: FetchLike,
): Promise<unknown> {
  switch (toolId) {
    case "site_audit":
      return runSiteAudit(String(args.url), fetcher);
    case "url_to_markdown":
      return runUrlToMarkdown(String(args.url), fetcher);
    case "dns_whois":
      return runDnsWhois(String(args.domain), fetcher);
    case "github_repo_intel":
      return runGithubRepoIntel(String(args.repo), fetcher);
    case "token_check":
      return runTokenCheck(
        String(args.address),
        typeof args.chain === "string" ? args.chain : "base",
        {
          fetcher,
          rpcUrl: env.BASE_RPC_URL || DEFAULT_BASE_RPC_URL,
        },
      );
    case "x402_preflight":
      return runX402Preflight(String(args.url), fetcher);
    case "tx_receipt":
      return runTxReceiptCheck(String(args.tx), {
        expectedTo: typeof args.expectedTo === "string" ? args.expectedTo : undefined,
        expectedMinUsdc:
          typeof args.expectedMinUsdc === "number" ||
          typeof args.expectedMinUsdc === "string"
            ? args.expectedMinUsdc
            : undefined,
        fetcher,
        rpcUrl: env.BASE_RPC_URL || DEFAULT_BASE_RPC_URL,
        usdcAddress: env.USDC_ADDRESS,
      });
    case "prompt_guard":
      return runPromptGuard(String(args.text));
    case "company_enrich": {
      const target =
        typeof args.domain === "string" && args.domain.trim()
          ? args.domain
          : String(args.url ?? "");
      return runCompanyEnrich(target, fetcher);
    }
    case "polymarket_snapshot":
      return runPolymarketSnapshot(
        {
          q: typeof args.q === "string" ? args.q : undefined,
          slug: typeof args.slug === "string" ? args.slug : undefined,
          limit:
            typeof args.limit === "number" || typeof args.limit === "string"
              ? args.limit
              : undefined,
        },
        fetcher,
      );
    case "x402_decode":
      return runX402Decode(String(args.header));
  }
}

export async function handleMcpRequest(
  request: Request,
  origin: string,
  config: X402Config,
  env: RuntimeEnv,
  fetcher: FetchLike,
): Promise<Response> {
  let body: JsonRpcRequest;
  try {
    body = (await request.json()) as JsonRpcRequest;
  } catch {
    return jsonRpcError(null, -32700, "Parse error: invalid JSON body.", 400);
  }

  if (!body || typeof body !== "object" || body.jsonrpc !== "2.0" || !body.method) {
    return jsonRpcError(
      body?.id ?? null,
      -32600,
      "Invalid Request: expected JSON-RPC 2.0 payload with `method`.",
      400,
    );
  }

  const id = body.id ?? null;

  if (body.method === "initialize") {
    return jsonRpcResponse(id, {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: {
        tools: { listChanged: false },
      },
      serverInfo: {
        name: SERVICE_NAME,
        version: SERVICE_VERSION,
      },
      instructions:
        "Discovery via tools/list is free. Invoking tools/call requires an x402 Base USDC payment via X-PAYMENT or PAYMENT-SIGNATURE header (calling without payment returns HTTP 402 with exact payment requirements).",
    });
  }

  if (body.method === "notifications/initialized") {
    return new Response(null, { status: 202 });
  }

  if (body.method === "ping") {
    return jsonRpcResponse(id, {});
  }

  if (body.method === "tools/list") {
    return jsonRpcResponse(id, {
      tools: PAID_ENDPOINTS.map((ep) => ({
        name: ep.id,
        description: `${ep.name} (${ep.priceUsd} USDC on Base via x402) — ${ep.description}`,
        inputSchema: ep.inputSchema,
        _meta: {
          x402: {
            scheme: "exact",
            network: config.network,
            asset: config.asset,
            payTo: config.payTo,
            priceUsd: ep.priceUsd,
            x402Version: 2,
            amount: ep.maxAmountRequired,
            maxAmountRequired: ep.maxAmountRequired,
            httpEndpoint: `${origin}${ep.path}`,
          },
        },
      })),
    });
  }

  if (body.method === "tools/call") {
    const params = body.params ?? {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const spec = getEndpointById(toolName);
    if (!spec) {
      return jsonRpcError(id, -32602, `Unknown tool "${toolName}".`, 400);
    }

    const rawArgs = params.arguments;
    const args: Record<string, unknown> =
      rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs)
        ? (rawArgs as Record<string, unknown>)
        : {};

    // Always reject SSRF / malformed arguments before requesting payment
    try {
      validateToolArguments(spec.id, args, false);
    } catch (err) {
      if (err instanceof ValidationError) {
        return jsonRpcError(id, -32602, err.message, 400, { code: err.code });
      }
      throw err;
    }

    const resourceUrl = `${origin}/mcp#tools/${spec.id}`;
    const requirements = buildPaymentRequirements(spec, resourceUrl, config, "mcp");

    if (!extractPaymentHeader(request.headers)) {
      return buildPaymentRequiredResponse(
        requirements,
        `Payment Required (${spec.priceUsd} USDC on Base) to invoke MCP tool "${spec.id}".`,
      );
    }

    const verification = await verifyX402Payment(
      request.headers,
      requirements,
      config,
      fetcher,
    );
    if (!verification.ok) {
      return buildPaymentRequiredResponse(requirements, verification.error);
    }

    // Require all required arguments before executing & settling
    try {
      validateToolArguments(spec.id, args, true);
    } catch (err) {
      if (err instanceof ValidationError) {
        return jsonRpcError(id, -32602, err.message, 400, { code: err.code });
      }
      throw err;
    }

    let toolResult: unknown;
    try {
      toolResult = await executeTool(spec.id, args, env, fetcher);
    } catch (err) {
      if (err instanceof ValidationError) {
        return jsonRpcError(id, -32602, err.message, 400, { code: err.code });
      }
      if (err instanceof UpstreamHttpError) {
        return jsonRpcError(id, -32000, err.message, err.status);
      }
      const message = err instanceof Error ? err.message : "Tool execution failed";
      return jsonRpcError(id, -32000, message, 502);
    }

    const settlement = await settleX402Payment(verification, config, fetcher);
    if (!settlement.ok) {
      return buildPaymentRequiredResponse(requirements, settlement.error, settlement.paymentResponseHeader);
    }

    return jsonRpcResponse(
      id,
      {
        content: [
          {
            type: "text",
            text: JSON.stringify(toolResult, null, 2),
          },
        ],
        structuredContent: toolResult,
        isError: false,
      },
      {
        "X-PAYMENT-RESPONSE": settlement.paymentResponseHeader,
        "PAYMENT-RESPONSE": settlement.paymentResponseHeader,
      },
    );
  }

  return jsonRpcError(id, -32601, `Method not found: ${body.method}`, 404);
}
