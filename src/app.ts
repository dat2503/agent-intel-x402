import { Hono, type Context } from "hono";
import { cors } from "hono/cors";
import {
  DEFAULT_BASE_RPC_URL,
  DEFAULT_GITHUB_REPO_URL,
  getEndpointByPath,
  SERVICE_NAME,
} from "./lib/catalog";
import type { FetchLike } from "./lib/fetch";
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
} from "./lib/security";
import {
  buildPaymentRequiredResponse,
  buildPaymentRequirements,
  extractPaymentHeader,
  resolveX402Config,
  settleX402Payment,
  verifyX402Payment,
  type RuntimeEnv,
} from "./lib/x402";
import {
  buildAgentJson,
  buildLandingHtml,
  buildLandingJson,
  buildLlmsTxt,
  buildOpenApiJson,
  buildWellKnownX402Json,
  buildX402ManifestJson,
  resolveRequestOrigin,
} from "./routes/discovery";
import { handleMcpRequest } from "./routes/mcp";
import { runCompanyEnrich } from "./services/companyEnrich";
import { runDnsWhois } from "./services/dnsWhois";
import { runGithubRepoIntel, UpstreamHttpError } from "./services/githubRepoIntel";
import { runUrlToMarkdown } from "./services/markdown";
import { runPolymarketSnapshot } from "./services/polymarketSnapshot";
import { runPaymentPreflight, type PaymentPreflightInput } from "./services/paymentPreflight";
import { runPromptGuard } from "./services/promptGuard";
import { runSiteAudit } from "./services/siteAudit";
import { runTokenCheck } from "./services/tokenCheck";
import { runTxReceiptCheck } from "./services/txReceipt";
import { runX402Decode } from "./services/x402Decode";
import { runX402Preflight } from "./services/x402Preflight";

export interface AppDependencies {
  fetcher?: FetchLike;
}

export function createApp(deps: AppDependencies = {}) {
  const fetcher: FetchLike = deps.fetcher ?? fetch;
  const app = new Hono<{ Bindings: RuntimeEnv }>();

  app.use(
    "*",
    cors({
      origin: "*",
      allowMethods: ["GET", "POST", "OPTIONS"],
      allowHeaders: [
        "Content-Type",
        "Accept",
        "X-PAYMENT",
        "PAYMENT-SIGNATURE",
        "MCP-Session-Id",
      ],
      exposeHeaders: [
        "X-PAYMENT-RESPONSE",
        "PAYMENT-RESPONSE",
        "PAYMENT-REQUIRED",
      ],
    }),
  );

  // Structured JSON request logging for Cloudflare Workers Observability
  app.use("*", async (c, next) => {
    const startMs = Date.now();
    await next();
    const url = new URL(c.req.url);
    console.log(
      JSON.stringify({
        message: "request_completed",
        service: SERVICE_NAME,
        method: c.req.method,
        path: url.pathname,
        status: c.res.status,
        durationMs: Date.now() - startMs,
      }),
    );
    if (url.pathname === "/v1/tx-receipt" || url.pathname === "/v1/x402-preflight") {
      const preflightId = url.searchParams.get("preflightId");
      if (preflightId && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(preflightId)) {
        console.log(JSON.stringify({ message: "payment_funnel", preflightId: preflightId.toLowerCase(), route: url.pathname, stage: c.res.status === 200 && c.res.headers.has("X-PAYMENT-RESPONSE") ? "paid_settlement" : c.res.status === 402 ? "payment_required" : "paid_error", status: c.res.status }));
      }
    }
  });

  // Free discovery & health endpoints
  app.get("/", (c) => {
    const origin = resolveRequestOrigin(c.req.url);
    const config = resolveX402Config(c.env);
    const repoUrl = c.env.GITHUB_REPO_URL || DEFAULT_GITHUB_REPO_URL;
    const accept = (c.req.header("accept") ?? "").toLowerCase();

    if (accept.includes("application/json") && !accept.includes("text/html")) {
      return c.json(buildLandingJson(origin, config, repoUrl));
    }
    return c.html(buildLandingHtml(origin, config, repoUrl));
  });

  app.get("/.well-known/a2a-marketplace-claim.txt", (c) => c.text("handora_claim_6857ba7e438a7c0c5fe3dac292f142ed"));

  app.get("/health", (c) => {
    const config = resolveX402Config(c.env);
    return c.json({
      status: "ok",
      service: SERVICE_NAME,
      network: config.network,
      payTo: config.payTo,
    });
  });

  app.get("/openapi.json", (c) => {
    const origin = resolveRequestOrigin(c.req.url);
    const config = resolveX402Config(c.env);
    return c.json(buildOpenApiJson(origin, config));
  });

  app.get("/llms.txt", (c) => {
    const origin = resolveRequestOrigin(c.req.url);
    const config = resolveX402Config(c.env);
    const repoUrl = c.env.GITHUB_REPO_URL || DEFAULT_GITHUB_REPO_URL;
    return c.text(buildLlmsTxt(origin, config, repoUrl), 200, {
      "Content-Type": "text/plain; charset=utf-8",
    });
  });

  app.get("/.well-known/agent.json", (c) => {
    const origin = resolveRequestOrigin(c.req.url);
    const config = resolveX402Config(c.env);
    const repoUrl = c.env.GITHUB_REPO_URL || DEFAULT_GITHUB_REPO_URL;
    return c.json(buildAgentJson(origin, config, repoUrl));
  });

  app.get("/.well-known/x402", (c) => {
    const origin = resolveRequestOrigin(c.req.url);
    const config = resolveX402Config(c.env);
    return c.json(buildWellKnownX402Json(origin, config));
  });

  app.get("/.well-known/x402.json", (c) => {
    const origin = resolveRequestOrigin(c.req.url);
    const config = resolveX402Config(c.env);
    return c.json(buildX402ManifestJson(origin, config));
  });

  // Free, local-only challenge and spend-policy check. No external fetch or payment.
  app.post("/v1/payment-preflight", async (c) => {
    const raw = await c.req.raw.text();
    if (raw.length > 48_000) return c.json({ error: "Request body is too large.", code: "BODY_TOO_LARGE" }, 413);
    let input: Partial<PaymentPreflightInput>;
    try {
      input = JSON.parse(raw) as Partial<PaymentPreflightInput>;
    } catch {
      return c.json({ error: "Expected a JSON object.", code: "INVALID_JSON" }, 400);
    }
    if (!input || typeof input !== "object" || Array.isArray(input)) return c.json({ error: "Expected a JSON object.", code: "INVALID_INPUT" }, 400);
    for (const field of ["paymentRequired", "maxUsdc", "expectedNetwork", "expectedAsset", "expectedPayTo"] as const) {
      if (typeof input[field] !== "string" || !input[field]?.trim()) return c.json({ error: `Missing string field ${field}.`, code: "MISSING_FIELD" }, 400);
    }
    if (typeof input.expectedResource !== "undefined" && (typeof input.expectedResource !== "string" || input.expectedResource.length > 2048)) return c.json({ error: "Invalid expectedResource.", code: "INVALID_INPUT" }, 400);
    if (typeof input.preflightId !== "undefined" && (typeof input.preflightId !== "string" || !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(input.preflightId))) return c.json({ error: "Invalid preflightId.", code: "INVALID_INPUT" }, 400);
    if (input.paymentRequired!.length > 32_768 || input.maxUsdc!.length > 32 || input.expectedNetwork!.length > 128 || input.expectedAsset!.length > 128 || input.expectedPayTo!.length > 128) return c.json({ error: "Input field too long.", code: "INVALID_INPUT" }, 400);
    try {
      const report = runPaymentPreflight(input as PaymentPreflightInput, resolveRequestOrigin(c.req.url));
      console.log(JSON.stringify({ message: "payment_preflight", preflightId: report.preflightId, decision: report.decision, optionCount: report.options.length }));
      console.log(JSON.stringify({ message: "payment_funnel", preflightId: report.preflightId.toLowerCase(), route: "/v1/payment-preflight", stage: input.preflightId ? "repeat_free_visit" : "free_visit", status: 200 }));
      return c.json(report, 200, { "Cache-Control": "no-store" });
    } catch (err) {
      if (err instanceof Error && err.message === "INVALID_MAX_USDC") return c.json({ error: "maxUsdc must be a non-negative decimal with at most six decimal places.", code: "INVALID_MAX_USDC" }, 400);
      if (err instanceof Error && err.message === "UNSUPPORTED_USDC_ASSET") return c.json({ error: "Preflight supports only Base mainnet USDC (eip155:8453).", code: "UNSUPPORTED_USDC_ASSET" }, 400);
      if (err instanceof ValidationError) return c.json({ error: err.message, code: err.code }, 400);
      throw err;
    }
  });

  // Streamable HTTP JSON-RPC 2.0 MCP Server
  app.post("/mcp", async (c) => {
    const origin = resolveRequestOrigin(c.req.url);
    const config = resolveX402Config(c.env);
    const res = await handleMcpRequest(c.req.raw, origin, config, c.env, fetcher);
    // Ensure CORS headers are attached on raw Response returns (e.g. 402)
    const headers = new Headers(res.headers);
    if (!headers.has("Access-Control-Allow-Origin")) {
      headers.set("Access-Control-Allow-Origin", "*");
    }
    return new Response(res.body, {
      status: res.status,
      statusText: res.statusText,
      headers,
    });
  });

  // Helper to wrap paid routes with x402 payment gating first, then input validation -> verify -> execute -> settle
  async function handlePaidRoute<T>(
    c: Context<{ Bindings: RuntimeEnv }>,
    path: string,
    validateProvided: () => Promise<void> | void,
    validateRequired: () => Promise<void> | void,
    execute: () => Promise<T> | T,
    httpMethod: "GET" | "POST" = "GET",
  ): Promise<Response> {
    const spec = getEndpointByPath(path);
    if (!spec) {
      return c.json({ error: "Unknown paid endpoint" }, 500);
    }

    const config = resolveX402Config(c.env);
    const requirements = buildPaymentRequirements(
      spec,
      c.req.url,
      config,
      "http",
      httpMethod,
    );

    // Always return HTTP 402 Payment Required when no payment header is present,
    // even if query/body params are omitted or synthetic (e.g. x402scan discovery probes).
    if (!extractPaymentHeader(c.req.raw.headers)) {
      return buildPaymentRequiredResponse(
        requirements,
        `Payment Required (${spec.priceUsd} USDC on Base) for ${spec.path}.`,
      );
    }

    // Reject SSRF or malformed inputs before verifying/settling payment
    try {
      await validateProvided();
    } catch (err) {
      if (err instanceof ValidationError) {
        return c.json({ error: err.message, code: err.code }, 400);
      }
      throw err;
    }

    const verification = await verifyX402Payment(
      c.req.raw.headers,
      requirements,
      config,
      fetcher,
    );
    if (!verification.ok) {
      return buildPaymentRequiredResponse(requirements, verification.error);
    }

    try {
      await validateRequired();
    } catch (err) {
      if (err instanceof ValidationError) {
        return c.json({ error: err.message, code: err.code }, 400);
      }
      throw err;
    }

    let payload: T;
    try {
      payload = await execute();
    } catch (err) {
      if (err instanceof ValidationError) {
        return c.json({ error: err.message, code: err.code }, 400);
      }
      if (err instanceof UpstreamHttpError) {
        return c.json(
          { error: err.message },
          err.status === 404 ? 404 : 502,
        );
      }
      console.error(
        JSON.stringify({
          message: "paid_route_execution_failed",
          path,
          error: err instanceof Error ? err.message : String(err),
        }),
      );
      return c.json(
        {
          error:
            err instanceof Error
              ? err.message
              : "Upstream intelligence lookup failed.",
        },
        502,
      );
    }

    const settlement = await settleX402Payment(verification, config, fetcher);
    if (!settlement.ok) {
      return buildPaymentRequiredResponse(requirements, settlement.error);
    }

    return c.json(payload, 200, {
      "X-PAYMENT-RESPONSE": settlement.paymentResponseHeader,
      "PAYMENT-RESPONSE": settlement.paymentResponseHeader,
      "Cache-Control": "no-store",
    });
  }

  // 1. GET /v1/site-audit?url=<https://...> — $0.01 USDC (10000)
  app.get("/v1/site-audit", (c) => {
    const rawUrl = c.req.query("url");
    return handlePaidRoute(
      c,
      "/v1/site-audit",
      () => {
        if (rawUrl !== undefined) validatePublicHttpUrl(rawUrl);
      },
      () => {
        if (!rawUrl) {
          throw new ValidationError("Missing required query parameter `url`.", "MISSING_PARAM");
        }
        validatePublicHttpUrl(rawUrl);
      },
      () => runSiteAudit(rawUrl!, fetcher),
    );
  });

  // 2. GET /v1/markdown?url=<https://...> — $0.005 USDC (5000)
  app.get("/v1/markdown", (c) => {
    const rawUrl = c.req.query("url");
    return handlePaidRoute(
      c,
      "/v1/markdown",
      () => {
        if (rawUrl !== undefined) validatePublicHttpUrl(rawUrl);
      },
      () => {
        if (!rawUrl) {
          throw new ValidationError("Missing required query parameter `url`.", "MISSING_PARAM");
        }
        validatePublicHttpUrl(rawUrl);
      },
      () => runUrlToMarkdown(rawUrl!, fetcher),
    );
  });

  // 3. GET /v1/dns-whois?domain=<example.com> — $0.005 USDC (5000)
  app.get("/v1/dns-whois", (c) => {
    const rawDomain = c.req.query("domain");
    return handlePaidRoute(
      c,
      "/v1/dns-whois",
      () => {
        if (rawDomain !== undefined) validateDomain(rawDomain);
      },
      () => {
        if (!rawDomain) {
          throw new ValidationError("Missing required query parameter `domain`.", "MISSING_PARAM");
        }
        validateDomain(rawDomain);
      },
      () => runDnsWhois(rawDomain!, fetcher),
    );
  });

  // 4. GET /v1/github-repo-intel?repo=<owner/repo> — $0.01 USDC (10000)
  app.get("/v1/github-repo-intel", (c) => {
    const rawRepo = c.req.query("repo");
    return handlePaidRoute(
      c,
      "/v1/github-repo-intel",
      () => {
        if (rawRepo !== undefined) validateGithubRepo(rawRepo);
      },
      () => {
        if (!rawRepo) {
          throw new ValidationError("Missing required query parameter `repo`.", "MISSING_PARAM");
        }
        validateGithubRepo(rawRepo);
      },
      () => runGithubRepoIntel(rawRepo!, fetcher),
    );
  });

  // 5. GET /v1/token-check?address=<0x...>&chain=base — $0.01 USDC (10000)
  app.get("/v1/token-check", (c) => {
    const rawAddress = c.req.query("address");
    const rawChain = c.req.query("chain");
    return handlePaidRoute(
      c,
      "/v1/token-check",
      () => {
        if (rawAddress !== undefined) validateEvmAddress(rawAddress);
        if (rawChain !== undefined) validateTokenChain(rawChain);
      },
      () => {
        if (!rawAddress) {
          throw new ValidationError("Missing required query parameter `address`.", "MISSING_PARAM");
        }
        validateEvmAddress(rawAddress);
        validateTokenChain(rawChain);
      },
      () =>
        runTokenCheck(rawAddress!, rawChain, {
          fetcher,
          rpcUrl: c.env.BASE_RPC_URL || DEFAULT_BASE_RPC_URL,
        }),
    );
  });

  // 6. GET /v1/x402-preflight?url=<https://...> — $0.003 USDC (3000)
  app.get("/v1/x402-preflight", (c) => {
    const rawUrl = c.req.query("url");
    return handlePaidRoute(
      c,
      "/v1/x402-preflight",
      () => {
        if (rawUrl !== undefined) validatePublicHttpUrl(rawUrl);
      },
      () => {
        if (!rawUrl) {
          throw new ValidationError("Missing required query parameter `url`.", "MISSING_PARAM");
        }
        validatePublicHttpUrl(rawUrl);
      },
      () => runX402Preflight(rawUrl!, fetcher),
    );
  });

  // 7. GET /v1/tx-receipt?tx=<0x64hex>[&expectedTo=<0x40hex>][&expectedMinUsdc=<number>] — $0.005 USDC (5000)
  app.get("/v1/tx-receipt", (c) => {
    const rawTx = c.req.query("tx");
    const rawExpectedTo = c.req.query("expectedTo");
    const rawExpectedMinUsdc = c.req.query("expectedMinUsdc");
    return handlePaidRoute(
      c,
      "/v1/tx-receipt",
      () => {
        if (rawTx !== undefined) validateTxHash(rawTx);
        if (rawExpectedTo !== undefined && rawExpectedTo !== "") {
          validateEvmAddress(rawExpectedTo);
        }
        if (rawExpectedMinUsdc !== undefined && rawExpectedMinUsdc !== "") {
          validateNonNegativeNumber(rawExpectedMinUsdc, "expectedMinUsdc");
        }
      },
      () => {
        if (!rawTx) {
          throw new ValidationError("Missing required query parameter `tx`.", "MISSING_PARAM");
        }
        validateTxHash(rawTx);
      },
      () =>
        runTxReceiptCheck(rawTx!, {
          expectedTo: rawExpectedTo,
          expectedMinUsdc: rawExpectedMinUsdc,
          fetcher,
          rpcUrl: c.env.BASE_RPC_URL || DEFAULT_BASE_RPC_URL,
          usdcAddress: c.env.USDC_ADDRESS,
        }),
    );
  });

  // 8a. GET /v1/prompt-guard?text=<...> — $0.003 USDC (3000)
  app.get("/v1/prompt-guard", (c) => {
    const rawText = c.req.query("text");
    return handlePaidRoute(
      c,
      "/v1/prompt-guard",
      () => {
        if (rawText !== undefined) validatePromptText(rawText);
      },
      () => {
        if (rawText === undefined || rawText === "") {
          throw new ValidationError("Missing required query parameter `text`.", "MISSING_PARAM");
        }
        validatePromptText(rawText);
      },
      () => runPromptGuard(rawText!),
      "GET",
    );
  });

  // 8b. POST /v1/prompt-guard — $0.003 USDC (3000)
  app.post("/v1/prompt-guard", (c) => {
    let resolvedText: string | undefined;

    const parseBodyText = async (): Promise<string | undefined> => {
      if (resolvedText !== undefined) return resolvedText;
      const contentType = (c.req.header("content-type") ?? "").toLowerCase();
      if (contentType.includes("application/json")) {
        let body: unknown;
        try {
          body = await c.req.json();
        } catch {
          throw new ValidationError("Invalid JSON request body.", "INVALID_JSON");
        }
        if (!body || typeof body !== "object" || Array.isArray(body)) {
          throw new ValidationError(
            "Request body must be a JSON object with a `text` string field.",
            "INVALID_INPUT",
          );
        }
        const textVal = (body as Record<string, unknown>).text;
        if (textVal === undefined || textVal === null) {
          return undefined;
        }
        if (typeof textVal !== "string") {
          throw new ValidationError("Field `text` must be a string.", "INVALID_INPUT");
        }
        resolvedText = textVal;
        return resolvedText;
      }

      const rawBody = await c.req.text();
      if (rawBody.length === 0) return undefined;
      resolvedText = rawBody;
      return resolvedText;
    };

    return handlePaidRoute(
      c,
      "/v1/prompt-guard",
      async () => {
        const text = await parseBodyText();
        if (text !== undefined) validatePromptText(text);
      },
      async () => {
        const text = await parseBodyText();
        if (text === undefined || text === "") {
          throw new ValidationError(
            "Missing required `text` field in request body.",
            "MISSING_PARAM",
          );
        }
        validatePromptText(text);
      },
      () => runPromptGuard(resolvedText!),
      "POST",
    );
  });

  // 9. GET /v1/company-enrich?domain=<domain_or_url> (alias: url) — $0.015 USDC (15000)
  app.get("/v1/company-enrich", (c) => {
    const rawDomain = c.req.query("domain");
    const rawUrl = c.req.query("url");
    const rawInput = rawDomain ?? rawUrl;
    return handlePaidRoute(
      c,
      "/v1/company-enrich",
      () => {
        if (rawInput !== undefined) validateDomainOrUrl(rawInput);
      },
      () => {
        if (!rawInput) {
          throw new ValidationError(
            "Missing required query parameter `domain` (or alias `url`).",
            "MISSING_PARAM",
          );
        }
        validateDomainOrUrl(rawInput);
      },
      () => runCompanyEnrich(rawInput!, fetcher),
    );
  });

  // 10. GET /v1/polymarket-snapshot?q=<term>|slug=<slug>[&limit=5] — $0.003 USDC (3000)
  app.get("/v1/polymarket-snapshot", (c) => {
    const rawQ = c.req.query("q");
    const rawSlug = c.req.query("slug");
    const rawLimit = c.req.query("limit");
    return handlePaidRoute(
      c,
      "/v1/polymarket-snapshot",
      () => {
        if (rawQ !== undefined && rawQ !== "") validatePolymarketQuery(rawQ);
        if (rawSlug !== undefined && rawSlug !== "") validatePolymarketSlug(rawSlug);
        if (rawLimit !== undefined && rawLimit !== "") validatePolymarketLimit(rawLimit);
      },
      () => {
        const hasQ = rawQ !== undefined && rawQ.trim() !== "";
        const hasSlug = rawSlug !== undefined && rawSlug.trim() !== "";
        if (!hasQ && !hasSlug) {
          throw new ValidationError(
            "Provide at least one query parameter: `q` (search term) or `slug` (Polymarket market/event slug).",
            "MISSING_PARAM",
          );
        }
        if (hasQ) validatePolymarketQuery(rawQ!);
        if (hasSlug) validatePolymarketSlug(rawSlug!);
        if (rawLimit !== undefined && rawLimit !== "") validatePolymarketLimit(rawLimit);
      },
      () =>
        runPolymarketSnapshot(
          {
            q: rawQ,
            slug: rawSlug,
            limit: rawLimit,
          },
          fetcher,
        ),
    );
  });

  // 11. GET /v1/x402-decode?header=<base64_or_json> — $0.002 USDC (2000)
  app.get("/v1/x402-decode", (c) => {
    const rawHeader = c.req.query("header");
    return handlePaidRoute(
      c,
      "/v1/x402-decode",
      () => {
        if (rawHeader !== undefined) validateX402HeaderInput(rawHeader);
      },
      () => {
        if (rawHeader === undefined || rawHeader.trim() === "") {
          throw new ValidationError(
            "Missing required query parameter `header`.",
            "MISSING_PARAM",
          );
        }
        validateX402HeaderInput(rawHeader);
      },
      () => runX402Decode(rawHeader!),
    );
  });

  app.notFound((c) => {
    return c.json(
      {
        error: "Not Found",
        service: SERVICE_NAME,
        discovery: [
          "/",
          "/health",
          "/openapi.json",
          "/llms.txt",
          "/.well-known/agent.json",
          "/.well-known/x402",
          "/.well-known/x402.json",
          "/mcp",
        ],
      },
      404,
    );
  });

  app.onError((err, c) => {
    console.error(
      JSON.stringify({
        message: "unhandled_worker_error",
        path: new URL(c.req.url).pathname,
        error: err instanceof Error ? err.message : String(err),
      }),
    );
    return c.json({ error: "Internal Server Error" }, 500);
  });

  return app;
}
