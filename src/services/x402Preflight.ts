import {
  DEFAULT_TIMEOUT_MS,
  MAX_REDIRECTS,
  readBodyBounded,
  USER_AGENT,
  type FetchLike,
} from "../lib/fetch";
import { validatePublicHttpUrl, ValidationError } from "../lib/security";

export interface PreflightRedirectHop {
  url: string;
  status: number;
  location: string;
  latencyMs: number;
}

export interface ParsedX402Accept {
  scheme: string | null;
  network: string | null;
  asset: string | null;
  payTo: string | null;
  maxAmountRequired: string | null;
  amount: string | null;
  priceUsd: number | null;
}

export interface ParsedX402Challenge {
  detected: boolean;
  x402Version: number | null;
  source: "header" | "body" | "both" | "none";
  paymentRequiredHeaderBytes: number | null;
  error: string | null;
  accepts: ParsedX402Accept[];
}

export interface X402PreflightReport {
  requestedUrl: string;
  finalUrl: string;
  status: number;
  isX402: boolean;
  verdict: "pass" | "warn" | "fail";
  warnings: string[];
  redirectChain: PreflightRedirectHop[];
  securityHeaders: {
    strictTransportSecurity: string | null;
    contentSecurityPolicy: string | null;
  };
  x402: ParsedX402Challenge | null;
  latencyMs: number;
}

const MAX_PREFLIGHT_BODY_BYTES = 128 * 1024; // 128 KB is plenty for 402 JSON / headers

function decodeBase64Json(raw: string): Record<string, unknown> | null {
  try {
    const trimmed = raw.trim();
    const jsonText = trimmed.startsWith("{")
      ? trimmed
      : (() => {
          const normalized = trimmed.replace(/-/g, "+").replace(/_/g, "/");
          const padded =
            normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
          const binary = atob(padded);
          const bytes = new Uint8Array(binary.length);
          for (let i = 0; i < binary.length; i++) {
            bytes[i] = binary.charCodeAt(i);
          }
          return new TextDecoder("utf-8").decode(bytes);
        })();
    const parsed: unknown = JSON.parse(jsonText);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

function parseJsonObject(raw: string): Record<string, unknown> | null {
  try {
    const trimmed = raw.trim();
    if (!trimmed.startsWith("{")) return null;
    const parsed: unknown = JSON.parse(trimmed);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

function parseUsdcAtomicToUsd(rawAmount: string | null): number | null {
  if (!rawAmount || !/^\d+$/.test(rawAmount.trim())) {
    return null;
  }
  const num = Number(rawAmount.trim());
  if (!Number.isFinite(num)) return null;
  return Math.round((num / 1_000_000) * 1_000_000) / 1_000_000;
}

function parseAcceptItem(item: unknown): ParsedX402Accept | null {
  if (!item || typeof item !== "object" || Array.isArray(item)) {
    return null;
  }
  const obj = item as Record<string, unknown>;
  const maxAmountRequired =
    typeof obj.maxAmountRequired === "string"
      ? obj.maxAmountRequired
      : typeof obj.maxAmountRequired === "number"
        ? String(obj.maxAmountRequired)
        : null;
  const amount =
    typeof obj.amount === "string"
      ? obj.amount
      : typeof obj.amount === "number"
        ? String(obj.amount)
        : maxAmountRequired;

  const effectiveAmount = maxAmountRequired ?? amount;
  return {
    scheme: typeof obj.scheme === "string" ? obj.scheme : null,
    network: typeof obj.network === "string" ? obj.network : null,
    asset: typeof obj.asset === "string" ? obj.asset : null,
    payTo: typeof obj.payTo === "string" && obj.payTo.trim() ? obj.payTo.trim() : null,
    maxAmountRequired,
    amount,
    priceUsd: parseUsdcAtomicToUsd(effectiveAmount),
  };
}

export function parseX402Challenge(
  paymentRequiredHeader: string | null,
  bodyText: string,
): ParsedX402Challenge {
  const headerObj = paymentRequiredHeader
    ? decodeBase64Json(paymentRequiredHeader)
    : null;
  const bodyObj = parseJsonObject(bodyText);

  const source: ParsedX402Challenge["source"] =
    headerObj && bodyObj
      ? "both"
      : headerObj
        ? "header"
        : bodyObj
          ? "body"
          : "none";

  const primary = bodyObj ?? headerObj;
  const secondary = bodyObj ? headerObj : null;

  const rawVersion = primary?.x402Version ?? secondary?.x402Version;
  const x402Version =
    typeof rawVersion === "number" && Number.isFinite(rawVersion)
      ? rawVersion
      : null;

  const rawError = primary?.error ?? secondary?.error;
  const error = typeof rawError === "string" ? rawError : null;

  const rawAccepts = Array.isArray(primary?.accepts)
    ? primary.accepts
    : Array.isArray(secondary?.accepts)
      ? secondary.accepts
      : [];

  const accepts = rawAccepts
    .map(parseAcceptItem)
    .filter((a): a is ParsedX402Accept => a !== null);

  return {
    detected: source !== "none" && (accepts.length > 0 || x402Version !== null),
    x402Version,
    source,
    paymentRequiredHeaderBytes: paymentRequiredHeader
      ? new TextEncoder().encode(paymentRequiredHeader).byteLength
      : null,
    error,
    accepts,
  };
}

export async function runX402Preflight(
  rawUrl: string,
  fetcher: FetchLike = fetch,
): Promise<X402PreflightReport> {
  const initialUrl = validatePublicHttpUrl(rawUrl);
  let currentUrl = initialUrl;
  const redirectChain: PreflightRedirectHop[] = [];
  const totalStartMs = Date.now();

  let finalResponse: Response | null = null;

  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const hopStartMs = Date.now();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), DEFAULT_TIMEOUT_MS);

    let response: Response;
    try {
      response = await fetcher(currentUrl.toString(), {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "User-Agent": USER_AGENT,
          Accept: "application/json, text/html;q=0.9, */*;q=0.8",
        },
      });
    } catch (err) {
      clearTimeout(timer);
      if (err instanceof Error && err.name === "AbortError") {
        throw new Error(`Upstream request timed out after ${DEFAULT_TIMEOUT_MS}ms`);
      }
      throw new Error(
        `Upstream fetch failed: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    const hopLatencyMs = Math.max(0, Date.now() - hopStartMs);

    if (
      response.status >= 300 &&
      response.status < 400 &&
      response.headers.get("location")
    ) {
      clearTimeout(timer);
      await response.body?.cancel().catch(() => {});

      const location = response.headers.get("location")!;
      redirectChain.push({
        url: currentUrl.toString(),
        status: response.status,
        location,
        latencyMs: hopLatencyMs,
      });

      if (hop === MAX_REDIRECTS) {
        throw new Error(`Exceeded maximum redirects (${MAX_REDIRECTS})`);
      }

      let nextUrl: URL;
      try {
        nextUrl = new URL(location, currentUrl);
      } catch {
        throw new ValidationError(
          `Invalid redirect location "${location}"`,
          "INVALID_REDIRECT",
        );
      }

      currentUrl = validatePublicHttpUrl(nextUrl.toString());
      continue;
    }

    clearTimeout(timer);
    finalResponse = response;
    break;
  }

  if (!finalResponse) {
    throw new Error(`Exceeded maximum redirects (${MAX_REDIRECTS})`);
  }

  const isX402 = finalResponse.status === 402;
  let bodyText = "";
  if (isX402) {
    const read = await readBodyBounded(finalResponse, MAX_PREFLIGHT_BODY_BYTES);
    bodyText = read.text;
  } else {
    await finalResponse.body?.cancel().catch(() => {});
  }

  const latencyMs = Math.max(0, Date.now() - totalStartMs);
  const securityHeaders = {
    strictTransportSecurity: finalResponse.headers.get("strict-transport-security"),
    contentSecurityPolicy: finalResponse.headers.get("content-security-policy"),
  };

  const warnings: string[] = [];
  let hasFail = false;

  if (initialUrl.protocol !== "https:" || currentUrl.protocol !== "https:") {
    warnings.push("NON_HTTPS");
  }

  if (initialUrl.hostname.toLowerCase() !== currentUrl.hostname.toLowerCase()) {
    warnings.push("CROSS_HOST_REDIRECT");
  }

  let x402: ParsedX402Challenge | null = null;
  if (isX402) {
    const prHeader = finalResponse.headers.get("payment-required");
    x402 = parseX402Challenge(prHeader, bodyText);

    if (x402.accepts.length === 0) {
      warnings.push("MISSING_X402_ACCEPTS");
      hasFail = true;
    } else {
      if (x402.accepts.some((a) => !a.payTo)) {
        warnings.push("MISSING_PAY_TO");
        hasFail = true;
      }
      if (x402.accepts.some((a) => a.priceUsd !== null && a.priceUsd > 1.0)) {
        warnings.push("PRICE_EXCEEDS_1_USD");
      }
    }

    if (
      x402.paymentRequiredHeaderBytes !== null &&
      x402.paymentRequiredHeaderBytes > 4096
    ) {
      warnings.push("LARGE_PAYMENT_REQUIRED_HEADER");
    }
  } else if (finalResponse.status >= 400) {
    warnings.push(`UNEXPECTED_HTTP_${finalResponse.status}`);
    hasFail = true;
  }

  const verdict: "pass" | "warn" | "fail" = hasFail
    ? "fail"
    : warnings.length > 0
      ? "warn"
      : "pass";

  return {
    requestedUrl: initialUrl.toString(),
    finalUrl: currentUrl.toString(),
    status: finalResponse.status,
    isX402,
    verdict,
    warnings,
    redirectChain,
    securityHeaders,
    x402,
    latencyMs,
  };
}
