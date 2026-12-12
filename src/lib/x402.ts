import {
  DEFAULT_FACILITATOR_URL,
  DEFAULT_NETWORK,
  DEFAULT_PAY_TO,
  DEFAULT_USDC_ADDRESS,
  type PaidEndpointSpec,
} from "./catalog";
import { fetchBoundedJson, type FetchLike } from "./fetch";

export interface X402Config {
  payTo: string;
  network: string;
  asset: string;
  facilitatorUrl: string;
}

export interface PaymentRequirements {
  scheme: "exact";
  network: string;
  maxAmountRequired: string;
  resource: string;
  description: string;
  mimeType: "application/json";
  payTo: string;
  maxTimeoutSeconds: 60;
  asset: string;
  outputSchema: {
    input: {
      type: "http";
      method: "GET" | "POST";
      queryParams?: Record<string, unknown>;
      bodyFields?: Record<string, unknown>;
    };
    output: Record<string, unknown>;
  };
  extra: {
    name: string;
    version: string;
    bazaar: {
      discoverable: true;
      input: Record<string, unknown>;
      output: {
        description: string;
        schema: Record<string, unknown>;
      };
    };
  };
}

export interface PaymentRequiredBody {
  x402Version: 1;
  error: string;
  accepts: [PaymentRequirements];
}

export interface DecodedPaymentPayload {
  x402Version?: number;
  scheme?: string;
  network?: string;
  payload?: unknown;
  [key: string]: unknown;
}

export interface VerifyResponse {
  isValid: boolean;
  invalidReason?: string;
  payer?: string;
}

export interface SettleResponse {
  success: boolean;
  transaction?: string;
  network?: string;
  payer?: string;
  errorReason?: string;
}

export interface PaymentVerificationSuccess {
  ok: true;
  paymentHeaderRaw: string;
  paymentPayload: DecodedPaymentPayload;
  paymentRequirements: PaymentRequirements;
  payer?: string;
}

export interface PaymentVerificationFailure {
  ok: false;
  error: string;
  paymentRequirements: PaymentRequirements;
}

export type RuntimeEnv = { [K in keyof Env]?: string };

export function resolveX402Config(env: RuntimeEnv): X402Config {
  return {
    payTo: env.PAY_TO || DEFAULT_PAY_TO,
    network: env.NETWORK || DEFAULT_NETWORK,
    asset: env.USDC_ADDRESS || DEFAULT_USDC_ADDRESS,
    facilitatorUrl: (env.FACILITATOR_URL || DEFAULT_FACILITATOR_URL).replace(
      /\/+$/,
      "",
    ),
  };
}

export function buildPaymentRequirements(
  spec: PaidEndpointSpec,
  resourceUrl: string,
  config: X402Config,
  transport: "http" | "mcp" = "http",
  httpMethod: "GET" | "POST" = "GET",
): PaymentRequirements {
  return {
    scheme: "exact",
    network: config.network,
    maxAmountRequired: spec.maxAmountRequired,
    resource: resourceUrl,
    description: `${spec.name} (${spec.priceUsd} USDC on Base): ${spec.description}`,
    mimeType: "application/json",
    payTo: config.payTo,
    maxTimeoutSeconds: 60,
    asset: config.asset,
    outputSchema: {
      input:
        transport === "http" && httpMethod === "GET"
          ? {
              type: "http",
              method: "GET",
              queryParams: spec.inputSchema.properties,
            }
          : {
              type: "http",
              method: "POST",
              bodyFields: spec.inputSchema.properties,
            },
      output: spec.outputSchema,
    },
    extra: {
      name: "USD Coin",
      version: "2",
      bazaar: {
        discoverable: true,
        input: spec.inputSchema,
        output: {
          description: spec.outputDescription,
          schema: spec.outputSchema,
        },
      },
    },
  };
}

export function extractPaymentHeader(headers: Headers): string | null {
  const xPayment = headers.get("x-payment")?.trim();
  if (xPayment) return xPayment;
  const paymentSig = headers.get("payment-signature")?.trim();
  if (paymentSig) return paymentSig;
  return null;
}

function encodeBase64Utf8(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function decodeBase64Utf8(input: string): string {
  const normalized = input.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return new TextDecoder("utf-8").decode(bytes);
}

export function decodePaymentHeader(raw: string): DecodedPaymentPayload | null {
  try {
    const trimmed = raw.trim();
    const jsonText = trimmed.startsWith("{") ? trimmed : decodeBase64Utf8(trimmed);
    const parsed: unknown = JSON.parse(jsonText);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return parsed as DecodedPaymentPayload;
  } catch {
    return null;
  }
}

export function buildPaymentRequiredResponse(
  requirements: PaymentRequirements,
  errorMessage = "Payment Required",
): Response {
  const body: PaymentRequiredBody = {
    x402Version: 1,
    error: errorMessage,
    accepts: [requirements],
  };

  // Keep the PAYMENT-REQUIRED header compact (well under 4 KB) to avoid proxy/client
  // header overflow while keeping full outputSchema and Bazaar metadata in the 402 JSON body.
  const compactRequirements = {
    scheme: requirements.scheme,
    network: requirements.network,
    maxAmountRequired: requirements.maxAmountRequired,
    resource: requirements.resource,
    description: requirements.description,
    mimeType: requirements.mimeType,
    payTo: requirements.payTo,
    maxTimeoutSeconds: requirements.maxTimeoutSeconds,
    asset: requirements.asset,
    extra: {
      name: requirements.extra.name,
      version: requirements.extra.version,
    },
  };

  const encodedHeader = encodeBase64Utf8(
    JSON.stringify({
      x402Version: 1,
      error: errorMessage,
      accepts: [compactRequirements],
    }),
  );

  return new Response(JSON.stringify(body, null, 2), {
    status: 402,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "PAYMENT-REQUIRED": encodedHeader,
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers":
        "Content-Type, Accept, X-PAYMENT, PAYMENT-SIGNATURE, MCP-Session-Id",
      "Access-Control-Expose-Headers":
        "X-PAYMENT-RESPONSE, PAYMENT-RESPONSE, PAYMENT-REQUIRED",
    },
  });
}

export async function verifyX402Payment(
  headers: Headers,
  requirements: PaymentRequirements,
  config: X402Config,
  fetcher: FetchLike = fetch,
): Promise<PaymentVerificationSuccess | PaymentVerificationFailure> {
  const rawHeader = extractPaymentHeader(headers);
  if (!rawHeader) {
    return {
      ok: false,
      error: "Payment Required: provide a valid X-PAYMENT or PAYMENT-SIGNATURE header.",
      paymentRequirements: requirements,
    };
  }

  const paymentPayload = decodePaymentHeader(rawHeader);
  if (!paymentPayload) {
    return {
      ok: false,
      error: "Invalid payment header: expected base64-encoded JSON x402 payment payload.",
      paymentRequirements: requirements,
    };
  }

  let verifyRes: {
    ok: boolean;
    status: number;
    data: VerifyResponse | null;
    rawText: string;
  };
  try {
    verifyRes = await fetchBoundedJson<VerifyResponse>(
      `${config.facilitatorUrl}/verify`,
      {
        fetcher,
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          x402Version: paymentPayload.x402Version ?? 1,
          paymentPayload,
          paymentRequirements: requirements,
        }),
        timeoutMs: 15_000,
      },
    );
  } catch (err) {
    return {
      ok: false,
      error: `Facilitator verification request failed: ${err instanceof Error ? err.message : String(err)}`,
      paymentRequirements: requirements,
    };
  }

  if (!verifyRes.ok || !verifyRes.data?.isValid) {
    const reason =
      verifyRes.data?.invalidReason ||
      `Facilitator rejected payment (HTTP ${verifyRes.status})`;
    return {
      ok: false,
      error: `Payment verification failed: ${reason}`,
      paymentRequirements: requirements,
    };
  }

  return {
    ok: true,
    paymentHeaderRaw: rawHeader,
    paymentPayload,
    paymentRequirements: requirements,
    payer: verifyRes.data.payer,
  };
}

export async function settleX402Payment(
  verified: PaymentVerificationSuccess,
  config: X402Config,
  fetcher: FetchLike = fetch,
): Promise<
  | { ok: true; settlement: SettleResponse; paymentResponseHeader: string }
  | { ok: false; error: string }
> {
  let settleRes: {
    ok: boolean;
    status: number;
    data: SettleResponse | null;
    rawText: string;
  };
  try {
    settleRes = await fetchBoundedJson<SettleResponse>(
      `${config.facilitatorUrl}/settle`,
      {
        fetcher,
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          x402Version: verified.paymentPayload.x402Version ?? 1,
          paymentPayload: verified.paymentPayload,
          paymentRequirements: verified.paymentRequirements,
        }),
        timeoutMs: 20_000,
      },
    );
  } catch (err) {
    return {
      ok: false,
      error: `Facilitator settlement request failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (!settleRes.ok || !settleRes.data?.success) {
    const reason =
      settleRes.data?.errorReason ||
      `Facilitator settlement failed (HTTP ${settleRes.status})`;
    return {
      ok: false,
      error: `Payment settlement failed: ${reason}`,
    };
  }

  const receipt = {
    success: true,
    transaction: settleRes.data.transaction ?? "",
    network: settleRes.data.network ?? config.network,
    payer: settleRes.data.payer ?? verified.payer ?? "",
  };

  return {
    ok: true,
    settlement: settleRes.data,
    paymentResponseHeader: encodeBase64Utf8(JSON.stringify(receipt)),
  };
}
