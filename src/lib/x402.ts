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
  amount: string;
  payTo: string;
  maxTimeoutSeconds: 60;
  asset: string;
  extra: { name: string; version: string };
}

export interface PaymentOffer {
  resource: { url: string; description: string; mimeType: "application/json" };
  accepts: [PaymentRequirements];
  // Discovery metadata stays outside the requirements echoed by clients.
  outputSchema: { input: Record<string, unknown>; output: PaidEndpointSpec["outputSchema"] };
  bazaar: {
    discoverable: true;
    input: PaidEndpointSpec["inputSchema"];
    output: { description: string; schema: PaidEndpointSpec["outputSchema"] };
  };
}

export interface PaymentRequiredBody extends PaymentOffer {
  x402Version: 2;
  error: string;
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
  request: {
    x402Version: 1 | 2;
    paymentPayload: DecodedPaymentPayload;
    paymentRequirements: PaymentRequirements | ReturnType<typeof legacyRequirements>;
  };
  payer?: string;
}

export interface PaymentVerificationFailure {
  ok: false;
  error: string;
  paymentRequirements: PaymentOffer;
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
): PaymentOffer {
  return {
    resource: {
      url: resourceUrl,
      description: `${spec.name} (${spec.priceUsd} USDC on Base): ${spec.description}`,
      mimeType: "application/json",
    },
    accepts: [{
      scheme: "exact",
      network: config.network,
      amount: spec.maxAmountRequired,
      payTo: config.payTo,
      maxTimeoutSeconds: 60,
      asset: config.asset,
      extra: { name: "USD Coin", version: "2" },
    }],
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
    bazaar: {
      discoverable: true,
      input: spec.inputSchema,
      output: { description: spec.outputDescription, schema: spec.outputSchema },
    },
  };
}

function legacyRequirements(offer: PaymentOffer) {
  const { amount, extra, ...common } = offer.accepts[0];
  return {
    ...common,
    maxAmountRequired: amount,
    resource: offer.resource.url,
    description: offer.resource.description,
    mimeType: offer.resource.mimeType,
    outputSchema: offer.outputSchema,
    extra: { ...extra, bazaar: offer.bazaar },
  };
}

function matchesAccepted(value: unknown, expected: PaymentRequirements): boolean {
  if (!value || typeof value !== "object") return false;
  const choice = value as Partial<PaymentRequirements>;
  return choice.scheme === expected.scheme &&
    choice.network === expected.network &&
    choice.amount === expected.amount &&
    choice.asset === expected.asset &&
    choice.payTo === expected.payTo &&
    choice.maxTimeoutSeconds === expected.maxTimeoutSeconds &&
    choice.extra?.name === expected.extra.name &&
    choice.extra.version === expected.extra.version &&
    Object.keys(choice.extra).length === Object.keys(expected.extra).length;
}

export function extractPaymentHeader(headers: Headers): string | null {
  return headers.get("payment-signature")?.trim() || headers.get("x-payment")?.trim() || null;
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
  requirements: PaymentOffer,
  errorMessage = "Payment Required",
  settlementHeader?: string,
): Response {
  const body: PaymentRequiredBody = {
    x402Version: 2,
    error: errorMessage,
    ...requirements,
  };
  const { x402Version, error, resource, accepts } = body;
  const encodedHeader = encodeBase64Utf8(JSON.stringify({ x402Version, error, resource, accepts }));

  return new Response(JSON.stringify(body, null, 2), {
    status: 402,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "PAYMENT-REQUIRED": encodedHeader,
      ...(settlementHeader && { "PAYMENT-RESPONSE": settlementHeader }),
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
  requirements: PaymentOffer,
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

  const version = paymentPayload.x402Version;
  if ((version !== 1 && version !== 2) ||
      !paymentPayload.payload || typeof paymentPayload.payload !== "object" ||
      Array.isArray(paymentPayload.payload) ||
      (version === 2 && !matchesAccepted(paymentPayload.accepted, requirements.accepts[0]))) {
    return {
      ok: false,
      error: "Invalid payment payload or payment requirements mismatch.",
      paymentRequirements: requirements,
    };
  }

  // Both facilitator calls must use the same server-priced offer.
  const request: PaymentVerificationSuccess["request"] = {
    x402Version: version,
    paymentPayload,
    paymentRequirements: version === 2 ? requirements.accepts[0] : legacyRequirements(requirements),
  };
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
        body: JSON.stringify(request),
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

  if (!verifyRes.ok || verifyRes.data?.isValid !== true) {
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
    request,
    payer: verifyRes.data.payer,
  };
}

export async function settleX402Payment(
  verified: PaymentVerificationSuccess,
  config: X402Config,
  fetcher: FetchLike = fetch,
): Promise<
  | { ok: true; settlement: SettleResponse; paymentResponseHeader: string }
  | { ok: false; error: string; paymentResponseHeader?: string }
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
        body: JSON.stringify(verified.request),
        timeoutMs: 20_000,
      },
    );
  } catch (err) {
    return {
      ok: false,
      error: `Facilitator settlement request failed: ${err instanceof Error ? err.message : String(err)}`,
    };
  }

  if (!settleRes.ok || settleRes.data?.success !== true) {
    const reason =
      settleRes.data?.errorReason ||
      `Facilitator settlement failed (HTTP ${settleRes.status})`;
    return {
      ok: false,
      error: `Payment settlement failed: ${reason}`,
      paymentResponseHeader: encodeBase64Utf8(JSON.stringify({
        success: false,
        errorReason: reason,
        transaction: settleRes.data?.transaction ?? "",
        network: settleRes.data?.network ?? config.network,
        payer: settleRes.data?.payer ?? verified.payer,
      })),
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
