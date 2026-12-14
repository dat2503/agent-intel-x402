import { DEFAULT_USDC_ADDRESS } from "../lib/catalog";
import { validateX402HeaderInput } from "../lib/security";

export type X402HeaderFormat =
  | "payment_required_v1"
  | "payment_required_v2"
  | "payment_signature_v1"
  | "payment_signature_v2"
  | "payment_response"
  | "unknown";

export type X402InputEncoding = "json" | "base64" | "base64url";

export interface DecodedChainInfo {
  raw: string | null;
  caip2: string | null;
  namespace: string | null;
  chainId: number | null;
  name: string | null;
  isBaseMainnet: boolean;
  isTestnet: boolean;
}

export interface DecodedAmount {
  atomic: string | null;
  usdc: number | null;
  formattedUsdc: string | null;
}

export interface DecodedAcceptOption {
  scheme: string | null;
  network: string | null;
  chain: DecodedChainInfo;
  asset: string | null;
  isNativeBaseUsdc: boolean;
  payTo: string | null;
  amount: DecodedAmount;
  resource: string | null;
  description: string | null;
  maxTimeoutSeconds: number | null;
  extra: Record<string, unknown> | null;
}

export interface DecodedTimestamp {
  raw: string | null;
  unix: number | null;
  iso: string | null;
}

export interface DecodedEip3009Authorization {
  from: string | null;
  to: string | null;
  value: DecodedAmount;
  validAfter: DecodedTimestamp & {
    isNotYetValid: boolean;
  };
  validBefore: DecodedTimestamp & {
    isExpired: boolean;
    secondsRemaining: number | null;
  };
  validityWindowSeconds: number | null;
  nonce: {
    raw: string | null;
    isValidBytes32: boolean;
    byteLength: number | null;
  };
}

export interface DecodedSignatureInfo {
  present: boolean;
  isHex: boolean;
  byteLength: number | null;
  isStandardEcdsa65Bytes: boolean;
  prefix: string | null;
}

export interface X402DecodeReport {
  valid: boolean;
  format: X402HeaderFormat;
  encoding: X402InputEncoding;
  headerBytes: number;
  x402Version: number | null;
  scheme: string | null;
  network: string | null;
  chain: DecodedChainInfo;
  asset: string | null;
  isNativeBaseUsdc: boolean;
  payTo: string | null;
  amount: DecodedAmount;
  resource: string | null;
  accepts: DecodedAcceptOption[];
  authorization: DecodedEip3009Authorization | null;
  signature: DecodedSignatureInfo | null;
  errors: string[];
  warnings: string[];
  evaluatedAt: string;
}

const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const BYTES32_HEX_RE = /^0x[0-9a-fA-F]{64}$/;
const HEX_STRING_RE = /^0x[0-9a-fA-F]+$/;

const KNOWN_EVM_CHAINS: Record<number, { name: string; isTestnet: boolean }> = {
  1: { name: "Ethereum Mainnet", isTestnet: false },
  10: { name: "OP Mainnet", isTestnet: false },
  137: { name: "Polygon PoS", isTestnet: false },
  8453: { name: "Base Mainnet", isTestnet: false },
  42161: { name: "Arbitrum One", isTestnet: false },
  43114: { name: "Avalanche C-Chain", isTestnet: false },
  11155111: { name: "Ethereum Sepolia", isTestnet: true },
  84532: { name: "Base Sepolia", isTestnet: true },
  421614: { name: "Arbitrum Sepolia", isTestnet: true },
  80002: { name: "Polygon Amoy", isTestnet: true },
};

const NETWORK_ALIASES: Record<string, { caip2: string; chainId: number | null; name: string; isTestnet: boolean }> = {
  base: { caip2: "eip155:8453", chainId: 8453, name: "Base Mainnet", isTestnet: false },
  "base-mainnet": { caip2: "eip155:8453", chainId: 8453, name: "Base Mainnet", isTestnet: false },
  "base-sepolia": { caip2: "eip155:84532", chainId: 84532, name: "Base Sepolia", isTestnet: true },
  ethereum: { caip2: "eip155:1", chainId: 1, name: "Ethereum Mainnet", isTestnet: false },
  "ethereum-sepolia": { caip2: "eip155:11155111", chainId: 11155111, name: "Ethereum Sepolia", isTestnet: true },
  polygon: { caip2: "eip155:137", chainId: 137, name: "Polygon PoS", isTestnet: false },
  arbitrum: { caip2: "eip155:42161", chainId: 42161, name: "Arbitrum One", isTestnet: false },
  optimism: { caip2: "eip155:10", chainId: 10, name: "OP Mainnet", isTestnet: false },
  avalanche: { caip2: "eip155:43114", chainId: 43114, name: "Avalanche C-Chain", isTestnet: false },
  solana: {
    caip2: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
    chainId: null,
    name: "Solana Mainnet",
    isTestnet: false,
  },
  "solana-devnet": {
    caip2: "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1",
    chainId: null,
    name: "Solana Devnet",
    isTestnet: true,
  },
};

function stripOptionalHeaderNamePrefix(raw: string): string {
  return raw.replace(
    /^(?:x-payment|payment-signature|payment-required|payment-response|x-payment-response)\s*:\s*/i,
    "",
  );
}

function decodeBase64Utf8Strict(raw: string): {
  text: string;
  encoding: "base64" | "base64url";
} {
  const compact = raw.replace(/\s+/g, "");
  const isUrlSafe = /[-_]/.test(compact) || compact.length % 4 !== 0;
  const normalized = compact.replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized) || normalized.length === 0) {
    throw new Error("Input is neither valid JSON nor valid base64.");
  }
  const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return {
    text: new TextDecoder("utf-8").decode(bytes),
    encoding: isUrlSafe ? "base64url" : "base64",
  };
}

export function parseNetworkInfo(rawNetwork: string | null): DecodedChainInfo {
  if (!rawNetwork || !rawNetwork.trim()) {
    return {
      raw: null,
      caip2: null,
      namespace: null,
      chainId: null,
      name: null,
      isBaseMainnet: false,
      isTestnet: false,
    };
  }

  const trimmed = rawNetwork.trim();
  const lower = trimmed.toLowerCase();

  // CAIP-2 EVM format: eip155:<chainId>
  const evmMatch = /^eip155:(\d+)$/i.exec(trimmed);
  if (evmMatch) {
    const chainId = Number(evmMatch[1]);
    const known = KNOWN_EVM_CHAINS[chainId];
    return {
      raw: trimmed,
      caip2: `eip155:${chainId}`,
      namespace: "eip155",
      chainId,
      name: known?.name ?? `EVM Chain ${chainId}`,
      isBaseMainnet: chainId === 8453,
      isTestnet: known?.isTestnet ?? false,
    };
  }

  // Generic CAIP-2 format: <namespace>:<reference>
  const caipMatch = /^([a-z0-9-]{3,8}):([A-Za-z0-9_-]{1,64})$/.exec(trimmed);
  if (caipMatch) {
    const namespace = caipMatch[1].toLowerCase();
    const isSolanaDevnet =
      namespace === "solana" && caipMatch[2] === "EtWTRABZaYq6iMfeYKouRu166VU2xqa1";
    const isSolanaMainnet =
      namespace === "solana" && caipMatch[2] === "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
    return {
      raw: trimmed,
      caip2: trimmed,
      namespace,
      chainId: null,
      name: isSolanaMainnet
        ? "Solana Mainnet"
        : isSolanaDevnet
          ? "Solana Devnet"
          : `${namespace} (${caipMatch[2]})`,
      isBaseMainnet: false,
      isTestnet: isSolanaDevnet,
    };
  }

  // Legacy human-readable alias (e.g. "base", "base-sepolia")
  const alias = NETWORK_ALIASES[lower];
  if (alias) {
    return {
      raw: trimmed,
      caip2: alias.caip2,
      namespace: alias.caip2.split(":")[0] ?? null,
      chainId: alias.chainId,
      name: alias.name,
      isBaseMainnet: alias.chainId === 8453,
      isTestnet: alias.isTestnet,
    };
  }

  return {
    raw: trimmed,
    caip2: null,
    namespace: null,
    chainId: null,
    name: null,
    isBaseMainnet: false,
    isTestnet: false,
  };
}

export function decodeUsdcAmount(raw: unknown): DecodedAmount {
  const str =
    typeof raw === "string"
      ? raw.trim()
      : typeof raw === "number" && Number.isFinite(raw)
        ? String(Math.trunc(raw))
        : null;

  if (!str || !/^\d+$/.test(str)) {
    return { atomic: str, usdc: null, formattedUsdc: null };
  }

  try {
    const atomicBig = BigInt(str);
    const whole = atomicBig / 1_000_000n;
    const frac = atomicBig % 1_000_000n;
    const fracPadded = frac.toString().padStart(6, "0");
    const trimmedFrac = fracPadded.replace(/0+$/, "");
    const humanStr = trimmedFrac ? `${whole}.${trimmedFrac}` : `${whole}`;
    const usdc = Number(humanStr);
    const formattedUsdc = `$${whole}.${fracPadded.replace(/0+$/, "").padEnd(2, "0")} USDC`;
    return {
      atomic: str,
      usdc: Number.isFinite(usdc) ? usdc : null,
      formattedUsdc,
    };
  } catch {
    return { atomic: str, usdc: null, formattedUsdc: null };
  }
}

function asRecord(value: unknown): Record<string, unknown> | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    return null;
  }
  return value as Record<string, unknown>;
}

function asNonEmptyString(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function parseUnixTimestamp(raw: unknown): DecodedTimestamp {
  const rawStr =
    typeof raw === "string"
      ? raw.trim()
      : typeof raw === "number" && Number.isFinite(raw)
        ? String(Math.trunc(raw))
        : null;

  if (!rawStr || !/^\d+$/.test(rawStr)) {
    return { raw: rawStr, unix: null, iso: null };
  }

  const unix = Number(rawStr);
  if (!Number.isSafeInteger(unix)) {
    return { raw: rawStr, unix: null, iso: null };
  }

  // Handle reasonable epoch range (0 to year 9999)
  const date = new Date(unix * 1000);
  const iso = Number.isNaN(date.getTime()) ? null : date.toISOString();
  return { raw: rawStr, unix, iso };
}

function parseResourceField(raw: unknown): string | null {
  if (typeof raw === "string" && raw.trim()) {
    return raw.trim();
  }
  const obj = asRecord(raw);
  if (obj) {
    return asNonEmptyString(obj.url);
  }
  return null;
}

function parseAcceptOption(item: unknown, rootResource: string | null): DecodedAcceptOption | null {
  const obj = asRecord(item);
  if (!obj) return null;

  const scheme = asNonEmptyString(obj.scheme);
  const network = asNonEmptyString(obj.network);
  const chain = parseNetworkInfo(network);
  const asset = asNonEmptyString(obj.asset);
  const payTo = asNonEmptyString(obj.payTo);
  const rawAmount = obj.maxAmountRequired ?? obj.amount;
  const amount = decodeUsdcAmount(rawAmount);
  const resource = parseResourceField(obj.resource) ?? rootResource;
  const description = asNonEmptyString(obj.description);
  const maxTimeoutSeconds =
    typeof obj.maxTimeoutSeconds === "number" && Number.isFinite(obj.maxTimeoutSeconds)
      ? obj.maxTimeoutSeconds
      : null;
  const extra = asRecord(obj.extra);

  return {
    scheme,
    network,
    chain,
    asset,
    isNativeBaseUsdc:
      asset !== null && asset.toLowerCase() === DEFAULT_USDC_ADDRESS.toLowerCase(),
    payTo,
    amount,
    resource,
    description,
    maxTimeoutSeconds,
    extra,
  };
}

function decodeSignatureInfo(rawSig: unknown): DecodedSignatureInfo {
  const sig = asNonEmptyString(rawSig);
  if (!sig) {
    return {
      present: false,
      isHex: false,
      byteLength: null,
      isStandardEcdsa65Bytes: false,
      prefix: null,
    };
  }

  const isHex = HEX_STRING_RE.test(sig) && (sig.length - 2) % 2 === 0;
  const byteLength = isHex ? (sig.length - 2) / 2 : null;
  return {
    present: true,
    isHex,
    byteLength,
    isStandardEcdsa65Bytes: byteLength === 65,
    prefix: sig.length > 18 ? `${sig.slice(0, 14)}...${sig.slice(-4)}` : sig,
  };
}

function detectFormat(obj: Record<string, unknown>, version: number | null): X402HeaderFormat {
  if (Array.isArray(obj.accepts)) {
    return version === 2 ? "payment_required_v2" : "payment_required_v1";
  }

  const payload = asRecord(obj.payload);
  const accepted = asRecord(obj.accepted);
  if (payload || accepted) {
    if (version === 2 || accepted) {
      return "payment_signature_v2";
    }
    return "payment_signature_v1";
  }

  if (typeof obj.success === "boolean" && ("transaction" in obj || "payer" in obj)) {
    return "payment_response";
  }

  return "unknown";
}

function addUnique(list: string[], code: string): void {
  if (!list.includes(code)) {
    list.push(code);
  }
}

export function runX402Decode(
  rawHeader: string,
  options: { nowSeconds?: number } = {},
): X402DecodeReport {
  const validated = validateX402HeaderInput(rawHeader);
  const cleaned = stripOptionalHeaderNamePrefix(validated).trim();
  const headerBytes = new TextEncoder().encode(cleaned).byteLength;
  const nowSeconds =
    options.nowSeconds !== undefined
      ? Math.floor(options.nowSeconds)
      : Math.floor(Date.now() / 1000);
  const evaluatedAt = new Date(nowSeconds * 1000).toISOString();

  const errors: string[] = [];
  const warnings: string[] = [];

  if (headerBytes > 4096) {
    addUnique(warnings, "LARGE_HEADER_OVER_4KB");
  }

  let encoding: X402InputEncoding = "json";
  let jsonText = cleaned;

  if (!cleaned.startsWith("{")) {
    try {
      const decoded = decodeBase64Utf8Strict(cleaned);
      encoding = decoded.encoding;
      jsonText = decoded.text;
    } catch {
      return {
        valid: false,
        format: "unknown",
        encoding: "base64",
        headerBytes,
        x402Version: null,
        scheme: null,
        network: null,
        chain: parseNetworkInfo(null),
        asset: null,
        isNativeBaseUsdc: false,
        payTo: null,
        amount: { atomic: null, usdc: null, formattedUsdc: null },
        resource: null,
        accepts: [],
        authorization: null,
        signature: null,
        errors: ["INVALID_BASE64_OR_JSON"],
        warnings,
        evaluatedAt,
      };
    }
  }

  let parsedUnknown: unknown;
  try {
    parsedUnknown = JSON.parse(jsonText);
  } catch {
    return {
      valid: false,
      format: "unknown",
      encoding,
      headerBytes,
      x402Version: null,
      scheme: null,
      network: null,
      chain: parseNetworkInfo(null),
      asset: null,
      isNativeBaseUsdc: false,
      payTo: null,
      amount: { atomic: null, usdc: null, formattedUsdc: null },
      resource: null,
      accepts: [],
      authorization: null,
      signature: null,
      errors: ["INVALID_JSON_PAYLOAD"],
      warnings,
      evaluatedAt,
    };
  }

  const root = asRecord(parsedUnknown);
  if (!root) {
    return {
      valid: false,
      format: "unknown",
      encoding,
      headerBytes,
      x402Version: null,
      scheme: null,
      network: null,
      chain: parseNetworkInfo(null),
      asset: null,
      isNativeBaseUsdc: false,
      payTo: null,
      amount: { atomic: null, usdc: null, formattedUsdc: null },
      resource: null,
      accepts: [],
      authorization: null,
      signature: null,
      errors: ["EXPECTED_JSON_OBJECT"],
      warnings,
      evaluatedAt,
    };
  }

  const x402Version =
    typeof root.x402Version === "number" && Number.isFinite(root.x402Version)
      ? root.x402Version
      : null;
  const format = detectFormat(root, x402Version);
  const rootResource = parseResourceField(root.resource);

  if (format !== "payment_response" && x402Version === null) {
    addUnique(warnings, "MISSING_X402_VERSION");
  } else if (x402Version !== null && x402Version !== 1 && x402Version !== 2) {
    addUnique(warnings, "UNEXPECTED_X402_VERSION");
  }

  let scheme: string | null = null;
  let network: string | null = null;
  let chain: DecodedChainInfo = parseNetworkInfo(null);
  let asset: string | null = null;
  let payTo: string | null = null;
  let amount: DecodedAmount = { atomic: null, usdc: null, formattedUsdc: null };
  let resource: string | null = rootResource;
  let accepts: DecodedAcceptOption[] = [];
  let authorization: DecodedEip3009Authorization | null = null;
  let signature: DecodedSignatureInfo | null = null;

  if (format === "payment_required_v1" || format === "payment_required_v2") {
    const rawAccepts = Array.isArray(root.accepts) ? root.accepts : [];
    accepts = rawAccepts
      .map((item) => parseAcceptOption(item, rootResource))
      .filter((item): item is DecodedAcceptOption => item !== null);

    if (accepts.length === 0) {
      addUnique(errors, "EMPTY_ACCEPTS_ARRAY");
    } else {
      const primary = accepts[0];
      scheme = primary.scheme;
      network = primary.network;
      chain = primary.chain;
      asset = primary.asset;
      payTo = primary.payTo;
      amount = primary.amount;
      resource = primary.resource ?? rootResource;

      for (const acc of accepts) {
        if (!acc.scheme) addUnique(errors, "MISSING_SCHEME");
        if (!acc.network) addUnique(errors, "MISSING_NETWORK");
        if (acc.network && !acc.chain.caip2) {
          addUnique(warnings, "UNKNOWN_NETWORK_IDENTIFIER");
        } else if (acc.network && !acc.network.includes(":")) {
          addUnique(warnings, "NON_CAIP2_NETWORK_FORMAT");
        }
        if (acc.chain.isTestnet) addUnique(warnings, "TESTNET_NETWORK");

        if (!acc.payTo) {
          addUnique(errors, "MISSING_PAY_TO");
        } else if (acc.chain.namespace === "eip155" && !EVM_ADDRESS_RE.test(acc.payTo)) {
          addUnique(errors, "INVALID_PAY_TO_ADDRESS");
        }

        if (!acc.asset) {
          addUnique(errors, "MISSING_ASSET");
        } else if (acc.chain.namespace === "eip155" && !EVM_ADDRESS_RE.test(acc.asset)) {
          addUnique(errors, "INVALID_ASSET_ADDRESS");
        } else if (acc.chain.isBaseMainnet && !acc.isNativeBaseUsdc) {
          addUnique(warnings, "NON_STANDARD_BASE_USDC_ASSET");
        }

        if (!acc.amount.atomic || acc.amount.usdc === null) {
          addUnique(errors, "INVALID_OR_MISSING_AMOUNT");
        } else if (acc.amount.usdc === 0) {
          addUnique(warnings, "ZERO_PAYMENT_AMOUNT");
        } else if (acc.amount.usdc > 1) {
          addUnique(warnings, "AMOUNT_EXCEEDS_1_USD");
        }

        if (
          acc.scheme === "exact" &&
          acc.chain.namespace === "eip155" &&
          (!acc.extra || !acc.extra.name || !acc.extra.version)
        ) {
          addUnique(warnings, "MISSING_EIP3009_EXTRA_DOMAIN");
        }
      }
    }
  } else if (format === "payment_signature_v1" || format === "payment_signature_v2") {
    const acceptedObj = asRecord(root.accepted);
    const payloadObj = asRecord(root.payload);
    const authObj = asRecord(payloadObj?.authorization);

    scheme = asNonEmptyString(acceptedObj?.scheme ?? root.scheme);
    network = asNonEmptyString(acceptedObj?.network ?? root.network);
    chain = parseNetworkInfo(network);
    asset = asNonEmptyString(acceptedObj?.asset ?? root.asset);
    payTo = asNonEmptyString(acceptedObj?.payTo ?? authObj?.to);
    resource = parseResourceField(root.resource) ?? parseResourceField(acceptedObj?.resource);

    if (!scheme) addUnique(errors, "MISSING_SCHEME");
    if (!network) addUnique(errors, "MISSING_NETWORK");
    if (network && !chain.caip2) {
      addUnique(warnings, "UNKNOWN_NETWORK_IDENTIFIER");
    } else if (network && !network.includes(":")) {
      addUnique(warnings, "NON_CAIP2_NETWORK_FORMAT");
    }
    if (chain.isTestnet) addUnique(warnings, "TESTNET_NETWORK");

    if (asset && chain.namespace === "eip155" && !EVM_ADDRESS_RE.test(asset)) {
      addUnique(errors, "INVALID_ASSET_ADDRESS");
    } else if (asset && chain.isBaseMainnet && asset.toLowerCase() !== DEFAULT_USDC_ADDRESS.toLowerCase()) {
      addUnique(warnings, "NON_STANDARD_BASE_USDC_ASSET");
    }

    if (!payloadObj) {
      addUnique(errors, "MISSING_PAYMENT_PAYLOAD");
    } else {
      signature = decodeSignatureInfo(payloadObj.signature);
      if (!signature.present) {
        addUnique(errors, "MISSING_SIGNATURE");
      } else if (!signature.isHex) {
        addUnique(errors, "INVALID_SIGNATURE_HEX");
      } else if (!signature.isStandardEcdsa65Bytes) {
        addUnique(warnings, "NON_65_BYTE_SIGNATURE");
      }

      if (!authObj) {
        addUnique(errors, "MISSING_EIP3009_AUTHORIZATION");
      } else {
        const from = asNonEmptyString(authObj.from);
        const to = asNonEmptyString(authObj.to);
        const value = decodeUsdcAmount(authObj.value);
        const validAfterBase = parseUnixTimestamp(authObj.validAfter);
        const validBeforeBase = parseUnixTimestamp(authObj.validBefore);
        const nonceRaw = asNonEmptyString(authObj.nonce);

        const isNotYetValid =
          validAfterBase.unix !== null && validAfterBase.unix > nowSeconds;
        const isExpired =
          validBeforeBase.unix !== null && validBeforeBase.unix <= nowSeconds;
        const secondsRemaining =
          validBeforeBase.unix !== null ? validBeforeBase.unix - nowSeconds : null;
        const validityWindowSeconds =
          validAfterBase.unix !== null && validBeforeBase.unix !== null
            ? validBeforeBase.unix - validAfterBase.unix
            : null;

        const isValidBytes32 = nonceRaw !== null && BYTES32_HEX_RE.test(nonceRaw);
        const nonceByteLength =
          nonceRaw && HEX_STRING_RE.test(nonceRaw) && (nonceRaw.length - 2) % 2 === 0
            ? (nonceRaw.length - 2) / 2
            : null;

        authorization = {
          from,
          to,
          value,
          validAfter: {
            ...validAfterBase,
            isNotYetValid,
          },
          validBefore: {
            ...validBeforeBase,
            isExpired,
            secondsRemaining,
          },
          validityWindowSeconds,
          nonce: {
            raw: nonceRaw,
            isValidBytes32,
            byteLength: nonceByteLength,
          },
        };

        amount = value;

        if (!from) {
          addUnique(errors, "MISSING_FROM_ADDRESS");
        } else if (!EVM_ADDRESS_RE.test(from)) {
          addUnique(errors, "INVALID_FROM_ADDRESS");
        }

        if (!to) {
          addUnique(errors, "MISSING_TO_ADDRESS");
        } else if (!EVM_ADDRESS_RE.test(to)) {
          addUnique(errors, "INVALID_TO_ADDRESS");
        }

        if (
          acceptedObj?.payTo &&
          to &&
          String(acceptedObj.payTo).toLowerCase() !== to.toLowerCase()
        ) {
          addUnique(errors, "PAY_TO_MISMATCH_BETWEEN_ACCEPTED_AND_AUTHORIZATION");
        }

        if (!value.atomic || value.usdc === null) {
          addUnique(errors, "INVALID_OR_MISSING_AMOUNT");
        } else if (value.usdc === 0) {
          addUnique(warnings, "ZERO_PAYMENT_AMOUNT");
        } else if (value.usdc > 1) {
          addUnique(warnings, "AMOUNT_EXCEEDS_1_USD");
        }

        if (validAfterBase.unix === null) {
          addUnique(errors, "INVALID_OR_MISSING_VALID_AFTER");
        } else if (isNotYetValid) {
          addUnique(errors, "AUTHORIZATION_NOT_YET_VALID");
        }

        if (validBeforeBase.unix === null) {
          addUnique(errors, "INVALID_OR_MISSING_VALID_BEFORE");
        } else if (isExpired) {
          addUnique(errors, "AUTHORIZATION_EXPIRED");
        }

        if (validityWindowSeconds !== null && validityWindowSeconds <= 0) {
          addUnique(errors, "INVALID_VALIDITY_WINDOW");
        } else if (validityWindowSeconds !== null && validityWindowSeconds < 30) {
          addUnique(warnings, "SHORT_VALIDITY_WINDOW");
        }

        if (!nonceRaw) {
          addUnique(errors, "MISSING_NONCE");
        } else if (!isValidBytes32) {
          addUnique(errors, "INVALID_NONCE_FORMAT");
        }
      }
    }
  } else if (format === "payment_response") {
    network = asNonEmptyString(root.network);
    chain = parseNetworkInfo(network);
    if (root.success === false) {
      addUnique(warnings, "SETTLEMENT_REPORTED_FAILURE");
    }
  } else {
    addUnique(errors, "UNRECOGNIZED_X402_STRUCTURE");
  }

  return {
    valid: errors.length === 0,
    format,
    encoding,
    headerBytes,
    x402Version,
    scheme,
    network,
    chain,
    asset,
    isNativeBaseUsdc:
      asset !== null && asset.toLowerCase() === DEFAULT_USDC_ADDRESS.toLowerCase(),
    payTo,
    amount,
    resource,
    accepts,
    authorization,
    signature,
    errors,
    warnings,
    evaluatedAt,
  };
}
