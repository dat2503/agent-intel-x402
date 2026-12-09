import { DEFAULT_BASE_RPC_URL } from "../lib/catalog";
import { fetchBoundedJson, type FetchLike } from "../lib/fetch";
import { validateEvmAddress, validateTokenChain } from "../lib/security";

interface JsonRpcResponse {
  jsonrpc: string;
  id: number;
  result?: string;
  error?: { code: number; message: string };
}

interface DexScreenerPair {
  chainId?: string;
  dexId?: string;
  pairAddress?: string;
  url?: string;
  baseToken?: { address?: string; name?: string; symbol?: string };
  quoteToken?: { address?: string; name?: string; symbol?: string };
  priceUsd?: string;
  priceChange?: { h24?: number };
  liquidity?: { usd?: number };
  volume?: { h24?: number };
  fdv?: number;
}

interface DexScreenerResponse {
  pairs?: DexScreenerPair[] | null;
}

export interface TokenCheckReport {
  address: string;
  chain: "base";
  contract: {
    hasBytecode: boolean;
    bytecodeSizeBytes: number;
    name: string | null;
    symbol: string | null;
    decimals: number | null;
    totalSupplyRaw: string | null;
    totalSupplyFormatted: string | null;
  };
  market: {
    pairCount: number;
    priceUsd: number | null;
    priceChange24hPct: number | null;
    totalLiquidityUsd: number;
    totalVolume24hUsd: number;
    topPairs: Array<{
      dexId: string;
      pairAddress: string;
      quoteSymbol: string;
      priceUsd: number | null;
      liquidityUsd: number;
      volume24hUsd: number;
      fdvUsd: number | null;
      url: string | null;
    }>;
  };
  riskFlags: string[];
  riskLevel: "low" | "medium" | "high";
}

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    return new Uint8Array(0);
  }
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function decodeAbiString(hex: string | undefined): string | null {
  if (!hex || hex === "0x") return null;
  const bytes = hexToBytes(hex);
  if (bytes.length === 0) return null;

  // Case 1: bytes32 fixed string (32 bytes, null-padded)
  if (bytes.length === 32) {
    const trimmed = bytes.filter((b) => b !== 0);
    const decoded = new TextDecoder("utf-8").decode(trimmed).trim();
    return decoded || null;
  }

  // Case 2: standard ABI-encoded dynamic string (offset + length + data)
  if (bytes.length >= 64) {
    const offsetHex = hex.slice(2, 66);
    const offset = Number(BigInt(`0x${offsetHex}`));
    if (Number.isFinite(offset) && offset >= 0 && offset + 32 <= bytes.length) {
      const lenStart = 2 + offset * 2;
      const lenHex = hex.slice(lenStart, lenStart + 64);
      const strLen = Number(BigInt(`0x${lenHex}`));
      if (
        Number.isFinite(strLen) &&
        strLen >= 0 &&
        offset + 32 + strLen <= bytes.length
      ) {
        const strBytes = bytes.subarray(offset + 32, offset + 32 + strLen);
        const decoded = new TextDecoder("utf-8")
          .decode(strBytes)
          .replace(/\0+$/g, "")
          .trim();
        return decoded || null;
      }
    }
  }

  return null;
}

export function decodeAbiUint(hex: string | undefined): bigint | null {
  if (!hex || hex === "0x" || !/^0x[0-9a-fA-F]+$/.test(hex)) return null;
  try {
    return BigInt(hex);
  } catch {
    return null;
  }
}

export function formatTokenUnits(raw: bigint, decimals: number): string {
  if (decimals <= 0) return raw.toString();
  const base = 10n ** BigInt(decimals);
  const whole = raw / base;
  const frac = raw % base;
  if (frac === 0n) return whole.toString();
  const fracStr = frac.toString().padStart(decimals, "0").replace(/0+$/, "");
  return `${whole.toString()}.${fracStr.slice(0, 6)}`;
}

async function rpcCall(
  rpcUrl: string,
  method: string,
  params: unknown[],
  fetcher: FetchLike,
): Promise<string | undefined> {
  try {
    const res = await fetchBoundedJson<JsonRpcResponse>(rpcUrl, {
      fetcher,
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      timeoutMs: 8_000,
    });
    if (!res.ok || !res.data || res.data.error) return undefined;
    return res.data.result;
  } catch {
    return undefined;
  }
}

export async function runTokenCheck(
  rawAddress: string,
  rawChain: string | undefined,
  options: { fetcher?: FetchLike; rpcUrl?: string } = {},
): Promise<TokenCheckReport> {
  const address = validateEvmAddress(rawAddress);
  const chain = validateTokenChain(rawChain);
  const fetcher = options.fetcher ?? fetch;
  const rpcUrl = options.rpcUrl || DEFAULT_BASE_RPC_URL;

  const [codeHex, nameHex, symbolHex, decimalsHex, totalSupplyHex, dexRes] =
    await Promise.all([
      rpcCall(rpcUrl, "eth_getCode", [address, "latest"], fetcher),
      rpcCall(rpcUrl, "eth_call", [{ to: address, data: "0x06fdde03" }, "latest"], fetcher),
      rpcCall(rpcUrl, "eth_call", [{ to: address, data: "0x95d89b41" }, "latest"], fetcher),
      rpcCall(rpcUrl, "eth_call", [{ to: address, data: "0x313ce567" }, "latest"], fetcher),
      rpcCall(rpcUrl, "eth_call", [{ to: address, data: "0x18160ddd" }, "latest"], fetcher),
      fetchBoundedJson<DexScreenerResponse>(
        `https://api.dexscreener.com/latest/dex/tokens/${encodeURIComponent(address)}`,
        { fetcher, timeoutMs: 8_000 },
      ).catch(() => ({ ok: false, status: 0, data: null, rawText: "" })),
    ]);

  const cleanCode = codeHex && codeHex !== "0x" ? codeHex.slice(2) : "";
  const hasBytecode = cleanCode.length > 0;
  const bytecodeSizeBytes = Math.floor(cleanCode.length / 2);

  const name = hasBytecode ? decodeAbiString(nameHex) : null;
  const symbol = hasBytecode ? decodeAbiString(symbolHex) : null;
  const decimalsBig = hasBytecode ? decodeAbiUint(decimalsHex) : null;
  const decimals =
    decimalsBig !== null && decimalsBig <= 255n ? Number(decimalsBig) : null;
  const totalSupplyBig = hasBytecode ? decodeAbiUint(totalSupplyHex) : null;
  const totalSupplyRaw = totalSupplyBig !== null ? totalSupplyBig.toString() : null;
  const totalSupplyFormatted =
    totalSupplyBig !== null && decimals !== null
      ? formatTokenUnits(totalSupplyBig, decimals)
      : totalSupplyRaw;

  const basePairs = (dexRes.data?.pairs ?? [])
    .filter((p) => p.chainId?.toLowerCase() === "base")
    .sort((a, b) => (b.liquidity?.usd ?? 0) - (a.liquidity?.usd ?? 0));

  const totalLiquidityUsd = Math.round(
    basePairs.reduce((sum, p) => sum + (p.liquidity?.usd ?? 0), 0) * 100,
  ) / 100;
  const totalVolume24hUsd = Math.round(
    basePairs.reduce((sum, p) => sum + (p.volume?.h24 ?? 0), 0) * 100,
  ) / 100;

  const leadPair = basePairs[0];
  const priceUsd = leadPair?.priceUsd ? Number(leadPair.priceUsd) : null;
  const priceChange24hPct = leadPair?.priceChange?.h24 ?? null;

  const topPairs = basePairs.slice(0, 5).map((p) => ({
    dexId: p.dexId ?? "unknown",
    pairAddress: p.pairAddress ?? "",
    quoteSymbol: p.quoteToken?.symbol ?? "UNKNOWN",
    priceUsd: p.priceUsd ? Number(p.priceUsd) : null,
    liquidityUsd: Math.round((p.liquidity?.usd ?? 0) * 100) / 100,
    volume24hUsd: Math.round((p.volume?.h24 ?? 0) * 100) / 100,
    fdvUsd: p.fdv ?? null,
    url: p.url ?? null,
  }));

  const riskFlags: string[] = [];
  if (!hasBytecode) {
    riskFlags.push("NO_BYTECODE");
  } else if (!name || !symbol || decimals === null) {
    riskFlags.push("INCOMPLETE_ERC20_METADATA");
  }

  if (basePairs.length === 0) {
    riskFlags.push("NO_DEX_PAIRS_ON_BASE");
  } else {
    if (totalLiquidityUsd < 10_000) {
      riskFlags.push("LOW_LIQUIDITY_UNDER_10K");
    }
    if (totalVolume24hUsd < 1_000) {
      riskFlags.push("LOW_24H_VOLUME_UNDER_1K");
    }
  }

  let riskLevel: "low" | "medium" | "high" = "low";
  if (
    riskFlags.includes("NO_BYTECODE") ||
    (riskFlags.includes("NO_DEX_PAIRS_ON_BASE") &&
      riskFlags.includes("INCOMPLETE_ERC20_METADATA"))
  ) {
    riskLevel = "high";
  } else if (riskFlags.length > 0) {
    riskLevel = "medium";
  }

  return {
    address,
    chain,
    contract: {
      hasBytecode,
      bytecodeSizeBytes,
      name,
      symbol,
      decimals,
      totalSupplyRaw,
      totalSupplyFormatted,
    },
    market: {
      pairCount: basePairs.length,
      priceUsd: priceUsd !== null && Number.isFinite(priceUsd) ? priceUsd : null,
      priceChange24hPct,
      totalLiquidityUsd,
      totalVolume24hUsd,
      topPairs,
    },
    riskFlags,
    riskLevel,
  };
}
