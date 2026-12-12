import {
  DEFAULT_BASE_RPC_URL,
  DEFAULT_NETWORK,
  DEFAULT_USDC_ADDRESS,
} from "../lib/catalog";
import { fetchBoundedJson, type FetchLike } from "../lib/fetch";
import {
  validateEvmAddress,
  validateNonNegativeNumber,
  validateTxHash,
} from "../lib/security";

export const ERC20_TRANSFER_TOPIC0 =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

interface RpcLog {
  address?: string;
  topics?: string[];
  data?: string;
  logIndex?: string;
}

interface RpcTransactionReceipt {
  transactionHash?: string;
  blockNumber?: string;
  status?: string;
  from?: string;
  to?: string | null;
  gasUsed?: string;
  logs?: RpcLog[];
}

interface JsonRpcResponse<T> {
  jsonrpc: string;
  id: number;
  result?: T;
  error?: { code: number; message: string };
}

export interface UsdcTransferEvent {
  from: string;
  to: string;
  amountRaw: string;
  amountUsdc: number;
  logIndex: number;
}

export interface TxReceiptAssertionDetails {
  expectedTo: string | null;
  expectedMinUsdc: number | null;
  matchedTransferCount: number;
  matchedUsdcTotal: number;
  reasons: string[];
}

export interface TxReceiptReport {
  txHash: string;
  chain: "base";
  network: string;
  status: "success" | "reverted" | "not_found";
  blockNumber: number | null;
  latestBlockNumber: number | null;
  confirmations: number;
  from: string | null;
  to: string | null;
  gasUsed: number | null;
  usdcTransfers: UsdcTransferEvent[];
  totalUsdcTransferred: number;
  assertionPassed: boolean | null;
  assertionDetails: TxReceiptAssertionDetails | null;
}

function parseHexNumber(hex: string | undefined | null): number | null {
  if (!hex || !/^0x[0-9a-fA-F]+$/.test(hex)) return null;
  const val = Number(BigInt(hex));
  return Number.isSafeInteger(val) ? val : null;
}

function decodeTopicAddress(topic: string | undefined): string | null {
  if (!topic || !/^0x[0-9a-fA-F]{64}$/.test(topic)) return null;
  return `0x${topic.slice(26).toLowerCase()}`;
}

function atomicUsdcToNumber(raw: bigint): number {
  return Math.round((Number(raw) / 1_000_000) * 1_000_000) / 1_000_000;
}

export function decodeBaseUsdcTransferLogs(
  logs: RpcLog[],
  usdcAddress = DEFAULT_USDC_ADDRESS,
): UsdcTransferEvent[] {
  const targetUsdc = usdcAddress.toLowerCase();
  const transfers: UsdcTransferEvent[] = [];

  for (const log of logs) {
    if (!log.address || log.address.toLowerCase() !== targetUsdc) continue;
    if (!Array.isArray(log.topics) || log.topics.length < 3) continue;
    if (log.topics[0]?.toLowerCase() !== ERC20_TRANSFER_TOPIC0) continue;

    const from = decodeTopicAddress(log.topics[1]);
    const to = decodeTopicAddress(log.topics[2]);
    if (!from || !to) continue;

    const dataHex = log.data && /^0x[0-9a-fA-F]+$/.test(log.data) ? log.data : "0x0";
    const amountBig = BigInt(dataHex);
    const logIndex = parseHexNumber(log.logIndex) ?? 0;

    transfers.push({
      from,
      to,
      amountRaw: amountBig.toString(),
      amountUsdc: atomicUsdcToNumber(amountBig),
      logIndex,
    });
  }

  return transfers;
}

async function rpcCall<T>(
  rpcUrl: string,
  method: string,
  params: unknown[],
  fetcher: FetchLike,
): Promise<T> {
  const res = await fetchBoundedJson<JsonRpcResponse<T>>(rpcUrl, {
    fetcher,
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    timeoutMs: 10_000,
  });

  if (!res.ok || !res.data) {
    throw new Error(`Base RPC ${method} failed (HTTP ${res.status})`);
  }
  if (res.data.error) {
    throw new Error(`Base RPC ${method} error: ${res.data.error.message}`);
  }
  return res.data.result as T;
}

export async function runTxReceiptCheck(
  rawTx: string,
  options: {
    expectedTo?: string;
    expectedMinUsdc?: string | number;
    fetcher?: FetchLike;
    rpcUrl?: string;
    usdcAddress?: string;
  } = {},
): Promise<TxReceiptReport> {
  const txHash = validateTxHash(rawTx);
  const expectedTo =
    options.expectedTo !== undefined && options.expectedTo !== ""
      ? validateEvmAddress(options.expectedTo).toLowerCase()
      : null;
  const expectedMinUsdc =
    options.expectedMinUsdc !== undefined && options.expectedMinUsdc !== ""
      ? validateNonNegativeNumber(options.expectedMinUsdc, "expectedMinUsdc")
      : null;

  const fetcher = options.fetcher ?? fetch;
  const rpcUrl = options.rpcUrl || DEFAULT_BASE_RPC_URL;
  const usdcAddress = options.usdcAddress || DEFAULT_USDC_ADDRESS;

  const [receipt, latestBlockHex] = await Promise.all([
    rpcCall<RpcTransactionReceipt | null>(
      rpcUrl,
      "eth_getTransactionReceipt",
      [txHash],
      fetcher,
    ),
    rpcCall<string>(rpcUrl, "eth_blockNumber", [], fetcher),
  ]);

  const latestBlockNumber = parseHexNumber(latestBlockHex);
  const hasAssertion = expectedTo !== null || expectedMinUsdc !== null;

  if (!receipt) {
    return {
      txHash,
      chain: "base",
      network: DEFAULT_NETWORK,
      status: "not_found",
      blockNumber: null,
      latestBlockNumber,
      confirmations: 0,
      from: null,
      to: null,
      gasUsed: null,
      usdcTransfers: [],
      totalUsdcTransferred: 0,
      assertionPassed: hasAssertion ? false : null,
      assertionDetails: hasAssertion
        ? {
            expectedTo,
            expectedMinUsdc,
            matchedTransferCount: 0,
            matchedUsdcTotal: 0,
            reasons: ["TX_NOT_FOUND"],
          }
        : null,
    };
  }

  const status: "success" | "reverted" =
    receipt.status?.toLowerCase() === "0x1" ? "success" : "reverted";
  const blockNumber = parseHexNumber(receipt.blockNumber);
  const confirmations =
    blockNumber !== null &&
    latestBlockNumber !== null &&
    latestBlockNumber >= blockNumber
      ? latestBlockNumber - blockNumber + 1
      : 0;
  const gasUsed = parseHexNumber(receipt.gasUsed);
  const usdcTransfers = decodeBaseUsdcTransferLogs(receipt.logs ?? [], usdcAddress);

  const totalRaw = usdcTransfers.reduce((sum, t) => sum + BigInt(t.amountRaw), 0n);
  const totalUsdcTransferred = atomicUsdcToNumber(totalRaw);

  let assertionPassed: boolean | null = null;
  let assertionDetails: TxReceiptAssertionDetails | null = null;

  if (hasAssertion) {
    const reasons: string[] = [];
    if (status !== "success") {
      reasons.push("TX_REVERTED");
    }

    const matching = expectedTo
      ? usdcTransfers.filter((t) => t.to.toLowerCase() === expectedTo)
      : usdcTransfers;

    const matchedRaw = matching.reduce((sum, t) => sum + BigInt(t.amountRaw), 0n);
    const matchedUsdcTotal = atomicUsdcToNumber(matchedRaw);

    if (expectedTo && matching.length === 0) {
      reasons.push("NO_USDC_TRANSFER_TO_EXPECTED_RECIPIENT");
    }

    if (expectedMinUsdc !== null) {
      const expectedMinRaw = BigInt(Math.round(expectedMinUsdc * 1_000_000));
      if (matchedRaw < expectedMinRaw) {
        reasons.push("AMOUNT_BELOW_EXPECTED_MIN_USDC");
      }
    }

    assertionPassed = reasons.length === 0;
    assertionDetails = {
      expectedTo,
      expectedMinUsdc,
      matchedTransferCount: matching.length,
      matchedUsdcTotal,
      reasons,
    };
  }

  return {
    txHash,
    chain: "base",
    network: DEFAULT_NETWORK,
    status,
    blockNumber,
    latestBlockNumber,
    confirmations,
    from: receipt.from ? receipt.from.toLowerCase() : null,
    to: receipt.to ? receipt.to.toLowerCase() : null,
    gasUsed,
    usdcTransfers,
    totalUsdcTransferred,
    assertionPassed,
    assertionDetails,
  };
}
