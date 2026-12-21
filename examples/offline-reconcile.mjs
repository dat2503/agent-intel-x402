// Synthetic contract-shaped reports. No HTTP, wallet, RPC, or dependencies.
import assert from "node:assert/strict";

const USDC = "0x833589fcD6eDb6E08f4C7C32D4f71b54bdA02913";
const PAY_TO = "0x0Eae54a6ecDb26597C6451e31A8706A55181Fbf0";
const OTHER = "0x1111111111111111111111111111111111111111";
const TX = `0x${"a".repeat(64)}`;
const amount = "39000000"; // 39.000000 USDC, six decimals

const preflight = {
  requestedUrl: "https://synthetic.example/v1/workers-pack",
  finalUrl: "https://synthetic.example/v1/workers-pack",
  status: 402, isX402: true, verdict: "warn", warnings: ["PRICE_EXCEEDS_1_USD"], redirectChain: [],
  securityHeaders: { strictTransportSecurity: null, contentSecurityPolicy: null },
  x402: { detected: true, x402Version: 1, source: "body",
    paymentRequiredHeaderBytes: null, error: "Payment Required",
    accepts: [{ scheme: "exact", network: "eip155:8453", asset: USDC,
      payTo: PAY_TO, maxAmountRequired: amount, amount,
      priceUsd: 39 }] }, latencyMs: 0,
};

function receipt(status, transfers = [], txHash = TX) {
  const total = transfers.reduce((n, t) => n + BigInt(t.amountRaw), 0n);
  return { txHash, chain: "base", network: "eip155:8453", status,
    blockNumber: status === "not_found" ? null : 100,
    latestBlockNumber: 102, confirmations: status === "not_found" ? 0 : 3,
    from: status === "not_found" ? null : OTHER,
    to: status === "not_found" ? null : USDC,
    gasUsed: status === "not_found" ? null : 21000,
    usdcTransfers: transfers, totalUsdcTransferred: Number(total) / 1e6,
    assertionPassed: null, assertionDetails: null };
}
const transfer = (to, amountRaw, logIndex = 0) => ({ from: OTHER, to,
  amountRaw, amountUsdc: Number(BigInt(amountRaw)) / 1e6, logIndex });

// Local ledger represents one buyer intent. Production callers must persist it atomically.
const seenTx = new Set();
function reconcile(quote, report, intentId) {
  const offer = quote.x402?.accepts?.[0];
  const reasons = [];
  if (quote.status !== 402 || !quote.isX402 || !offer) reasons.push("NO_402_OFFER");
  if (offer?.scheme !== "exact") reasons.push("SCHEME_MISMATCH");
  if (offer?.network !== "eip155:8453" || report.network !== "eip155:8453" || report.chain !== "base") reasons.push("NETWORK_MISMATCH");
  if (offer?.asset?.toLowerCase() !== USDC.toLowerCase()) reasons.push("ASSET_MISMATCH");
  if (!/^\d+$/.test(offer?.maxAmountRequired ?? "")) reasons.push("INVALID_ATOMIC_AMOUNT");
  if (report.status === "not_found") return { intentId, state: "pending", reasons: ["TX_NOT_FOUND"] };
  if (report.status !== "success") reasons.push("TX_NOT_SUCCESSFUL");
  if (report.confirmations < 3) reasons.push("INSUFFICIENT_CONFIRMATIONS");
  if (seenTx.has(report.txHash.toLowerCase())) reasons.push("DUPLICATE_TX");
  const matched = report.usdcTransfers.filter(t => t.to.toLowerCase() === offer?.payTo?.toLowerCase());
  const matchedRaw = matched.reduce((n, t) => n + BigInt(t.amountRaw), 0n);
  if (!matched.length) reasons.push("RECIPIENT_MISMATCH");
  if (/^\d+$/.test(offer?.maxAmountRequired ?? "") && matchedRaw < BigInt(offer.maxAmountRequired)) reasons.push("AMOUNT_BELOW_QUOTE");
  if (reasons.length) return { intentId, state: "mismatch", matchedAtomic: matchedRaw.toString(), reasons };
  seenTx.add(report.txHash.toLowerCase());
  return { intentId, state: "reconciled", matchedAtomic: matchedRaw.toString(), reasons: [] };
}

const cases = [
  ["pending", receipt("not_found")],
  ["wrong recipient and short amount", receipt("success", [transfer(OTHER, "38000000")])],
  ["short amount", receipt("success", [transfer(PAY_TO, "38999999")])],
  ["matching receipt", receipt("success", [transfer(PAY_TO, amount)])],
  ["duplicate transaction", receipt("success", [transfer(PAY_TO, amount)])],
];
const results = cases.map(([name, report], i) => ({ name, ...reconcile(preflight, report, `intent-${i}`) }));
assert.deepEqual(results.map(r => r.state), ["pending", "mismatch", "mismatch", "reconciled", "mismatch"]);
assert.deepEqual(results[1].reasons, ["RECIPIENT_MISMATCH", "AMOUNT_BELOW_QUOTE"]);
assert.deepEqual(results[2].reasons, ["AMOUNT_BELOW_QUOTE"]);
assert.deepEqual(results[4].reasons, ["DUPLICATE_TX"]);
console.log(JSON.stringify({ quotedAtomic: amount, quotedUsdc: "39.000000", results }, null, 2));
