import { runX402Decode } from "./x402Decode";
import { DEFAULT_USDC_ADDRESS } from "../lib/catalog";

export interface PaymentPreflightInput {
  paymentRequired: string;
  maxUsdc: string;
  expectedNetwork: string;
  expectedAsset: string;
  expectedPayTo: string;
  expectedResource?: string;
  preflightId?: string;
}

function atomicLimit(raw: string): bigint | null {
  if (!/^(?:0|[1-9]\d*)(?:\.\d{1,6})?$/.test(raw)) return null;
  const [whole, fraction = ""] = raw.split(".");
  return BigInt(whole) * 1_000_000n + BigInt(fraction.padEnd(6, "0"));
}

export function runPaymentPreflight(input: PaymentPreflightInput, origin: string) {
  const limit = atomicLimit(input.maxUsdc);
  if (limit === null) throw new Error("INVALID_MAX_USDC");
  if (input.expectedNetwork.toLowerCase() !== "eip155:8453" || input.expectedAsset.toLowerCase() !== DEFAULT_USDC_ADDRESS.toLowerCase()) {
    throw new Error("UNSUPPORTED_USDC_ASSET");
  }

  const decoded = runX402Decode(input.paymentRequired);
  const reasons: string[] = [];
  if (!decoded.valid) reasons.push(...decoded.errors);
  if (!decoded.format.startsWith("payment_required_")) reasons.push("EXPECTED_PAYMENT_REQUIRED_CHALLENGE");

  const options = decoded.accepts.map((option, index) => {
    const optionReasons: string[] = [];
    if (option.scheme !== "exact") optionReasons.push("UNSUPPORTED_SCHEME");
    if (option.chain.caip2?.toLowerCase() !== input.expectedNetwork.toLowerCase()) optionReasons.push("NETWORK_MISMATCH");
    if (option.asset?.toLowerCase() !== input.expectedAsset.toLowerCase()) optionReasons.push("ASSET_MISMATCH");
    if (option.payTo?.toLowerCase() !== input.expectedPayTo.toLowerCase()) optionReasons.push("RECIPIENT_MISMATCH");
    if (input.expectedResource && option.resource !== input.expectedResource) optionReasons.push("RESOURCE_MISMATCH");
    const amount = option.amount.atomic;
    if (!amount || !/^\d+$/.test(amount) || BigInt(amount) === 0n) optionReasons.push("INVALID_AMOUNT");
    else if (BigInt(amount) > limit) optionReasons.push("OVER_BUDGET");
    return {
      index,
      eligible: optionReasons.length === 0,
      reasons: optionReasons,
      scheme: option.scheme,
      network: option.chain.caip2,
      asset: option.asset,
      payTo: option.payTo,
      amountAtomic: amount,
      amountUsdc: option.amount.usdc,
      displayAmount: option.amount.formattedUsdc,
      resource: option.resource,
    };
  });
  if (options.length === 0) reasons.push("NO_PAYMENT_OPTIONS");
  if (!options.some((option) => option.eligible)) reasons.push("NO_POLICY_MATCH");

  const preflightId = input.preflightId ?? crypto.randomUUID();
  return {
    decision: reasons.length === 0 ? "allow" : "block",
    reasons: [...new Set(reasons)],
    warnings: decoded.warnings,
    preflightId,
    options,
    note: "This checks challenge structure and your stated policy. It does not authenticate the merchant, verify a signature, settle a payment, or guarantee delivery.",
    afterPayment: {
      tool: "tx_receipt",
      method: "GET",
      urlTemplate: `${origin}/v1/tx-receipt?tx={transactionHash}&expectedTo={payTo}&expectedMinUsdc={amountUsdc}&preflightId=${preflightId}`,
      priceUsdc: "0.005",
      description: "Paid Base USDC transaction receipt check. Use the selected option's payTo and amount after payment; reconcile the result with your order separately.",
    },
    paidTools: {
      x402Preflight: `${origin}/v1/x402-preflight?url={merchantUrl}&preflightId=${preflightId}`,
      txReceipt: `${origin}/v1/tx-receipt?tx={transactionHash}&expectedTo={payTo}&expectedMinUsdc={amountUsdc}&preflightId=${preflightId}`,
    },
  };
}
