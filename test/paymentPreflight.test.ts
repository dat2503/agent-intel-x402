import { describe, expect, it } from "vitest";
import { createApp } from "../src/app";
import { DEFAULT_USDC_ADDRESS } from "../src/lib/catalog";

const merchant = "0x1111111111111111111111111111111111111111";
const challenge = JSON.stringify({
  x402Version: 2,
  accepts: [{ scheme: "exact", network: "eip155:8453", asset: DEFAULT_USDC_ADDRESS, payTo: merchant, amount: "5000", resource: "https://merchant.example/pay" }],
});
const policy = { paymentRequired: challenge, maxUsdc: "0.005", expectedNetwork: "eip155:8453", expectedAsset: DEFAULT_USDC_ADDRESS, expectedPayTo: merchant, expectedResource: "https://merchant.example/pay" };

describe("free payment preflight", () => {
  const app = createApp();
  const call = (body: unknown) => app.request("https://api.valoire.studio/v1/payment-preflight", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) }, {} as never);

  it("allows an exact policy match without payment or external fetch", async () => {
    const response = await call(policy);
    expect(response.status).toBe(200);
    const result = await response.json() as { decision: string; options: Array<{ eligible: boolean }>; preflightId: string; afterPayment: { urlTemplate: string } };
    expect(result.decision).toBe("allow");
    expect(result.options[0].eligible).toBe(true);
    expect(result.afterPayment.urlTemplate).toContain(`preflightId=${result.preflightId}`);
    expect(result.afterPayment.urlTemplate).toContain("/v1/tx-receipt");
  });

  it("blocks a recipient mismatch and overspend", async () => {
    const response = await call({ ...policy, maxUsdc: "0.004999", expectedPayTo: "0x2222222222222222222222222222222222222222" });
    const result = await response.json() as { decision: string; options: Array<{ reasons: string[] }> };
    expect(result.decision).toBe("block");
    expect(result.options[0].reasons).toEqual(expect.arrayContaining(["RECIPIENT_MISMATCH", "OVER_BUDGET"]));
  });

  it("rejects malformed spend limits", async () => {
    const response = await call({ ...policy, maxUsdc: "0.0000001" });
    expect(response.status).toBe(400);
  });

  it("rejects a non-USDC asset policy because amounts use six USDC decimals", async () => {
    const response = await call({ ...policy, expectedAsset: merchant });
    expect(response.status).toBe(400);
    expect((await response.json() as { code: string }).code).toBe("UNSUPPORTED_USDC_ASSET");
  });

  it("blocks zero-value payment options", async () => {
    const zeroChallenge = JSON.stringify({ x402Version: 2, accepts: [{ scheme: "exact", network: "eip155:8453", asset: DEFAULT_USDC_ADDRESS, payTo: merchant, amount: "0", resource: "https://merchant.example/pay" }] });
    const response = await call({ ...policy, paymentRequired: zeroChallenge });
    const result = await response.json() as { decision: string; options: Array<{ reasons: string[] }> };
    expect(result.decision).toBe("block");
    expect(result.options[0].reasons).toContain("INVALID_AMOUNT");
  });

  it("reuses a valid anonymous ID for repeat checks and links both paid routes", async () => {
    const first = await (await call(policy)).json() as { preflightId: string };
    const response = await call({ ...policy, preflightId: first.preflightId });
    const result = await response.json() as { preflightId: string; paidTools: { x402Preflight: string; txReceipt: string } };
    expect(result.preflightId).toBe(first.preflightId);
    expect(result.paidTools.x402Preflight).toContain(`/v1/x402-preflight?url={merchantUrl}&preflightId=${first.preflightId}`);
    expect(result.paidTools.txReceipt).toContain(`/v1/tx-receipt?tx={transactionHash}`);
    expect((await call({ ...policy, preflightId: "bad" })).status).toBe(400);
  });
});
