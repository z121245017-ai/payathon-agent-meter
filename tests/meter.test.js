import assert from "node:assert/strict";
import test from "node:test";
import { AgentPayLedger, evaluatePolicy, quoteUsage, signReceiptPayload } from "../src/meter.js";
import { build402MachinePayChallenge, parsePaymentProofHeader } from "../src/machine_pay_protocol.js";
import { createAppServer } from "../src/server.js";

test("integer-fen token metering computes exact charge without float drift", () => {
  const q = quoteUsage({ tool: "doc.verify", inputTokens: 2500, outputTokens: 1200 });
  // base=10 + ceil(2.5*2)=5 + ceil(1.2*6)=8 => 23 fen
  assert.equal(q.totalFen, 23);
  assert.equal(q.yuanDisplay, "0.23");
  assert.throws(() => quoteUsage({ tool: "missing.tool" }), /UNKNOWN_TOOL/);
});

test("budget policy enforces allowlist, per-call cap, daily cap, and human threshold", () => {
  const policy = {
    perCallMaxFen: 100,
    dailyMaxFen: 150,
    humanApprovalAboveFen: 50,
    allowedTools: ["doc.verify", "bill.split"],
  };
  assert.equal(evaluatePolicy(policy, { spentTodayFen: 0, chargeFen: 30, tool: "contract.scan" }).code, "TOOL_NOT_ALLOWED");
  assert.equal(evaluatePolicy(policy, { spentTodayFen: 0, chargeFen: 120, tool: "doc.verify" }).code, "EXCEEDS_PER_CALL_CAP");
  assert.equal(evaluatePolicy(policy, { spentTodayFen: 120, chargeFen: 40, tool: "doc.verify" }).code, "EXCEEDS_DAILY_CAP");
  assert.equal(evaluatePolicy(policy, { spentTodayFen: 0, chargeFen: 60, tool: "doc.verify" }).needsHumanApproval, true);
});

test("ledger enforces HMAC signature, timing-safe rejection, and replay idempotency", () => {
  const secret = "test-signing-secret-32chars-minimum";
  const ledger = new AgentPayLedger({
    signingSecret: secret,
    policy: { perCallMaxFen: 200, dailyMaxFen: 500, humanApprovalAboveFen: 50, allowedTools: ["doc.verify"] },
  });
  const chg = ledger.createChallenge({ agentId: "agent-a", tool: "doc.verify", inputTokens: 1000, outputTokens: 500 });
  // base=10 + 2 + 3 = 15 fen
  assert.equal(chg.amountFen, 15);

  const bad = ledger.verifyAndSettle({
    challengeId: chg.challengeId,
    agentId: "agent-a",
    idempotencyKey: "idem-1",
    signature: "0".repeat(64),
  });
  assert.equal(bad.ok, false);
  assert.equal(bad.code, "INVALID_PAYMENT_SIGNATURE");

  const sig = signReceiptPayload(
    {
      challengeId: chg.challengeId,
      agentId: "agent-a",
      tool: chg.tool,
      amountFen: chg.amountFen,
      idempotencyKey: "idem-1",
    },
    secret,
  );
  const ok = ledger.verifyAndSettle({
    challengeId: chg.challengeId,
    agentId: "agent-a",
    idempotencyKey: "idem-1",
    signature: sig,
  });
  assert.equal(ok.ok, true);
  assert.equal(ledger.spentByAgent.get("agent-a"), 15);

  const replay = ledger.verifyAndSettle({
    challengeId: chg.challengeId,
    agentId: "agent-a",
    idempotencyKey: "idem-1",
    signature: sig,
  });
  assert.equal(replay.ok, false);
  assert.equal(replay.code, "REPLAYED_IDEMPOTENCY_KEY");
});

test("HTTP server issues 402 challenge and executes verified settlement end-to-end", async () => {
  const { server, secret } = createAppServer({ signingSecret: "server-secret-value-at-least-20" });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;
  try {
    const chgRes = await fetch(`${base}/api/challenge`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ agentId: "agent-http", tool: "bill.split", inputTokens: 2000, outputTokens: 1000 }),
    });
    assert.equal(chgRes.status, 402);
    const { challenge } = await chgRes.json();

    const sig = signReceiptPayload(
      {
        challengeId: challenge.challengeId,
        agentId: "agent-http",
        tool: challenge.tool,
        amountFen: challenge.amountFen,
        idempotencyKey: "http-idem-1",
      },
      secret,
    );
    const execRes = await fetch(`${base}/api/execute`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        challengeId: challenge.challengeId,
        agentId: "agent-http",
        idempotencyKey: "http-idem-1",
        signature: sig,
      }),
    });
    assert.equal(execRes.status, 200);
    const execData = await execRes.json();
    assert.equal(execData.ok, true);
    assert.equal(execData.receipt.amountFen, challenge.amountFen);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});

test("Machine Pay 402 challenge builder and Payment-Proof parser handle JSON and KV formats", () => {
  const res402 = build402MachinePayChallenge({
    outTradeNo: "MP-20261128-001",
    tool: "contract.scan",
    inputTokens: 2000,
    outputTokens: 1000,
  });
  assert.equal(res402.status, 402);
  assert.equal(res402.body.total_amount_fen, 55); // 30 + 10 + 15
  assert.equal(res402.body.total_amount_yuan, "0.55");
  assert.match(res402.headers["WWW-Authenticate"], /out_trade_no="MP-20261128-001"/);

  assert.deepEqual(
    parsePaymentProofHeader('{"out_trade_no":"MP-1","trade_no":"2026112822001"}'),
    { valid: true, outTradeNo: "MP-1", tradeNo: "2026112822001" },
  );
  assert.deepEqual(
    parsePaymentProofHeader("out_trade_no=MP-2; trade_no=2026112822002"),
    { valid: true, outTradeNo: "MP-2", tradeNo: "2026112822002" },
  );
  assert.equal(parsePaymentProofHeader("").valid, false);
});
