import crypto from "node:crypto";

/**
 * Integer-fen pricing catalog per tool invocation + 1k token units.
 * Avoids floating-point rounding drift in payment settlement.
 */
export const DEFAULT_TOOLS = {
  "doc.verify": { baseFen: 10, per1kInputFen: 2, per1kOutputFen: 6, label: "引文防幻觉核验" },
  "bill.split": { baseFen: 5, per1kInputFen: 1, per1kOutputFen: 3, label: "多方账单分摊核算" },
  "contract.scan": { baseFen: 30, per1kInputFen: 5, per1kOutputFen: 15, label: "合约权限静态扫描" },
};

export function quoteUsage({ tool, inputTokens = 0, outputTokens = 0 }, catalog = DEFAULT_TOOLS) {
  const spec = catalog[tool];
  if (!spec) {
    throw new Error(`UNKNOWN_TOOL:${tool}`);
  }
  const inTok = Math.max(0, Math.floor(Number(inputTokens)));
  const outTok = Math.max(0, Math.floor(Number(outputTokens)));
  if (!Number.isFinite(inTok) || !Number.isFinite(outTok)) {
    throw new Error("INVALID_TOKEN_COUNT");
  }
  const inputFen = Math.ceil((inTok / 1000) * spec.per1kInputFen);
  const outputFen = Math.ceil((outTok / 1000) * spec.per1kOutputFen);
  const totalFen = spec.baseFen + inputFen + outputFen;
  return {
    tool,
    label: spec.label,
    baseFen: spec.baseFen,
    inputFen,
    outputFen,
    totalFen,
    yuanDisplay: (totalFen / 100).toFixed(2),
  };
}

export function evaluatePolicy(policy, { spentTodayFen, chargeFen, tool }) {
  if (Array.isArray(policy.allowedTools) && !policy.allowedTools.includes(tool)) {
    return { allowed: false, code: "TOOL_NOT_ALLOWED", reason: `Tool ${tool} is not in agent allowlist` };
  }
  if (!Number.isInteger(chargeFen) || chargeFen <= 0) {
    return { allowed: false, code: "INVALID_CHARGE", reason: "Charge must be positive integer fen" };
  }
  if (chargeFen > policy.perCallMaxFen) {
    return {
      allowed: false,
      code: "EXCEEDS_PER_CALL_CAP",
      reason: `Charge ${chargeFen} fen exceeds per-call cap ${policy.perCallMaxFen} fen`,
    };
  }
  if (spentTodayFen + chargeFen > policy.dailyMaxFen) {
    return {
      allowed: false,
      code: "EXCEEDS_DAILY_CAP",
      reason: `Daily total ${spentTodayFen + chargeFen} fen exceeds cap ${policy.dailyMaxFen} fen`,
    };
  }
  const needsHumanApproval =
    typeof policy.humanApprovalAboveFen === "number" && chargeFen > policy.humanApprovalAboveFen;
  return {
    allowed: true,
    needsHumanApproval,
    code: needsHumanApproval ? "NEEDS_HUMAN_APPROVAL" : "OK",
    reason: needsHumanApproval
      ? `Charge ${chargeFen} fen requires explicit human approval (> ${policy.humanApprovalAboveFen} fen)`
      : "Within automated agent budget policy",
  };
}

export function signReceiptPayload({ challengeId, agentId, tool, amountFen, idempotencyKey }, secret) {
  const canonical = `${challengeId}|${agentId}|${tool}|${amountFen}|${idempotencyKey}`;
  return crypto.createHmac("sha256", secret).update(canonical).digest("hex");
}

export class AgentPayLedger {
  constructor({ signingSecret, policy }) {
    if (!signingSecret || signingSecret.length < 16) {
      throw new Error("SIGNING_SECRET_TOO_SHORT");
    }
    this.signingSecret = signingSecret;
    this.policy = policy;
    this.challenges = new Map();
    this.settledKeys = new Map();
    this.spentByAgent = new Map();
    this.events = [];
  }

  createChallenge({ agentId, tool, inputTokens, outputTokens, amountFenOverride }) {
    const quote = quoteUsage({ tool, inputTokens, outputTokens });
    const effectiveFen =
      Number.isInteger(amountFenOverride) && amountFenOverride > 0 ? amountFenOverride : quote.totalFen;
    const spent = this.spentByAgent.get(agentId) ?? 0;
    const verdict = evaluatePolicy(this.policy, {
      spentTodayFen: spent,
      chargeFen: effectiveFen,
      tool,
    });
    const challengeId = `chg_${crypto.randomBytes(8).toString("hex")}`;
    const challenge = {
      challengeId,
      agentId,
      tool,
      amountFen: effectiveFen,
      quote,
      policyVerdict: verdict,
      createdAt: Date.now(),
      expiresAt: Date.now() + 5 * 60 * 1000,
    };
    this.challenges.set(challengeId, challenge);
    return challenge;
  }

  verifyAndSettle({ challengeId, agentId, idempotencyKey, signature, humanApproved = false }) {
    if (!idempotencyKey || typeof idempotencyKey !== "string") {
      return { ok: false, status: 400, code: "MISSING_IDEMPOTENCY_KEY" };
    }
    if (this.settledKeys.has(idempotencyKey)) {
      return { ok: false, status: 409, code: "REPLAYED_IDEMPOTENCY_KEY", existing: this.settledKeys.get(idempotencyKey) };
    }
    const challenge = this.challenges.get(challengeId);
    if (!challenge) {
      return { ok: false, status: 404, code: "CHALLENGE_NOT_FOUND" };
    }
    if (Date.now() > challenge.expiresAt) {
      return { ok: false, status: 410, code: "CHALLENGE_EXPIRED" };
    }
    if (challenge.agentId !== agentId) {
      return { ok: false, status: 403, code: "AGENT_MISMATCH" };
    }
    if (!challenge.policyVerdict.allowed) {
      return { ok: false, status: 403, code: challenge.policyVerdict.code, reason: challenge.policyVerdict.reason };
    }
    if (challenge.policyVerdict.needsHumanApproval && !humanApproved) {
      return { ok: false, status: 402, code: "HUMAN_APPROVAL_REQUIRED", reason: challenge.policyVerdict.reason };
    }

    const expectedSig = signReceiptPayload(
      {
        challengeId,
        agentId,
        tool: challenge.tool,
        amountFen: challenge.amountFen,
        idempotencyKey,
      },
      this.signingSecret,
    );
    const sigBuf = Buffer.from(String(signature ?? ""), "utf8");
    const expBuf = Buffer.from(expectedSig, "utf8");
    if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
      return { ok: false, status: 403, code: "INVALID_PAYMENT_SIGNATURE" };
    }

    const prevSpent = this.spentByAgent.get(agentId) ?? 0;
    const postPolicy = evaluatePolicy(this.policy, {
      spentTodayFen: prevSpent,
      chargeFen: challenge.amountFen,
      tool: challenge.tool,
    });
    if (!postPolicy.allowed) {
      return { ok: false, status: 403, code: postPolicy.code, reason: postPolicy.reason };
    }

    const receipt = {
      receiptId: `rcpt_${crypto.randomBytes(6).toString("hex")}`,
      challengeId,
      agentId,
      tool: challenge.tool,
      amountFen: challenge.amountFen,
      idempotencyKey,
      settledAt: new Date().toISOString(),
    };
    this.spentByAgent.set(agentId, prevSpent + challenge.amountFen);
    this.settledKeys.set(idempotencyKey, receipt);
    this.challenges.delete(challengeId);
    this.events.unshift(receipt);
    return { ok: true, status: 200, receipt };
  }
}
