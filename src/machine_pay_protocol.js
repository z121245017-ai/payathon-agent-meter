/**
 * HTTP 402 & Payment-Proof envelope helpers aligned with Alipay Machine Pay
 * (`alipay.aipay.agent.payment.precreate` + `Payment-Proof` header flow).
 */
import { quoteUsage } from "./meter.js";

export function build402MachinePayChallenge({
  outTradeNo,
  tool,
  inputTokens = 0,
  outputTokens = 0,
  payActionUrl = "",
}) {
  const quote = quoteUsage({ tool, inputTokens, outputTokens });
  return {
    status: 402,
    headers: {
      "WWW-Authenticate": `Alipay-AIPay realm="machine-pay", out_trade_no="${outTradeNo}", amount_yuan="${quote.yuanDisplay}"`,
      "X-Payment-Amount-Fen": String(quote.totalFen),
    },
    body: {
      code: "PAYMENT_REQUIRED",
      protocol: "alipay.aipay.agent.payment.precreate",
      out_trade_no: outTradeNo,
      subject: `${quote.label} (${tool})`,
      total_amount_yuan: quote.yuanDisplay,
      total_amount_fen: quote.totalFen,
      pay_url: payActionUrl || null,
    },
  };
}

export function parsePaymentProofHeader(headerValue) {
  if (!headerValue || typeof headerValue !== "string") {
    return { valid: false, reason: "MISSING_PAYMENT_PROOF" };
  }
  const trimmed = headerValue.trim();
  // Support JSON envelope or key=value pairs (e.g., "out_trade_no=...; trade_no=...")
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (!parsed.out_trade_no || !parsed.trade_no) {
        return { valid: false, reason: "INCOMPLETE_PROOF_FIELDS" };
      }
      return { valid: true, outTradeNo: String(parsed.out_trade_no), tradeNo: String(parsed.trade_no) };
    } catch {
      return { valid: false, reason: "MALFORMED_JSON_PROOF" };
    }
  }
  const fields = {};
  for (const part of trimmed.split(/[;,]/)) {
    const [k, ...rest] = part.split("=");
    if (k && rest.length) fields[k.trim()] = rest.join("=").trim().replace(/^"|"$/g, "");
  }
  if (!fields.out_trade_no || !fields.trade_no) {
    return { valid: false, reason: "INCOMPLETE_PROOF_FIELDS" };
  }
  return { valid: true, outTradeNo: fields.out_trade_no, tradeNo: fields.trade_no };
}
