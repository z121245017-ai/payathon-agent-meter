# PAYATHON Agent & Machine Pay Meter

- **Live Web Sandbox**: https://z121245017-ai.github.io/payathon-agent-meter/
- **Repository**: https://github.com/z121245017-ai/payathon-agent-meter

Zero-dependency Node.js (`node:crypto` + `node:https`) reference gateway and Alipay Open Platform `RSA2` (`SHA256withRSA`) live-order CLI for **PAYATHON 2026 (`Machine Pay` + `Agent Pay`)**:

- **Integer-fen per-token & per-tool metering** (`doc.verify`, `bill.split`, `contract.scan`) without floating-point drift.
- **Agent budget policy guardrails** (tool allowlist, per-call cap, daily cap, and human approval thresholds).
- **402 payment challenge + `Payment-Proof` header verification + timing-safe HMAC receipt + replay protection**.
- **Alipay OpenAPI v2 `RSA2` live-order client & CLI** (`src/alipay_openapi_rsa2.js`, `scripts/run_live_alipay_order.js`): normalizes bare Base64 keys from Alipay Open Platform Key Tool into PKCS#8 PEM, signs `alipay.trade.precreate` / `alipay.aipay.agent.payment.precreate`, renders an offline terminal & SVG QR code, polls `alipay.trade.query` until `TRADE_SUCCESS`, unlocks the metered MCP tool receipt, and saves redacted judge evidence (`<= ¥0.50` safety cap enforced by default).

## Quick Verification

```bash
npm test
node scripts/run_live_alipay_order.js --dry-run
npm start
```

## Live Alipay `¥0.01` Order & Judge Evidence

Credentials are read strictly from environment variables (never CLI flags):

```bash
ALIPAY_APP_ID="<your_app_id>" \
ALIPAY_PRIVATE_KEY="<bare_base64_or_pem>" \
ALIPAY_PUBLIC_KEY="<optional_alipay_public_key>" \
node scripts/run_live_alipay_order.js \
  --amount 0.01 \
  --method alipay.trade.precreate \
  --subject "NovaCraft AgentMeter MCP Tool Call"
```

Upon `TRADE_SUCCESS`, sanitized screenshot-ready evidence (`out_trade_no`, `trade_no`, `total_amount`, `send_pay_date`, masked `app_id` / `buyer_logon_id`, and unlocked MCP tool receipt) is written to `artifacts/live_order_evidence_redacted.json` (gitignored).

## License

MIT
