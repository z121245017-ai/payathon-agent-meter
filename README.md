# PAYATHON Agent & Machine Pay Meter

- **Live Web Sandbox**: https://z121245017-ai.github.io/payathon-agent-meter/
- **Repository**: https://github.com/z121245017-ai/payathon-agent-meter

Zero-dependency reference gateway for **PAYATHON 2026 (`Machine Pay` + `Agent Pay`)** demonstrating:

- **Integer-fen per-token & per-tool metering** (`doc.verify`, `bill.split`, `contract.scan`) without floating-point drift.
- **Agent budget policy guardrails** (tool allowlist, per-call cap, daily cap, and human approval thresholds).
- **402 payment challenge + timing-safe HMAC receipt verification + replay protection**.

## Quick Verification

```bash
npm test
npm start
```

## License

MIT
