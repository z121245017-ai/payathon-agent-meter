# PAYATHON Agent & Machine Pay Meter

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
