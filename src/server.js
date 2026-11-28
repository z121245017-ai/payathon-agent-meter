import crypto from "node:crypto";
import http from "node:http";
import { build402MachinePayChallenge, parsePaymentProofHeader } from "./machine_pay_protocol.js";
import { AgentPayLedger, DEFAULT_TOOLS, quoteUsage, signReceiptPayload } from "./meter.js";

const DEFAULT_POLICY = {
  perCallMaxFen: 200,
  dailyMaxFen: 1000,
  humanApprovalAboveFen: 50,
  allowedTools: Object.keys(DEFAULT_TOOLS),
};

export function createAppServer({ signingSecret } = {}) {
  const secret = signingSecret || process.env.AGENT_PAY_SECRET || crypto.randomBytes(24).toString("hex");
  const ledger = new AgentPayLedger({ signingSecret: secret, policy: DEFAULT_POLICY });

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
    if (req.method === "GET" && url.pathname === "/health") {
      return sendJson(res, 200, { ok: true, tools: Object.keys(DEFAULT_TOOLS), settledCount: ledger.events.length });
    }
    if (req.method === "GET" && url.pathname === "/") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(renderHtml());
    }

    const body = await readJson(req, res);
    if (body === undefined) return;

    try {
      if (req.method === "POST" && url.pathname === "/api/quote") {
        const quote = quoteUsage(body);
        return sendJson(res, 200, { ok: true, quote });
      }
      if (req.method === "POST" && url.pathname === "/api/challenge") {
        const challenge = ledger.createChallenge({
          agentId: String(body.agentId || "agent-default"),
          tool: String(body.tool || "doc.verify"),
          inputTokens: Number(body.inputTokens ?? 0),
          outputTokens: Number(body.outputTokens ?? 0),
          amountFenOverride: body.amountFenOverride !== undefined ? Number(body.amountFenOverride) : undefined,
        });
        const responsePayload = { ok: false, paymentRequired: true, challenge };
        if (body.outTradeNo) {
          responsePayload.machinePay = build402MachinePayChallenge({
            outTradeNo: String(body.outTradeNo),
            tool: challenge.tool,
            inputTokens: Number(body.inputTokens ?? 0),
            outputTokens: Number(body.outputTokens ?? 0),
            payActionUrl: String(body.payActionUrl || ""),
          });
        }
        return sendJson(res, 402, responsePayload);
      }
      if (req.method === "POST" && url.pathname === "/api/execute") {
        const rawProofHeader = req.headers["payment-proof"];
        let verifiedProof = null;
        if (rawProofHeader !== undefined) {
          const parsedProof = parsePaymentProofHeader(
            Array.isArray(rawProofHeader) ? rawProofHeader[0] : rawProofHeader,
          );
          if (!parsedProof.valid) {
            return sendJson(res, 400, { ok: false, status: 400, code: parsedProof.reason });
          }
          verifiedProof = { outTradeNo: parsedProof.outTradeNo, tradeNo: parsedProof.tradeNo };
        }
        const out = ledger.verifyAndSettle({
          challengeId: body.challengeId,
          agentId: String(body.agentId || "agent-default"),
          idempotencyKey: body.idempotencyKey || (verifiedProof ? verifiedProof.tradeNo : undefined),
          signature: body.signature,
          humanApproved: Boolean(body.humanApproved),
        });
        if (out.ok && verifiedProof) {
          out.receipt.paymentProof = verifiedProof;
        }
        return sendJson(res, out.status, out);
      }
      return sendJson(res, 404, { ok: false, code: "NOT_FOUND" });
    } catch (err) {
      return sendJson(res, 400, { ok: false, error: err instanceof Error ? err.message : String(err) });
    }
  });

  return { server, ledger, secret, signReceiptPayload };
}

function sendJson(res, status, payload) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8" });
  res.end(JSON.stringify(payload));
}

async function readJson(req, res) {
  const chunks = [];
  for await (const ch of req) chunks.push(ch);
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (!raw) return {};
  try {
    return JSON.parse(raw);
  } catch {
    sendJson(res, 400, { ok: false, code: "INVALID_JSON" });
    return undefined;
  }
}

function renderHtml() {
  return `<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>Agent & Machine Pay 按量计量网关</title>
<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:780px;margin:24px auto;padding:0 16px;color:#111;background:#f8fafc}
.card{background:#fff;border:1px solid #cbd5e1;border-radius:10px;padding:16px;margin:14px 0}
label{display:block;font-size:13px;margin:8px 0 4px}select,input{width:100%;padding:8px;border:1px solid #cbd5e1;border-radius:6px}
button{margin-top:10px;padding:8px 14px;background:#0f766e;color:#fff;border:0;border-radius:6px;cursor:pointer}
pre{background:#0f172a;color:#e2e8f0;padding:12px;border-radius:8px;overflow:auto;font-size:12px}</style></head>
<body><h2>Agent &amp; Machine Pay 按量计费与预算门控台</h2>
<div class="card"><label>调用工具</label><select id="tool"><option value="doc.verify">引文防幻觉核验 (基础 0.10 元)</option><option value="bill.split">多方账单分摊核算 (基础 0.05 元)</option><option value="contract.scan">合约权限静态扫描 (基础 0.30 元)</option></select>
<label>输入 Token 数</label><input id="inTok" type="number" value="2500">
<label>输出 Token 数</label><input id="outTok" type="number" value="1200">
<button onclick="runQuote()">计算按量报价（整数分结算）</button><pre id="out">点击按钮计算报价...</pre></div>
<script>async function runQuote(){const r=await fetch('/api/quote',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({tool:tool.value,inputTokens:inTok.value,outputTokens:outTok.value})});out.textContent=JSON.stringify(await r.json(),null,2);}</script>
</body></html>`;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT || 8790);
  const host = process.env.HOST || "127.0.0.1";
  const { server } = createAppServer();
  server.listen(port, host, () => {
    console.log(`payathon-agent-meter listening on ${host}:${port}`);
  });
}
