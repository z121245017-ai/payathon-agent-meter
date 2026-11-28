import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import {
  buildCanonicalSignContent,
  callAlipayGateway,
  extractRawResponseNode,
  normalizePemKey,
  signAlipayParams,
  verifyAlipayResponseSignature,
} from "../src/alipay_openapi_rsa2.js";
import { encodeQrMatrix, renderQrSvg, renderQrTerminalHalfBlocks } from "../src/qr_terminal.js";
import {
  enforceLiveAmountCap,
  executeLiveOrderFlow,
  parseCliArgs,
} from "../scripts/run_live_alipay_order.js";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_SCRIPT = path.resolve(__dirname, "..", "scripts", "run_live_alipay_order.js");

const TEST_RSA_PAIR = crypto.generateKeyPairSync("rsa", {
  modulusLength: 2048,
  publicKeyEncoding: { type: "spki", format: "pem" },
  privateKeyEncoding: { type: "pkcs8", format: "pem" },
});

function stripPemHeaders(pem) {
  return pem
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
    .replace(/-----END [A-Z0-9 ]+-----/g, "")
    .replace(/\s+/g, "");
}

test("normalizePemKey wraps bare Alipay Key Tool Base64 into clean 64-char PKCS#8 and SPKI PEM blocks", () => {
  const barePriv = stripPemHeaders(TEST_RSA_PAIR.privateKey);
  const barePub = stripPemHeaders(TEST_RSA_PAIR.publicKey);

  const normPriv = normalizePemKey(`  ${barePriv.slice(0, 50)}\n  ${barePriv.slice(50)}  `, "PRIVATE");
  const privLines = normPriv.split("\n");
  assert.equal(privLines[0], ["-----BEGIN", "PRIVATE KEY-----"].join(" "));
  assert.equal(privLines.at(-1), ["-----END", "PRIVATE KEY-----"].join(" "));
  for (const bodyLine of privLines.slice(1, -2)) {
    assert.equal(bodyLine.length, 64);
  }
  assert.ok(privLines.at(-2).length <= 64 && privLines.at(-2).length > 0);

  // Verify OpenSSL / node:crypto parses normalized PEM cleanly
  const keyObj = crypto.createPrivateKey(normPriv);
  assert.equal(keyObj.asymmetricKeyType, "rsa");

  const normPub = normalizePemKey(barePub, "PUBLIC");
  assert.equal(normPub.split("\n")[0], ["-----BEGIN", "PUBLIC KEY-----"].join(" "));

  // Legacy PKCS#1 RSA PEM is automatically upgraded to PKCS#8 PEM
  const pkcs1Pem = crypto
    .createPrivateKey(TEST_RSA_PAIR.privateKey)
    .export({ type: "pkcs1", format: "pem" })
    .toString();
  const upgradedPkcs8 = normalizePemKey(pkcs1Pem, "PRIVATE");
  assert.equal(upgradedPkcs8.split("\n")[0], ["-----BEGIN", "PRIVATE KEY-----"].join(" "));

  assert.throws(() => normalizePemKey("", "PRIVATE"), /MISSING_PEM_KEY/);
  assert.throws(() => normalizePemKey(barePriv, "SECRET"), /INVALID_PEM_KEY_TYPE/);
});

test("buildCanonicalSignContent sorts ASCII keys, omits sign/empty fields, and verifies RSA-SHA256 signatures", () => {
  const params = {
    version: "1.0",
    app_id: "2021000012345678",
    sign: "should_be_ignored",
    empty_str: "",
    null_val: null,
    undef_val: undefined,
    charset: "utf-8",
    sign_type: "RSA2",
    method: "alipay.aipay.agent.payment.precreate",
    biz_content: '{"out_trade_no":"ORD_01","total_amount":"0.01"}',
    app_auth_token: "tok_abc",
  };

  // Note ASCII order: `app_auth_token` ('_' = 95) vs `app_id` ('_' = 95, 'a' < 'i')
  const canonical = buildCanonicalSignContent(params);
  assert.equal(
    canonical,
    [
      "app_auth_token=tok_abc",
      "app_id=2021000012345678",
      'biz_content={"out_trade_no":"ORD_01","total_amount":"0.01"}',
      "charset=utf-8",
      "method=alipay.aipay.agent.payment.precreate",
      "sign_type=RSA2",
      "version=1.0",
    ].join("&"),
  );

  const barePriv = stripPemHeaders(TEST_RSA_PAIR.privateKey);
  const barePub = stripPemHeaders(TEST_RSA_PAIR.publicKey);
  const sig = signAlipayParams(params, barePriv);
  assert.equal(verifyAlipayResponseSignature(canonical, sig, barePub), true);

  // Tampered payload or signature must be rejected
  assert.equal(verifyAlipayResponseSignature(`${canonical}&tamper=1`, sig, barePub), false);
  const flippedSig = `${sig.slice(0, -4)}${sig.slice(-4) === "AAAA" ? "BBBB" : "AAAA"}`;
  assert.equal(verifyAlipayResponseSignature(canonical, flippedSig, barePub), false);

  // Escaped forward slashes inside raw response JSON node must be preserved verbatim
  const rawEnvelope =
    '{"alipay_trade_precreate_response":{"code":"10000","qr_code":"https:\\/\\/qr.alipay.com\\/bax01"},"sign":"x"}';
  assert.equal(
    extractRawResponseNode(rawEnvelope, "alipay_trade_precreate_response"),
    '{"code":"10000","qr_code":"https:\\/\\/qr.alipay.com\\/bax01"}',
  );
});

test("callAlipayGateway rejects tampered Alipay response signatures when alipayPublicKey is configured", async () => {
  const barePriv = stripPemHeaders(TEST_RSA_PAIR.privateKey);
  const barePub = stripPemHeaders(TEST_RSA_PAIR.publicKey);

  await assert.rejects(
    () =>
      callAlipayGateway({
        appId: "2021000011112222",
        privateKey: barePriv,
        alipayPublicKey: barePub,
        method: "alipay.trade.precreate",
        bizContent: { out_trade_no: "ORD_TAMPER", total_amount: "0.01", subject: "Tamper check" },
        transport: async () => ({
          status: 200,
          body: JSON.stringify({
            alipay_trade_precreate_response: {
              code: "10000",
              msg: "Success",
              out_trade_no: "ORD_TAMPER",
              qr_code: "https://qr.alipay.com/bax_fake",
            },
            sign: Buffer.from("forged-signature").toString("base64"),
          }),
        }),
      }),
    /ALIPAY_RESPONSE_SIGNATURE_INVALID/,
  );
});

test("executeLiveOrderFlow polls precreate -> WAIT_SCAN -> WAIT_BUYER_PAY -> TRADE_SUCCESS and unlocks AgentMeter receipt", async () => {
  const barePriv = stripPemHeaders(TEST_RSA_PAIR.privateKey);
  const barePub = stripPemHeaders(TEST_RSA_PAIR.publicKey);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "payathon-live-test-"));
  const outEvidencePath = path.join(tmpDir, "live_order_evidence_redacted.json");
  const qrHtmlPath = path.join(tmpDir, "qr_helper.html");

  let queryPollStep = 0;
  const seenMethods = [];

  const mockTransport = async ({ body }) => {
    const form = new URLSearchParams(body);
    const reqParams = Object.fromEntries(form.entries());
    seenMethods.push(reqParams.method);

    // Verify every outbound request carries a valid RSA2 signature
    assert.equal(
      verifyAlipayResponseSignature(buildCanonicalSignContent(reqParams), reqParams.sign, barePub),
      true,
    );

    const biz = JSON.parse(reqParams.biz_content);
    const respKey = `${reqParams.method.replace(/\./g, "_")}_response`;
    let respPayload;

    if (reqParams.method === "alipay.aipay.agent.payment.precreate") {
      respPayload = {
        code: "10000",
        msg: "Success",
        out_trade_no: biz.out_trade_no,
        qr_code: "https://qr.alipay.com/bax09988776655443322",
      };
    } else if (reqParams.method === "alipay.trade.query") {
      queryPollStep++;
      if (queryPollStep === 1) {
        respPayload = {
          code: "40004",
          msg: "Business Failed",
          sub_code: "ACQ.TRADE_NOT_EXIST",
          sub_msg: "交易不存在",
        };
      } else if (queryPollStep === 2) {
        respPayload = {
          code: "10000",
          msg: "Success",
          out_trade_no: biz.out_trade_no,
          trade_no: "20261129220014888810009999",
          trade_status: "WAIT_BUYER_PAY",
          total_amount: "0.23",
        };
      } else {
        respPayload = {
          code: "10000",
          msg: "Success",
          out_trade_no: biz.out_trade_no,
          trade_no: "20261129220014888810009999",
          trade_status: "TRADE_SUCCESS",
          total_amount: "0.23",
          send_pay_date: "2026-11-29 09:15:32",
          buyer_logon_id: "13912348899",
        };
      }
    } else {
      throw new Error(`Unexpected method: ${reqParams.method}`);
    }

    const rawNodeJson = JSON.stringify(respPayload).replace(/\//g, "\\/");
    const signer = crypto.createSign("RSA-SHA256");
    signer.update(rawNodeJson, "utf8");
    const respSign = signer.sign(TEST_RSA_PAIR.privateKey, "base64");

    return {
      status: 200,
      body: `{"${respKey}":${rawNodeJson},"sign":${JSON.stringify(respSign)}}`,
    };
  };

  try {
    const { evidence, payUrl } = await executeLiveOrderFlow({
      appId: "2021004155667788",
      privateKey: barePriv,
      alipayPublicKey: barePub,
      method: "alipay.aipay.agent.payment.precreate",
      amount: "0.23",
      subject: "NovaCraft AgentMeter MCP Tool Call",
      tool: "doc.verify",
      outTradeNo: "PAYATHON_TEST_20261129_A1",
      pollIntervalMs: 1,
      timeoutMs: 5000,
      outPath: outEvidencePath,
      qrHelperHtmlPath: qrHtmlPath,
      transport: mockTransport,
    });

    assert.equal(payUrl, "https://qr.alipay.com/bax09988776655443322");
    assert.deepEqual(seenMethods, [
      "alipay.aipay.agent.payment.precreate",
      "alipay.trade.query",
      "alipay.trade.query",
      "alipay.trade.query",
    ]);

    assert.equal(evidence.out_trade_no, "PAYATHON_TEST_20261129_A1");
    assert.equal(evidence.trade_no, "20261129220014888810009999");
    assert.equal(evidence.total_amount, "0.23");
    assert.equal(evidence.send_pay_date, "2026-11-29 09:15:32");
    assert.equal(evidence.app_id_masked, "2021********7788");
    assert.equal(evidence.buyer_logon_id_masked, "139******99");
    assert.equal(evidence.alipay_response_signature_verified, true);
    assert.equal(evidence.agent_meter_unlocked_receipt.amountFen, 23);
    assert.equal(evidence.agent_meter_unlocked_receipt.tool, "doc.verify");
    assert.deepEqual(evidence.agent_meter_unlocked_receipt.paymentProof, {
      outTradeNo: "PAYATHON_TEST_20261129_A1",
      tradeNo: "20261129220014888810009999",
    });

    const saved = JSON.parse(fs.readFileSync(outEvidencePath, "utf8"));
    assert.equal(saved.trade_no, "20261129220014888810009999");
    assert.ok(fs.existsSync(qrHtmlPath));

    // Verify QR encoders produce valid self-contained output without external links
    const matrix = encodeQrMatrix(payUrl);
    assert.equal(matrix.length, 29); // Version 3-L (29x29) for 42-byte Alipay QR URL
    assert.ok(renderQrTerminalHalfBlocks(payUrl, { ansi: false }).split("\n").length >= 16);
    assert.match(renderQrSvg(payUrl), /^<svg /);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("hard amount <= 0.50 RMB safety cap and secret CLI flag rejection are enforced", () => {
  assert.deepEqual(enforceLiveAmountCap("0.01"), { amountFen: 1, amountYuan: "0.01" });
  assert.deepEqual(enforceLiveAmountCap("0.50"), { amountFen: 50, amountYuan: "0.50" });
  assert.throws(() => enforceLiveAmountCap("0.51"), /SAFETY_CAP_EXCEEDED/);
  assert.throws(() => enforceLiveAmountCap("9.90"), /SAFETY_CAP_EXCEEDED/);
  assert.deepEqual(enforceLiveAmountCap("0.99", { allowHigher: true }), {
    amountFen: 99,
    amountYuan: "0.99",
  });
  assert.throws(() => enforceLiveAmountCap("0"), /ORDER_AMOUNT_TOO_SMALL/);
  assert.throws(() => enforceLiveAmountCap("-0.01"), /INVALID_ORDER_AMOUNT/);

  assert.throws(() => parseCliArgs(["--private-key", "abc"]), /CLI_SECRET_FLAG_FORBIDDEN/);
  assert.throws(() => parseCliArgs(["--app-id=202100"]), /CLI_SECRET_FLAG_FORBIDDEN/);
});

test("CLI --dry-run exits 0 with 2048-bit ephemeral RSA self-check and rejects >0.50 without --allow-higher", async () => {
  const { stdout } = await execFileAsync(process.execPath, [CLI_SCRIPT, "--dry-run", "--amount", "0.01"]);
  const parsed = JSON.parse(stdout);
  assert.equal(parsed.mode, "DRY_RUN_SELF_CHECK");
  assert.equal(parsed.ok, true);
  assert.equal(parsed.rsaKeyBits, 2048);
  assert.equal(parsed.evidence.total_amount, "0.01");
  assert.equal(parsed.evidence.alipay_response_signature_verified, true);
  assert.equal(parsed.evidence.agent_meter_unlocked_receipt.amountFen, 1);

  await assert.rejects(
    () => execFileAsync(process.execPath, [CLI_SCRIPT, "--dry-run", "--amount", "1.00"]),
    /SAFETY_CAP_EXCEEDED/,
  );
});
