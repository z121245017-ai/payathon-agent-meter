/**
 * Zero-dependency Alipay Open Platform OpenAPI v2 `RSA2` (`SHA256withRSA`) client.
 * Supports `alipay.trade.precreate`, `alipay.aipay.agent.payment.precreate`,
 * custom Aipay / Agent Pay SDK methods, and `alipay.trade.query`.
 */
import crypto from "node:crypto";
import http from "node:http";
import https from "node:https";

export const DEFAULT_ALIPAY_GATEWAY_URL = "https://openapi.alipay.com/gateway.do";

function buildPemArmor(kind) {
  const label = `${kind} KEY`;
  return {
    begin: ["-----BEGIN", `${label}-----`].join(" "),
    end: ["-----END", `${label}-----`].join(" "),
  };
}

/**
 * Normalizes bare Base64 strings from Alipay Open Platform Key Tool or messy PEM blocks
 * into clean 64-character-line PKCS#8 (`PRIVATE KEY`) or SPKI (`PUBLIC KEY`) PEM format.
 */
export function normalizePemKey(rawKey, type = "PRIVATE") {
  if (!rawKey || typeof rawKey !== "string" || !rawKey.trim()) {
    throw new Error("MISSING_PEM_KEY");
  }
  const kind = String(type || "PRIVATE").trim().toUpperCase();
  if (kind !== "PRIVATE" && kind !== "PUBLIC") {
    throw new Error(`INVALID_PEM_KEY_TYPE:${type}`);
  }

  let working = rawKey.replace(/\\r/g, "\r").replace(/\\n/g, "\n").trim();

  // If a caller provides a legacy PKCS#1 RSA key block, upgrade it to PKCS#8 first.
  const pkcs1Header = ["-----BEGIN RSA", "PRIVATE KEY-----"].join(" ");
  if (kind === "PRIVATE" && working.includes(pkcs1Header)) {
    working = crypto.createPrivateKey(working).export({ type: "pkcs8", format: "pem" }).toString();
  }

  const stripped = working
    .replace(/-----BEGIN [A-Z0-9 ]+-----/g, "")
    .replace(/-----END [A-Z0-9 ]+-----/g, "")
    .replace(/\s+/g, "");

  if (!stripped || !/^[A-Za-z0-9+/]+={0,2}$/.test(stripped)) {
    throw new Error("INVALID_BASE64_KEY");
  }

  const lines = stripped.match(/.{1,64}/g) || [];
  const { begin, end } = buildPemArmor(kind);
  return `${begin}\n${lines.join("\n")}\n${end}`;
}

/**
 * Builds canonical Alipay OpenAPI v2 signing string:
 * 1. Excludes `sign` and empty / null / undefined values;
 * 2. Sorts remaining parameter keys strictly by ASCII lexicographical order;
 * 3. Joins `k=v` pairs with `&`.
 */
export function buildCanonicalSignContent(params) {
  if (!params || typeof params !== "object") {
    throw new Error("INVALID_SIGN_PARAMS");
  }
  const pairs = [];
  for (const [key, rawVal] of Object.entries(params)) {
    if (key === "sign" || rawVal === undefined || rawVal === null) {
      continue;
    }
    const strVal = typeof rawVal === "object" ? JSON.stringify(rawVal) : String(rawVal);
    if (strVal === "") {
      continue;
    }
    pairs.push([key, strVal]);
  }
  pairs.sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return pairs.map(([k, v]) => `${k}=${v}`).join("&");
}

/**
 * Signs Alipay OpenAPI v2 parameters with `RSA-SHA256` (`RSA2`) and returns Base64 signature.
 */
export function signAlipayParams(params, privateKeyPem) {
  const canonical = buildCanonicalSignContent(params);
  const pem = normalizePemKey(privateKeyPem, "PRIVATE");
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(canonical, "utf8");
  signer.end();
  return signer.sign(pem, "base64");
}

/**
 * Verifies Alipay OpenAPI synchronous response signature (`RSA-SHA256` Base64)
 * against the verbatim `*_response` JSON node string.
 */
export function verifyAlipayResponseSignature(rawResponseNodeJson, signBase64, alipayPublicKeyPem) {
  if (!rawResponseNodeJson || !signBase64 || !alipayPublicKeyPem) {
    return false;
  }
  const payload =
    typeof rawResponseNodeJson === "string" ? rawResponseNodeJson : JSON.stringify(rawResponseNodeJson);
  const cleanSign = String(signBase64).trim();
  if (!payload || !cleanSign) {
    return false;
  }
  const pubPem = normalizePemKey(alipayPublicKeyPem, "PUBLIC");
  try {
    const verifier = crypto.createVerify("RSA-SHA256");
    verifier.update(payload, "utf8");
    verifier.end();
    return verifier.verify(pubPem, cleanSign, "base64");
  } catch {
    return false;
  }
}

/**
 * Formats a `Date` into Alipay's required Beijing Time (`GMT+8`) `yyyy-MM-dd HH:mm:ss`.
 */
export function formatAlipayTimestamp(date = new Date()) {
  const bjtMillis = date.getTime() + 8 * 60 * 60 * 1000;
  return new Date(bjtMillis).toISOString().slice(0, 19).replace("T", " ");
}

/**
 * Extracts the exact verbatim JSON substring of a top-level property (such as
 * `alipay_trade_precreate_response`) without mutating escaped slashes (`\/`) or whitespace.
 */
export function extractRawResponseNode(rawEnvelopeJson, targetKey) {
  if (typeof rawEnvelopeJson !== "string" || !targetKey) {
    return null;
  }
  const len = rawEnvelopeJson.length;
  let depth = 0;

  function skipString(startIdx) {
    let idx = startIdx + 1;
    while (idx < len) {
      const ch = rawEnvelopeJson[idx];
      if (ch === "\\") {
        idx += 2;
        continue;
      }
      if (ch === '"') {
        return idx;
      }
      idx++;
    }
    return len - 1;
  }

  function scanValueEnd(startIdx) {
    const first = rawEnvelopeJson[startIdx];
    if (first === '"') {
      return skipString(startIdx) + 1;
    }
    if (first === "{" || first === "[") {
      let subDepth = 0;
      for (let j = startIdx; j < len; j++) {
        const ch = rawEnvelopeJson[j];
        if (ch === '"') {
          j = skipString(j);
          continue;
        }
        if (ch === "{" || ch === "[") subDepth++;
        else if (ch === "}" || ch === "]") {
          subDepth--;
          if (subDepth === 0) return j + 1;
        }
      }
      return len;
    }
    let j = startIdx;
    while (j < len && !/[\s,}\]]/.test(rawEnvelopeJson[j])) {
      j++;
    }
    return j;
  }

  for (let i = 0; i < len; i++) {
    const ch = rawEnvelopeJson[i];
    if (ch === '"') {
      const strEnd = skipString(i);
      if (depth === 1) {
        let k = strEnd + 1;
        while (k < len && /\s/.test(rawEnvelopeJson[k])) k++;
        if (rawEnvelopeJson[k] === ":") {
          let decodedKey = "";
          try {
            decodedKey = JSON.parse(rawEnvelopeJson.slice(i, strEnd + 1));
          } catch {
            decodedKey = "";
          }
          let valStart = k + 1;
          while (valStart < len && /\s/.test(rawEnvelopeJson[valStart])) valStart++;
          const valEnd = scanValueEnd(valStart);
          if (decodedKey === targetKey) {
            return rawEnvelopeJson.slice(valStart, valEnd);
          }
          i = valEnd - 1;
          continue;
        }
      }
      i = strEnd;
      continue;
    }
    if (ch === "{" || ch === "[") depth++;
    else if (ch === "}" || ch === "]") depth--;
  }
  return null;
}

export function httpsFormPostTransport({ url, headers, body, timeoutMs = 15000 }) {
  return new Promise((resolve, reject) => {
    const parsedUrl = new URL(url);
    const client = parsedUrl.protocol === "http:" ? http : https;
    const bodyBuf = Buffer.from(body, "utf8");

    const req = client.request(
      parsedUrl,
      {
        method: "POST",
        headers: {
          ...headers,
          "Content-Length": String(bodyBuf.length),
        },
      },
      (res) => {
        const chunks = [];
        res.on("data", (chunk) => chunks.push(chunk));
        res.on("end", () => {
          resolve({
            status: res.statusCode || 200,
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      },
    );

    req.setTimeout(timeoutMs, () => {
      req.destroy(new Error(`ALIPAY_GATEWAY_TIMEOUT_${timeoutMs}MS`));
    });
    req.on("error", reject);
    req.write(bodyBuf);
    req.end();
  });
}

/**
 * Calls Alipay OpenAPI v2 gateway (`POST application/x-www-form-urlencoded;charset=utf-8`)
 * with automatic `RSA2` request signing and optional `RSA2` response signature verification.
 */
export async function callAlipayGateway({
  appId,
  privateKey,
  alipayPublicKey,
  method,
  bizContent,
  gatewayUrl = DEFAULT_ALIPAY_GATEWAY_URL,
  notifyUrl,
  timestamp,
  transport = httpsFormPostTransport,
}) {
  if (!appId || typeof appId !== "string" || !appId.trim()) {
    throw new Error("MISSING_ALIPAY_APP_ID");
  }
  if (!privateKey || typeof privateKey !== "string" || !privateKey.trim()) {
    throw new Error("MISSING_ALIPAY_PRIVATE_KEY");
  }
  if (!method || typeof method !== "string" || !method.trim()) {
    throw new Error("MISSING_ALIPAY_METHOD");
  }

  const cleanMethod = method.trim();
  const serializedBiz =
    typeof bizContent === "string" ? bizContent : JSON.stringify(bizContent ?? {});

  const requestParams = {
    app_id: appId.trim(),
    method: cleanMethod,
    format: "JSON",
    charset: "utf-8",
    sign_type: "RSA2",
    timestamp: timestamp || formatAlipayTimestamp(),
    version: "1.0",
    biz_content: serializedBiz,
  };
  if (notifyUrl && String(notifyUrl).trim()) {
    requestParams.notify_url = String(notifyUrl).trim();
  }

  requestParams.sign = signAlipayParams(requestParams, privateKey);

  // Append ?charset=utf-8 per Alipay OpenAPI v2 servlet guidance unless already present in URL
  const targetUrl = new URL(gatewayUrl);
  if (!targetUrl.searchParams.has("charset")) {
    targetUrl.searchParams.set("charset", "utf-8");
  }

  const formBody = new URLSearchParams(requestParams).toString();
  const rawTransportResult = await transport({
    url: targetUrl.toString(),
    gatewayUrl,
    method: "POST",
    headers: {
      "Content-Type": "application/x-www-form-urlencoded;charset=utf-8",
      Accept: "application/json",
    },
    body: formBody,
    params: { ...requestParams },
  });

  const rawBodyText =
    typeof rawTransportResult === "string"
      ? rawTransportResult
      : typeof rawTransportResult?.body === "string"
        ? rawTransportResult.body
        : JSON.stringify(rawTransportResult?.body ?? rawTransportResult ?? {});

  let envelope;
  try {
    envelope = JSON.parse(rawBodyText);
  } catch {
    throw new Error(`ALIPAY_INVALID_JSON_RESPONSE:${rawBodyText.slice(0, 160)}`);
  }

  const expectedKey = `${cleanMethod.replace(/\./g, "_")}_response`;
  const actualKey = envelope[expectedKey]
    ? expectedKey
    : envelope.error_response
      ? "error_response"
      : Object.keys(envelope).find((k) => k.endsWith("_response"));

  if (!actualKey || !envelope[actualKey]) {
    throw new Error(`ALIPAY_MISSING_RESPONSE_NODE:${expectedKey}`);
  }

  const responseNode = envelope[actualKey];
  const rawResponseNodeJson =
    extractRawResponseNode(rawBodyText, actualKey) || JSON.stringify(responseNode);

  let signatureVerified = false;
  if (alipayPublicKey && String(alipayPublicKey).trim()) {
    if (!envelope.sign) {
      throw new Error("ALIPAY_RESPONSE_MISSING_SIGN");
    }
    const valid = verifyAlipayResponseSignature(rawResponseNodeJson, envelope.sign, alipayPublicKey);
    if (!valid) {
      throw new Error("ALIPAY_RESPONSE_SIGNATURE_INVALID");
    }
    signatureVerified = true;
  }

  const payUrl =
    responseNode.qr_code ||
    responseNode.pay_url ||
    responseNode.cashier_url ||
    responseNode.payment_url ||
    null;

  return {
    ok: responseNode.code === "10000",
    code: responseNode.code || null,
    msg: responseNode.msg || null,
    subCode: responseNode.sub_code || null,
    subMsg: responseNode.sub_msg || null,
    method: cleanMethod,
    responseKey: actualKey,
    data: responseNode,
    payUrl,
    sign: envelope.sign || null,
    signatureVerified,
    rawResponseNodeJson,
    requestParams,
  };
}
