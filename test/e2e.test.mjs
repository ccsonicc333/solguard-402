import test from "node:test";
import assert from "node:assert/strict";
import dns from "node:dns/promises";
import http from "node:http";
import { execFile, spawn } from "node:child_process";
import { promisify } from "node:util";
import { fileURLToPath } from "node:url";
import path from "node:path";

import { createRequestHandler, createServer, resolveRuntimeConfig, ROUTES } from "../src/server.mjs";
import { analyzeEvmBytecode, auditSoliditySource } from "../src/analyzer.mjs";
import { isPrivateIP } from "../src/net.mjs";

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TEAM_PAY_TO = "0x62bADf599C2ff65dEB55165178d716AF42b807B1";
const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const QA_PREVIEW_TOKEN = "local-qa-solguard-token";

async function startHttp(srv) {
  await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
  const addr = srv.address();
  return `http://127.0.0.1:${addr.port}`;
}

async function stopHttp(srv) {
  await new Promise((resolve) => srv.close(resolve));
}

async function withLocalTunProxySupportIfDetected(fn) {
  let enabled = false;
  try {
    const rec = await dns.lookup("mainnet.base.org");
    if (/^198\.(18|19)\./.test(rec.address)) {
      process.env.SOLGUARD_ALLOW_TUN_FAKE_IP = "true";
      enabled = true;
    }
  } catch {}
  try {
    return await fn();
  } finally {
    if (enabled) delete process.env.SOLGUARD_ALLOW_TUN_FAKE_IP;
  }
}

let server;
let baseUrl;

test.before(async () => {
  server = createServer({
    payTo: TEAM_PAY_TO,
    previewToken: QA_PREVIEW_TOKEN,
  });
  baseUrl = await startHttp(server);
});

test.after(async () => {
  await stopHttp(server);
});

test("1. GET /health and GET / return catalog with team Base payTo and pricing", async () => {
  const h = await fetch(`${baseUrl}/health`);
  assert.equal(h.status, 200);
  const hJson = await h.json();
  assert.equal(hJson.status, "ok");
  assert.equal(hJson.service, "solguard-402");
  assert.equal(hJson.payToConfigured, true);

  const cat = await fetch(`${baseUrl}/`);
  assert.equal(cat.status, 200);
  const catJson = await cat.json();
  assert.equal(catJson.endpoints.length, 3);
  assert.equal(catJson.payment.payTo, TEAM_PAY_TO);
  assert.equal(catJson.payment.network, "eip155:8453");
});

test("2. x402 v2 returns HTTP 402 with valid Base64 PAYMENT-REQUIRED & Bazaar schema ($0.05 & $0.08)", async () => {
  const r1 = await fetch(`${baseUrl}/v1/contract-risk?chain=base&address=${BASE_USDC}`);
  assert.equal(r1.status, 402);
  const h1 = JSON.parse(Buffer.from(r1.headers.get("payment-required"), "base64").toString("utf8"));
  assert.equal(h1.x402Version, 2);
  assert.equal(h1.accepts[0].amount, "50000");
  assert.equal(h1.accepts[0].payTo, TEAM_PAY_TO);
  assert.equal(h1.accepts[0].network, "eip155:8453");
  assert.equal(h1.accepts[0].asset, BASE_USDC);
  assert.ok(h1.extensions.bazaar.schema.$schema);

  const r2 = await fetch(`${baseUrl}/v1/solidity-audit`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ source: "pragma solidity 0.8.28; contract A {}" }),
  });
  assert.equal(r2.status, 402);
  const h2 = JSON.parse(Buffer.from(r2.headers.get("payment-required"), "base64").toString("utf8"));
  assert.equal(h2.accepts[0].amount, "80000");
});

test("3. Regression: Malformed / base64('null') / v1 PAYMENT-SIGNATURE -> 400; legacy X-PAYMENT ignored -> 402", async () => {
  const bad = [
    Buffer.from("null").toString("base64"),
    Buffer.from("[]").toString("base64"),
    Buffer.from(JSON.stringify({ x402Version: 1 })).toString("base64"),
    "!!!invalid!!!",
  ];
  for (const sig of bad) {
    const res = await fetch(`${baseUrl}/v1/solidity-audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": sig },
      body: JSON.stringify({ source: "contract A {}" }),
    });
    assert.equal(res.status, 400);
  }

  const legacy = await fetch(`${baseUrl}/v1/solidity-audit`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-PAYMENT": Buffer.from(JSON.stringify({ x402Version: 1 })).toString("base64"),
    },
    body: JSON.stringify({ source: "contract A {}" }),
  });
  assert.equal(legacy.status, 402);
});

test("4. Regression: Fail-closed on missing/zero X402_PAY_TO, network/asset mismatch, and CLI boot refusal", async () => {
  const zeroSrv = createServer({ payTo: "0x0000000000000000000000000000000000000000" });
  const zeroUrl = await startHttp(zeroSrv);
  try {
    assert.equal((await fetch(`${zeroUrl}/health`)).status, 503);
    assert.equal((await fetch(`${zeroUrl}/v1/contract-risk?address=${BASE_USDC}`)).status, 503);
  } finally {
    await stopHttp(zeroSrv);
  }

  const mismatchSrv = createServer({
    payTo: TEAM_PAY_TO,
    network: "eip155:8453",
    asset: "0x036CbD53842c5426634e7929541eC2318f3dCF7e",
  });
  const mismatchUrl = await startHttp(mismatchSrv);
  try {
    assert.equal((await fetch(`${mismatchUrl}/v1/contract-risk?address=${BASE_USDC}`)).status, 503);
  } finally {
    await stopHttp(mismatchSrv);
  }

  const serverPath = path.resolve(__dirname, "../src/server.mjs");
  await assert.rejects(
    execFileAsync(process.execPath, [serverPath], {
      env: { ...process.env, X402_PAY_TO: "", PORT: "0" },
    }),
    (err) => err.code === 1 && /refused to start/i.test(err.stderr)
  );
});

test("5. Regression: Strict /settle (requires success===true + 64-hex EVM tx hash) & verify->execute->settle order", async () => {
  let settleMode = "empty";
  let settleCalls = 0;

  const mockFac = http.createServer((req, res) => {
    if (req.url === "/verify" && req.method === "POST") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ isValid: true }));
    }
    if (req.url === "/settle" && req.method === "POST") {
      settleCalls++;
      if (settleMode === "empty") {
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end("{}");
      }
      if (settleMode === "short-tx") {
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end(JSON.stringify({ success: true, transaction: "0x1234567890" }));
      }
      if (settleMode === "invalid-json") {
        res.writeHead(200, { "Content-Type": "text/plain" });
        return res.end("broken");
      }
      if (settleMode === "valid") {
        res.writeHead(200, { "Content-Type": "application/json" });
        return res.end(
          JSON.stringify({
            success: true,
            transaction: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          })
        );
      }
    }
    res.writeHead(404);
    res.end();
  });
  const facUrl = await startHttp(mockFac);

  let failHandler = false;
  const mockRoutes = {
    "/v1/solidity-audit": {
      ...ROUTES["/v1/solidity-audit"],
      handler: async (params) => {
        if (failHandler) throw new Error("Simulated analysis crash");
        return auditSoliditySource(params);
      },
    },
  };

  const paidSrv = createServer({
    payTo: TEAM_PAY_TO,
    facilitatorUrl: facUrl,
    previewToken: "",
    routes: mockRoutes,
  });
  const paidUrl = await startHttp(paidSrv);
  const validSig = Buffer.from(
    JSON.stringify({ x402Version: 2, scheme: "exact", network: "eip155:8453", payload: { sig: "0x1" } })
  ).toString("base64");

  try {
    for (const mode of ["empty", "short-tx", "invalid-json"]) {
      settleMode = mode;
      const res = await fetch(`${paidUrl}/v1/solidity-audit`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": validSig },
        body: JSON.stringify({ source: "pragma solidity 0.8.28; contract Clean {}" }),
      });
      assert.equal(res.status, 402, `Expected 402 for settleMode=${mode}`);
    }

    const beforeFail = settleCalls;
    failHandler = true;
    settleMode = "valid";
    const fRes = await fetch(`${paidUrl}/v1/solidity-audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": validSig },
      body: JSON.stringify({ source: "pragma solidity 0.8.28; contract Clean {}" }),
    });
    assert.equal(fRes.status, 502);
    assert.equal(settleCalls, beforeFail, "Handler failure must NOT trigger /settle");

    failHandler = false;
    const okRes = await fetch(`${paidUrl}/v1/solidity-audit`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": validSig },
      body: JSON.stringify({ source: "pragma solidity 0.8.28; contract Clean {}" }),
    });
    assert.equal(okRes.status, 200);
    assert.ok(okRes.headers.get("payment-response"));
  } finally {
    await stopHttp(paidSrv);
    await stopHttp(mockFac);
  }
});

test("6. Regression: Full IPv4/IPv6 SSRF guard & invalid inputs return 400 BEFORE 402", async () => {
  for (const ip of ["::", "::1", "::ffff:127.0.0.1", "::ffff:7f00:1", "64:ff9b::127.0.0.1", "fc00::1", "fe80::1", "169.254.169.254", "198.18.0.1"]) {
    assert.equal(isPrivateIP(ip), true, `Expected isPrivateIP(${ip}) === true`);
  }
  assert.equal(isPrivateIP("1.1.1.1"), false);

  const badAddr = await fetch(`${baseUrl}/v1/contract-risk?chain=base&address=not-an-address`);
  assert.equal(badAddr.status, 400);
  assert.equal((await badAddr.json()).charged, false);

  const badChain = await fetch(`${baseUrl}/v1/contract-risk?chain=http://127.0.0.1&address=${BASE_USDC}`);
  assert.equal(badChain.status, 400);

  const emptySol = await fetch(`${baseUrl}/v1/solidity-audit`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ source: "   " }),
  });
  assert.equal(emptySol.status, 400);
});

test("7. Unit: EVM bytecode disassembler skips PUSH data & detects EIP-1167 / real opcodes / selectors", () => {
  // PUSH32 containing 0xff bytes followed by STOP -> must NOT falsely flag SELFDESTRUCT
  const push32Safe = `0x7f${"ff".repeat(32)}00`;
  const rSafe = analyzeEvmBytecode(push32Safe);
  assert.equal(rSafe.opcodes.selfdestruct, false);

  // PUSH4 mint(address,uint256) (0x40c10f19) + real SELFDESTRUCT (0xff)
  const dangerous = "0x6340c10f19ff";
  const rBad = analyzeEvmBytecode(dangerous);
  assert.equal(rBad.opcodes.selfdestruct, true);
  assert.ok(rBad.selectors.includes("0x40c10f19"));

  // EIP-1167 minimal proxy clone
  const impl = "1122334455667788990011223344556677889900";
  const clone = `0x363d3d373d3d3d363d73${impl}5af43d82803e903d91602b57fd5bf3`;
  const rClone = analyzeEvmBytecode(clone);
  assert.equal(rClone.eip1167Implementation, `0x${impl}`);
  assert.equal(rClone.opcodes.delegatecall, true);
});

test("8. /v1/solidity-audit catches CEI reentrancy, unprotected mint, tx.origin, delegatecall, spot oracle & vault inflation", async () => {
  const vulnSol = `
    pragma solidity ^0.8.20;
    contract VulnerableVault {
      mapping(address => uint256) public balances;
      function mint(address to, uint256 amt) external {
        balances[to] += amt;
      }
      function withdraw(uint256 amt) external {
        require(tx.origin == msg.sender);
        (bool ok, ) = msg.sender.call{value: amt}("");
        balances[msg.sender] -= amt;
      }
      function deposit(uint256 assets) external returns (uint256 shares) {
        if (totalSupply() == 0) shares = assets;
        (uint112 r0, uint112 r1, ) = pair.getReserves();
        target.delegatecall(msg.data);
      }
    }
  `;
  const res = await fetch(`${baseUrl}/v1/solidity-audit`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Preview-Token": QA_PREVIEW_TOKEN },
    body: JSON.stringify({ source: vulnSol, contractName: "VulnerableVault" }),
  });
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.verdict, "CRITICAL");
  const ids = new Set(data.findings.map((f) => f.ruleId));
  assert.ok(ids.has("SOL_UNPROTECTED_MINT"));
  assert.ok(ids.has("SOL_REENTRANCY_CEI"));
  assert.ok(ids.has("SOL_TX_ORIGIN"));
  assert.ok(ids.has("SOL_DELEGATECALL"));
  assert.ok(ids.has("SOL_SPOT_ORACLE_MANIPULATION"));
  assert.ok(ids.has("SOL_VAULT_INFLATION_RISK"));
});

test("9. Live On-Chain E2E: /v1/contract-risk & /v1/token-guard on Base Mainnet USDC", async () => {
  await withLocalTunProxySupportIfDetected(async () => {
    const r1 = await fetch(`${baseUrl}/v1/contract-risk?chain=base&address=${BASE_USDC}`, {
      headers: { "X-Preview-Token": QA_PREVIEW_TOKEN },
    });
    assert.equal(r1.status, 200);
    const d1 = await r1.json();
    assert.equal(d1.chain, "base");
    assert.equal(d1.chainId, 8453);
    assert.equal(d1.isContract, true);
    assert.equal(d1.proxy.isProxy, true);
    assert.equal(d1.verification.sourcify.verified, true);
    assert.equal(d1.erc20.symbol, "USDC");
    assert.equal(d1.erc20.decimals, 6);

    const r2 = await fetch(`${baseUrl}/v1/token-guard?chain=base&address=${BASE_USDC}`, {
      headers: { "X-Preview-Token": QA_PREVIEW_TOKEN },
    });
    assert.equal(r2.status, 200);
    const d2 = await r2.json();
    assert.equal(d2.isContract, true);
    assert.equal(d2.goplus.available, true);
    assert.equal(d2.goplus.isHoneypot, false);
    assert.ok(d2.goplus.holderCount > 100000);
  });
});

test("10. HTTP MCP (/v1/mcp) & Local STDIO MCP (src/mcp-stdio.mjs) initialize & list 3 tools", async () => {
  const httpList = await fetch(`${baseUrl}/v1/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
  });
  assert.equal(httpList.status, 200);
  const httpJson = await httpList.json();
  assert.equal(httpJson.result.tools.length, 3);

  const mcpPath = path.resolve(__dirname, "../src/mcp-stdio.mjs");
  const child = spawn(process.execPath, [mcpPath], { stdio: ["pipe", "pipe", "pipe"] });
  const lines = [];
  const done = new Promise((resolve, reject) => {
    let buf = "";
    child.stdout.on("data", (c) => {
      buf += c.toString("utf8");
      const parts = buf.split("\n");
      buf = parts.pop();
      for (const p of parts) if (p.trim()) lines.push(JSON.parse(p));
      if (lines.length >= 2) resolve();
    });
    child.on("error", reject);
    setTimeout(() => reject(new Error("STDIO MCP timeout")), 5000);
  });
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }) + "\n");
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }) + "\n");
  child.stdin.end();
  await done;
  child.kill();

  assert.equal(lines[0].result.serverInfo.name, "solguard-402");
  assert.equal(lines[1].result.tools.length, 3);
});

test("11. Regression: 200KB adversarial ReDoS payloads + amplification cap + POST-only /v1/solidity-audit + contractName cap", async () => {
  // GET /v1/solidity-audit must return 405 (matches catalog methods: ["POST"])
  const getRes = await fetch(`${baseUrl}/v1/solidity-audit`);
  assert.equal(getRes.status, 405);

  // Build ~198KB adversarial payload combining all 4 ReDoS vectors + thousands of repeated tx.origin lines
  const p1 = `.call${" ".repeat(25000)}x`;
  const p2 = `pragma solidity ${" ".repeat(25000)}`;
  const p3 = `block.timestamp${"a".repeat(25000)}`;
  const p4 = `.call{${"a".repeat(15000)}[${"b".repeat(15000)}`;
  const repeatedTxOrigin = Array.from({ length: 2800 }, () => "require(tx.origin == msg.sender);").join("\n");
  const giantSource = `${p1}\n${p2}\n${p3}\n${p4}\n${repeatedTxOrigin}`.slice(0, 199_500);
  const longName = "X".repeat(300);

  const started = Date.now();
  const res = await fetch(`${baseUrl}/v1/solidity-audit`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Preview-Token": QA_PREVIEW_TOKEN },
    body: JSON.stringify({ source: giantSource, contractName: longName }),
  });
  const elapsedMs = Date.now() - started;

  assert.equal(res.status, 200);
  assert.ok(elapsedMs < 200, `Adversarial 200KB audit took ${elapsedMs}ms (must be < 200ms)`);

  const data = await res.json();
  assert.equal(data.contractName.length, 120);
  assert.equal(data.findings.length, 200);
  assert.equal(data.findingsTruncated, true);
  assert.ok(data.findingsCount >= 2000);
  assert.ok(data.summaryBySeverity.HIGH >= 2000);
});

test("12. PayAPI Market Canary Spec: unpaid POST/GET 402 fields, /v1/sample, 0.0.0.0/PORT=7860 & Vercel handler", async () => {
  // 1. All 3 paid routes pass PayAPI Canary spec on unpaid POST (example body) and GET-enabled routes on unpaid GET (example query)
  for (const [routePath, route] of Object.entries(ROUTES)) {
    const postRes = await fetch(`${baseUrl}${routePath}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Host": "solguard-402.example.com",
      },
      body: JSON.stringify(route.inputExample),
    });
    assert.equal(postRes.status, 402, `POST ${routePath} must return 402`);
    const postHeader = postRes.headers.get("payment-required");
    assert.ok(postHeader, `POST ${routePath} must include PAYMENT-REQUIRED header`);
    const postBody = await postRes.json();
    const postDecoded = JSON.parse(Buffer.from(postHeader, "base64").toString("utf8"));
    assert.deepEqual(postBody, postDecoded);
    assert.equal(postBody.x402Version, 2);
    assert.equal(postBody.resource.url, `https://solguard-402.example.com${routePath}`);
    const acc = postBody.accepts[0];
    assert.equal(acc.scheme, "exact");
    assert.equal(acc.network, "eip155:8453");
    assert.equal(acc.asset, BASE_USDC);
    assert.equal(acc.payTo, TEAM_PAY_TO);
    assert.equal(acc.amount, route.amountAtomic);
    assert.equal(acc.extra.name, "USD Coin");
    assert.equal(acc.extra.version, "2");

    if ((route.methods || ["GET", "POST"]).includes("GET")) {
      assert.ok(Number(acc.amount) <= 50000, `${routePath} must fit PayAPI $0.05 canary cap`);
      const qs = new URLSearchParams(
        Object.entries(route.inputExample).map(([k, v]) => [k, String(v)])
      ).toString();
      const getRes = await fetch(`${baseUrl}${routePath}?${qs}`, {
        headers: {
          "X-Forwarded-Proto": "https",
          "X-Forwarded-Host": "solguard-402.example.com",
        },
      });
      assert.equal(getRes.status, 402, `GET ${routePath}?${qs} must return 402`);
      const getHeader = getRes.headers.get("payment-required");
      assert.ok(getHeader);
      const getBody = await getRes.json();
      assert.equal(getBody.resource.url, `https://solguard-402.example.com${routePath}?${qs}`);
      assert.equal(getBody.accepts[0].payTo, TEAM_PAY_TO);
      assert.equal(getBody.accepts[0].amount, route.amountAtomic);
    }
  }

  // 2. Unpaid /v1/sample and per-route /v1/sample/<slug> return HTTP 200 static examples
  const allSampleRes = await fetch(`${baseUrl}/v1/sample`);
  assert.equal(allSampleRes.status, 200);
  const allSample = await allSampleRes.json();
  assert.equal(allSample.sample, true);
  assert.ok(allSample.samples["/v1/contract-risk"]);
  assert.ok(allSample.samples["/v1/token-guard"]);

  const crSampleRes = await fetch(`${baseUrl}/v1/sample/contract-risk`);
  assert.equal(crSampleRes.status, 200);
  const crSample = await crSampleRes.json();
  assert.equal(crSample.sample, true);
  assert.equal(crSample.route, "/v1/contract-risk");
  assert.equal(crSample.address, BASE_USDC);

  const samplePostRes = await fetch(`${baseUrl}/v1/sample`, { method: "POST" });
  assert.equal(samplePostRes.status, 405);

  // 3. Config defaults safely to 0.0.0.0, supports PORT=7860, and leaves previewToken empty when unset
  const hfCfg = resolveRuntimeConfig({ port: 7860, payTo: TEAM_PAY_TO, previewToken: "" });
  assert.equal(hfCfg.host, "0.0.0.0");
  assert.equal(hfCfg.port, 7860);
  assert.equal(hfCfg.previewToken, "");
  assert.equal(hfCfg.configError, null);

  // 4. Vercel serverless handler (pre-parsed req.body) works cleanly without stream consumption
  const vercelHandler = createRequestHandler({ payTo: TEAM_PAY_TO });
  let statusCode = 0;
  let respHeaders = {};
  let respBody = "";
  await vercelHandler(
    {
      method: "POST",
      url: "/v1/contract-risk",
      headers: { host: "solguard.vercel.app", "x-forwarded-proto": "https" },
      body: { chain: "base", address: BASE_USDC },
    },
    {
      writeHead(code, hdrs) {
        statusCode = code;
        respHeaders = hdrs;
      },
      end(chunk) {
        respBody = chunk || "";
      },
    }
  );
  assert.equal(statusCode, 402);
  assert.ok(respHeaders["PAYMENT-REQUIRED"]);
  const vercelJson = JSON.parse(respBody);
  assert.equal(vercelJson.resource.url, "https://solguard.vercel.app/v1/contract-risk");
  assert.equal(vercelJson.accepts[0].payTo, TEAM_PAY_TO);

  const apiMod = await import("../api/index.mjs");
  assert.equal(typeof apiMod.default, "function");
});
