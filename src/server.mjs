import crypto from "node:crypto";
import http from "node:http";
import { pathToFileURL } from "node:url";
import {
  analyzeContractRisk,
  analyzeTokenGuard,
  auditSoliditySource,
  normalizeAddress,
  normalizeChain,
  validateSolidityInput,
} from "./analyzer.mjs";
import { InputError } from "./net.mjs";
import {
  BASE_MAINNET_NETWORK,
  buildPaymentRequiredPayload,
  DEFAULT_FACILITATOR,
  isValidPayToAddress,
  resolveNetworkAsset,
  settleX402Payment,
  verifyX402Payment,
} from "./x402.mjs";

export const ROUTES = {
  "/v1/contract-risk": {
    methods: ["GET", "POST"],
    serviceName: "EVM Smart Contract Pre-Sign Security & Proxy Scanner",
    priceUsd: "$0.05",
    amountAtomic: "50000",
    description:
      "Pre-sign on-chain security audit for any EVM contract (Base, Ethereum, Arbitrum, Optimism, Polygon, BSC): live bytecode disassembly (SELFDESTRUCT/DELEGATECALL/tx.origin), EIP-1967 & EIP-1167 proxy implementation resolution, 35+ privileged selector scan, Sourcify v2 verification status, ERC-20/owner probe, and 0-100 risk score. Errors (400/502) are never charged.",
    tags: ["solidity", "evm", "security", "smart-contract", "audit", "proxy", "base"],
    inputExample: { chain: "base", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    inputSchema: {
      type: "object",
      properties: {
        chain: {
          type: "string",
          description: "Chain name or ID: base, ethereum, arbitrum, optimism, polygon, bsc (default: base)",
        },
        address: {
          type: "string",
          description: "EVM contract address (0x + 40 hex chars)",
        },
      },
      required: ["address"],
    },
    outputExample: {
      chain: "base",
      chainId: 8453,
      address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      isContract: true,
      riskScore: 30,
      verdict: "MEDIUM",
      proxy: { isProxy: true, implementation: "0x..." },
      verification: { sourcify: { verified: true, matchType: "exact_match" } },
    },
    validate: (params) => {
      if (params.chain !== undefined && params.chain !== "") normalizeChain(params.chain);
      normalizeAddress(params.address);
    },
    handler: analyzeContractRisk,
  },
  "/v1/token-guard": {
    methods: ["GET", "POST"],
    serviceName: "Pre-Trade EVM Token Honeypot, Tax & Contract Risk Guard",
    priceUsd: "$0.05",
    amountAtomic: "50000",
    description:
      "Pre-trade token safety check combining live EVM bytecode & proxy inspection, Sourcify v2 source verification, and GoPlus honeypot/buy-sell tax/hidden-owner simulation. Errors (400/502) are never charged.",
    tags: ["token", "honeypot", "rug", "security", "evm", "base", "defi"],
    inputExample: { chain: "base", address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
    inputSchema: {
      type: "object",
      properties: {
        chain: {
          type: "string",
          description: "Chain name or ID: base, ethereum, arbitrum, optimism, polygon, bsc (default: base)",
        },
        address: {
          type: "string",
          description: "Token contract address (0x + 40 hex chars)",
        },
      },
      required: ["address"],
    },
    outputExample: {
      chain: "base",
      address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      verdict: "MEDIUM",
      goplus: { available: true, isHoneypot: false, buyTax: 0, sellTax: 0 },
    },
    validate: (params) => {
      if (params.chain !== undefined && params.chain !== "") normalizeChain(params.chain);
      normalizeAddress(params.address);
    },
    handler: analyzeTokenGuard,
  },
  "/v1/solidity-audit": {
    methods: ["POST"],
    serviceName: "Deterministic Solidity Smart Contract Static Security Auditor",
    priceUsd: "$0.08",
    amountAtomic: "80000",
    description:
      "Fast static security audit of Solidity source code (up to 200KB): detects CEI reentrancy, unprotected mint/initialize, tx.origin, delegatecall, selfdestruct, ERC-4626 vault inflation, spot AMM oracle manipulation, unchecked low-level calls, zero-slippage swaps, and outdated pragmas with exact line numbers and remediations.",
    tags: ["solidity", "audit", "security", "smart-contract", "static-analysis", "defi"],
    inputExample: { source: "pragma solidity ^0.8.20;\ncontract Demo {}" },
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "Solidity source code (max 200,000 chars)" },
        contractName: { type: "string", description: "Optional contract label" },
      },
      required: ["source"],
    },
    outputExample: {
      linesAnalyzed: 42,
      riskScore: 65,
      verdict: "HIGH",
      summaryBySeverity: { CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 1, INFO: 0 },
      findings: [],
    },
    validate: (params) => {
      validateSolidityInput(params);
    },
    handler: auditSoliditySource,
  },
};

function timingSafeTokenMatch(expected, provided) {
  if (typeof expected !== "string" || !expected || typeof provided !== "string" || !provided) {
    return false;
  }
  const h1 = crypto.createHash("sha256").update(expected).digest();
  const h2 = crypto.createHash("sha256").update(provided).digest();
  return crypto.timingSafeEqual(h1, h2);
}

function sendJson(res, status, obj, extraHeaders = {}) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-Preview-Token",
    "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
    ...extraHeaders,
  });
  res.end(body);
}

const SAFE_HOST_RE = /^[a-zA-Z0-9.-]+(?::\d{1,5})?$/;

function resolveRequestBaseUrl(req, cfg) {
  if (cfg.hasExplicitPublicBaseUrl) {
    return cfg.publicBaseUrl;
  }
  const rawHost = String(req.headers?.["x-forwarded-host"] || req.headers?.host || "")
    .split(",")[0]
    .trim();
  if (!rawHost || !SAFE_HOST_RE.test(rawHost)) {
    return cfg.publicBaseUrl;
  }
  const rawProto = String(req.headers?.["x-forwarded-proto"] || "")
    .split(",")[0]
    .trim()
    .toLowerCase();
  const proto = rawProto === "https" ? "https" : "http";
  return `${proto}://${rawHost}`;
}

async function readJsonBody(req) {
  if (req.body !== undefined) {
    if (typeof req.body === "string") {
      if (req.body.length > 260_000) throw new InputError("Request body too large (max 260KB)");
      if (!req.body.trim()) return {};
      try {
        const parsed = JSON.parse(req.body);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          throw new InputError("JSON body must be an object");
        }
        return parsed;
      } catch (err) {
        if (err instanceof InputError) throw err;
        throw new InputError("Invalid JSON request body");
      }
    }
    if (req.body && typeof req.body === "object" && !Array.isArray(req.body)) {
      if (JSON.stringify(req.body).length > 260_000) {
        throw new InputError("Request body too large (max 260KB)");
      }
      return req.body;
    }
    throw new InputError("JSON body must be an object");
  }
  let raw = "";
  for await (const chunk of req) {
    raw += chunk;
    if (raw.length > 260_000) throw new InputError("Request body too large (max 260KB)");
  }
  if (!raw.trim()) return {};
  try {
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new InputError("JSON body must be an object");
    }
    return parsed;
  } catch (err) {
    if (err instanceof InputError) throw err;
    throw new InputError("Invalid JSON request body");
  }
}

export function resolveRuntimeConfig(overrides = {}) {
  const port = Number(overrides.port ?? process.env.PORT ?? 8788);
  const host = String(overrides.host ?? process.env.HOST ?? "0.0.0.0");
  const hasExplicitPublicBaseUrl = Boolean(overrides.publicBaseUrl || process.env.PUBLIC_BASE_URL);
  const publicBaseUrl = String(
    overrides.publicBaseUrl ?? process.env.PUBLIC_BASE_URL ?? `http://localhost:${port}`
  ).replace(/\/$/, "");
  const payTo = overrides.payTo !== undefined ? overrides.payTo : process.env.X402_PAY_TO || "";
  const facilitatorUrl = String(
    overrides.facilitatorUrl ?? process.env.X402_FACILITATOR_URL ?? DEFAULT_FACILITATOR
  );
  const network = String(overrides.network ?? process.env.X402_NETWORK ?? BASE_MAINNET_NETWORK);
  const explicitAsset = overrides.asset !== undefined ? overrides.asset : process.env.X402_ASSET || "";
  const previewToken =
    overrides.previewToken !== undefined
      ? overrides.previewToken
      : process.env.X402_PREVIEW_TOKEN || "";

  let asset = null;
  let configError = null;

  if (!isValidPayToAddress(payTo)) {
    configError = "Missing or invalid non-zero EVM address in X402_PAY_TO";
  } else {
    try {
      asset = resolveNetworkAsset(network, explicitAsset || undefined);
    } catch (err) {
      configError = err.message;
    }
  }

  return {
    port,
    host,
    hasExplicitPublicBaseUrl,
    publicBaseUrl,
    payTo,
    facilitatorUrl,
    network,
    asset,
    previewToken,
    configError,
    routes: overrides.routes || ROUTES,
  };
}

export function createRequestHandler(overrides = {}) {
  const cfg = resolveRuntimeConfig(overrides);

  function buildSamplePayload(routePath, baseUrl) {
    const r = cfg.routes[routePath];
    if (!r) return null;
    const slug = routePath.replace(/^\/v1\//, "");
    return {
      sample: true,
      service: "solguard-402",
      route: routePath,
      paidEndpoint: `${baseUrl}${routePath}`,
      sampleUrl: `${baseUrl}/v1/sample/${slug}`,
      priceUsd: r.priceUsd,
      amountAtomic: r.amountAtomic,
      inputExample: r.inputExample,
      ...r.outputExample,
    };
  }

  function getCatalog(baseUrl) {
    return {
      name: "SolGuard 402",
      version: "1.0.0",
      description:
        "Pay-per-call EVM/Solidity Pre-Sign Contract Security & Static Audit API powered by x402 v2 (USDC on Base). Zero API keys, zero subscriptions, errors (400/502) never charged.",
      payment: {
        protocol: "x402",
        version: 2,
        network: cfg.network,
        asset: cfg.asset,
        currency: "USDC",
        payTo: cfg.configError ? null : cfg.payTo,
        facilitator: cfg.facilitatorUrl,
      },
      sampleUrl: `${baseUrl}/v1/sample`,
      endpoints: Object.entries(cfg.routes).map(([path, r]) => ({
        path,
        methods: r.methods || ["GET", "POST"],
        priceUsd: r.priceUsd,
        amountAtomic: r.amountAtomic,
        serviceName: r.serviceName,
        description: r.description,
        tags: r.tags,
        inputExample: r.inputExample,
        sampleUrl: `${baseUrl}/v1/sample/${path.replace(/^\/v1\//, "")}`,
      })),
      mcpEndpoint: `${baseUrl}/v1/mcp`,
    };
  }

  async function handleMcp(req, res) {
    let rpc;
    try {
      rpc = await readJsonBody(req);
    } catch (err) {
      return sendJson(res, 400, {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: err.message },
      });
    }
    const { id = null, method, params = {} } = rpc;

    if (method === "initialize") {
      return sendJson(res, 200, {
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "solguard-402", version: "1.0.0" },
        },
      });
    }

    if (method === "tools/list") {
      return sendJson(res, 200, {
        jsonrpc: "2.0",
        id,
        result: {
          tools: [
            {
              name: "contract_risk",
              description: `${cfg.routes["/v1/contract-risk"].description} (Price: $0.05 USDC via x402)`,
              inputSchema: cfg.routes["/v1/contract-risk"].inputSchema,
            },
            {
              name: "token_guard",
              description: `${cfg.routes["/v1/token-guard"].description} (Price: $0.05 USDC via x402)`,
              inputSchema: cfg.routes["/v1/token-guard"].inputSchema,
            },
            {
              name: "solidity_audit",
              description: `${cfg.routes["/v1/solidity-audit"].description} (Price: $0.08 USDC via x402)`,
              inputSchema: cfg.routes["/v1/solidity-audit"].inputSchema,
            },
          ],
        },
      });
    }

    if (method === "tools/call") {
      if (cfg.configError) {
        return sendJson(res, 503, { error: "Service misconfigured", details: cfg.configError });
      }
      const map = {
        contract_risk: "/v1/contract-risk",
        token_guard: "/v1/token-guard",
        solidity_audit: "/v1/solidity-audit",
      };
      const routePath = map[params.name];
      if (!routePath) {
        return sendJson(res, 200, {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Unknown tool: ${params.name}` },
        });
      }
      const route = cfg.routes[routePath];
      const args = params.arguments || {};
      const previewOk = timingSafeTokenMatch(cfg.previewToken, req.headers["x-preview-token"]);
      if (!previewOk) {
        return sendJson(res, 200, {
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            content: [
              {
                type: "text",
                text: JSON.stringify({
                  error: "Payment required via HTTP x402 v2",
                  endpoint: `${cfg.publicBaseUrl}${routePath}`,
                  priceUsd: route.priceUsd,
                  network: cfg.network,
                  asset: cfg.asset,
                  payTo: cfg.payTo,
                }),
              },
            ],
          },
        });
      }
      try {
        route.validate(args);
        const data = await route.handler(args);
        return sendJson(res, 200, {
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(data) }] },
        });
      } catch (err) {
        return sendJson(res, 200, {
          jsonrpc: "2.0",
          id,
          result: { isError: true, content: [{ type: "text", text: err.message }] },
        });
      }
    }

    return sendJson(res, 200, {
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Unsupported method: ${method}` },
    });
  }

  return async function handleRequest(req, res) {
    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-Preview-Token",
      });
      return res.end();
    }

    const baseUrl = resolveRequestBaseUrl(req, cfg);
    let reqUrl;
    try {
      reqUrl = new URL(req.url || "/", baseUrl);
    } catch {
      return sendJson(res, 400, { error: "Malformed request URL" });
    }
    const pathname = reqUrl.pathname;

    if (pathname === "/health") {
      if (cfg.configError) {
        return sendJson(res, 503, {
          status: "misconfigured",
          service: "solguard-402",
          error: cfg.configError,
        });
      }
      return sendJson(res, 200, {
        status: "ok",
        service: "solguard-402",
        network: cfg.network,
        asset: cfg.asset,
        payToConfigured: true,
        timestamp: new Date().toISOString(),
      });
    }

    if (pathname === "/" || pathname === "/.well-known/x402.json") {
      if (cfg.configError) {
        return sendJson(res, 503, { error: "Service misconfigured", details: cfg.configError });
      }
      return sendJson(res, 200, getCatalog(baseUrl));
    }

    if (pathname === "/v1/sample" || pathname.startsWith("/v1/sample/")) {
      if (req.method !== "GET") {
        return sendJson(res, 405, { error: "Method Not Allowed (use GET)" }, { Allow: "GET" });
      }
      const cacheHeaders = { "Cache-Control": "public, max-age=300" };
      if (pathname === "/v1/sample") {
        const requestedRoute = reqUrl.searchParams.get("route");
        if (requestedRoute) {
          const normalized = requestedRoute.startsWith("/") ? requestedRoute : `/v1/${requestedRoute}`;
          const single = buildSamplePayload(normalized, baseUrl);
          if (!single) {
            return sendJson(res, 404, {
              error: `Unknown sample route: ${requestedRoute}`,
              availableRoutes: Object.keys(cfg.routes),
            });
          }
          return sendJson(res, 200, single, cacheHeaders);
        }
        const samples = Object.fromEntries(
          Object.keys(cfg.routes).map((p) => [p, buildSamplePayload(p, baseUrl)])
        );
        return sendJson(
          res,
          200,
          {
            sample: true,
            service: "solguard-402",
            note: "Static unpaid output examples matching the live paid x402 v2 response schema.",
            samples,
          },
          cacheHeaders
        );
      }
      const slug = pathname.slice("/v1/sample/".length);
      const single = buildSamplePayload(`/v1/${slug}`, baseUrl);
      if (!single) {
        return sendJson(res, 404, {
          error: `Unknown sample endpoint: ${pathname}`,
          availableSamples: Object.keys(cfg.routes).map((p) => `/v1/sample/${p.replace(/^\/v1\//, "")}`),
        });
      }
      return sendJson(res, 200, single, cacheHeaders);
    }

    if (pathname === "/v1/mcp" && req.method === "POST") {
      return handleMcp(req, res);
    }

    const route = cfg.routes[pathname];
    if (!route) {
      return sendJson(res, 404, { error: "Not Found", catalog: `${baseUrl}/` });
    }
    const allowedMethods = route.methods || ["GET", "POST"];
    if (!allowedMethods.includes(req.method)) {
      return sendJson(
        res,
        405,
        { error: `Method Not Allowed (use ${allowedMethods.join(" or ")})` },
        { Allow: allowedMethods.join(", ") }
      );
    }

    if (cfg.configError) {
      return sendJson(res, 503, { error: "Service misconfigured", details: cfg.configError });
    }

    const paymentHeader = req.headers["payment-signature"];
    const previewBypass = timingSafeTokenMatch(cfg.previewToken, req.headers["x-preview-token"]);

    // 1. Validate inputs FIRST (400 never charged)
    let params = {};
    try {
      if (req.method === "GET") {
        for (const [k, v] of reqUrl.searchParams.entries()) params[k] = v;
      } else {
        params = await readJsonBody(req);
      }
      const isBazaarProbe =
        req.method === "GET" &&
        Object.keys(params).length === 0 &&
        !paymentHeader &&
        !previewBypass;
      if (!isBazaarProbe) {
        route.validate(params);
      }
    } catch (err) {
      return sendJson(res, err.statusCode || 400, {
        error: err.message,
        charged: false,
        example: route.inputExample,
      });
    }

    const paymentRequiredPayload = buildPaymentRequiredPayload({
      resourceUrl: `${baseUrl}${pathname}${reqUrl.search}`,
      serviceName: route.serviceName,
      description: route.description,
      tags: route.tags,
      method: pathname === "/v1/solidity-audit" ? "POST" : req.method,
      amountAtomic: route.amountAtomic,
      payTo: cfg.payTo,
      network: cfg.network,
      asset: cfg.asset,
      inputExample: route.inputExample,
      inputSchema: route.inputSchema,
      outputExample: route.outputExample,
    });
    const encoded402 = Buffer.from(JSON.stringify(paymentRequiredPayload)).toString("base64");

    // 2. Return 402 if unpaid
    if (!previewBypass && !paymentHeader) {
      return sendJson(res, 402, paymentRequiredPayload, {
        "PAYMENT-REQUIRED": encoded402,
      });
    }

    // 3. Verify payment BEFORE executing
    let verifiedPayload = null;
    if (!previewBypass) {
      const verification = await verifyX402Payment({
        paymentHeader: String(paymentHeader),
        paymentRequirement: paymentRequiredPayload.accepts[0],
        facilitatorUrl: cfg.facilitatorUrl,
      });
      if (!verification.ok) {
        return sendJson(
          res,
          verification.status,
          verification.status === 402
            ? { ...paymentRequiredPayload, error: verification.error, details: verification.details }
            : { error: verification.error, charged: false },
          verification.status === 402 ? { "PAYMENT-REQUIRED": encoded402 } : {}
        );
      }
      verifiedPayload = verification.paymentPayload;
    }

    // 4. Execute handler BEFORE settling (upstream failure -> 502, NEVER settled)
    let result;
    try {
      result = await route.handler(params);
    } catch (err) {
      return sendJson(res, err.statusCode || 502, {
        error: err.message || "Upstream analysis failed",
        charged: false,
      });
    }

    // 5. Settle on-chain ONLY after handler succeeded
    const responseHeaders = {};
    if (!previewBypass) {
      const settlement = await settleX402Payment({
        paymentPayload: verifiedPayload,
        paymentRequirement: paymentRequiredPayload.accepts[0],
        facilitatorUrl: cfg.facilitatorUrl,
      });
      if (!settlement.ok) {
        return sendJson(
          res,
          settlement.status,
          {
            ...paymentRequiredPayload,
            error: settlement.error,
            details: settlement.details,
          },
          settlement.status === 402 ? { "PAYMENT-REQUIRED": encoded402 } : {}
        );
      }
      responseHeaders["PAYMENT-RESPONSE"] = settlement.paymentResponseHeader;
    }

    return sendJson(res, 200, result, responseHeaders);
  };
}

export function createServer(overrides = {}) {
  return http.createServer(createRequestHandler(overrides));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const cfg = resolveRuntimeConfig();
  if (cfg.configError) {
    console.error(`[FATAL] SolGuard 402 refused to start: ${cfg.configError}`);
    process.exit(1);
  }
  const server = createServer(cfg);
  server.listen(cfg.port, cfg.host, () => {
    console.log(
      `SolGuard 402 listening on http://${cfg.host}:${cfg.port} (public=${cfg.publicBaseUrl}, network=${cfg.network}, asset=${cfg.asset}, payTo=${cfg.payTo})`
    );
  });
}
