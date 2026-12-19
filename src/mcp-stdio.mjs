#!/usr/bin/env node
// Local STDIO JSON-RPC 2.0 MCP Server for SolGuard 402 (Claude Desktop, Cursor, AI agents).
import readline from "node:readline";
import {
  analyzeContractRisk,
  analyzeTokenGuard,
  auditSoliditySource,
} from "./analyzer.mjs";

const TOOLS = [
  {
    name: "contract_risk",
    description:
      "Pre-sign on-chain security audit for an EVM contract (Base/Ethereum/Arbitrum/Optimism/Polygon/BSC): bytecode disassembly, EIP-1967/1167 proxy resolution, privileged selectors, Sourcify v2 verification, ERC-20/owner check, and 0-100 risk score.",
    inputSchema: {
      type: "object",
      properties: {
        chain: { type: "string", description: "Chain: base, ethereum, arbitrum, optimism, polygon, bsc (default: base)" },
        address: { type: "string", description: "EVM contract address (0x + 40 hex chars)" },
      },
      required: ["address"],
    },
    run: (args) => analyzeContractRisk(args),
  },
  {
    name: "token_guard",
    description:
      "Pre-trade EVM token safety check combining live bytecode/proxy inspection, Sourcify v2 verification, and GoPlus honeypot/buy-sell tax/hidden-owner simulation.",
    inputSchema: {
      type: "object",
      properties: {
        chain: { type: "string", description: "Chain: base, ethereum, arbitrum, optimism, polygon, bsc (default: base)" },
        address: { type: "string", description: "Token contract address (0x + 40 hex chars)" },
      },
      required: ["address"],
    },
    run: (args) => analyzeTokenGuard(args),
  },
  {
    name: "solidity_audit",
    description:
      "Deterministic static security audit of Solidity source code: detects CEI reentrancy, unprotected mint/initialize, tx.origin, delegatecall, selfdestruct, ERC-4626 inflation, spot AMM oracle manipulation, and unchecked calls.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "Solidity source code string (max 200KB)" },
        contractName: { type: "string", description: "Optional contract label" },
      },
      required: ["source"],
    },
    run: (args) => auditSoliditySource(args),
  },
];

function writeMsg(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

rl.on("line", async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    return writeMsg({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
  }
  const { id, method, params = {} } = req;
  if (id === undefined) return;

  if (method === "initialize") {
    return writeMsg({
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
    return writeMsg({
      jsonrpc: "2.0",
      id,
      result: {
        tools: TOOLS.map(({ name, description, inputSchema }) => ({ name, description, inputSchema })),
      },
    });
  }

  if (method === "tools/call") {
    const tool = TOOLS.find((t) => t.name === params.name);
    if (!tool) {
      return writeMsg({
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Unknown tool: ${params.name}` },
      });
    }
    try {
      const data = await tool.run(params.arguments || {});
      return writeMsg({
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] },
      });
    } catch (err) {
      return writeMsg({
        jsonrpc: "2.0",
        id,
        result: { isError: true, content: [{ type: "text", text: err.message }] },
      });
    }
  }

  return writeMsg({
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  });
});
