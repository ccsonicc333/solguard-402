# SolGuard 402

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/github-ccsonicc333-solguard-402-3d5f9b9f/badge.svg)](https://www.tensorblock.co/mcp/servers/github-ccsonicc333-solguard-402-3d5f9b9f)

[![CI](https://github.com/ccsonicc333/solguard-402/actions/workflows/ci.yml/badge.svg)](https://github.com/ccsonicc333/solguard-402/actions/workflows/ci.yml)
[![Official MCP Registry](https://img.shields.io/badge/MCP%20Registry-io.github.ccsonicc333%2Fsolguard--402-blue)](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.ccsonicc333/solguard-402)
[![Node 22+](https://img.shields.io/badge/node-%3E%3D22-brightgreen)](https://nodejs.org)
[![x402 v2](https://img.shields.io/badge/x402-v2%20Base%20USDC-0052FF)](https://facilitator.payai.network)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0-success)](./package.json)

**Zero-dependency, zero-API-key EVM & Solidity Pre-Sign Security Oracle** built for autonomous trading agents, crypto wallets, and smart-contract developers.

- **On-Chain EVM Bytecode & Proxy Scanner (`$0.05 USDC`)**: Real bytecode disassembly (skips `PUSH1..PUSH32` immediate data & CBOR metadata), EIP-1967 / ZeppelinOS / EIP-1167 proxy implementation resolution, 35+ privileged selector scanner, Sourcify v2 verification lookup, and ERC-20/`owner()` probe across **Base, Ethereum, Arbitrum, Optimism, Polygon, and BSC**.
- **Pre-Trade Token Guard (`$0.05 USDC`)**: Combines live on-chain bytecode/proxy analysis + Sourcify v2 + zero-key **GoPlus Labs** honeypot, buy/sell tax, and hidden-owner simulation.
- **Deterministic Solidity Static Auditor (`$0.08 USDC`)**: Linear-time ReDoS-hardened 16-rule static auditor (CEI reentrancy, unprotected `mint`/`initialize`, `tx.origin`, `delegatecall`, `selfdestruct`, ERC-4626 first-depositor inflation, spot AMM `getReserves()` oracle manipulation, unchecked low-level calls, zero-slippage swaps) with `MAX_FINDINGS = 200` amplification guard.
- **Native x402 v2 (Base Mainnet USDC) + Dual MCP Server**: Local STDIO (`src/mcp-stdio.mjs`) for Claude Desktop/Cursor + HTTP JSON-RPC 2.0 (`POST /v1/mcp`).

**Live Product Page:** https://ccsonicc333.github.io/solguard-402/

---

## One-Click Cloud Deployment (Free Tier)

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy?repo=https://github.com/ccsonicc333/solguard-402)

`render.yaml` pre-configures Base Mainnet (`eip155:8453`), Base USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`), and the zero-API-key `PayAI` public facilitator (`https://facilitator.payai.network`). Just set `PUBLIC_BASE_URL` (and your own `X402_PAY_TO` if self-hosting).

---

## Endpoints & x402 v2 Pricing (Base Mainnet USDC)

| Endpoint | Methods | Price (USDC) | Atomic Units | Capabilities |
| --- | --- | --- | --- | --- |
| `/v1/contract-risk` | `GET`, `POST` | **$0.05** | `50000` | Live `eth_getCode`, EIP-1967/ZeppelinOS/EIP-1167 proxy resolution, bytecode opcodes (`SELFDESTRUCT`/`DELEGATECALL`/`ORIGIN`), 35+ privileged selectors, Sourcify v2 verification, ERC-20/owner check, 0–100 risk score |
| `/v1/token-guard` | `GET`, `POST` | **$0.05** | `50000` | Everything in `/v1/contract-risk` + live GoPlus honeypot, buy/sell tax, hidden-owner, and holder count |
| `/v1/solidity-audit` | `POST` | **$0.08** | `80000` | 16-rule ReDoS-safe Solidity static security audit (up to 200KB source, `<15ms` worst-case, exact line numbers & remediations) |
| `/v1/mcp` | `POST` | Free discovery | — | JSON-RPC 2.0 MCP Server (`initialize`, `tools/list`, `tools/call`) |
| `/` & `/health` | `GET` | Free | — | Machine-readable x402 catalog & health check |

> **Fair Billing Guarantee:** Invalid inputs (`400`) and upstream failures (`502`) are never charged (`verify -> execute -> settle`). On-chain settlement strictly requires `success === true` and a valid 32-byte EVM tx hash (`/^0x[0-9a-fA-F]{64}$/`).

---

## Live On-Chain Verification Sample (Base Mainnet USDC)

Calling `/v1/token-guard?chain=base&address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`:

```json
{
  "chain": "base",
  "address": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  "isContract": true,
  "proxy": {
    "isProxy": true,
    "implementation": "0x2ce6311ddae708829bc0784c967b7d77d19fd779"
  },
  "verification": {
    "sourcify": { "verified": true, "matchType": "exact_match" },
    "implementationSourcify": { "verified": true, "matchType": "exact_match" }
  },
  "erc20": { "symbol": "USDC", "decimals": 6 },
  "goplus": { "isHoneypot": false, "buyTax": 0, "sellTax": 0, "holderCount": 13047421 }
}
```

---

## Quick Start (Zero `npm install` Needed)

Requires **Node.js >= 22**.

```bash
git clone https://github.com/ccsonicc333/solguard-402.git
cd solguard-402

# Run all 11 E2E, live Base on-chain & ReDoS regression tests
npm test

# Start production x402 server
X402_PAY_TO=0x62bADf599C2ff65dEB55165178d716AF42b807B1 \
PUBLIC_BASE_URL=https://your-domain.com \
npm start
```

### Use Locally as an MCP Server (Claude Desktop / Cursor)

**Option A — Official MCP Registry / Docker (zero clone needed):**

```json
{
  "mcpServers": {
    "solguard-402": {
      "command": "docker",
      "args": ["run", "-i", "--rm", "ghcr.io/ccsonicc333/solguard-402-mcp:1.0.1"]
    }
  }
}
```

**Option B — Local Node 22 STDIO (zero dependencies):**

```json
{
  "mcpServers": {
    "solguard-402": {
      "command": "node",
      "args": ["/path/to/solguard-402/src/mcp-stdio.mjs"]
    }
  }
}
```

### Try Online on Glama MCP Directory & Inspector

Explore MCP servers on the [Glama MCP Servers Directory](https://glama.ai/mcp/servers) and inspect or test MCP tool schemas online using the [Glama MCP Inspector](https://glama.ai/mcp/inspector):

- Browse `contract_risk`, `token_guard`, and `solidity_audit` tool schemas
- Test MCP JSON-RPC calls interactively with [MCP Inspector](https://glama.ai/mcp/inspector)
- Machine-readable overview at [`docs/llms.txt`](https://ccsonicc333.github.io/solguard-402/llms.txt)

---

## Commercial License & Direct Base USDC Settlement

- **Base Mainnet USDC Address:** `0x62bADf599C2ff65dEB55165178d716AF42b807B1`
- **Starter Security Kit:** `$39 USDC` | **Agency / Trading-Desk Commercial License:** `$99 USDC`
- See [LAUNCH_PACK.md](./LAUNCH_PACK.md) and [MARKETING_PACK.md](./MARKETING_PACK.md).

---

## 中文简介

**SolGuard 402** 是一套零第三方依赖、零 API Key、零运行成本的 **EVM 与 Solidity 交易前安全预言机**：
- 支持 **Base / Ethereum / Arbitrum / Optimism / Polygon / BSC** 6 条链实时字节码反汇编（跳过 `PUSH` 立即数与 CBOR 尾段零误报）、EIP-1967 / ZeppelinOS / EIP-1167 代理实现穿透、35+ 高权限函数 selector 扫描、Sourcify v2 源码核验与 GoPlus 蜜罐/税率模拟。
- 内置 16 条防 ReDoS 确定性 **Solidity 静态审计规则**（200KB 恶意畸形载荷耗时 `<15ms`，覆盖 CEI 重入、未保护 `mint`/`initialize`、ERC-4626 首存膨胀、`tx.origin`、`delegatecall`、现货预言机操控等）。
- 原生集成 **x402 v2 Base Mainnet USDC 按次付费网关（$0.05–$0.08/次）** 与 **本地 STDIO / 远程 HTTP 双模 MCP Server**，11 组端到端与安全回归测试全绿通过。
