# SolGuard 402 — 多渠道上架与变现执行包

## 0. 产品定位与市场空白
实测 Coinbase x402 Bazaar 600 个活跃接口中，**`solidity` 类静态审计接口目前为 0 个竞品**，而同类代码审计接口（`asterpay/code-review`）单次收费 **$0.075 USDC** 已有 14 个独立付费钱包。**SolGuard 402** 直接切入「链上 Agent 交易前安全预言机 + Solidity 快速静态审计」高客单价赛道，且全部基于零 API Key 公共数据源（公共只读 RPC + Sourcify v2 + GoPlus），单次调用毛利近 100%。

---

## 轨道一：x402 Base Mainnet USDC 上线步骤（免 KYC 实时收款）
1. 一键部署链接：`https://render.com/deploy?repo=https://github.com/ccsonicc333/solguard-402`
2. 生产环境变量（`render.yaml` 已预填，**严禁设置 `X402_PREVIEW_TOKEN` 与 `SOLGUARD_ALLOW_TUN_FAKE_IP`**）：
   - `X402_PAY_TO=0x62bADf599C2ff65dEB55165178d716AF42b807B1`
   - `X402_NETWORK=eip155:8453`
   - `X402_ASSET=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`
   - `X402_FACILITATOR_URL=https://facilitator.payai.network`
   - `PUBLIC_BASE_URL=https://<你的 Render 域名>`
3. 定价：`/v1/contract-risk` **$0.05**、`/v1/token-guard` **$0.05**、`/v1/solidity-audit`（仅 POST）**$0.08**。

---

## 轨道二：数字商品上架文案（Gumroad / Lemon Squeezy + 国内小报童 / 爱发电 / 闲鱼）

### 出海版（Gumroad / Lemon Squeezy）
- **标题**：`SolGuard 402 — Zero-API-Key EVM Bytecode, Proxy & Solidity Security Audit Engine + x402 USDC Monetization Kit (Node 22 + MCP)`
- **定价**：**Starter ($39)** / **Trading-Desk Commercial ($99)**
- **核心卖点**：
  1. Real EVM bytecode disassembler (skips `PUSH1..PUSH32` + CBOR metadata, zero false positives)
  2. Resolves EIP-1967, ZeppelinOS (Circle USDC), and EIP-1167 minimal proxies live on 6 EVM chains
  3. ReDoS-hardened 16-rule Solidity static auditor (`<15ms` on 200KB adversarial input, `MAX_FINDINGS = 200`)
  4. Strict x402 v2 Base USDC paywall (`verify -> execute -> settle`, strict 64-hex EVM tx receipt) + STDIO/HTTP MCP Server

### 国内版（小报童 / 爱发电 / 闲鱼）
- **标题**：`【源码+MCP工具】零 API 费用 EVM 合约交易前安全风控与 Solidity 静态审计引擎（Node22 零依赖 + 6链字节码反汇编 + x402 USDC 收款）`
- **定价**：**标准源码包（¥69）** / **量化团队/工作室商用版（¥169）**
