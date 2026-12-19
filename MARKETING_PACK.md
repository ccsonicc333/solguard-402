# SolGuard 402 — 4 平台一键发帖种草文案包

## 1. X (Twitter) 英文开发者长推（Thread）
**Tweet 1**
Your AI trading agent shouldn't sign a single EVM transaction blind.

I built **SolGuard 402** — a zero-dependency Node 22 EVM bytecode disassembler, proxy resolver, GoPlus honeypot guard & 16-rule Solidity static auditor exposed over **MCP** and **x402 v2 (Base USDC, $0.05–$0.08/call)**.

Zero API keys. Zero upstream bills. 🧵👇

**Tweet 2 (Live Proof on Base USDC)**
1 call on Base Mainnet USDC (`0x8335...2913`) resolves:
- Live ZeppelinOS proxy implementation (`0x2ce6...d779`)
- Sourcify v2 `exact_match` on BOTH proxy & implementation
- 21 real function selectors extracted straight from bytecode (`mint`, `pause`, `blacklist`, `upgradeTo`, `permit`...)
- Live GoPlus simulation: `isHoneypot: false`, `0%` tax, `13M+` holders

And `/v1/solidity-audit` scans 200KB of adversarial Solidity in **<15ms** (ReDoS-hardened, catching CEI reentrancy, unprotected `mint`, ERC-4626 inflation & spot AMM oracles).

**Tweet 3 (CTA)**
- Live docs & Starter Kit: https://ccsonicc333.github.io/solguard-402/
- GitHub (0 deps, 11/11 CI tests, local STDIO MCP): https://github.com/ccsonicc333/solguard-402
- Live x402 API: `<YOUR_RENDER_URL>`

#x402 #Solidity #Base #MCP #DeFiSecurity #AIAgents

---

## 2. Reddit (`r/ethdev` / `r/AIAgents`)
**Title:** Open-sourced SolGuard 402: zero-dependency EVM bytecode/proxy scanner + ReDoS-hardened Solidity static auditor (local STDIO MCP + x402 v2 Base USDC API)

**Body:**
Built a lightweight pre-sign security oracle for AI agents and wallets that runs with **zero npm dependencies** and **zero paid API keys** on Node 22:
- **Real bytecode disassembler** that skips `PUSH1..PUSH32` operands and Solidity CBOR metadata tails (no false `SELFDESTRUCT` hits from push constants).
- **Multi-standard proxy resolution** (EIP-1967, ZeppelinOS/FiatTokenProxy, EIP-1167 minimal proxies) across Base, Ethereum, Arbitrum, Optimism, Polygon, and BSC, plus Sourcify v2 verification and GoPlus honeypot/tax checks.
- **16-rule Solidity static auditor** (CEI reentrancy, unprotected `mint`/`initialize`, ERC-4626 first-depositor inflation, spot `getReserves()` oracle usage, `tx.origin`, `delegatecall`, etc.), benchmarked `<15ms` on 200KB adversarial ReDoS payloads.
- Runs locally as a free **STDIO MCP server** (`node src/mcp-stdio.mjs`) or hosted with strict **x402 v2 Base USDC** per-call billing (`verify -> execute -> settle`, strict 64-hex EVM tx hash receipt).

Repo: https://github.com/ccsonicc333/solguard-402 | Docs: https://ccsonicc333.github.io/solguard-402/

---

## 3. 小红书（Web3 / AI 开发者工具向）
**标题**：`给链上 AI Agent 装个“交易前防坑雷达”！0 依赖 Node 写了套 6 链字节码反汇编 + Solidity 审计引擎`

**正文**：
让 AI Agent 自动冲土狗、交互 DeFi 合约，最怕签名撞上蜜罐、隐藏 `selfdestruct` 或者暗门代理合约！
我用纯 Node 22 零外部依赖写了一套 **SolGuard 402** 安全预言机，零 API Key、零运行成本：
✅ 实测直连 Base 主网 USDC，1 秒穿透代理实现合约、双端 Sourcify v2 源码核验、直接从链上字节码反汇编扒出 21 个真实函数（`mint`/`pause`/`blacklist`/`upgradeTo` 一目了然）+ GoPlus 蜜罐/买卖税检测
✅ 自带 16 条 **Solidity 静态审计规则**（CEI 重入、未保护 `mint`、ERC-4626 首存膨胀、现货预言机操控等），防 ReDoS 加固后 200KB 恶意代码仅耗时 **14ms**
✅ 直接当 Claude Desktop / Cursor 本地 **MCP 工具**，也接好了 **x402 v2 Base USDC 按次收款**（$0.05–$0.08/次，报错不扣费）

源码与开箱即用安全套件已整理好，看主页或评论区扣 **「安全雷达」**！
#Web3开发 #Solidity #MCP #AI智能体 #合约安全 #独立开发者

---

## 4. 掘金 / V2EX 硬核技术拆解帖
**标题**：`零依赖 Node 22 实现 6 链 EVM 字节码反汇编 + Solidity 静态审计 MCP（附防 ReDoS 与 x402 Base USDC 公平结算实战）`

**要点**：
1. 为什么不能直接用正则扫 EVM 字节码：必须手写 PC 步进器跳过 `PUSH1(0x60)..PUSH32(0x7f)` 立即数与末尾 CBOR 元数据，才能准确提取 `SELFDESTRUCT`/`DELEGATECALL` 与 `PUSH4` 函数选择器。
2. 代理合约全穿透：同时探测 EIP-1967、ZeppelinOS（如 Circle USDC `FiatTokenProxy`）与 EIP-1167 最小代理，并对代理和实现合约双端查 Sourcify v2。
3. 静态审计接口最容易被忽略的 **ReDoS 与响应放大 DoS**：把有回溯风险的正则改成有界字符集与线性前置判断，加上 `MAX_FINDINGS = 200` 上限，200KB 恶意畸形载荷单次审计压到 **14.3ms**。
4. x402 v2 公平结算与安全红线：`verify -> execute -> settle`、严格校验 64 位 EVM 交易哈希、零地址 fail-closed。
5. 开源地址（11/11 云端 CI 全绿）：https://github.com/ccsonicc333/solguard-402 | 官网：https://ccsonicc333.github.io/solguard-402/
