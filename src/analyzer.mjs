// SolGuard 402 — Zero-API-Key EVM Bytecode, Proxy, Sourcify v2, GoPlus & Solidity Static Security Engine.
import { InputError, pinnedJsonFetch } from "./net.mjs";

export const CHAINS = {
  base: {
    id: 8453,
    name: "Base Mainnet",
    rpcs: ["https://mainnet.base.org", "https://base-rpc.publicnode.com"],
  },
  ethereum: {
    id: 1,
    name: "Ethereum Mainnet",
    rpcs: ["https://ethereum-rpc.publicnode.com", "https://cloudflare-eth.com"],
  },
  arbitrum: {
    id: 42161,
    name: "Arbitrum One",
    rpcs: ["https://arb1.arbitrum.io/rpc", "https://arbitrum-one-rpc.publicnode.com"],
  },
  optimism: {
    id: 10,
    name: "OP Mainnet",
    rpcs: ["https://mainnet.optimism.io", "https://optimism-rpc.publicnode.com"],
  },
  polygon: {
    id: 137,
    name: "Polygon PoS",
    rpcs: ["https://polygon-bor-rpc.publicnode.com"],
  },
  bsc: {
    id: 56,
    name: "BNB Smart Chain",
    rpcs: ["https://bsc-rpc.publicnode.com"],
  },
};

const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

// Standard EIP-1967 / EIP-1822 / ZeppelinOS (USDC FiatTokenProxy) storage slots
const SLOT_EIP1967_IMPL = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
const SLOT_EIP1967_ADMIN = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
const SLOT_EIP1967_BEACON = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";
const SLOT_ZEPPELINOS_IMPL = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3";
const SLOT_ZEPPELINOS_ADMIN = "0x10d6a54a4754c8869d6886b5f5d7fbfa5b4522237ea5c60d11a4e7a1a469b0d";

// Curated 4-byte function selector database (privileged, upgradeable, fee/blacklist, ERC-20, DeFi)
const KNOWN_SELECTORS = {
  // ERC-20 Standard
  "06fdde03": { name: "name()", category: "erc20", risk: "none" },
  "95d89b41": { name: "symbol()", category: "erc20", risk: "none" },
  "313ce567": { name: "decimals()", category: "erc20", risk: "none" },
  "18160ddd": { name: "totalSupply()", category: "erc20", risk: "none" },
  "70a08231": { name: "balanceOf(address)", category: "erc20", risk: "none" },
  "a9059cbb": { name: "transfer(address,uint256)", category: "erc20", risk: "none" },
  "095ea7b3": { name: "approve(address,uint256)", category: "erc20", risk: "none" },
  "23b872dd": { name: "transferFrom(address,address,uint256)", category: "erc20", risk: "none" },
  "d505accf": { name: "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)", category: "erc20", risk: "info" },
  // Ownership & Upgradeability
  "8da5cb5b": { name: "owner()", category: "access", risk: "info" },
  "f2fde38b": { name: "transferOwnership(address)", category: "access", risk: "info" },
  "715018a6": { name: "renounceOwnership()", category: "access", risk: "info" },
  "3659cfe6": { name: "upgradeTo(address)", category: "proxy", risk: "medium" },
  "4f1ef286": { name: "upgradeToAndCall(address,bytes)", category: "proxy", risk: "medium" },
  "8f283970": { name: "changeAdmin(address)", category: "proxy", risk: "medium" },
  "5c60da1b": { name: "implementation()", category: "proxy", risk: "info" },
  // Supply / Mint / Burn Controls
  "40c10f19": { name: "mint(address,uint256)", category: "privileged", risk: "medium" },
  "a0712d68": { name: "mint(uint256)", category: "privileged", risk: "medium" },
  "42966c68": { name: "burn(uint256)", category: "token", risk: "info" },
  "79cc6790": { name: "burnFrom(address,uint256)", category: "privileged", risk: "low" },
  // Pause / Blacklist / Freeze / Tax Controls
  "8456cb59": { name: "pause()", category: "privileged", risk: "medium" },
  "3f4ba83a": { name: "unpause()", category: "privileged", risk: "low" },
  "f9f92be4": { name: "blacklist(address)", category: "censorship", risk: "high" },
  "0ecb93c0": { name: "addBlackList(address)", category: "censorship", risk: "high" },
  "44337ea1": { name: "blacklistAddress(address,bool)", category: "censorship", risk: "high" },
  "fe575a87": { name: "isBlacklisted(address)", category: "censorship", risk: "medium" },
  "e47d6060": { name: "isBlackListed(address)", category: "censorship", risk: "medium" },
  "69fe0e2d": { name: "setFee(uint256)", category: "tax", risk: "high" },
  "c0246668": { name: "excludeFromFees(address,bool)", category: "tax", risk: "medium" },
  "a9e75723": { name: "setMaxTxAmount(uint256)", category: "tax", risk: "high" },
  "8a8c523c": { name: "enableTrading()", category: "honeypot", risk: "high" },
  // Emergency / Sweep / Drain
  "3ccfd60b": { name: "withdraw()", category: "treasury", risk: "info" },
  "5312ea8e": { name: "emergencyWithdraw(uint256)", category: "treasury", risk: "medium" },
  "61d027b3": { name: "treasury()", category: "treasury", risk: "info" },
  "c45a0155": { name: "factory()", category: "defi", risk: "info" },
};

export function normalizeChain(raw = "base") {
  const key = String(raw || "base").trim().toLowerCase();
  const alias = {
    "8453": "base",
    "eip155:8453": "base",
    "1": "ethereum",
    eth: "ethereum",
    mainnet: "ethereum",
    "eip155:1": "ethereum",
    "42161": "arbitrum",
    arb: "arbitrum",
    "10": "optimism",
    op: "optimism",
    "137": "polygon",
    matic: "polygon",
    "56": "bsc",
    bnb: "bsc",
  };
  const resolved = alias[key] || key;
  if (!CHAINS[resolved]) {
    throw new InputError(
      `Unsupported chain "${raw}". Supported: ${Object.keys(CHAINS).join(", ")}`
    );
  }
  return resolved;
}

export function normalizeAddress(raw) {
  if (typeof raw !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(raw.trim())) {
    throw new InputError(`Invalid EVM address (expected 0x + 40 hex chars): ${raw}`);
  }
  return raw.trim();
}

async function rpcCall(chainKey, method, params) {
  const chain = CHAINS[chainKey];
  let lastErr;
  for (const rpcUrl of chain.rpcs) {
    try {
      const res = await pinnedJsonFetch(rpcUrl, {
        method: "POST",
        body: { jsonrpc: "2.0", id: 1, method, params },
        timeoutMs: 7000,
      });
      if (res.ok && res.json && !res.json.error && res.json.result !== undefined) {
        return res.json.result;
      }
      lastErr = new Error(res.json?.error?.message || `RPC HTTP ${res.status}`);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr || new Error(`All RPCs failed for ${chainKey}`);
}

function decodeStorageAddress(hexWord) {
  if (!hexWord || typeof hexWord !== "string" || !hexWord.startsWith("0x")) return null;
  const clean = hexWord.slice(2).padStart(64, "0");
  const addr = `0x${clean.slice(24)}`;
  return addr.toLowerCase() === ZERO_ADDRESS ? null : addr;
}

function decodeAbiString(hex) {
  if (!hex || hex === "0x" || hex.length < 66) return null;
  const raw = hex.slice(2);
  try {
    // Dynamic string (offset 0x20, length, utf8 bytes)
    if (raw.length >= 128 && BigInt(`0x${raw.slice(0, 64)}`) === 32n) {
      const len = Number(BigInt(`0x${raw.slice(64, 128)}`));
      if (len > 0 && len <= 128 && raw.length >= 128 + len * 2) {
        return Buffer.from(raw.slice(128, 128 + len * 2), "hex").toString("utf8").replace(/\0/g, "").trim();
      }
    }
    // Fixed bytes32 fallback (e.g., MKR)
    if (raw.length === 64) {
      return Buffer.from(raw, "hex").toString("utf8").replace(/\0/g, "").trim() || null;
    }
  } catch {}
  return null;
}

// --- Real EVM Bytecode Disassembler (skips PUSH1..PUSH32 immediate data!) ---

export function analyzeEvmBytecode(hexCode) {
  if (!hexCode || hexCode === "0x") {
    return {
      isContract: false,
      codeSizeBytes: 0,
      eip1167Implementation: null,
      opcodes: { selfdestruct: false, delegatecall: false, callcode: false, create: false, create2: false, origin: false },
      selectors: [],
      matchedFunctions: [],
    };
  }
  const clean = hexCode.startsWith("0x") ? hexCode.slice(2).toLowerCase() : hexCode.toLowerCase();
  const bytes = Buffer.from(clean, "hex");

  // EIP-1167 Minimal Proxy detection: 363d3d373d3d3d363d73<20 bytes>5af43d82803e903d91602b57fd5bf3
  let eip1167Implementation = null;
  const eip1167Match = clean.match(/^363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3/);
  if (eip1167Match) {
    eip1167Implementation = `0x${eip1167Match[1]}`;
  }

  const opcodes = {
    selfdestruct: false,
    delegatecall: false,
    callcode: false,
    create: false,
    create2: false,
    origin: false,
  };
  const selectors = new Set();

  // Strip Solidity CBOR metadata tail if present (last 2 bytes = metadata length)
  let codeEnd = bytes.length;
  if (bytes.length > 4) {
    const metaLen = bytes.readUInt16BE(bytes.length - 2);
    if (metaLen > 10 && metaLen < 200 && bytes.length - 2 - metaLen > 0) {
      const maybeCbor = bytes[bytes.length - 2 - metaLen];
      if (maybeCbor >= 0xa1 && maybeCbor <= 0xa5) {
        codeEnd = bytes.length - 2 - metaLen;
      }
    }
  }

  for (let pc = 0; pc < codeEnd; pc++) {
    const op = bytes[pc];
    if (op >= 0x60 && op <= 0x7f) {
      const pushLen = op - 0x5f;
      if (op === 0x63 && pc + 4 < codeEnd) {
        const sel = bytes.subarray(pc + 1, pc + 5).toString("hex");
        if (KNOWN_SELECTORS[sel]) selectors.add(sel);
      }
      pc += pushLen;
      continue;
    }
    if (op === 0xff) opcodes.selfdestruct = true;
    else if (op === 0xf4) opcodes.delegatecall = true;
    else if (op === 0xf2) opcodes.callcode = true;
    else if (op === 0xf0) opcodes.create = true;
    else if (op === 0xf5) opcodes.create2 = true;
    else if (op === 0x32) opcodes.origin = true;
  }

  const matchedFunctions = [...selectors].map((sel) => ({
    selector: `0x${sel}`,
    ...KNOWN_SELECTORS[sel],
  }));

  return {
    isContract: true,
    codeSizeBytes: bytes.length,
    eip1167Implementation,
    opcodes,
    selectors: [...selectors].map((s) => `0x${s}`),
    matchedFunctions,
  };
}

async function checkSourcifyV2(chainId, address) {
  try {
    const res = await pinnedJsonFetch(
      `https://sourcify.dev/server/v2/contract/${chainId}/${address}`,
      { timeoutMs: 6000 }
    );
    if (res.status === 200 && res.json) {
      return {
        verified: Boolean(res.json.match),
        matchType: res.json.match || null,
        verifiedAt: res.json.verifiedAt || null,
      };
    }
    if (res.status === 404) {
      return { verified: false, matchType: null, verifiedAt: null };
    }
    return { verified: null, error: `HTTP ${res.status}` };
  } catch (err) {
    return { verified: null, error: err.message };
  }
}

async function fetchGoPlusSecurity(chainId, address) {
  try {
    const res = await pinnedJsonFetch(
      `https://api.gopluslabs.io/api/v1/token_security/${chainId}?contract_addresses=${address.toLowerCase()}`,
      { timeoutMs: 6000 }
    );
    if (res.ok && res.json?.code === 1 && res.json?.result) {
      const entry = res.json.result[address.toLowerCase()];
      if (!entry) return { available: false };
      return {
        available: true,
        isHoneypot: entry.is_honeypot === "1",
        buyTax: entry.buy_tax !== undefined ? Number(entry.buy_tax) : null,
        sellTax: entry.sell_tax !== undefined ? Number(entry.sell_tax) : null,
        isOpenSource: entry.is_open_source === "1",
        isProxy: entry.is_proxy === "1",
        isMintable: entry.is_mintable === "1",
        canTakeBackOwnership: entry.can_take_back_ownership === "1",
        hiddenOwner: entry.hidden_owner === "1",
        selfdestruct: entry.selfdestruct === "1",
        transferPausable: entry.transfer_pausable === "1",
        isBlacklisted: entry.is_blacklisted === "1",
        holderCount: entry.holder_count ? Number(entry.holder_count) : null,
        ownerAddress: entry.owner_address || null,
        creatorAddress: entry.creator_address || null,
      };
    }
    return { available: false };
  } catch {
    return { available: false };
  }
}

async function probeErc20AndOwner(chainKey, address) {
  const safeCall = (data) =>
    rpcCall(chainKey, "eth_call", [{ to: address, data }, "latest"]).catch(() => null);

  const [nameHex, symbolHex, decHex, supHex, ownerHex] = await Promise.all([
    safeCall("0x06fdde03"), // name()
    safeCall("0x95d89b41"), // symbol()
    safeCall("0x313ce567"), // decimals()
    safeCall("0x18160ddd"), // totalSupply()
    safeCall("0x8da5cb5b"), // owner()
  ]);

  const name = decodeAbiString(nameHex);
  const symbol = decodeAbiString(symbolHex);
  const decimals =
    decHex && decHex.length === 66 ? Number(BigInt(decHex)) : null;
  const totalSupply =
    supHex && supHex.length === 66 ? BigInt(supHex).toString() : null;
  const owner =
    ownerHex && ownerHex.length === 66 ? decodeStorageAddress(ownerHex) : null;
  const ownerRenounced =
    ownerHex && ownerHex.length === 66 && owner === null;

  return {
    isErc20Like: Boolean(symbol && decimals !== null && totalSupply !== null),
    name,
    symbol,
    decimals,
    totalSupply,
    owner,
    ownerRenounced,
  };
}

function scoreToVerdict(score) {
  if (score >= 70) return "CRITICAL";
  if (score >= 45) return "HIGH";
  if (score >= 20) return "MEDIUM";
  return "LOW";
}

// --- Public API 1: /v1/contract-risk ($0.05 USDC) ---

export async function analyzeContractRisk({ chain = "base", address }) {
  const chainKey = normalizeChain(chain);
  const addr = normalizeAddress(address);
  const chainCfg = CHAINS[chainKey];
  const started = Date.now();

  const [bytecode, implSlot, adminSlot, beaconSlot, zosImplSlot, zosAdminSlot, sourcify, erc20] = await Promise.all([
    rpcCall(chainKey, "eth_getCode", [addr, "latest"]),
    rpcCall(chainKey, "eth_getStorageAt", [addr, SLOT_EIP1967_IMPL, "latest"]).catch(() => null),
    rpcCall(chainKey, "eth_getStorageAt", [addr, SLOT_EIP1967_ADMIN, "latest"]).catch(() => null),
    rpcCall(chainKey, "eth_getStorageAt", [addr, SLOT_EIP1967_BEACON, "latest"]).catch(() => null),
    rpcCall(chainKey, "eth_getStorageAt", [addr, SLOT_ZEPPELINOS_IMPL, "latest"]).catch(() => null),
    rpcCall(chainKey, "eth_getStorageAt", [addr, SLOT_ZEPPELINOS_ADMIN, "latest"]).catch(() => null),
    checkSourcifyV2(chainCfg.id, addr),
    probeErc20AndOwner(chainKey, addr),
  ]);

  const analysis = analyzeEvmBytecode(bytecode);
  if (!analysis.isContract) {
    return {
      chain: chainKey,
      chainId: chainCfg.id,
      address: addr,
      isContract: false,
      riskScore: 0,
      verdict: "SAFE_EOA",
      latencyMs: Date.now() - started,
      findings: [
        {
          ruleId: "EOA_ADDRESS",
          severity: "INFO",
          title: "Externally Owned Account (no deployed bytecode)",
          rationale: "eth_getCode returned 0x; no smart contract code executes at this address.",
        },
      ],
    };
  }

  const implAddress =
    decodeStorageAddress(implSlot) ||
    decodeStorageAddress(zosImplSlot) ||
    analysis.eip1167Implementation;
  const adminAddress = decodeStorageAddress(adminSlot) || decodeStorageAddress(zosAdminSlot);
  const beaconAddress = decodeStorageAddress(beaconSlot);
  const isProxy = Boolean(implAddress || beaconAddress || analysis.opcodes.delegatecall);

  let implAnalysis = null;
  let implSourcify = null;
  if (implAddress) {
    const [implCode, implVerify] = await Promise.all([
      rpcCall(chainKey, "eth_getCode", [implAddress, "latest"]).catch(() => "0x"),
      checkSourcifyV2(chainCfg.id, implAddress),
    ]);
    implAnalysis = analyzeEvmBytecode(implCode);
    implSourcify = implVerify;
  }

  // Merge bytecode signals from proxy + implementation
  const combinedOpcodes = {
    selfdestruct: analysis.opcodes.selfdestruct || Boolean(implAnalysis?.opcodes.selfdestruct),
    delegatecall: analysis.opcodes.delegatecall || Boolean(implAnalysis?.opcodes.delegatecall),
    callcode: analysis.opcodes.callcode || Boolean(implAnalysis?.opcodes.callcode),
    create: analysis.opcodes.create || Boolean(implAnalysis?.opcodes.create),
    create2: analysis.opcodes.create2 || Boolean(implAnalysis?.opcodes.create2),
    origin: analysis.opcodes.origin || Boolean(implAnalysis?.opcodes.origin),
  };

  const fnMap = new Map();
  for (const f of [...analysis.matchedFunctions, ...(implAnalysis?.matchedFunctions || [])]) {
    fnMap.set(f.selector, f);
  }
  const matchedFunctions = [...fnMap.values()];

  const findings = [];
  let riskScore = 0;

  if (combinedOpcodes.selfdestruct) {
    riskScore += 35;
    findings.push({
      ruleId: "EVM_SELFDESTRUCT",
      severity: "HIGH",
      title: "Contract bytecode contains SELFDESTRUCT (0xff)",
      rationale: "Can destroy contract state or force-send ETH; high rug/bricking risk.",
    });
  }
  if (combinedOpcodes.callcode) {
    riskScore += 25;
    findings.push({
      ruleId: "EVM_CALLCODE",
      severity: "HIGH",
      title: "Deprecated CALLCODE opcode detected",
      rationale: "Legacy delegate-style execution primitive associated with unsafe context sharing.",
    });
  }
  if (combinedOpcodes.origin) {
    riskScore += 15;
    findings.push({
      ruleId: "EVM_TX_ORIGIN",
      severity: "MEDIUM",
      title: "Contract reads tx.origin (ORIGIN 0x32)",
      rationale: "Using tx.origin for authorization is vulnerable to phishing/relay attacks.",
    });
  }
  if (isProxy) {
    riskScore += 15;
    findings.push({
      ruleId: "UPGRADEABLE_PROXY",
      severity: "MEDIUM",
      title: implAddress ? `Upgradeable/Delegate Proxy -> ${implAddress}` : "Uses DELEGATECALL proxy pattern",
      rationale: "Implementation logic can be changed by proxy admin; verify admin is a timelock/multisig.",
    });
  }
  if (sourcify.verified === false && (!implAddress || implSourcify?.verified === false)) {
    riskScore += 20;
    findings.push({
      ruleId: "SOURCIFY_UNVERIFIED",
      severity: "MEDIUM",
      title: "Source code not verified on Sourcify",
      rationale: "Unverified bytecode cannot be independently audited prior to signing.",
    });
  }

  for (const fn of matchedFunctions) {
    if (fn.risk === "high") {
      riskScore += 15;
      findings.push({
        ruleId: `SELECTOR_${fn.category.toUpperCase()}`,
        severity: "HIGH",
        title: `High-privilege selector detected: ${fn.name} (${fn.selector})`,
        rationale: `Contract exposes ${fn.category} control that can restrict transfers or alter fees.`,
      });
    } else if (fn.risk === "medium") {
      riskScore += 6;
      findings.push({
        ruleId: `SELECTOR_${fn.category.toUpperCase()}`,
        severity: "LOW",
        title: `Privileged admin selector detected: ${fn.name} (${fn.selector})`,
        rationale: `Standard privileged capability (${fn.category}); confirm governance/multisig ownership.`,
      });
    }
  }

  riskScore = Math.min(100, riskScore);

  return {
    chain: chainKey,
    chainId: chainCfg.id,
    address: addr,
    isContract: true,
    codeSizeBytes: analysis.codeSizeBytes,
    riskScore,
    verdict: scoreToVerdict(riskScore),
    fetchedAt: new Date().toISOString(),
    latencyMs: Date.now() - started,
    proxy: {
      isProxy,
      implementation: implAddress,
      admin: adminAddress,
      beacon: beaconAddress,
      isEip1167Clone: Boolean(analysis.eip1167Implementation),
    },
    verification: {
      sourcify,
      implementationSourcify: implSourcify,
    },
    erc20,
    opcodes: combinedOpcodes,
    matchedFunctions,
    findings,
  };
}

// --- Public API 2: /v1/token-guard ($0.05 USDC) ---

export async function analyzeTokenGuard({ chain = "base", address }) {
  const chainKey = normalizeChain(chain);
  const addr = normalizeAddress(address);
  const chainCfg = CHAINS[chainKey];

  const [contractRisk, goplus] = await Promise.all([
    analyzeContractRisk({ chain: chainKey, address: addr }),
    fetchGoPlusSecurity(chainCfg.id, addr),
  ]);

  let riskScore = contractRisk.riskScore;
  const findings = [...contractRisk.findings];

  if (goplus.available) {
    if (goplus.isHoneypot) {
      riskScore = 100;
      findings.unshift({
        ruleId: "GOPLUS_HONEYPOT",
        severity: "CRITICAL",
        title: "Honeypot detected by GoPlus simulation",
        rationale: "Token cannot be sold after purchase; DO NOT SIGN.",
      });
    }
    if ((goplus.buyTax || 0) >= 0.1 || (goplus.sellTax || 0) >= 0.1) {
      riskScore = Math.min(100, riskScore + 30);
      findings.push({
        ruleId: "HIGH_TRANSFER_TAX",
        severity: "HIGH",
        title: `High buy/sell tax (${((goplus.buyTax || 0) * 100).toFixed(1)}% / ${((goplus.sellTax || 0) * 100).toFixed(1)}%)`,
        rationale: "Excessive tax reduces swap output or acts as a soft honeypot.",
      });
    }
    if (goplus.hiddenOwner || goplus.canTakeBackOwnership) {
      riskScore = Math.min(100, riskScore + 35);
      findings.push({
        ruleId: "HIDDEN_OR_RECLAIMABLE_OWNER",
        severity: "CRITICAL",
        title: "Hidden owner or ownership reclamation mechanism detected",
        rationale: "Privileged actor can regain control even after apparent renouncement.",
      });
    }
  }

  return {
    ...contractRisk,
    riskScore,
    verdict: contractRisk.isContract ? scoreToVerdict(riskScore) : contractRisk.verdict,
    goplus,
    findings,
  };
}

// --- Public API 3: /v1/solidity-audit ($0.08 USDC) ---

function stripSolidityCommentsKeepLines(src) {
  let out = "";
  let i = 0;
  while (i < src.length) {
    if (src[i] === "/" && src[i + 1] === "/") {
      while (i < src.length && src[i] !== "\n") i++;
      continue;
    }
    if (src[i] === "/" && src[i + 1] === "*") {
      i += 2;
      while (i < src.length && !(src[i] === "*" && src[i + 1] === "/")) {
        if (src[i] === "\n") out += "\n";
        i++;
      }
      i += 2;
      continue;
    }
    out += src[i];
    i++;
  }
  return out;
}

export function validateSolidityInput({ source }) {
  if (typeof source !== "string" || !source.trim()) {
    throw new InputError("Missing required parameter: source (Solidity source code string)");
  }
  if (source.length > 200_000) {
    throw new InputError("Solidity source exceeds maximum allowed size (200,000 chars)");
  }
}

const MAX_FINDINGS = 200;
const MAX_CONTRACT_NAME_LEN = 120;

export async function auditSoliditySource({ source, contractName = null }) {
  validateSolidityInput({ source });
  const safeContractName =
    typeof contractName === "string" && contractName.trim()
      ? contractName.trim().slice(0, MAX_CONTRACT_NAME_LEN)
      : null;
  const started = Date.now();
  const cleaned = stripSolidityCommentsKeepLines(source);
  const lines = cleaned.split("\n");
  const rawLines = source.split("\n");

  const weights = { CRITICAL: 40, HIGH: 25, MEDIUM: 12, LOW: 4, INFO: 1 };
  const summaryBySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  const findings = [];
  let totalFindings = 0;
  let riskScore = 0;

  const addFinding = (ruleId, severity, line, title, description, remediation) => {
    totalFindings++;
    summaryBySeverity[severity] = (summaryBySeverity[severity] || 0) + 1;
    riskScore = Math.min(100, riskScore + (weights[severity] || 0));
    if (findings.length < MAX_FINDINGS) {
      findings.push({
        ruleId,
        severity,
        line,
        title,
        description,
        snippet: (rawLines[line - 1] || "").trim().slice(0, 160),
        remediation,
      });
    }
  };

  const hasNonReentrant = /\bnonReentrant\b/.test(cleaned);
  const hasSafeMath = /\bSafeMath\b/.test(cleaned);

  // 1. Pragma version check (ReDoS-safe bounded quantifier)
  lines.forEach((l, idx) => {
    const pm = l.match(/pragma\s+solidity\s+([^;\s][^;\n]{0,120});/);
    if (pm) {
      const ver = pm[1].trim();
      if (/0\.[4-7]\./.test(ver) && !hasSafeMath) {
        addFinding(
          "SOL_OLD_PRAGMA_OVERFLOW",
          "HIGH",
          idx + 1,
          `Pre-0.8.0 Solidity (${ver}) without SafeMath`,
          "Solidity <0.8.0 does not revert on integer overflow/underflow by default.",
          "Upgrade to Solidity >=0.8.20 or enforce SafeMath on all arithmetic."
        );
      } else if (ver.startsWith("^") || ver.includes(">=")) {
        addFinding(
          "SOL_FLOATING_PRAGMA",
          "LOW",
          idx + 1,
          `Floating compiler pragma (${ver})`,
          "Floating pragmas can compile with unexpected compiler versions across deployments.",
          "Lock pragma to a specific tested compiler version (e.g., pragma solidity 0.8.28;)."
        );
      }
    }
  });

  // Linear-time line-by-line pattern detectors (no catastrophic backtracking)
  const lineRules = [
    {
      test: (l) => /\btx\.origin\b/.test(l),
      id: "SOL_TX_ORIGIN",
      sev: "HIGH",
      title: "Use of tx.origin for authorization",
      desc: "tx.origin enables phishing attacks via malicious intermediary contracts.",
      fix: "Use msg.sender instead of tx.origin for access control.",
    },
    {
      test: (l) => /\b(selfdestruct|suicide)\s*\(/.test(l),
      id: "SOL_SELFDESTRUCT",
      sev: "HIGH",
      title: "selfdestruct / suicide invocation detected",
      desc: "Can permanently terminate contract functionality or force-send ETH.",
      fix: "Remove selfdestruct; use pause/migration patterns instead.",
    },
    {
      test: (l) => /\.delegatecall\s*\(/.test(l),
      id: "SOL_DELEGATECALL",
      sev: "HIGH",
      title: "Low-level delegatecall detected",
      desc: "Executing untrusted or mutable target bytecode via delegatecall allows full storage takeover.",
      fix: "Restrict target to an immutable/trusted allowlist and verify storage layout compatibility.",
    },
    {
      test: (l) => l.includes("%") && /\b(block\.timestamp|blockhash\s*\(|block\.prevrandao)\b/.test(l),
      id: "SOL_WEAK_RANDOMNESS",
      sev: "MEDIUM",
      title: "Predictable on-chain randomness source",
      desc: "Validators/proposers can bias block.timestamp, blockhash, or prevrandao modulo outcomes.",
      fix: "Use Chainlink VRF or a commit-reveal scheme for adversarial randomness.",
    },
    {
      test: (l) => /\becrecover\s*\(/.test(l),
      id: "SOL_ECRECOVER_ZERO",
      sev: "MEDIUM",
      title: "Direct ecrecover() usage (check zero-address & malleability)",
      desc: "ecrecover returns address(0) on invalid signatures and accepts malleable s values.",
      fix: "Use OpenZeppelin ECDSA.recover() and reject signer == address(0).",
    },
    {
      test: (l) => /\.(transfer|send)\s*\(/.test(l),
      id: "SOL_TRANSFER_2300_GAS",
      sev: "LOW",
      title: "Fixed 2300-gas .transfer()/.send() call",
      desc: "Can fail when recipient is a smart contract wallet or multisig with custom fallback logic.",
      fix: "Use pull-payment or .call{value: amount}(\"\") with CEI + nonReentrant.",
    },
    {
      test: (l) => /\bgetReserves\s*\(/.test(l),
      id: "SOL_SPOT_ORACLE_MANIPULATION",
      sev: "HIGH",
      title: "Spot AMM getReserves() used (flash-loan oracle risk)",
      desc: "Instantaneous AMM reserves can be manipulated within a single transaction via flash loans.",
      fix: "Use Chainlink price feeds or manipulation-resistant TWAP oracles with staleness checks.",
    },
    {
      test: (l) => /amountOutMin[ \t]*[:=][ \t]*0\b|,[ \t]*0[ \t]*,[ \t]*(path|address|block\.timestamp)/.test(l),
      id: "SOL_ZERO_SLIPPAGE",
      sev: "MEDIUM",
      title: "Potential zero slippage protection (amountOutMin = 0)",
      desc: "Swaps with zero minimum output are vulnerable to 100% MEV sandwich extraction.",
      fix: "Pass a caller-supplied non-zero minAmountOut and bounded deadline.",
    },
  ];

  for (let idx = 0; idx < lines.length; idx++) {
    const l = lines[idx];
    for (const r of lineRules) {
      if (r.test(l)) {
        addFinding(r.id, r.sev, idx + 1, r.title, r.desc, r.fix);
      }
    }
    // Unchecked low-level .call / .send return value (ReDoS-safe bounded braces)
    if (/\.\s*(call|send)(?:\s*\{[^{}\n]{0,200}\})?\s*\(/.test(l)) {
      const assigned = /\([ \t]*bool[ \t]+\w+|\bbool[ \t]+\w+[ \t]*=|\brequire[ \t]*\(|\bif[ \t]*\(/.test(l);
      if (!assigned) {
        addFinding(
          "SOL_UNCHECKED_LOW_LEVEL_CALL",
          "HIGH",
          idx + 1,
          "Unchecked low-level .call()/.send() return value",
          "Low-level calls return false on failure instead of reverting; ignoring the boolean causes silent failure.",
          "Capture `(bool ok, ) = target.call{...}(...)` and enforce `require(ok)`."
        );
      }
    }
    // Unrestricted mint / burn / initialize (ReDoS-safe bounded signature match)
    const fnMatch = l.match(
      /function[ \t]+(mint|burn|initialize|setFee|setTax|blacklist)[ \t]*\([^()\n]{0,200}\)[ \t]*([^{;\n]{0,200})/
    );
    if (fnMatch) {
      const fnName = fnMatch[1];
      const qualifiers = fnMatch[2] || "";
      const isExternalOrPublic = /\b(public|external)\b/.test(qualifiers);
      const hasAccessModifier =
        /\b(onlyOwner|onlyRole|onlyAdmin|onlyMinter|onlyGovernance|initializer|reinitializer|auth|restricted)\b/i.test(
          qualifiers
        );
      const bodyWindow = lines.slice(idx, Math.min(lines.length, idx + 8)).join("\n");
      const hasInlineAuth =
        /require[ \t]*\([ \t]*msg\.sender[ \t]*==|if[ \t]*\([ \t]*msg\.sender[ \t]*!=|_checkOwner|_checkRole|initialized/i.test(
          bodyWindow
        );
      if (isExternalOrPublic && !hasAccessModifier && !hasInlineAuth) {
        const sev = fnName === "mint" || fnName === "initialize" ? "CRITICAL" : "HIGH";
        addFinding(
          `SOL_UNPROTECTED_${fnName.toUpperCase()}`,
          sev,
          idx + 1,
          `Potentially unprotected public/external ${fnName}()`,
          `No access-control modifier or msg.sender check found on ${fnName}().`,
          `Restrict ${fnName}() with onlyOwner/onlyRole (or OpenZeppelin initializer for initialize).`
        );
      }
    }
  }

  // Multi-line CEI Reentrancy heuristic (ReDoS-safe bounded braces & brackets)
  for (let idx = 0; idx < lines.length; idx++) {
    if (/\.call\s*\{[^{}\n]{0,200}value\s*:/.test(lines[idx]) && !hasNonReentrant) {
      const after = lines.slice(idx + 1, Math.min(lines.length, idx + 8)).join("\n");
      if (/\[[^\[\]\n]{1,200}\]\s*(?:-=|=[ \t]*0\b)/.test(after)) {
        addFinding(
          "SOL_REENTRANCY_CEI",
          "CRITICAL",
          idx + 1,
          "External ETH .call{value: ...} before state update (CEI Reentrancy)",
          "Balance/storage is decremented or zeroed AFTER an external call without a nonReentrant guard.",
          "Apply Checks-Effects-Interactions (update state before calling) and add OpenZeppelin ReentrancyGuard."
        );
      }
    }
  }

  // ERC-4626 / Vault First-Depositor Inflation heuristic
  if (/totalSupply[ \t]*\([ \t]*\)[ \t]*==[ \t]*0/.test(cleaned) && !/VIRTUAL_SHARES|_decimalsOffset|DEAD_SHARES/.test(cleaned)) {
    const lineIdx = lines.findIndex((l) => /totalSupply[ \t]*\([ \t]*\)[ \t]*==[ \t]*0/.test(l));
    addFinding(
      "SOL_VAULT_INFLATION_RISK",
      "HIGH",
      lineIdx + 1,
      "Vault first-depositor share inflation risk (no virtual offset)",
      "Checking totalSupply() == 0 without virtual shares/assets offset can allow donation-based share price inflation.",
      "Use ERC-4626 virtual shares/assets offset (_decimalsOffset) or burn dead shares on first mint."
    );
  }

  return {
    contractName: safeContractName,
    linesAnalyzed: lines.length,
    riskScore,
    verdict: scoreToVerdict(riskScore),
    summaryBySeverity,
    findingsCount: totalFindings,
    findingsTruncated: totalFindings > MAX_FINDINGS,
    latencyMs: Date.now() - started,
    findings,
  };
}
