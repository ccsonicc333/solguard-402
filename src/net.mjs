// Hardened SSRF-safe pinned-IP HTTP/HTTPS client (IPv4 + full IPv6 expansion + DNS rebinding prevention).
import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import zlib from "node:zlib";

const USER_AGENT = "SolGuard402/1.0 (+https://github.com/ccsonicc333/solguard-402)";
const MAX_BODY_BYTES = 2_000_000;

export class InputError extends Error {
  constructor(message) {
    super(message);
    this.name = "InputError";
    this.statusCode = 400;
  }
}

function stripBracketsAndZone(raw) {
  let s = String(raw || "").trim();
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  const pct = s.indexOf("%");
  if (pct !== -1) s = s.slice(0, pct);
  return s;
}

export function expandIPv6(raw) {
  const ip = stripBracketsAndZone(raw).toLowerCase();
  if (!net.isIPv6(ip)) return null;

  let normalized = ip;
  const lastColon = normalized.lastIndexOf(":");
  const tail = normalized.slice(lastColon + 1);
  if (tail.includes(".")) {
    if (!net.isIPv4(tail)) return null;
    const octets = tail.split(".").map(Number);
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const parts = normalized.split("::");
  if (parts.length > 2) return null;

  const left = parts[0] ? parts[0].split(":").filter(Boolean) : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(":").filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (parts.length === 1 && missing !== 0) return null;
  if (missing < 0) return null;

  const fullHex = [...left, ...Array(missing).fill("0"), ...right];
  if (fullHex.length !== 8) return null;
  const groups = fullHex.map((g) => parseInt(g, 16));
  if (groups.some((n) => Number.isNaN(n) || n < 0 || n > 0xffff)) return null;
  return groups;
}

function isPrivateIPv4(ip) {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) {
    return process.env.SOLGUARD_ALLOW_TUN_FAKE_IP !== "true";
  }
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

export function isPrivateIP(raw) {
  const ip = stripBracketsAndZone(raw);
  if (!net.isIP(ip)) return true;
  if (net.isIPv4(ip)) return isPrivateIPv4(ip);

  const g = expandIPv6(ip);
  if (!g) return true;

  const first7Zero = g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0 && g[6] === 0;
  if (first7Zero && (g[7] === 0 || g[7] === 1)) return true;

  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
    const v4 = `${(g[6] >> 8) & 0xff}.${g[6] & 0xff}.${(g[7] >> 8) & 0xff}.${g[7] & 0xff}`;
    return isPrivateIPv4(v4);
  }
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) return true;
  if (g[0] === 0x0064 && g[1] === 0xff9b && ((g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0) || g[2] === 0x0001)) return true;
  if ((g[0] & 0xfe00) === 0xfc00) return true;
  if ((g[0] & 0xffc0) === 0xfe80 || (g[0] & 0xffc0) === 0xfec0) return true;
  if ((g[0] & 0xff00) === 0xff00) return true;
  if (g[0] === 0x0100 && g[1] === 0 && g[2] === 0 && g[3] === 0) return true;
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true;
  return false;
}

function isBlockedHostname(rawHost) {
  const bare = stripBracketsAndZone(rawHost).toLowerCase().replace(/\.+$/, "");
  if (!bare) return true;
  if (
    bare === "localhost" ||
    bare.endsWith(".localhost") ||
    bare.endsWith(".local") ||
    bare.endsWith(".internal") ||
    bare.endsWith(".home.arpa")
  ) {
    return true;
  }
  if (net.isIP(bare)) return isPrivateIP(bare);
  return false;
}

export async function resolveAndPinPublicHost(rawHostname) {
  const bare = stripBracketsAndZone(rawHostname).toLowerCase().replace(/\.+$/, "");
  if (!bare || isBlockedHostname(bare)) {
    throw new InputError(`Blocked private or local host: ${rawHostname}`);
  }
  if (net.isIP(bare)) {
    if (isPrivateIP(bare)) throw new InputError(`Blocked private IP: ${bare}`);
    return { address: bare, family: net.isIPv6(bare) ? 6 : 4 };
  }
  let records;
  try {
    records = await dns.lookup(bare, { all: true, verbatim: false });
  } catch {
    throw new Error(`DNS resolution failed for ${bare}`);
  }
  if (!records || !records.length) throw new Error(`No DNS records found for ${bare}`);
  for (const r of records) {
    if (isPrivateIP(r.address)) {
      throw new InputError(`Host resolves to private or reserved IP: ${bare}`);
    }
  }
  const chosen = records.find((r) => r.family === 4) || records[0];
  return { address: chosen.address, family: chosen.family };
}

function makePinnedLookup(pinned) {
  return (_hostname, options, callback) => {
    const cb = typeof options === "function" ? options : callback;
    const opts = typeof options === "object" && options !== null ? options : {};
    if (opts.all) return cb(null, [{ address: pinned.address, family: pinned.family }]);
    return cb(null, pinned.address, pinned.family);
  };
}

function decompressStream(res) {
  const enc = (res.headers["content-encoding"] || "").toLowerCase().trim();
  if (enc === "gzip") return res.pipe(zlib.createGunzip());
  if (enc === "deflate") return res.pipe(zlib.createInflate());
  if (enc === "br") return res.pipe(zlib.createBrotliDecompress());
  return res;
}

export async function pinnedJsonFetch(urlStr, { method = "GET", body = null, timeoutMs = 8000 } = {}) {
  const parsed = new URL(urlStr);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new InputError("Only http/https URLs supported");
  }
  const bareHost = stripBracketsAndZone(parsed.hostname).replace(/\.+$/, "");
  const pinned = await resolveAndPinPublicHost(bareHost);
  const isHttps = parsed.protocol === "https:";
  const mod = isHttps ? https : http;
  const payload = body !== null ? (typeof body === "string" ? body : JSON.stringify(body)) : null;

  return new Promise((resolve, reject) => {
    const headers = {
      Host: parsed.host,
      "User-Agent": USER_AGENT,
      Accept: "application/json",
      "Accept-Encoding": "gzip, deflate, br",
    };
    if (payload !== null) {
      headers["Content-Type"] = "application/json";
      headers["Content-Length"] = Buffer.byteLength(payload);
    }

    const req = mod.request(
      {
        protocol: parsed.protocol,
        hostname: bareHost,
        port: parsed.port || (isHttps ? 443 : 80),
        path: `${parsed.pathname}${parsed.search}`,
        method,
        servername: isHttps && !net.isIP(bareHost) ? bareHost : undefined,
        lookup: makePinnedLookup(pinned),
        headers,
        timeout: timeoutMs,
      },
      (res) => {
        const stream = decompressStream(res);
        const chunks = [];
        let total = 0;
        let done = false;
        const finish = () => {
          if (done) return;
          done = true;
          const raw = Buffer.concat(chunks).toString("utf8");
          let json = null;
          try {
            json = JSON.parse(raw);
          } catch {}
          resolve({ status: res.statusCode || 0, ok: res.statusCode >= 200 && res.statusCode < 300, raw, json });
        };
        stream.on("data", (chunk) => {
          if (done) return;
          total += chunk.byteLength;
          if (total > MAX_BODY_BYTES) {
            stream.destroy();
            res.destroy();
            finish();
            return;
          }
          chunks.push(chunk);
        });
        stream.on("end", finish);
        stream.on("close", finish);
        stream.on("error", (err) => {
          if (!done) {
            done = true;
            reject(err);
          }
        });
      }
    );
    req.on("timeout", () => req.destroy(new Error(`Request timed out after ${timeoutMs}ms`)));
    req.on("error", reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}
