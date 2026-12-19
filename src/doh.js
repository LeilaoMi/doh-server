// doh-proxy core: plain DoH relay + optional ECH rewrite mode for Cloudflare-hosted sites.
// Shared by worker.js (Workers) and functions/*.js (Pages Functions).

const DEFAULT_UPSTREAM = "cloudflare-dns.com";
const DEFAULT_ECH_SOURCE = "cloudflare-ech.com";
const DEFAULT_ALPN = "h3,h2";
const DEFAULT_MAX_IPS = 4;
// Upstream fetch timeout (ms): smart-doh-ech uses 4000 for both primary and fallback.
const DEFAULT_UPSTREAM_TIMEOUT = 4000;
const DEFAULT_TOTAL_TIMEOUT = 5000;
// Failed ECH-config / preferred-pool refreshes are not retried for this long at first
// (negative cache), backing off up to NEGATIVE_CACHE_MAX_MS on consecutive failures.
const NEGATIVE_CACHE_MS = 60_000;
const NEGATIVE_CACHE_MAX_MS = 300_000;
// Bounded stale reuse: a successfully fetched pool / ECHConfig may keep serving after its
// fresh TTL expires while refreshes fail, but only until it is this old (age measured from
// the successful fetch, never extended by failures). Past it the stale value is dropped:
// the pool degrades to upstream IPs and ECHConfig degrades to no injected ech. Tunable via
// the STALE_MAX_AGE_MS env var (ms, >= 0); invalid values fall back to the default.
const DEFAULT_STALE_MAX_AGE_MS = 60 * 60 * 1000;
// CNAME targets that sit on Cloudflare IPs but are not the HTTP reverse proxy (Spectrum), so ECH
// through them fails. Matched as suffixes against every CNAME target in the upstream A answer.
const DEFAULT_ECH_SKIP_CNAME = "pacloudflare.com";
const DEFAULT_POOL_URL = "https://bestip.internal/api/ips";
const DEFAULT_POOL_LIMIT = 200;
// China Mobile throttles overseas UDP heavily, so it gets h2 only by default.
// Override with ECH_ALPN_BY_ISP, or set it to "off" to disable per-carrier alpn.
const DEFAULT_ALPN_BY_ISP = "ct:h3,h2;cu:h3,h2;cm:h2";
const ISPS = new Set(["ct", "cu", "cm"]);
const REWRITE_TTL = 300;
// H3_ALL: on the ECH endpoint, non-Cloudflare names whose upstream has no HTTPS record get a
// synthesized "1 . alpn=h3,h2". Chromium races QUIC against TCP, so a site without h3 falls back.
const DEFAULT_H3_EXCLUDE = "cn";

const TYPE = { A: 1, CNAME: 5, AAAA: 28, OPT: 41, HTTPS: 65 };
const TYPE_NAMES = { 1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 15: "MX", 16: "TXT", 28: "AAAA", 41: "OPT", 64: "SVCB", 65: "HTTPS" };

// Cloudflare published ranges (cloudflare.com/ips-v4, ips-v6).
const CF_V4 = [
  "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
  "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
  "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
];
const CF_V6 = ["2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32"];

// ---------- headers ----------
function cors(extra = {}) {
  return {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, POST, OPTIONS",
    "access-control-allow-headers": "*",
    "access-control-max-age": "86400",
    ...extra,
  };
}
const NO_STORE = "no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0";
const dnsHeaders = (x = {}) => cors({ "content-type": "application/dns-message", "cache-control": NO_STORE, ...x });
const textHeaders = (x = {}) => cors({ "content-type": "text/plain; charset=utf-8", "cache-control": NO_STORE, ...x });
const jsonHeaders = (x = {}) => cors({ "content-type": "application/json; charset=utf-8", "cache-control": NO_STORE, ...x });

// ---------- config ----------
/** Normalize an upstream value to a full DoH URL, or null when it cannot be one. */
function normalizeUpstream(value) {
  const v = String(value ?? "").trim().replace(/\/+$/, "");
  if (!v || /\s/.test(v)) return null;
  try {
    const url = new URL(/^https?:\/\//.test(v) ? v : `https://${v}/dns-query`);
    if (!url.hostname) return null;
    return `${url.origin}${url.pathname === "/" ? "/dns-query" : url.pathname}`;
  } catch { return null; }
}

export function getUpstream(env) {
  const url = normalizeUpstream(env?.DOH_UPSTREAM || env?.DOH || DEFAULT_UPSTREAM);
  if (!url) throw new Error("upstream config invalid");
  return url;
}

/** Fallback upstream (DOH_FALLBACK, alias UPSTREAM_FALLBACK_URL); null = disabled. Invalid values are ignored with a log, never fatal. */
function getFallback(env) {
  const raw = String(env?.DOH_FALLBACK || env?.UPSTREAM_FALLBACK_URL || "").trim();
  if (!raw) return null;
  const url = normalizeUpstream(raw);
  if (!url) console.error("invalid DOH_FALLBACK, ignoring");
  return url;
}

/** Upstream timeout in ms: UPSTREAM_TIMEOUT, at least 250, default 4000. Non-numeric falls back to the default. */
function upstreamTimeout(env) {
  const raw = env?.UPSTREAM_TIMEOUT;
  if (raw === undefined || raw === null || String(raw).trim() === "") return DEFAULT_UPSTREAM_TIMEOUT;
  const n = Math.floor(Number(raw));
  return Number.isFinite(n) ? Math.max(250, n) : DEFAULT_UPSTREAM_TIMEOUT;
}

/** Whole-request upstream budget in ms (UPSTREAM_TOTAL_TIMEOUT, default 5000): every hop in one
 * request (classify, pool, ECH config, forwarding) shares it, so a request whose rewrite path
 * fails and falls back to plain forwarding cannot pay the per-hop timeout twice over. */
function totalTimeout(env) {
  const n = Math.floor(Number(env?.UPSTREAM_TOTAL_TIMEOUT));
  return Number.isFinite(n) && n >= 250 ? n : DEFAULT_TOTAL_TIMEOUT;
}

/* Max age (ms) a stale pool / ECHConfig may be reused after a failed refresh (STALE_MAX_AGE_MS). */
function staleMaxAgeMs(env) {
  const n = Math.floor(Number(env?.STALE_MAX_AGE_MS));
  return Number.isFinite(n) && n >= 0 ? n : DEFAULT_STALE_MAX_AGE_MS;
}

/* Negative-cache delay after `failures` consecutive failed refreshes: 60s, 120s, 240s, then 300s. */
function negativeBackoffMs(failures) {
  const exp = Math.min(3, Math.max(0, Math.floor(failures) - 1));
  return Math.min(NEGATIVE_CACHE_MAX_MS, NEGATIVE_CACHE_MS * 2 ** exp);
}

function boundedTimeout(env, deadline) {
  if (!deadline) return upstreamTimeout(env);
  const remaining = deadline - Date.now();
  if (remaining < 1) throw new Error("upstream total timeout budget exceeded");
  return Math.max(1, Math.min(upstreamTimeout(env), Math.floor(remaining)));
}
const on = (v) => /^(1|on|true|yes)$/i.test(String(v ?? "").trim());
const list = (v) => String(v ?? "").split(/[\s,]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
/** Paths hidden by STEALTH mode. */
const PUBLIC_PATHS = new Set(["/", "/health", "/dns-query"]);

/**
 * Whether stealth mode is on (env STEALTH = "1" | "true" | "yes" | "on").
 * Stealth only takes effect when ECH_PATH is also set, so a deployment can never lock itself out.
 * @param {Record<string, unknown>} env
 * @returns {boolean}
 */
export function isStealth(env) {
  return ["1", "true", "yes", "on"].includes(String(env?.STEALTH ?? "").trim().toLowerCase());
}

// ECH endpoint is off unless ECH_PATH is set (keep it as a secret: `wrangler secret put ECH_PATH`).
const echPath = (env) => {
  const p = String(env?.ECH_PATH || "").trim().replace(/^\/+/, "").replace(/\/+$/, "");
  return p && !["dns-query", "health", "resolve"].includes(p) ? "/" + p : null;
};

// ---------- base64 ----------
function b64urlDecode(s) {
  s = s.replace(/-/g, "+").replace(/_/g, "/");
  while (s.length % 4) s += "=";
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function b64Encode(bytes, url = false) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  const s = btoa(bin);
  return url ? s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "") : s;
}
const b64Decode = (s) => b64urlDecode(s.replace(/=+$/, ""));

// ---------- DNS wire ----------
function readName(buf, off) {
  const labels = [];
  let jumped = false, end = off, guard = 0;
  while (guard++ < 128) {
    const len = buf[off];
    if (len === undefined) throw new Error("name out of range");
    if ((len & 0xc0) === 0xc0) {
      if (!jumped) end = off + 2;
      off = ((len & 0x3f) << 8) | buf[off + 1];
      jumped = true;
      continue;
    }
    if (len === 0) { if (!jumped) end = off + 1; break; }
    labels.push(new TextDecoder().decode(buf.subarray(off + 1, off + 1 + len)));
    off += len + 1;
  }
  return { name: labels.join(".").toLowerCase(), end };
}

export function parseMessage(buf) {
  if (buf.length < 12) throw new Error("DNS message too short");
  const dv = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const msg = {
    id: dv.getUint16(0), flags: dv.getUint16(2),
    qd: dv.getUint16(4), an: dv.getUint16(6), ns: dv.getUint16(8), ar: dv.getUint16(10),
    questions: [], answers: [], authority: [], additional: [],
  };
  let off = 12;
  for (let i = 0; i < msg.qd; i++) {
    const { name, end } = readName(buf, off);
    msg.questions.push({ name, type: dv.getUint16(end), class: dv.getUint16(end + 2) });
    off = end + 4;
  }
  for (const [count, arr] of [[msg.an, msg.answers], [msg.ns, msg.authority], [msg.ar, msg.additional]]) {
    for (let i = 0; i < count; i++) {
      const { name, end } = readName(buf, off);
      const type = dv.getUint16(end), cls = dv.getUint16(end + 2), ttl = dv.getUint32(end + 4), len = dv.getUint16(end + 8);
      const start = end + 10;
      arr.push({ name, type, class: cls, ttl, rdata: buf.subarray(start, start + len), rdataOffset: start });
      off = start + len;
    }
  }
  msg.rcode = msg.flags & 0x0f;
  return msg;
}

function encodeName(name) {
  const parts = name.replace(/\.$/, "").split(".").filter(Boolean);
  const out = [];
  for (const p of parts) { const b = new TextEncoder().encode(p); out.push(b.length, ...b); }
  out.push(0);
  return out;
}
const u16 = (n) => [(n >> 8) & 0xff, n & 0xff];
const u32 = (n) => [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];

function encodeRR({ name, type, cls = 1, ttl, rdata }) {
  return [...encodeName(name), ...u16(type), ...u16(cls), ...u32(ttl), ...u16(rdata.length), ...rdata];
}

export function buildQuery(name, type, id = 0, extraAdditional = [], { cd = false, qclass = 1 } = {}) {
  const bytes = [...u16(id), 0x01, cd ? 0x10 : 0x00, ...u16(1), 0, 0, 0, 0, ...u16(extraAdditional.length), ...encodeName(name), ...u16(type), ...u16(qclass)];
  for (const rr of extraAdditional) bytes.push(...rr);
  return new Uint8Array(bytes);
}

function buildResponse(reqMsg, question, answers, rcode = 0) {
  const rd = reqMsg.flags & 0x0100;
  const flags = 0x8000 | rd | 0x0080 | (rcode & 0x0f);
  const bytes = [...u16(reqMsg.id), ...u16(flags), ...u16(1), ...u16(answers.length), 0, 0, 0, 0,
    ...encodeName(question.name), ...u16(question.type), ...u16(question.class || 1)];
  for (const a of answers) bytes.push(...encodeRR(a));
  return new Uint8Array(bytes);
}

function withId(buf, id) {
  const out = new Uint8Array(buf);
  out[0] = (id >> 8) & 0xff; out[1] = id & 0xff;
  return out;
}

// ---------- IP helpers ----------
function v4ToInt(ip) { return ip.split(".").reduce((a, o) => ((a << 8) | (+o & 0xff)) >>> 0, 0); }
function v6ToBytes(ip) {
  let [head, tail] = ip.split("::");
  const h = head ? head.split(":") : [], t = tail !== undefined && tail ? tail.split(":") : [];
  const fill = ip.includes("::") ? 8 - h.length - t.length : 0;
  const groups = [...h, ...Array(fill).fill("0"), ...t].map((g) => parseInt(g || "0", 16));
  const out = new Uint8Array(16);
  groups.forEach((g, i) => { out[i * 2] = g >> 8; out[i * 2 + 1] = g & 0xff; });
  return out;
}
function bytesToV6(b) {
  const g = [];
  for (let i = 0; i < 16; i += 2) g.push((((b[i] || 0) << 8) | (b[i + 1] || 0)).toString(16));
  let bestS = -1, bestL = 0;
  for (let i = 0; i < 8;) {
    if (g[i] !== "0") { i++; continue; }
    let j = i; while (j < 8 && g[j] === "0") j++;
    if (j - i > bestL && j - i > 1) { bestS = i; bestL = j - i; }
    i = j;
  }
  if (bestS < 0) return g.join(":");
  return g.slice(0, bestS).join(":") + "::" + g.slice(bestS + bestL).join(":");
}
function inCidr4(ip, cidr) {
  const [base, bits] = cidr.split("/");
  const mask = bits === "0" ? 0 : (~0 << (32 - +bits)) >>> 0;
  return (v4ToInt(ip) & mask) === (v4ToInt(base) & mask);
}
function inCidr6(bytes, cidr) {
  const [base, bitsS] = cidr.split("/");
  const b = v6ToBytes(base); let bits = +bitsS;
  for (let i = 0; i < 16 && bits > 0; i++, bits -= 8) {
    const m = bits >= 8 ? 0xff : (0xff << (8 - bits)) & 0xff;
    if ((bytes[i] & m) !== (b[i] & m)) return false;
  }
  return true;
}
export const isCfV4 = (ip) => CF_V4.some((c) => inCidr4(ip, c));
export const isCfV6 = (ip) => { const b = v6ToBytes(ip); return CF_V6.some((c) => inCidr6(b, c)); };
const isV4 = (s) => /^((25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/.test(String(s));
const isV6 = (s) => {
  s = String(s);
  if (!s.includes(":") || !/^[0-9a-f:]+$/i.test(s)) return false;
  try { return new URL(`http://[${s}]/`).hostname.length > 2; } catch { return false; }
};
const rdataA = (rd) => Array.from(rd).join(".");
const rdataAAAA = (rd) => bytesToV6(rd);

// ---------- ECS ----------
function ecsOption(clientIp) {
  if (!clientIp) return null;
  if (isV4(clientIp)) {
    const o = clientIp.split(".").map(Number).slice(0, 3);
    const data = [...u16(1), 24, 0, ...o];
    return { rr: [0, ...u16(TYPE.OPT), ...u16(4096), 0, 0, 0, 0, ...u16(4 + data.length), ...u16(8), ...u16(data.length), ...data], subnet: `${o.join(".")}.0/24` };
  }
  if (isV6(clientIp)) {
    const b = Array.from(v6ToBytes(clientIp).slice(0, 7));
    const data = [...u16(2), 56, 0, ...b];
    return { rr: [0, ...u16(TYPE.OPT), ...u16(4096), 0, 0, 0, 0, ...u16(4 + data.length), ...u16(8), ...u16(data.length), ...data], subnet: `${bytesToV6([...b, 0, 0, 0, 0, 0, 0, 0, 0, 0])}/56` }; // b holds the first 7 bytes (/56)
  }
  return null;
}

// ---------- upstream + cache ----------
const memo = new Map(); // small per-isolate cache for ECH config / IP pool
let stealthWarnAt = 0; // last STEALTH-misconfiguration log time (throttled, see handle)
/** Test hook: clear the per-isolate cache (ECH config, IP pool). */
export function _resetMemo() { memo.clear(); stealthWarnAt = 0; }

/**
 * How long (seconds) a response may sit in the edge cache: never longer than its own records allow.
 * A record with TTL 0 means "do not cache" and is honoured. Negative answers (NXDOMAIN, NODATA) use
 * the SOA TTL from the authority section, capped at 60s; 30s when there is no SOA.
 */
export function cacheTtl(msg) {
  if (msg.rcode !== 0 && msg.rcode !== 3) return 0;
  const recs = msg.answers.filter((r) => r.type !== TYPE.OPT);
  if (recs.some((r) => r.ttl === 0)) return 0; // TTL 0 in the answer section means "do not cache", NXDOMAIN included
  if (msg.rcode === 3 || !recs.length) {
    const soa = msg.authority.filter((r) => r.type === 6).map((r) => r.ttl);
    return soa.length ? Math.min(60, ...soa) : 30;
  }
  return Math.min(300, ...recs.map((r) => r.ttl));
}

/** Copy of `buf` with every record TTL (except OPT) lowered by `elapsed` seconds, floored at 0. */
export function ageTtls(buf, elapsed) {
  const out = new Uint8Array(buf);
  if (elapsed <= 0) return out;
  const msg = parseMessage(out);
  const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
  for (const r of [...msg.answers, ...msg.authority, ...msg.additional]) {
    if (r.type === TYPE.OPT) continue;
    const at = r.rdataOffset - 6; // TTL (4 bytes) + RDLENGTH (2 bytes) precede RDATA
    dv.setUint32(at, Math.max(0, r.ttl - elapsed));
  }
  return out;
}

/**
 * fetch with a hard timeout. Mirrors smart-doh-ech's fetchWithTimeout (AbortController +
 * AbortSignal.timeout + a Promise.race fallback, so even a fetch that ignores the signal
 * cannot hang the request). Rejects with an "upstream ..." error so callers map it to 503.
 */
async function fetchWithTimeout(fetchImpl, url, init, timeoutMs) {
  const controller = new AbortController();
  let signal = controller.signal;
  try {
    if (typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function") {
      signal = typeof AbortSignal.any === "function"
        ? AbortSignal.any([controller.signal, AbortSignal.timeout(timeoutMs)])
        : AbortSignal.timeout(timeoutMs);
    }
  } catch { signal = controller.signal; }
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => {
      try { controller.abort(); } catch { /* ignore */ }
      reject(new Error(`upstream timed out after ${timeoutMs}ms`));
    }, timeoutMs);
  });
  try {
    return await Promise.race([fetchImpl(url, { ...init, signal }), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/** One DoH POST to `url` with a timeout; throws an "upstream ..." error on failure. */
async function fetchUpstream(url, q, timeoutMs) {
  const res = await fetchWithTimeout(fetch, url, {
    method: "POST",
    headers: { accept: "application/dns-message", "content-type": "application/dns-message", "cache-control": "no-store" },
    body: q,
  }, timeoutMs);
  if (!res.ok) throw new Error(`upstream HTTP ${res.status}`);
  return new Uint8Array(await res.arrayBuffer());
}

/**
 * Query the upstream for one name/type, optionally with our ECS OPT record.
 * `flags` carries the client's CD bit, DO bit and query class for the ECS pass-through path, so a
 * rebuilt query keeps DNSSEC semantics; they are part of the cache key.
 * @param {{cd?: boolean, dnssecOk?: boolean, qclass?: number}} [flags]
 */
async function upstreamQuery(env, ctx, origin, name, type, ecs, { cd = false, dnssecOk = false, qclass = 1, deadline = null } = {}) {
  let opt = ecs ? ecs.rr : null;
  if (opt && dnssecOk) { opt = opt.slice(); opt[7] |= 0x80; } // EDNS flags high byte: DO bit
  const q = buildQuery(name, type, 0, opt ? [opt] : [], { cd, qclass });
  const key = `${encodeURIComponent(name)}/${type}/${ecs ? encodeURIComponent(ecs.subnet) : "-"}/${qclass}${cd ? "/cd" : ""}${dnssecOk ? "/do" : ""}`;
  return upstreamRaw(env, ctx, origin, q, key, { deadline });
}

// Forward the client's own query bytes (EDNS/DO/CD/class preserved), id zeroed for cacheability.
async function upstreamForward(env, ctx, origin, query, deadline = null) {
  const q = withId(query, 0);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", q));
  return upstreamRaw(env, ctx, origin, q, "raw/" + b64Encode(digest, true), { deadline });
}

async function upstreamRaw(env, ctx, origin, q, keyPart, { deadline = null, forcedUrl = null } = {}) {
  const cacheOn = !/^(0|off|false|no)$/i.test(String(env?.CACHE ?? "on"));
  const key = `${origin}/__dns_cache/${keyPart}`;
  const cache = cacheOn && typeof caches !== "undefined" ? caches.default : null;
  if (cache) {
    const hit = await cache.match(key).catch(() => null);
    if (hit) {
      const body = new Uint8Array(await hit.arrayBuffer());
      const stored = Number(hit.headers.get("x-stored-at"));
      const elapsed = Number.isFinite(stored) && stored > 0 ? Math.floor((Date.now() - stored) / 1000) : 0;
      try { return ageTtls(body, elapsed); } catch { return body; }
    }
  }
  let buf;
  if (forcedUrl) {
    // Single-upstream path (v6=1 real AAAA): cached like any upstream answer, same timeouts.
    buf = await fetchUpstream(forcedUrl, q, boundedTimeout(env, deadline));
  } else {
    const primary = getUpstream(env); // config error: fail fast, never masked by the fallback
    try {
      buf = await fetchUpstream(primary, q, boundedTimeout(env, deadline));
    } catch (e) {
      const fallback = getFallback(env);
      if (!fallback) throw e;
      console.error("upstream failed, trying fallback:", e?.message || e);
      buf = await fetchUpstream(fallback, q, boundedTimeout(env, deadline));
    }
  }
  if (cache) {
    let ttl = 0;
    try { ttl = cacheTtl(parseMessage(buf)); } catch { ttl = 0; }
    if (ttl > 0) {
      const put = cache.put(key, new Response(buf, { headers: { "content-type": "application/dns-message", "cache-control": `max-age=${ttl}`, "x-stored-at": String(Date.now()) } })).catch(() => {});
      ctx?.waitUntil ? ctx.waitUntil(put) : await put;
    }
  }
  return buf;
}

// ---------- ECH config ----------
function parseSvcParams(rdata) {
  const params = {};
  let off = 2; // priority
  off = skipName(rdata, off);
  const dv = new DataView(rdata.buffer, rdata.byteOffset, rdata.byteLength);
  while (off + 4 <= rdata.length) {
    const key = dv.getUint16(off), len = dv.getUint16(off + 2);
    params[key] = rdata.subarray(off + 4, off + 4 + len);
    off += 4 + len;
  }
  return { priority: dv.getUint16(0), params };
}
function skipName(buf, off) {
  while (off < buf.length && buf[off] !== 0) off += buf[off] + 1;
  if (off >= buf.length) throw new Error("truncated name in rdata");
  return off + 1;
}

async function getEchConfig(env, ctx, origin, deadline = null) {
  if (env?.ECH_CONFIG) return b64Decode(String(env.ECH_CONFIG).trim());
  const source = String(env?.ECH_SOURCE || DEFAULT_ECH_SOURCE).trim().toLowerCase();
  const m = memo.get("ech:" + source);
  if (m && m.exp > Date.now()) {
    // Negative-cache hit carrying a stale value: apply the age cap here too, not only on
    // the refresh-failure path below. A failure recorded just inside the cap enters
    // backoff (up to 300s), so without this check the stale value would outlive the cap
    // by that whole window. Past the cap, clear the stale value (keeping the failure
    // count and backoff expiry) and degrade to no injected ech until the backoff ends.
    if (m.negative && m.fetchedAt && Date.now() - m.fetchedAt > staleMaxAgeMs(env)) {
      memo.set("ech:" + source, { val: null, exp: m.exp, fetchedAt: 0, failures: m.failures || 0, negative: true });
      return null;
    }
    return m.val;
  }
  try {
    const buf = await upstreamQuery(env, ctx, origin, source, TYPE.HTTPS, null, { deadline });
    const msg = parseMessage(buf);
    for (const rr of msg.answers) {
      if (rr.type !== TYPE.HTTPS) continue;
      const ech = parseSvcParams(rr.rdata).params[5];
      if (ech?.length) {
        const val = new Uint8Array(ech);
        const fetchedAt = Date.now();
        memo.set("ech:" + source, { val, exp: fetchedAt + 30 * 60 * 1000, fetchedAt, failures: 0, negative: false });
        return val;
      }
    }
    throw new Error("no ECH SvcParam in upstream HTTPS answer");
  } catch (e) {
    // Negative cache with backoff (60s doubling to 300s). A stale value keeps serving only
    // while its age from the last successful fetch is within STALE_MAX_AGE_MS (default
    // 60 min); past that it is dropped and the caller degrades to no injected ech. A fresh
    // upstream ech in the same-request base record, if any, is unaffected (not stale data).
    const now = Date.now();
    const hasStale = !!m?.fetchedAt && !!m.val && now - m.fetchedAt <= staleMaxAgeMs(env);
    const failures = (m?.failures || 0) + 1;
    memo.set("ech:" + source, { val: hasStale ? m.val : null, exp: now + negativeBackoffMs(failures), fetchedAt: hasStale ? m.fetchedAt : 0, failures, negative: true });
    return hasStale ? m.val : null;
  }
}

// ---------- preferred IP pool ----------
const NEED_BOTH = Object.freeze({ v4: true, v6: true });
/**
 * Preferred IPs per address family. Manual sources win and are used as-is (no ECH filtering):
 * ?ip4=/?ip6= > BEST_IPV4_<ISP>/BEST_IPV6_<ISP> (with ?isp=) > BEST_IPV4/BEST_IPV6. Families still
 * empty (and needed) come from the pool via selectPoolIps. An empty family means "use upstream IPs".
 * @param {object} env Worker env
 * @param {{ip4: string[], ip6: string[], isp: string|null}} opts request options
 * @param {{v4: boolean, v6: boolean}} [need] which families this answer needs
 * @returns {Promise<{v4: string[], v6: string[]}>}
 */
export async function getPreferredIps(env, opts, need = NEED_BOTH, deadline = null) {
  const n = Math.floor(Number(env?.MAX_IPS));
  const max = Number.isFinite(n) && n >= 1 ? Math.min(n, 8) : DEFAULT_MAX_IPS;
  // Per address family: ?ip4=/?ip6= > BEST_IPV4_<ISP>/BEST_IPV6_<ISP> (with ?isp=) > BEST_IPV4/BEST_IPV6 > pool.
  const fixed = (fam, valid) => {
    const k = `BEST_IP${fam}`;
    const own = opts.isp ? list(env?.[`${k}_${opts.isp.toUpperCase()}`]).filter(valid) : [];
    return own.length ? own : list(env?.[k]).filter(valid);
  };
  let v4 = opts.ip4.length ? opts.ip4 : fixed("V4", isV4);
  let v6 = opts.ip6.length ? opts.ip6 : fixed("V6", isV6);
  // Only wait on the pool for the address families this answer actually needs.
  const want4 = need.v4 && !v4.length;
  const want6 = need.v6 && !v6.length;
  if ((want4 || want6) && (env?.BESTIP || env?.BEST_IP_URL)) {
    const pool = await loadPool(env, deadline).catch((e) => { console.error("preferred IP pool unavailable:", e?.message || e); return []; });
    // Pool IPs are ECH-filtered; manual IPs above (?ip4=, BEST_IPV4*) are trusted as-is.
    if (want4) v4 = selectPoolIps(pool, { family: "v4", isp: opts.isp, max }).filter(isV4);
    if (want6) v6 = selectPoolIps(pool, { family: "v6", isp: opts.isp, max }).filter(isV6);
  }
  return { v4: v4.filter(isV4).slice(0, max), v6: v6.filter(isV6).slice(0, max) };
}

/**
 * Pick pool IPs for one address family, skipping IPs whose row says `ech: false`
 * (ECH through them fails with Cloudflare error 1034). With ?isp= the tiers are, each keeping
 * the pool's order:
 *   1. carrier matches ?isp= and ech === true
 *   2. no carrier tag (empty / null / missing) and ech === true
 *   3. carrier matches and ech unknown (null / missing / non-boolean, e.g. an older pool API)
 *   4. no carrier tag and ech unknown
 *   5. tagged with another carrier: ech === true first, then unknown (last-resort filler, since
 *      those IPs were measured on someone else's network)
 * Tiers are concatenated, de-duplicated and cut to `max`. An IP with any `ech: false` row in this
 * family is dropped entirely. Without ?isp= carrier tags are ignored: ech === true first, then
 * unknown. An empty result means "no rewrite": callers fall back to the upstream answer's own IPs.
 * @param {Array<{ip: string, family: string, carrier?: string|null, ech?: boolean|null}>} pool
 * @param {{family: "v4"|"v6", isp?: string|null, max?: number}} options
 * @returns {string[]} unique IPs, best first
 */
export function selectPoolIps(pool, { family, isp = null, max = DEFAULT_MAX_IPS } = {}) {
  const rows = (Array.isArray(pool) ? pool : []).filter((r) => r && r.ip && r.family === family);
  const bad = new Set(rows.filter((r) => r.ech === false).map((r) => r.ip));
  const want = isp ? String(isp).trim().toLowerCase() : "";
  // Tier index: [own+true, none+true, own+unknown, none+unknown, other+true, other+unknown].
  // Without ?isp= every row counts as "own", so only tiers 0 and 2 are used.
  const tiers = [[], [], [], [], [], []];
  for (const r of rows) {
    if (bad.has(r.ip)) continue;
    const ok = r.ech === true;
    const carrier = String(r.carrier ?? "").trim().toLowerCase();
    let t;
    if (!want || carrier === want) t = ok ? 0 : 2;
    else if (!carrier) t = ok ? 1 : 3;
    else t = ok ? 4 : 5;
    tiers[t].push(r.ip);
  }
  const limit = Number.isFinite(max) ? Math.max(0, Math.min(8, Math.floor(max))) : DEFAULT_MAX_IPS;
  return [...new Set(tiers.flat())].slice(0, limit);
}

/**
 * Pool request URL: always ask for POOL_LIMIT rows (default 200, the cf-best-ip maximum) so that
 * enough ECH-capable IPs survive filtering per carrier, and add ech=1 so newer pool APIs drop
 * known-bad IPs server-side (older APIs ignore it; selectPoolIps still filters client-side).
 * An explicit `ech` already in BEST_IP_URL is kept; `top` is removed because cf-best-ip reads it
 * before `limit`.
 * @param {object} env Worker env (BEST_IP_URL, POOL_LIMIT)
 * @returns {string}
 */
export function poolRequestUrl(env) {
  const url = new URL(String(env?.BEST_IP_URL || DEFAULT_POOL_URL));
  const n = Math.floor(Number(env?.POOL_LIMIT));
  const limit = Number.isFinite(n) && n >= 1 ? Math.min(n, 1000) : DEFAULT_POOL_LIMIT;
  url.searchParams.delete("top"); // cf-best-ip reads `top` before `limit`
  url.searchParams.set("limit", String(limit));
  if (!url.searchParams.has("ech")) url.searchParams.set("ech", "1");
  return url.toString();
}

/**
 * Fetch the preferred-IP pool (Service Binding BESTIP, else public BEST_IP_URL), dropping rows
 * with `tested: false`. Cached per isolate for 10 minutes; throws on HTTP errors. On refresh
 * failure a stale pool keeps serving for at most STALE_MAX_AGE_MS (default 60 min) from its
 * successful fetch, with negative-cache backoff (60s doubling to 300s) between retries; past
 * that age it is dropped and the error propagates so callers fall back to upstream IPs.
 * @param {object} env Worker env
 * @returns {Promise<object[]>} pool rows in the pool's own order
 */
async function loadPool(env, deadline = null) {
  const m = memo.get("pool");
  if (m && m.exp > Date.now()) {
    // Negative-cache hit carrying a stale pool: apply the age cap here too, not only on
    // the refresh-failure path below. A failure recorded just inside the cap enters
    // backoff (up to 300s), so without this check the stale pool would outlive the cap
    // by that whole window. Past the cap, clear the stale pool (keeping the failure
    // count and backoff expiry) and degrade to upstream IPs until the backoff ends.
    if (m.negative && m.fetchedAt && m.val?.length && Date.now() - m.fetchedAt > staleMaxAgeMs(env)) {
      memo.set("pool", { val: [], exp: m.exp, fetchedAt: 0, failures: m.failures || 0, negative: true });
      return [];
    }
    return m.val;
  }
  try {
    // cf-best-ip checks ALLOWED_HOSTS, so the binding request must carry its real hostname.
    const poolUrl = poolRequestUrl(env);
    const timeoutMs = boundedTimeout(env, deadline);
    const res = env.BESTIP
      ? await fetchWithTimeout((u, init) => env.BESTIP.fetch(new Request(u, init)), poolUrl, {}, timeoutMs)
      : await fetchWithTimeout(fetch, poolUrl, {}, timeoutMs);
    if (!res.ok) throw new Error(`pool HTTP ${res.status}`);
    const data = await res.json();
    const val = (data.ips || []).filter((r) => r && r.ip && r.tested !== false);
    const fetchedAt = Date.now();
    memo.set("pool", { val, exp: fetchedAt + 10 * 60 * 1000, fetchedAt, failures: 0, negative: false });
    return val;
  } catch (e) {
    // A whole-request budget expiry is this request's problem, not the pool's: do not negative-cache it.
    if (String(e?.message || "").startsWith("upstream total timeout")) throw e;
    // Negative cache with backoff (60s doubling to 300s). A stale pool keeps serving only
    // while its age from the last successful fetch is within STALE_MAX_AGE_MS (default
    // 60 min); past that it is dropped and the error propagates, so the caller degrades
    // to upstream IPs instead of rewriting to an indefinitely stale pool.
    const now = Date.now();
    const hasStale = !!m?.fetchedAt && !!m.val?.length && now - m.fetchedAt <= staleMaxAgeMs(env);
    const failures = (m?.failures || 0) + 1;
    memo.set("pool", { val: hasStale ? m.val : [], exp: now + negativeBackoffMs(failures), fetchedAt: hasStale ? m.fetchedAt : 0, failures, negative: true });
    if (hasStale) return m.val;
    throw e;
  }
}

// ---------- ECH rewrite ----------
function matchSuffix(name, suffixes) {
  return suffixes.some((s) => name === s || name.endsWith("." + s));
}

/**
 * CNAME targets in an answer section (names decompressed against the whole message).
 * @param {Uint8Array} buf raw DNS message
 * @param {ReturnType<typeof parseMessage>} msg parsed form of `buf`
 * @returns {string[]} lower-case target names
 */
export function cnameTargets(buf, msg) {
  return msg.answers.filter((r) => r.type === TYPE.CNAME).map((r) => readName(buf, r.rdataOffset).name);
}

/**
 * Whether a name must not be rewritten because it, or a CNAME target on its chain, matches
 * ECH_SKIP_CNAME (default: Cloudflare Spectrum's pacloudflare.com). Set ECH_SKIP_CNAME to "off"
 * to disable the check.
 * @param {object} env Worker env
 * @param {string} name queried name
 * @param {string[]} targets CNAME targets from the upstream answer
 * @returns {boolean}
 */
export function skipByCname(env, name, targets) {
  const raw = env?.ECH_SKIP_CNAME ?? DEFAULT_ECH_SKIP_CNAME;
  if (/^(0|off|false|no)$/i.test(String(raw).trim())) return false;
  const suffixes = list(raw);
  return [name, ...targets].some((n) => matchSuffix(n, suffixes));
}

async function classify(env, ctx, origin, name, ecs, deadline = null) {
  if (matchSuffix(name, list(env?.ECH_EXCLUDE))) return { cf: false };
  const buf = await upstreamQuery(env, ctx, origin, name, TYPE.A, ecs, { deadline });
  const msg = parseMessage(buf);
  // Upstream errors (NXDOMAIN, SERVFAIL, ...) are never rewritten into a synthesised NOERROR
  // answer, not even for ECH_FORCE names: classify as non-CF and let the plain path return the
  // upstream answer (and its rcode) as-is.
  if (msg.rcode !== 0) return { cf: false, rcode: msg.rcode };
  // CNAME check comes before ECH_FORCE: a forced name behind a Spectrum CNAME must not be
  // rewritten. Cost: forced names now always pay one upstream A query, and fall back to plain
  // forwarding when the upstream is down (see echResolve's catch in resolveWire).
  if (skipByCname(env, name, cnameTargets(buf, msg))) return { cf: false, skipped: "cname" };
  const ips = msg.answers.filter((r) => r.type === TYPE.A).map((r) => rdataA(r.rdata));
  if (matchSuffix(name, list(env?.ECH_FORCE))) return { cf: true, forced: true, ips };
  if (ips.length) return { cf: ips.some(isCfV4), ips };
  // IPv6-only names: fall back to AAAA. (SOA/NS is deliberately NOT used: a Cloudflare zone
  // can hold DNS-only records that are not proxied, and rewriting those would break the site.)
  const m6 = parseMessage(await upstreamQuery(env, ctx, origin, name, TYPE.AAAA, ecs, { deadline }));
  if (m6.rcode !== 0) return { cf: false, rcode: m6.rcode };
  const ips6 = m6.answers.filter((r) => r.type === TYPE.AAAA).map((r) => rdataAAAA(r.rdata));
  return { cf: ips6.length > 0 && ips6.some(isCfV6), ips: [] };
}

// ECH_ALPN_BY_ISP="ct:h3,h2;cu:h3,h2;cm:h2" -> per-carrier alpn when ?isp= is given.
// Workers cannot send UDP, so QUIC reachability cannot be probed here; this is a static per-carrier switch.
function alpnForIsp(env, isp) {
  const rules = String(env?.ECH_ALPN_BY_ISP ?? DEFAULT_ALPN_BY_ISP).trim();
  if (!isp || !rules || /^(0|off|false|no)$/i.test(rules)) return null;
  for (const part of rules.split(";")) {
    const [k, v] = part.split(":");
    if (k && v && k.trim().toLowerCase() === isp) return v;
  }
  return null;
}

function httpsRdata({ alpn, v4, v6, ech, base = null }) {
  // Start from the upstream record's params (port, mandatory, future keys, and hints/ECH when we
  // have no synthesised replacement), then override the keys this service owns. Params are
  // emitted in ascending key order, as RFC 9460 requires.
  const params = new Map();
  if (base?.params) for (const [k, v] of Object.entries(base.params)) params.set(Number(k), Array.from(v));
  if (alpn.length) {
    const val = [];
    for (const a of alpn) { const b = new TextEncoder().encode(a); val.push(b.length, ...b); }
    params.set(1, val);
  } else params.delete(1);
  if (v4.length) params.set(4, v4.flatMap((ip) => ip.split(".").map(Number)));
  if (ech?.length) params.set(5, Array.from(ech));
  if (v6.length) params.set(6, v6.flatMap((ip) => Array.from(v6ToBytes(ip))));
  // mandatory (key 0) must only name params that are actually present in the emitted record.
  if (params.has(0)) {
    const raw = params.get(0);
    const keys = [];
    for (let o = 0; o + 1 < raw.length; o += 2) keys.push((raw[o] << 8) | raw[o + 1]);
    const kept = keys.filter((k) => params.has(k));
    if (kept.length) params.set(0, kept.flatMap((k) => u16(k))); else params.delete(0);
  }
  const out = [...u16(base?.priority || 1), ...(base?.target?.length ? base.target : [0])];
  for (const k of [...params.keys()].sort((a, b) => a - b)) { const v = params.get(k); out.push(...u16(k), ...u16(v.length), ...v); }
  return out;
}

async function echResolve(env, ctx, origin, reqMsg, opts, ecs, deadline = null) {
  const q = reqMsg.questions[0];
  if (![TYPE.A, TYPE.AAAA, TYPE.HTTPS].includes(q.type)) return null;
  // Classify on the global (no-ECS) view by default: geo-DNS sites often hand Chinese subnets a
  // non-Cloudflare CDN, which would silently turn ECH off for them. ECS still applies to
  // pass-through answers, so domestic sites resolve to domestic nodes. CLASSIFY_ECS=on opts back in.
  const info = await classify(env, ctx, origin, q.name, on(env?.CLASSIFY_ECS) ? ecs : null, deadline);
  if (!info.cf) return null;

  const pref = await getPreferredIps(env, opts, { v4: q.type !== TYPE.AAAA, v6: q.type !== TYPE.A && !opts.no6 }, deadline);
  const upstreamIps = async (type) => {
    const msg = parseMessage(await upstreamQuery(env, ctx, origin, q.name, type, ecs, { deadline }));
    return msg.answers.filter((r) => r.type === type).map((r) => (type === TYPE.A ? rdataA(r.rdata) : rdataAAAA(r.rdata)));
  };

  if (q.type === TYPE.A) {
    const ips = pref.v4.length ? pref.v4 : (info.ips?.length ? info.ips : await upstreamIps(TYPE.A));
    return { answers: ips.map((ip) => ({ name: q.name, type: TYPE.A, ttl: REWRITE_TTL, rdata: ip.split(".").map(Number) })), info: { cf: true, ips } };
  }
  if (q.type === TYPE.AAAA) {
    if (opts.no6) return { answers: [], info: { cf: true, ips: [] } };
    let ips = pref.v6;
    if (!ips.length) {
      const up = await upstreamIps(TYPE.AAAA);
      // A name whose real AAAA is not Cloudflare's must not lose it to filtering: hand the whole
      // name back to the plain path so the upstream AAAA answer passes through untouched.
      if (up.some((ip) => !isCfV6(ip))) return null;
      ips = up;
    }
    return { answers: ips.map((ip) => ({ name: q.name, type: TYPE.AAAA, ttl: REWRITE_TTL, rdata: Array.from(v6ToBytes(ip)) })), info: { cf: true, ips } };
  }
  // HTTPS: preserve the upstream record's own params (port, mandatory, target, priority, and
  // hints/ECH when we have no synthesised replacement) instead of discarding them. A failed
  // upstream HTTPS lookup falls back to the fully synthesised record as before.
  let base = null;
  try {
    const buf = await upstreamQuery(env, ctx, origin, q.name, TYPE.HTTPS, ecs, { deadline });
    const msg = parseMessage(buf);
    const rr = msg.answers.find((r) => r.type === TYPE.HTTPS);
    if (rr) {
      const parsed = parseSvcParams(rr.rdata);
      if (parsed.priority > 0) base = { priority: parsed.priority, target: Array.from(rr.rdata.subarray(2, skipName(rr.rdata, 2))), params: parsed.params };
    }
  } catch (e) {
    console.error("upstream HTTPS lookup failed, synthesizing:", e?.message || e);
  }
  const ech = await getEchConfig(env, ctx, origin, deadline);
  const alpn = (opts.alpn ?? list(alpnForIsp(env, opts.isp) || env?.ECH_ALPN || DEFAULT_ALPN)).filter((a) => /^(h3|h2|http\/1\.1)$/.test(a));
  const v4 = pref.v4.length ? pref.v4 : [];
  const v6 = opts.no6 ? [] : pref.v6;
  const rdata = httpsRdata({ alpn, v4, v6, ech, base });
  const hasEch = !!(ech?.length || base?.params?.[5]?.length);
  // Without any ECH config, keep the synthesized record's TTL short (60s, aligned with the ECH
  // negative cache) so clients do not cache an ech-less record for the full rewrite TTL.
  return { answers: [{ name: q.name, type: TYPE.HTTPS, ttl: hasEch ? REWRITE_TTL : 60, rdata }], info: { cf: true, ech: hasEch, alpn, v4, v6 } };
}

// Generic h3 hint for non-Cloudflare names (H3_ALL, default on). Returns rdata answers or null.
async function h3Synth(env, ctx, origin, q, opts, passthrough, deadline = null) {
  if (q.type !== TYPE.HTTPS || /^(0|off|false|no)$/i.test(String(env?.H3_ALL ?? "on"))) return null;
  if (matchSuffix(q.name, [...list(env?.ECH_EXCLUDE), ...list(env?.H3_EXCLUDE ?? DEFAULT_H3_EXCLUDE)])) return null;
  const alpn = (opts.alpn ?? list(alpnForIsp(env, opts.isp) || "h3,h2")).filter((a) => /^(h3|h2|http\/1\.1)$/.test(a));
  if (!alpn.includes("h3")) return null;
  const msg = parseMessage(passthrough);
  if (msg.rcode !== 0) return null;
  // Gateway "override IPs" rules answer HTTPS queries with bare ipv4hint records (no alpn), which
  // switch h3 off. Rebuild those with alpn and keep the hints; any real HTTPS record passes through.
  // Only records carrying ipv4hint alone are rewritten; a bare "1 ." (no SvcParams) is valid and passes through.
  const v4 = [];
  const hinted = msg.answers.filter((x) => x.type === TYPE.HTTPS);
  for (const r of hinted) {
    const { priority, params } = parseSvcParams(r.rdata);
    const keys = Object.keys(params).map(Number);
    if (priority === 0 || r.rdata[2] !== 0 || !keys.includes(4) || keys.some((k) => k !== 4)) return null;
    for (let o = 0; o + 4 <= (params[4]?.length || 0); o += 4) v4.push(Array.from(params[4].subarray(o, o + 4)).join("."));
  }
  const a = parseMessage(await upstreamQuery(env, ctx, origin, q.name, TYPE.A, null, { deadline }));
  if (!a.answers.some((r) => r.type === TYPE.A)) return null; // NXDOMAIN / NODATA / blocked names stay as-is
  if (a.answers.some((r) => r.type === TYPE.A && rdataA(r.rdata) === "0.0.0.0")) return null;
  // Keep the upstream hints' expiry: never cache them longer than they were published for (TTL 0 stays 0).
  const ttl = Math.min(REWRITE_TTL, ...hinted.map((r) => r.ttl));
  return [{ name: q.name, type: TYPE.HTTPS, ttl, rdata: httpsRdata({ alpn, v4: [...new Set(v4)], v6: [], ech: null }) }];
}

// ---------- request pipeline ----------
function requestOptions(url) {
  const p = url.searchParams;
  return {
    ip4: list(p.get("ip4")).filter(isV4),
    ip6: list(p.get("ip6")).filter(isV6),
    isp: ISPS.has((p.get("isp") || "").toLowerCase()) ? p.get("isp").toLowerCase() : null, // ct / cu / cm
    alpn: p.has("alpn") ? list(p.get("alpn")) : null,
    no6: on(p.get("no6")),
    v6: on(p.get("v6")),
  };
}

// ?v6=1: AAAA queries bypass the primary upstream and ask the fallback resolver for the real
// AAAA. For pure-IPv6 tunnels, where Gateway override rules (CNAME to an A-only host, override
// IPs) answer AAAA with nothing and the preferred IPv4 answers are unreachable. A and HTTPS
// queries are untouched; no6 still wins when both are given. No fallback configured or the
// fallback fails -> null, and the normal path runs as if v6 were absent.
async function realAaaa(env, ctx, origin, q, deadline = null) {
  const fallback = getFallback(env);
  if (!fallback) return null;
  try {
    // Cached under a dedicated v6/ key like any other upstream answer (its own TTL applies),
    // instead of bypassing the cache and hitting the fallback on every request.
    return await upstreamRaw(env, ctx, origin, buildQuery(q.name, TYPE.AAAA, 0), `v6/${encodeURIComponent(q.name)}`, { deadline, forcedUrl: fallback });
  } catch (e) {
    console.error("v6 AAAA fallback failed, using normal path:", e?.message || e);
    return null;
  }
}

async function resolveWire(env, ctx, url, request, query, ech) {
  const reqMsg = parseMessage(query);
  const q = reqMsg.questions[0];
  const ecs = on(env?.ECS) ? ecsOption(request.headers.get("cf-connecting-ip")) : null;
  const deadline = Date.now() + totalTimeout(env);
  if (ech && q && reqMsg.qd === 1 && q.type === TYPE.AAAA) {
    const opts = requestOptions(url);
    if (opts.v6 && !opts.no6) {
      const buf = await realAaaa(env, ctx, url.origin, q, deadline);
      if (buf) return { wire: withId(buf, reqMsg.id), rewritten: true, info: { v6: true } };
    }
  }
  if (ech && q && reqMsg.qd === 1) {
    try {
      const r = await echResolve(env, ctx, url.origin, reqMsg, requestOptions(url), ecs, deadline);
      if (r) return { wire: buildResponse(reqMsg, q, r.answers), rewritten: true, info: r.info };
    } catch (e) {
      console.error("ECH rewrite failed, falling back:", e?.message || e);
    }
  }
  // ECS needs the query rebuilt with our OPT record; otherwise forward the client's bytes untouched.
  // Keep the client's CD bit, DO bit and class, so DNSSEC-validating clients get what they asked for.
  const opt = reqMsg.additional.find((r) => r.type === TYPE.OPT);
  const flags = { cd: (reqMsg.flags & 0x0010) !== 0, dnssecOk: !!opt && (opt.ttl & 0x8000) !== 0, qclass: q?.class || 1 };
  const buf = ecs && q && reqMsg.qd === 1
    ? await upstreamQuery(env, ctx, url.origin, q.name, q.type, ecs, { ...flags, deadline })
    : await upstreamForward(env, ctx, url.origin, query, deadline);
  if (ech && q && reqMsg.qd === 1) {
    try {
      const answers = await h3Synth(env, ctx, url.origin, q, requestOptions(url), buf, deadline);
      if (answers) return { wire: buildResponse(reqMsg, q, answers), rewritten: true, info: { cf: false, h3: true } };
    } catch (e) {
      console.error("h3 synth failed, passing through:", e?.message || e);
    }
  }
  return { wire: withId(buf, reqMsg.id), rewritten: false };
}

async function readQuery(request, url) {
  if (request.method === "GET") {
    const dns = url.searchParams.get("dns");
    return dns ? b64urlDecode(dns) : null;
  }
  const type = request.headers.get("content-type") || "";
  if (!type.includes("application/dns-message")) return "bad-type";
  return new Uint8Array(await request.arrayBuffer());
}

async function dohEndpoint(request, env, ctx, url, ech) {
  if (!["GET", "POST"].includes(request.method)) {
    return new Response("Method not allowed", { status: 405, headers: textHeaders({ allow: "GET, POST, OPTIONS" }) });
  }
  let query;
  try {
    query = await readQuery(request, url);
  } catch {
    return new Response("Bad DNS query", { status: 400, headers: textHeaders() });
  }
  if (query === null) return new Response("ok", { status: 200, headers: textHeaders() });
  if (query === "bad-type") return new Response("Unsupported content-type", { status: 415, headers: textHeaders() });
  try {
    const { wire, rewritten } = await resolveWire(env, ctx, url, request, query, ech);
    return new Response(wire, { status: 200, headers: dnsHeaders({ "x-doh-rewritten": rewritten ? "1" : "0" }) });
  } catch (e) {
    console.error("DoH error:", e?.message || e);
    if (String(e?.message || "").startsWith("upstream")) return new Response("Upstream DNS server error", { status: 503, headers: textHeaders() });
    return new Response("Bad DNS query", { status: 400, headers: textHeaders() });
  }
}

function describeRR(r) {
  const out = { name: r.name, type: TYPE_NAMES[r.type] || r.type, ttl: r.ttl };
  try {
    if (r.type === TYPE.A) out.data = rdataA(r.rdata);
    else if (r.type === TYPE.AAAA) out.data = rdataAAAA(r.rdata);
    else if (r.type === TYPE.HTTPS) {
      const { priority, params } = parseSvcParams(r.rdata);
      const d = { priority };
      if (params[1]) { const a = []; let o = 0; while (o < params[1].length) { const l = params[1][o]; a.push(new TextDecoder().decode(params[1].subarray(o + 1, o + 1 + l))); o += l + 1; } d.alpn = a; }
      if (params[4]) { const a = []; for (let o = 0; o < params[4].length; o += 4) a.push(Array.from(params[4].subarray(o, o + 4)).join(".")); d.ipv4hint = a; }
      if (params[5]) d.ech = b64Encode(params[5]);
      if (params[6]) { const a = []; for (let o = 0; o < params[6].length; o += 16) a.push(bytesToV6(params[6].subarray(o, o + 16))); d.ipv6hint = a; }
      out.data = d;
    } else out.data = b64Encode(r.rdata);
  } catch { out.data = null; }
  return out;
}

async function resolveJson(request, env, ctx, url) {
  const name = (url.searchParams.get("name") || "").trim().toLowerCase().replace(/\.$/, "");
  const typeS = (url.searchParams.get("type") || "A").toUpperCase();
  const type = TYPE[typeS] || +typeS;
  if (!name || !type) return new Response(JSON.stringify({ error: "usage: <ECH_PATH>/resolve?name=example.com&type=A|AAAA|HTTPS&mode=ech|plain" }), { status: 400, headers: jsonHeaders() });
  const ech = (url.searchParams.get("mode") || "ech").toLowerCase() === "ech";
  try {
    const { wire, rewritten, info } = await resolveWire(env, ctx, url, request, buildQuery(name, type, 0), ech);
    const msg = parseMessage(wire);
    return new Response(JSON.stringify({ name, type: typeS, mode: ech ? "ech" : "plain", rewritten, rcode: msg.rcode, info: info || null, answers: msg.answers.map(describeRR) }, null, 2), { status: 200, headers: jsonHeaders() });
  } catch (e) {
    // Never echo the raw error to the client: upstream config errors embed the configured
    // upstream value, which may itself be a secret-bearing Gateway URL.
    const isUpstream = String(e?.message || e).startsWith("upstream");
    return new Response(JSON.stringify({ error: isUpstream ? "Upstream DNS server error" : "Bad DNS query" }), { status: isUpstream ? 503 : 502, headers: jsonHeaders() });
  }
}

export async function handle(request, env = {}, ctx = {}) {
  const url = new URL(request.url);
  const ePath = echPath(env);
  // STEALTH=1 hides every well-known path ("/", "/health", "/dns-query") so active probes see a plain 404,
  // whatever the method (OPTIONS included). Only <ECH_PATH>, <ECH_PATH>/resolve and <ECH_PATH>/health stay reachable.
  const stealthWanted = isStealth(env);
  const stealth = stealthWanted && Boolean(ePath);
  if (stealthWanted && !ePath) {
    const now = Date.now();
    if (now - stealthWarnAt > 60_000) {
      stealthWarnAt = now;
      console.error("STEALTH ignored: ECH_PATH is missing or reserved (dns-query, health, resolve)");
    }
  }
  if (stealth && PUBLIC_PATHS.has(url.pathname)) return new Response("Not Found", { status: 404, headers: textHeaders() });
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors() });
  if (ePath && url.pathname === `${ePath}/health`) {
    return new Response(JSON.stringify({ status: "ok" }), { status: 200, headers: jsonHeaders() });
  }
  if (!stealth) {
    if (url.pathname === "/") return new Response("DoH Proxy running. Endpoint: /dns-query", { status: 200, headers: textHeaders() });
    if (url.pathname === "/health") {
      return new Response(JSON.stringify({ status: "ok", service: "doh-server", endpoint: "/dns-query" }), { status: 200, headers: jsonHeaders() });
    }
  }
  const isDoh = url.pathname === "/dns-query" || (ePath && url.pathname === ePath);
  const isResolve = ePath && url.pathname === ePath + "/resolve" && request.method === "GET";
  if (!isDoh && !isResolve) return new Response("Not Found", { status: 404, headers: textHeaders() });
  // Optional per-IP rate limit (Workers Rate Limiting binding named RL).
  if (env?.RL?.limit) {
    const ip = request.headers.get("cf-connecting-ip") || "unknown";
    const { success } = await env.RL.limit({ key: ip }).catch(() => ({ success: true }));
    if (!success) return new Response("Too Many Requests", { status: 429, headers: textHeaders({ "retry-after": "60" }) });
  }
  if (isResolve) return resolveJson(request, env, ctx, url);
  return dohEndpoint(request, env, ctx, url, url.pathname !== "/dns-query");
}
