// H3_ALL: non-Cloudflare names without an upstream HTTPS record get "1 . alpn=h3,h2".
// Run: node --test test/
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { handle, parseMessage, _resetMemo } from "../src/doh.js";

/** Fake upstream: A queries answer `ip` (null = NODATA); HTTPS queries answer NODATA (or `rcode`). */
function fake(query, ip, rcode = 0, httpsRdata = null, httpsTtl = 60) {
  const q = new Uint8Array(query);
  const msg = parseMessage(q);
  const head = Array.from(q.subarray(0, 12));
  head[2] = 0x81; head[3] = 0x80 | rcode; head[10] = 0; head[11] = 0;
  let end = 12;
  while (q[end] !== 0) end += q[end] + 1;
  end += 5;
  const qt = msg.questions[0].type;
  const ans = qt === 1 && ip && !rcode ? [[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, ...ip]]
    : qt === 65 && httpsRdata ? httpsRdata.map((r) => [0xc0, 0x0c, 0, 65, 0, 1, ...[24, 16, 8, 0].map((b) => (httpsTtl >>> b) & 255), 0, r.length, ...r]) : [];
  head[6] = 0; head[7] = ans.length;
  return new Uint8Array([...head, ...q.subarray(12, end), ...ans.flat()]);
}

async function https(name, ip, { qs = "", env = {}, rcode = 0, rr = null, ttl = 60, withTtl = false } = {}) {
  _resetMemo();
  const real = globalThis.fetch;
  globalThis.fetch = async (_u, init) => new Response(fake(init.body, ip, rcode, rr, ttl), { headers: { "content-type": "application/dns-message" } });
  try {
    const res = await handle(new Request(`https://doh.example.com/p/resolve?name=${name}&type=HTTPS${qs}`), { ECH_PATH: "p", CACHE: "off", ...env }, {});
    const ans = (await res.json()).answers.filter((a) => a.type === "HTTPS");
    return withTtl ? ans.map((a) => a.ttl) : ans.map((a) => a.data);
  } finally {
    globalThis.fetch = real;
  }
}

const NON_CF = [93, 184, 216, 34];
beforeEach(() => _resetMemo());

test("non-CF name without HTTPS record gets alpn h3,h2", async () => {
  assert.deepEqual(await https("www.example.org", NON_CF), [{ priority: 1, alpn: ["h3", "h2"] }]);
});
test("isp=cm (h2 only) gets nothing", async () => {
  assert.deepEqual(await https("www.example.org", NON_CF, { qs: "&isp=cm" }), []);
});
test(".cn and H3_EXCLUDE are skipped", async () => {
  assert.deepEqual(await https("www.example.cn", NON_CF), []);
  assert.deepEqual(await https("www.example.org", NON_CF, { env: { H3_EXCLUDE: "example.org" } }), []);
  assert.deepEqual(await https("www.example.org", NON_CF, { env: { ECH_EXCLUDE: "example.org" } }), []);
});
test("H3_ALL=off disables it", async () => {
  assert.deepEqual(await https("www.example.org", NON_CF, { env: { H3_ALL: "off" } }), []);
});
test("NXDOMAIN, NODATA and 0.0.0.0 blocks stay as-is", async () => {
  assert.deepEqual(await https("nx.example.org", NON_CF, { rcode: 3 }), []);
  assert.deepEqual(await https("v6only.example.org", null), []);
  assert.deepEqual(await https("ads.example.org", [0, 0, 0, 0]), []);
});
test("plain /dns-query path (mode=plain) is untouched", async () => {
  assert.deepEqual(await https("www.example.org", NON_CF, { qs: "&mode=plain" }), []);
});

const hint = (ip) => [0, 1, 0, 0, 4, 0, 4, ...ip]; // "1 . ipv4hint=ip" (Gateway override IPs)
test("Gateway bare ipv4hint records get alpn and keep their hints", async () => {
  assert.deepEqual(await https("www.example.org", NON_CF, { rr: [hint([57, 144, 26, 1]), hint([57, 144, 26, 34])] }),
    [{ priority: 1, alpn: ["h3", "h2"], ipv4hint: ["57.144.26.1", "57.144.26.34"] }]);
});
test("a real HTTPS record with alpn passes through untouched", async () => {
  const alpn = [0, 1, 0, 0, 1, 0, 6, 2, 104, 50, 2, 104, 51]; // 1 . alpn=h2,h3
  assert.deepEqual(await https("www.example.org", NON_CF, { rr: [alpn] }), [{ priority: 1, alpn: ["h2", "h3"] }]);
});
test("a bare \"1 .\" record without SvcParams passes through untouched", async () => {
  assert.deepEqual(await https("www.example.org", NON_CF, { rr: [[0, 1, 0]] }), [{ priority: 1 }]);
});
test("rewritten ipv4hint records keep the upstream TTL cap", async () => {
  assert.deepEqual(await https("www.example.org", NON_CF, { rr: [hint([57, 144, 26, 1])], ttl: 30, withTtl: true }), [30]);
  assert.deepEqual(await https("www.example.org", NON_CF, { rr: [hint([57, 144, 26, 1])], ttl: 3600, withTtl: true }), [300]);
});
test("synthesised record without upstream HTTPS keeps the default TTL", async () => {
  assert.deepEqual(await https("www.example.org", NON_CF, { withTtl: true }), [300]);
});
