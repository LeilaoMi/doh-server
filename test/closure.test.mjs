// Closure-pass regressions (swarm-doh-fix-20261220):
// - ECH success path: key 5 (ech) extracted from cloudflare-ech.com and injected as key 5,
//   upstream HTTPS params (port/mandatory/target) preserved.
// - /dns-query is a pure forwarder: never rewritten, one upstream call per query.
// - Edge cache stub: writes, hits, and TTL ageing through upstreamRaw.
// - Protocol edges: GET ?dns= without padding, 405, 415, 250ms timeout floor.
// - v6=1: info.v6 set, queried name honoured, answers cached.
// - Failure budget, pool negative cache, /resolve error redaction, STEALTH misconfig log.
// - M1/M2: ech-less synth TTL, NXDOMAIN/SERVFAIL never synthesised, non-CF AAAA passes through.
import { test } from "node:test";
import assert from "node:assert/strict";
import { handle, buildQuery, parseMessage, _resetMemo, getPreferredIps } from "../src/doh.js";

const u16 = (n) => [(n >> 8) & 0xff, n & 0xff];
const u32 = (n) => [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
const rr = (type, ttl, rdata) => [0xc0, 0x0c, ...u16(type), 0, 1, ...u32(ttl), ...u16(rdata.length), ...rdata];
const aRR = (ip, ttl = 60) => rr(1, ttl, ip);
const CF_IP = [104, 21, 1, 1];
const PREF_IP = [104, 16, 0, 9];
const ECH_BYTES = [1, 2, 3, 4];

function svcRdata(priority, target, paramsList) {
  return [...u16(priority), ...target, ...paramsList.flatMap(([k, v]) => [...u16(k), ...u16(v.length), ...v])];
}
const alpnVal = (arr) => arr.flatMap((a) => { const b = [...a].map((c) => c.charCodeAt(0)); return [b.length, ...b]; });

function buildResp(query, { rcode = 0, answers = [] } = {}) {
  const q = new Uint8Array(query);
  const head = Array.from(q.subarray(0, 12));
  head[2] = 0x81; head[3] = 0x80 | rcode;
  head[6] = 0; head[7] = answers.length; head[8] = 0; head[9] = 0; head[10] = 0; head[11] = 0;
  let end = 12;
  while (q[end] !== 0) end += q[end] + 1;
  end += 5;
  return new Uint8Array([...head, ...q.subarray(12, end), ...answers.flat()]);
}
const dnsRes = (buf) => new Response(buf, { headers: { "content-type": "application/dns-message" } });

/** Decode an HTTPS/SVCB rdata into {priority, target, params:Map}. */
function decodeSvc(rdata) {
  const dv = new DataView(rdata.buffer, rdata.byteOffset, rdata.byteLength);
  const priority = dv.getUint16(0);
  let off = 2;
  const labels = [];
  while (off < rdata.length && rdata[off] !== 0) { const len = rdata[off]; labels.push(new TextDecoder().decode(rdata.subarray(off + 1, off + 1 + len))); off += len + 1; }
  off += 1;
  const params = new Map();
  while (off + 4 <= rdata.length) {
    const k = dv.getUint16(off), len = dv.getUint16(off + 2);
    params.set(k, Array.from(rdata.subarray(off + 4, off + 4 + len)));
    off += 4 + len;
  }
  return { priority, target: labels.join("."), params };
}

async function withFetch(impl, fn) {
  const real = globalThis.fetch;
  globalThis.fetch = impl;
  try { return await fn(); } finally { globalThis.fetch = real; }
}

async function callResolve(name, type, { qs = "", env = {}, fetchImpl } = {}) {
  _resetMemo();
  return withFetch(fetchImpl, async () => {
    const res = await handle(
      new Request(`https://doh.example.com/p/resolve?name=${name}&type=${type}${qs}`),
      { ECH_PATH: "p", CACHE: "off", DOH_UPSTREAM: "https://primary.example/dns-query", ...env }, {});
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* keep text only */ }
    return { status: res.status, text, json };
  });
}

async function callPost(path, query, { env = {}, fetchImpl, headers = { "content-type": "application/dns-message" } } = {}) {
  _resetMemo();
  return withFetch(fetchImpl, async () => {
    const res = await handle(
      new Request(`https://doh.example.com${path}`, { method: "POST", body: query, headers }),
      { ECH_PATH: "p", CACHE: "off", DOH_UPSTREAM: "https://primary.example/dns-query", ...env }, {});
    return { status: res.status, body: new Uint8Array(await res.arrayBuffer()) };
  });
}

/** Standard fake upstream: www.example.com A=CF, cloudflare-ech.com HTTPS carries ECH_BYTES (key 5),
 * other queries NODATA. `httpsRdata` overrides the www HTTPS answer when given. */
function echFake({ httpsRdata: wwwHttps = null, echDown = false } = {}) {
  return async (_url, init) => {
    const q = parseMessage(new Uint8Array(init.body));
    const { name, type } = q.questions[0];
    if (name === "cloudflare-ech.com") {
      if (echDown) throw new Error("ech source down");
      return dnsRes(buildResp(init.body, { answers: [rr(65, 60, svcRdata(1, [0], [[5, ECH_BYTES]]))] }));
    }
    if (name === "www.example.com" && type === 1) return dnsRes(buildResp(init.body, { answers: [aRR(CF_IP)] }));
    if (name === "www.example.com" && type === 65 && wwwHttps) return dnsRes(buildResp(init.body, { answers: [rr(65, 60, wwwHttps)] }));
    return dnsRes(buildResp(init.body));
  };
}

test("ECH success path injects key 5 from cloudflare-ech.com (not key 6)", async () => {
  const { status, json } = await callResolve("www.example.com", "HTTPS", {
    env: { BEST_IPV4: "104.16.0.9" }, fetchImpl: echFake(),
  });
  assert.equal(status, 200);
  assert.equal(json.answers[0].data.ech, Buffer.from(ECH_BYTES).toString("base64"));
  assert.equal(json.info.ech, true);
});

test("ECH success path on the wire: param key is 5 with the exact ECHConfig bytes", async () => {
  const { status, body } = await callPost("/p", buildQuery("www.example.com", 65, 7), {
    env: { BEST_IPV4: "104.16.0.9" }, fetchImpl: echFake(),
  });
  assert.equal(status, 200);
  const msg = parseMessage(body);
  const { params } = decodeSvc(msg.answers[0].rdata);
  assert.deepEqual(params.get(5), ECH_BYTES);
  assert.equal(params.has(6), false);
});

test("upstream HTTPS params preserved: port/mandatory/target kept, owned keys overridden by synth", async () => {
  const upstreamHttps = svcRdata(1, [3, 116, 103, 116, 0], [
    [0, [0, 1, 0, 3, 0, 5]],
    [1, alpnVal(["h2"])],
    [3, [0x20, 0xeb]],
    [4, [9, 9, 9, 9]],
    [5, [9, 9, 9, 9]],
  ]);
  const { status, body } = await callPost("/p", buildQuery("www.example.com", 65, 7), {
    env: { BEST_IPV4: "104.16.0.9" }, fetchImpl: echFake({ httpsRdata: upstreamHttps }),
  });
  assert.equal(status, 200);
  const { priority, target, params } = decodeSvc(parseMessage(body).answers[0].rdata);
  assert.equal(priority, 1);
  assert.equal(target, "tgt");
  assert.deepEqual(params.get(3), [0x20, 0xeb], "port preserved");
  assert.deepEqual(params.get(0), [0, 1, 0, 3, 0, 5], "mandatory preserved (all named keys present)");
  assert.deepEqual(params.get(4), PREF_IP, "ipv4hint overridden by preferred IP");
  assert.deepEqual(params.get(5), ECH_BYTES, "ech overridden by live ECHConfig");
  assert.deepEqual(params.get(1), alpnVal(["h3", "h2"]), "alpn overridden by synth");
});

test("upstream ech/hint preserved when ECH source is down and no preferred IP is configured", async () => {
  const upstreamHttps = svcRdata(1, [0], [[3, [0x20, 0xeb]], [4, CF_IP], [5, [7, 7, 7, 7]]]);
  const { status, json } = await callResolve("www.example.com", "HTTPS", {
    fetchImpl: echFake({ httpsRdata: upstreamHttps, echDown: true }),
  });
  assert.equal(status, 200);
  assert.equal(json.answers[0].data.ech, Buffer.from([7, 7, 7, 7]).toString("base64"));
  assert.deepEqual(json.answers[0].data.ipv4hint, ["104.21.1.1"]);
  assert.equal(json.answers[0].ttl, 300, "has-ech records keep the rewrite TTL");
  assert.equal(json.info.ech, true);
});

test("synthesised HTTPS without any ECH config gets a short 60s TTL", async () => {
  const { status, json } = await callResolve("www.example.com", "HTTPS", {
    env: { BEST_IPV4: "104.16.0.9" }, fetchImpl: echFake({ echDown: true }),
  });
  assert.equal(status, 200);
  assert.equal(json.answers[0].data.ech, undefined);
  assert.equal(json.answers[0].ttl, 60);
  assert.equal(json.info.ech, false);
});

test("/dns-query never rewrites: CF A answer passes through even with BEST_IPV4 set, one upstream call", async () => {
  let calls = 0;
  const fetchImpl = async (_u, init) => { calls++; return echFake()( _u, init); };
  const { status, body } = await callPost("/dns-query", buildQuery("www.example.com", 1, 9), {
    env: { BEST_IPV4: "104.16.0.9" }, fetchImpl,
  });
  assert.equal(status, 200);
  assert.equal(calls, 1, "pure forwarder: no classify/ECH-config extra queries");
  const msg = parseMessage(body);
  assert.deepEqual(Array.from(msg.answers[0].rdata), CF_IP, "upstream IP untouched, not the preferred IP");
});

test("/dns-query HTTPS passes through untouched: no synthesized ech injected", async () => {
  const upstreamHttps = svcRdata(1, [0], [[4, CF_IP]]);
  let calls = 0;
  const inner = echFake({ httpsRdata: upstreamHttps });
  const fetchImpl = async (u, init) => { calls++; return inner(u, init); };
  const { status, body } = await callPost("/dns-query", buildQuery("www.example.com", 65, 9), {
    env: { BEST_IPV4: "104.16.0.9" }, fetchImpl,
  });
  assert.equal(status, 200);
  assert.equal(calls, 1);
  const { params } = decodeSvc(parseMessage(body).answers[0].rdata);
  assert.equal(params.has(5), false, "no ech key added on the plain path");
  assert.deepEqual(params.get(4), [...CF_IP], "upstream ipv4hint untouched (not the preferred IP)");
});

/** Minimal caches.default stub storing body+headers per key, like the real Cache API for our usage. */
function installCacheStub() {
  const store = new Map();
  const stub = {
    async match(key) {
      const e = store.get(key);
      if (!e) return null;
      return new Response(e.body.slice(), { headers: e.headers });
    },
    async put(key, res) {
      const body = new Uint8Array(await res.arrayBuffer());
      store.set(key, { body, headers: Object.fromEntries(res.headers.entries()) });
    },
  };
  const prev = globalThis.caches;
  globalThis.caches = { default: stub };
  return { store, restore: () => { if (prev === undefined) delete globalThis.caches; else globalThis.caches = prev; } };
}

test("edge cache: first query writes, second hits without upstream, TTL aged by stored time", async () => {
  const { store, restore } = installCacheStub();
  try {
    let calls = 0;
    const fetchImpl = async (_u, init) => { calls++; return dnsRes(buildResp(init.body, { answers: [aRR(CF_IP, 60)] })); };
    const query = buildQuery("www.example.com", 1, 0x2222);
    const env = { CACHE: "on" };
    const first = await callPost("/dns-query", query, { env, fetchImpl });
    assert.equal(first.status, 200);
    assert.equal(calls, 1);
    assert.equal(store.size, 1, "answer written to cache");
    assert.equal(parseMessage(first.body).answers[0].ttl, 60);
    // Age the stored entry by 10 seconds, then ask again.
    for (const e of store.values()) e.headers["x-stored-at"] = String(Date.now() - 10_000);
    const second = await callPost("/dns-query", query, { env, fetchImpl });
    assert.equal(second.status, 200);
    assert.equal(calls, 1, "second query served from cache, no upstream call");
    assert.equal(parseMessage(second.body).answers[0].ttl, 50, "TTL aged down by elapsed time");
    assert.deepEqual(Array.from(parseMessage(second.body).answers[0].rdata), CF_IP);
  } finally { restore(); }
});

test("edge cache: TTL 0 answers are never written", async () => {
  const { store, restore } = installCacheStub();
  try {
    let calls = 0;
    const fetchImpl = async (_u, init) => { calls++; return dnsRes(buildResp(init.body, { answers: [aRR(CF_IP, 0)] })); };
    const query = buildQuery("www.example.com", 1, 0x3333);
    const env = { CACHE: "on" };
    await callPost("/dns-query", query, { env, fetchImpl });
    await callPost("/dns-query", query, { env, fetchImpl });
    assert.equal(store.size, 0);
    assert.equal(calls, 2, "every query goes upstream when nothing is cached");
  } finally { restore(); }
});

test("GET ?dns= accepts base64url without padding (RFC 8484)", async () => {
  _resetMemo();
  const query = buildQuery("a.example.com", 1, 0x1234); // 31 bytes: base64 needs "==" padding
  const dns = Buffer.from(query).toString("base64url");
  assert.notEqual(dns.length % 4, 0, "fixture must actually need padding");
  const anyA = async (_u, init) => dnsRes(buildResp(init.body, { answers: [aRR(CF_IP)] }));
  await withFetch(anyA, async () => {
    const res = await handle(new Request(`https://doh.example.com/dns-query?dns=${dns}`),
      { CACHE: "off", DOH_UPSTREAM: "https://primary.example/dns-query" }, {});
    assert.equal(res.status, 200);
    const msg = parseMessage(new Uint8Array(await res.arrayBuffer()));
    assert.deepEqual(Array.from(msg.answers[0].rdata), CF_IP);
  });
});

test("wrong method on DoH endpoint is 405; wrong content-type is 415", async () => {
  _resetMemo();
  const env = { CACHE: "off" };
  const del = await handle(new Request("https://doh.example.com/dns-query", { method: "DELETE" }), env, {});
  assert.equal(del.status, 405);
  const badType = await callPost("/dns-query", buildQuery("www.example.com", 1, 1), {
    env: {}, fetchImpl: echFake(), headers: { "content-type": "text/plain" },
  });
  assert.equal(badType.status, 415);
});

test("UPSTREAM_TIMEOUT below 250ms is clamped to the 250ms floor", async () => {
  const start = Date.now();
  const { status } = await callPost("/dns-query", buildQuery("www.example.com", 1, 3), {
    env: { UPSTREAM_TIMEOUT: "10" }, fetchImpl: () => new Promise(() => {}),
  });
  const elapsed = Date.now() - start;
  assert.equal(status, 503);
  assert.ok(elapsed >= 200, `clamped timeout should wait ~250ms, took ${elapsed}ms`);
  assert.ok(elapsed < 2000, `should not hang, took ${elapsed}ms`);
});

const GOOGLE_V6 = [0x20, 0x01, 0x48, 0x60, 0x48, 0x29, 0x77, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
const OVERRIDE_V4 = [142, 251, 118, 98];
function v6Fake(counter) {
  return async (url, init) => {
    if (counter) counter.calls++;
    const q = parseMessage(new Uint8Array(init.body));
    const qt = q.questions[0].type;
    const isFallback = String(url).includes("dns.google");
    const answers = isFallback && qt === 28 ? [rr(28, 60, GOOGLE_V6)]
      : !isFallback && qt === 1 ? [aRR(OVERRIDE_V4)]
      : [];
    return dnsRes(buildResp(init.body, { answers }));
  };
}
const v6Env = { DOH_UPSTREAM: "https://gw.example/dns-query", DOH_FALLBACK: "dns.google" };

test("v6=1 sets info.v6 and honours the queried name (not a hardcoded one)", async () => {
  const { status, json } = await callResolve("www.facebook.com", "AAAA", {
    qs: "&v6=1", env: v6Env, fetchImpl: v6Fake(null),
  });
  assert.equal(status, 200);
  assert.equal(json.info?.v6, true);
  assert.equal(json.answers[0].name, "www.facebook.com");
  assert.equal(json.answers[0].data, "2001:4860:4829:7700::");
});

test("v6=1 answers are cached: second identical query does not hit the fallback again", async () => {
  const { restore } = installCacheStub();
  try {
    const counter = { calls: 0 };
    const env = { ...v6Env, CACHE: "on" };
    const first = await callResolve("www.facebook.com", "AAAA", { qs: "&v6=1", env, fetchImpl: v6Fake(counter) });
    assert.equal(first.status, 200);
    assert.equal(counter.calls, 1);
    const second = await callResolve("www.facebook.com", "AAAA", { qs: "&v6=1", env, fetchImpl: v6Fake(counter) });
    assert.equal(second.status, 200);
    assert.equal(counter.calls, 1, "second v6=1 query served from cache");
    assert.deepEqual(second.json.answers.map((a) => a.data), ["2001:4860:4829:7700::"]);
  } finally { restore(); }
});

test("whole-request budget caps the classify+forward failure path", async () => {
  let calls = 0;
  const hung = () => { calls++; return new Promise(() => {}); };
  const start = Date.now();
  const { status } = await callResolve("www.example.com", "A", {
    env: { DOH_FALLBACK: "https://fallback.example/dns-query", UPSTREAM_TIMEOUT: "250", UPSTREAM_TOTAL_TIMEOUT: "550" },
    fetchImpl: hung,
  });
  const elapsed = Date.now() - start;
  assert.equal(status, 503);
  // Bounded by the 550ms total budget (plus timer slack). Unbounded would be 4x250ms here,
  // and 8.5s under the old fixed-4000ms fallback timeout.
  assert.ok(elapsed >= 400, `budget should still let hops run, took ${elapsed}ms`);
  assert.ok(elapsed < 850, `total budget should cap the request, took ${elapsed}ms`);
  assert.ok(calls >= 3 && calls <= 4, `expected primary+fallback (+forward retry), got ${calls} upstream calls`);
});

test("preferred-IP pool failure is negative-cached: not retried on the next request", async () => {
  _resetMemo();
  let poolCalls = 0;
  const env = {
    BEST_IP_URL: "https://bestip.example.com/api/ips",
    BESTIP: { async fetch() { poolCalls++; return new Response("boom", { status: 500 }); } },
  };
  const opts = { ip4: [], ip6: [], isp: null };
  const origError = console.error;
  console.error = () => {};
  try {
    const first = await getPreferredIps(env, opts);
    assert.deepEqual(first, { v4: [], v6: [] });
    assert.equal(poolCalls, 1);
    const second = await getPreferredIps(env, opts);
    assert.deepEqual(second, { v4: [], v6: [] });
    assert.equal(poolCalls, 1, "pool not retried within the negative-cache window");
  } finally { console.error = origError; }
});

test("/resolve errors never echo the configured upstream value", async () => {
  const { status, text, json } = await callResolve("www.example.com", "A", {
    env: { DOH_UPSTREAM: "not a host!!SECRETTOKEN123" }, fetchImpl: echFake(),
  });
  assert.equal(status, 503);
  assert.ok(!text.includes("SECRETTOKEN123"), "response must not contain the config value");
  assert.ok(!text.includes("not a host"), "response must not contain the raw error");
  assert.equal(json.error, "Upstream DNS server error");
});

test("STEALTH with a reserved ECH_PATH logs the misconfiguration (and stays off)", async () => {
  _resetMemo();
  const logs = [];
  const origError = console.error;
  console.error = (...a) => logs.push(a.join(" "));
  try {
    const res = await handle(new Request("https://doh.example.com/"), { STEALTH: "1", ECH_PATH: "dns-query" }, {});
    assert.equal(res.status, 200, "stealth remains off rather than locking the deployment out");
    assert.ok(logs.some((l) => l.includes("STEALTH ignored")), `expected a STEALTH warning, got: ${logs.join(" | ")}`);
  } finally { console.error = origError; }
});

test("NXDOMAIN and SERVFAIL are never synthesised, even for ECH_FORCE names", async () => {
  const fake = async (_u, init) => {
    const q = parseMessage(new Uint8Array(init.body));
    const rcode = q.questions[0].name.startsWith("servfail.") ? 2 : 3;
    return dnsRes(buildResp(init.body, { rcode }));
  };
  const env = { ECH_FORCE: "example.com", BEST_IPV4: "104.16.0.9" };
  const nxA = await callResolve("nx.example.com", "A", { env, fetchImpl: fake });
  assert.equal(nxA.json.rcode, 3);
  assert.deepEqual(nxA.json.answers, []);
  const nxHttps = await callResolve("nx.example.com", "HTTPS", { env, fetchImpl: fake });
  assert.equal(nxHttps.json.rcode, 3);
  assert.deepEqual(nxHttps.json.answers, [], "no synthesised HTTPS record for a non-existent name");
  const serv = await callResolve("servfail.example.com", "A", { env, fetchImpl: fake });
  assert.equal(serv.json.rcode, 2);
  assert.deepEqual(serv.json.answers, []);
});

test("real non-Cloudflare AAAA is passed through, not filtered away", async () => {
  const NONCF_V6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
  const fake = async (_u, init) => {
    const q = parseMessage(new Uint8Array(init.body));
    const { name, type } = q.questions[0];
    if (name === "www.example.com" && type === 1) return dnsRes(buildResp(init.body, { answers: [aRR(CF_IP)] }));
    if (name === "www.example.com" && type === 28) return dnsRes(buildResp(init.body, { answers: [rr(28, 60, NONCF_V6)] }));
    return dnsRes(buildResp(init.body));
  };
  const { status, json } = await callResolve("www.example.com", "AAAA", { fetchImpl: fake });
  assert.equal(status, 200);
  assert.deepEqual(json.answers.map((a) => [a.type, a.data]), [["AAAA", "2001:db8::1"]]);
  // Passthrough, not a synthesised record: rewritten stays false and the upstream TTL (60) is kept,
  // not replaced by the 300s rewrite TTL.
  assert.equal(json.rewritten, false);
  assert.equal(json.answers[0].ttl, 60);
});
