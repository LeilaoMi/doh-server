// Upstream timeout, invalid upstream config, fallback upstream, ECH negative cache.
// Run: node --test test/
import { test } from "node:test";
import assert from "node:assert/strict";
import { handle, buildQuery, parseMessage, _resetMemo } from "../src/doh.js";

const CF_IP = [104, 21, 1, 1];

/** Minimal upstream DoH answer: echoes the question, adds one A record for A queries. */
function fakeUpstream(query) {
  const q = new Uint8Array(query);
  const msg = parseMessage(q);
  const isA = msg.questions[0]?.type === 1;
  const head = Array.from(q.subarray(0, 12));
  head[2] = 0x81; head[3] = 0x80;
  head[6] = 0; head[7] = isA ? 1 : 0;
  head[10] = 0; head[11] = 0;
  let end = 12;
  while (q[end] !== 0) end += q[end] + 1;
  end += 5;
  const out = [...head, ...q.subarray(12, end)];
  if (isA) out.push(0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, ...CF_IP);
  return new Uint8Array(out);
}

const dnsResponse = (query) => new Response(fakeUpstream(query), { headers: { "content-type": "application/dns-message" } });

/** POST a DNS query to /dns-query with a mocked fetch; returns the Response. */
async function postDns(env, fetchImpl) {
  _resetMemo();
  const realFetch = globalThis.fetch;
  globalThis.fetch = fetchImpl;
  try {
    const query = buildQuery("www.example.com", 1, 0x1234);
    return await handle(new Request("https://doh.example.com/dns-query", {
      method: "POST", body: query, headers: { "content-type": "application/dns-message" },
    }), env, {});
  } finally {
    globalThis.fetch = realFetch;
  }
}

test("a hung upstream times out instead of hanging (UPSTREAM_TIMEOUT)", async () => {
  const start = Date.now();
  const res = await postDns({ CACHE: "off", UPSTREAM_TIMEOUT: "250" }, () => new Promise(() => {}));
  assert.equal(res.status, 503);
  assert.ok(Date.now() - start < 2000, `took ${Date.now() - start}ms`);
});

test("invalid DOH_UPSTREAM is a 503, not a 400", async () => {
  for (const bad of ["not a host!!", "https://[::1"]) {
    const res = await postDns({ CACHE: "off", DOH_UPSTREAM: bad }, async (_u, init) => dnsResponse(init.body));
    assert.equal(res.status, 503, bad);
  }
});

test("a valid DOH_UPSTREAM still forwards normally", async () => {
  const res = await postDns({ CACHE: "off", DOH_UPSTREAM: "https://dns.google/dns-query" }, async (_u, init) => dnsResponse(init.body));
  assert.equal(res.status, 200);
  const msg = parseMessage(new Uint8Array(await res.arrayBuffer()));
  assert.equal(msg.answers[0].type, 1);
});

test("primary HTTP 500 falls back to DOH_FALLBACK once", async () => {
  const seen = [];
  const res = await postDns(
    { CACHE: "off", DOH_UPSTREAM: "https://primary.example/dns-query", DOH_FALLBACK: "https://fallback.example/dns-query" },
    async (url, init) => {
      seen.push(String(url));
      if (String(url).includes("primary")) return new Response("boom", { status: 500 });
      return dnsResponse(init.body);
    },
  );
  assert.equal(res.status, 200);
  assert.deepEqual(seen, ["https://primary.example/dns-query", "https://fallback.example/dns-query"]);
});

test("an invalid primary is a 503 even when a fallback is configured (config errors are not masked)", async () => {
  const seen = [];
  const res = await postDns(
    { CACHE: "off", DOH_UPSTREAM: "not a host!!", DOH_FALLBACK: "https://fallback.example/dns-query" },
    async (url, init) => { seen.push(String(url)); return dnsResponse(init.body); },
  );
  assert.equal(res.status, 503);
  assert.deepEqual(seen, [], "fallback must not be tried for a config error");
});

test("without a fallback, a primary HTTP 500 is a 503", async () => {
  const res = await postDns({ CACHE: "off", DOH_UPSTREAM: "https://primary.example/dns-query" }, async () => new Response("boom", { status: 500 }));
  assert.equal(res.status, 503);
});

test("an invalid DOH_FALLBACK is ignored (primary failure still 503, no crash)", async () => {
  const res = await postDns({ CACHE: "off", DOH_FALLBACK: "not a host!!" }, async () => new Response("boom", { status: 500 }));
  assert.equal(res.status, 503);
});

test("a failed ECH config lookup is not retried within 60s (negative cache)", async () => {
  _resetMemo();
  const realFetch = globalThis.fetch;
  let calls = 0;
  let echCalls = 0;
  globalThis.fetch = async (_url, init) => {
    calls++;
    const q = parseMessage(new Uint8Array(init.body));
    if (q.questions[0]?.name === "cloudflare-ech.com") { echCalls++; throw new Error("ech source down"); }
    return dnsResponse(init.body);
  };
  try {
    const env = { ECH_PATH: "p", CACHE: "off", BEST_IPV4: "104.16.0.9" };
    const resolveHttps = async () => {
      calls = 0;
      echCalls = 0;
      const res = await handle(new Request("https://doh.example.com/p/resolve?name=www.example.com&type=HTTPS"), env, {});
      assert.equal(res.status, 200);
      return echCalls;
    };
    // Each resolve also does an upstream HTTPS lookup (to preserve the real record's params);
    // the negative-cache assertion is on ECH-source calls specifically.
    assert.equal(await resolveHttps(), 1, "first resolve: ECH config fetch attempted once");
    assert.equal(await resolveHttps(), 0, "second resolve: ECH fetch skipped by negative cache");
  } finally {
    globalThis.fetch = realFetch;
  }
});
