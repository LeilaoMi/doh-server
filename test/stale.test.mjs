// Bounded stale reuse (swarm-doh-fix-20261220 continuation 2, Cue condition):
// a successfully fetched pool / ECHConfig may keep serving after its fresh TTL expires
// while refreshes fail, but only for STALE_MAX_AGE_MS (default 60 min) from the successful
// fetch; refresh failures back off 60s -> 120s -> 240s -> 300s. The cap is checked on
// negative-cache hits too, so a value that entered backoff just inside the cap is dropped
// the moment it crosses the cap. Past the cap the stale value is cleared: pool degrades
// to upstream IPs, ECH to an ech-less record. Fake clock
// (stubbed Date.now) drives every age/window; all upstreams are local fakes.
import { test } from "node:test";
import assert from "node:assert/strict";
import { handle, parseMessage, _resetMemo, getPreferredIps } from "../src/doh.js";

const MIN = 60_000;

function fakeClock(start = 1_700_000_000_000) {
  let now = start;
  const real = Date.now;
  Date.now = () => now;
  return { advance(ms) { now += ms; }, restore() { Date.now = real; } };
}

function quiet() {
  const real = console.error;
  console.error = () => {};
  return () => { console.error = real; };
}

const OPTS = { ip4: [], ip6: [], isp: null };
const NEED4 = { v4: true, v6: false };

function poolEnv(state) {
  return {
    BEST_IP_URL: "https://bestip.example.com/api/ips",
    BESTIP: {
      async fetch() {
        state.calls++;
        if (state.down) return new Response("boom", { status: 500 });
        return Response.json({ ips: [{ ip: "104.16.0.1", family: "v4", carrier: "CU", ech: true, tested: true }] });
      },
    },
  };
}

test("pool: stale pool within the 60-min cap keeps serving while refreshes fail", async () => {
  _resetMemo();
  const clock = fakeClock();
  const unquiet = quiet();
  const state = { calls: 0, down: false };
  const env = poolEnv(state);
  try {
    assert.deepEqual((await getPreferredIps(env, OPTS, NEED4)).v4, ["104.16.0.1"]);
    assert.equal(state.calls, 1);
    state.down = true;
    clock.advance(11 * MIN); // fresh TTL (10 min) expired; age 11 min < 60 min cap
    assert.deepEqual((await getPreferredIps(env, OPTS, NEED4)).v4, ["104.16.0.1"], "stale pool serves after a failed refresh");
    assert.equal(state.calls, 2, "refresh was attempted");
    assert.deepEqual((await getPreferredIps(env, OPTS, NEED4)).v4, ["104.16.0.1"]);
    assert.equal(state.calls, 2, "no retry inside the first 60s backoff window");
    clock.advance(61_000);
    assert.deepEqual((await getPreferredIps(env, OPTS, NEED4)).v4, ["104.16.0.1"], "still stale-serving after the backoff window");
    assert.equal(state.calls, 3, "retry attempted once the backoff window passed");
  } finally { clock.restore(); unquiet(); _resetMemo(); }
});

test("pool: stale pool past the 60-min cap is dropped (degrades to no preferred IPs)", async () => {
  _resetMemo();
  const clock = fakeClock();
  const unquiet = quiet();
  const state = { calls: 0, down: false };
  const env = poolEnv(state);
  try {
    assert.deepEqual((await getPreferredIps(env, OPTS, NEED4)).v4, ["104.16.0.1"]);
    state.down = true;
    clock.advance(61 * MIN); // age 61 min > 60 min cap
    assert.deepEqual((await getPreferredIps(env, OPTS, NEED4)).v4, [], "expired stale pool must not be served; caller falls back to upstream IPs");
    assert.equal(state.calls, 2);
    assert.deepEqual((await getPreferredIps(env, OPTS, NEED4)).v4, []);
    assert.equal(state.calls, 2, "failure is negative-cached after the drop");
  } finally { clock.restore(); unquiet(); _resetMemo(); }
});

test("pool: refresh-failure backoff grows 60s -> 120s -> 240s -> 300s", async () => {
  _resetMemo();
  const clock = fakeClock();
  const unquiet = quiet();
  const state = { calls: 0, down: false };
  const env = poolEnv(state);
  const call = async () => (await getPreferredIps(env, OPTS, NEED4)).v4;
  try {
    assert.deepEqual(await call(), ["104.16.0.1"]);
    state.down = true;
    clock.advance(11 * MIN);
    assert.deepEqual(await call(), ["104.16.0.1"]); // fail 1: backoff 60s
    assert.equal(state.calls, 2);
    clock.advance(59_000);
    await call();
    assert.equal(state.calls, 2, "no retry before 60s");
    clock.advance(2_000);
    assert.deepEqual(await call(), ["104.16.0.1"]); // fail 2: backoff 120s
    assert.equal(state.calls, 3);
    clock.advance(119_000);
    await call();
    assert.equal(state.calls, 3, "no retry before 120s");
    clock.advance(2_000);
    assert.deepEqual(await call(), ["104.16.0.1"]); // fail 3: backoff 240s
    assert.equal(state.calls, 4);
    clock.advance(239_000);
    await call();
    assert.equal(state.calls, 4, "no retry before 240s");
    clock.advance(2_000);
    assert.deepEqual(await call(), ["104.16.0.1"]); // fail 4: backoff capped at 300s
    assert.equal(state.calls, 5);
    clock.advance(299_000);
    await call();
    assert.equal(state.calls, 5, "no retry before the 300s cap");
    clock.advance(2_000);
    assert.deepEqual(await call(), ["104.16.0.1"], "stale still served after capped backoff retry");
    assert.equal(state.calls, 6, "retry happens after the 300s cap, not after a doubled 480s");
  } finally { clock.restore(); unquiet(); _resetMemo(); }
});

// --- ECHConfig stale reuse via the /resolve HTTPS path (fake upstream) ---
const u16 = (n) => [(n >> 8) & 0xff, n & 0xff];
const u32 = (n) => [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
const rr = (type, ttl, rdata) => [0xc0, 0x0c, ...u16(type), 0, 1, ...u32(ttl), ...u16(rdata.length), ...rdata];
const aRR = (ip, ttl = 60) => rr(1, ttl, ip);
const CF_IP = [104, 21, 1, 1];
const ECH_BYTES = [1, 2, 3, 4];
function svcRdata(priority, target, paramsList) {
  return [...u16(priority), ...target, ...paramsList.flatMap(([k, v]) => [...u16(k), ...u16(v.length), ...v])];
}
function buildResp(query, { answers = [] } = {}) {
  const q = new Uint8Array(query);
  const head = Array.from(q.subarray(0, 12));
  head[2] = 0x81; head[3] = 0x80;
  head[6] = 0; head[7] = answers.length; head[8] = 0; head[9] = 0; head[10] = 0; head[11] = 0;
  let end = 12;
  while (q[end] !== 0) end += q[end] + 1;
  end += 5;
  return new Uint8Array([...head, ...q.subarray(12, end), ...answers.flat()]);
}
const dnsRes = (buf) => new Response(buf, { headers: { "content-type": "application/dns-message" } });

function echFake(state) {
  return async (_url, init) => {
    const q = parseMessage(new Uint8Array(init.body));
    const { name, type } = q.questions[0];
    if (name === "cloudflare-ech.com") {
      state.echCalls++;
      if (state.down) throw new Error("ech source down");
      return dnsRes(buildResp(init.body, { answers: [rr(65, 60, svcRdata(1, [0], [[5, ECH_BYTES]]))] }));
    }
    if (name === "www.example.com" && type === 1) return dnsRes(buildResp(init.body, { answers: [aRR(CF_IP)] }));
    return dnsRes(buildResp(init.body)); // www HTTPS: NODATA, so no fresh upstream ech in the base record
  };
}

async function withFetch(impl, fn) {
  const real = globalThis.fetch;
  globalThis.fetch = impl;
  try { return await fn(); } finally { globalThis.fetch = real; }
}

const ECH_ENV = { ECH_PATH: "p", CACHE: "off", DOH_UPSTREAM: "https://primary.example/dns-query", BEST_IPV4: "104.16.0.9" };
async function resolveHttps() {
  const res = await handle(new Request("https://doh.example.com/p/resolve?name=www.example.com&type=HTTPS"), ECH_ENV, {});
  return { status: res.status, json: JSON.parse(await res.text()) };
}

test("ECH: stale ECHConfig within the 60-min cap keeps being injected while the source is down", async () => {
  _resetMemo();
  const clock = fakeClock();
  const state = { echCalls: 0, down: false };
  try {
    await withFetch(echFake(state), async () => {
      const first = await resolveHttps();
      assert.equal(first.status, 200);
      assert.equal(first.json.info.ech, true);
      assert.equal(first.json.answers[0].data.ech, Buffer.from(ECH_BYTES).toString("base64"));
      const callsAfterFirst = state.echCalls;
      state.down = true;
      clock.advance(31 * MIN); // fresh TTL (30 min) expired; age 31 min < 60 min cap
      const second = await resolveHttps();
      assert.equal(second.json.info.ech, true, "stale ECHConfig still injected");
      assert.equal(second.json.answers[0].data.ech, Buffer.from(ECH_BYTES).toString("base64"));
      assert.ok(state.echCalls > callsAfterFirst, "refresh was attempted");
      const callsAfterSecond = state.echCalls;
      const third = await resolveHttps();
      assert.equal(third.json.info.ech, true);
      assert.equal(state.echCalls, callsAfterSecond, "no retry inside the negative-cache window");
    });
  } finally { clock.restore(); _resetMemo(); }
});

test("ECH: stale ECHConfig past the 60-min cap is dropped (ech-less record, resolution continues)", async () => {
  _resetMemo();
  const clock = fakeClock();
  const state = { echCalls: 0, down: false };
  try {
    await withFetch(echFake(state), async () => {
      const first = await resolveHttps();
      assert.equal(first.json.info.ech, true);
      state.down = true;
      clock.advance(61 * MIN); // age 61 min > 60 min cap
      const second = await resolveHttps();
      assert.equal(second.status, 200, "degraded, not broken");
      assert.equal(second.json.answers.length, 1);
      assert.equal(second.json.info.ech, false, "expired stale ECHConfig must not be injected");
      assert.equal(second.json.answers[0].data.ech, undefined);
    });
  } finally { clock.restore(); _resetMemo(); }
});

test("pool: negative-cache hit past the cap clears the stale pool instead of serving it", async () => {
  _resetMemo();
  const clock = fakeClock();
  const unquiet = quiet();
  const state = { calls: 0, down: false };
  const env = poolEnv(state);
  try {
    assert.deepEqual((await getPreferredIps(env, OPTS, NEED4)).v4, ["104.16.0.1"]);
    assert.equal(state.calls, 1);
    state.down = true;
    clock.advance(59 * MIN + 59_000); // age 59:59, inside the cap; fresh TTL long expired
    assert.deepEqual((await getPreferredIps(env, OPTS, NEED4)).v4, ["104.16.0.1"], "failure just inside the cap: stale pool still serves and enters the 60s backoff");
    assert.equal(state.calls, 2, "refresh was attempted at 59:59");
    clock.advance(2_000); // age 60:01, still inside the backoff window (until 60:59)
    assert.deepEqual((await getPreferredIps(env, OPTS, NEED4)).v4, [], "negative-cache hit past the cap must clear the stale pool, not serve it");
    assert.equal(state.calls, 2, "no retry inside the backoff window");
    assert.deepEqual((await getPreferredIps(env, OPTS, NEED4)).v4, [], "cleared stale pool stays cleared within the backoff window");
    assert.equal(state.calls, 2);
    clock.advance(61_000); // past the backoff expiry; next call retries against the still-down pool
    assert.deepEqual((await getPreferredIps(env, OPTS, NEED4)).v4, [], "retry after backoff does not resurrect the cleared stale pool");
    assert.equal(state.calls, 3, "refresh retried once the backoff window passed");
  } finally { clock.restore(); unquiet(); _resetMemo(); }
});

test("ECH: negative-cache hit past the cap clears the stale ECHConfig instead of injecting it", async () => {
  _resetMemo();
  const clock = fakeClock();
  const state = { echCalls: 0, down: false };
  try {
    await withFetch(echFake(state), async () => {
      const first = await resolveHttps();
      assert.equal(first.json.info.ech, true);
      const callsAfterFirst = state.echCalls;
      state.down = true;
      clock.advance(59 * MIN + 59_000); // age 59:59, inside the cap; fresh TTL long expired
      const second = await resolveHttps();
      assert.equal(second.status, 200);
      assert.equal(second.json.info.ech, true, "failure just inside the cap: stale ECHConfig still injected, entering the 60s backoff");
      assert.equal(second.json.answers[0].data.ech, Buffer.from(ECH_BYTES).toString("base64"));
      assert.equal(state.echCalls, callsAfterFirst + 1, "refresh was attempted at 59:59");
      clock.advance(2_000); // age 60:01, still inside the backoff window (until 60:59)
      const callsBeforeThird = state.echCalls;
      const third = await resolveHttps();
      assert.equal(third.status, 200, "degraded, not broken");
      assert.equal(third.json.answers.length, 1);
      assert.equal(third.json.info.ech, false, "negative-cache hit past the cap must clear the stale ECHConfig, not inject it");
      assert.equal(third.json.answers[0].data.ech, undefined);
      assert.equal(state.echCalls, callsBeforeThird, "no retry inside the backoff window");
      const fourth = await resolveHttps();
      assert.equal(fourth.json.info.ech, false, "cleared stale ECHConfig stays cleared within the backoff window");
      assert.equal(state.echCalls, callsBeforeThird);
      clock.advance(61_000); // past the backoff expiry; next call retries against the still-down source
      const fifth = await resolveHttps();
      assert.equal(fifth.json.info.ech, false, "retry after backoff does not resurrect the cleared stale ECHConfig");
      assert.equal(state.echCalls, callsBeforeThird + 1, "refresh retried once the backoff window passed");
    });
  } finally { clock.restore(); _resetMemo(); }
});
