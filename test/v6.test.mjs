// ?v6=1: AAAA queries ask the fallback resolver for the real AAAA (pure-IPv6 tunnels);
// A queries and the no-param path are untouched. Run: node --test test/
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { handle, parseMessage, _resetMemo } from "../src/doh.js";

const GOOGLE_V6 = [0x20, 0x01, 0x48, 0x60, 0x48, 0x29, 0x77, 0x00, 0, 0, 0, 0, 0, 0, 0, 0];
const OVERRIDE_V4 = [142, 251, 118, 98];

/** Primary upstream mimics Gateway override: A = override IP, AAAA = NODATA.
 *  Fallback answers AAAA with the real address. */
function fake(url, query, { fallbackFails = false } = {}) {
  const q = new Uint8Array(query);
  const msg = parseMessage(q);
  const head = Array.from(q.subarray(0, 12));
  head[2] = 0x81; head[3] = 0x80; head[10] = 0; head[11] = 0;
  let end = 12;
  while (q[end] !== 0) end += q[end] + 1;
  end += 5;
  const qt = msg.questions[0].type;
  const isFallback = String(url).includes("dns.google");
  if (isFallback && fallbackFails) throw new Error("fallback down");
  const ans = isFallback && qt === 28
    ? [[0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16, ...GOOGLE_V6]]
    : !isFallback && qt === 1
      ? [[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, ...OVERRIDE_V4]]
      : [];
  head[6] = 0; head[7] = ans.length;
  return new Uint8Array([...head, ...q.subarray(12, end), ...ans.flat()]);
}

async function resolve(name, type, { qs = "", env = {}, fallbackFails = false } = {}) {
  _resetMemo();
  const real = globalThis.fetch;
  globalThis.fetch = async (u, init) => new Response(fake(u, init.body, { fallbackFails }),
    { headers: { "content-type": "application/dns-message" } });
  try {
    const res = await handle(
      new Request(`https://doh.example.com/p/resolve?name=${name}&type=${type}${qs}`),
      { ECH_PATH: "p", CACHE: "off", DOH_UPSTREAM: "https://gw.example/dns-query", DOH_FALLBACK: "dns.google", ...env }, {});
    return (await res.json()).answers;
  } finally {
    globalThis.fetch = real;
  }
}

beforeEach(() => _resetMemo());

test("v6=1 AAAA returns the fallback's real AAAA", async () => {
  const ans = await resolve("www.google.com", "AAAA", { qs: "&v6=1" });
  assert.deepEqual(ans.map((a) => [a.type, a.data]), [["AAAA", "2001:4860:4829:7700::"]]);
});
test("without v6, AAAA stays on the primary path (empty)", async () => {
  assert.deepEqual(await resolve("www.google.com", "AAAA"), []);
});
test("v6=1 leaves A answers untouched", async () => {
  const ans = await resolve("www.google.com", "A", { qs: "&v6=1" });
  assert.deepEqual(ans.map((a) => [a.type, a.data]), [["A", "142.251.118.98"]]);
});
test("no6 wins over v6", async () => {
  assert.deepEqual(await resolve("www.google.com", "AAAA", { qs: "&v6=1&no6=1" }), []);
});
test("no fallback configured -> normal path", async () => {
  assert.deepEqual(await resolve("www.google.com", "AAAA", { qs: "&v6=1", env: { DOH_FALLBACK: "" } }), []);
});
test("fallback failure -> normal path, not an error", async () => {
  assert.deepEqual(await resolve("www.google.com", "AAAA", { qs: "&v6=1", fallbackFails: true }), []);
});
