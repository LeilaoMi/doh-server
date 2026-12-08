// Edge-cache TTL: honour TTL 0, no artificial floor, negative TTL from SOA, TTLs age on cache hits.
import { test } from "node:test";
import assert from "node:assert/strict";
import { cacheTtl, ageTtls, parseMessage } from "../src/doh.js";

const u16 = (n) => [(n >> 8) & 0xff, n & 0xff];
const u32 = (n) => [(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff];
const Q = [7, ..."example", 3, ..."org", 0].map((c) => (typeof c === "string" ? c.charCodeAt(0) : c));
const rr = (type, ttl, rdata) => [0xc0, 0x0c, ...u16(type), 0, 1, ...u32(ttl), ...u16(rdata.length), ...rdata];
const soa = (ttl) => rr(6, ttl, [0, 0, ...u32(1), ...u32(2), ...u32(3), ...u32(4), ...u32(5)]);
const opt = [0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]; // EDNS flags: DO bit set (TTL field 0x00008000)
function msg({ rcode = 0, an = [], ns = [], ar = [] } = {}) {
  return new Uint8Array([0, 0, 0x81, 0x80 | rcode, 0, 1, ...u16(an.length), ...u16(ns.length), ...u16(ar.length),
    ...Q, 0, 1, 0, 1, ...an.flat(), ...ns.flat(), ...ar.flat()]);
}
const A = (ttl) => rr(1, ttl, [1, 2, 3, 4]);

test("TTL 0 is not cached", () => assert.equal(cacheTtl(parseMessage(msg({ an: [A(0)] }))), 0));
test("short TTLs are not stretched to a 10s floor", () => assert.equal(cacheTtl(parseMessage(msg({ an: [A(5), A(120)] }))), 5));
test("long TTLs are capped at 300s", () => assert.equal(cacheTtl(parseMessage(msg({ an: [A(3600)] }))), 300));
test("NXDOMAIN uses the SOA TTL, capped at 60s", () => {
  assert.equal(cacheTtl(parseMessage(msg({ rcode: 3, ns: [soa(15)] }))), 15);
  assert.equal(cacheTtl(parseMessage(msg({ rcode: 3, ns: [soa(900)] }))), 60);
});
test("NXDOMAIN with a TTL 0 record in the answer section is not cached", () => {
  const cname0 = rr(5, 0, [3, ..."www".split("").map((c) => c.charCodeAt(0)), 0xc0, 0x0c]);
  assert.equal(cacheTtl(parseMessage(msg({ rcode: 3, an: [cname0], ns: [soa(60)] }))), 0);
  assert.equal(cacheTtl(parseMessage(msg({ rcode: 3, an: [rr(5, 120, [0])], ns: [soa(60)] }))), 60);
});
test("NODATA without SOA falls back to 30s; SERVFAIL is not cached", () => {
  assert.equal(cacheTtl(parseMessage(msg())), 30);
  assert.equal(cacheTtl(parseMessage(msg({ rcode: 2 }))), 0);
});
test("a cache hit returns TTLs lowered by the time spent in cache, floored at 0, OPT untouched", () => {
  const buf = msg({ an: [A(120), A(10)], ns: [soa(50)], ar: [opt] });
  const aged = parseMessage(ageTtls(buf, 30));
  assert.deepEqual(aged.answers.map((r) => r.ttl), [90, 0]);
  assert.equal(aged.authority[0].ttl, 20);
  assert.equal(aged.additional[0].ttl, 0x8000); // OPT "ttl" holds EDNS flags (DO), left as it was
  assert.deepEqual(parseMessage(buf).answers.map((r) => r.ttl), [120, 10], "original buffer unchanged");
});
