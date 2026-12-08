// site-mirror: read-only reverse proxy for sites that DNS tricks can't reach.
// Map is built from env.MIRROR_ZONE so no personal domain is hard-coded.
const MAP = {
  zw: "zh.wikipedia.org",
  ew: "en.wikipedia.org",
  zmw: "zh.m.wikipedia.org",
  emw: "en.m.wikipedia.org",
  wu: "upload.wikimedia.org",
  wm: "meta.wikimedia.org",
  wc: "commons.wikimedia.org",
  sp: "www.startpage.com",
  // BBC: www.bbc.com itself is reachable over h3, but its images/static live on Akamai (no ECH, no h3)
  bw: "www.bbc.com",
  bk: "www.bbc.co.uk",
  bi: "ichef.bbci.co.uk",
  bs: "static.files.bbci.co.uk",
  bn: "nav.files.bbci.co.uk",
  bm: "m.files.bbci.co.uk",
  bt: "static.bbci.co.uk",
  bg: "gn-web-assets.api.bbc.com",
  // DuckDuckGo (Azure, no ECH/h3)
  dd: "duckduckgo.com",
  ddh: "html.duckduckgo.com",
  ddl: "lite.duckduckgo.com",
  ddx: "links.duckduckgo.com",
  ddi: "external-content.duckduckgo.com",
  ddm: "improving.duckduckgo.com",
};
const TEXT = /text\/|javascript|json|xml|css/;

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const zone = env.MIRROR_ZONE;
    if (req.method !== "GET" && req.method !== "HEAD")
      return new Response("method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
    const sub = url.hostname.endsWith("." + zone) ? url.hostname.slice(0, -(zone.length + 1)) : "";
    const upstream = MAP[sub];
    if (!upstream) return new Response("not found", { status: 404 });

    const fwd = {}; // upstream host -> mirror host
    for (const [k, v] of Object.entries(MAP)) fwd[v] = `${k}.${zone}`;

    const target = new URL(url.pathname + url.search, "https://" + upstream);
    const h = new Headers(req.headers);
    h.set("Host", upstream);
    for (const k of ["cf-connecting-ip", "x-forwarded-for", "x-real-ip"]) h.delete(k);
    const ref = h.get("referer");
    if (ref) h.set("referer", unmap(ref, fwd));
    const init = { method: req.method, headers: h, redirect: "manual" };

    const resp = await fetch(target, init);
    const out = new Headers(resp.headers);
    for (const k of ["content-security-policy", "content-security-policy-report-only", "strict-transport-security", "report-to", "nel"]) out.delete(k);
    // keep cookies (challenge/session) but scope them to the mirror host
    const cookies = resp.headers.getSetCookie ? resp.headers.getSetCookie() : [];
    out.delete("set-cookie");
    for (const c of cookies) out.append("set-cookie", c.replace(/;\s*domain=[^;]*/gi, ""));
    const loc = out.get("location");
    if (loc) out.set("location", remap(new URL(loc, target).toString(), fwd));
    out.set("x-robots-tag", "noindex, nofollow");

    const ct = out.get("content-type") || "";
    if (!TEXT.test(ct) || req.method === "HEAD") return new Response(resp.body, { status: resp.status, headers: out });
    out.delete("content-length");
    out.delete("content-encoding");
    const body = remap(await resp.text(), fwd);
    return new Response(body, { status: resp.status, headers: out });
  },
};

function remap(s, fwd) {
  for (const [up, mine] of Object.entries(fwd)) s = s.split("//" + up).join("//" + mine);
  return s;
}
function unmap(s, fwd) {
  for (const [up, mine] of Object.entries(fwd)) s = s.split("//" + mine).join("//" + up);
  return s;
}
