#!/usr/bin/env python3
# Batch-verify server-side HTTP/3 support for a domain list, on a GitHub runner.
# Reuses the method of scripts/probe-h3.py (aioquic QUIC handshake with cert
# verification + GET / over HTTP/3). Differences vs probe-h3.py:
#   - resolves the A record first and connects by IP (SNI = domain), so the
#     tested path is IPv4, matching how the DoH override IPs are used;
#     tries up to 2 A records per domain;
#   - higher concurrency (40), one retry pass at low concurrency (10) for
#     anything not clearly OK, to cut self-inflicted rate-limit false negatives;
#   - verdicts distinguish "speaks h3" from "no h3" from "unknown":
#       H3-OK       HTTP response over H3 (any status, incl. 403/429 bot walls:
#                   a bot wall still proves the server speaks HTTP/3), or QUIC
#                   handshake with h3 ALPN completed but no headers in time
#       H3-CERT     QUIC spoken but certificate/SNI verification failed
#                   (e.g. cert only covers www.<domain>) -- manual look
#       H3-NO       handshake refused / version negotiation / no ALPN overlap
#       H3-UNKNOWN  timeout or other error after retry -- NOT proof of no h3
#       DNS-FAIL    no A record resolved on the runner
# Needs: pip install aioquic
# Usage: python3 verify-h3-481.py [domains.txt] [outdir]
#   defaults: domains-481.txt and ./h3-verify-out
import asyncio
import os
import socket
import ssl
import sys
import time

from aioquic.asyncio import connect
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.quic.configuration import QuicConfiguration

CONCURRENCY = 40
RETRY_CONCURRENCY = 10
ATTEMPT_TIMEOUT = 8  # seconds per attempt (handshake + headers)
MAX_IPS = 2


class P(QuicConnectionProtocol):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self.h3 = H3Connection(self._quic)
        self.f = None

    def quic_event_received(self, e):
        for ev in self.h3.handle_event(e):
            if isinstance(ev, HeadersReceived) and self.f and not self.f.done():
                self.f.set_result(dict(ev.headers).get(b":status", b"?").decode())


def resolve_a(host):
    infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_DGRAM)
    ips = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    return ips[:MAX_IPS]


async def attempt(host, ip):
    """Return (verdict, detail). Raises nothing."""
    cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, server_name=host)
    try:
        async with connect(ip, 443, configuration=cfg, create_protocol=P,
                           wait_connected=True) as p:
            # Handshake done => QUIC + h3 ALPN negotiated + cert verified.
            p.f = asyncio.get_event_loop().create_future()
            sid = p._quic.get_next_available_stream_id()
            p.h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"),
                                    (b":authority", host.encode()), (b":path", b"/"),
                                    (b"user-agent", b"Mozilla/5.0 Chrome/131")],
                              end_stream=True)
            p.transmit()
            try:
                status = await asyncio.wait_for(p.f, ATTEMPT_TIMEOUT)
                return "H3-OK", f"HTTP {status} via {ip}"
            except asyncio.TimeoutError:
                return "H3-OK", f"handshake ok, no headers in {ATTEMPT_TIMEOUT}s via {ip}"
    except (ssl.SSLCertVerificationError, ssl.CertificateError) as e:
        return "H3-CERT", f"{type(e).__name__}: {e} via {ip}"
    except ConnectionRefusedError as e:
        return "H3-NO", f"ConnectionRefusedError via {ip}"
    except asyncio.TimeoutError:
        return "H3-UNKNOWN", f"handshake timeout via {ip}"
    except Exception as e:
        msg = f"{type(e).__name__}: {e}"
        low = msg.lower()
        if "certificate" in low or "cert_verify" in low or "hostname" in low:
            return "H3-CERT", f"{msg} via {ip}"
        if ("version" in low or "alpn" in low or "no_application_protocol" in low
                or "refused" in low):
            return "H3-NO", f"{msg} via {ip}"
        return "H3-UNKNOWN", f"{msg} via {ip}"


async def check(host):
    """One domain: resolve, try IPs in order, stop at first definitive verdict."""
    t0 = time.monotonic()
    try:
        ips = await asyncio.get_event_loop().run_in_executor(None, resolve_a, host)
    except Exception as e:
        return host, "DNS-FAIL", f"{type(e).__name__}: {e}", time.monotonic() - t0
    if not ips:
        return host, "DNS-FAIL", "no A record", time.monotonic() - t0
    best = None
    for ip in ips:
        try:
            verdict, detail = await asyncio.wait_for(attempt(host, ip),
                                                     ATTEMPT_TIMEOUT + 4)
        except asyncio.TimeoutError:
            verdict, detail = "H3-UNKNOWN", f"attempt timeout via {ip}"
        if verdict in ("H3-OK", "H3-CERT"):
            return host, verdict, detail, time.monotonic() - t0
        # H3-NO on one IP might be a single bad node; remember and try next IP.
        if best is None or (best[0] == "H3-UNKNOWN" and verdict == "H3-NO"):
            best = (verdict, detail)
    return host, best[0], best[1], time.monotonic() - t0


async def run_pass(domains, concurrency):
    sem = asyncio.Semaphore(concurrency)

    async def guarded(d):
        async with sem:
            return await check(d)

    return await asyncio.gather(*[guarded(d) for d in domains])


async def main():
    list_path = sys.argv[1] if len(sys.argv) > 1 else "domains-481.txt"
    outdir = sys.argv[2] if len(sys.argv) > 2 else "h3-verify-out"
    domains = [l.strip() for l in open(list_path) if l.strip()]
    print(f"domains: {len(domains)}")
    t0 = time.monotonic()

    results = {r[0]: r for r in await run_pass(domains, CONCURRENCY)}
    retry = [d for d in domains if results[d][1] in ("H3-UNKNOWN", "H3-NO", "DNS-FAIL")]
    print(f"pass1 done in {time.monotonic()-t0:.0f}s; retrying {len(retry)} "
          f"at concurrency {RETRY_CONCURRENCY}")
    if retry:
        await asyncio.sleep(5)
        for r in await run_pass(retry, RETRY_CONCURRENCY):
            old = results[r[0]]
            # Keep the better verdict: OK/CERT beats NO beats UNKNOWN/DNS-FAIL.
            rank = {"H3-OK": 0, "H3-CERT": 1, "H3-NO": 2, "H3-UNKNOWN": 3, "DNS-FAIL": 4}
            if rank[r[1]] < rank[old[1]]:
                results[r[0]] = r

    os.makedirs(outdir, exist_ok=True)
    counts = {}
    with open(os.path.join(outdir, "results.tsv"), "w") as f:
        f.write("domain\tverdict\tdetail\tseconds\n")
        for d in domains:
            _, verdict, detail, secs = results[d]
            counts[verdict] = counts.get(verdict, 0) + 1
            f.write(f"{d}\t{verdict}\t{detail}\t{secs:.1f}\n")
    for name, verdicts in [("h3-ok.txt", ("H3-OK",)),
                           ("h3-no.txt", ("H3-NO",)),
                           ("h3-unknown.txt", ("H3-UNKNOWN", "H3-CERT", "DNS-FAIL"))]:
        with open(os.path.join(outdir, name), "w") as f:
            for d in domains:
                if results[d][1] in verdicts:
                    f.write(d + "\n")
    print(f"total {time.monotonic()-t0:.0f}s; counts: {counts}")
    print(f"wrote {outdir}/results.tsv, h3-ok.txt, h3-no.txt, h3-unknown.txt")


if __name__ == "__main__":
    asyncio.run(main())
