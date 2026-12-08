#!/usr/bin/env python3
# h3 check: QUIC handshake (certificate verified) + GET / over HTTP/3, optionally to a given IP.
# Run on a GitHub runner (sandboxes behind an HTTP proxy cannot send UDP). Needs: pip install aioquic
# Input file: one "host [ip]" per line. Output: "H3 <status|ERR ...> host [ip]".
# Usage: python3 scripts/probe-h3.py list.txt
import asyncio
import sys
from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration
from aioquic.h3.connection import H3_ALPN,H3Connection
from aioquic.h3.events import HeadersReceived
from aioquic.asyncio.protocol import QuicConnectionProtocol
class P(QuicConnectionProtocol):
    def __init__(s,*a,**k):
        super().__init__(*a,**k); s.h3=H3Connection(s._quic); s.f=None
    def quic_event_received(s,e):
        for ev in s.h3.handle_event(e):
            if isinstance(ev,HeadersReceived) and s.f and not s.f.done():
                s.f.set_result(dict(ev.headers).get(b":status",b"?").decode())
async def one(host,ip=None):
    cfg=QuicConfiguration(is_client=True,alpn_protocols=H3_ALPN,server_name=host)
    try:
        async with connect(ip or host,443,configuration=cfg,create_protocol=P,wait_connected=True) as p:
            p.f=asyncio.get_event_loop().create_future()
            sid=p._quic.get_next_available_stream_id()
            p.h3.send_headers(sid,[(b":method",b"GET"),(b":scheme",b"https"),(b":authority",host.encode()),(b":path",b"/"),(b"user-agent",b"Mozilla/5.0 Chrome/131")],end_stream=True)
            p.transmit()
            return await asyncio.wait_for(p.f,6)
    except Exception as e: return "ERR "+type(e).__name__
async def main():
    items=[l.split() for l in open(sys.argv[1]) if l.strip()]
    sem=asyncio.Semaphore(12)
    async def run(it):
        async with sem:
            r=await asyncio.wait_for(one(*it),10)
            return it,r
    async def safe(it):
        try: return await run(it)
        except Exception: return it,"ERR timeout"
    for it,r in await asyncio.gather(*[safe(i) for i in items]): print("H3",r," ".join(it))
asyncio.run(main())
