#!/usr/bin/env python3
"""A small XNAP v2 agent to try the filter with, and to start your own from.

    python3 agent.py unix:/run/xngin/agent.sock
    python3 agent.py 127.0.0.1:9100

Change on_request() and on_response(); the rest is the protocol. It needs
nothing but Python 3.9, and is meant for reading, not for heavy traffic: use the
Go or Rust SDK of nginx-xngin for that (https://github.com/ne4u/nginx-xngin).
"""
import asyncio
import ipaddress
import os
import struct
import sys


# ---- the decisions

def on_request(req, body):
    """req: method, scheme, host, uri, headers (a list of pairs), src-ip, ja4, ...
    body: bytes; empty unless the filter has "request-body hold" """
    if req["uri"].startswith("/blocked"):
        return {"action": "deny", "status": 403, "body": "Blocked by the agent.\n",
                "content-type": "text/plain", "reason": "path"}
    if req["uri"].startswith("/old"):
        return {"action": "redirect", "status": 301, "location": "/new"}
    if b"<script" in body.lower():
        return {"action": "deny", "status": 403, "reason": "script in body"}
    return {"action": "allow",
            "hdr-set": {"X-Agent": "seen"},             # for the server
            "res-hdr-set": {"X-Checked": "yes"},        # for the client
            "vars": {"rule": "default"}}                # txn.xngin.rule in HAProxy


def on_response(res, body):
    """only with "response hold" or "response tap"; status, headers, uri, ..."""
    if b"SECRET" in body:
        return {"action": "deny", "status": 502, "body": "Withheld.\n",
                "content-type": "text/plain", "reason": "leak"}
    return {"action": "allow"}


# ---- values: a type byte, then the value

def varint(n):
    out = bytearray()
    while n >= 0x80:
        out.append(n & 0x7F | 0x80)
        n >>= 7
    return bytes(out + bytes([n]))


def encode(fields):
    out = b""
    for name, v in fields.items():
        if isinstance(v, bool):
            v = b"\x01" if v else b"\x02"
        elif isinstance(v, int):
            v = b"\x04" + varint(v << 1 if v >= 0 else (-v << 1) - 1)
        elif isinstance(v, dict):
            v = encode(v)
            v = b"\x0b" + varint(len(v)) + v
        elif isinstance(v, (list, tuple)):              # of strings: "hdr-unset"
            v = b"\x0c" + varint(len(v)) + b"".join(varint(len(x.encode())) + x.encode() for x in v)
        else:
            v = v.encode() if isinstance(v, str) else v
            v = b"\x0a" + varint(len(v)) + v
        out += varint(len(name)) + name.encode() + v
    return out


class Reader:
    def __init__(self, data):
        self.data, self.pos = data, 0

    def take(self, n):
        if self.pos + n > len(self.data):
            raise ValueError("frame cut short")
        self.pos += n
        return self.data[self.pos - n:self.pos]

    def varint(self):
        n = shift = 0
        while True:
            b = self.take(1)[0]
            n |= (b & 0x7F) << shift
            if b < 0x80:
                return n
            shift += 7

    def text(self):
        return self.take(self.varint()).decode("utf-8", "replace")

    def value(self):
        t = self.take(1)[0]
        if t <= 2:
            return (None, True, False)[t]
        if t in (3, 4):
            n = self.varint()
            return n >> 1 ^ -(n & 1)
        if t in (5, 6):
            return self.varint()
        if t in (7, 8):
            return ipaddress.ip_address(self.take(4 if t == 7 else 16))
        if t == 9:
            return self.text()
        if t == 11:
            return Reader(self.take(self.varint())).pairs()
        if t == 12:
            return [self.text() for _ in range(self.varint())]
        return self.take(self.varint())

    def pairs(self):
        """a list, because names may repeat, as headers do"""
        out = []
        while self.pos < len(self.data):
            name = self.text()
            out.append((name, self.value()))
        return out


# ---- frames: length, type, flags, stream id, frame id, payload

ENGINE_HELLO, AGENT_HELLO, NOTIFY, VERDICT, BODY, ABORT, PING, PONG = 1, 2, 4, 5, 6, 7, 8, 9
FIN, HAS_BODY, LAST = 1, 1 << 8, 1 << 8
MAX_FRAME = 16384


def frame(kind, flags, stream, payload):
    f = bytes([kind]) + struct.pack(">I", flags) + varint(stream) + varint(0) + payload
    return varint(len(f)) + f


async def read_frame(r):
    n = shift = 0
    while True:
        b = (await r.readexactly(1))[0]
        n |= (b & 0x7F) << shift
        if b < 0x80:
            break
        shift += 7
        if shift > 28:
            raise ValueError("bad length")
    if n > MAX_FRAME:
        raise ValueError("frame too large")
    f = Reader(await r.readexactly(n))
    kind, flags = f.take(1)[0], struct.unpack(">I", f.take(4))[0]
    stream = f.varint()
    f.varint()
    return kind, flags, stream, f


async def serve(r, w):
    waiting = {}                                        # stream: (message, fields, body)

    def decide(stream):
        message, fields, body = waiting.pop(stream)
        handler = on_response if message == "http-response" else on_request
        w.write(frame(VERDICT, FIN, stream, encode(handler(fields, bytes(body)))))

    try:
        while True:
            kind, flags, stream, f = await read_frame(r)
            if kind == ENGINE_HELLO:
                w.write(frame(AGENT_HELLO, 0, 0, HELLO))
            elif kind == PING:
                w.write(frame(PONG, 0, 0, f.data[f.pos:]))
            elif kind == NOTIFY:
                message = f.text()
                waiting[stream] = message, dict(f.pairs()), bytearray()
                if not flags & HAS_BODY:
                    decide(stream)
            elif kind == BODY and stream in waiting:
                waiting[stream][2].extend(f.data[f.pos:])
                if flags & LAST:
                    decide(stream)
            elif kind == ABORT:
                waiting.pop(stream, None)
            await w.drain()
    except (asyncio.IncompleteReadError, ConnectionError):
        pass
    except ValueError as e:
        print("protocol error:", e, file=sys.stderr)
    finally:
        w.close()


def uint(n):
    return b"\x06" + varint(n)


HELLO = b"".join(varint(len(k)) + k + v for k, v in (
    (b"version", uint(2)), (b"max-frame-size", uint(MAX_FRAME)), (b"max-streams", uint(4096)),
    (b"capabilities", uint(1 | 2 | 8)),                 # bodies, asynchronous requests, responses
    (b"agent-id", b"\x09\x0aexample.py")))


async def main(where):
    if where.startswith("unix:"):
        path = where[5:]
        if os.path.exists(path):
            os.unlink(path)
        server = await asyncio.start_unix_server(serve, path)
        os.chmod(path, 0o666)                           # HAProxy runs as another user
    else:
        host, port = where.rsplit(":", 1)
        server = await asyncio.start_server(serve, host, int(port))
    print("listening on", where, flush=True)
    await server.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    try:
        asyncio.run(main(sys.argv[1]))
    except KeyboardInterrupt:
        pass
