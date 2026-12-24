"""The same clients against HAProxy and nginx: every field that describes the
client must have the same value in both NOTIFYs."""
import socket
import subprocess

import pytest

import lab
import h2fp
from lab import client_ctx
from test_agents import NGX, Nginx

pytestmark = pytest.mark.skipif(not (NGX / "nginx").exists(), reason="scripts/build-nginx.sh first")
FIELDS = ("ja4", "ja4one", "ja4h", "ja4h-raw", "ja4l", "quic-tps", "quic-gir", "fp-skipped", "ja4t", "h2-fp", "h3-fp", "tls-version", "alpn", "sni", "http-version", "method",
          "uri", "host", "scheme", "src-ip", "dst-ip")


class Fp(Nginx):
    def __init__(self, tmp, certs):
        super().__init__(tmp, None, tls=certs)

    def write(self, conf):
        # one worker: with more, QUIC over loopback loses packets to the other
        conf = conf.replace("worker_processes 2", "worker_processes 1")
        return super().write(conf.replace(
            "ssl; http2 on;", f"ssl; listen 127.0.0.1:{self.tls_port} quic; http2 on; xngin_tls_inspect on; "
            "xngin_h2_inspect on; xngin_tcp_inspect on; xngin_ja4h_inspect on;"))


@pytest.fixture
def pair(tmp_path_factory, stack, certs):
    n = Fp(tmp_path_factory.mktemp("s"), certs)
    n.STOP = Nginx.STOP
    yield (stack(flt="tls-inspect tcp-inspect ja4h-inspect h2-inspect request-body hold",
                 tls=f"crt {certs}/0.pem alpn h2,http/1.1", quic=True), n)
    n.stop()


def seen(s, client, n):
    client(s)
    kv = dict(s.stats(lambda st: st["notifies"] >= n)["last_request"])
    out = {f: str(kv[f]) for f in FIELDS if f in kv}
    if "ja4l" in out:                   # the time differs, the TTL does not
        rtt, out["ja4l"] = out["ja4l"].split("_")
        assert 0 <= int(rtt) < 10**6
    if "quic-tp" in kv:                 # connection ids and GREASE differ
        out["quic-tp"] = len(kv["quic-tp"]["bin"])
    return out


def curl(*args):
    def run(s):
        p = subprocess.run(["curl", "-sk", "--max-time", "10", "-o", "/dev/null", "-w", "%{http_code}", "--resolve",
                            f"a.example:{s.tls_port}:127.0.0.1", f"https://a.example:{s.tls_port}/echo?a=b%20c",
                            *args], capture_output=True, text=True)
        assert p.stdout == "200", (p, s.logs()[-500:])
    return run


def raw(settings, wu, prios, order, **kw):
    def run(s):
        ctx = client_ctx()
        ctx.set_alpn_protocols(["h2"])
        sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", s.tls_port), 5), server_hostname="a.example")
        assert h2fp.h2_handshake(sock, settings, wu, prios, order, authority="a.example", **kw)
        sock.close()
    return run


def tls12(s):
    ctx = client_ctx()
    ctx.maximum_version = 0x303
    c = lab.Client(s.tls_port, tls=ctx, sni="b.example")
    assert c.get("/echo", headers=[("Cookie", "z=1; a=2"), ("Referer", "x"), ("Accept-Language", "pt-BR,en")]).status == 200


H = ["-H", "Cookie: b=2; a=1", "-H", "Accept-Language: de-CH", "-H", "X-Two: 2", "-e", "http://r.example/"]


@pytest.mark.parametrize("name,client", [
    ("curl h1", curl("--http1.1", *H)), ("curl h2", curl("--http2", *H)), ("curl h3", curl("--http3-only", *H)),
    ("curl h3 plain", curl("--http3-only")), ("curl h3 post", curl("--http3-only", "-d", "a=b")),
    ("curl h3 long", curl("--http3-only", "-H", "X-Long: " + "v" * 3000)),
    ("curl h2 post", curl("--http2", "-d", "a=b")), ("curl h2 long", curl("--http2", "-H", "X-Long: " + "~" * 7000)),
    ("tls 1.2", tls12),
    ("chrome", raw([(1, 65536), (2, 0), (4, 6291456), (6, 262144)], 15663105, [], "m,a,s,p")),
    ("firefox", raw([(1, 65536), (4, 131072), (5, 16384)], 12517377,
                    [(5, 0, 0, 201), (7, 0, 0, 101), (9, 0, 7, 1)], "m,p,a,s", sid=15)),
    ("grease", raw([(0x0a0a, 1), (3, 100), (0xfafa, 0)], 0, [], "s,p,m,a"))], ids=lambda x: x if isinstance(x, str) else "")
def test_same_client_same_fields(pair, name, client):
    ours, theirs = pair
    a, b = seen(ours, client, 1), seen(theirs, client, 1)
    if name.startswith("curl h3") and ("h3-fp" in a) != ("h3-fp" in b):
        # a client's SETTINGS can come behind its request: ask again
        a, b = seen(ours, client, 2), seen(theirs, client, 2)
    assert a == b
    assert {"ja4", "ja4one", "ja4l", "alpn", "ja4h", "ja4h-raw"} - {"alpn"} <= set(a)
    assert ("quic-tps" in a) == ("quic-tp" in a) == (a["http-version"] == "3.0")
    assert ("h2-fp" in a) == (a["http-version"] == "2.0") and ("h3-fp" in a) == (a["http-version"] == "3.0")
