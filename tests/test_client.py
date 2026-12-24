"""What the agent learns about the client, and the bans it pushes."""
import json
import re
import select
import socket
import ssl
import struct
import subprocess
import threading
import time

import pytest

import lab
import h2fp
import ja4h
from lab import client_ctx, wait_for


def kv(s, n):
    return dict(s.stats(lambda st: st["notifies"] >= n)["last_request"])


# ---- var

def test_vars(stack):
    s = stack(rules={"default": {"action": "allow", "vars": {"unique_id": "u-1"}}},
              flt='response hold var name "fixed text" var host "%[req.hdr(host)]" '
                  'var none "%[req.hdr(x-none)]" var uid "%[var(txn.xngin.unique_id)]" '
                  'var code "%[status]" var odd "a\\ %%b|%[src]:%[dst_port]"')
    assert s.get("/bytes/5").status == 200
    st = s.stats(lambda st: st["res_notifies"] == 1)
    odd = f"a %b|127.0.0.1:{s.port}"
    asked = [["name", "fixed text"], ["host", "test.example"], ["none", ""], ["uid", ""], ["code", ""], ["odd", odd]]
    assert [list(x) for x in dict(st["last_request"])["vars"]] == asked
    # by the time of the response there is an id and a status, but no request
    answered = [["name", "fixed text"], ["host", "test.example"], ["none", ""], ["uid", "u-1"], ["code", "200"], ["odd", odd]]
    assert [list(x) for x in dict(st["last_response"]["kvs"])["vars"]] == answered


@pytest.mark.parametrize("flt,msg", [
    ("var a", "expects a name and a format"), ("var a %[nosuch]", "var 'a'"), ("var", "expects a name"),
    ("tcp-inspect", "no 'bind' line")])
def test_bad_options(tmp_path, flt, msg):
    where = "filter xngin agent agents " + flt
    (tmp_path / "c").write_text(f"""
defaults
  mode http
  timeout connect 1s
  timeout client 1s
  timeout server 1s
frontend fe
  bind 127.0.0.1:1
  {"" if msg.startswith("no ") else where}
  default_backend be
backend be
  {where if msg.startswith("no ") else ""}
  server a 127.0.0.1:1
backend agents
  mode tcp
  server a 127.0.0.1:1
""")
    p = subprocess.run([lab.HAPROXY, "-c", "-f", tmp_path / "c"], capture_output=True, text=True)
    assert p.returncode and msg in p.stderr, p.stderr


def test_needs_the_patch(tmp_path):
    """without patches/ the fingerprint is refused, not silently missing"""
    stock = lab.ROOT / "build/stock/haproxy"
    if not stock.exists():
        pytest.skip("scripts/build.sh stock")
    cfg = tmp_path / "c"
    for opt, ok in (("tcp-inspect ja4h-inspect", True), ("h2-inspect", False)):
        cfg.write_text(f"""
defaults
  mode http
  timeout connect 1s
  timeout client 1s
  timeout server 1s
frontend fe
  bind 127.0.0.1:1
  filter xngin agent agents {opt}
  default_backend agents2
backend agents2
  server a 127.0.0.1:1
backend agents
  mode tcp
  server a 127.0.0.1:1
""")
        p = subprocess.run([stock, "-c", "-f", cfg], capture_output=True, text=True)
        assert (p.returncode == 0) == ok and (ok or "patches/0001" in p.stderr), p.stderr


# ---- fingerprints

def test_ja4t_and_ja4h(stack):
    s = stack(flt="tcp-inspect ja4h-inspect")
    c, seen = s.client(), set()
    for i in range(3):                  # the kernel gives the SYN out once
        c.get("/echo", headers=[("Cookie", "b=1; a=2"), ("Accept-Language", "fr-CH"), ("X-I", str(i))])
        got = kv(s, i + 1)
        seen.add(got["ja4t"])
        want = ja4h.compute_ja4h("GET", 1001, [("host", ""), ("cookie", "b=1; a=2"),
                                               ("accept-language", "fr-CH"), ("x-i", "")])[0]
        assert got["ja4h"] == want
        assert "h2-fp" not in got and "h3-fp" not in got
    assert len(seen) == 1 and re.fullmatch(r"\d+_2-4-8-1-3_\d{4,5}_\d+", seen.pop())
    small = s.client(rcvbuf=4096)       # another window, another fingerprint
    small.get("/echo")
    assert kv(s, 4)["ja4t"] != got["ja4t"]


def test_off_by_default(stack, certs):
    s = stack(tls=f"crt {certs}/0.pem alpn h2")
    curl(s, "--http2")
    assert not {"ja4t", "ja4h", "h2-fp", "h3-fp", "vars", "ja4"} & set(kv(s, 1))


def curl(s, *args, port=None):
    p = subprocess.run(["curl", "-sk", "--max-time", "10", "-w", "%{http_version} %{http_code}\n", "-o", "/dev/null",
                        f"https://127.0.0.1:{port or s.tls_port}/echo", *args], capture_output=True, text=True)
    return p.stdout.split("\n")[0]


@pytest.mark.parametrize("settings,wu,prios,order", [
    ([(1, 65536), (3, 1000), (4, 6291456), (6, 262144)], 15663105, [], "m,a,s,p"),
    ([(4, 131072), (5, 16384), (0x1a2a, 7), (0xeaea, 1)], 0, [(5, 0, 3, 201), (7, 1, 0, 1)], "m,p,a,s"),
    ([], 12517377, [], "s,p,m,a")])
def test_h2_fingerprint(stack, certs, settings, wu, prios, order):
    s = stack(flt="h2-inspect ja4h-inspect", tls=f"crt {certs}/0.pem alpn h2")
    ctx = client_ctx()
    ctx.set_alpn_protocols(["h2"])
    sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", s.tls_port), 5))
    out = h2fp.h2_handshake(sock, settings, wu, prios, order, authority=f"127.0.0.1:{s.tls_port}")
    assert out
    got = kv(s, 1)
    assert got["h2-fp"] == h2fp.akamai_fp(settings, wu, prios, order.split(","))
    assert got["ja4h"] == ja4h.compute_ja4h("GET", 2000, [("host", "")])[0]
    # what comes later on the connection does not change it
    sock.sendall(h2fp.settings_frame([(4, 1)]) + h2fp.window_update(0, 99) + h2fp.priority_frame(9, 0, 1, 5)
                 + h2fp.frame(1, 5, 5, h2fp.headers_block("p,s,a,m", authority=f"127.0.0.1:{s.tls_port}")))
    assert kv(s, 2)["h2-fp"] == got["h2-fp"]


def test_h2_request_over_many_frames(stack, certs):
    s = stack(flt="h2-inspect", tls=f"crt {certs}/0.pem alpn h2")
    big = [a for i in range(3) for a in ("-H", f"X-{i}: " + "v" * 9000)]
    assert curl(s, "--http2", *big[:2]) == "2 200"
    assert kv(s, 1)["h2-fp"].endswith("|m,s,a,p")


def test_h3_fingerprint(stack, certs):
    s = stack(flt="h2-inspect tcp-inspect ja4h-inspect", tls=f"crt {certs}/0.pem alpn h2", quic=True)
    assert curl(s, "--http3-only") == "3 200"
    got = kv(s, 1)
    if "h3-fp" not in got:              # its SETTINGS were behind the request
        assert curl(s, "--http3-only") == "3 200"
        got = kv(s, 2)
    f = got["h3-fp"].split("|")
    assert len(f) == 6 and re.fullmatch(r"(\d+:\d+|GREASE)(;(\d+:\d+|GREASE))*", f[0]), got["h3-fp"]
    assert set(f[2].split(",")) >= {"0"} and f[4] == "m,s,a,p" and re.fullmatch(r"0:0:0(:\d+){5}", f[3])
    assert "ja4t" not in got and "h2-fp" not in got and got["ja4h"].startswith("ge30nn")


def late_relay(port, late):
    """a UDP port in front of <port> that brings the <late>th 1-RTT packet of a client 30 ms late"""
    a = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    a.bind(("127.0.0.1", 0))
    b.connect(("127.0.0.1", port))

    def run():
        n, client = 0, None
        while True:
            for s in select.select([a, b], [], [])[0]:
                try:
                    if s is b:
                        a.sendto(b.recv(65535), client)
                        continue
                    data, client = a.recvfrom(65535)
                    if not data[0] & 0x80:
                        n += 1
                        if n == late:
                            threading.Timer(.03, b.send, [data]).start()
                            continue
                    b.send(data)
                except OSError:
                    return
    threading.Thread(target=run, daemon=True).start()
    return a.getsockname()[1]


def test_h3_fingerprint_with_late_packets(stack, certs):
    """one client has one list of streams, or none that is known; never another one"""
    # a connection stays open until its time is over when its last packet is late
    s = stack(flt="h2-inspect", tls=f"crt {certs}/0.pem", quic=True, glob="tune.quic.fe.max-idle-timeout 2s")
    seen = {0: set(), 1: set()}
    for i in range(24):
        late = i % 6                    # 0: none
        assert curl(s, "--http3-only", port=late_relay(s.tls_port, late)) == "3 200"
        got = kv(s, i + 1)
        if "h3-fp" in got:
            seen[late > 0].add(got["h3-fp"])
        else:                           # its SETTINGS were behind the request
            assert "h3-fp" in got["fp-skipped"]
    assert len(seen[0]) == 1, seen
    known = seen[0].pop().split("|")
    assert "u" not in known
    unknown = "|".join([known[0], "u", "u", *known[3:]])
    assert unknown in seen[1] <= {unknown, "|".join(known)}, seen


def test_h2_fingerprint_of_reversed_connection(stack):
    """HAProxy opens the connection, and the peer sends the requests"""
    edge, reg = lab.free_port(), lab.free_port()
    s = stack(flt="h2-inspect", glob="expose-experimental-directives", front="bind rhttp@dial/edge", extra=f"""
frontend edge
    bind 127.0.0.1:{edge}
    default_backend to_device
backend to_device
    server dev rhttp@
frontend edge_reg
    bind 127.0.0.1:{reg} proto h2
    tcp-request session attach-srv to_device/dev
    default_backend to_device
backend dial
    server edge 127.0.0.1:{reg} proto h2
""")
    wait_for(lambda: lab.Client(edge).get("/echo").status == 200, what="the reversed connection")
    got = kv(s, 1)
    assert re.fullmatch(r"\d+:\d+(;\d+:\d+)*\|\d+\|0\|m,s,p(,a)?|\d+:\d+(;\d+:\d+)*\|\d+\|0\|m,s,a,p", got["h2-fp"])
    assert "fp-skipped" not in got


def test_h2_record_is_freed(stack):
    """once the fingerprint is made, an open connection holds nothing more"""
    s = stack(flt="h2-inspect", nbthread=1)
    prios = [(2 * i + 3, 0, 0, 1) for i in range(100)]
    conns = []
    for i in range(20):
        c = socket.create_connection(("127.0.0.1", s.port), 5)
        assert h2fp.h2_handshake(c, [(3, 100)], 5, prios[:100 * (i % 2)], "m,a,s,p", authority="a", scheme="http")
        conns.append(c)
        assert kv(s, i + 1)["h2-fp"].startswith("3:100|5|" + ("3:0:0:1," if i % 2 else "0|"))
    pools = re.findall(r"Pool mux_fp\S* .* (\d+) used \(~(\d+) by thread caches\)", s.cli("show pools"))
    assert len(pools) == 2 and sum(int(u) for u, _ in pools), pools
    assert all(u == cached for u, cached in pools), pools
    # and the fingerprint is still there for the next request
    conns[1].sendall(h2fp.frame(1, 5, 5, h2fp.headers_block("p,s,a,m", authority="a", scheme="http")))
    assert kv(s, 21)["h2-fp"].endswith("|m,a,s,p") and kv(s, 21)["h2-fp"].startswith("3:100|5|3:0:0:1,")


def test_h3_ja4h_with_and_without_host(stack, certs):
    got = [kv(s, 1)["ja4h"] for s in (stack(flt=f, tls=f"crt {certs}/0.pem", quic=True)
                                      for f in ("ja4h-inspect", "ja4h-inspect ja4h-h3-host"))
           if curl(s, "--http3-only") == "3 200"]
    assert int(got[1][6:8]) == int(got[0][6:8]) + 1 and got[0][8:12] == got[1][8:12]


# ---- bans

def ban(uri, **op):
    return {"match": {"uri_contains": uri}, "behavior": {"control": [{"op": "ban-ip", **op}]}}


def test_ban_ip(stack):
    s = stack(rules={"rules": [ban("/two", ip="127.0.0.2", ttl=2), ban("/long", ip="127.0.0.2", ttl=5),
                               ban("/zero", ip="::ffff:127.0.0.2", ttl=0),
                               ban("/default", ip="127.0.0.3"),
                               ban("/mapped", ip="::ffff:127.0.0.4", ttl=60),
                               ban("/junk", ip="127.0.0.2x", ttl=60),
                               ban("/six", ip="2001:db8::1", ttl=60),
                               ban("/raw", raw_kv_hex="026970077f00000503" + "74746c0578")]},
              front="http-request set-header X-Up 1")

    def victim(uri="/echo", src="127.0.0.2"):
        c = lab.Client.__new__(lab.Client)
        c.sock = socket.create_connection(("127.0.0.1", s.port), 5, source_address=(src, 0))
        c.buf = b""
        return c.get(uri)

    def when(status, src="127.0.0.2"):
        wait_for(lambda: victim(src=src).status == status, what=f"a {status}")

    keep = lab.Client.__new__(lab.Client)
    keep.sock = socket.create_connection(("127.0.0.1", s.port), 5, source_address=("127.0.0.2", 0))
    keep.buf = b""
    assert keep.get("/echo").status == 200
    for uri in ("/junk", "/six", "/zero"):
        assert s.get(uri).status == 404
    time.sleep(0.2)
    assert victim().status == 200
    for uri, src in (("/default", "127.0.0.3"), ("/mapped", "127.0.0.4"), ("/raw", "127.0.0.5")):
        s.get(uri)
        when(403, src)
        assert s.get("/echo").status == 200 and victim().status == 200      # nobody else
        n = s.stats()["notifies"]
        assert victim(src=src).status == 403 and s.stats(lambda st: st["notifies"] >= n)["notifies"] == n
    s.get("/two")
    when(403)
    r = keep.get("/echo")               # a connection it had already
    assert r.status == 403
    t0 = time.monotonic()
    when(200)
    assert time.monotonic() - t0 < 4
    # a second ban only makes it longer, one of 0 seconds changes nothing
    s.get("/long")
    when(403)
    t0 = time.monotonic()
    s.get("/two")
    s.get("/zero")
    time.sleep(2.6)
    assert victim().status == 403
    when(200)
    assert time.monotonic() - t0 < 7


def test_ban_ops_that_are_dropped(stack):
    ttl_as_text = {"raw_kv_hex": "0374746c09023630"}
    s = stack(rules={"rules": [ban("/text", ip="127.0.0.1", **ttl_as_text), ban("/none", ttl=60),
                               {"match": {"uri_contains": "/other"},
                                "behavior": {"control": [{"op": "cache-drop", "key": "x"}, {"op": "peer-down", "peer": "a"}]}}]})
    for uri in ("/text", "/none", "/other"):
        s.get(uri)
    time.sleep(0.3)
    assert s.get("/echo").status == 200
    assert s.stats(lambda st: st["notifies"] == 4)["conns"] <= 2        # and nobody hung up


def test_ban_reaches_every_thread_and_filter(stack):
    s = stack(rules={"rules": [ban("/ban", ip="127.0.0.1", ttl=2)]}, nbthread=4)
    s.get("/ban")
    wait_for(lambda: s.get("/echo").status == 403)
    assert {s.get("/echo").status for _ in range(20)} == {403}
    wait_for(lambda: s.get("/echo").status == 200)
