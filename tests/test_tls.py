import socket
import ssl
import subprocess
import time

import pytest

import lab
import ja4 as oracle
from lab import client_ctx, wait_for

FLT = "tls-inspect timeout 3s"


def ban_rule(ttl=60, uri="/ban", ja4="$hello"):
    return {"rules": [{"match": {"uri_contains": uri}, "verdict": {"action": "deny"},
                       "behavior": {"control": [{"op": "ban-ja4", "ja4": ja4, "ttl": ttl}]}}]}


def victim_ctx():
    """a client with a fingerprint of its own"""
    ctx = client_ctx()
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("ECDHE-ECDSA-AES128-GCM-SHA256")
    return ctx


def cn(sock):
    out = subprocess.run(["openssl", "x509", "-inform", "DER", "-noout", "-subject"],
                         input=sock.getpeercert(True), capture_output=True, check=True).stdout
    return out.decode().split("CN")[1].strip(" =\n")


def connect(s, ctx, sni):
    return lab.Client(s.tls_port, tls=ctx, sni=sni)


def refused(s, ctx, sni="a.example"):
    try:
        connect(s, ctx, sni).close()
        return None
    except (ssl.SSLError, ConnectionError) as e:
        return str(e)


def test_ja4_and_hello_reach_the_agent(stack, certs):
    s = stack(tls=f"crt {certs} alpn h2,http/1.1", flt=FLT + " response hold")
    ctx = client_ctx()
    ctx.set_alpn_protocols(["http/1.1"])
    for c, ver in ((ctx, "TLSv1.3"), (victim_ctx(), "TLSv1.2")):
        cl = connect(s, c, "b.example")
        assert cl.get("/bytes/5").status == 200
        cl.close()
        st = s.stats(lambda st: (st["last_request"] or {}).get("tls-version") == ver)
        kv = st["last_request"]
        assert kv["tls"] is True and kv["scheme"] == "https" and kv["sni"] == "b.example"
        raw = bytes.fromhex(kv["ch-raw"]["bin"])
        assert kv["ja4"] == oracle.compute_ja4(raw)[0]
        assert kv["ja4"].startswith("t13d" if ver == "TLSv1.3" else "t12d")
        res = s.stats(lambda st: (st["last_response"] or {}).get("request-id") == kv["request-id"])
        assert res["last_response"]["kvs"]["ja4"] == kv["ja4"]


def test_banned_client_is_refused_in_the_handshake(stack, certs):
    s = stack(tls=f"crt {certs}", flt=FLT, rules=ban_rule())
    good, bad = client_ctx(), victim_ctx()
    c = connect(s, bad, "a.example")
    assert c.get("/ban").status == 403
    why = wait_for(lambda: refused(s, bad), 5, "the ban")
    assert "ACCESS_DENIED" in why.upper().replace(" ", "_"), why
    assert refused(s, bad, "b.example")
    # without SNI the same client has another JA4 ("i" for "d")
    assert not refused(s, bad, None)

    # everyone else gets in, with the certificate they asked for
    for sni, want in (("a.example", "a.example"), ("b.example", "b.example"),
                      ("other.example", "a.example"), (None, "a.example")):
        g = connect(s, good, sni)
        assert cn(g.sock) == want
        assert g.get("/bytes/3").status == 200
        g.close()
    assert s.up.hits == 4
    # the banned client's one request and these four: a refused one asks nothing
    s.stats(lambda st: st["verdicts"] == 5)
    assert s.stats()["notifies"] == 5
    assert s.get("/bytes/3").status == 200              # nor is plaintext concerned


def test_ban_expires(stack, certs):
    s = stack(tls=f"crt {certs}", flt=FLT, rules=ban_rule(ttl=2))
    bad = victim_ctx()
    connect(s, bad, "a.example").get("/ban")
    wait_for(lambda: refused(s, bad), 2, "the ban")
    wait_for(lambda: not refused(s, bad), 5, "its end")


def test_ban_reaches_every_thread(stack, certs):
    s = stack(tls=f"crt {certs}", flt=FLT, rules=ban_rule(), nbthread=4)
    bad = victim_ctx()
    connect(s, bad, "a.example").get("/ban")
    wait_for(lambda: refused(s, bad), 5, "the ban")
    assert all(refused(s, bad) for _ in range(40))


def test_ban_of_another_ja4(stack, certs):
    s = stack(tls=f"crt {certs}", flt=FLT, rules=ban_rule(ja4="t13d1516h2_8daaf6152771_b186095e22b6"))
    ctx = client_ctx()
    connect(s, ctx, "a.example").get("/ban")
    time.sleep(0.3)
    assert not refused(s, ctx)


def test_handshake_without_a_hello(stack, certs):
    s = stack(tls=f"crt {certs}", flt=FLT)
    for junk in (b"", b"\x16", b"GET / HTTP/1.1\r\n\r\n", b"\x16\x03\x01\x00\x05\x01\x00\x00\x01\x00",
                 b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" + b"\xff" * 508):
        c = socket.create_connection(("127.0.0.1", s.tls_port), 3)
        c.sendall(junk)
        c.close()
    assert connect(s, client_ctx(), "a.example").get("/bytes/3").status == 200


def test_h2(stack, certs):
    s = stack(tls=f"crt {certs} alpn h2,http/1.1", rules={
        "rules": [{"match": {"uri_contains": "/no"}, "verdict": {"action": "deny", "body": "nope"}}],
        "res_rules": [{"match": {"uri_contains": "rw"}, "verdict": {"action": "allow", "res_body": "new"}},
                      {"match": {"uri_contains": "slow"}, "verdict": {"action": "allow"},
                       "behavior": {"delay_ms": 300}}]},
        flt=FLT + " response hold response-body-max 8m")
    base = f"https://b.example:{s.tls_port}"

    def curl(*args):
        p = subprocess.run(["curl", "-sk", "--http2", "--max-time", "20", "--resolve",
                            f"b.example:{s.tls_port}:127.0.0.1", *args], capture_output=True)
        assert p.returncode == 0, p
        return p.stdout
    code = "%{http_version} %{http_code}"
    assert curl("-w", code, base + "/no") == b"nope2 403"
    assert curl("-w", code, base + "/chunked/9000?rw") == b"new2 200"
    assert curl(base + "/chunked/3000000?slow") == lab.pattern(3000000)
    kv = s.stats(lambda st: st["res_notifies"] == 2)["last_request"]
    assert kv["http-version"] == "2.0" and kv["uri"] == "/chunked/3000000?slow"
    assert kv["host"] == f"b.example:{s.tls_port}" and kv["alpn"] == "h2"
    # several held responses on one connection
    urls = [f"{base}/bytes/{n}?slow" for n in (700001, 700002, 700003, 700004)]
    out = curl("--parallel", *sum((["-o", f"{s.tmp}/o{i}", u] for i, u in enumerate(urls)), []))
    assert out == b""
    for i in range(4):
        assert (s.tmp / f"o{i}").read_bytes() == lab.pattern(700001 + i)


def test_h3(stack, certs):
    ban = ban_rule()
    ban["res_rules"] = [{"match": {"uri_contains": "slow"}, "verdict": {"action": "allow"},
                         "behavior": {"delay_ms": 300}},
                        {"match": {"uri_contains": "rdeny"}, "verdict": {"action": "deny", "body": "leak"}}]
    s = stack(tls=f"crt {certs}", quic=True, flt=FLT + " response hold response-body-max 8m", rules=ban)
    base = f"https://b.example:{s.tls_port}"

    def curl(uri, *args, ver="--http3-only"):
        return subprocess.run(["curl", "-sk", ver, "--max-time", "10", "--resolve",
                               f"b.example:{s.tls_port}:127.0.0.1", "-w", "%{http_version} %{http_code}",
                               *args, base + uri], capture_output=True)
    p = curl("/bytes/2000000?slow")
    assert p.returncode == 0, p
    assert p.stdout == lab.pattern(2000000) + b"3 200"
    assert curl("/bytes/500000?rdeny").stdout == b"leak3 403"
    kv = s.stats(lambda st: st["res_notifies"] == 2)["last_request"]
    assert kv["http-version"] == "3.0" and kv["scheme"] == "https" and kv["sni"] == "b.example"
    assert kv["ja4"] == oracle.compute_ja4(bytes.fromhex(kv["ch-raw"]["bin"]), "q")[0]
    assert kv["ja4"].startswith("q13d")
    assert curl("/ban").stdout.endswith(b"3 403")
    wait_for(lambda: curl("/bytes/1").returncode != 0, 5, "the ban")
    hits = s.up.hits
    assert curl("/bytes/1").returncode != 0 and s.up.hits == hits
    # the same curl over TCP has a JA4 of its own ("t" for "q")
    assert curl("/bytes/3", ver="--http1.1").stdout.endswith(b"1.1 200")


@pytest.mark.parametrize("cfg,msg", [
    ("filter xngin", "'agent <backend>' is missing"),
    ("filter xngin agent nope", "no backend named 'nope'"),
    ("filter xngin agent web", "must use 'mode tcp'"),
    ("filter xngin agent ag tls-inspect", "no 'ssl' bind line"),
    ("filter xngin agent ag timeout x", "invalid timeout"),
    ("filter xngin agent ag bogus 1", "unexpected 'bogus 1'"),
    ("filter xngin agent ag fail", "'fail' expects a value")])
def test_config_errors(tmp_path, cfg, msg):
    f = tmp_path / "c.cfg"
    f.write_text(f"global\n    chroot /\ndefaults\n    timeout connect 1s\n    timeout client 1s\n"
                 f"    timeout server 1s\nfrontend f\n    mode http\n    bind 127.0.0.1:8080\n"
                 f"    {cfg}\n    default_backend web\nbackend web\n    mode http\n"
                 f"backend ag\n    mode tcp\n    server a 127.0.0.1:1\n")
    p = subprocess.run([lab.HAPROXY, "-c", "-f", str(f)], capture_output=True, text=True)
    assert p.returncode != 0 and msg in p.stderr, p.stderr
