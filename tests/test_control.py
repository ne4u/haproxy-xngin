"""What an agent may tell HAProxy unasked, and who it is that may."""
import time

import lab
from lab import client_ctx, wait_for
from test_tls import refused, victim_ctx


def push(uri, *ops, **more):
    return {"match": {"uri_contains": uri}, "behavior": {"control": list(ops), **more}}


def down(server, **kw):
    return {"op": "peer-down", "upstream": "up", "server": server, **kw}


def up(server):
    return {"op": "peer-up", "upstream": "up", "server": server}


def state(s, srv="s1", be="up"):
    rows = [r.split(",") for r in s.cli("show stat").splitlines() if r]
    return next(r[rows[0].index("status")] for r in rows if r[:2] == [be, srv])


def becomes(s, what, srv="s1", be="up", timeout=5):
    wait_for(lambda: state(s, srv, be) == what, timeout, f"{srv} to be {what}")


def test_peer_down_and_up(stack):
    s = stack(first="agents,peers=up+other", extra="backend other\n    server s1 127.0.0.1:9\n    server s2 127.0.0.1:9\n",
              rules={"rules": [
                  push("/down", down("s1", ttl=60)), push("/up", up("s1")), push("/short", down("s1", ttl=2)),
                  push("/default", {**down("127.0.0.1:9"), "upstream": "other"}),
                  push("/other", {**up("s2"), "upstream": "other"}),
                  push("/zero", down("s1", ttl=0))]})
    assert s.get("/bytes/3").status == 200
    s.get("/zero")
    time.sleep(0.2)
    assert state(s) == "no check"
    s.get("/down")
    becomes(s, "MAINT")
    assert s.get("/bytes/3").status == 503
    # shorter and none at all change nothing
    s.get("/short")
    s.get("/zero")
    time.sleep(3.2)
    assert state(s) == "MAINT"
    s.get("/up")
    becomes(s, "no check")
    assert s.get("/bytes/3").status == 200
    s.get("/short")
    becomes(s, "MAINT")
    t0 = time.monotonic()
    becomes(s, "no check")
    assert 1 < time.monotonic() - t0 < 4
    # by address, which names both; lifting it by the name of one lifts the mark
    s.get("/default")
    becomes(s, "MAINT", "s1", "other")
    becomes(s, "MAINT", "s2", "other")
    s.get("/other")
    becomes(s, "no check", "s2", "other")
    becomes(s, "no check", "s1", "other")
    assert s.metric("control_dropped") == 0


def test_two_spellings_two_marks(stack):
    s = stack(first="agents,peers=up", back="server s2 127.0.0.1:9", rules={"rules": [
        push("/name", down("s2", ttl=2)), push("/addr", down("127.0.0.1:9", ttl=5))]})
    s.get("/addr")
    s.get("/name")
    becomes(s, "MAINT", "s2")
    time.sleep(3.3)
    assert state(s, "s2") == "MAINT"            # the other one still holds
    becomes(s, "no check", "s2")


def test_peer_ops_that_are_dropped(stack):
    s = stack(first="agents,peers=up", back="server off 127.0.0.1:9 disabled", extra="backend mine\n    server m 127.0.0.1:9\n",
              agents={"second": {"rules": [push("/x", down("s1"))]}}, flt="agent second",
              rules={"rules": [push("/y", down("nobody"), down("off", ttl=60), up("off"), {**down("m"), "upstream": "mine"},
                                    {"op": "peer-down"}, {"op": "what"}, {**down("s1"), "raw_kv_hex": "0374746c09023630"})]})
    s.get("/x")
    s.get("/y")
    wait_for(lambda: s.metric("control_dropped", "second") == 1)
    wait_for(lambda: s.metric("control_dropped") == 6)          # the peer-up of a server without a mark is fine
    assert state(s) == "no check" and state(s, "off") == "MAINT" and state(s, "m", "mine") == "no check"
    assert s.logs().count("dropped: ") <= 3, "one line a second is enough"


def test_control_rate(stack):
    s = stack(first="agents,control-rate=5", nbthread=1,
              rules={"rules": [push("/many", *[{"op": "cache-drop", "key": str(i)} for i in range(50)])]})
    s.get("/many")
    wait_for(lambda: s.metric("control") + s.metric("control_dropped") == 50)
    assert 5 <= s.metric("control") <= 10


def test_ip_ban_of_another_group(stack):
    ban = {"rules": [push("/ban", {"op": "ban-ip", "ip": "127.0.0.1", "ttl": 60})]}
    port = lab.free_port()
    s = stack(rules=ban, agents={"second": {}},
              extra=f"frontend fe2\n    bind 127.0.0.1:{port}\n    filter xngin agent second\n    default_backend up\n")
    s.get("/ban")
    wait_for(lambda: s.get("/bytes/1").status == 403)
    assert lab.Client(port).get("/bytes/1").status == 200


def test_ja4_ban_of_another_group(stack, certs):
    port = lab.free_port()
    ban = {"rules": [push("/ban", {"op": "ban-ja4", "ja4": "$hello", "ttl": 60})]}
    s = stack(rules=ban, tls=f"crt {certs}", flt="tls-inspect", agents={"second": {}}, extra=(
        f"frontend fe2\n    bind 127.0.0.1:{port} ssl crt {certs}\n    filter xngin agent second tls-inspect\n"
        "    default_backend up\n"))
    bad = victim_ctx()
    lab.Client(s.tls_port, tls=bad, sni="a.example").get("/ban")
    wait_for(lambda: refused(s, bad))
    assert lab.Client(port, tls=bad, sni="a.example").get("/bytes/1").status == 200


def test_tls_deny(stack, certs):
    probe = stack(tls=f"crt {certs}", flt="tls-inspect")
    lab.Client(probe.tls_port, tls=victim_ctx(), sni="a.example").get("/bytes/1")
    ja4 = probe.stats(lambda st: st["last_request"])["last_request"]["ja4"]
    s = stack(tls=f"crt {certs}", flt=f"tls-deny t13d0000h2_000000000000_000000000000,{ja4}")
    assert "denied" in refused(s, victim_ctx()).lower()
    c = lab.Client(s.tls_port, tls=client_ctx(), sni="a.example")
    assert c.get("/bytes/1").status == 200
    # alone it gives the agent nothing
    assert not {"ja4", "ja4one", "ja4l", "ch-raw", "fp-skipped"} & set(s.stats(lambda st: st["last_request"])["last_request"])


def test_control_before_hello_is_ignored(stack):
    s = stack(rules={"control_before_hello": [{"op": "ban-ip", "ip": "127.0.0.1", "ttl": 60}]})
    for _ in range(3):
        assert s.get("/bytes/1").status == 200
