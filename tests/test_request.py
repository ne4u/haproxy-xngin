import json
import time

import pytest


def test_allow(stack):
    s = stack()
    r = s.get("/echo?x=1", headers=[("X-One", "1")])
    assert r.status == 200 and json.loads(r.body)["uri"] == "/echo?x=1"
    st = s.stats(lambda st: st["notifies"] == 1)
    n = st["last_request"]
    kv = n if isinstance(n, dict) else dict(n)
    assert kv["method"] == "GET" and kv["uri"] == "/echo?x=1"
    assert kv["host"] == "test.example" and kv["http-version"] == "1.1"
    assert kv["src-ip"] == "127.0.0.1" and kv["scheme"] == "http"
    assert "body-truncated" not in kv
    hello = st["engine_hello"]
    assert hello["version"] == 2 and hello["engine-id"].startswith("haproxy/3.5")


@pytest.mark.parametrize("target,host,want", [
    ("/", "Shop.Example:8443", "shop.example"), ("/", "shop.example.", "shop.example"),
    ("/", "[2001:DB8::1]:80", "[2001:db8::1]"), ("/", "[2001:db8::1]", "[2001:db8::1]"),
    ("http://Abs.Example:81/x", "Abs.Example:81", "abs.example")])
def test_host_is_normalised(stack, target, host, want):
    s = stack()
    c = s.client()
    c.sock.sendall(f"GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n".encode())
    c.t0 = 0
    assert c.recv().status == 404
    c.close()
    kv = s.stats(lambda st: st["notifies"] == 1)["last_request"]
    assert kv["host"] == want and ["host", host] in kv["headers"]


def test_deny_with_page(stack):
    s = stack(rules={"rules": [{
        "match": {"uri_contains": "/admin"},
        "verdict": {"action": "deny", "status": 451, "body": "go away",
                    "content_type": "text/html", "res_hdr_set": {"X-Why": "rule"}}}]})
    c = s.client()
    r = c.get("/admin/x")
    assert (r.status, r.body) == (451, b"go away")
    assert r.get("content-type") == "text/html" and r.get("x-why") == "rule"
    # the connection goes on, and the denied request never got upstream
    assert c.get("/bytes/10").status == 200
    assert s.up.hits == 1


def test_deny_defaults(stack):
    s = stack(rules={"rules": [
        {"match": {"uri_contains": "/plain"}, "verdict": {"action": "deny"}},
        {"match": {"uri_contains": "/odd"}, "verdict": {"action": "deny", "status": 200}},
        {"match": {"uri_contains": "/none"}, "verdict": {"action": None}},
        {"match": {"uri_contains": "/what"}, "verdict": {"action": "maybe"}}]})
    got = [s.get(u).status for u in ("/plain", "/odd", "/none", "/what")]
    assert got == [403, 403, 500, 500] and s.up.hits == 0


def test_redirect(stack):
    s = stack(rules={"rules": [
        {"match": {"uri_contains": "/a"}, "verdict": {
            "action": "redirect", "status": 307, "location": "https://x.example/y"}},
        {"match": {"uri_contains": "/crlf"}, "verdict": {
            "action": "redirect", "location": "/x\r\nSet-Cookie: a=b"}}]})
    r = s.get("/a")
    assert r.status == 307 and r.get("location") == "https://x.example/y"
    r = s.get("/crlf")
    assert r.status == 500 and r.get("set-cookie") is None


def test_header_edits_and_vars(stack):
    s = stack(rules={"rules": [{"match": {}, "verdict": {
        "action": "allow", "hdr_set": {"X-New": "n", "X-Old": "changed", "Host": "in.example",
                                       "Content-Length": "9", "bad name": "x", "X-Inj": "a\r\nb: c"},
        "hdr_unset": ["X-Secret"], "vars": {"rule": "r7", "a-b": "1"},
        "res_hdr_set": {"X-Res": "yes"}, "res_hdr_unset": ["X-Up"]}}]},
        front="http-request set-header x-var %[var(txn.xngin.rule)]-%[var(txn.xngin.a_b)]\n"
              "    http-request deny deny_status 429 if { path /teapot } { var(txn.xngin.rule) -m str r7 }")
    r = s.get("/echo", headers=[("X-Old", "1"), ("X-Old", "2"), ("X-Secret", "s")])
    h = json.loads(r.body)["headers"]
    d = dict(h)
    assert d["x-new"] == "n" and [v for k, v in h if k == "x-old"] == ["changed"]
    assert "x-secret" not in d and d["host"] == "in.example"
    assert "content-length" not in d and "bad name" not in d and "x-inj" not in d
    assert d["x-var"] == "r7-1"         # http-request rules see the verdict
    assert r.get("x-res") == "yes" and r.get("x-up") is None
    assert s.get("/teapot").status == 429


def test_body_is_declared_uninspected(stack):
    s = stack()
    r = s.get("/echo", method="POST", body=b"z" * 50000)
    assert json.loads(r.body)["body"] == 50000
    kv = dict(s.stats(lambda st: st["notifies"] == 1)["last_request"])
    assert kv["body-truncated"] is True and kv["body-len"] == 50000


def test_unsupported_edit_never_passes(stack):
    s = stack(rules={"default": {"action": "allow", "res_body": "x"}}, flt="fail open")
    assert s.get("/echo").status == 503
    assert s.up.hits == 0 and "is not supported" in s.logs()


@pytest.mark.parametrize("mode,status", [("open", 200), ("close", 503)])
def test_fail_policy(stack, mode, status):
    s = stack(rules={"rules": [
        {"match": {"uri_contains": "drop"}, "behavior": {"drop": True}},
        {"match": {"uri_contains": "abort"}, "behavior": {"abort": True}},
        {"match": {"uri_contains": "garbage"}, "behavior": {"garbage": True}},
        {"match": {"uri_contains": "kvl"}, "verdict": {
            "action": "allow", "raw_kv_hex": "0476617273" "0b05" "ffffffffff"}}]},
        flt=f"timeout 300ms fail {mode}")
    t0 = time.monotonic()
    assert s.get("/bytes/1?drop").status == status
    assert 0.25 < time.monotonic() - t0 < 3
    for what in ("abort", "garbage", "kvl"):
        assert s.get(f"/bytes/1?{what}").status == status, what
    assert s.get("/bytes/1").status == 200          # reconnected after the garbage
    assert s.stats(lambda st: st["conns"] >= 2)["aborts"] == 1     # the timed out one


@pytest.mark.parametrize("mode,status", [("open", 200), ("close", 503)])
def test_agent_down_then_back(stack, mode, status):
    s = stack(agent=False, flt=f"timeout 2s fail {mode}")
    assert s.get("/bytes/1").status == status
    s.start_agent()
    assert s.get("/bytes/1").status == 200
    s.stats(lambda st: st["notifies"] == 1)
    s.stop_agent()
    assert s.get("/bytes/1").status == status


def test_agent_lost_mid_request(stack):
    s = stack(rules={"default": {"action": "allow"},
                     "rules": [{"match": {"uri_contains": "drop"}, "behavior": {"drop": True}}]},
              flt="timeout 10s fail close")
    c = s.client()
    c.send("/bytes/1?drop")
    s.stats(lambda st: st["notifies"] == 1)
    s.stop_agent()
    r = c.recv()
    assert r.status == 503 and r.t_first < 5


def test_slow_hello_queues_requests(stack):
    s = stack(rules={"hello_delay": 0.6}, nbthread=1)
    cs = [s.client() for _ in range(5)]
    for c in cs:
        c.send("/bytes/1")
    assert [c.recv().status for c in cs] == [200] * 5
    assert s.stats(lambda st: st["notifies"] == 5)["conns"] == 1


def test_client_gone_while_waiting(stack):
    s = stack(rules={"default": {"action": "allow"}, "rules": [
        {"match": {"uri_contains": "slow"}, "behavior": {"delay_ms": 400}}]}, nbthread=1)
    for _ in range(5):
        c = s.client()
        c.send("/bytes/1?slow")
        time.sleep(0.05)
        c.close()
    time.sleep(2.2)
    assert s.get("/bytes/1").status == 200
    assert s.stats()["conns"] == 1


def test_head_too_large(stack):
    s = stack(rules={"hello_seq": [{"max_frame": 1024}] * 8})
    r = s.get("/bytes/1", headers=[("X-Big", "b" * 2000)])
    assert r.status == 400 and s.up.hits == 0
    assert s.get("/bytes/1").status == 200


def test_idle_connection_is_kept(stack):
    s = stack(agent_be="timeout server 1s", nbthread=1)
    assert s.get("/bytes/1").status == 200
    time.sleep(2.5)
    assert s.get("/bytes/1").status == 200
    assert s.stats(lambda st: st["notifies"] == 2)["conns"] == 1
