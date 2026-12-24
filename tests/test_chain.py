"""Several agents per request, those that are not waited for, and a second try
at another agent."""
import json
import time

import pytest

from lab import pattern, sha, wait_for
from test_body import opened, post

LOG = ('log-format "V m=%HM action=%[var(txn.xngin.action)] reason=%[var(txn.xngin.reason)] score=%[var(txn.xngin.score)] '
       'error=%[var(txn.xngin.error)] agent=%[var(txn.xngin.agent)] rtt=%[var(txn.xngin.agent_rtt_us)] '
       'cache=%[var(txn.xngin.cache)] tap=%[var(txn.xngin.tap)] g=%[var(txn.xngin.g)] st=%ST n=%B"')      # %B: written at the end, not before the response


def logged(s, n=1):
    """the variables of the n-th request"""
    def look():
        lines = [x for x in s.logs().splitlines() if x.startswith("V ") and "m=<BADREQ>" not in x]
        return lines[n - 1] if len(lines) >= n else None
    return dict(f.split("=", 1) for f in wait_for(look, what=f"log line {n}").split()[1:])


def echo(r):
    j = json.loads(r.body)
    return j, dict(j["headers"])


def test_each_sees_what_the_one_before_made(stack):
    first = {"default": {"action": "allow", "reason": "one", "score": 1, "hdr_set": {"x-a": "1", "host": "New.example:80"},
                         "hdr_unset": ["x-gone"], "req_uri": "/echo?new", "res_hdr_set": {"x-r1": "1", "x-both": "1"}}}
    second = {"default": {"action": "allow", "reason": "two", "hdr_set": {"x-b": "2"},
                          "res_hdr_set": {"x-r2": "2", "x-both": "2"}, "vars": {"g": "7"}}}
    s = stack(rules=first, flt="agent second ja4h-inspect response hold", agents={"second": second}, front=LOG)
    r = s.get("/old?x=1", headers=[("X-Gone", "1")])
    j, h = echo(r)
    assert j["uri"] == "/echo?new" and h["x-a"] == "1" and h["x-b"] == "2" and "x-gone" not in h
    assert (r.get("x-r1"), r.get("x-r2"), r.get("x-both")) == ("1", "2", "2")
    a = s.stats(lambda st: st["res_notifies"] == 1)
    b = s.stubs["second"].stats(lambda st: st["notifies"] == 1)["last_request"]
    seen = dict(b["headers"])
    assert b["uri"] == "/echo?new" and b["host"] == "new.example" and seen["x-a"] == "1" and "x-gone" not in seen
    assert b["request-id"] == a["last_request"]["request-id"]
    assert b["ja4h"] == a["last_request"]["ja4h"]               # the client's, not that of the edited request
    assert a["last_response"]["kvs"]["uri"] == "/old?x=1"
    assert logged(s)["g"] == "7"


def test_first_deny_ends_it(stack):
    s = stack(rules={"default": {"action": "allow", "res_hdr_set": {"x-r1": "1"}}}, front=LOG,
              flt="agent second agent third",
              agents={"second": {"rules": [{"match": {"uri_contains": "no"}, "verdict": {
                  "action": "deny", "status": 451, "body": "page", "reason": "because", "score": -5}}]}, "third": {}})
    r = s.get("/bytes/3?no")
    assert (r.status, r.body, r.get("x-r1")) == (451, b"page", "1")
    v = logged(s)
    assert (v["action"], v["reason"], v["score"], v["agent"]) == ("deny", "because", "-5", "second/second1")
    assert int(v["rtt"]) > 0
    assert s.get("/bytes/3").status == 200
    assert s.stubs["third"].stats(lambda st: st["notifies"] == 1)["last_request"]["uri"] == "/bytes/3"
    assert s.up.hits == 1
    assert [s.metric("denied", b) for b in ("agents", "second", "third")] == [0, 1, 0]
    assert [s.metric("allowed", b) for b in ("agents", "second", "third")] == [2, 1, 1]


@pytest.mark.parametrize("n", [0, 100, 700001])
@pytest.mark.parametrize("chunked", [False, True])
def test_bodies_through_a_chain(stack, n, chunked):
    s = stack(flt="agent second request-body hold request-body-max 4m", agents={"second": {}},
              rules={"rules": [{"match": {"uri_contains": "new"}, "verdict": {"action": "allow", "req_body": "replaced"}},
                               {"match": {"uri_contains": "stream"}, "verdict": {"action": "allow", "body_stream": True},
                                "behavior": {"stream_body_size": 50000}}]})
    data, second = pattern(n), s.stubs["second"]
    r = post(s.client(), "/echo", data, chunked)
    assert r.status == 200 and json.loads(r.body)["sha"] == sha(data)
    if not n and not chunked:
        return
    assert bytes.fromhex(second.stats(lambda st: st["req_last"] == 1)["last_req_body_wire"]) == data
    r = post(s.client(), "/echo?new", data, chunked)
    j, h = echo(r)
    assert j["sha"] == sha(b"replaced") and h["content-length"] == "8"
    st = second.stats(lambda st: st["req_last"] == 2)
    assert bytes.fromhex(st["last_req_body_wire"]) == b"replaced" and st["last_request"]["body-len"] == 8
    assert "body-truncated" not in st["last_request"]
    r = post(s.client(), "/echo?stream", data, chunked)
    assert json.loads(r.body)["body"] == 50000
    second.stats(lambda st: st["req_last"] == 3)


def test_early_allow_then_deny_by_body(stack):
    """the second agent gets the whole upload though the first did not wait for it"""
    s = stack(flt="agent second request-body hold request-body-max 4m timeout 3s",
              rules={"rules": [{"match": {}, "verdict": {"action": "allow"}, "behavior": {"early": True}}]},
              agents={"second": {"rules": [{"match": {"body_contains": "EVIL"}, "verdict": {"action": "deny"}}]}})
    c = s.client()
    opened(c, "/echo", 200000)
    c.sock.sendall(b"a" * 100000)
    s.stubs["second"].stats(lambda st: st["notifies"] == 1)
    c.sock.sendall(b"b" * 99996 + b"EVIL")
    assert c.recv().status == 403 and s.up.heads == 0
    data = pattern(200000)
    assert json.loads(post(s.client(), "/echo", data).body)["sha"] == sha(data)


def test_own_timeout_and_fail(stack):
    drop = {"rules": [{"match": {"uri_contains": "slow"}, "behavior": {"drop": True}}]}
    s = stack(first="agents,timeout=200ms,fail=open", flt="agent second,timeout=300ms,fail=close timeout 9s fail open",
              rules={"rules": [{"match": {"uri_contains": "one"}, "behavior": {"drop": True}}]},
              agents={"second": drop}, front=LOG)
    t0 = time.monotonic()
    assert s.get("/bytes/3?one").status == 200
    assert 0.35 < time.monotonic() - t0 < 2
    assert logged(s)["error"] == "timeout"
    t0 = time.monotonic()
    assert s.get("/bytes/3?slow").status == 503
    assert 0.55 < time.monotonic() - t0 < 3
    assert s.metric("timeouts", "second") == 2 and s.metric("retries", "second") == 1


# ---- not waited for

def warm(s):
    """opens the connections of every thread"""
    for _ in range(12):
        assert s.get("/bytes/1").status == 200


def test_async_verdict_is_only_noted(stack):
    s = stack(first="agents,mode=async", front=LOG, nbthread=1, rules={"default": {
        "action": "deny", "reason": "late", "score": 9, "vars": {"g": "5"}, "hdr_set": {"x-a": "1"}, "res_body": "x",
        "res_hdr_set": {"x-r": "1"}}})
    warm(s)
    time.sleep(0.2)
    n = s.metric("async")
    assert 1 <= n < 12 and s.metric("shed") == 12 - n
    aborts = s.stats(lambda st: st["notifies"] == n)["aborts"]      # requests that ended first
    s.up.gate.clear()
    c = s.client()
    c.send("/gated/2000")
    time.sleep(0.3)
    s.up.gate.set()
    r = c.recv()
    assert r.status == 200 and r.body == pattern(2000) and r.get("x-r") is None
    v = logged(s, 13)
    assert (v["action"], v["reason"], v["score"], v["g"], v["agent"]) == ("deny", "late", "9", "5", "agents/a1")
    st = s.stats(lambda st: st["notifies"] == n + 1)
    assert st["aborts"] == aborts and s.metric("async") == n + 1 and s.metric("requests") == 0


def test_async_never_delays_and_times_out(stack):
    s = stack(first="agents,mode=async,timeout=300ms", front=LOG, nbthread=1, rules={"rules": [
        {"match": {"uri_contains": "drop"}, "behavior": {"drop": True}},
        {"match": {"uri_contains": "abort"}, "behavior": {"abort": True}}]})
    warm(s)
    time.sleep(0.2)
    lost = s.metric("lost")
    t0 = time.monotonic()
    assert s.get("/bytes/3?drop").status == 200
    assert time.monotonic() - t0 < 0.25
    for i, what in enumerate(("drop", "abort")):
        s.up.gate.clear()
        c = s.client()
        c.send(f"/gated/2000?{what}")
        time.sleep(0.6)
        s.up.gate.set()
        assert c.recv().status == 200
        assert logged(s, 14 + i)["error"] == ("timeout" if what == "drop" else "down")
    assert s.metric("timeouts") == 1 and s.metric("lost") == lost + 1


def test_async_gets_the_body(stack):
    s = stack(first="agents,mode=async", flt="request-body hold request-body-max 1m", nbthread=1)
    warm(s)
    time.sleep(0.2)
    data = pattern(300000)
    n = s.stats(lambda st: st["notifies"] == s.metric("async"))["req_last"]
    c = s.client()
    opened(c, "/echo", len(data), "Expect: 100-continue\r\n")
    assert c.until(b"\r\n\r\n").startswith(b"HTTP/1.1 100")
    c.sock.sendall(data)
    assert json.loads(c.recv().body)["sha"] == sha(data)
    assert bytes.fromhex(s.stats(lambda st: st["req_last"] == n + 1)["last_req_body_wire"]) == data


def test_async_before_a_blocking_one(stack):
    """its quick allow must not be taken for the other's verdict"""
    s = stack(first="agents,mode=async", flt="agent second timeout 2s", front=LOG,
              rules={"default": {"action": "allow", "reason": "guard"}},
              agents={"second": {"rules": [{"match": {}, "behavior": {"delay_ms": 200}, "verdict": {
                  "action": "deny", "reason": "slow"}}]}})
    assert [s.get(f"/bytes/{i}").status for i in range(1, 7)] == [403] * 6
    assert {logged(s, i)["reason"] for i in range(1, 7)} == {"slow"}
    assert s.up.hits == 0


def test_async_under_load(stack):
    import threading
    s = stack(first="agents,mode=async,timeout=100ms", flt="agent second", nbthread=4, agents={"second": {}},
              rules={"rules": [{"match": {"uri_contains": "drop"}, "behavior": {"drop": True}},
                               {"match": {"uri_contains": "slow"}, "behavior": {"delay_ms": 60}}]})
    bad = []

    def run(k):
        c = s.client()
        for i in range(60):
            r = c.get(f"/bytes/{i * 37}?{('drop', 'slow', 'x')[(i + k) % 3]}")
            if r is None or r.status != 200 or r.body != pattern(i * 37):
                bad.append((k, i))
        c.close()
    ts = [threading.Thread(target=run, args=(k,)) for k in range(12)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not bad
    s.stubs["second"].stats(lambda st: st["notifies"] == 720)


# ---- a second try

TWO = "server a1 unix@{tmp}/a.sock\n    server a2 unix@{tmp}/b.sock backup"
SICK = {"rules": [{"match": {"uri_contains": "drop"}, "behavior": {"drop": True}},
                  {"match": {"uri_contains": "abort"}, "behavior": {"abort": True}},
                  {"match": {"uri_contains": "garbage"}, "behavior": {"garbage": True}}],
        "res_rules": [{"match": {"uri_contains": "r-silent"}, "behavior": {"drop": True}}]}


@pytest.mark.parametrize("what", ["drop", "abort", "garbage"])
def test_another_agent_answers(stack, what):
    """the first one is chosen each time, and only the second one is well"""
    s = stack(rules=SICK, servers=TWO, agents={"b": {"default": {"action": "allow", "hdr_set": {"x-by": "b"}}}},
              flt="timeout 300ms fail close request-body hold request-body-max 1m", front=LOG)
    data = pattern(100000)
    for i in range(1, 9):
        r = post(s.client(), f"/echo?{what}", data) if i % 2 else s.get(f"/echo?{what}")
        assert r.status == 200, (i, s.logs()[-600:])
        j, h = echo(r)
        assert h["x-by"] == "b" and j["sha"] == sha(data if i % 2 else b"")
        assert logged(s, i)["agent"] == "agents/a2" and logged(s, i)["error"] == "-"
    assert s.metric("retries") == s.metric("requests") == 8


def test_response_goes_to_another_agent(stack):
    s = stack(rules=SICK, servers=TWO, flt="timeout 300ms fail close response hold", nbthread=1,
              agents={"b": {"res_rules": [{"match": {}, "verdict": {"action": "allow", "res_hdr_set": {"x-by": "b"}}}]}})
    for i in range(4):
        r = s.get("/chunked/50000?r-silent")
        assert (r.status, r.body, r.get("x-by")) == (200, pattern(50000), "b"), i
    assert s.metric("retries") == s.metric("responses") == s.metric("timeouts") == 4
    # and when the connection is lost
    c = s.client()
    c.send("/chunked/50000?r-silent")
    s.stats(lambda st: st["res_last"] == 5)
    s.stop_agent()
    r = c.recv()
    assert (r.status, r.body, r.get("x-by")) == (200, pattern(50000), "b")


def test_only_one_retry(stack):
    s = stack(rules=SICK, servers=TWO, agents={"b": SICK}, flt="timeout 300ms fail close")
    t0 = time.monotonic()
    assert s.get("/bytes/3?drop").status == 503
    assert 0.55 < time.monotonic() - t0 < 2
    assert s.metric("timeouts") == 2 and s.metric("retries") == s.metric("requests") == 1
    s.stats(lambda st: st["notifies"] == 1)
    s.stubs["b"].stats(lambda st: st["notifies"] == 1)


def test_no_retry_of_half_a_body(stack):
    s = stack(servers=TWO, agents={"b": {}}, flt="fail close request-body hold request-body-max 1m")
    c = s.client()
    opened(c, "/echo", 100000)
    c.sock.sendall(pattern(50000))
    s.stats(lambda st: st["bodies"] >= 1)
    s.stop_agent()
    assert c.recv().status == 503
    assert s.metric("retries") == 0 and s.metric("lost") == 1


def test_agent_killed_with_requests_open(stack):
    s = stack(rules={"rules": [{"match": {}, "behavior": {"drop": True}}]}, servers=TWO,
              agents={"b": {"default": {"action": "allow", "hdr_set": {"x-by": "b"}}}}, flt="timeout 5s", nbthread=1)
    cs = [s.client() for _ in range(6)]
    for c in cs:
        c.send("/echo")
    s.stats(lambda st: st["notifies"] == 6)
    s.stop_agent()
    for c in cs:
        r = c.recv()
        assert r.status == 200 and echo(r)[1]["x-by"] == "b"


# ---- res-body on a request verdict

@pytest.mark.parametrize("kind", ["bytes", "chunked", "close", "trailers"])
def test_request_verdict_replaces_the_response(stack, kind):
    s = stack(rules={"default": {"action": "allow", "res_body": "instead", "res_hdr_set": {"x-r": "1"}}},
              flt="response hold")
    c = s.client()
    for n in (0, 10, 300000):
        r = c.get(f"/{kind}/{n}")
        assert (r.status, r.body, r.get("x-r"), r.get("etag")) == (200, b"instead", "1", None), n
        assert r.get("content-length") == "7" and not r.trailers
        if kind == "close":
            c = s.client()
    assert s.up.hits == 3 and s.metric("responses") == 0
    r = c.get("/bytes/500", method="HEAD")
    assert r.status == 200 and r.get("content-length") == "500"
    assert c.get("/status/204").status == 204


def test_replaced_response_of_a_dying_server(stack):
    s = stack(rules={"default": {"action": "allow", "res_body": "instead"}})
    assert s.get("/short/1000").status == 502
