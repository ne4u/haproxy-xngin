""""response tap": the agent gets a copy, the client never notices."""
import time

import pytest

from lab import pattern, sha, wait_for

TAP = "response tap response-body-max 8m timeout 1s"
SIZES = [1, 100, 16384, 65536 + 7, 300000, 5000000]


def streams(s, n, **want):
    st = s.stats(lambda st: len(st["res_streams"]) >= n and st["res_open"] == 0)
    for x in st["res_streams"]:
        for k, v in want.items():
            assert x[k] == v, (k, x)
    return st["res_streams"]


@pytest.mark.parametrize("kind", ["bytes", "chunked", "close", "trailers"])
def test_copy_is_exact(stack, kind):
    s = stack(flt=TAP)
    c = s.client()
    for n in SIZES:
        r = c.get(f"/{kind}/{n}")
        assert r.status == 200 and r.complete and r.body == pattern(n) and r.get("etag") == '"abc"'
        if kind == "close":
            c = s.client()
    got = streams(s, len(SIZES), last=True, trunc=False, aborted=False, lasts=1)
    assert [(x["len"], x["sha"]) for x in got] == [(n, sha(pattern(n))) for n in SIZES]
    assert all(x["async"] and x["has_body"] for x in got)
    assert s.get("/bytes/0").body == b""
    last = streams(s, len(SIZES) + 1)[-1]
    assert last["async"] and not last["has_body"]


def test_what_is_not_copied(stack):
    s = stack(flt=TAP)
    c = s.client()
    assert c.get("/bytes/100", method="HEAD").status == 200
    for uri, st in (("/status/204", 204), ("/status/304", 304)):
        assert c.get(uri).status == st
    assert c.get("/hints/10").status == 200
    got = streams(s, 1)
    assert [x["uri"] for x in got] == ["/hints/10"]


def test_agent_stalls_or_denies_or_leaves(stack):
    """none of it reaches the client, not even as a delay"""
    s = stack(rules={"res_rules": [
        {"match": {"uri_contains": "deny"}, "behavior": {"early": True},
         "verdict": {"action": "deny", "res_hdr_set": {"X-No": "1"}}},
        {"match": {"uri_contains": "slow"}, "behavior": {"delay_ms": 3000}},
        {"match": {"uri_contains": "stream"}, "behavior": {"early": True, "stream_body": "x"},
         "verdict": {"action": "deny", "body_stream": 1}},
        {"match": {"uri_contains": "drop"}, "behavior": {"drop": True}}]}, flt=TAP, nbthread=1)
    t0 = time.monotonic()
    for what in ("deny", "stream", "drop", "slow"):
        r = s.get(f"/bytes/3000000?{what}")
        assert r.status == 200 and r.body == pattern(3000000) and r.get("x-no") is None
    assert time.monotonic() - t0 < 3


def test_agent_dies_during_a_copy(stack):
    s = stack(flt=TAP, nbthread=1)
    c = s.client()
    c.send("/gated/3000000")
    s.stats(lambda st: any(x["len"] > 1000000 for x in st["res_streams"]))
    s.stop_agent()
    s.up.gate.set()
    r = c.recv()
    assert r.status == 200 and r.body == pattern(3000000)


def test_agent_dies_and_the_server_stalls(stack):
    """the timer of a copy that is gone must not keep the stream awake"""
    s = stack(flt=TAP, nbthread=1, back="timeout server 30s")
    c = s.client()
    c.send("/gated/100000")
    s.stats(lambda st: st["res_streams"] and st["res_streams"][0]["len"] == 50000)
    s.stop_agent()
    time.sleep(11)
    assert s.up.sent and "Uptime" in s.cli("show info")
    s.up.gate.set()
    assert c.recv().body == pattern(100000)


def test_silent_streams_do_not_cost_the_connection(stack):
    """longer than the agents' "timeout server", which is for dead ones"""
    s = stack(flt=TAP + " request-body hold", nbthread=1, back="timeout server 30s", agent_be="timeout server 2s")
    c = s.client()
    c.send("/gated/100000")
    s.stats(lambda st: st["res_streams"] and st["res_streams"][0]["len"] == 50000)
    up = s.client()
    up.sock.sendall(b"POST /echo HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\nabcde")
    time.sleep(5)
    st = s.stats()
    assert st["conns"] == 1 and st["pings"] >= 3 and not st["res_streams"][0]["last"]
    up.sock.sendall(b"fghij")
    s.up.gate.set()
    assert up.recv().status == 200
    assert c.recv().body == pattern(100000)
    assert streams(s, 2, last=True, trunc=False)


@pytest.mark.parametrize("kind", ["bytes", "chunked"])
@pytest.mark.parametrize("n,cut", [(200000, False), (200001, True), (3000000, True)])
def test_cap(stack, kind, n, cut):
    s = stack(flt="response tap response-body-max 200000")
    r = s.get(f"/{kind}/{n}")
    assert r.body == pattern(n)
    got = streams(s, 1, last=True, trunc=cut, lasts=1)[0]
    assert (got["len"], got["sha"]) == (200000, sha(pattern(n)[:200000]))


def test_cut_after_ten_seconds(stack):
    s = stack(flt=TAP)
    c = s.client()
    c.send("/gated/100000")
    st = s.stats(lambda st: st["res_streams"] and st["res_streams"][0]["len"] == 50000)
    assert not st["res_streams"][0]["last"]
    time.sleep(8)
    assert not s.stats()["res_streams"][0]["last"]
    wait_for(lambda: s.stats()["res_streams"][0]["trunc"], what="the copy to be cut")
    s.up.gate.set()
    assert c.recv().body == pattern(100000)
    assert streams(s, 1, lasts=1)[0]["len"] == 50000


def test_aborts(stack):
    """whichever side goes away, the agent hears of it"""
    s = stack(flt=TAP)
    r = s.get("/short/400000")
    assert r.status == 200 and not r.complete
    c = s.client(rcvbuf=4096)
    c.send("/bytes/8000000")
    s.stats(lambda st: len(st["res_streams"]) == 2 and st["res_streams"][1]["len"] > 0)
    c.close()
    streams(s, 2, aborted=True, last=False)


@pytest.mark.parametrize("rules", [{"no_resp_cap": True}, {"drop_caps": 2}, {"drop_caps": 1}])
def test_agent_without_the_capability(stack, rules):
    s = stack(rules=rules, flt=TAP)
    for _ in range(3):
        assert s.get("/bytes/1000").body == pattern(1000)
    st = s.stats(lambda st: st["notifies"] == 3)
    assert st["res_notifies"] == 0


def test_hold_without_the_capability(stack):
    s = stack(rules={"no_resp_cap": True}, flt="response hold fail close timeout 1s")
    for _ in range(3):
        assert s.get("/bytes/100000").body == pattern(100000)
    assert s.stats(lambda st: st["notifies"] == 3)["res_notifies"] == 0


def test_request_verdict_still_counts(stack):
    s = stack(rules={"rules": [{"match": {"uri_contains": "no"}, "verdict": {"action": "deny"}}],
                     "default": {"action": "allow", "res_hdr_set": {"X-A": "1"}}}, flt=TAP)
    assert s.get("/bytes/9?no").status == 403
    r = s.get("/bytes/9")
    assert r.status == 200 and r.get("x-a") == "1"
    assert len(streams(s, 1)) == 1


def test_many_at_once(stack):
    """streams limited by the agent: requests come first, copies are skipped"""
    s = stack(rules={"hello_seq": [{"max_streams": 8}] * 4}, flt=TAP, nbthread=1)
    conns = [s.client() for _ in range(12)]
    for i, c in enumerate(conns):
        c.send("/gated/200000")
        assert c.more()
    st = s.stats(lambda st: st["res_open"] == 4)
    s.up.gate.set()
    for c in conns:
        assert c.recv().body == pattern(200000)
    assert s.stats(lambda st: st["res_open"] == 0)["res_open_max"] == 4
