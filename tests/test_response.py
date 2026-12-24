import gzip
import signal
import threading
import time

import pytest

from lab import pattern, sha, wait_for

HOLD = "response hold timeout 3s response-body-max 8m"
# around what a buffer and a large one hold: a body moves on when it outgrows them
SIZES = [0, 1, 100, 14900, 15000, 15100, 15200, 15300, 16384, 65536 + 7, 129700, 129800, 129900, 130000,
         131072, 300000, 5000000]
# the size of HAProxy's own buffers: none are large
LARGE = ["", "tune.bufsize.large 16384"]


def slow_verdict(ms, **verdict):
    return {"res_rules": [{"match": {}, "behavior": {"delay_ms": ms},
                           "verdict": {"action": "allow", **verdict}}]}


@pytest.mark.parametrize("large", LARGE)
@pytest.mark.parametrize("kind", ["bytes", "chunked", "close"])
def test_released_byte_identical(stack, kind, large):
    s = stack(flt=HOLD, glob=large)
    for n in SIZES:
        r = s.get(f"/{kind}/{n}")
        assert r.status == 200 and r.complete and r.body == pattern(n), (n, len(r.body))
        assert r.get("etag") == '"abc"'
    st = s.stats(lambda st: st["verdicts"] == 2 * len(SIZES))
    assert st["res_notifies"] == len(SIZES) and st["res_open"] == 0
    got = [(x["len"], x["sha"]) for x in st["res_streams"] if x["len"]]
    assert got == [(n, sha(pattern(n))) for n in SIZES if n]
    assert st["aborts"] == 0


@pytest.mark.parametrize("n", [100, 200000, 3000000])
@pytest.mark.parametrize("kind", ["bytes", "chunked", "close"])
def test_nothing_reaches_the_client_before_the_verdict(stack, kind, n):
    s = stack(rules=slow_verdict(700), flt=HOLD)
    c = s.client()
    c.send(f"/{kind}/{n}")
    # the agent has the whole body, so all of it went through HAProxy
    s.stats(lambda st: any(x["last"] and x["len"] == n for x in st["res_streams"]))
    assert c.silent(0.3)
    r = c.recv()
    assert r.t_first >= 0.65 and r.complete and r.body == pattern(n)


def test_denied_after_the_whole_body(stack):
    s = stack(rules={"res_rules": [{"match": {"body_contains": "%07x" % 2999992}, "verdict": {
        "action": "deny", "status": 406, "body": "leak", "content_type": "text/html",
        "res_hdr_set": {"X-Leak": "1"}}}]}, flt=HOLD)
    c = s.client()
    r = c.get("/bytes/3000000")         # the marker is in its last bytes
    assert (r.status, r.body, r.get("content-type")) == (406, b"leak", "text/html")
    assert r.get("etag") is None and r.get("x-up") is None and r.get("x-leak") == "1"
    r = c.get("/bytes/2000000")         # same connection, no marker
    assert r.status == 200 and r.body == pattern(2000000)


@pytest.mark.parametrize("kind", ["bytes", "chunked", "close", "trailers"])
@pytest.mark.parametrize("n", [0, 10, 500000])
def test_rewritten(stack, kind, n):
    new = "masked " * 1500
    s = stack(rules={"res_default": {
        "action": "allow", "res_body": new, "res_hdr_set": {"X-Masked": "1"},
        "res_hdr_unset": ["X-Up"], "vars": {"rr": "m"}}}, flt=HOLD,
        front="http-after-response set-header x-var %[var(txn.xngin.rr)]")
    c = s.client()
    r = c.get(f"/{kind}/{n}")
    assert r.status == 200 and r.complete and r.body == new.encode()
    assert r.get("content-length") == str(len(new)) and r.trailers == []
    assert r.get("etag") is None and r.get("x-up") is None and r.get("x-masked") == "1"
    if kind != "close":
        assert c.get("/bytes/5").body == new.encode()


def test_rewritten_to_nothing(stack):
    s = stack(rules={"res_default": {"action": "allow", "res_body": ""}}, flt=HOLD)
    c = s.client()
    for u in ("/bytes/100000", "/chunked/100", "/bytes/0"):
        r = c.get(u)
        assert r.status == 200 and r.complete and r.body == b"" and r.get("content-length") == "0"


def test_header_edits_on_release(stack):
    s = stack(rules={"res_default": {
        "action": "allow", "res_hdr_set": {"X-Up": "2", "Content-Length": "3"},
        "res_hdr_unset": ["ETag"]}}, flt=HOLD)
    r = s.get("/bytes/200000")
    assert r.body == pattern(200000) and r.get("x-up") == "2" and r.get("etag") is None


@pytest.mark.parametrize("large", LARGE)
def test_large_header_edits(stack, large):
    """a body that fills the buffer makes room for the agent's headers"""
    s = stack(flt=HOLD, glob=large, rules={"res_default": {
        "action": "allow", "res_hdr_set": {"X-Big": "b" * 9000, "X-Two": "2"}}})
    for kind in ("bytes", "chunked", "close"):
        for n in (10, 9000, 14000, 15000, 15200, 40000, 129800, 200000):
            r = s.get(f"/{kind}/{n}")
            assert r.status == 200 and r.complete and r.body == pattern(n), (kind, n)
            assert (r.get("x-big"), r.get("x-two")) == ("b" * 9000, "2")


@pytest.mark.parametrize("large", LARGE)
def test_trailers_survive(stack, large):
    s = stack(flt=HOLD, glob=large)
    for n in (0, 9, 15000, 15200, 129800, 400000):
        r = s.get(f"/trailers/{n}")
        assert r.complete and r.body == pattern(n) and r.trailers == [("x-sum", "42")], n


def test_bodyless(stack):
    s = stack(rules={"res_default": {"action": "allow", "res_body": "no",
                                     "res_hdr_set": {"X-Seen": "1"}}}, flt=HOLD)
    c = s.client()
    r = c.get("/bytes/123456", method="HEAD")
    assert r.status == 200 and r.get("content-length") == "123456" and r.get("x-seen") == "1"
    for code in (204, 304):
        r = c.get(f"/status/{code}")
        assert r.status == code and r.get("x-seen") == "1"
    assert c.get("/bytes/7").body == b"no"


def test_many_tiny_trailers_survive(stack):
    s = stack(flt=HOLD)
    r = s.get("/tiny/90000")
    assert r.body == pattern(90000) and r.trailers == [(f"t{i}", "") for i in range(90)]


def test_response_notify(stack):
    """the URI is the client's, whatever the rules made of it since"""
    s = stack(flt=HOLD, front="http-request set-path /bytes/77\n    option dontlognull")
    assert len(s.get("/some/where?q=1").body) == 77
    kv = s.stats(lambda st: st["res_notifies"] == 1)["last_response"]["kvs"]
    assert kv["uri"] == "/some/where?q=1" and kv["method"] == "GET" and kv["status"] == 200
    assert kv["content-length"] == 77 and kv["content-type"] == "text/plain"
    assert kv["src-ip"] == "127.0.0.1"


def test_response_only_when_enabled(stack):
    s = stack()
    assert s.get("/bytes/300000").body == pattern(300000)
    assert s.stats()["res_notifies"] == 0


@pytest.mark.parametrize("kind", ["bytes", "chunked", "close"])
def test_over_cap_passes_uninspected(stack, kind):
    s = stack(rules={"res_default": {"action": "deny"}},
              flt="response hold response-body-max 100k")
    r = s.get(f"/{kind}/4000000")
    assert r.status == 200 and r.complete and r.body == pattern(4000000)
    # a declared length is never offered; the others are given up midway
    st = s.stats(lambda st: st["aborts"] == (kind != "bytes"))
    assert st["res_notifies"] == (kind != "bytes")
    assert s.get(f"/{kind}/50000").status == 403


@pytest.mark.parametrize("mode,status", [("open", 200), ("close", 503)])
@pytest.mark.parametrize("kind", ["bytes", "chunked", "close"])
def test_over_cap_fails(stack, kind, mode, status):
    s = stack(flt=f"response hold response-body-max 100k response-oversize fail fail {mode}")
    r = s.get(f"/{kind}/1000000")
    assert r.status == status and r.complete
    if status == 200:
        assert r.body == pattern(1000000)


@pytest.mark.parametrize("mode,status", [("open", 200), ("close", 503)])
def test_response_fail_policy(stack, mode, status):
    s = stack(rules={"res_rules": [
        {"match": {"uri_contains": "drop"}, "behavior": {"drop": True}},
        {"match": {"uri_contains": "none"}, "verdict": {"action": None}},
        {"match": {"uri_contains": "stall"}, "behavior": {"stall": True}}]},
        flt=f"response hold response-body-max 8m timeout 400ms fail {mode}")
    for what in ("drop", "none", "stall"):
        r = s.get(f"/bytes/700000?{what}")
        assert r.status == status, what
        if status == 200:
            assert r.body == pattern(700000)


def test_agent_lost_mid_hold(stack):
    s = stack(rules={"res_rules": [{"match": {}, "behavior": {"drop": True}}]},
              flt="response hold response-body-max 8m timeout 10s fail open", nbthread=1)
    c = s.client()
    c.send("/gated/3000000")
    s.stats(lambda st: any(x["len"] > 1000000 for x in st["res_streams"]))
    s.stop_agent()
    time.sleep(0.3)
    s.up.gate.set()
    r = c.recv()
    assert r.status == 200 and r.complete and r.body == pattern(3000000)


@pytest.mark.parametrize("n", [3000, 900000])
def test_upstream_dies_mid_body(stack, n):
    s = stack(flt=HOLD)
    r = s.get(f"/short/{n}")
    assert r.status == 502 and b"0000008" not in r.body


@pytest.mark.parametrize("n", [3000, 900000])
def test_upstream_goes_silent_mid_body(stack, n):
    """the server timeout ends the analysis: nothing held may escape"""
    s = stack(flt=HOLD, back="timeout server 700ms")
    r = s.get(f"/stall/{n}")
    assert r.status == 504 and b"0000008" not in r.body
    assert r.t_first > 0.5


@pytest.mark.parametrize("action,status", [("deny", 403), ("allow", 200)])
def test_early_verdict(stack, action, status):
    s = stack(rules={"res_rules": [{"match": {}, "verdict": {"action": action},
                                    "behavior": {"early": True}}]}, flt=HOLD)
    c = s.client()
    c.send("/gated/600000")
    if action == "deny":
        r = c.recv()                    # with half of the body still to come
        assert r.status == 403
    else:
        assert c.more()                 # the first half flows already
        s.up.gate.set()
        r = c.recv()
        assert r.status == 200 and r.complete and r.body == pattern(600000)


def test_released_midway(stack):
    """over the limit with a part held, and the server silent at that point"""
    s = stack(flt="response hold response-body-max 50000")
    for n in (110000, 200000, 600000):
        s.up.gate.clear()
        c = s.client()
        c.send(f"/gated/{n}")
        assert c.more()
        s.up.gate.set()
        r = c.recv()
        assert r.status == 200 and r.complete and r.body == pattern(n), n
        c.close()


@pytest.mark.parametrize("large", LARGE)
def test_held_behind_an_interim_response(stack, large):
    s = stack(flt=HOLD, glob=large)
    c = s.client()
    for n in (9, 15200, 40000, 129800, 300000):
        r = c.get(f"/hints/{n}")
        assert r.status == 200 and r.complete and r.body == pattern(n), n


def test_early_rewrite_waits_for_the_original(stack):
    s = stack(rules={"res_rules": [{"match": {}, "verdict": {"action": "allow", "res_body": "new"},
                                    "behavior": {"early": True}}]}, flt=HOLD)
    c = s.client()
    c.send("/gated/600000")
    s.stats(lambda st: st["verdicts"] == 2)
    assert c.silent(0.3)
    s.up.gate.set()
    assert c.recv().body == b"new"
    assert c.get("/bytes/9").body == b"new"


@pytest.mark.parametrize("kind", ["bytes", "chunked", "close"])
def test_slow_client(stack, kind):
    s = stack(flt=HOLD, nbthread=1)
    c = s.client(rcvbuf=4096)
    c.send(f"/{kind}/6000000")
    time.sleep(0.8)
    t0 = time.monotonic()
    assert s.get("/bytes/10").status == 200     # others are not held up
    assert time.monotonic() - t0 < 1
    r = c.recv()
    assert r.complete and r.body == pattern(6000000)


@pytest.mark.parametrize("kind", ["chunked", "close"])
def test_slow_client_over_cap(stack, kind):
    """released midway: the stored part must go out ahead of the live part,
    and the store must not grow meanwhile"""
    s = stack(flt="response hold response-body-max 1m", nbthread=1)
    c = s.client(rcvbuf=4096)
    before = s.rss_kb()
    c.send(f"/{kind}/40000000")
    time.sleep(1.5)
    assert s.up.sent < 12000000 and s.rss_kb() - before < 20000
    r = c.recv()
    assert r.complete and sha(r.body) == sha(pattern(40000000))


def test_client_gone_mid_hold(stack):
    s = stack(rules=slow_verdict(300), flt=HOLD, nbthread=1)
    for i in range(6):
        c = s.client()
        c.send("/gated/800000" if i % 2 else "/bytes/800000")
        time.sleep(0.1)
        c.close()
    s.up.gate.set()
    r = s.get("/bytes/900000")
    assert r.status == 200 and r.body == pattern(900000)


def test_compression_after_inspection(stack):
    s = stack(rules={"res_rules": [{"match": {"uri_contains": "rw"}, "verdict": {
        "action": "allow", "res_body": "abc" * 3000}}]}, flt=HOLD,
        front="filter compression\n    compression algo gzip\n    compression type text/plain")
    c = s.client()
    for u, want in (("/bytes/700000", pattern(700000)), ("/bytes/9?rw", b"abc" * 3000),
                    ("/chunked/700000", pattern(700000))):
        r = c.get(u, headers=[("Accept-Encoding", "gzip")])
        assert r.complete and r.get("content-encoding") == "gzip"
        assert gzip.decompress(r.body) == want
    st = s.stats(lambda st: st["res_notifies"] == 3)
    assert st["res_streams"][0]["sha"] == sha(pattern(700000))  # inspected in the clear


def test_concurrent_mixed_load(stack):
    s = stack(rules={
        "rules": [{"match": {"uri_contains": "qdeny"}, "verdict": {"action": "deny"}}],
        "res_rules": [
            {"match": {"uri_contains": "rdeny"}, "verdict": {"action": "deny", "status": 410}},
            {"match": {"uri_contains": "rw"}, "verdict": {"action": "allow", "res_body": "new"}}]},
        flt=HOLD.replace("3s", "20s"), nbthread=4)
    errs, done = [], []

    def run(k):
        try:
            c = s.client()
            for i in range(25):
                n = (k * 7919 + i * 104729) % 400000
                kind = ("bytes", "chunked")[i % 2]
                want = ((200, pattern(n)), (403, b""), (410, b""), (200, b"new"))[(i + k) % 4]
                tag = ("ok", "qdeny", "rdeny", "rw")[(i + k) % 4]
                r = c.get(f"/{kind}/{n}?{tag}")
                assert r.complete and (r.status, r.body) == want, (k, i, tag, n, r.status, len(r.body))
                done.append(1)
        except Exception as e:
            errs.append(repr(e)[:300])
    ts = [threading.Thread(target=run, args=(k,)) for k in range(24)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errs and len(done) == 24 * 25
    st = s.stats(lambda st: st["notifies"] == 600 + 450)        # 150 stop at the request
    assert st["conns"] <= 4 and st["aborts"] == 0


def test_soft_stop_lets_held_responses_finish(stack):
    s = stack(rules=slow_verdict(1200), flt=HOLD, nbthread=1)
    c = s.client()
    c.send("/bytes/500000")
    s.stats(lambda st: any(x["last"] for x in st["res_streams"]))
    s.proc.send_signal(signal.SIGUSR1)
    r = c.recv()
    assert r.status == 200 and r.body == pattern(500000)
    c.close()
    wait_for(lambda: s.proc.poll() is not None, 5, "the old process to end")


def test_quick_start_then_silence(stack):
    """what came quickly waits for more of itself, but not for long"""
    s = stack(flt="response hold timeout 300ms response-body-max 8m", back="timeout server 900ms")
    for i, n in enumerate((20000, 60000)):
        got = []
        t = threading.Thread(target=lambda: got.append(s.get(f"/stall/{n}")))
        t.start()
        t0 = time.monotonic()
        s.stats(lambda st: st["body_bytes"] == (10000, 40000)[i])
        assert time.monotonic() - t0 < 0.8
        t.join()
        assert got[0].status == 504, n
