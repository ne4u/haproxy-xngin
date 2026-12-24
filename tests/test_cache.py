"""Verdicts kept for a while under the key of the configuration."""
import json
import time

from lab import pattern, sha
from test_body import post
from test_chain import LOG, logged

KEY = 'cache-key "%[path]"'


def rule(uri, behavior=None, **verdict):
    return {"match": {"uri_contains": uri}, "verdict": {"action": "allow", "cache_ttl": 60, **verdict},
            "behavior": behavior or {}}


def test_replayed(stack):
    s = stack(flt=KEY, front=LOG, nbthread=1, rules={"rules": [
        rule("/bytes/7", reason="fine", score=3, res_hdr_set={"x-r": "1"}, res_hdr_unset=["x-up"]),
        rule("/deny", action="deny", status=451, body="page", content_type="text/x", reason="bad"),
        rule("/stream", {"stream_body_size": 50000}, action="deny", body_stream=True)]})
    for i in range(3):
        r = s.get(f"/bytes/7?{i}")
        assert (r.status, r.get("x-r"), r.get("x-up")) == (200, "1", None)
        v = logged(s, i + 1)
        assert (v["cache"], v["action"], v["reason"], v["score"]) == ("hit" if i else "miss", "allow", "fine", "3")
    for _ in range(3):
        r = s.get("/deny")
        assert (r.status, r.body, r.get("content-type")) == (451, b"page", "text/x")
    for _ in range(3):
        r = s.get("/stream")
        assert r.status == 403 and len(r.body) == 50000
    assert s.metric("requests") == 3
    assert (s.metric("cache_hits"), s.metric("cache_misses"), s.metric("requests")) == (6, 3, 3)


def test_not_kept(stack):
    s = stack(flt=KEY + " request-body hold", rules={"rules": [
        rule("/a", hdr_set={"x": "1"}), rule("/b", hdr_unset=["x"]), rule("/c", req_uri="/bytes/1"),
        rule("/d", req_args="x"), rule("/e", res_body="x"), rule("/f", vars={"x": "1"}),
        rule("/g", action="redirect", location="/x"), rule("/h", cache_ttl=0), rule("/i", action="bogus"),
        rule("/j", {"stream_body_size": 70000}, action="deny", body_stream=True)]})
    for i, c in enumerate("abcdefghij"):
        s.get(f"/{c}")
        s.get(f"/{c}")
        assert s.metric("requests") == 2 * i + 2, c
    assert s.metric("cache_hits") == 0


def test_expires_and_is_dropped(stack):
    drop = {"match": {"uri_contains": "/drop"}, "behavior": {"control": [{"op": "cache-drop", "key": "/bytes/2"}]}}
    s = stack(flt=KEY, rules={"rules": [rule("/bytes/1", cache_ttl=1), drop, rule("/bytes")]})
    for uri in ("/bytes/1", "/bytes/2", "/bytes/3", "/bytes/1", "/bytes/2", "/bytes/3"):
        assert s.get(uri).status == 200
    assert s.metric("requests") == 3
    time.sleep(1.2)
    s.get("/bytes/1")
    assert s.metric("requests") == 4
    s.get("/drop")
    time.sleep(0.2)
    s.get("/bytes/3")
    s.get("/bytes/2")
    assert s.stats(lambda st: st["notifies"] == 6)["last_request"]["uri"] == "/bytes/2"


def test_full(stack):
    """the entry used least recently goes; one that is too large never comes in"""
    s = stack(flt=KEY + " cache-size 4k", nbthread=1, rules={"rules": [
        rule("/big", action="deny", body="x" * 5000), rule("/", action="deny", body="y" * 900)]})
    for uri in ("/1", "/2", "/3", "/1", "/4", "/1", "/big", "/1", "/2"):
        assert s.get(uri).status == 403
    assert s.metric("requests") == 6


def test_body_limit_applies_to_a_hit(stack):
    s = stack(flt=KEY + " request-body hold request-body-max 10k", rules={"rules": [rule("/echo")]})
    assert post(s.client(), "/echo", b"x").status == 200
    data = pattern(9000)
    for chunked in (False, True):
        assert json.loads(post(s.client(), "/echo", data, chunked).body)["sha"] == sha(data)
        assert post(s.client(), "/echo", pattern(60000), chunked).status == 413
    assert s.metric("requests") == 1 and s.up.hits == 3


def test_empty_key_asks(stack):
    s = stack(flt='cache-key "%[req.hdr(x-key)]"', front=LOG, rules={"rules": [rule("/")]})
    for _ in range(2):
        s.get("/bytes/1")
    assert s.metric("requests") == 2 and logged(s)["cache"] == "bypass"
    for _ in range(2):
        s.get("/bytes/1", headers=[("X-Key", "a")])
    assert s.metric("requests") == 3


def test_groups_do_not_share(stack):
    s = stack(flt=KEY, back=f"filter xngin agent second {KEY}", rules={"rules": [rule("/")]},
              agents={"second": {"rules": [rule("/", action="deny")]}})
    for _ in range(3):
        assert s.get("/bytes/1").status == 403
    assert s.metric("requests") == 1 and s.metric("requests", "second") == 1
