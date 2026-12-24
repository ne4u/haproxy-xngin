"""What the agent is shown, and what happens to heads and ranges it cannot be."""
import subprocess

import pytest

import lab
from lab import pattern, wait_for
from test_body import post
from test_chain import LOG, logged


def test_header_lists(stack):
    s = stack(flt="header-exclude cookie,X-Secret ja4h-inspect response hold request-body hold", rules={
        "default": {"action": "allow"}})
    sent = [("Cookie", "a=1"), ("X-Secret", "2"), ("X-Open", "3")]
    assert s.get("/bytes/5", headers=sent).status == 200
    st = s.stats(lambda st: st["res_notifies"] == 1)
    got = st["last_request"]
    assert dict(got["headers"]) == {"host": "test.example", "x-open": "3"}
    assert got["ja4h"].startswith("ge11cn03") and "ja4h-raw" not in got
    assert dict(st["last_response"]["kvs"]["req-headers"]) == {"host": "test.example", "x-open": "3"}


def test_header_include_keeps_the_coding(stack):
    s = stack(flt="header-include x-open header-include etag,x-more header-exclude x-more response hold request-body hold")
    assert post(s.client(), "/bytes/5", b"abc", headers="Content-Encoding: br\r\nX-Open: 3\r\nX-More: 4\r\n").status == 200
    st = s.stats(lambda st: st["res_notifies"] == 1)
    assert dict(st["last_request"]["headers"]) == {"content-encoding": "br", "x-open": "3"}
    res = st["last_response"]["kvs"]
    assert dict(res["headers"]) == {"etag": '"abc"'} and res["content-type"] == "text/plain"
    assert dict(res["req-headers"]) == {"x-open": "3"}


HUGE = [("X-A", "a" * 6000), ("X-Small", "1"), ("X-B", "b" * 7000), ("X-A", "c" * 6500)]


@pytest.mark.parametrize("policy", ["deny", "pass", "trim"])
def test_head_oversize(stack, policy):
    s = stack(flt=f"head-oversize {policy}", glob="tune.bufsize 65536", front=LOG)
    r = s.get("/echo", headers=HUGE)
    assert r.status == (400 if policy == "deny" else 200)
    assert logged(s)["error"] == "head-oversize" and s.metric("head_oversize") == 1
    if policy != "trim":
        assert s.get("/bytes/1").status == 200
        assert s.stats(lambda st: st["notifies"] == 1)["last_request"]["uri"] == "/bytes/1"
        return
    got = s.stats(lambda st: st["notifies"] == 1)["last_request"]
    assert got["headers-truncated"] is True and got["headers-dropped"] == "x-b"
    assert [(k, len(v)) for k, v in got["headers"]] == [("host", 12), ("x-a", 6000), ("x-small", 1), ("x-a", 6500)]


def test_trim_gives_up(stack):
    s = stack(flt="head-oversize trim request-body hold", glob="tune.bufsize 65536")
    r = post(s.client(), "/echo", b"x", headers="Content-Type: " + "x" * 17000 + "\r\nX-A: 1\r\n")
    assert r.status == 400 and s.metric("requests") == 0


def test_async_step_over_the_limit_is_shed(stack):
    s = stack(first="agents,mode=async", glob="tune.bufsize 65536", nbthread=1)
    for _ in range(4):
        s.get("/bytes/1")
    n, shed = s.metric("async"), s.metric("shed")
    assert s.get("/echo", headers=HUGE).status == 200
    assert s.metric("async") == n and s.metric("shed") == shed + 1


@pytest.mark.parametrize("policy,fail,want", [
    ("strip", "close", (200, 1000)), ("pass", "close", (206, 10)), ("fail", "close", (503, 0)), ("fail", "open", (206, 10))])
def test_ranges_under_a_hold(stack, policy, fail, want):
    s = stack(flt=f"response hold response-range {policy} fail {fail}", front=LOG)
    s.up.pages["/page"] = (["Accept-Ranges: bytes"], pattern(1000))
    r = s.get("/page", headers=[("Range", "bytes=10-19")])
    assert (r.status, len(r.body)) == want
    assert s.metric("responses") == (1 if policy == "strip" else 0)
    assert logged(s)["error"] == ("range" if policy == "fail" else "-")
    assert s.get("/page").body == pattern(1000)                 # a whole one is inspected
    s.stats(lambda st: st["res_notifies"] == (2 if policy == "strip" else 1))


@pytest.mark.parametrize("mode", ["hold", "tap"])
def test_response_types(stack, mode):
    s = stack(flt=f"response {mode} response-types text/HTML,application/json", nbthread=1)
    types = {"/a": "text/html; charset=x", "/b": "TEXT/html ;x", "/c": "application/JSON", "/no": "text/css",
             "/no2": "text/htmlx", "/no3": None}
    for path, t in types.items():
        s.up.pages[path] = ([], b"x", t)
    s.get("/bytes/1")                           # opens the connection
    for path in types:
        assert s.get(path).body == b"x"
    st = s.stats(lambda st: st["res_notifies"] == 3)
    assert st["last_response"]["kvs"]["uri"] == "/c"


def test_response_agent(stack):
    s = stack(flt="response-agent second,fail=open,timeout=300ms response hold timeout 5s",
              agents={"second": {"res_rules": [{"match": {"uri_contains": "no"}, "verdict": {"action": "deny"}},
                                               {"match": {"uri_contains": "drop"}, "behavior": {"drop": True}}]}})
    assert s.get("/bytes/9").status == 200 and s.get("/bytes/9?no").status == 403
    assert s.get("/bytes/9?drop").status == 200
    assert s.metric("responses") == 0 and s.metric("retries", "second") == 1
    assert s.metric("responses", "second") == 3 and s.metric("requests") == 3


def test_tap_outcome_and_metrics(stack):
    s = stack(flt="response tap response-body-max 1000", front=LOG, nbthread=1)
    for uri in ("/bytes/100", "/bytes/100", "/bytes/5000", "/bytes/0"):
        assert s.get(uri).status == 200
    assert [logged(s, i)["tap"] for i in (2, 3, 4)] == ["done", "trunc_cap", "done"]
    assert s.metric("tap_sent") + s.metric("tap_dropped") == 4 and s.metric("tap_trunc_cap") == 1
    assert s.metric("conns") == 1
    s.stop_agent()
    wait_for(lambda: s.metric("conns") == 0)


@pytest.mark.parametrize("flt,why", [
    ("agent nobody", "no backend named 'nobody'"), ("agent up", "must use 'mode tcp'"),
    ("agent agents,peers=nobody", "for 'peers='"), ("agent agents,mode=maybe", "unexpected 'mode=maybe'"),
    ("agent agents,timeout=0", "invalid timeout"), ("agent agents,fail", "expects '='"),
    ("response-agent agents,mode=async", "unexpected 'mode=async'"), ("agent agents cache-key x", "needs a single 'agent'"),
    ("cache-size 1m", "without 'cache-key'"), ("header-include a,,b", "separated by commas"),
    ("head-oversize maybe", "unexpected 'head-oversize maybe'"), ("tls-deny x", "no 'ssl' bind line"),
    ("agent agents,control-rate=5 agent agents,control-rate=6", "another 'control-rate'")])
def test_configuration_errors(tmp_path, flt, why):
    cfg = tmp_path / "c.cfg"
    cfg.write_text(f"""
defaults
    mode http
    timeout connect 1s
    timeout client 1s
    timeout server 1s
frontend fe
    bind 127.0.0.1:{lab.free_port()}
    filter xngin agent agents {flt}
    default_backend up
backend up
    server s 127.0.0.1:9
backend agents
    mode tcp
    server a 127.0.0.1:9
""")
    p = subprocess.run([lab.HAPROXY, "-c", "-f", str(cfg)], capture_output=True, text=True)
    assert p.returncode == 1 and why in p.stderr, p.stderr
