"""What a verdict changes: targets, bodies, cookies, and pages of any size."""
import json
import socket
import subprocess
import threading
import time

import pytest

from lab import pattern, sha, wait_for
from test_body import opened, post

REQ = "request-body hold request-body-max 4m timeout 2s"
RES = "response hold response-body-max 4m timeout 2s"
SIZES = [0, 1, 15000, 16384, 20000, 300000, 3000000]


def req(verdict, **behavior):
    return {"rules": [{"match": {}, "verdict": verdict, "behavior": behavior}]}


def res(verdict, **behavior):
    return {"res_rules": [{"match": {}, "verdict": verdict, "behavior": behavior}]}


def echo(r):
    assert r.status == 200, r.status
    e = json.loads(r.body)
    e["h"] = dict(e["headers"])
    return e


# ---- the request's target

@pytest.mark.parametrize("uri,edit,want", [
    ("/echo?a=1", {"req_args": "b=2&c=%20"}, "/echo?b=2&c=%20"),
    ("/echo", {"req_args": "b=2"}, "/echo?b=2"),
    ("/echo?a=1", {"req_args": ""}, "/echo"),
    ("/echo?a=1", {"req_args": "b 2"}, "/echo?a=1"),
    ("/echo?a=1", {"req_args": "b\r\nX: y"}, "/echo?a=1"),
    ("/echo?a=1", {"req_args": "b#c"}, "/echo?a=1"),
    ("/x?a=1", {"req_uri": "/echo"}, "/echo?a=1"),
    ("/x?a=1", {"req_uri": "/echo?"}, "/echo"),
    ("/x?a=1", {"req_uri": "/echo?b=2?3"}, "/echo?b=2?3"),
    ("/echo?a=1", {"req_uri": "echo"}, "/echo?a=1"),
    ("/echo?a=1", {"req_uri": ""}, "/echo?a=1"),
    ("/echo?a=1", {"req_uri": "/y z", "req_args": "b=2"}, "/echo?a=1"),
    ("/x", {"req_uri": "/echo?b", "req_args": "c=2"}, "/echo?b"),
])
def test_target(stack, uri, edit, want):
    s = stack(rules={"default": {"action": "allow", **edit}}, flt="response hold")
    c = s.client()
    for target in (uri, "http://test.example" + uri):
        assert echo(c.get(target))["uri"].replace("http://test.example", "") == want
    # the agent hears of the response by the name the client used
    st = s.stats(lambda st: st["res_notifies"] == 2)
    assert st["res_streams"][0]["uri"] == uri


# ---- a new request body

@pytest.mark.parametrize("size", [0, 1, 200000])
@pytest.mark.parametrize("new", [0, 5, 15000])
def test_request_body_replaced(stack, size, new):
    body, new = pattern(size), "y" * new
    s = stack(rules=req({"action": "allow", "req_body": new, "hdr_set": {"X-A": "1"}}), flt=REQ)
    c = s.client()
    for kw in ({}, {"headers": "Expect: 100-continue\r\n"}, {"chunked": True}, {"chunked": True, "trailers": "X-T: 1\r\n"}):
        if not body and not kw.get("chunked"):
            continue                    # no body at all: nothing is held
        e = echo(post(c, "/echo", body, **kw))
        assert (e["body"], e["sha"]) == (len(new), sha(new.encode()))
        assert e["h"]["content-length"] == str(len(new)) and "transfer-encoding" not in e["h"]
        assert e["h"]["x-a"] == "1" and e["trailers"] == []


@pytest.mark.parametrize("early", [False, True, "body"])
@pytest.mark.parametrize("n", SIZES)
def test_request_body_streamed(stack, n, early):
    s = stack(rules=req({"action": "allow", "body_stream": 1, "req_body": "ignored"},
                        stream_body_size=n, early=early), flt=REQ)
    c = s.client()
    for body in (b"q", pattern(700000)):
        e = echo(c.get("/echo", method="POST", body=body))
        assert (e["body"], e["sha"]) == (n, sha(pattern(n)))
        assert e["h"]["content-length"] == str(n)


def test_replacement_waits_for_the_whole_upload(stack):
    s = stack(rules=req({"action": "allow", "req_body": "new"}, early=True), flt=REQ)
    c = s.client()
    opened(c, "/echo", 100000)
    c.sock.sendall(b"z" * 60000)
    assert c.silent(0.6) and s.up.heads == 0
    c.sock.sendall(b"z" * 40000)
    assert echo(c.recv())["body"] == 3
    # what the client then sends on the connection is a new request
    assert echo(c.get("/echo", method="POST", body=b"abc"))["sha"] == sha(b"new")


@pytest.mark.parametrize("edit,status", [({"req_body": "x"}, 200), ({"body_stream": 1}, 503)])
def test_replacement_without_a_held_body(stack, edit, status):
    s = stack(rules=req({"action": "allow", **edit}, **({"stream_body": "x"} if status == 503 else {})),
              flt="fail open timeout 2s")
    r = s.get("/echo", method="POST", body=b"original")
    assert r.status == status
    if status == 200:
        assert json.loads(r.body)["sha"] == sha(b"original") and "req-body ignored" in s.logs()


# ---- an agent that commits itself, then fails to deliver

FAILURES = {
    "never ends": dict(stream_body="part", stream_stop_before_last=True),
    "aborts": dict(stream_body_size=60000, stream_abort_after=2),
    "leaves": dict(stream_body_size=60000, stream_close_after=2),
    "changes its mind": dict(stream_body_size=60000, stream_stop_before_last=True,
                             verdict2={"action": "allow"}),
    "exceeds": dict(stream_body_size=4 * 1024 * 1024 + 1),
}


@pytest.mark.parametrize("mode", ["open", "close"])
@pytest.mark.parametrize("what", FAILURES)
def test_failed_stream_never_passes(stack, what, mode):
    flt = f"{REQ} response hold response-body-max 4m timeout 700ms fail {mode}"
    v = {"allow": {"action": "allow", "body_stream": 1},
         "deny": {"action": "deny", "status": 451, "body_stream": 1, "body": "inline",
                  "content_type": "text/html",
                  "res_hdr_set": {"X-R": "1", "Content-Language": "en", "ETag": "z"}}}
    s = stack(rules={
        "rules": [{"match": {"uri_contains": f"?q{a}"}, "verdict": v[a], "behavior": FAILURES[what]} for a in v],
        "res_rules": [{"match": {"uri_contains": f"?s{a}"}, "verdict": v[a], "behavior": FAILURES[what]} for a in v]},
        flt=flt)
    for side in "qs":
        r = s.get(f"/echo?{side}allow", method="POST", body=b"original")
        assert (r.status, r.body) == (503, b""), (side, "allow")
        r = s.get(f"/echo?{side}deny", method="POST", body=b"original")
        assert (r.status, r.body) == (451, b""), (side, "deny")
        assert r.get("x-r") == "1"
        assert not any(r.get(h) for h in ("content-language", "etag", "content-type"))
    assert s.up.hits == 2               # those whose response was replaced
    # each stream ends once; other streams of the connection live on
    assert s.get("/echo?fine").status == 200


# ---- pages

@pytest.mark.parametrize("n", SIZES)
@pytest.mark.parametrize("side", ["request", "response"])
def test_streamed_page(stack, side, n):
    v = {"action": "deny", "status": 451, "body_stream": 1, "content_type": "text/html",
         "res_hdr_set": {"X-R": "1"}}
    rules = (req if side == "request" else res)(v, stream_body_size=n)
    s = stack(rules=rules, flt=REQ + " " + RES, front="http-after-response add-header X-After 1")
    c = s.client()
    for kw in ({}, {"method": "POST", "body": pattern(100000)}, {"method": "HEAD"}, {}):
        r = c.get("/bytes/500000", **kw)
        assert r.status == 451 and r.complete
        assert r.body == (b"" if kw.get("method") == "HEAD" else pattern(n)), len(r.body)
        assert r.get("content-length") == str(n) and r.get("x-r") == "1"
        assert [v for k, v in r.headers if k.lower() == "x-after"] == ["1"]
        assert r.get("content-type") == ("text/html" if n else None) and r.get("x-up") is None
        if r.get("connection") == "close":
            c = s.client()


@pytest.mark.parametrize("n", [16000, 16200, 16330])
def test_inline_page_near_the_size_of_a_buffer(stack, n):
    s = stack(rules=req({"action": "deny", "body": "p" * n,
                         "res_hdr_set": {f"x-{i}": "v" * 100 for i in range(0)}}),
              front="http-after-response set-header X-Long " + "l" * 300)
    c = s.client()
    for _ in range(3):
        r = c.get("/")
        assert r.status == 403 and r.body == b"p" * n and r.get("x-long") == "l" * 300


def test_page_over_http2_and_http3(stack, certs, tmp_path):
    n = 1000000
    s = stack(rules={**req({"action": "deny", "status": 451, "body_stream": 1}, stream_body_size=n)},
              flt="request-body-max 4m", tls=f"crt {certs}/0.pem alpn h2", quic=True)
    for proto in ("--http1.1", "--http2", "--http3-only"):
        out = tmp_path / proto
        p = subprocess.run(["curl", "-sk", proto, "--max-time", "20", "-o", out, "-w", "%{http_version} %{http_code}\n",
                            f"https://127.0.0.1:{s.tls_port}/a", "-o", out, f"https://127.0.0.1:{s.tls_port}/b"],
                           capture_output=True, text=True)
        want = {"--http1.1": "1.1", "--http2": "2", "--http3-only": "3"}[proto]
        assert p.stdout.split("\n")[:2] == [f"{want} 451"] * 2, (p, s.logs()[-600:])
        assert out.read_bytes() == pattern(n)


@pytest.mark.parametrize("side", ["request", "response"])
def test_slow_and_leaving_readers_of_a_page(stack, side):
    n = 4000000
    v = {"action": "deny", "status": 451, "body_stream": 1}
    s = stack(rules=(req if side == "request" else res)(v, stream_body_size=n), flt=f"{REQ} {RES}")
    slow = s.client(rcvbuf=4096)
    slow.send("/bytes/10")
    gone = [s.client(rcvbuf=4096) for _ in range(5)]
    for c in gone:
        c.send("/bytes/10")
    time.sleep(0.8)
    for c in gone:
        c.close()
    assert s.get("/bytes/10").body == pattern(n)        # nobody waits for them
    r = slow.recv()
    assert r.complete and r.body == pattern(n)
    wait_for(lambda: "\nCurrConns: 0\n" in s.cli("show info") or "CurrConns: 1\n" in s.cli("show info"),
             what="abandoned connections to go")


def test_failing_after_response_rule(stack):
    s = stack(rules=req({"action": "deny", "body": "x"}),
              front="http-after-response set-header X-Big %[str(x),bytes(0,1)]" + "y" * 20)
    assert s.get("/").status == 403


# ---- a held response, replaced by a streamed one

@pytest.mark.parametrize("kind", ["bytes", "chunked", "close", "trailers"])
@pytest.mark.parametrize("n", SIZES)
def test_response_streamed(stack, kind, n):
    s = stack(rules=res({"action": "allow", "body_stream": 1, "res_hdr_set": {"X-New": "1"}},
                        stream_body_size=n, early=(n % 2 == 1)), flt=RES)
    c = s.client()
    for _ in range(2):
        r = c.get(f"/{kind}/400000")
        assert r.status == 200 and r.body == pattern(n), len(r.body)
        assert r.get("etag") is None and r.get("x-new") == "1" and r.trailers == []


def dying_server(stack, action, **behavior):
    """the server stops halfway once the agent has begun to stream"""
    s = stack(rules=res({"action": action, "status": 451, "body_stream": 1}, early=True,
                        stream_body_size=100000, **behavior), flt=RES + " fail open")
    c = s.client()
    c.send("/stall/400000")
    s.stats(lambda st: st["verdicts"] == 2)
    time.sleep(0.2)
    s.up.gate.set()
    return c.recv()


def test_response_page_outlives_the_server(stack):
    """the page is due, the server dies: the page is what counts"""
    r = dying_server(stack, "deny", stream_gap_ms=150)
    assert r.status == 451 and r.body == pattern(100000)


@pytest.mark.parametrize("gap", [0, 150])
def test_response_replacement_does_not(stack, gap):
    assert dying_server(stack, "allow", stream_gap_ms=gap).status == 503


def test_streaming_slowly_is_fine(stack):
    """the timeout is for the gap between two frames, not for the whole"""
    s = stack(rules={**req({"action": "allow", "body_stream": 1}, stream_body_size=80000, stream_gap_ms=300),
                     **res({"action": "allow", "body_stream": 1}, stream_body_size=80000, stream_gap_ms=300)},
              flt=f"{REQ} {RES} timeout 700ms")
    r = s.get("/echo", method="POST", body=b"x")
    assert r.status == 200 and r.body == pattern(80000)
    assert s.up.body_seen == 80000


# ---- cookies

def test_set_cookie_by_name(stack):
    s = stack(rules={"res_rules": [
        {"match": {"uri_contains": "/a"}, "verdict": {"action": "allow", "res_hdr_set": {"Set-Cookie": "sid=new; Path=/"}}},
        {"match": {"uri_contains": "/b"}, "verdict": {"action": "allow", "res_hdr_set": {"Set-Cookie": "other=1"}}},
        {"match": {"uri_contains": "/c"}, "verdict": {"action": "allow", "res_hdr_unset": ["Set-Cookie"]}},
        {"match": {"uri_contains": "/d"}, "verdict": {"action": "allow", "res_hdr_set": {"Set-Cookie": "noequal"}}}]},
        flt=RES)
    app = ["Set-Cookie: sid=old; Expires=Wed, 09 Jun 2031 10:18:14 GMT", "Set-Cookie: SID=x",
           "Set-Cookie:  sid = spaced", "Set-Cookie: theme=dark; sid=no", "Set-Cookie: bare"]
    for p in "abcd":
        s.up.pages["/" + p] = (app, b"x")
    was = [h.split(":", 1)[1].strip() for h in app]
    got = {p: [v for k, v in s.get("/" + p).headers if k.lower() == "set-cookie"] for p in "abcd"}
    assert got["a"] == [was[1], was[3], was[4], "sid=new; Path=/"]
    assert got["b"] == [*was, "other=1"]
    assert got["c"] == []
    assert got["d"] == [*was[:4], "noequal"]


PAGES = [30000, 200000, 3000000]


def early_page(n):
    return req({"action": "deny", "status": 451, "body_stream": 1}, stream_body_size=n, early=True)


@pytest.mark.parametrize("n", PAGES)
def test_page_during_an_upload(stack, n):
    """a client that is still sending gets all of the page"""
    s = stack(rules=early_page(n), flt=REQ)
    for sent in (0, 64, 450000):
        c = s.client()
        opened(c, "/echo", 900000)
        c.sock.sendall(pattern(sent))
        r = c.recv()
        assert (r.status, r.complete) == (451, True) and r.body == pattern(n), sent
        c.close()


@pytest.mark.parametrize("n", PAGES)
def test_page_for_a_client_that_left(stack, n):
    """during its upload: its stream ends then, not at "timeout client\""""
    s = stack(rules=early_page(n), flt=REQ)
    for i in range(40):
        c = s.client()
        opened(c, "/echo", 900000)
        c.sock.sendall(pattern((64, 16384, 450000)[i % 3]))
        time.sleep((0, 0.002, 0.01, 0.05)[i % 4])
        c.close()
    wait_for(lambda: "proto=tcpv4" not in s.cli("show sess all"), 4, "the streams to end")
