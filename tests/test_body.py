"""Held request bodies: nothing goes upstream before the agent saw them."""
import gzip
import json
import os
import re
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest

from lab import pattern, sha, wait_for

HOLD = "request-body hold request-body-max 4m timeout 2s "


def chunk(data, step=30000, trailers=""):
    out = b"".join(b"%x\r\n" % len(data[i:i + step]) + data[i:i + step] + b"\r\n"
                   for i in range(0, len(data), step))
    return out + b"0\r\n" + trailers.encode() + b"\r\n"


def post(c, uri, body, chunked=False, trailers="", headers="", step=30000):
    framing = "Transfer-Encoding: chunked" if chunked else f"Content-Length: {len(body)}"
    c.t0 = time.monotonic()
    c.sock.sendall(f"POST {uri} HTTP/1.1\r\nHost: test.example\r\n{headers}{framing}\r\n\r\n".encode()
                   + (chunk(body, step, trailers) if chunked else body))
    return c.recv()


def opened(c, uri, n, headers=""):
    """sends the head of an upload of n bytes only"""
    c.t0 = time.monotonic()
    c.sock.sendall(f"POST {uri} HTTP/1.1\r\nHost: test.example\r\n{headers}Content-Length: {n}\r\n\r\n".encode())


# around what a buffer and a large one hold: a body moves on when it outgrows them
SIZES = [1, 100, 14900, 15000, 15100, 15200, 15300, 16383, 16384, 16385, 40000, 65536, 129700, 129800,
         129900, 130000, 131072, 700001, 3000000]
# the size of HAProxy's own buffers: none are large
LARGE = ["", "tune.bufsize.large 16384"]


@pytest.mark.parametrize("large", LARGE)
@pytest.mark.parametrize("chunked", [False, True])
def test_every_byte_reaches_both(stack, chunked, large):
    s = stack(flt=HOLD, glob=large)
    c = s.client()
    for i, n in enumerate(([0] if chunked else []) + SIZES):
        data = pattern(n)
        r = post(c, "/echo", data, chunked, "X-Sum: 42\r\n" if chunked else "")
        j = json.loads(r.body)
        assert (r.status, j["body"], j["sha"]) == (200, n, sha(data)), n
        assert j["trailers"] == (["x-sum: 42"] if chunked else []), n
        st = s.stats(lambda st: st["req_last"] == i + 1)
        assert sha(bytes.fromhex(st["last_req_body_wire"])) == sha(data), n
        kv = dict(st["last_request"])
        assert "body-truncated" not in kv and kv.get("body-len") == (None if chunked else n)
    assert st["body_trunc"] == 0


@pytest.mark.parametrize("large", LARGE)
def test_large_header_edits(stack, large):
    """a body that fills the buffer makes room for the agent's headers"""
    s = stack(flt=HOLD, glob=large, rules={"default": {
        "action": "allow", "hdr_set": {"X-Big": "b" * 9000, "X-Two": "2"}}})
    c = s.client()
    for n in (10, 9000, 14000, 15000, 15200, 40000, 129800, 200000):
        for chunked in (False, True):
            r = post(c, "/echo", pattern(n), chunked)
            assert (r.status, json.loads(r.body)["sha"]) == (200, sha(pattern(n))), (n, chunked)


def test_deny_by_body(stack):
    s = stack(flt=HOLD, rules={"rules": [
        {"match": {"body_contains": "EVIL"}, "verdict": {"action": "deny", "status": 451}}]})
    for n in (0, 16384, 2000000):
        for chunked in (False, True):
            c = s.client()
            assert post(c, "/echo", pattern(n) + b"EVIL", chunked).status == 451
            assert post(c, "/echo", pattern(n) + b"GOOD", chunked).status == 200   # same connection
            c.close()
    assert s.up.heads == s.up.hits == 6


def test_nothing_upstream_before_the_verdict(stack):
    s = stack(flt=HOLD, rules={"rules": [{"match": {"uri_contains": "slow"}, "behavior": {"delay_ms": 700}}]})
    c = s.client()
    opened(c, "/echo?slow", 300000)
    # the agent hears of it while the upload is still under way
    s.stats(lambda st: st["notifies"] == 1)
    c.sock.sendall(pattern(300000)[:200000])
    s.stats(lambda st: st["body_bytes"] >= 180000)
    c.sock.sendall(pattern(300000)[200000:])
    time.sleep(0.4)
    assert s.up.heads == 0
    r = c.recv()
    assert r.status == 200 and json.loads(r.body)["sha"] == sha(pattern(300000)) and r.t_first >= 0.6


@pytest.mark.parametrize("early", [True, "body"])
@pytest.mark.parametrize("size", [100000, 3000000])
def test_early_allow_streams_the_rest(stack, early, size):
    s = stack(flt=HOLD, rules={"rules": [{"match": {}, "verdict": {"action": "allow"},
                                          "behavior": {"early": early}}]})
    c, data, half = s.client(), pattern(size), size // 2
    opened(c, "/echo", size)
    c.sock.sendall(data[:half])
    # the first half gets there although the second is not sent yet
    wait_for(lambda: s.up.body_seen >= half - 20000, 5, "the first half upstream")
    c.sock.sendall(data[half:])
    r = c.recv()
    assert r.status == 200 and json.loads(r.body)["sha"] == sha(data)


def test_early_allow_chunked_end_alone(stack):
    """the end of the message arrives by itself, while the rest is put back"""
    s = stack(flt=HOLD, rules={"rules": [{"match": {}, "verdict": {"action": "allow"},
                                          "behavior": {"early": "body"}}]},
              front="http-request wait-for-body time 1s")
    for n in (9, 14000, 15360, 16384, 200000):
        c, data = s.client(), pattern(n)
        c.t0 = 0
        c.sock.sendall(b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n" + chunk(data)[:-5])
        time.sleep(0.1)
        c.sock.sendall(b"0\r\n\r\n")
        r = c.recv()
        assert r.status == 200 and json.loads(r.body)["sha"] == sha(data), n
        c.close()


def test_over_the_limit(stack):
    s = stack(flt="request-body hold request-body-max 50000")
    c = s.client()
    assert post(c, "/echo", pattern(50000)).status == 200
    assert post(c, "/echo", pattern(50000), True).status == 200
    assert s.stats(lambda st: st["req_last"] == 2)["notifies"] == 2
    opened(c, "/echo", 50001)
    assert c.recv().status == 413                                   # declared: at once
    c.close()
    for n in (50001, 3000000):                                      # chunked: once it is over
        c = s.client()
        assert post(c, "/echo", pattern(n), True).status == 413
        c.close()
    assert s.up.heads == 2 and s.stats()["body_trunc"] == 0


@pytest.mark.parametrize("limit", [0, 50000])
def test_over_the_limit_passed_as_prefix(stack, limit):
    s = stack(flt=f"request-body hold request-oversize pass request-body-max {limit}", rules={"rules": [
        {"match": {"body_contains": "00001f8"}, "verdict": {"action": "deny", "status": 451}}]})
    for i, chunked in enumerate((False, True)):
        data = b"z" * limit + pattern(900000)
        r = post(s.client(), "/echo", data, chunked)
        assert r.status == 200 and json.loads(r.body)["sha"] == sha(data)
        st = s.stats(lambda st: st["req_last"] == i + 1)
        assert st["body_trunc"] == i + 1 and bytes.fromhex(st["last_req_body_wire"]) == data[:limit]
        assert dict(st["last_request"]).get("body-truncated") is (None if chunked else True)


@pytest.mark.parametrize("mode,status", [("open", 200), ("close", 503)])
def test_agent_trouble(stack, mode, status):
    s = stack(flt=f"request-body hold request-body-max 4m timeout 400ms fail {mode}", rules={"rules": [
        {"match": {"uri_contains": "drop"}, "behavior": {"drop": True}},
        {"match": {"uri_contains": "abort"}, "behavior": {"abort": True}}]})
    data = pattern(1500000)
    for what in ("drop", "abort", "drop"):
        r = post(s.client(), f"/echo?{what}", data)
        assert r.status == status and (status != 200 or json.loads(r.body)["sha"] == sha(data)), what
    # lost while the upload is under way
    c = s.client()
    opened(c, "/echo", len(data))
    c.sock.sendall(data[:700000])
    s.stats(lambda st: (st["last_request"] or {}).get("uri") == "/echo")
    s.stop_agent()
    try:
        c.sock.sendall(data[700000:])
    except OSError:
        assert status == 503
    r = c.recv()
    assert r.status == status and (status != 200 or json.loads(r.body)["sha"] == sha(data))
    assert post(s.client(), "/echo", data).status == status         # and with none at all


def test_slow_upload_is_not_a_slow_agent(stack):
    s = stack(flt="request-body hold timeout 300ms fail close")
    c, data = s.client(), pattern(40000)
    opened(c, "/echo", 40000)
    for i in range(0, 40000, 5000):
        time.sleep(0.15)
        c.sock.sendall(data[i:i + 5000])
    r = c.recv()
    assert r.status == 200 and json.loads(r.body)["sha"] == sha(data)


def test_quick_start_then_silence(stack):
    """what came quickly waits for more of itself, but not for long, and that
    does not count as the agent's time"""
    s = stack(flt="request-body hold timeout 300ms fail close")
    data = pattern(40000)
    for i, n in enumerate((8300, 12000, 16000, 30000)):
        c = s.client()
        opened(c, "/echo", 40000)
        c.sock.sendall(data[:n])
        t0 = time.monotonic()
        s.stats(lambda st: st["notifies"] == i + 1 and st["body_bytes"] == 40000 * i + n)
        assert time.monotonic() - t0 < 1
        time.sleep(0.5)
        c.sock.sendall(data[n:])
        r = c.recv()
        assert r.status == 200 and json.loads(r.body)["sha"] == sha(data), n


def test_silent_agent_gets_its_time_after_a_burst(stack):
    s = stack(flt="request-body hold request-body-max 1m timeout 400ms fail close",
              rules={"rules": [{"match": {}, "behavior": {"drop": True}}]})
    for n in (9000, 40000, 200000):
        r = post(s.client(), "/echo", pattern(n))
        assert r.status == 503 and 0.35 < r.t_first < 2, (n, r.status, r.t_first)
    assert s.up.heads == 0


def test_client_goes_silent_or_away(stack):
    s = stack(flt=HOLD, front="timeout client 700ms")
    c = s.client()
    opened(c, "/echo", 100000)
    c.sock.sendall(b"x" * 30000)
    r = c.recv()
    assert r.status == 408 and 0.5 < r.t_first < 3
    for _ in range(5):
        c = s.client()
        opened(c, "/echo", 100000)
        c.sock.sendall(b"x" * 30000)
        time.sleep(0.05)
        c.close()
    s.stats(lambda st: st["aborts"] == 6)
    c = s.client()                                                  # half-closed too early
    opened(c, "/echo", 100000)
    c.sock.sendall(b"x" * 30000)
    c.sock.shutdown(socket.SHUT_WR)
    r = c.recv()
    assert r is None or r.status == 400
    assert s.up.heads == 0 and s.get("/bytes/9").status == 200


@pytest.mark.parametrize("size", [9, 3000000])
def test_half_closed_after_the_body(stack, size):
    """HAProxy takes a half-close before the server connection for an abort,
    unless "no option abortonclose" is set; then the body has to arrive whole,
    whether it is still held or on its way when the close comes."""
    s = stack(flt=HOLD, front="no option abortonclose", back="no option abortonclose",
              rules={"rules": [{"match": {"uri_contains": "slow"}, "behavior": {"delay_ms": 500}}]})
    data = pattern(size)
    for chunked in (False, True):
        for uri in ("/echo", "/echo?slow", "/later-echo"):
            wait = 0.2
            s.up.gate.clear()
            threading.Timer(0.5, s.up.gate.set).start()
            c = s.client()
            opened(c, uri, size) if not chunked else c.sock.sendall(
                f"POST {uri} HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n".encode())
            c.sock.sendall(chunk(data) if chunked else data)
            time.sleep(wait)
            c.sock.shutdown(socket.SHUT_WR)
            c.t0 = 0
            r = c.recv()
            assert r.status in (200, 404) and s.up.body_seen == size, (chunked, uri, r.status)
            assert r.status == 404 or json.loads(r.body)["sha"] == sha(data), (chunked, uri)
            c.close()


def test_expect_continue(stack):
    s = stack(flt="request-body hold request-body-max 50000", rules={"rules": [
        {"match": {"body_contains": "EVIL"}, "verdict": {"action": "deny", "status": 451}}]})
    for data, status in ((pattern(20000), 200), (b"EVIL", 451)):
        c = s.client()
        opened(c, "/echo", len(data), "Expect: 100-continue\r\n")
        assert c.until(b"\r\n\r\n") == b"HTTP/1.1 100 Continue"
        c.sock.sendall(data)
        r = c.recv()
        assert r.status == status and c.interim == []
        if status == 200:
            assert "expect" not in dict(json.loads(r.body)["headers"])
        assert dict(dict(s.stats(lambda st: st["notifies"])["last_request"])["headers"])["expect"] == "100-continue"
        c.close()
    c = s.client()                                  # refused before it is invited
    opened(c, "/echo", 50001, "Expect: 100-continue\r\n")
    r = c.recv()
    assert r.status == 413 and c.interim == []


def test_rules_after_the_filter_see_the_body(stack):
    s = stack(flt=HOLD, front="http-request wait-for-body time 3s\n"
              "    http-request set-header x-len %[req.body_len]\n"
              "    http-request set-header x-start %[req.body,bytes(0,7)]\n"
              "    http-request set-header x-arg %[req.body_param(b)]")
    r = post(s.client(), "/echo", b"a=1&b=two", headers="Content-Type: application/x-www-form-urlencoded\r\n")
    h = dict(json.loads(r.body)["headers"])
    assert h["x-len"] == "9" and h["x-arg"] == "two"
    data = pattern(500000)
    r = post(s.client(), "/echo", data)
    h = dict(json.loads(r.body)["headers"])
    assert json.loads(r.body)["sha"] == sha(data) and int(h["x-len"]) > 14000 and h["x-start"] == "0000000"
    assert r.t_first < 1.5                          # did not wait for what cannot come


def test_bad_chunk(stack):
    s = stack(flt=HOLD)
    c = s.client()
    c.t0 = 0
    c.sock.sendall(b"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nzz\r\n")
    assert c.recv().status == 400
    assert s.up.heads == 0


def test_bodyless_requests_stay_so(stack):
    s = stack(flt=HOLD)
    c = s.client()
    for m, h in (("GET", ()), ("HEAD", ()), ("DELETE", ()), ("OPTIONS", ()), ("POST", [("Content-Length", "0")])):
        assert c.get("/bytes/9", method=m, headers=h).status == 200
    st = s.stats(lambda st: st["notifies"] == 5)
    assert st["req_last"] == st["body_bytes"] == 0
    c = s.client(timeout=3)
    c.send("/upgrade", headers=[("Connection", "Upgrade"), ("Upgrade", "echo")])
    assert b" 101 " in c.until(b"\r\n\r\n")
    c.sock.sendall(b"ping")
    assert c.exact(4)[0] == b"ping"


def test_upgrade_does_not_hide_a_body(stack):
    s = stack(flt=HOLD, rules={"rules": [
        {"match": {"body_contains": "EVIL"}, "verdict": {"action": "deny", "status": 451}}]})
    for m in ("POST", "PUT"):
        c = s.client()
        c.t0 = 0
        c.sock.sendall(f"{m} /echo HTTP/1.1\r\nHost: a\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n"
                       "Content-Length: 4\r\n\r\nEVIL".encode())
        assert c.recv().status in (400, 451)
    assert s.up.heads == 0


def test_with_held_response(stack):
    s = stack(flt=HOLD + "response hold response-body-max 4m", rules={"res_rules": [
        {"match": {"body_contains": "EVIL"}, "verdict": {"action": "deny", "status": 410}}]})
    c, up, down = s.client(), pattern(2000000), pattern(2500000)
    s.up.pages["/evil"] = ([], down + b"EVIL")
    for _ in range(3):
        r = post(c, "/bytes/2500000", up, True)
        assert r.status == 200 and r.complete and r.body == down
        assert post(c, "/evil", up).status == 410
    assert s.up.body_seen == len(up)


@pytest.mark.parametrize("hold", ["off", "hold"])
def test_upstream_answers_without_reading(stack, hold):
    s = stack(flt=f"request-body {hold} request-body-max 9m")
    for n in (100, 200000, 6000000):
        c = s.client()
        opened(c, "/early/401", n)
        try:
            c.sock.sendall(pattern(n))
        except OSError:
            pass
        try:
            r = c.recv()
        except ConnectionError:         # so does HAProxy alone, with a large one
            r = None
        assert r is None or r.status in (401, 502), n
        assert n > 100 or r.status == 401
    assert s.get("/bytes/9").status == 200


def test_slow_upstream_does_not_grow_memory(stack):
    """once allowed, the client is held back by the upstream, not by us"""
    s = stack(flt="request-body hold request-body-max 100m", nbthread=1,
              rules={"rules": [{"match": {}, "behavior": {"early": True}}]})
    assert post(s.client(), "/echo", pattern(3000000)).status == 200
    base, data, got = s.rss_kb(), pattern(60000000), []
    t = threading.Thread(target=lambda: got.append(post(s.client(), "/later", data)))
    t.start()
    time.sleep(2)
    grown = s.rss_kb() - base
    s.up.gate.set()
    t.join()
    assert got[0].status == 404 and s.up.body_seen == len(data)
    assert grown < 20000, grown


def test_retry_on_another_server(stack):
    dead = socket.create_server(("127.0.0.1", 0))
    port = dead.getsockname()[1]

    def kill():
        while True:
            try:
                k, _ = dead.accept()
                k.recv(100)
                k.close()
            except OSError:
                return
    threading.Thread(target=kill, daemon=True).start()
    s = stack(flt=HOLD, back=f"balance roundrobin\n    option redispatch 1\n    retry-on all-retryable-errors\n"
              f"    retries 3\n    server s0 127.0.0.1:{port}")
    data = pattern(9000)
    got = [post(s.client(), "/echo", data) for _ in range(6)]
    dead.close()
    assert [r.status for r in got] == [200] * 6
    assert all(json.loads(r.body)["sha"] == sha(data) for r in got)
    assert s.stats(lambda st: st["req_last"] == 6)["notifies"] == 6


@pytest.mark.parametrize("proto", ["--http1.1", "--http2"])
def test_curl_uploads(stack, certs, tmp_path, proto):
    s = stack(tls=f"crt {certs} alpn h2,http/1.1", flt=HOLD, rules={"rules": [
        {"match": {"body_contains": "EVIL"}, "verdict": {"action": "deny", "status": 451}}]})
    for n in (0, 10, 70000, 3000000):
        for evil in (b"", b"EVIL"):
            f = tmp_path / "f"
            f.write_bytes(pattern(n) + evil)
            for how in (["--data-binary", f"@{f}"], ["-T", "-"]):
                p = subprocess.run(["curl", "-sk", proto, *how, "-w", "\n%{http_version} %{http_code}",
                                    f"https://127.0.0.1:{s.tls_port}/echo"], capture_output=True,
                                   stdin=open(f, "rb"), timeout=20)
                body, last = p.stdout.rsplit(b"\n", 1)
                want = b"451" if evil else b"200"
                assert last.split() == [b"2" if proto == "--http2" else b"1.1", want], (n, evil, how)
                if not evil:
                    assert json.loads(body)["sha"] == sha(f.read_bytes()), (n, how)


def test_agent_connection_can_close(stack, certs, tmp_path):
    """HAProxy must not believe that the applet has more to send once a body went
    out: it would try forever when the connection closes"""
    s = stack(tls=f"crt {certs} alpn h2", nbthread=1, flt=HOLD, rules={"rules": [
        {"match": {"body_contains": "EVIL"}, "verdict": {"action": "deny", "status": 451}}]})
    f = tmp_path / "f"
    f.write_bytes(pattern(3000000) + b"EVIL")
    for _ in range(40):
        subprocess.run(["curl", "-sk", "--http2", "--data-binary", f"@{f}", f"https://127.0.0.1:{s.tls_port}/echo"],
                       capture_output=True, timeout=20)
        flags, = re.findall(r"endp=APPCTX,\w+,(0x\w+)[^\n]*\n[^\n]*\n[^\n]*applet=<XNGIN>", s.cli("show sess all"))
        assert not int(flags, 16) & 0xc0000     # SE_FL_RCV_MORE, SE_FL_WANT_ROOM


def test_many_at_once(stack):
    s = stack(flt=HOLD, nbthread=4, rules={"rules": [
        {"match": {"body_contains": "EVIL"}, "verdict": {"action": "deny", "status": 451}},
        {"match": {"uri_contains": "early"}, "behavior": {"early": "body"}}]})
    errs, done = [], []

    def run(k):
        try:
            c = s.client()
            for i in range(25):
                n = (k * 7919 + i * 104729) % 300000
                evil = (k + i) % 4 == 0
                data = pattern(n) + (b"EVIL" if evil else b"")
                early = i % 3 == 0 and not evil
                r = post(c, "/echo" + ("?early" if early else ""), data, i % 2 == 0, step=1 + (i * 3000))
                ok = r.status == 451 if evil else r.status == 200 and json.loads(r.body)["sha"] == sha(data)
                done.append(1)
                if not ok:
                    errs.append((k, i, n, evil, r.status))
            c.close()
        except Exception as e:
            errs.append((k, repr(e)[:200]))
    ts = [threading.Thread(target=run, args=(k,)) for k in range(16)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errs and len(done) == 400, errs[:5]


def test_compressed_after_inspection(stack):
    """a filter that changes request bodies works on what we put back"""
    s = stack(flt=HOLD, front="filter compression\n    compression direction request\n"
              "    compression algo-req gzip\n    compression type-req text/plain")
    data = pattern(900000)
    r = post(s.client(), "/echo", data, headers="Content-Type: text/plain\r\n")
    j = json.loads(r.body)
    assert r.status == 200 and dict(j["headers"]).get("content-encoding") == "gzip"
    st = s.stats(lambda st: st["req_last"] == 1)
    assert bytes.fromhex(st["last_req_body_wire"]) == data
    assert j["body"] < len(data) // 2 and gzip.compress(b"x")


def test_two_filters_cannot_both_hold(stack):
    with pytest.raises(AssertionError, match="only one filter can hold"):
        stack(flt=HOLD, front="filter xngin agent agents request-body hold")
    s = stack(flt=HOLD, back="filter xngin agent agents request-body hold")
    assert s.get("/bytes/9").status == 500 and "holds the same bodies" in s.logs()
    s = stack(flt=HOLD, back="filter xngin agent agents response hold")
    r = post(s.client(), "/echo", pattern(300000))
    assert r.status == 200 and json.loads(r.body)["sha"] == sha(pattern(300000))


@pytest.mark.parametrize("chunked", [False, True])
def test_large_buffers_and_a_slow_upstream(stack, chunked):
    """what was held leaves in one piece that the server takes only bit by bit,
    while the rest of the upload is put behind it"""
    s = stack(flt=HOLD, glob="tune.sndbuf.server 16384",
              rules={"rules": [{"match": {}, "verdict": {"action": "allow"},
                                "behavior": {"early": "body", "delay_ms": 100}}]})
    for i, n in enumerate((140000, 400000, 3900000)):
        s.up.gate.clear()
        c, data = s.client(), pattern(n)
        framing = "Transfer-Encoding: chunked" if chunked else f"Content-Length: {n}"
        out = chunk(data, 70000) if chunked else data
        c.sock.sendall(f"POST /later-echo HTTP/1.1\r\nHost: a\r\n{framing}\r\n\r\n".encode() + out[:125000])
        wait_for(lambda: s.up.heads == i + 1, 5, "the held part upstream")
        t = threading.Thread(target=lambda: c.sock.sendall(out[125000:]))
        t.start()
        time.sleep(0.1)
        s.up.gate.set()
        t.join()
        c.t0 = time.monotonic()
        r = c.recv()
        assert r.status == 404 and s.up.last_body == data, n
        c.close()


def test_health_check_with_a_large_answer(stack):
    """HAProxy's own requests come without a stream"""
    s = stack(flt=HOLD, back="option httpchk GET /bytes/300000\n    http-check expect rstring .\n"
              "    default-server check inter 50ms")
    for n in (9, 70000):
        time.sleep(0.3)
        r = post(s.client(), "/echo", pattern(n))
        assert r.status == 200 and json.loads(r.body)["sha"] == sha(pattern(n))
    assert s.up.heads > 4 and "is DOWN" not in s.logs()


def test_waiting_costs_no_cpu(stack):
    """whoever an upload waits for, HAProxy sleeps meanwhile"""
    s = stack(flt=HOLD + "request-oversize pass", glob="tune.sndbuf.server 16384", rules={"rules": [
        {"match": {"uri_contains": "agent"}, "behavior": {"delay_ms": 1200}},
        {"match": {"uri_contains": "later"}, "behavior": {"early": "body"}}]})

    def busy(seconds=1):
        def used():
            f = Path(f"/proc/{s.proc.pid}/stat").read_text().rsplit(")", 1)[1].split()
            return (int(f[11]) + int(f[12])) / os.sysconf("SC_CLK_TCK")
        time.sleep(0.15)
        before = used()
        time.sleep(seconds)
        return used() - before

    for what, uri, n, part in (("the client", "/echo", 200000, 100000), ("the client, almost done", "/echo", 100000, 99999),
                               ("the agent", "/echo?agent", 100000, 100000), ("the agent, cut", "/echo?agent", 6000000, 6000000),
                               ("the server", "/later", 3000000, 3000000)):
        c, data = s.client(), pattern(n)
        opened(c, uri, n)
        t = threading.Thread(target=lambda: c.sock.sendall(data[:part]))
        t.start()
        assert busy() < 0.2, what
        s.up.gate.set()
        t.join()
        c.sock.sendall(data[part:])
        assert c.recv().status == (404 if uri == "/later" else 200), what
        c.close()


@pytest.mark.parametrize("chunked", [False, True])
def test_next_request_behind_a_large_body(stack, chunked):
    """what follows a body that came in a large buffer is read as ever: the next
    head is found, wherever the body ends, and may not be larger than usual"""
    s = stack(flt=HOLD)
    head = "GET /echo?next HTTP/1.1\r\nHost: test.example\r\nX-Open: {}\r\n\r\n"
    for n in (40000, 65536, 100000, 129700, 131072, 300000):
        for size, status in ((1, 200), (9000, 200), (40000, 431), (200000, 431)):
            c, data = s.client(), pattern(n)
            framing = "Transfer-Encoding: chunked" if chunked else f"Content-Length: {n}"
            out = (f"POST /echo HTTP/1.1\r\nHost: test.example\r\n{framing}\r\n\r\n".encode()
                   + (chunk(data, 70000, "X-Sum: 42\r\n") if chunked else data) + head.format("x" * size).encode())

            def send():
                try:
                    c.sock.sendall(out)
                except OSError:
                    pass        # refused, and closed, before it was all sent
            t = threading.Thread(target=send)
            t.start()
            r = c.recv()
            assert r.status == 200 and json.loads(r.body)["sha"] == sha(data), (n, size)
            r = c.recv()
            assert r.status == status, (n, size)
            assert status != 200 or json.loads(r.body)["uri"] == "/echo?next"
            t.join()
            c.close()
