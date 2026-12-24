"""Everything at once: clients that leave, an agent that dies and comes back."""
import json
import random
import subprocess
import threading
import time

import pytest

import lab
from lab import client_ctx, pattern, sha
from test_body import chunk

SECONDS = 12
PAGE = 200000
RULES = {
    "rules": [{"match": {"uri_contains": "qdeny"}, "verdict": {"action": "deny", "status": 451}},
              {"match": {"uri_contains": "qslow"}, "behavior": {"delay_ms": 20}},
              {"match": {"uri_contains": "qpage"}, "verdict": {"action": "deny", "status": 451, "body_stream": 1},
               "behavior": {"stream_body_size": PAGE, "early": True}},
              {"match": {"uri_contains": "qbody"}, "verdict": {"action": "allow", "req_body": "new"}},
              {"match": {"uri_contains": "qstream"}, "verdict": {"action": "allow", "body_stream": 1},
               "behavior": {"stream_body_size": PAGE}}],
    "res_rules": [
        {"match": {"uri_contains": "rdeny"}, "verdict": {"action": "deny", "status": 410}},
        {"match": {"uri_contains": "rw"}, "verdict": {"action": "allow", "res_body": "new"}},
        {"match": {"uri_contains": "rstream"}, "verdict": {"action": "allow", "body_stream": 1},
         "behavior": {"stream_body_size": PAGE}},
        {"match": {"uri_contains": "early"}, "verdict": {"action": "allow"}, "behavior": {"early": True}}]}


@pytest.mark.parametrize("mode", ["hold", "tap"])
def test_soak(stack, certs, mode):
    s = stack(tls=f"crt {certs}", nbthread=4, quic=True, rules=RULES,
              flt=f"tls-inspect tcp-inspect ja4h-inspect h2-inspect request-body hold request-body-max 1m "
                  f"response {mode} response-body-max 1m timeout 2s fail close var a %[src] var b %[status]")
    end = time.monotonic() + SECONDS
    errs, counts, lock = [], {}, threading.Lock()

    def note(k):
        with lock:
            counts[k] = counts.get(k, 0) + 1

    def upload(rnd, c):
        """returns the connection when it is still good"""
        tag = rnd.choice(("ok", "ok", "qdeny", "qslow", "qpage", "qbody", "qstream"))
        data = pattern(rnd.choice((1, 3000, 16384, 100000, 900000, 1100000)))
        framing = b"Content-Length: %d" % len(data)
        body = data
        if rnd.random() < 0.5:
            framing, body = b"Transfer-Encoding: chunked", chunk(data, rnd.choice((900, 30000)))
        c.sock.sendall(b"POST /echo?%s HTTP/1.1\r\nHost: h\r\n%s\r\n\r\n" % (tag.encode(), framing))
        gone = rnd.random() < 0.15
        c.sock.sendall(body[:len(body) // 2] if gone else body)
        if gone:
            raise ConnectionError
        r = c.recv()
        if r is None:
            raise ConnectionError
        note(("up", r.status))
        want = {"qdeny": 451, "qpage": 451}.get(tag, 200)
        if len(data) > 1 << 20:
            want = 413 if want == 200 else want
        if r.status not in (want, 413, 502, 503):
            errs.append(("up status", tag, len(data), r.status))
        if r.status == 200:
            got = json.loads(r.body)["sha"]
            if got != sha({"qbody": b"new", "qstream": pattern(PAGE)}.get(tag, data)):
                errs.append(("up body", tag, len(data)))
        if not r.complete or r.get("connection") == "close":
            c.close()
            return None
        return c

    def run_h3(k):
        rnd = random.Random(k)
        while time.monotonic() < end and not errs:
            data = pattern(rnd.choice((10, 70000, 900000)))
            tag = rnd.choice(("ok", "qbody", "qstream"))
            p = subprocess.run(["curl", "-sk", "--http3-only", "--max-time", rnd.choice(("0.03", "20")),
                                "--data-binary", "@-", "-w", "\n%{http_code}",
                                f"https://127.0.0.1:{s.tls_port}/echo?{tag}"], input=data, capture_output=True)
            body, _, status = p.stdout.rpartition(b"\n")
            note(("h3", status.decode()))
            if p.returncode == 0 and status == b"200" and \
                    json.loads(body)["sha"] != sha({"qbody": b"new", "qstream": pattern(PAGE)}.get(tag, data)):
                errs.append(("h3 body", tag, len(data)))

    def run(k):
        rnd, c = random.Random(k), None
        while time.monotonic() < end and not errs:
            try:
                c = c or (lab.Client(s.tls_port, tls=client_ctx(), sni="a.example") if k % 3 == 0
                          else s.client(rcvbuf=rnd.choice((None, 8192))))
                if rnd.random() < 0.4:
                    c = upload(rnd, c)
                    continue
                tag = rnd.choice(("ok", "qdeny", "qslow", "qpage", "rdeny", "rw", "rstream", "early"))
                kind = rnd.choice(("bytes", "chunked", "trailers", "close", "short"))
                n = rnd.choice((0, 5, 16000, 70000, 400000, 1500000))
                c.send(f"/{kind}/{n}?{tag}")
                if rnd.random() < 0.15:         # leaves without waiting
                    time.sleep(rnd.random() * 0.02)
                    raise ConnectionError
                r = c.recv()
                if r is None:
                    raise ConnectionError
            except (OSError, ConnectionError):
                note("left")
                c and c.close()
                c = None
                continue
            # passes uninspected, by policy
            over = n > 1 << 20 or mode == "tap"
            cut = kind == "short" and n
            want = {"qdeny": 451, "qpage": 451, "rdeny": 200 if over else 410}.get(tag, 200)
            note(r.status)
            what = (k, kind, n, tag, r.status, len(r.body), r.complete)
            if r.status in (502, 503):          # upstream or agent gone: no body bytes
                if pattern(64)[:24] in r.body:
                    errs.append(("leak", what))
            elif r.status != want:
                errs.append(("status", what))
            elif r.status == 200:
                full = pattern(n) if over else {"rw": b"new", "rstream": pattern(PAGE)}.get(tag, pattern(n))
                if r.complete and not cut and r.body != full:
                    errs.append(("body", what))
                if not full.startswith(r.body):
                    errs.append(("bytes", what))
                if not r.complete and not cut:
                    errs.append(("cut", what))
            elif tag == "qpage" and r.body != pattern(PAGE) and r.body:
                errs.append(("page", what))     # a lost agent: the bare status
            if kind == "close" or not r.complete or r.get("connection") == "close":
                c.close()
                c = None

    ts = [threading.Thread(target=run, args=(k,)) for k in range(20)]
    ts += [threading.Thread(target=run_h3, args=(100 + k,)) for k in range(3)]
    [t.start() for t in ts]
    while time.monotonic() < end - 2:
        time.sleep(1.5)
        s.stop_agent()
        time.sleep(0.2)
        s.start_agent()
    [t.join() for t in ts]
    print(counts)
    assert not errs, errs[:5]
    assert counts[200] > 200 and counts[451] and counts[503] and counts["left"]
    assert bool(counts.get(410)) == (mode == "hold")
    assert counts["up", 200] > 50 and counts["h3", "200"] > 5
    assert s.get("/bytes/9").status == 200
