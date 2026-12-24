"""Everything at once: clients that leave, an agent that dies and comes back."""
import random
import threading
import time

import lab
from lab import client_ctx, pattern

SECONDS = 12


def test_soak(stack, certs):
    s = stack(tls=f"crt {certs}", nbthread=4, rules={
        "rules": [{"match": {"uri_contains": "qdeny"}, "verdict": {"action": "deny", "status": 451}},
                  {"match": {"uri_contains": "qslow"}, "behavior": {"delay_ms": 20}}],
        "res_rules": [
            {"match": {"uri_contains": "rdeny"}, "verdict": {"action": "deny", "status": 410}},
            {"match": {"uri_contains": "rw"}, "verdict": {"action": "allow", "res_body": "new"}},
            {"match": {"uri_contains": "early"}, "verdict": {"action": "allow"},
             "behavior": {"early": True}}]},
        flt="tls-inspect response hold response-body-max 1m timeout 2s fail close")
    end = time.monotonic() + SECONDS
    errs, counts, lock = [], {}, threading.Lock()

    def note(k):
        with lock:
            counts[k] = counts.get(k, 0) + 1

    def run(k):
        rnd, c = random.Random(k), None
        while time.monotonic() < end and not errs:
            try:
                c = c or (lab.Client(s.tls_port, tls=client_ctx(), sni="a.example") if k % 3 == 0
                          else s.client(rcvbuf=rnd.choice((None, 8192))))
                tag = rnd.choice(("ok", "qdeny", "qslow", "rdeny", "rw", "early"))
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
            over = n > 1 << 20                  # passes uninspected, by policy
            cut = kind == "short" and n
            want = {"qdeny": 451, "rdeny": 200 if over else 410}.get(tag, 200)
            note(r.status)
            what = (k, kind, n, tag, r.status, len(r.body), r.complete)
            if r.status in (502, 503):          # upstream or agent gone: no body bytes
                if pattern(64)[:24] in r.body:
                    errs.append(("leak", what))
            elif r.status != want:
                errs.append(("status", what))
            elif r.status == 200:
                full = b"new" if tag == "rw" and not over else pattern(n)
                if r.complete and not cut and r.body != full:
                    errs.append(("body", what))
                if not full.startswith(r.body):
                    errs.append(("bytes", what))
                if not r.complete and not cut:
                    errs.append(("cut", what))
            if kind == "close" or not r.complete or r.get("connection") == "close":
                c.close()
                c = None

    ts = [threading.Thread(target=run, args=(k,)) for k in range(20)]
    [t.start() for t in ts]
    while time.monotonic() < end - 2:
        time.sleep(1.5)
        s.stop_agent()
        time.sleep(0.2)
        s.start_agent()
    [t.join() for t in ts]
    print(counts)
    assert not errs, errs[:5]
    assert counts[200] > 200 and counts[410] and counts[451] and counts[503] and counts["left"]
    assert s.get("/bytes/9").status == 200
