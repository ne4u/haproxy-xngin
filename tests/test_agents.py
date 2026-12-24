"""nginx-xngin's real example agents, unmodified, behind HAProxy and, for the
same requests, behind nginx with its own module: both must decide alike.

scripts/build-agents.sh and scripts/build-nginx.sh make the binaries; without
them the tests here are skipped."""
import gzip
import json
import os
import random
import signal
import subprocess
import threading
import time
from pathlib import Path

import pytest

import lab
from lab import pattern, wait_for

BIN = lab.ROOT / "build/agents/bin"
NGX = lab.ROOT / "build/nginx"
pytestmark = pytest.mark.skipif(not (BIN / "crs_waf").exists(), reason="scripts/build-agents.sh first")


class Nginx(lab.Stack):
    """lab.Stack's upstream and agent, with nginx in front"""
    STOP = signal.SIGQUIT

    def __init__(self, tmp, agent_cmd, hold=False, front="", group="", tls=None, res_max="8m"):
        self.tmp = Path(tmp)
        self.sock = str(self.tmp / "a.sock")
        self.stats_file = self.tmp / "stats.json"
        self.log = self.tmp / "nginx.log"
        self.rules, self.agent_cmd = {}, agent_cmd
        self.agent = self.proc = None
        self.up = lab.Upstream()
        self.port, self.tls_port = lab.free_port(), lab.free_port()
        self.start_agent()
        listen = f"listen 127.0.0.1:{self.port};"
        if tls:
            listen += f""" listen 127.0.0.1:{self.tls_port} ssl; http2 on;
        ssl_certificate {tls}/0.pem; ssl_certificate_key {tls}/0.pem;"""
        (self.tmp / "logs").mkdir()
        self.launch(str(NGX / "nginx"), "-p", str(self.tmp), "-c", self.write(f"""
load_module {NGX}/ngx_http_xngin_module.so;
user root; daemon off; worker_processes 2; pid {self.tmp}/pid; error_log stderr warn;
events {{ worker_connections 512; }}
http {{
    access_log off; proxy_temp_path {self.tmp}/pt; client_body_temp_path {self.tmp}/bt;
    xngin_agent_group agents {{ server unix:{self.sock}; {group} }}
    server {{
        {listen}
        location / {{
            xngin_enable on; xngin_group agents; xngin_timeout 3s; xngin_fail close;
            xngin_body_inspect on; xngin_body_max 1m;
            xngin_response {"on" if hold else "off"}; xngin_res_body_max {res_max};
            {front}
            proxy_http_version 1.1; proxy_set_header Host $http_host;
            proxy_set_header Connection $http_connection; proxy_set_header Upgrade $http_upgrade;
            proxy_pass http://127.0.0.1:{self.up.port};
        }}
    }}
}}
"""))


@pytest.fixture(params=["haproxy", "nginx"])
def rig(request, tmp_path_factory):
    """rig(agent_cmd, hold=, var=<agent variable to show in X-Var>, mtls=)"""
    if request.param == "nginx" and not (NGX / "nginx").exists():
        pytest.skip("scripts/build-nginx.sh first")
    make, close = maker(tmp_path_factory)
    yield lambda *a, **kw: make(request.param, *a, **kw)
    close()


def maker(factory):
    made = []

    def make(server, agent_cmd, hold=False, var=None, mtls=None, tls=None, res_max="8m", front=""):
        tmp = factory.mktemp("s")
        if server == "nginx":
            front = f"add_header X-Var $xngin_{var} always;" if var else ""
            group = ""
            if mtls:
                group = f"ssl on; ssl_trusted_certificate {mtls['ca']}; ssl_server_name agent.test;"
                if mtls.get("crt"):
                    group += f" ssl_certificate {mtls['crt']}; ssl_certificate_key {mtls['crt']};"
            s = Nginx(tmp, agent_cmd, hold, front, group, tls, res_max)
        else:
            if var:
                front += f"\n    http-after-response set-header X-Var %[var(txn.xngin.{var})]"
            servers = None
            if mtls:
                servers = (f"server a1 unix@{tmp}/a.sock ssl verify required ca-file {mtls['ca']} "
                           f"verifyhost agent.test" + (f" crt {mtls['crt']}" if mtls.get("crt") else ""))
            s = lab.Stack(tmp, agent_cmd=agent_cmd, front=front, servers=servers, nbthread=4,
                          flt="timeout 3s fail close request-body hold request-body-max 1m response-body-max " + res_max
                              + (" response hold" if hold else ""),
                          tls=f"crt {tls} alpn h2,http/1.1" if tls else None)
        s.name = server
        made.append(s)
        return s

    def close():
        for s in made:
            s.stop()
    return make, close


def statuses(s, reqs):
    return {name: s.get(uri, **kw).status for name, uri, kw in reqs}


# ---------------------------------------------------------------- edge-guard

def guard(*args):
    return [BIN / "edge-guard", "-listen", "unix:{sock}", *args]


@pytest.mark.parametrize("args,status", [
    (["-deny", "127.0.0.0/8"], 403), (["-allow", "10.0.0.0/8"], 403),
    (["-allow", "127.0.0.0/8", "-deny", "10.0.0.0/8"], 200), (["-deny", "127.0.0.1/32", "-ttl", "5"], 403)])
def test_guard_acl(rig, args, status):
    s = rig(guard(*args), var="guard")
    r = [s.get("/bytes/9") for _ in range(3)]
    assert [x.status for x in r] == [status] * 3
    assert s.up.hits == (3 if status == 200 else 0)
    if status == 200:
        assert r[0].get("x-var") == "pass"


def test_guard_rate_limit_and_refill(rig):
    s = rig(guard("-rate", "1", "-burst", "5"))
    r = [s.get("/bytes/9") for _ in range(8)]
    assert [x.status for x in r] == [200] * 5 + [429] * 3
    # the SDK sets this one on the request, so no server shows it to the client
    assert r[-1].get("retry-after") is None
    time.sleep(2.1)
    assert s.get("/bytes/9").status == 200


def test_guard_counts_exactly_under_load(rig):
    s = rig(guard("-rate", "0.001", "-burst", "50"))
    got = []

    def run():
        c = s.client()
        got.extend(c.get("/bytes/9").status for _ in range(10))
        c.close()
    ts = [threading.Thread(target=run) for _ in range(20)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert sorted(set(got)) == [200, 429] and got.count(200) == 50 == s.up.hits and len(got) == 200


def test_guard_restart(rig):
    s = rig(guard("-deny", "10.0.0.0/8"))
    assert s.get("/bytes/9").status == 200
    s.stop_agent()
    assert s.get("/bytes/9").status == 503
    s.start_agent()
    wait_for(lambda: s.get("/bytes/9").status == 200, 5, "the agent to be used again")


@pytest.fixture(scope="session")
def pki(tmp_path_factory):
    d = tmp_path_factory.mktemp("pki")

    def run(cmd):
        subprocess.run(cmd, shell=True, check=True, cwd=d, capture_output=True)
    for ca in ("ca", "other"):
        run(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 "
            f"-subj /CN={ca} -keyout {ca}.key -out {ca}.pem")
    for name, eku in (("agent", "serverAuth"), ("engine", "clientAuth")):
        run(f"openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN={name}.test "
            f"-keyout {name}.key -out {name}.csr")
        (d / "x").write_text(f"subjectAltName=DNS:{name}.test\nextendedKeyUsage={eku}\n")
        run(f"openssl x509 -req -in {name}.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 "
            f"-extfile x -out {name}.crt && cat {name}.crt {name}.key > {name}.pem")
    return d


@pytest.mark.parametrize("ca,crt,status", [
    ("ca", True, 200), ("ca", False, 503), ("other", True, 503)])
def test_guard_mtls(rig, pki, ca, crt, status):
    s = rig(guard("-tls-cert", pki / "agent.crt", "-tls-key", pki / "agent.key",
                  "-tls-client-ca", pki / "ca.pem"),
            mtls={"ca": pki / f"{ca}.pem", "crt": crt and pki / "engine.pem"})
    assert s.get("/bytes/9").status == status


def test_guard_sees_the_real_client(tmp_path_factory):
    """behind another proxy the address must be set before the filter asks"""
    make, close = maker(tmp_path_factory)
    s = make("haproxy", guard("-deny", "203.0.113.0/24"),
             front="tcp-request inspect-delay 5s\n"
                   "    tcp-request content set-src hdr(x-forwarded-for,-1) if HTTP")
    got = [s.get("/bytes/9", headers=[("X-Forwarded-For", a)]).status
           for a in ("203.0.113.7", "198.51.100.1")]
    close()
    assert got == [403, 200]


# ---------------------------------------------------------------- mini_waf

def waf(*args):
    return [BIN / "mini_waf", "--listen", "unix:{sock}", "--threshold", "80", *args]


GETS = [
    ("clean", "/bytes/9", {}),
    # mini_waf matches the URI as sent, undecoded: it misses this on both
    ("encoded sqli", "/bytes/9?q=1%20union%20select+2", {}),
    ("passwd", "/bytes/9?f=/etc/passwd", {}),
    ("traversal", "/bytes/9?f=../../x", {}),
    ("xss, under the threshold", "/bytes/9?q=<script", {}),
    ("scanner, under it", "/bytes/9", {"headers": [("User-Agent", "sqlmap/1")]}),
    ("scanner and xss", "/bytes/9?q=<script", {"headers": [("User-Agent", "sqlmap/1")]}),
    ("HEAD", "/bytes/9", {"method": "HEAD"}),
    ("OPTIONS", "/bytes/9", {"method": "OPTIONS"}),
    ("DELETE", "/bytes/9", {"method": "DELETE"}),
    ("POST, length 0", "/bytes/9", {"method": "POST", "headers": [("Content-Length", "0")]}),
]


def test_waf_without_bodies(rig):
    s = rig(waf(), var="waf_rules")
    got = statuses(s, GETS)
    deny = {"passwd", "traversal", "scanner and xss"}
    assert got == {n: 403 if n in deny else 200 for n, _, _ in GETS}
    assert s.get("/bytes/9", headers=[("User-Agent", "nikto")]).get("x-var") == "bad-ua"


SQLI = b"q=1 union select 2"
BODIES = [
    (b"name=x&v=1", [], 200), (SQLI, [], 403), (b"x" * 200000, [], 200),
    (pattern(300000) + SQLI, [], 403), (pattern(1000000) + SQLI, [], 403),
    # neither agent decodes an upload
    (gzip.compress(SQLI), ["gzip"], 200), (b"\x1f\x8b not gzip", ["gzip"], 200),
    (b"x" * 1100000, [], 413)]


@pytest.mark.parametrize("chunked", [False, True])
def test_waf_with_bodies(rig, chunked):
    s = rig(waf())
    for body, coding, status in BODIES:
        h = [("Content-Encoding", c) for c in coding]
        if chunked:
            h.append(("Transfer-Encoding", "chunked"))
            data = b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in
                            (body[i:i + 30000] for i in range(0, len(body), 30000))) + b"0\r\n\r\n"
        else:
            data = body
        c = s.client()
        r = c.get("/echo", method="POST", body=data, headers=h)
        assert r.status == status, (len(body), coding)
        assert status != 200 or json.loads(r.body)["sha"] == lab.sha(body)
        c.close()


def test_waf_h2(rig, certs):
    s = rig(waf(), tls=certs)

    def curl(uri, *a):
        p = subprocess.run(["curl", "-sk", "--http2", "-o", "/dev/null", "-w", "%{http_version} %{http_code}",
                            *a, f"https://127.0.0.1:{s.tls_port}{uri}"], capture_output=True, text=True)
        return p.stdout
    assert curl("/bytes/9") == "2 200"
    assert curl("/bytes/9?f=/etc/passwd") == "2 403"
    assert curl("/bytes/9", "-I") == "2 200"


# ---------------------------------------------------------------- crs_waf

RULES = """\
SecRuleEngine {engine}
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecRule ARGS:q "@contains attack" "id:1001,phase:2,deny,status:403,msg:'attack in q',severity:2"
SecRule REQUEST_HEADERS:X-Evil "@streq yes" "id:1002,phase:1,deny,status:406,msg:'evil header'"
SecRule REQUEST_HEADERS:X-Mark "@streq yes" "id:1003,phase:1,pass,log,msg:'marked request'"
SecRule RESPONSE_BODY "@contains SECRET-LEAK" "id:1004,phase:4,deny,status:403,msg:'leak in response'"
SecRule RESPONSE_STATUS "@streq 500" "id:1005,phase:3,deny,status:502,msg:'upstream error'"
SecRule SERVER_NAME "!@streq test.example" "id:1006,phase:1,pass,log,msg:'server name %{{MATCHED_VAR}}'"
SecRule &REQUEST_HEADERS:Host "@eq 0" "id:920280,phase:1,deny,status:400,msg:'Missing Host header'"
"""


def crs(tmp, engine="On"):
    conf = tmp / f"{engine}.conf"
    conf.write_text(RULES.format(engine=engine))
    return [BIN / "crs_waf", "--listen", "unix:{sock}", "--profile", f"p={conf}",
            "--default-profile", "p", "--events", "{tmp}/events.jsonl"]


def pages(s):
    leak = b"a" * 40000 + b"SECRET-LEAK" + b"b" * 40000
    s.up.pages.update({
        "/ok": ([], pattern(70000)), "/leak": ([], leak),
        "/leak.gz": (["Content-Encoding: gzip"], gzip.compress(leak, mtime=0)),
        "/bad.gz": (["Content-Encoding: gzip"], b"\x1f\x8b not gzip")})


CRS_REQS = [
    ("clean", "/ok", {}),
    ("attack", "/ok?q=attack", {}),
    ("evil header", "/ok", {"headers": [("X-Evil", "yes")]}),
    ("marked", "/ok", {"headers": [("X-Mark", "yes")]}),
    ("leak", "/leak", {}),
    ("coded leak", "/leak.gz", {}),
    ("broken coding", "/bad.gz", {}),
    ("upstream 500", "/status/500", {}),
    ("not found", "/none", {}),
    ("HEAD of a leak", "/leak", {"method": "HEAD"}),
]


def form(body, *more):
    return {"method": "POST", "body": body,
            "headers": [("Content-Type", "application/x-www-form-urlencoded"), *more]}


CRS_POSTS = [
    ("fine form", "/echo", form(b"q=fine")),
    ("attack form", "/echo", form(b"q=attack")),
    ("long attack form", "/echo", form(b"a=" + b"x" * 200000 + b"&q=attack")),
    ("coded attack form", "/echo", form(gzip.compress(b"q=attack", mtime=0), ("Content-Encoding", "gzip"))),
    ("json", "/echo", {"method": "POST", "body": b'{"a":"attack"}', "headers": [("Content-Type", "application/json")]}),
]


def test_crs_decisions(rig, tmp_path):
    s = rig(crs(tmp_path), hold=True)
    pages(s)
    assert statuses(s, CRS_REQS) == {
        "clean": 200, "attack": 403, "evil header": 406, "marked": 200, "leak": 403, "coded leak": 403,
        "broken coding": 403, "upstream 500": 502, "not found": 404, "HEAD of a leak": 200}
    assert s.get("/ok").body == pattern(70000)


def test_crs_bodies(rig, tmp_path):
    s = rig(crs(tmp_path))
    assert statuses(s, CRS_POSTS) == {"fine form": 200, "attack form": 403, "long attack form": 403,
                                      "coded attack form": 200, "json": 200}


def test_crs_detection_only(rig, tmp_path):
    s = rig(crs(tmp_path, "DetectionOnly"), hold=True)
    pages(s)
    assert set(statuses(s, CRS_REQS[:6]).values()) == {200}
    assert s.get("/echo", method="POST", body=b"q=attack").status == 200


def events(s, n):
    f = s.tmp / "events.jsonl"
    wait_for(lambda: f.exists() and f.read_text().count("\n") >= n, 5, f"{n} events")
    time.sleep(0.3)
    return [json.loads(x) for x in f.read_text().splitlines()]


def scrub(x):
    """without what differs from run to run"""
    if isinstance(x, dict):
        return {k: scrub(v) for k, v in x.items()
                if k not in ("time_stamp", "unique_id", "client_port", "host_port", "server_id", "id")}
    if isinstance(x, list):
        return [scrub(v) for v in x]
    return x


def both(factory, agent_cmd, drive, n):
    if not (NGX / "nginx").exists():
        pytest.skip("scripts/build-nginx.sh first")
    make, close = maker(factory)
    out = []
    for server in ("haproxy", "nginx"):
        s = make(server, agent_cmd, hold=True)
        pages(s)
        drive(s)
        out.append([scrub(e) for e in events(s, n)])
    close()
    return out


def test_crs_audit_log_is_the_same(tmp_path_factory, tmp_path):
    def drive(s):
        for _, uri, kw in CRS_REQS + CRS_POSTS:
            kw = {**kw, "headers": [*kw.get("headers", []), ("X-Id", "7")]}
            s.get(uri, **kw)
    ha, ngx = both(tmp_path_factory, crs(tmp_path), drive, 9)
    assert ha == ngx


# ---------------------------------------------------------------- leak_watch

PHRASE = b"You have an error in your SQL syntax"


def leak(tmp, *args):
    (tmp / "pm.txt").write_text(PHRASE.decode() + "\nORA-00933\n")
    return [BIN / "leak_watch", "--listen", "unix:{sock}", "--pm-file", tmp / "pm.txt",
            "--events", "{tmp}/events.jsonl", *args]


def test_leak_deny(rig, tmp_path):
    s = rig(leak(tmp_path, "--action", "deny", "--max-decoded", "8000000"), hold=True)
    at = (0, 10, 16384 - 10, 65536 - 20, 200001, 999000)
    for i in at:
        s.up.pages[f"/l{i}"] = ([], pattern(i) + PHRASE + pattern(1000000 - i))
    s.up.pages["/gz"] = (["Content-Encoding: gzip"], gzip.compress(pattern(300000) + PHRASE))
    c = s.client()
    for u in (*(f"/l{i}" for i in at), "/gz"):
        r = c.get(u)
        assert r.status == 403 and PHRASE not in r.body, u
    for u in ("/bytes/3000000", "/chunked/3000000", "/trailers/700000", "/bytes/0"):
        r = c.get(u)
        assert r.status == 200 and r.complete and r.body == pattern(int(u.split("/")[-1])), u
    assert s.get("/close/900000").body == pattern(900000)
    assert len(events(s, 7)) == 7


def test_leak_log_only(rig, tmp_path):
    """the agent allows as soon as it knows enough, with the body half-way"""
    s = rig(leak(tmp_path), hold=True)
    page = pattern(100000) + PHRASE + pattern(3000000)
    s.up.pages["/l"] = ([], page)
    r = s.get("/l")
    assert r.status == 200 and r.complete and r.body == page
    assert s.get("/chunked/5000000").body == pattern(5000000)       # past --max-decoded
    assert len(events(s, 1)) == 1


def test_leak_events_are_the_same(tmp_path_factory, tmp_path):
    def drive(s):
        s.up.pages["/sql"] = ([], b"x" * 100 + PHRASE + b" near 'x'")
        s.up.pages["/ora"] = (["Content-Encoding: gzip"], gzip.compress(b"ORA-00933: bad", mtime=0))
        s.get("/sql?id=1", headers=[("User-Agent", "t")])
        s.get("/ora", method="GET")
        s.get("/ok")
    ha, ngx = both(tmp_path_factory, leak(tmp_path, "--action", "deny"), drive, 2)
    assert ha == ngx


def test_leak_cannot_be_fetched_in_pieces(rig, tmp_path):
    s = rig(leak(tmp_path, "--action", "deny"), hold=True)
    s.up.pages["/l"] = ([], b"x" * 1000 + PHRASE + b"y" * 1000)
    got = b""
    for r in ("bytes=0-1010", "bytes=1011-"):
        r = s.get("/l", headers=[("Range", r)])
        got += r.body if r.status in (200, 206) else b""
    assert PHRASE not in got


def test_interim_responses_show_nothing(rig, tmp_path):
    s = rig(leak(tmp_path, "--action", "deny"), hold=True)
    c = s.client()
    r = c.get("/hints/300000")
    assert r.status == 200 and r.body == pattern(300000)
    assert not any(b"secret" in x.lower() or b"link" in x.lower() for x in c.interim), c.interim
    c.close()


def test_streams_are_not_held(rig, tmp_path):
    s = rig(leak(tmp_path, "--action", "deny"), hold=True)
    c = s.client(timeout=3)
    try:
        c.send("/sse")
        assert c.until(b"data: one\n\n") is not None
    finally:
        s.up.gate.set()
        c.close()
    c = s.client(timeout=2)
    c.send("/upgrade", headers=[("Connection", "Upgrade"), ("Upgrade", "echo")])
    assert b" 101 " in c.until(b"\r\n\r\n")
    c.sock.sendall(b"ping")
    assert c.exact(4)[0] == b"ping"
    c.close()


def test_leak_mixed_load(rig, tmp_path):
    s = rig(leak(tmp_path, "--action", "deny", "--max-decoded", "8000000"), hold=True)
    for i in range(20):
        s.up.pages[f"/l{i}"] = ([], pattern(i * 9973) + PHRASE + pattern(50000))
    errs, done = [], []

    def run(k):
        try:
            rnd, c = random.Random(k), s.client()
            for _ in range(40):
                if rnd.random() < 0.4:
                    r = c.get(f"/l{rnd.randrange(20)}")
                    ok = r.status == 403 and PHRASE not in r.body
                else:
                    n = rnd.choice((0, 10, 30000, 400000))
                    r = c.get(f"/{rnd.choice(('bytes', 'chunked'))}/{n}")
                    ok = r.status == 200 and r.body == pattern(n)
                done.append(1)
                if not ok or not r.complete:
                    errs.append((k, r.status, len(r.body)))
            c.close()
        except Exception as e:
            errs.append(repr(e)[:200])
    ts = [threading.Thread(target=run, args=(k,)) for k in range(16)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert not errs and len(done) == 640, errs[:5]
