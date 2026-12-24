"""corex-plat's policy agent, unmodified, behind HAProxy and, for the same
requests and the same bundle, behind nginx set up like the Angie config that
corex-plat generates.

scripts/build-policy-agent.sh and scripts/build-nginx.sh make the binaries;
without them the tests here are skipped."""
import gzip
import json
import os
import re
import signal
import socket
import subprocess
import time
from pathlib import Path
from urllib.parse import quote

import pytest

import lab
import h2fp
from lab import client_ctx, pattern, sha, wait_for
from test_agents import NGX, Nginx

AGENT = lab.ROOT / "build/agents/bin/policy-agent"
pytestmark = pytest.mark.skipif(not AGENT.exists(), reason="scripts/build-policy-agent.sh first")
KEY = "TEST_XNGIN_MASK_KEY"

# the xngin_var lines of the generated config, and what is the same in HAProxy
VARS = [("listener_id", "7", "7"), ("listener_name", "web", "web"), ("waf_profile", "strict", "strict"),
        ("proxy", "$hostname", "%[hostname]"), ("unique_id", "$xngin_unique_id", "%[var(txn.xngin.unique_id)]"),
        ("ssl_cipher", "$ssl_cipher", "%[ssl_fc_cipher]"), ("backend_id", "3", "3")]
SHOWN = ("unique_id", "rule", "waf_rules", "csp_report", "status_source")


class Front(Nginx):
    def __init__(self, tmp, agent_cmd, certs, response, timeout):
        self.tmp = Path(tmp)
        self.sock = str(self.tmp / "a.sock")
        self.stats_file, self.log = self.tmp / "stats.json", self.tmp / "nginx.log"
        self.rules, self.agent_cmd = {}, agent_cmd
        self.agent = self.proc = None
        self.up = lab.Upstream()
        self.port, self.tls_port = lab.free_port(), lab.free_port()
        self.start_agent()
        (self.tmp / "logs").mkdir()
        own = "\n".join(f'xngin_var {n} "{v}";' for n, v, _ in VARS)
        show = "\n".join(f"add_header X-V-{n.replace('_', '-')} $xngin_{n} always;" for n in SHOWN)
        self.launch(str(NGX / "nginx"), "-p", str(self.tmp), "-c", self.write(f"""
load_module {NGX}/ngx_http_xngin_module.so;
user root; daemon off; worker_processes 1; pid {self.tmp}/pid; error_log stderr warn;
events {{ worker_connections 512; }}
http {{
    access_log off; proxy_temp_path {self.tmp}/pt; client_body_temp_path {self.tmp}/bt;
    xngin_agent_group policy {{ server unix:{self.sock}; }}
    xngin_cache_zone policy_verdicts:8m;
    xngin_ip_bans shared:bans:1m; xngin_ja4_bans shared:bans:1m;
    server {{
        listen 127.0.0.1:{self.port};
        listen 127.0.0.1:{self.tls_port} ssl; listen 127.0.0.1:{self.tls_port} quic; http2 on;
        ssl_certificate {certs}/0.pem; ssl_certificate_key {certs}/0.pem;
        xngin_tls_inspect on; xngin_h2_inspect on; xngin_tcp_inspect on; xngin_ja4h_inspect on;
        xngin_enable on; xngin_group policy; xngin_timeout {timeout}; xngin_fail close;
        xngin_cache_key $binary_remote_addr$uri;
        {own}
        location / {{
            xngin_body_inspect on; xngin_body_max 1m;
            xngin_response {dict(hold="on", tap="async", off="off")[response]}; xngin_res_body_max 1m;
            {show}
            proxy_http_version 1.1; proxy_set_header Host $http_host; proxy_set_header Connection "";
            proxy_pass http://127.0.0.1:{self.up.port};
        }}
    }}
}}
"""))


@pytest.fixture(params=["haproxy", "nginx"])
def policy(request, tmp_path_factory, certs, monkeypatch):
    """policy(bundle, response=hold|tap|off): that server with the agent behind it"""
    if request.param == "nginx" and not (NGX / "nginx").exists():
        pytest.skip("scripts/build-nginx.sh first")
    monkeypatch.setenv("POLICY_AGENT_DEBUG_LISTEN", "off")
    monkeypatch.setenv(KEY, "0123456789abcdef0123456789abcdef")
    made = []

    def make(bundle, response="hold", timeout="6s"):
        tmp = tmp_path_factory.mktemp("s")
        (tmp / "bundle.json").write_text(json.dumps({"version": 1, **bundle}))
        cmd = [AGENT, "--listen", "unix:{sock}", "--config", "{tmp}/bundle.json", "--events", "{tmp}/events.log"]
        if request.param == "nginx":
            s = Front(tmp, cmd, certs, response, timeout)
        else:
            s = lab.Stack(
                tmp, agent_cmd=cmd, tls=f"crt {certs}/0.pem alpn h2,http/1.1", quic=True, nbthread=4,
                agent_be="timeout server 30s",
                front="\n    ".join(f"http-after-response set-header X-V-{n.replace('_', '-')} "
                                    f"%[var(txn.xngin.{n})] if {{ var(txn.xngin.{n}) -m found }}" for n in SHOWN),
                flt=f"timeout {timeout} fail close tls-inspect tcp-inspect ja4h-inspect ja4h-h3-host h2-inspect "
                    f"request-body hold request-body-max 1m response {response} response-body-max 1m "
                    + " ".join(f'var {n} "{v}"' for n, _, v in VARS))
        s.name = request.param
        s.events = lambda n=0: events(s, n)
        made.append(s)
        return s
    yield make
    for s in made:
        s.stop()


def events(s, n):
    f = s.tmp / "events.log"

    def read():
        return [json.loads(x) for x in f.read_text().splitlines()] if f.exists() else []
    if n:
        wait_for(lambda: len(read()) >= n, 5, f"{n} events")
    return read()


def when(field, value, op="=", **kw):
    return {"type": "compare", "field": field, "op": op, "value": value, **kw}


def query(word):
    return when("http.request.uri.query", word, "contains")


def rule(i, ast, action="block", **kw):
    return {"id": i, "name": f"r{i}", "enabled": True, "priority": i, "log": True, "expression_ast": ast,
            "action": action, **kw}


def test_rules(policy):
    big = "<p>{{ request_id }}</p>" + "x" * 60000 + "END"
    s = policy({"security_rules": [
        rule(1, query("block")), rule(2, query("large"), status=451),
        rule(3, query("move"), "redirect", action_params={"url": "https://x.example/a?b=1", "code": 307}),
        rule(4, query("own"), "custom_response", status=418,
             action_params={"content_type": "application/json", "body": "{\"a\":1}"}),
        rule(5, query("other"), listener_ids=[8]), rule(6, query("here"), listener_ids=[7], status=410),
        rule(7, when("http.request.headers[\"x-bad\"]", "1")), rule(8, when("http.request.cookies[\"who\"]", "eve")),
        rule(9, {"type": "in_list", "field": "ip.src", "list_type": "network", "list_name": "lab", "negated": True}),
        rule(10, when("http.request.method", "DELETE"), status=405),
        rule(11, when("http.response.headers[\"x-up\"]", "2"))],
        "lists": {"network:lab": {"kind": "network", "name": "lab", "entries": ["127.0.0.0/8"]}},
        "error_pages": {"7": {"403": {"content_type": "text/html", "content": "<h1>{{ status }} {{ path }}</h1>"},
                              "451": {"content_type": "text/html", "content": big}}}}, response="off")
    c = s.client()

    def ask(uri, **kw):
        nonlocal c
        r = c.get(uri, **kw)
        if r.get("connection") == "close":
            c = s.client()
        return r
    r = ask("/bytes/9")
    assert r.status == 200 and r.get("x-v-unique-id") and r.get("x-v-status-source") is None
    r = ask("/bytes/9?block")
    assert r.status == 403 and r.get("content-type") == "text/html" and b"/bytes/9" in r.body
    assert r.get("x-v-status-source") == "edge" and r.get("x-v-unique-id") == s.events(1)[-1]["unique_id"]
    for _ in range(2):
        r = ask("/bytes/9?large")
        assert r.status == 451 and r.body.endswith(b"END") and len(r.body) > 60000
        assert r.get("content-type") == "text/html"
    r = ask("/bytes/9?move")
    assert (r.status, r.get("location")) == (307, "https://x.example/a?b=1")
    r = ask("/bytes/9?own")
    assert (r.status, r.get("content-type"), r.body) == (418, "application/json", b'{"a":1}')
    assert [ask("/bytes/9?" + q).status for q in ("other", "here")] == [200, 410]
    assert ask("/bytes/9", headers=[("X-Bad", "1")]).status == 403
    assert ask("/bytes/9", headers=[("Cookie", "a=b; who=eve")]).status == 403
    assert ask("/bytes/9", method="DELETE").status == 405
    assert ask("/bytes/9?large", method="HEAD").status == 451
    assert s.up.hits == 2
    assert [e["status"] for e in s.events(10)] == [403, 451, 451, 0, 418, 410, 403, 403, 405, 451]


def test_rate_limits(policy):
    s = policy({"rate_limits": [
        {"id": 1, "name": "few", "enabled": True, "priority": 1, "events": 5, "window_secs": 60, "path_pattern": "/bytes"},
        {"id": 2, "name": "gone", "enabled": True, "priority": 2, "limit_type": "response_code", "match_status_code": 404,
         "events": 2, "window_secs": 60, "path_pattern": "/nothing"},
        {"id": 3, "name": "slow", "enabled": True, "priority": 3, "events": 1, "window_secs": 60, "action": "tarpit",
         "path_pattern": "/echo"}]})
    c = s.client()
    assert [s.get("/bytes/9").status for _ in range(8)] == [200] * 5 + [429] * 3
    assert s.get("/bytes/9", method="POST", body=pattern(100000)).status == 429
    assert [s.get("/nothing").status for _ in range(5)][:2] == [404] * 2 and s.get("/nothing").status == 429
    assert s.get("/echo").status == 200
    t0 = time.monotonic()
    assert s.get("/echo").status == 429 and 4.5 < time.monotonic() - t0 < 6
    assert c.get("/status/200").status == 200


WAF = """SecRuleEngine On
SecRequestBodyAccess On
SecResponseBodyAccess On
SecResponseBodyMimeType text/plain
SecRule ARGS "@contains union select" "id:101,phase:2,deny,status:403,log"
SecRule REQUEST_HEADERS:User-Agent "@contains sqlmap" "id:102,phase:1,deny,status:406,log"
SecRule RESPONSE_BODY "@contains 0001000" "id:103,phase:4,deny,status:502,log"
"""


def test_waf(policy):
    s = policy({"waf_profiles": {"strict": {"directives": WAF}, "other": {"directives": "SecRuleEngine Off"}},
                "error_pages": {"*": {"403": {"content_type": "text/html", "content": "waf " + "y" * 20000}}}})
    form = [("Content-Type", "application/x-www-form-urlencoded")]
    assert s.get("/bytes/9?q=union+select").status == 403
    r = s.get("/echo", method="POST", headers=form, body=b"q=1+union+select")
    assert r.status == 403 and r.body == b"waf " + b"y" * 20000 and r.get("x-v-waf-rules") == "101"
    body = b"a=" + b"z" * 300000
    r = s.get("/echo", method="POST", headers=form, body=body)
    assert r.status == 200 and json.loads(r.body)["sha"] == sha(body)
    assert s.get("/echo", method="POST", headers=form, body=body + b"&q=union select").status == 403
    assert s.get("/bytes/9", headers=[("User-Agent", "sqlmap/1")]).status == 406
    assert s.get("/bytes/4000").status == 200
    assert s.get("/bytes/9000").status == 502
    chunked = b"".join(b"%x\r\n%s\r\n" % (len(p), p) for p in (b"q=1+uni", b"on+select")) + b"0\r\n\r\n"
    assert s.get("/echo", method="POST", headers=[*form, ("Transfer-Encoding", "chunked")], body=chunked).status == 403
    # larger than either server inspects
    assert s.get("/echo", method="POST", headers=form, body=b"a=" + b"z" * 1100000).status == 413


def mask(**kw):
    return {"id": 3, "name": "mask", "enabled": True, "priority": 3, "transform_type": "mask", "mask_mode": "regex",
            "find_regex": "[a-z]+@corp.example", "token_mode": "encrypt", "encrypt_key_env": KEY,
            "path_patterns": ["/mail"], **kw}


def test_transforms(policy):
    s = policy({"resp_transform": {"enabled": True, "rules": [
        {"id": 1, "name": "redact", "enabled": True, "priority": 1, "transform_type": "replace", "find_regex": "0000(..)8",
         "replace_string": "<$1>", "path_patterns": ["/bytes", "/chunked", "/zip"]},
        {"id": 2, "name": "script", "enabled": True, "priority": 2, "transform_type": "inject", "find_regex": "</head>",
         "inject_string": "<script src=/b.js></script>", "inject_position": "before", "content_types": ["text/html"],
         "path_patterns": ["/page"]},
        mask(detokenize_query=True, token_prefix="ENC_")]}})
    s.up.pages["/page"] = (["Content-Type: text/html"], b"<html><head></head>hi")
    s.up.pages["/mail"] = ([], b"from bob@corp.example to eve@else.example")
    s.up.pages["/zip"] = (["Content-Encoding: gzip"], gzip.compress(pattern(5000)))
    c = s.client()

    def redacted(n):
        return re.sub(rb"0000(..)8", rb"<\1>", pattern(n))
    for n in (100, 7000, 20000, 500000):        # streamed when over 8 KiB
        for kind in ("bytes", "chunked"):
            r = c.get(f"/{kind}/{n}")
            assert r.status == 200 and r.body == redacted(n) and r.complete, (kind, n, len(r.body))
    # The agent compresses its new body again and expects the old header to
    # stay. Neither server keeps it: a header that describes the old body goes.
    r = c.get("/zip")
    assert r.get("content-encoding") is None and gzip.decompress(r.body) == redacted(5000)
    assert c.get("/bytes/100", method="HEAD").get("content-length") == "100"
    r = c.get("/page")
    assert r.body in (b"<html><head><script src=/b.js></script></head>hi", b"<html><head></head>hi")
    r = c.get("/mail")
    m = re.fullmatch(rb"from (ENC_\S+) to eve@else.example", r.body)
    assert m, r.body
    token = m[1]
    # and back again: the application never sees the token
    for size in (0, 7000, 30000):
        r = c.get("/echo", method="POST", body=b"x" * size + b" to=" + token)
        e = json.loads(r.body)
        assert e["sha"] == sha(b"x" * size + b" to=bob@corp.example"), size
        assert dict(e["headers"])["content-length"] == str(e["body"])
    e = json.loads(c.get("/echo?a=1&to=" + quote(token.decode(), safe="")).body)
    assert "ENC_" not in e["uri"] and "bob" in e["uri"] and "corp.example" in e["uri"], e["uri"]


def test_page_protect(policy):
    csp = "default-src 'self'; report-uri /_csp"
    s = policy({"page_protect": {"enabled": True, "report_path": "/_csp", "policies": [
        {"name": "p", "header": "Content-Security-Policy", "value": csp, "sample_rate": 100, "backend_ids": [3]},
        {"name": "q", "header": "Content-Security-Policy-Report-Only", "value": "x", "sample_rate": 100, "backend_ids": [4]}]}})
    s.up.pages["/a"] = (["Set-Cookie: a=1", "Set-Cookie: b=2"], pattern(20000))
    r = s.get("/a")
    assert r.status == 200 and r.body == pattern(20000)
    assert r.get("content-security-policy") == csp and r.get("content-security-policy-report-only") is None
    assert [v for k, v in r.headers if k == "set-cookie"] == ["a=1", "b=2"]
    report = b'{"csp-report":{"blocked-uri":"https://evil.example"}}'
    r = s.get("/_csp", method="POST", body=report, headers=[("Content-Type", "application/csp-report")])
    assert r.status == 404 and "evil.example" in r.get("x-v-csp-report")


LEAK = {"enabled": True, "phrases": ["SQL syntax"], "deny_status": 451}


@pytest.mark.parametrize("zipped", [False, True])
@pytest.mark.parametrize("mode", ["hold", "tap"])
def test_leak_watch(policy, mode, zipped):
    s = policy({"leak_watch": {**LEAK, "action": "deny"}}, response=mode)
    page = pattern(100000) + b"error in your SQL syntax" + pattern(100000)
    h = ["Content-Encoding: gzip"] if zipped else []
    s.up.pages["/leak"] = (h, gzip.compress(page) if zipped else page)
    s.up.pages["/fine"] = (h, gzip.compress(pattern(50000)) if zipped else pattern(50000))
    assert s.get("/fine").status == 200
    r = s.get("/leak")
    e, = s.events(1)
    assert e["module"] == "leak_watch" and e["uri"] == "/leak" and "SQL syntax" in e["msg"]
    if mode == "hold":
        assert r.status == 451 and b"SQL" not in r.body and e["status"] == 451
    else:
        assert r.status == 200 and r.body == s.up.pages["/leak"][1]
        assert e["unique_id"] == r.get("x-v-unique-id")


def test_one_id_for_request_and_response(policy):
    """the event of a response carries the id its request was given"""
    s = policy({"security_rules": [rule(1, when("http.response.headers[\"x-up\"]", "1"), status=404)]})
    seen = set()
    c = s.client()
    for i in range(1, 6):
        r = c.get("/bytes/9")
        assert r.status == 404
        e = s.events(i)[-1]
        assert e["unique_id"] == r.get("x-v-unique-id") and e["unique_id"].startswith("7F000001:")
        seen.add(e["unique_id"])
        if r.get("connection") == "close":
            c = s.client()
    assert len(seen) == 5


# ---- the client's fingerprints, as the agent logs them

def h2(s, settings, wu, prios, order, extra=None):
    ctx = client_ctx()
    ctx.set_alpn_protocols(["h2"])
    sock = ctx.wrap_socket(socket.create_connection(("127.0.0.1", s.tls_port), 5))
    h2fp.h2_handshake(sock, settings, wu, prios, order, authority="a.example")
    sock.close()


def test_fingerprints_seen_by_the_rules(policy):
    """a rule per fingerprint: only right values lead to these answers"""
    akamai = "1:65536;4:131072;GREASE|12517377|5:1:0:201|m,p,a,s"
    probe = policy({"security_rules": [rule(1, when("http.request.method", "GET"))]}, response="off")
    curl(probe, "--http2")
    curl(probe, "--http1.1")
    e2, e1 = probe.events(2)
    assert re.fullmatch(r"t13d\d{4}h2_[0-9a-f]{12}_[0-9a-f]{12}", e2["ja4"]), e2
    assert e2["ja4h"].startswith("ge20nn") and e1["ja4h"].startswith("ge11nn")
    probe.get("/")
    ja4t = r"^\d+_2-4-8-1-3_\d+_\d+$"
    s = policy({"security_rules": [
        rule(1, when("http.request.h2fp", akamai), status=410),
        rule(2, when("http.request.ja4", e1["ja4"]), status=451),
        rule(3, when("http.request.ja4h", e2["ja4h"]), status=423),
        rule(4, when("http.request.h3fp", r"^[^|]+\|[^|]*\|[^|]*\|0:0:0:.*\|m,s,a,p\|", "~"), status=424),
        rule(5, when("http.request.ja4t", ja4t, "~"), status=406)]}, response="off")
    h2(s, [(1, 65536), (4, 131072), (0x1a1a, 5)], 12517376 + 1, [(5, 1, 0, 201)], "m,p,a,s")
    assert s.events(1)[0]["status"] == 410
    assert curl(s, "--http1.1") == "1.1 451"
    assert curl(s, "--http2") == "2 423"
    assert s.get("/bytes/9").status == 406
    for _ in range(3):                  # its SETTINGS may be behind the request
        if (got := curl(s, "--http3-only", "-H", "X-3: 1")) == "3 424":
            break
    assert got == "3 424", s.logs()[-800:]


def curl(s, *args):
    p = subprocess.run(["curl", "-sk", "--max-time", "10", "-w", "%{http_version} %{http_code}\n", "-o", "/dev/null",
                        "--resolve", f"a.example:{s.tls_port}:127.0.0.1", f"https://a.example:{s.tls_port}/bytes/9", *args],
                       capture_output=True, text=True)
    return p.stdout.split("\n")[0]


def test_agent_replaced(policy):
    """what a deployment does: the agent restarts, requests wait or fail closed"""
    s = policy({"security_rules": [rule(1, query("block"))]}, timeout="2s")
    c = s.client()
    assert c.get("/bytes/9").status == 200
    s.agent.send_signal(signal.SIGTERM)
    s.agent.wait(10)
    s.start_agent()
    wait_for(lambda: s.get("/bytes/9").status == 200, 5, "the new agent")
    assert s.get("/bytes/9?block").status == 403
