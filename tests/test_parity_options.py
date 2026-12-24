"""The same configuration and requests on HAProxy and nginx: the client gets the
same answer and the agent sees the same, but for what DIFFERENT lists."""
import json

import pytest

from lab import pattern
from test_agents import NGX, Nginx
from test_options import HUGE

pytestmark = pytest.mark.skipif(not (NGX / "nginx").exists(), reason="scripts/build-nginx.sh first")
SECRET = [("Cookie", "a=1"), ("X-Secret", "2"), ("X-Open", "3")]
RANGE = [("Range", "bytes=10-19")]
CACHED = {"rules": [{"match": {"uri_contains": "deny"}, "verdict": {"action": "deny", "status": 451, "body": "page",
                                                                    "cache_ttl": 60}},
                    {"match": {"uri_contains": "allow"}, "verdict": {"action": "allow", "cache_ttl": 60,
                                                                     "res_hdr_set": {"x-r": "1"}}}]}
CHAIN = {"rules": [{"match": {"uri_contains": "no"}, "verdict": {"action": "deny", "status": 451}}],
         "default": {"action": "allow", "hdr_set": {"x-a": "1"}, "res_hdr_set": {"x-r": "1"}}}


class Conf(Nginx):
    def __init__(self, tmp, rules, front, hold):
        self.wanted = rules
        super().__init__(tmp, None, hold, front)

    def start_agent(self):
        self.rules = self.wanted
        super().start_agent()

    def write(self, conf):
        # one worker, one connection to the agent, as with one thread here
        return super().write(conf.replace("worker_processes 2", "worker_processes 1").replace(
            "access_log off;", "access_log off; large_client_header_buffers 8 32k; proxy_buffers 8 64k; "
            "proxy_buffer_size 64k; proxy_busy_buffers_size 128k; xngin_cache_zone zone:1m;"))


# name: (rules, HAProxy's options, nginx's directives, requests: URI, headers and method)
CASES = {
    "exclude": ({}, "header-exclude cookie,x-secret ja4h-inspect",
                "xngin_header_exclude cookie x-secret; xngin_ja4h_inspect on;", [("/echo", SECRET)]),
    "include": ({}, "header-include x-open ja4h-inspect", "xngin_header_include x-open; xngin_ja4h_inspect on;",
                [("/echo", SECRET)]),
    "head deny": ({}, "head-oversize deny", "", [("/echo", HUGE)]),
    "head pass": ({}, "head-oversize pass", "xngin_head_uninspectable pass;", [("/echo", HUGE)]),
    "head trim": ({}, "head-oversize trim", "xngin_head_uninspectable trim;", [("/echo", HUGE)]),
    "range strip": ({}, "response hold", "", [("/page", RANGE)]),
    "range pass": ({}, "response hold response-range pass", "xngin_res_range pass;", [("/page", RANGE)]),
    "range fail": ({}, "response hold response-range fail", "xngin_res_range fail;", [("/page", RANGE)]),
    "types": ({"res_default": {"action": "deny"}}, "response hold response-types text/html,text/css",
              "xngin_response_types text/html text/css;", [("/bytes/9", []), ("/page.css", [])]),
    "res-body": ({"default": {"action": "allow", "res_body": "instead", "res_hdr_set": {"x-r": "1"}}}, "response hold",
                 "", [("/bytes/900", []), ("/chunked/90000", []), ("/status/204", [])]),
    "no body": ({}, "response hold", "", [("/bytes/900", [], "HEAD"), ("/status/204", []), ("/status/304", [])]),
    "cache": (CACHED, 'cache-key "%[path]"', "xngin_cache_key $uri;",
              [("/bytes/1?deny", []), ("/bytes/1", []), ("/bytes/2?allow", []), ("/bytes/2", []), ("/bytes/3", []),
               ("/bytes/3", [])]),
    # one agent is there already, in both
    "chain": (CHAIN, "agent agents", "xngin_group agents;", [("/echo", []), ("/echo?no", [])]),
}
# what HAProxy does otherwise, on purpose: see "Behaviour worth knowing" in the README
DIFFERENT = {
    # the agent sees the Range that the client sent; nginx takes it out before it asks
    "range strip": {"headers": [["host", "test.example"], ["range", "bytes=10-19"]]},
    # the agent is asked about responses that have no body; nginx lets them pass
    "no body": {"notifies": 6, "res_notifies": 3},
    "res-body": {"notifies": 4, "res_notifies": 1},
}


@pytest.mark.parametrize("name", CASES)
def test_alike(stack, tmp_path_factory, name):
    rules, flt, front, requests = CASES[name]
    ours = stack(rules=rules, flt="request-body hold request-body-max 1m timeout 3s " + flt, nbthread=1,
                 glob="tune.bufsize 65536")
    theirs = Conf(tmp_path_factory.mktemp("s"), rules, front, "response hold" in flt)
    try:
        got = [run(s, requests) for s in (ours, theirs)]
    finally:
        theirs.stop()
    different = DIFFERENT.get(name, {})
    assert got[0] == {**got[1], **different}
    assert all(got[1][k] != v for k, v in different.items()), "nginx does the same now"


def run(s, requests):
    s.up.pages["/page"] = (["Accept-Ranges: bytes"], pattern(1000))
    s.up.pages["/page.css"] = ([], pattern(1000), "Text/CSS; charset=x")
    out = []
    for uri, headers, *method in requests:
        r = s.get(uri, headers=headers, method=method[0] if method else "GET")
        body = r.body if r.status < 400 or r.body == b"page" else b""       # not the server's own error page
        if uri.startswith("/echo") and r.status == 200:
            j = json.loads(body)
            body = j["uri"], sorted((k, v) for k, v in j["headers"] if k in ("x-a", "x-open", "cookie"))
        out.append((r.status, body, r.get("x-r")))
    st = s.stats()
    assert st["verdicts"] == st["notifies"]
    last = st["last_request"] or {}
    seen = {k: last.get(k) for k in ("uri", "ja4h", "ja4h-raw", "headers-truncated", "headers-dropped")}
    # nginx sends what it has read, in the order of its own parsing
    seen["headers"] = sorted([k, v] for k, v in last.get("headers", []) if k not in ("connection",))
    return {"answers": out, "notifies": st["notifies"], "res_notifies": st["res_notifies"], "hits": s.up.hits, **seen}
