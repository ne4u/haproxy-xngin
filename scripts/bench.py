"""Runs inside the container of scripts/bench.sh.

wrk -> HAProxy or nginx (2 threads or workers) -> nginx as the server of both,
and nginx-xngin's C echo agent for both. Each part has CPUs of its own. Both run
all the time and take turns under load, lane by lane, so that what else the
machine does hits both alike.

Per lane: requests/s, latency and CPU time of the server per request with many
connections; latency with a single one."""
import argparse
import json
import mmap
import os
import re
import statistics
import struct
import subprocess
import time
from pathlib import Path

CPUS = {"server": "0-1", "agent": "2-3", "upstream": "4-5", "wrk": "6-9"}
T = Path("/tmp/b")
UP = 9000
TICK = os.sysconf("SC_CLK_TCK")

# name: (HAProxy's filter options, nginx's directives, path, POST size, TLS, new connection each)
# None: without the filter and the module
HOLD_REQ = ("request-body hold request-body-max 128k", "xngin_body_inspect on; xngin_body_max 128k;")
HOLD_RES = ("response hold response-body-max 128k", "xngin_response on; xngin_res_body_max 128k;")
FP = ("tls-inspect ja4h-inspect", "xngin_tls_inspect on; xngin_ja4h_inspect on;")
LANES = {
    "plain":        (None, None, "/1k", 0, 0, 0),
    "request":      ("", "", "/1k", 0, 0, 0),
    "async":        (",mode=async", "xngin_mode async;", "/1k", 0, 0, 0),
    "cache hit":    ('cache-key "%[path]"', "xngin_cache_key $uri;", "/1k", 0, 0, 0),
    "chain of 2":   ("agent agents", "xngin_group agents; xngin_group agents;", "/1k", 0, 0, 0),
    "response 1k":  (*HOLD_RES, "/1k", 0, 0, 0),
    "plain 64k":    (None, None, "/64k", 0, 0, 0),
    "response 64k": (*HOLD_RES, "/64k", 0, 0, 0),
    "plain POST 64k": (None, None, "/post", 65536, 0, 0),
    "body 64k":     (*HOLD_REQ, "/post", 65536, 0, 0),
    "plain TLS":    (None, None, "/1k", 0, 1, 0),
    "TLS + JA4/H":  (*FP, "/1k", 0, 1, 0),
    "plain handshake": (None, None, "/1k", 0, 1, 1),
    "handshake + JA4/H": (*FP, "/1k", 0, 1, 1),
}
BASE = {"response 64k": "plain 64k", "body 64k": "plain POST 64k", "TLS + JA4/H": "plain TLS",
        "handshake + JA4/H": "plain handshake"}
NOTIFIES = {"plain": 0, "cache hit": 0, "chain of 2": 2, "response 1k": 2, "response 64k": 2}


def agent():
    """The echo agent, which answers at the NOTIFY, made to wait for a whole body,
    to allow with a cache-ttl in place of variables, and to count."""
    s = Path("/echo_agent.c").read_text()

    def sub(a, b):
        nonlocal s
        assert s.count(a) == 1, a
        s = s.replace(a, b)
    sub("    case FT_NOTIFY:\n", """    case FT_NOTIFY:
        __atomic_add_fetch(&counts[0], 1, __ATOMIC_RELAXED);
        if (flags & 0x100) return 0;
""")
    sub("    case FT_BODY:\n", """        return 0;
    case FT_BODY:
        __atomic_add_fetch(&counts[1], len, __ATOMIC_RELAXED);
        if (flags & 0x100) return send_verdict(fd, sid, 0);
""")
    i, j = s.index('    p = enc_kv_name(p, "vars", 4);'), s.index("    p += q - inner;\n")
    s = s[:i] + '    p = enc_kv_uint(p, "cache-ttl", 3600); (void) q;\n' + s[j + len("    p += q - inner;\n"):]
    sub("static int64_t\nnow_us(void)", """#include <fcntl.h>
#include <sys/mman.h>
static uint64_t *counts;
static int64_t
now_us(void)""")
    sub("    build_hello();\n", """    build_hello();
    counts = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, open("/tmp/b/counts", O_RDWR), 0);
""")
    (T / "agent.c").write_text(s)
    subprocess.run(["gcc", "-O2", "-pthread", "-o", T / "agent", T / "agent.c"], check=True)


def configs(lanes):
    ha = ["global", " nbthread 2", *([f" tune.bufsize {OPT.bufsize}"] if OPT.bufsize else []), " chroot /", " maxconn 4000", " stats socket /tmp/b/ha.sock", "defaults", " mode http",
          " timeout connect 5s", " timeout client 30s", " timeout server 30s", " http-reuse always",
          " option http-keep-alive", "backend up", f" server u 127.0.0.1:{UP}", "backend agents", " mode tcp",
          " server a unix@/tmp/b/a.sock"]
    ng = [f"load_module /work/build/bench/nginx/ngx_http_xngin_module.so; user root; worker_processes 2; daemon off;",
          "pid /tmp/b/ng.pid; error_log /tmp/b/ng.log warn; events { worker_connections 2048; }",
          "http { access_log off; keepalive_requests 100000000; client_body_buffer_size 128k; proxy_buffers 16 16k;",
          "xngin_cache_zone verdicts:1m; xngin_agent_group agents { server unix:/tmp/b/a.sock; keepalive %d; }" % OPT.conns,
          f"upstream up {{ server 127.0.0.1:{UP}; keepalive 64; keepalive_requests 100000000; }}"]
    for i, n in enumerate(lanes):
        h, d, _, _, tls, _ = LANES[n]
        port = 8000 + i
        ha += [f"frontend f{i}", f" bind 127.0.0.1:{port}" + (" ssl crt /tmp/b/both.pem alpn http/1.1" if tls else ""),
               " default_backend up"]
        if h is not None:
            sep = "" if h.startswith(",") else " timeout 2s fail close "
            ha.append(f" filter xngin agent agents{sep}{h}")
        ng += [f"server {{ listen 127.0.0.1:{port + 100}{' ssl' if tls else ''};",
               "ssl_certificate /tmp/b/both.pem; ssl_certificate_key /tmp/b/both.pem;" if tls else ""]
        if d is not None and "xngin_tls_inspect" in d:
            ng.append("xngin_tls_inspect on;")
            d = d.replace("xngin_tls_inspect on;", "")
        ng.append("location / { proxy_pass http://up; proxy_http_version 1.1; proxy_set_header Connection '';")
        if d is not None:
            ng.append("xngin_enable on; xngin_timeout 2s; xngin_fail close;"
                      + ("" if "xngin_group" in d else "xngin_group agents;") + d)
        ng.append("} }")
    (T / "ha.cfg").write_text("\n".join(ha) + "\n")
    (T / "ng.cfg").write_text("\n".join(ng) + "\n}\n")
    (T / "up.cfg").write_text(f"""user root; worker_processes 2; daemon off; pid /tmp/b/up.pid; error_log /tmp/b/up.log crit;
events {{ worker_connections 2048; }}
http {{ access_log off; keepalive_requests 100000000; sendfile on; open_file_cache max=10; client_max_body_size 1m;
client_body_buffer_size 128k; server {{ listen 127.0.0.1:{UP} backlog=4096; root /tmp/b/www; location /post {{ return 200 ok; }} }} }}
""")


def tree(pid):
    out = [pid]
    for p in Path(f"/proc/{pid}/task").iterdir():
        for c in (p / "children").read_text().split():
            out += tree(int(c))
    return out


def cpu(pid):
    """seconds, of a process and its children"""
    n = 0
    for p in tree(pid):
        f = Path(f"/proc/{p}/stat").read_text().rsplit(")", 1)[1].split()
        n += int(f[11]) + int(f[12])
    return n / TICK


def us(txt):
    n, unit = re.fullmatch(r"([\d.]+)(us|ms|s|m)", txt).groups()
    return float(n) * {"us": 1, "ms": 1e3, "s": 1e6, "m": 6e7}[unit]


def wrk(port, lane, conns, secs):
    _, _, path, size, tls, close = LANES[lane]
    lua = T / "x.lua"
    lua.write_text((f'wrk.method = "POST"\nwrk.body = string.rep("x", {size})\n' if size else "")
                   + ('wrk.headers["Connection"] = "close"\n' if close else ""))
    before = {k: cpu(p.pid) for k, p in PROCS.items()}
    seen = struct.unpack("QQ", COUNTS[:16])
    t0 = time.monotonic()
    out = subprocess.run(["taskset", "-c", CPUS["wrk"], "wrk", "-t", str(min(4, conns)), "-c", str(conns), "-d", f"{secs}s",
                          "--latency", "-s", str(lua), f"http{'s' if tls else ''}://127.0.0.1:{port}{path}"],
                         capture_output=True, text=True).stdout
    took = time.monotonic() - t0
    m = re.search(r"(\d+) requests in ([\d.]+\w+)", out)
    n = int(m[1])
    assert n, (lane, port, out, *(f.read_text()[-600:] for f in T.glob('*.err')), (T / 'ng.log').read_text()[-600:])
    used = {k: cpu(p.pid) - before[k] for k, p in PROCS.items()}
    now = struct.unpack("QQ", COUNTS[:16])
    return {"rps": float(re.search(r"Requests/sec:\s+([\d.]+)", out)[1]),
            "p50": us(re.search(r"(?m)^\s*50%\s+(\S+)", out)[1]), "p99": us(re.search(r"(?m)^\s*99%\s+(\S+)", out)[1]),
            "cpu": {k: v / took for k, v in used.items()}, "used": used, "n": n,
            "notifies": (now[0] - seen[0]) / n, "bytes": (now[1] - seen[1]) / n,
            "bad": [x.strip() for x in out.splitlines() if "Non-2xx" in x or ("Socket errors" in x and not close)]}


def main():
    T.mkdir()
    (T / "www").mkdir()
    (T / "www/1k").write_bytes(b"x" * 1024)
    (T / "www/64k").write_bytes(b"x" * 65536)
    (T / "counts").write_bytes(b"\0" * 4096)
    global COUNTS
    COUNTS = mmap.mmap(os.open(T / "counts", os.O_RDWR), 4096)
    subprocess.run("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=b "
                   "-keyout /tmp/b/k -out /tmp/b/c 2>/dev/null && cat /tmp/b/c /tmp/b/k >/tmp/b/both.pem", shell=True, check=True)
    lanes = [n for n in LANES if not OPT.lanes or n in OPT.lanes.split(",")]
    agent()
    configs(lanes)
    nginx = "/work/build/bench/nginx/nginx"
    for name, where, cmd in (("upstream", "upstream", [nginx, "-p", str(T), "-c", str(T / "up.cfg")]),
                             ("agent", "agent", [str(T / "agent"), "-listen", "unix:/tmp/b/a.sock"]),
                             ("haproxy", "server", [f"/work/build/{OPT.build}/haproxy", "-db", "-f", str(T / "ha.cfg")]),
                             ("nginx", "server", [nginx, "-p", str(T), "-c", str(T / "ng.cfg")])):
        PROCS[name] = subprocess.Popen(["taskset", "-c", CPUS[where], *cmd], stderr=open(T / f"{name}.err", "w"))
        time.sleep(0.5)
        assert PROCS[name].poll() is None, (T / f"{name}.err").read_text()

    rows = {(n, s): {"many": [], "one": []} for n in lanes for s in ("haproxy", "nginx")}
    for i, n in enumerate(lanes):
        for off in (0, 100):
            wrk(8000 + i + off, n, 16, 1)               # connections, caches
    for r in range(OPT.rounds):
        for i, n in enumerate(lanes):
            pair = [("haproxy", 8000 + i), ("nginx", 8100 + i)]
            for s, port in pair if r % 2 == 0 else pair[::-1]:
                rows[n, s]["many"].append(wrk(port, n, OPT.c, OPT.secs))
                rows[n, s]["one"].append(wrk(port, n, 1, 1))
    report(lanes, rows)
    Path("/work/build/bench/results.json").write_text(json.dumps({f"{n}/{s}": v for (n, s), v in rows.items()}, indent=1))


def med(runs, f):
    return statistics.median(f(x) for x in runs)


def report(lanes, rows):
    print(f"{OPT.c} connections, {OPT.rounds} rounds of {OPT.secs} s, medians; rps range over the rounds; cpu: of the server, "
          "+: over the lane without the filter\n")
    print(f"{'lane':18}{'server':8}{'rps':>8}{'range':>16}{'p50 us':>8}{'p99 us':>8}{'cpu us':>8}{'+':>7}{'1c p50':>8}{'+':>6}"
          f"{'srv%':>6}{'agt%':>6}{'up%':>5}{'ntfy':>6}")
    for n in lanes:
        for s in ("haproxy", "nginx"):
            many, one = rows[n, s]["many"], rows[n, s]["one"]

            def per_req(k):
                return med(rows[k, s]["many"], lambda x: x["used"][s] / x["n"] * 1e6)
            base = BASE.get(n, "plain")
            extra = base in lanes and not n.startswith("plain")
            rps = [x["rps"] for x in many]
            print(f"{n:18}{s:8}{statistics.median(rps):8.0f}{min(rps):8.0f}-{max(rps):<7.0f}"
                  f"{med(many, lambda x: x['p50']):8.0f}{med(many, lambda x: x['p99']):8.0f}{per_req(n):8.1f}"
                  + (f"{per_req(n) - per_req(base):+7.1f}" if extra else " " * 7)
                  + f"{med(one, lambda x: x['p50']):8.0f}"
                  + (f"{med(one, lambda x: x['p50']) - med(rows[base, s]['one'], lambda x: x['p50']):+6.0f}" if extra else " " * 6)
                  + f"{med(many, lambda x: x['cpu'][s]) * 50:6.0f}{med(many, lambda x: x['cpu']['agent']) * 50:6.0f}"
                    f"{med(many, lambda x: x['cpu']['upstream']) * 50:5.0f}{med(many, lambda x: x['notifies']):6.2f}")
            bad = sorted({b for x in many + one for b in x["bad"]})
            want = 0 if n.startswith("plain") else NOTIFIES.get(n, 1)
            if n != "async" and abs(med(many, lambda x: x["notifies"]) - want) > 0.02:
                bad.append(f"expected {want} NOTIFYs per request")
            size = 65536 if n in ("response 64k", "body 64k") else 1024 if n == "response 1k" else 0
            if abs(med(many, lambda x: x["bytes"]) - size) > size / 50:
                bad.append(f"the agent got {med(many, lambda x: x['bytes']):.0f} body bytes per request, expected {size}")
            for b in bad:
                print(f"    !! {b}")


ap = argparse.ArgumentParser()
ap.add_argument("--rounds", type=int, default=3)
ap.add_argument("--secs", type=int, default=2)
ap.add_argument("-c", type=int, default=64)
ap.add_argument("--conns", type=int, default=1, help="nginx's agent connections per worker; HAProxy has one per thread")
ap.add_argument("--lanes", help="a,b,c")
ap.add_argument("--build", default="plain", help="which HAProxy, as in scripts/build.sh")
ap.add_argument("--bufsize", type=int, help="HAProxy's tune.bufsize")
OPT = ap.parse_args()
PROCS = {}
if __name__ == "__main__":
    main()
