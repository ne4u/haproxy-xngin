"""Test stack: HAProxy with the addon, nginx-xngin's stub agent, an upstream."""

import hashlib
import itertools
import json
import os
import re
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HAPROXY = os.environ.get("HAPROXY", str(ROOT / "build/plain/haproxy"))
# nginx-xngin's test/harness: its stub agent and codec are used unmodified
HARNESS = os.environ.get("XNGIN_HARNESS", str(ROOT.parent / "nginx-xngin/test/harness"))
sys.path.insert(0, HARNESS)


def pattern(n):
    """n bytes that name their own offset, so that a lost, doubled or moved
    piece shows"""
    return b"".join(b"%07x\n" % i for i in range(0, n, 8))[:n]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def wait_for(fn, timeout=8, what="condition"):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        r = fn()
        if r:
            return r
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for {what}")


_ports = itertools.count()


def free_port():
    """Below the range outgoing connections take theirs from, and apart from
    the other xdist workers: a port must still be free when the server binds it."""
    base = 10000 + 1000 * int(os.environ.get("PYTEST_XDIST_WORKER", "gw0")[2:])
    while True:
        port = base + next(_ports) % 1000
        with socket.socket() as s, socket.socket(type=socket.SOCK_DGRAM) as u:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", port))
                u.bind(("127.0.0.1", port))
                return port
            except OSError:
                pass


# ---------------------------------------------------------------- upstream

class Upstream:
    """HTTP/1.1 server driven by the path:
    /bytes/N /chunked/N /close/N /trailers/N   N pattern bytes
    /tiny/N        chunked, with 90 trailers of a few bytes
    /short/N       declares N, sends half, closes
    /stall/N       declares N, sends half, goes silent
    /gated/N       chunked; the second half waits for self.gate
    /status/S      empty response with that status
    /hints/N       a 103 with a Link header, then N bytes
    /upgrade       101, then echoes bytes
    /echo          the request as JSON
    /later...      reads the body only once self.gate is set
    /early/S       that status without reading the body, then closes
    and self.pages: {path: (header lines, body[, content type])}, which honours Range"""

    def __init__(self):
        self.sock = socket.create_server(("127.0.0.1", 0), backlog=512)
        self.port = self.sock.getsockname()[1]
        self.gate = threading.Event()
        self.hits = 0           # whole requests
        self.heads = 0
        self.cut = 0            # requests that ended early
        self.body_seen = 0      # of the current request
        self.last_body = b""    # of the last whole request
        self.sent = 0
        self.pages = {}
        self.lock = threading.Lock()
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.serve, args=(c,), daemon=True).start()

    def out(self, c, data):
        c.sendall(data)
        with self.lock:
            self.sent += len(data)

    def serve(self, c):
        f = c.makefile("rb")
        try:
            while self.one(c, f):
                pass
        except OSError:
            pass
        finally:
            f.close()
            c.close()

    def one(self, c, f):
        line = f.readline()
        if not line:
            return False
        method, uri, _ = line.decode().split(" ", 2)
        hdrs = []
        while (h := f.readline()) not in (b"\r\n", b""):
            k, v = h.decode("latin-1").rstrip("\r\n").split(":", 1)
            hdrs.append((k.lower(), v.strip()))
        d = dict(hdrs)
        with self.lock:
            self.heads += 1
        if uri.startswith("/early/"):
            c.sendall(f"HTTP/1.1 {uri[7:10]} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\nno".encode())
            c.shutdown(socket.SHUT_WR)
            time.sleep(0.3)
            return False
        if uri.startswith("/later"):
            self.gate.wait(20)
        body, trailers = b"", []
        if "content-length" in d:
            while len(body) < int(d["content-length"]):
                p = f.read1(min(65536, int(d["content-length"]) - len(body)))
                if not p:
                    self.cut += 1
                    return False
                body += p
                self.body_seen = len(body)
        elif "chunked" in d.get("transfer-encoding", ""):
            parts = []
            while True:
                line = f.readline()
                if not line.endswith(b"\n"):
                    self.cut += 1
                    return False
                if not (size := int(line, 16)):
                    break
                parts.append(f.read(size + 2)[:-2])
                self.body_seen = sum(map(len, parts))
            body = b"".join(parts)
            while (t := f.readline()) not in (b"\r\n", b""):
                trailers.append(t.decode().strip())
        with self.lock:
            self.hits += 1
            self.last_body = body
        path = re.sub("^https?://[^/?]*", "", uri).split("?")[0]
        kind, _, arg = path.strip("/").partition("/")
        n = int(arg) if arg.isdigit() else 0
        head = method == "HEAD"

        def start(*extra, status="200 OK"):
            return ("HTTP/1.1 " + status + "\r\nContent-Type: text/plain\r\n"
                    "ETag: \"abc\"\r\nX-Up: 1\r\n"
                    + "".join(e + "\r\n" for e in extra) + "\r\n").encode()

        def chunks(data, step=30000):
            for i in range(0, len(data), step):
                p = data[i:i + step]
                yield b"%x\r\n" % len(p) + p + b"\r\n"

        if path in self.pages:
            extra, data, *ctype = self.pages[path]
            status, m = "200 OK", re.fullmatch(r"bytes=(\d+)-(\d*)", d.get("range", ""))
            if m:
                a, z = int(m[1]), min(int(m[2] or len(data)), len(data) - 1)
                extra = [*extra, f"Content-Range: bytes {a}-{z}/{len(data)}"]
                status, data = "206 Partial Content", data[a:z + 1]
            head_ = start(f"Content-Length: {len(data)}", *extra, status=status)
            if ctype:                   # None: without one
                line = f"Content-Type: {ctype[0]}\r\n".encode() if ctype[0] else b""
                head_ = head_.replace(b"Content-Type: text/plain\r\n", line)
            self.out(c, head_ + (b"" if head else data))
        elif kind == "hints":
            self.out(c, b"HTTP/1.1 103 Early Hints\r\nLink: </secret.css>; rel=preload\r\n\r\n")
            time.sleep(0.1)
            self.out(c, start(f"Content-Length: {n}") + pattern(n))
        elif kind == "upgrade":
            self.out(c, b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                        b"Upgrade: echo\r\n\r\n")
            while (b := c.recv(4096)):
                self.out(c, b)
            return False
        elif kind == "sse":
            self.out(c, start("X-Accel-Buffering: no").replace(b"text/plain", b"text/event-stream")
                     + b"data: one\n\n")
            self.gate.wait(20)
            self.out(c, b"data: two\n\n")
            return False
        elif kind == "echo":
            data = json.dumps({"method": method, "uri": uri, "headers": hdrs,
                               "body": len(body), "sha": sha(body),
                               "trailers": trailers}).encode()
            self.out(c, start(f"Content-Length: {len(data)}") + data)
        elif kind == "bytes":
            data = b"" if head else pattern(n)
            self.out(c, start(f"Content-Length: {n}") + data)
        elif kind == "chunked":
            self.out(c, start("Transfer-Encoding: chunked"))
            for p in chunks(pattern(n)):
                self.out(c, p)
            self.out(c, b"0\r\n\r\n")
        elif kind == "trailers":
            self.out(c, start("Transfer-Encoding: chunked", "Trailer: X-Sum"))
            for p in chunks(pattern(n)):
                self.out(c, p)
            self.out(c, b"0\r\nX-Sum: 42\r\n\r\n")
        elif kind == "tiny":
            self.out(c, start("Transfer-Encoding: chunked"))
            for p in chunks(pattern(n)):
                self.out(c, p)
            self.out(c, b"0\r\n" + b"".join(b"T%d:\r\n" % i for i in range(90)) + b"\r\n")
        elif kind == "close":
            self.out(c, start("Connection: close") + pattern(n))
            return False
        elif kind == "short":
            self.out(c, start(f"Content-Length: {n}") + pattern(n // 2))
            return False
        elif kind == "stall":
            self.out(c, start(f"Content-Length: {n}") + pattern(n // 2))
            self.gate.wait(20)
            return False
        elif kind == "gated":
            data = pattern(n)
            half = n // 2 // 8 * 8
            self.out(c, start("Transfer-Encoding: chunked"))
            for p in chunks(data[:half]):
                self.out(c, p)
            self.gate.wait(20)
            for p in chunks(data[half:]):
                self.out(c, p)
            self.out(c, b"0\r\n\r\n")
        elif kind == "status":
            extra = [] if n in (204, 304) else ["Content-Length: 0"]
            self.out(c, start(*extra, status=f"{n} X"))
        else:
            self.out(c, start("Content-Length: 0", status="404 Not Found"))
        return d.get("connection") != "close"

    def close(self):
        self.gate.set()
        self.sock.close()


# ---------------------------------------------------------------- client

class Response:
    def __init__(self, status, headers, body, complete, trailers, t_first):
        self.status = status
        self.headers = headers
        self.body = body
        self.complete = complete        # the message ended as it should
        self.trailers = trailers
        self.t_first = t_first          # first byte, seconds after the request

    def get(self, name):
        vals = [v for k, v in self.headers if k == name.lower()]
        return ", ".join(vals) if vals else None


class Client:
    """One connection, raw HTTP/1.1, so that framing errors are seen."""

    def __init__(self, port, tls=None, sni=None, rcvbuf=None, timeout=30):
        self.sock = socket.socket()
        if rcvbuf:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        self.sock.settimeout(timeout)
        self.sock.connect(("127.0.0.1", port))
        if tls:
            self.sock = tls.wrap_socket(self.sock, server_hostname=sni)
        self.buf = b""
        self.t0 = time.monotonic()

    def send(self, uri, method="GET", headers=(), body=b"", version="1.1"):
        h = [f"{method} {uri} HTTP/{version}", "Host: test.example"]
        h += [f"{k}: {v}" for k, v in headers]
        if body and not any(k.lower() == "transfer-encoding" for k, _ in headers):
            h.append(f"Content-Length: {len(body)}")
        self.t0 = time.monotonic()
        self.sock.sendall("\r\n".join(h).encode() + b"\r\n\r\n" + body)

    def more(self):
        d = self.sock.recv(65536)
        self.buf += d
        return bool(d)

    def until(self, sep):
        while sep not in self.buf:
            if not self.more():
                return None
        out, self.buf = self.buf.split(sep, 1)
        return out

    def exact(self, n):
        parts, have = [self.buf[:n]], len(self.buf[:n])
        self.buf = self.buf[n:]
        while have < n:
            d = self.sock.recv(min(65536, n - have))
            if not d:
                return b"".join(parts), False
            parts.append(d)
            have += len(d)
        return b"".join(parts), True

    def silent(self, seconds):
        """True when nothing at all arrives for that long"""
        old = self.sock.gettimeout()
        self.sock.settimeout(seconds)
        try:
            return not self.buf and not self.sock.recv(1, socket.MSG_PEEK) and False
        except (TimeoutError, socket.timeout):
            return True
        finally:
            self.sock.settimeout(old)

    def recv(self, head=False):
        if not self.buf and not self.more():
            return None
        t_first = time.monotonic() - self.t0
        self.interim = []               # raw 1xx heads
        while (raw := self.until(b"\r\n\r\n")) and raw[9:12] in (b"100", b"102", b"103"):
            self.interim.append(raw)
        if raw is None:
            return None
        lines = raw.decode("latin-1").split("\r\n")
        status = int(lines[0].split()[1])
        headers = [(k.lower(), v.strip()) for k, v in
                   (x.split(":", 1) for x in lines[1:])]
        d, trailers = dict(headers), []
        assert not ("content-length" in d and "transfer-encoding" in d), headers
        if head or status in (204, 304):
            body, ok = b"", True
        elif "transfer-encoding" in d:
            body, ok, parts = b"", False, []
            while (size := self.until(b"\r\n")) is not None:
                if int(size, 16) == 0:
                    ok = True
                    while (t := self.until(b"\r\n")):
                        k, v = t.decode().split(":", 1)
                        trailers.append((k.lower(), v.strip()))
                    break
                p, full = self.exact(int(size, 16) + 2)
                parts.append(p[:-2] if full else p)
                if not full:
                    break
            body = b"".join(parts)
        elif "content-length" in d:
            body, ok = self.exact(int(d["content-length"]))
        else:
            body, _ = self.exact(1 << 40)       # to the end
            ok = True
        return Response(status, headers, body, ok, trailers, t_first)

    def get(self, uri, **kw):
        self.send(uri, **kw)
        return self.recv(head=kw.get("method") == "HEAD")

    def close(self):
        self.sock.close()


# ---------------------------------------------------------------- the stack

class Stub:
    """one more stub agent, on {tmp}/<name>.sock"""

    def __init__(self, tmp, name, rules):
        self.sock = f"{tmp}/{name}.sock"
        self.file = Path(tmp) / f"{name}.stats.json"
        cfg = Path(tmp) / f"{name}.rules.json"
        cfg.write_text(json.dumps(rules))
        self.proc = subprocess.Popen(
            [sys.executable, HARNESS + "/stub_agent.py", "--listen", "unix:" + self.sock, "--rules", str(cfg),
             "--stats", str(self.file)], stdout=open(Path(tmp) / f"{name}.log", "ab"), stderr=subprocess.STDOUT,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        wait_for(lambda: os.path.exists(self.sock), 10, "the agent to listen")

    def stats(self, cond=None, what="agent stats"):
        return read_stats(self.file, cond, what)

    def stop(self):
        self.proc.kill()
        self.proc.wait()


def read_stats(path, cond, what):
    """The agent's counters, as soon as cond holds. Without one, as they are now:
    it writes them every 50 ms, so what is in the file may be older than the last
    answer, and so may the next write, which can be under way."""
    def look(cond):
        try:
            s = json.loads(path.read_text())
        except (OSError, ValueError):
            return None
        return s if cond(s) else None
    if cond is None:
        old = wait_for(lambda: look(lambda s: True), 8, what)
        cond = lambda s: s["seq"] >= 2 + (old["seq"] if s["gen"] == old["gen"] else 0)
    return wait_for(lambda: look(cond), 8, what)


class Stack:
    STOP = signal.SIGUSR1
    stubs = {}

    def __init__(self, tmp, rules=None, flt="", agent=True, tls=None, nbthread=2,
                 front="", back="", glob="", servers=None, extra="", agent_be="", quic=False,
                 agent_cmd=None, first="agents", agents=None):
        """first: the first "agent"; agents: {backend: rules} of more of them,
        each with a stub of its own. {tmp} in servers is filled in."""
        self.tmp = Path(tmp)
        self.sock = str(self.tmp / "a.sock")
        self.stats_file = self.tmp / "stats.json"
        self.log = self.tmp / "haproxy.log"
        self.agent = self.proc = None
        self.up = Upstream()
        self.port = free_port()
        self.tls_port = free_port() if tls else None
        self.rules = rules or {}
        # another agent than the stub; {sock} and {tmp} are filled in
        self.agent_cmd = agent_cmd
        if agent:
            self.start_agent()
        self.stubs = {n: Stub(self.tmp, n, r) for n, r in (agents or {}).items()}
        extra += "".join(f"backend {n}\n    mode tcp\n    timeout server 5s\n    server {n}1 unix@{a.sock}\n"
                         for n, a in self.stubs.items())
        servers = servers and servers.replace("{tmp}", str(self.tmp))
        bind = f"bind 127.0.0.1:{self.port}\n"
        if tls:
            bind += f"    bind 127.0.0.1:{self.tls_port} ssl {tls}\n"
        if quic:                        # same port number, over UDP
            bind += f"    bind quic4@127.0.0.1:{self.tls_port} ssl {tls} alpn h3\n"
        self.launch(HAPROXY, "-db", "-f", self.write(f"""
global
    log stderr format raw local0
    nbthread {nbthread}
    chroot /
    stats socket {self.tmp}/h.sock mode 600 level admin
    {glob}
defaults
    mode http
    log global
    timeout connect 2s
    timeout client 15s
    timeout server 15s
{extra}
frontend fe
    {bind}
    option httplog
    filter xngin agent {first} {flt}
    {front}
    default_backend up
backend up
    {back}
    server s1 127.0.0.1:{self.up.port}
backend agents
    mode tcp
    timeout server 5s
    {agent_be}
    {servers or f"server a1 unix@{self.sock}"}
"""))

    def write(self, text):
        cfg = self.tmp / "server.cfg"
        cfg.write_text(text)
        return str(cfg)

    def launch(self, *cmd):
        self.logf = open(self.log, "wb")
        self.proc = subprocess.Popen(cmd, stdout=self.logf, stderr=subprocess.STDOUT)
        wait_for(self.listening, 20, "the server to listen")

    def listening(self):
        if self.proc.poll() is not None:
            raise AssertionError("haproxy exited:\n" + self.logs())
        try:
            socket.create_connection(("127.0.0.1", self.port), 1).close()
            return True
        except OSError:
            return False

    def start_agent(self):
        rules = self.tmp / "rules.json"
        rules.write_text(json.dumps(self.rules))
        if os.path.exists(self.sock):
            os.unlink(self.sock)
        stub = [sys.executable, HARNESS + "/stub_agent.py", "--listen", "unix:{sock}",
                "--rules", str(rules), "--stats", str(self.stats_file)]
        self.agent = subprocess.Popen(
            [str(x).replace("{sock}", self.sock).replace("{tmp}", str(self.tmp))
             for x in self.agent_cmd or stub],
            stdout=open(self.tmp / "agent.log", "ab"), stderr=subprocess.STDOUT,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})
        wait_for(lambda: os.path.exists(self.sock), 10, "the agent to listen")

    def stop_agent(self):
        self.agent.kill()
        self.agent.wait()

    def logs(self):
        return self.log.read_text(errors="replace")

    def stats(self, cond=None, what="agent stats"):
        return read_stats(self.stats_file, cond, what)

    def metric(self, name, be="agents"):
        """a counter of "show stat" """
        rows = [r.split(",") for r in self.cli("show stat").splitlines() if r]
        return next(int(r[rows[0].index("xngin_" + name)]) for r in rows if r[:2] == [be, "BACKEND"])

    def client(self, **kw):
        return Client(self.port, **kw)

    def get(self, uri, **kw):
        c = self.client()
        try:
            return c.get(uri, **kw)
        finally:
            c.close()

    def cli(self, cmd):
        s = socket.socket(socket.AF_UNIX)
        s.connect(str(self.tmp / "h.sock"))
        s.sendall(cmd.encode() + b"\n")
        out = b""
        while (d := s.recv(65536)):
            out += d
        s.close()
        return out.decode()

    def rss_kb(self):
        txt = Path(f"/proc/{self.proc.pid}/status").read_text()
        return int(re.search(r"VmRSS:\s+(\d+)", txt).group(1))

    def stop(self):
        """Every test ends with a clean exit and a stub that saw no gap in
        the frame ids."""
        code = None
        try:
            if self.proc and self.proc.poll() is None:
                self.proc.send_signal(self.STOP)
                try:
                    code = self.proc.wait(12)
                except subprocess.TimeoutExpired:
                    self.proc.send_signal(signal.SIGABRT)
                    self.proc.wait(20)
                    code = "no exit within 12 s of a soft stop"
            elif self.proc:
                code = self.proc.returncode
        finally:
            if self.agent:
                self.agent.kill()
                self.agent.wait()
            for a in self.stubs.values():
                a.stop()
            self.up.close()
            self.logf.close()
        log = self.logs()
        assert code == 0, f"the server ended with {code}\n{log[-6000:]}"
        for bad in ("AddressSanitizer", "runtime error:", "LeakSanitizer", "FATAL: bug"):
            assert bad not in log, log[-8000:]
        try:
            s = json.loads(self.stats_file.read_text())
        except (OSError, ValueError):
            return
        assert s["fid_gaps"] == [], s["fid_gaps"]
        # a BODY frame may cross an early verdict, but only then
        early = any(r.get("behavior", {}).get("early")
                    for k in ("rules", "res_rules") for r in self.rules.get(k, []))
        assert early or s["orphan_bodies"] == 0, "BODY frames after the end of their stream"


def client_ctx():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx
