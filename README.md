# haproxy-xngin

[![tests](https://github.com/ne4u/haproxy-xngin/actions/workflows/tests.yml/badge.svg)](https://github.com/ne4u/haproxy-xngin/actions/workflows/tests.yml)

**Programmable traffic decisions for HAProxy.** A filter that asks an external
agent, written in any language, what to do with each request and response:

- **Allow, deny, redirect or rewrite.** An agent can change the target, headers
  and body of a request, and the headers and body of a response.
- **Whole bodies, not only headers.** Requests and responses can be held until the
  agent has seen all of them, or copied to it without delaying anything.
- **Client fingerprints**: JA4, JA4one, JA4H, JA4T, JA4L, and those of HTTP/2 and
  HTTP/3. Agents can ban an address, or a JA4 during the TLS handshake.
- **Built for failure**: timeouts, a second try on another agent, fail open or
  closed for each agent, chains of agents, and a verdict cache.

Use it for a WAF, bot detection, rate limits, authorization or data leak
detection: wherever the logic changes faster than `haproxy.cfg`, or is easier to
write in Go, Rust or Python.

```
client ──► HAProxy ──────────────► server
             │  ▲
      NOTIFY │  │ VERDICT          allow · deny · redirect · rewrite
             ▼  │
            agent                  a process of its own, over a Unix socket or TCP
```

It speaks XNAP v2, the protocol of
[nginx-xngin](https://github.com/ne4u/nginx-xngin) ([specification](https://github.com/ne4u/nginx-xngin/blob/main/SPEC.md)),
so the same agent serves nginx and HAProxy. It is written in C and compiled into
HAProxy, because HAProxy has no loadable modules.

> [!NOTE]
> This is a young project, for HAProxy 3.5 only. It is tested a lot (see
> [Development](#development)), but not yet known to run in production anywhere.

**Contents:** [Quick start](#quick-start) · [Requirements](#requirements) ·
[Build](#build) · [The patches](#the-patches-to-haproxy) ·
[Examples](#example-configurations) · [Writing an agent](#writing-an-agent) ·
[Reference](#reference) · [Logs and metrics](#logs-and-metrics) ·
[Performance](#performance) · [Before production](#before-production) ·
[Development](#development) · [License](#license)

## Quick start

With Docker, Python 3.9 or later, and something that listens on port 8000:

```sh
git clone https://github.com/ne4u/haproxy-xngin.git
cd haproxy-xngin
docker build -f examples/Dockerfile -t haproxy-xngin .

python3 -m http.server 8000 &               # the server
python3 examples/agent.py 127.0.0.1:9100 &  # the agent
docker run --rm --network host \
    -v "$PWD/examples/basic.cfg:/etc/haproxy/haproxy.cfg:ro" haproxy-xngin
```

`--network host` is for Linux. With Docker Desktop, replace `127.0.0.1` in the
configuration by `host.docker.internal`, let the agent listen on `0.0.0.0:9100`,
and use `-p 8080:8080`. Then, from another terminal:

```console
$ curl -i localhost:8080/blocked
HTTP/1.1 403 Forbidden
content-length: 22
cache-control: no-cache
content-type: text/plain

Blocked by the agent.
```

Any other path goes to the server. The decisions are two short functions at the
top of [`examples/agent.py`](examples/agent.py).

## Requirements

- **HAProxy 3.5.** Tested with 3.5.2, which the patches are made for. HAProxy's
  internal interfaces change between versions, so other branches do not work.
- **Linux.** With glibc; it does not compile on Alpine (musl) yet. The build steps below
  were checked on Debian 13, Ubuntu 24.04 and AlmaLinux 9.
- **AWS-LC (recommended) or OpenSSL** as the TLS library. The tests run with AWS-LC
  5.19 and OpenSSL 3.5. For HTTP/3, OpenSSL has to be 3.5.2 or later.
- **An agent.** Use the one in `examples/` to try it, one of
  [nginx-xngin's](https://github.com/ne4u/nginx-xngin/tree/main/agents), or your own.

## Build

### 1. Install the compiler and the libraries

Debian and Ubuntu:

```sh
sudo apt-get install gcc g++ make cmake patch curl git libpcre2-dev
```

AlmaLinux, Rocky Linux and others like RHEL 9:

```sh
sudo dnf install gcc gcc-c++ make cmake patch git pcre2-devel
```

### 2. Compile AWS-LC

**We recommend AWS-LC in place of OpenSSL**, above all for sites with many new TLS
connections: in our measurements, HAProxy took
[75 to 80% more of them](#tls-aws-lc-and-openssl) per second than with OpenSSL 3.5.
HAProxy's developers advise the same where performance matters, for those who can
upgrade the library regularly
([The State of SSL Stacks](https://www.haproxy.com/blog/state-of-ssl-stacks)), and
HAProxy Technologies builds its
[performance packages](https://www.haproxy.com/downloads) with it.

```sh
curl -fsSL -o aws-lc-5.19.0.tar.gz https://github.com/aws/aws-lc/archive/refs/tags/v5.19.0.tar.gz
tar xzf aws-lc-5.19.0.tar.gz
cmake -S aws-lc-5.19.0 -B aws-lc-build -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=/opt/aws-lc -DCMAKE_INSTALL_LIBDIR=lib \
    -DDISABLE_GO=ON -DDISABLE_PERL=ON -DBUILD_TESTING=OFF
make -C aws-lc-build -j"$(nproc)"
sudo make -C aws-lc-build install
```

This makes a static library, which becomes part of the `haproxy` binary. Your
distribution does not update it: follow
[its releases](https://github.com/aws/aws-lc/releases), and compile both again when
one fixes a security problem. A few HAProxy options do not exist with AWS-LC; its
configuration manual marks them "Not supported with AWS-LC".

### 3. Compile HAProxy with the filter

Apply the patches, copy `addon/` into the HAProxy source tree as `xngin/`, and
add `EXTRA_MAKE=xngin` to the `make` options you normally use:

```sh
git clone https://github.com/ne4u/haproxy-xngin.git
curl -fsSLO https://www.haproxy.org/download/3.5/src/haproxy-3.5.2.tar.gz
tar xzf haproxy-3.5.2.tar.gz
cd haproxy-3.5.2
patch -p1 < ../haproxy-xngin/patches/0001-mux-record-what-a-client-sends-first.patch
patch -p1 < ../haproxy-xngin/patches/0002-mux-h1-use-large-buffers-for-messages-held-in-one.patch  # optional
cp -R ../haproxy-xngin/addon xngin
make -j"$(nproc)" TARGET=linux-glibc USE_OPENSSL_AWSLC=1 USE_QUIC=1 USE_PCRE2=1 \
    SSL_INC=/opt/aws-lc/include SSL_LIB=/opt/aws-lc/lib EXTRA_MAKE=xngin
sudo make install       # to /usr/local/sbin/haproxy
```

If a package of your distribution already provides HAProxy, run `haproxy -vv`
first and take over its build options, so that nothing you rely on goes missing.

<details>
<summary><b>With OpenSSL instead</b></summary>

Your distribution then keeps the TLS library up to date. Skip step 2, install
`libssl-dev` (Debian, Ubuntu) or `openssl-devel` (RHEL), and use this `make` line in
step 3:

```sh
make -j"$(nproc)" TARGET=linux-glibc USE_OPENSSL=1 USE_PCRE2=1 EXTRA_MAKE=xngin
```

Add `USE_QUIC=1` for HTTP/3 if `openssl version` says 3.5.2 or later. Ubuntu 24.04
has 3.0, which is too old for that.

</details>

### 4. Check it

```console
$ haproxy -vv | grep -E 'xngin|Running on SSL'
Running on SSL library version : AWS-LC 5.19.0
Built with the xngin filter (XNAP v2)
```

## The patches to HAProxy

The filter itself changes nothing in HAProxy. Two patches in
[`patches/`](patches) add what an addon cannot do from outside:

| | what for | without it |
| --- | --- | --- |
| [`0001`](patches/0001-mux-record-what-a-client-sends-first.patch), the core patch | HTTP/2 and HTTP/3 fingerprints (`h2-inspect`) | `h2-inspect` is a configuration error; all else works |
| [`0002`](patches/0002-mux-h1-use-large-buffers-for-messages-held-in-one.patch), optional | speed of held bodies over HTTP/1 | the same behavior, 5 to 9% fewer held 64 KB bodies per second |

**0001** keeps a client's first HTTP/2 or HTTP/3 frames as sent, up to the first
request, in a record of at most 2 KiB per connection. HAProxy decodes these frames
and keeps nothing that tells client implementations apart. The patch interprets
nothing: the filter makes the fingerprints, and frees the record then. No request
header is recorded. Without `h2-inspect` in the configuration, nothing is recorded
or allocated.

**0002** touches one file, `src/mux_h1.c`. The filter keeps a body that outgrows
`tune.bufsize` in one of HAProxy's large buffers, but HAProxy's HTTP/1 code still
receives and sends it in steps of 16 KB. With the patch it uses large buffers for
such a body as well. Messages that are not held are handled as before.
[What it gains](#what-the-optional-patch-gains) is below.

## Example configurations

Complete files, each loaded by the tests:

| | |
| --- | --- |
| [`basic.cfg`](examples/basic.cfg) | one agent decides by the request's head |
| [`waf.cfg`](examples/waf.cfg) | request bodies and responses held for a WAF, with a backup agent |
| [`fingerprints.cfg`](examples/fingerprints.cfg) | TLS, TCP, HTTP/2 and HTTP/3 fingerprints for bot detection |
| [`chain.cfg`](examples/chain.cfg) | a rate limiter, then a WAF, then analytics that nobody waits for |
| [`tap.cfg`](examples/tap.cfg) | cached verdicts, and copies of responses for leak detection |

The parts are always the same: a `filter xngin` line in a `frontend`, `listen` or
`backend`, and a `mode tcp` backend with the agents.

```haproxy
frontend web
    mode http
    bind :8080
    filter xngin agent agents timeout 500ms fail close
    http-request set-header X-Rule %[var(txn.xngin.rule)]
    default_backend app

backend agents
    mode tcp
    timeout server 30s
    server a1 unix@/run/xngin/agent.sock
    server a2 unix@/run/xngin/agent2.sock backup
```

Some variations of the filter line:

```haproxy
# hold request bodies up to 1 MB for the agent; larger ones get a 413
filter xngin agent waf timeout 2s request-body hold request-body-max 1m

# hold HTML and JSON responses, so that the agent can rewrite or withhold them
filter xngin agent waf response hold response-types text/html,application/json response-oversize fail

# never show credentials to the agent, but tell it who the client certificate names
filter xngin agent acl header-exclude cookie,authorization var client_dn "%[ssl_c_s_dn]"

# refuse these TLS clients in the handshake, without asking anybody
filter xngin agent bots tls-inspect tls-deny t13d1516h2_8daaf6152771_02713d6af862

# let this agent take servers of the "app" backend out of rotation
filter xngin agent health,peers=app
```

An agent on another machine can be reached over TLS, with certificates checked on
both sides, by HAProxy's usual `server` options:

```haproxy
backend agents
    mode tcp
    timeout server 30s
    server a1 agent.internal:9443 ssl verify required ca-file /etc/haproxy/agents-ca.pem verifyhost agent.internal crt /etc/haproxy/client.pem
```

## Writing an agent

An agent is a server that HAProxy connects to. For each request it gets a NOTIFY
with the method, target, headers, addresses, TLS details and fingerprints, then
the body if it is held, and answers with a VERDICT:

```python
def on_request(req, body):
    if req["uri"].startswith("/blocked"):
        return {"action": "deny", "status": 403, "body": "Blocked by the agent.\n"}
    return {"action": "allow", "hdr-set": {"X-Agent": "seen"}, "vars": {"rule": "default"}}
```

That is from [`examples/agent.py`](examples/agent.py), which has the whole protocol
in about 200 lines without dependencies. It is meant for trying things out. For
real traffic, nginx-xngin has SDKs for Go and Rust.

What a verdict can hold:

| | |
| --- | --- |
| `action` | `allow`, `deny` or `redirect` |
| `status`, `body`, `content-type`, `location` | the answer of a `deny` or `redirect` |
| `hdr-set`, `hdr-unset`, `req-uri`, `req-args`, `req-body` | changes to the request |
| `res-hdr-set`, `res-hdr-unset`, `res-body` | changes to the response |
| `body-stream` | a new body or a deny page of any size follows in pieces |
| `vars`, `reason`, `score` | for HAProxy's rules and log |
| `cache-ttl` | seconds the verdict may be reused, with `cache-key` |

Agents can also send commands unasked: `ban-ip`, `ban-ja4`, `cache-drop`,
`peer-down` and `peer-up`. The
[specification](https://github.com/ne4u/nginx-xngin/blob/main/SPEC.md) has the details.
These agents of nginx-xngin run unmodified, and the tests compare their decisions
behind both servers: `edge-guard` (address lists, rate limits), `mini_waf`,
`crs_waf` (OWASP Core Rule Set) and `leak_watch` (data leaks).

## Reference

`filter xngin agent <backend> [<option> <value>]...`, all on one line.

**Agents**

| Option | Default | |
|---|---|---|
| `agent <backend>[,<param>…]` | required | a `mode tcp` backend with the agents. Repeat it for a chain: each agent is asked in turn and sees what the ones before it changed; the first deny or redirect ends it |
| `response-agent <backend>[,<param>…]` | the first `agent` | who is asked about responses |
| `timeout <time>` | 1000 ms | wait for the agent, per request and per response; for a streamed body, per frame |
| `fail open\|close` | `close` | no usable verdict: pass, or answer 503 |

| `<param>` | |
|---|---|
| `timeout=<time>`, `fail=open\|close` | for this agent, in place of the filter's |
| `mode=blocking\|async` | `async`: tell the agent and go on. Its verdict only sets variables. Not for `response-agent`: use `response tap` |
| `peers=<backend>[+<backend>…]` | the backends whose servers this agent may take down and bring back (`peer-down`, `peer-up`); none by default |
| `control-rate=<n>` | most control messages taken per second and connection |

**What is inspected**

| Option | Default | |
|---|---|---|
| `request-body hold\|off` | `off` | hold each request body until its verdict |
| `request-body-max <size>` | 64k | largest body held |
| `request-oversize deny\|pass` | `deny` | a larger one: 413, or show the agent the start and pass it |
| `head-oversize deny\|pass\|trim` | `deny` | a request head over the agent's frame limit: 400, pass it unseen, or leave out its largest headers and say which |
| `response hold\|tap\|off` | `off` | hold each response until its verdict, or send the agent a copy |
| `response-body-max <size>` | 1m | largest body held or copied |
| `response-oversize pass\|fail` | `pass` | a larger one: pass it uninspected, or apply `fail` |
| `response-types <type,…>\|*` | `*` | only responses of these media types |
| `response-range strip\|pass\|fail` | `strip` | under `hold`: do not forward the client's `Range`, or forward it and pass a 206 uninspected, or apply `fail` to it |
| `header-include <name,…>` | all | only these headers are shown to the agent; repeatable |
| `header-exclude <name,…>` | none | these are not; repeatable |
| `var <name> <log-format>` | | a variable for the agent, as `xngin_var`; repeatable |

**Fingerprints and bans**

| Option | Default | |
|---|---|---|
| `tls-inspect` | off | send JA4, JA4one, JA4L, the ClientHello and QUIC's transport parameters; enforce `ban-ja4` |
| `tls-deny <ja4,…>` | none | refuse these in the handshake; repeatable |
| `tcp-inspect` | off | send JA4T |
| `ja4h-inspect` | off | send JA4H and its raw form |
| `ja4h-h3-host` | off | count `host` in JA4H over HTTP/3, as Angie does; without it as nginx |
| `h2-inspect` | off | send the HTTP/2 and HTTP/3 fingerprints; needs the first patch |

**Verdict cache**

| Option | Default | |
|---|---|---|
| `cache-key <log-format>` | no cache | keep a verdict that has a `cache-ttl` under this key, and do not ask again. An empty key bypasses the cache. Needs a single `agent` that is not async |
| `cache-size <size>` | 1m | for the process; the largest of all filter lines counts |

The key has to contain everything the agent decides by. With `%[path]` alone,
one client's verdict is everybody's.

Notes:

- **Agent on a Unix socket:** started as root without a `chroot` line, HAProxy
  3.5 moves into an empty directory and can no longer reach the socket. Set
  `chroot /`, a jail that contains the socket, or use TCP.
- The agent's `vars` become `txn.xngin.<name>` (other characters than letters,
  digits and `_` turn into `_`), usable in `http-request` rules.
- With several agents, `txn.xngin.action` and the like are those of the last one
  that answered. An agent's own `vars` of the same name win.
- **Logging what belongs to the response** (`tap`, a verdict on a response, a
  late asynchronous one): HAProxy writes the log line before the filter sees
  the response, unless `log-format` has a field known only at the end, such as
  `%B` or `%Tt`. `option httplog` has.
- `response-oversize pass` means that a server can avoid inspection by sending
  more than `response-body-max`. Use `fail` with `fail close` to prevent that.
- `timeout server` of the agents' backend finds dead agents: while streams are
  open the agent is pinged every second it says nothing.

## Logs and metrics

The filter sets these variables, for `log-format` and rules:

| `txn.xngin.…` | |
| --- | --- |
| `action`, `reason`, `score` | the verdict |
| `agent`, `agent_rtt_us` | who answered (backend/server), and how fast |
| `error` | why there was no verdict: `timeout`, `down`, `proto`, `repl`, `oversize`, `head-oversize`, `range` |
| `cache` | `hit`, `miss` or `bypass` |
| `tap` | how the copy of the response ended: `done`, `dropped`, `aborted`, `trunc_cap`, `trunc_queue`, `trunc_timeout` |
| any other name | what the agent sent in `vars` |

```haproxy
log-format "%ci %HM %HU %ST %B action=%[var(txn.xngin.action)] agent=%[var(txn.xngin.agent)] error=%[var(txn.xngin.error)]"
```

The agents' backend carries the counters, as `xngin_*` columns of `show stat`.
HAProxy's Prometheus exporter has not been tried with them.

| Counter | |
|---|---|
| `conns` | connections to agents that are open |
| `requests`, `responses`, `async` | asked, by kind |
| `allowed`, `denied`, `redirected` | verdicts, cached ones not counted |
| `timeouts`, `lost`, `retries` | no answer in time, no connection or a lost one, asked a second time |
| `shed` | asynchronous requests the agent was not told of |
| `head_oversize` | request heads over the agent's frame limit |
| `tap_sent`, `tap_dropped`, `tap_trunc_cap`, `tap_trunc_queue`, `tap_trunc_timeout` | copies of responses |
| `cache_hits`, `cache_misses` | |
| `control`, `control_dropped` | control messages carried out, and refused |

## Performance

HAProxy with this filter against nginx 1.31.11 with nginx-xngin's module, in turns
on the same machine: two threads or worker processes, 64 connections, and the same
C agent, which answers at once. Medians of three rounds of two seconds.

| | HAProxy, req/s | nginx, req/s | filter's CPU time, HAProxy | nginx |
| --- | ---: | ---: | ---: | ---: |
| *no filter, 1 KB response* | *195,400* | *202,800* | | |
| ask an agent about the request | 129,300 | 163,100 | 5.2 µs | 2.3 µs |
| the same, `mode=async` | 137,800 | 161,400 | 4.3 µs | 2.5 µs |
| verdict from the cache | 172,600 | 193,800 | 1.4 µs | 0.4 µs |
| two agents in turn | 107,600 | 140,500 | 8.3 µs | 4.3 µs |
| request, and 1 KB response held | 102,200 | 143,800 | 9.4 µs | 3.9 µs |
| *no filter, 64 KB response* | *80,000* | *109,600* | | |
| request, and 64 KB response held | 51,700 | 65,400 | 13.7 µs | 12.4 µs |
| *no filter, 64 KB request body* | *62,300* | *108,000* | | |
| 64 KB request body held | 55,100 | 79,500 | 4.2 µs | 6.6 µs |

CPU time is per request, over the same traffic without the filter. With a single
connection, asking an agent adds 36 µs to a request (nginx: 31 µs).

nginx is faster in every row. Part of that is not the filter: with 64 KB bodies,
HAProxy's default buffers of 16 KB cost it more.

### What the optional patch gains

Held 64 KB bodies over HTTP/1, requests per second. Medians of three runs of each
build, in turns:

| | without `0002` | with `0002` | |
| --- | ---: | ---: | ---: |
| request body held | 50,100 | 54,600 | +9% |
| response held | 48,700 | 51,800 | +6% |

### Larger buffers

If most of your traffic is bodies of about the same size, a `tune.bufsize` they
fit in helps more than anything else. `tune.bufsize 81920`, with both patches:

| 64 KB | default | `tune.bufsize 81920` | |
| --- | ---: | ---: | ---: |
| request body, no filter | 62,300 | 102,700 | +65% |
| request body held | 55,100 | 65,900 | +20% |
| response, no filter | 80,000 | 99,100 | +24% |
| response held | 51,700 | 59,200 | +14% |

Every buffer of every connection then takes 80 KB, which is why it is not the
default.

### TLS: AWS-LC and OpenSSL

HAProxy with AWS-LC 5.19 and with OpenSSL 3.5, requests per second:

| | OpenSSL | AWS-LC | |
| --- | ---: | ---: | ---: |
| new connection each, no filter | 8,100 | 14,600 | +80% |
| new connection each, `tls-inspect ja4h-inspect` | 6,900 | 12,100 | +75% |
| connections kept, no filter | 147,000 | 158,400 | +8% |
| connections kept, `tls-inspect ja4h-inspect` | 97,900 | 103,200 | +5% |

### How this was measured

On an Apple M3 Pro in Docker Desktop's Linux VM, with client, agent and server on
the same machine but on CPUs of their own. Such numbers compare; they do not
predict what your hardware does, and a real agent will cost more than the filter.
To repeat it:

```sh
scripts/build.sh                                    # both patches
scripts/bench.sh nginx-1.31.11.tar.gz               # the first table, about 5 minutes

scripts/build.sh one && scripts/build.sh awslc
scripts/bench.sh nginx-1.31.11.tar.gz --build one --lanes "response 64k,body 64k"
scripts/bench.sh nginx-1.31.11.tar.gz --bufsize 81920
scripts/bench.sh nginx-1.31.11.tar.gz --build awslc --lanes "plain handshake,handshake + JA4/H"
```

## Before production

- **Choose what happens without a verdict.** `fail close`, the default, answers
  503: an agent that is down takes the site down. `fail open` lets everything pass
  uninspected. Add a second agent as `backup` either way.
- **Mind the limits.** Under `response-oversize pass`, the default, a response
  larger than `response-body-max` is not inspected. Use `fail` with `fail close` if
  the agent must see everything.
- **Plan the memory.** Each held body can take its `-max` of memory, and one that
  does not fit in `tune.bufsize` takes at least a 128 KiB buffer.
- **The agent sees everything** the client sends, cookies and passwords included,
  unless `header-exclude` or `header-include` says otherwise. Protect its socket,
  and use TLS over a network.
- **Behind another proxy** or load balancer, use `accept-proxy`, or the agent sees
  that one's address. JA4T then describes it as well.
- **`filter xngin` goes before `filter compression`**, so that the agent sees
  plain bodies. A body the server compressed reaches it compressed.

[docs/behavior.md](docs/behavior.md) has the details: retries, streaming, ranges,
interim responses, bans, fingerprints, and what differs from nginx-xngin.

### Limitations

- An agent cannot be chosen per request (as with `balance hash` on a header):
  each thread keeps one connection to each agents' backend.
- While a request body is held, a gRPC call that streams its requests stalls until
  the limit is reached or `timeout client` ends it.
- `tls-inspect` and `tls-deny` are refused in builds with other TLS libraries than
  AWS-LC and OpenSSL.

## Development

Needs Docker. Everything is built and tested in a container. The tests use the
stub agent and test vectors of nginx-xngin, from a checkout next to this one:

```sh
git clone https://github.com/ne4u/nginx-xngin.git ../nginx-xngin

scripts/build.sh                    # build/plain/haproxy
scripts/test.sh plain tests -n 6

scripts/build.sh asan               # address and undefined behavior sanitizers
scripts/test.sh asan tests -n 6
scripts/test.sh codec               # the parsers alone, on mutated input
```

`scripts/build.sh` downloads HAProxy and checks its checksum. Other variants:
`awslc` and `awslc-asan` (AWS-LC in place of OpenSSL), `one` (the first patch only)
and `stock` (no patches).

These are optional, and tests that need them are skipped without them:

```sh
scripts/build-agents.sh                         # nginx-xngin's agents
scripts/build-nginx.sh <nginx-x.y.z.tar.gz>     # nginx with nginx-xngin's module
scripts/build-policy-agent.sh                   # from a checkout in ../corex-plat
```

| | |
| --- | --- |
| `addon/filter.c` | the filter: requests, responses, applying verdicts |
| `addon/conn.c`, `xnap.c` | connections to the agents; the protocol |
| `addon/config.c`, `group.c` | the configuration, counters, choice of an agent |
| `addon/client.c`, `tls.c`, `ja4.c`, `fp.c` | fingerprints |
| `addon/cache.c`, `ban.c` | the verdict cache; bans |
| `tests/` | the tests, with `lab.py` as the harness |

Issues and pull requests are welcome. Please say which HAProxy version you use
(`haproxy -vv`), and include the smallest configuration that shows the problem. A
change in behavior should come with a test.

## License

[GPL version 2](LICENSE) or, at your option, any later version, the same as
HAProxy, which this is compiled into. No code was taken from nginx-xngin, which
has another license. Agents are separate programs and can have any license.

This project is not affiliated with HAProxy Technologies or the HAProxy project.
