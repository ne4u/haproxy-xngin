# haproxy-xngin (prototype)

An HAProxy 3.5 filter that asks an external agent about each request and
response, over the same XNAP v2 protocol as nginx-xngin's module. Agents
written for that module work unchanged within the limits below: edge-guard,
mini_waf, crs_waf, leak_watch and corex-plat's policy agent are tested here
behind both servers, with the same requests, for the same decisions and
records.

It is an addon compiled into HAProxy, not a loadable module: HAProxy has none.

## Build and test

Needs Docker. The tests use nginx-xngin's stub agent, codec and vectors, read
only, from `../nginx-xngin/test` (or `XNGIN_HARNESS=<its test/harness>`).

```sh
docker build -t haproxy-xngin-dev .
scripts/build.sh            # build/plain/haproxy
scripts/build.sh asan       # build/asan/haproxy, address and UB sanitizers
scripts/test.sh plain tests -n 6
scripts/test.sh asan tests -n 6
scripts/test.sh codec       # the parsers alone, mutated input, sanitizers

# optional, for the comparisons with nginx (skipped without them)
scripts/build-agents.sh                         # nginx-xngin's agents
scripts/build-policy-agent.sh                   # from ../corex-plat, read only
scripts/build-nginx.sh <nginx-x.y.z.tar.gz>     # nginx with its module
scripts/build.sh stock                          # HAProxy without patches/
```

To add it to a build of your own: apply `patches/`, copy `addon/` to `xngin/`
in the HAProxy source tree and add `EXTRA_MAKE=xngin` to `make`.

## The patch to HAProxy

`patches/0001-mux-record-what-a-client-sends-first.patch` is needed for the
HTTP/2 and HTTP/3 fingerprints, and for nothing else. HAProxy's HTTP/2 and
HTTP/3 code decodes a client's first frames and keeps nothing that tells client
implementations apart, and no addon can see them.

The patch keeps these frames as sent, up to the first request, in a record of
at most 6 KiB per connection, and adds a call to read it. It interprets
nothing: the addon makes the fingerprints. Without `h2-inspect` in the
configuration, nothing is recorded or allocated.

The addon also builds without the patch (`scripts/build.sh stock` does). Then
`h2-inspect` is a configuration error, and everything else works. JA4, JA4T,
JA4H and the bans need no patch.

## Configuration

```
global
    chroot /                        # see below

frontend web
    mode http
    bind :443 ssl crt /etc/haproxy/certs alpn h2,http/1.1
    filter xngin agent agents request-body hold response hold tls-inspect fail close
    http-request set-header X-Rule %[var(txn.xngin.rule)]
    default_backend app

backend agents
    mode tcp
    timeout server 30s
    server a1 unix@/run/agent.sock
```

| Option | Default | |
|---|---|---|
| `agent <backend>` | required | a `mode tcp` backend with the agents |
| `timeout <time>` | 1000 ms | wait for the agent, per request and per response; for a streamed body, per frame |
| `fail open\|close` | `close` | no usable verdict: pass, or answer 503 |
| `request-body hold\|off` | `off` | hold each request body until its verdict |
| `request-body-max <size>` | 64k | largest body held |
| `request-oversize deny\|pass` | `deny` | a larger one: 413, or show the agent the start and pass it |
| `response hold\|tap\|off` | `off` | hold each response until its verdict, or send the agent a copy |
| `response-body-max <size>` | 1m | largest body held or copied |
| `response-oversize pass\|fail` | `pass` | a larger one: pass it uninspected, or apply `fail` |
| `var <name> <log-format>` | | a variable for the agent, as `xngin_var`; repeatable |
| `tls-inspect` | off | send JA4 and the ClientHello; enforce `ban-ja4` |
| `tcp-inspect` | off | send JA4T |
| `ja4h-inspect` | off | send JA4H |
| `h2-inspect` | off | send the HTTP/2 and HTTP/3 fingerprints; needs the patch |

- **Agent on a Unix socket:** started as root without a `chroot` line, HAProxy
  3.5 moves into an empty directory and can no longer reach the socket. Set
  `chroot /`, a jail that contains the socket, or use TCP.
- The agent's `vars` become `txn.xngin.<name>` (other characters than letters,
  digits and `_` turn into `_`), usable in `http-request` rules.
- `response-oversize pass` means that a server can avoid inspection by sending
  more than `response-body-max`. Use `fail` with `fail close` to prevent that.
- `timeout server` of the agents' backend finds dead agents: while streams are
  open the agent is pinged every second it says nothing.

### corex-plat's policy agent

This is what corex-plat's generated Angie configuration sets up, and what
`tests/test_policy.py` runs:

```
frontend web
    mode http
    bind :443 ssl crt /etc/haproxy/certs alpn h2,http/1.1
    bind quic4@:443 ssl crt /etc/haproxy/certs alpn h3
    filter xngin agent policy timeout 6s tls-inspect tcp-inspect ja4h-inspect h2-inspect request-body hold request-body-max 1m response hold response-body-max 1m var listener_id "7" var listener_name "web" var waf_profile "strict" var proxy "%[hostname]" var unique_id "%[var(txn.xngin.unique_id)]" var ssl_cipher "%[ssl_fc_cipher]" var backend_id "3"
    default_backend app

backend policy
    mode tcp
    timeout server 30s
    server a1 unix@/run/policy-agent.sock
```

- `timeout 6s` leaves room for the agent's 5 second tarpit.
- `response tap` is Angie's `xngin_response async`: leak watch then logs and
  cannot deny.
- `backend_id` is sent before HAProxy has chosen a backend, so it has to come
  from the frontend: a fixed value, or a `map()` on the host.
- corex-plat itself only generates Angie configuration. Nothing there writes
  this file, reads HAProxy's log, or shows its statistics.

## Behaviour worth knowing

- One agent connection per thread and filter line, shared by all streams.
- Held bodies are stored outside HAProxy's buffers, so they may be larger than
  `tune.bufsize`; each one can take its `-max` of memory.
- A server that dies while its response is held gives 502, one that goes silent
  504. Nothing of the held part is sent.
- **An agent that announces a streamed body and does not deliver it** never
  lets the original through, whatever `fail` says: a new body gives 503, a deny
  page the bare status.
- **A copied response (`tap`)** is never delayed. The copy ends early, marked
  as cut, after `response-body-max` or 10 seconds, or when the agent falls
  4 MiB behind; there is none when the agent has half its streams in use.
- An agent that does not announce the response capability is not asked about
  responses; they pass, held or not, as in nginx-xngin.
- `res-hdr-set` of `set-cookie` replaces the cookie of that name only.
- A new body drops the headers that describe the old one, `Content-Encoding`
  and `ETag` among them, as in nginx-xngin. An agent that compresses its new
  body has to send `content-encoding` along.
- JA4 and IP bans apply to the whole process: a banned address gets 403 from
  every `filter xngin` line, a banned JA4 an `access_denied` alert on every
  listener with `tls-inspect`. At most 10000 of each are kept. A client that
  sends no SNI has another JA4 than the same client with SNI; so has QUIC.
- JA4H counts a header `host`, the last one, for HTTP/2 and HTTP/3, as Angie
  does. nginx 1.31 does so for HTTP/2 only.
- `tcp-inspect` takes the saved SYN, which the kernel gives out once: HAProxy's
  own `fc_saved_syn` is empty then. Behind another proxy it describes that one.
- The first request of an HTTP/3 connection can come before the client's
  SETTINGS and has no `h3-fp` then, as in nginx-xngin.
- Under `response hold`, as in nginx-xngin: the client's `Range` is not
  forwarded (it could fetch in pieces what it is denied), SSE and gRPC
  responses pass uninspected, and interim responses (103) lose their headers.
- Under `request-body hold`, a gRPC call that streams requests stalls until the
  limit is reached or `timeout client` ends it.
- `http-request wait-for-body` does not see more of a held body than fits
  HAProxy's buffer. Declare `filter xngin` before `filter compression`.
- A client that closes its sending side after the request needs
  `no option abortonclose`, which HAProxy 3.5 turned on by default.
- Behind another proxy, set the client address before the filter asks:
  `http-request set-src` runs too late. Use `accept-proxy`, or
  `tcp-request inspect-delay 5s` with
  `tcp-request content set-src hdr(x-forwarded-for,-1) if HTTP`.
- A request head too large for the agent's frame limit gives 400.

## Not implemented

- `res-body` on a request verdict is refused rather than ignored, with 503 and
  a log line, whatever `fail` says.
- Ignored: `cache-ttl` and `cache-drop` (no verdict cache: the agent is asked
  each time), `peer-down` and `peer-up` (use HAProxy's own health checks).
- No asynchronous request steps, agent chains, retry of a request on another
  agent, or metrics.
- Not sent: `ja4one`, `ja4l`, `ja4h-raw`, `fp-skipped`.
- `tls-inspect` needs OpenSSL; AWS-LC and BoringSSL builds refuse it.

## Licence

None chosen yet. HAProxy is GPL v2 or later (its headers LGPL), so a binary
with this addon can only be passed on under terms compatible with the GPL.
nginx-xngin's licence (Apache 2.0 with Commons Clause) is not. The code here
was written for this repository; none was copied from HAProxy or nginx-xngin.
