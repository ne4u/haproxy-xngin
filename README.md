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
scripts/build.sh awslc      # build/awslc/haproxy, with AWS-LC in place of OpenSSL (also: awslc-asan)
scripts/test.sh plain tests -n 6
scripts/test.sh asan tests -n 6
scripts/test.sh codec       # the parsers alone, mutated input, sanitizers

# optional, for the comparisons with nginx (skipped without them)
scripts/build-agents.sh                         # nginx-xngin's agents
scripts/build-policy-agent.sh                   # from ../corex-plat, read only
scripts/build-nginx.sh <nginx-x.y.z.tar.gz>     # nginx with its module
scripts/build.sh stock                          # HAProxy without patches/
scripts/bench.sh <nginx-x.y.z.tar.gz>           # both under load, about 5 minutes
```

To add it to a build of your own: apply `patches/`, copy `addon/` to `xngin/`
in the HAProxy source tree and add `EXTRA_MAKE=xngin` to `make`.

## The patches to HAProxy

`patches/0001-mux-record-what-a-client-sends-first.patch` is needed for the
HTTP/2 and HTTP/3 fingerprints, and for nothing else. HAProxy's HTTP/2 and
HTTP/3 code decodes a client's first frames and keeps nothing that tells client
implementations apart, and no addon can see them.

The patch keeps these frames as sent, up to the first request, in a record of
at most 2 KiB per connection, and adds calls to read and to free it. It
interprets nothing: the addon makes the fingerprints, and frees the record then.
No header of a request is recorded: of an HTTP/3 request only what goes into the
fingerprint is kept. Without `h2-inspect` in the configuration, nothing is
recorded or allocated.

`patches/0002-mux-h1-use-large-buffers-for-messages-held-in-one.patch` makes held
bodies cheaper, and does nothing else. The addon keeps a body that outgrows
`tune.bufsize` in a large buffer, but HAProxy's HTTP/1 code still receives and
sends it in steps of 16 KB. With the patch it uses large buffers for such a body
as well. Messages that are not held are handled as before.

The addon also builds without the patches (`scripts/build.sh stock` does). Then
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

- **Agent on a Unix socket:** started as root without a `chroot` line, HAProxy
  3.5 moves into an empty directory and can no longer reach the socket. Set
  `chroot /`, a jail that contains the socket, or use TCP.
- The agent's `vars` become `txn.xngin.<name>` (other characters than letters,
  digits and `_` turn into `_`), usable in `http-request` rules.
- The variables, of the last agent that answered: `txn.xngin.action`, `reason`,
  `score`, `agent` (backend/server), `agent_rtt_us`, `error` (`timeout`, `down`,
  `proto`, `repl`, `oversize`, `head-oversize`, `range`), `cache` (`hit`, `miss`,
  `bypass`) and `tap` (`done`, `dropped`, `aborted`, `trunc_cap`, `trunc_queue`,
  `trunc_timeout`). An agent's own `vars` of the same name win.
- **Logging what belongs to the response** (`tap`, a verdict on a response, a
  late asynchronous one): HAProxy writes the log line before the filter sees
  the response, unless `log-format` has a field known only at the end, such as
  `%B` or `%Tt`. `option httplog` has.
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
    filter xngin agent policy timeout 6s tls-inspect tcp-inspect ja4h-inspect ja4h-h3-host h2-inspect request-body hold request-body-max 1m response hold response-body-max 1m var listener_id "7" var listener_name "web" var waf_profile "strict" var proxy "%[hostname]" var unique_id "%[var(txn.xngin.unique_id)]" var ssl_cipher "%[ssl_fc_cipher]" var backend_id "3"
    default_backend app

backend policy
    mode tcp
    timeout server 30s
    server a1 unix@/run/policy-agent.sock
```

- `timeout 6s` leaves room for the agent's 5 second tarpit.
- `ja4h-h3-host` gives HTTP/3 clients the JA4H they have behind Angie.
- `response tap` is Angie's `xngin_response async`: leak watch then logs and
  cannot deny.
- `backend_id` is sent before HAProxy has chosen a backend, so it has to come
  from the frontend: a fixed value, or a `map()` on the host.
- corex-plat itself only generates Angie configuration. Nothing there writes
  this file, reads HAProxy's log, or shows its statistics.

## Metrics

The agents' backend carries the counters: `xngin_*` columns of `show stat`.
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

## Behaviour worth knowing

- One agent connection per thread and agents' backend, shared by all streams and
  filter lines. `balance` therefore chooses per connection, not per request.
- **A second try:** when an agent does not answer in time or its connection is
  lost, the request or response is sent once more, to another usable server of
  the backend if there is one. It needs the whole body, and no part of an answer
  yet. So the wait can reach twice the `timeout`.
- **Asynchronous agents** never delay a request, except that a held body is read
  first. The agent is not told while no connection is ready, as for the first
  request of each thread. A verdict that comes after the next agent is asked, or
  after the end of the request, is ignored.
- A retry, a chain or an asynchronous agent sees the client's own JA4H, not that
  of the edited request.
- Held bodies may be larger than HAProxy's buffers; each one can take its `-max`
  of memory. One that does not fit in `tune.bufsize` gets a large buffer, and
  only one that does not fit there either is stored elsewhere, which costs more
  CPU time. A filter that holds bodies sets `tune.bufsize.large` to 128 KiB and
  `tune.memory.hot-size` to 4 MiB (HAProxy's own default is 512 KiB) if the
  configuration does not set them. The second is memory that each thread keeps
  for reuse, instead of asking the system for the large buffers again and again.
- A held body goes to the agent as it arrives. One that comes in quickly is sent in
  fewer, larger pieces: up to 64 KB of it wait for more, for 1 to 2 ms at most.
- **If most held bodies have about the same size**, a `tune.bufsize` that they
  fit in together with their headers saves the most CPU time: with 64 KB bodies,
  `tune.bufsize 81920` did 13 to 17% more requests per second, and 23 to 30% more
  without the second patch. Every buffer of every connection takes that much
  memory then, so it is not the default.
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
- **Bans belong to the agents' backend that gave them**, and hold in every
  `filter xngin` line that has it as an `agent`: a banned address gets 403, a
  banned JA4 an `access_denied` alert on listeners with `tls-inspect`. A ban only
  ever gets longer: a shorter one, or one of 0 seconds, changes nothing. At most
  10000 of each kind are kept. A client that sends no SNI has another JA4 than
  the same client with SNI; so has QUIC.
- JA4 bans of an agent used only in a `backend` section's filter have no effect:
  the handshake is over before HAProxy chooses the backend. The same goes for
  bans of either kind from an agent that is only a `response-agent`.
- **`peer-down`** puts a server into forced maintenance, by HAProxy's name for it
  or by address and port, until its time is over or `peer-up`. A server that is
  already in maintenance is left alone. One that is put there by hand *while* an
  agent has it down comes back with the agent's mark.
- JA4H counts a header `host`, the last one, for HTTP/2, and none for HTTP/3, as
  nginx does. Angie counts one for both: `ja4h-h3-host`.
- `ja4l` has the TTL only with `tcp-inspect`, and `00` without.
- `ja4h-raw` contains cookies. It is not sent when `header-exclude` or
  `header-include` keeps the cookies from the agent.
- `tcp-inspect` takes the saved SYN, which the kernel gives out once: HAProxy's
  own `fc_saved_syn` is empty then. Behind another proxy it describes that one.
- The first request of an HTTP/3 connection can come before the client's
  SETTINGS and has no `h3-fp` then, as in nginx-xngin.
- When packets of an HTTP/3 client arrive late, are lost or change places before
  its first request is read, its control frames and streams may be incomplete or
  in another order. The second and the third part of `h3-fp` are `u` then:
  `1:0;7:0|u|u|...`. nginx-xngin sends the lists as they arrived, so that one
  client has many fingerprints there. Rules on `h3-fp` should not need these two.
- Under `response hold`, as in nginx-xngin: the client's `Range` is not
  forwarded unless `response-range` says so (it could fetch in pieces what it is
  denied), SSE and gRPC responses pass uninspected, and interim responses (103)
  lose their headers.
- Two things differ from nginx-xngin under `response hold`. The agent sees the
  client's `Range`, which nginx-xngin takes out before it asks. And it is asked
  about responses without a body too (to HEAD, 204, 304), so that limits on
  response codes and rules on response headers cover them; nginx-xngin lets them
  pass. Each of them waits for the agent.
- `res-body` in a verdict on a request replaces the server's response, which is
  read and dropped. No agent is asked about it then.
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
- What is too much for the agent's frame limit goes first of the optional fields
  (`ch-raw`, `ja4h-raw`, `quic-tp`, `h3-fp`), then `head-oversize` decides. With
  `trim`, an agent that ignores `headers-truncated` misses what was left out.

## Not implemented

- Choosing an agent per request (`balance hash` on a header, say): connections
  are shared.
- `tls-inspect` and `tls-deny` need OpenSSL or AWS-LC (tested with 3.5 and
  5.19); builds with another TLS library refuse them.

## Licence

None chosen yet. HAProxy is GPL v2 or later (its headers LGPL), so a binary
with this addon can only be passed on under terms compatible with the GPL.
nginx-xngin's licence (Apache 2.0 with Commons Clause) is not. The code here
was written for this repository; none was copied from HAProxy or nginx-xngin.
