# Behavior in detail

What the [README](../README.md) leaves out. "nginx-xngin" is
[nginx's module](https://github.com/ne4u/nginx-xngin) for the same protocol; what
is said of it was compared by the tests.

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
  `tune.bufsize 81920` did 14 to 20% more requests per second. Every buffer of every connection takes that much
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

## With corex-plat's policy agent

This is what [corex-plat](https://github.com/ne4u/corex-plat)'s generated Angie configuration sets up, and what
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
