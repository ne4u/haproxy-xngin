# haproxy-xngin (prototype)

An HAProxy 3.5 filter that asks an external agent about each request and
response, over the same XNAP v2 protocol as nginx-xngin's module. Agents
written for that module should work unchanged within the limits below; so far
only nginx-xngin's stub agent has been tested.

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
```

To add it to a build of your own: copy `addon/` to `xngin/` in the HAProxy
source tree and add `EXTRA_MAKE=xngin` to `make`.

## Configuration

```
global
    chroot /                        # see below

frontend web
    mode http
    bind :443 ssl crt /etc/haproxy/certs alpn h2,http/1.1
    filter xngin agent agents response hold tls-inspect fail close
    http-request set-header X-Rule %[var(txn.xngin.rule)]
    default_backend app

backend agents
    mode tcp
    server a1 unix@/run/agent.sock
```

| Option | Default | |
|---|---|---|
| `agent <backend>` | required | a `mode tcp` backend with the agents |
| `timeout <time>` | 1000 ms | wait for the agent, per request and per response |
| `fail open\|close` | `close` | no usable verdict: pass, or answer 503 |
| `response hold\|off` | `off` | hold each response until its verdict |
| `response-body-max <size>` | 1m | largest body held |
| `response-oversize pass\|fail` | `pass` | a larger one: pass it uninspected, or apply `fail` |
| `tls-inspect` | off | send JA4 and the ClientHello; enforce `ban-ja4` |

- **Agent on a Unix socket:** started as root without a `chroot` line, HAProxy
  3.5 moves into an empty directory and can no longer reach the socket. Set
  `chroot /`, a jail that contains the socket, or use TCP.
- The agent's `vars` become `txn.xngin.<name>` (other characters than letters,
  digits and `_` turn into `_`), usable in `http-request` rules.
- `response-oversize pass` means that a server can avoid inspection by sending
  more than `response-body-max`. Use `fail` with `fail close` to prevent that.

## Behaviour worth knowing

- One agent connection per thread and filter line, shared by all streams.
- A held response is stored outside HAProxy's buffers, so it may be larger than
  `tune.bufsize`; each one can take `response-body-max` of memory.
- A server that dies while its response is held gives 502, one that goes silent
  504. Nothing of the held part is sent.
- JA4 bans apply to the whole process, to every listener with `tls-inspect`,
  and end the handshake with an `access_denied` alert. A client that sends no
  SNI has another JA4 than the same client with SNI; so has QUIC.
- A request head too large for the agent's frame limit gives 400.

## Not implemented

Refused rather than ignored, with 503 and a log line, whatever `fail` says:
`body-stream` on an allow, and `req-body`, `req-uri`, `req-args`, `res-body`
on a request verdict.

- Request bodies are not inspected. The agent is told (`body-truncated`), and
  agents with body rules are expected to deny those.
- A streamed deny page is replaced by the bare deny status, and a deny body
  that does not fit one buffer is dropped.
- No verdict cache, asynchronous steps, response taps, agent chains, retry of a
  request on another agent, IP bans, peer marks, metrics, or fingerprints other
  than JA4.
- `tls-inspect` needs OpenSSL; AWS-LC and BoringSSL builds refuse it.

## Licence

None chosen yet. HAProxy is GPL v2 or later (its headers LGPL), so a binary
with this addon can only be passed on under terms compatible with the GPL.
nginx-xngin's licence (Apache 2.0 with Commons Clause) is not. The code here
was written for this repository; none was copied from HAProxy or nginx-xngin.
