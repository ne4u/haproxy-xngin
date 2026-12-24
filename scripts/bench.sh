#!/bin/sh
# HAProxy with this filter against nginx with nginx-xngin's module:
#   scripts/bench.sh <nginx-x.y.z.tar.gz> [bench.py options]
# Everything runs in one container on this machine; the first run builds nginx
# with -O2, as HAProxy is (its own default is -O), and the agent.
set -eu
TAR=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); shift
cd "$(dirname "$0")/.."
SRC=$(cd "${XNGIN_REPO:-$PWD/../nginx-xngin}" && pwd)
OUT=build/bench
mkdir -p $OUT/nginx
docker image inspect haproxy-xngin-bench >/dev/null 2>&1 ||
	printf 'FROM haproxy-xngin-dev\nRUN apt-get update && apt-get install -y --no-install-recommends wrk && rm -rf /var/lib/apt/lists/*\n' |
	docker build -q -t haproxy-xngin-bench -
if [ ! -x $OUT/nginx/nginx ]; then
	docker run --rm -v "$TAR:/nginx.tar.gz:ro" -v "$SRC/module:/module:ro" -v "$PWD/$OUT/nginx:/out" \
		haproxy-xngin-bench sh -ec 'mkdir /b && cd /b && tar xzf /nginx.tar.gz --strip-components=1
			./configure --with-cc-opt=-O2 --add-dynamic-module=/module --with-http_ssl_module \
				--without-http_gzip_module
			make -j8 && cp objs/nginx objs/ngx_http_xngin_module.so /out/' >$OUT/nginx/build.log 2>&1 ||
		{ tail -20 $OUT/nginx/build.log; exit 1; }
fi
exec docker run --rm --init --ulimit nofile=65536:65536 -v "$PWD:/work" \
	-v "$SRC/test/bench/echo_agent.c:/echo_agent.c:ro" haproxy-xngin-bench python3 -u scripts/bench.py "$@"
