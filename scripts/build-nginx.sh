#!/bin/sh
# Builds nginx with nginx-xngin's module, for the side-by-side agent tests:
# scripts/build-nginx.sh <nginx-x.y.z.tar.gz>. The module's source is mounted
# read-only.
set -eu
TAR=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
cd "$(dirname "$0")/.."
MODULE=$(cd "${XNGIN_MODULE:-$PWD/../nginx-xngin/module}" && pwd)
mkdir -p build/nginx
docker run --rm -v "$TAR:/nginx.tar.gz:ro" -v "$MODULE:/module:ro" -v "$PWD/build/nginx:/out" \
	haproxy-xngin-dev sh -ec 'mkdir /b && cd /b && tar xzf /nginx.tar.gz --strip-components=1
		./configure --add-dynamic-module=/module --with-http_ssl_module --with-http_v2_module --with-http_v3_module \
			--without-http_gzip_module --with-threads
		make -j8 && cp objs/nginx objs/ngx_http_xngin_module.so /out/' > build/nginx/build.log 2>&1 ||
	{ tail -20 build/nginx/build.log; exit 1; }
ls -l build/nginx
