#!/bin/sh
# Builds HAProxy with the addon, inside the dev image.
#   scripts/build.sh          -> build/plain/haproxy
#   scripts/build.sh asan     -> build/asan/haproxy (ASan + UBSan, BUG_ON checks)
#   scripts/build.sh stock    -> build/stock/haproxy, without patches/
set -eu
cd "$(dirname "$0")/.."

VERSION=3.5.2
SHA256=c20a9f99784f39ca0f198df0220db84ce6be2c80bed7d4cd17c5401c8992b9ea
VARIANT=${1:-plain}
IMAGE=haproxy-xngin-dev
TARBALL=build/dl/haproxy-$VERSION.tar.gz
SRC=build/src/haproxy-$VERSION

case $VARIANT in
plain|stock) FLAGS= ;;
asan)  FLAGS='DEBUG="-DDEBUG_STRICT=2 -DDEBUG_MEMORY_POOLS" ARCH_FLAGS="-g -fsanitize=address,undefined -fno-sanitize=alignment,shift,object-size" OPT_CFLAGS=-O1' ;;
*)     echo "usage: $0 [plain|asan|stock]" >&2; exit 2 ;;
esac

docker image inspect $IMAGE >/dev/null 2>&1 || docker build -q -t $IMAGE .

if [ ! -d "$SRC" ]; then
	mkdir -p build/dl build/src
	[ -f "$TARBALL" ] || curl -fsSL -o "$TARBALL" \
		"https://www.haproxy.org/download/${VERSION%.*}/src/haproxy-$VERSION.tar.gz"
	echo "$SHA256  $TARBALL" | shasum -a 256 -c -
	tar xzf "$TARBALL" -C build/src
fi

# the tree is made again when the patches changed
OUT=build/$VARIANT
PATCHES=
[ "$VARIANT" = stock ] || PATCHES=$(ls patches/*.patch)
STAMP=$(cat /dev/null $PATCHES | shasum -a 256)
if [ "$(cat "$OUT/.patches" 2>/dev/null)" != "$STAMP" ]; then
	rm -rf "$OUT"
	cp -R "$SRC" "$OUT"
	for p in $PATCHES; do
		patch -s -d "$OUT" -p1 <"$p"
	done
	echo "$STAMP" >"$OUT/.patches"
fi
rm -rf "$OUT/xngin"
cp -R addon "$OUT/xngin"

docker run --rm -v "$PWD:/work" -w "/work/$OUT" $IMAGE sh -c "make haproxy -j\$(nproc) \
	TARGET=linux-glibc USE_OPENSSL=1 USE_PCRE2=1 USE_QUIC=1 \
	EXTRA_MAKE=xngin $FLAGS"
