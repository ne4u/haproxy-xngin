#!/bin/sh
# Builds HAProxy with the addon, inside the dev image.
#   scripts/build.sh          -> build/plain/haproxy
#   scripts/build.sh asan     -> build/asan/haproxy (ASan + UBSan, BUG_ON checks)
#   scripts/build.sh stock    -> build/stock/haproxy, without patches/
#   scripts/build.sh one      -> build/one/haproxy, with the first patch only
#   scripts/build.sh awslc, awslc-asan: like plain and asan, with AWS-LC in place of OpenSSL
set -eu
cd "$(dirname "$0")/.."

VERSION=3.5.2
SHA256=c20a9f99784f39ca0f198df0220db84ce6be2c80bed7d4cd17c5401c8992b9ea
VARIANT=${1:-plain}
IMAGE=haproxy-xngin-dev
TARBALL=build/dl/haproxy-$VERSION.tar.gz
SRC=build/src/haproxy-$VERSION

case $VARIANT in
plain|stock|one|awslc) FLAGS= ;;
asan|awslc-asan)  FLAGS='DEBUG="-DDEBUG_STRICT=2 -DDEBUG_MEMORY_POOLS" ARCH_FLAGS="-g -fsanitize=address,undefined -fno-sanitize=alignment,shift,object-size" OPT_CFLAGS=-O1' ;;
*)     echo "usage: $0 [plain|asan|stock|one|awslc|awslc-asan]" >&2; exit 2 ;;
esac

docker image inspect $IMAGE >/dev/null 2>&1 || docker build -q -t $IMAGE .

if [ ! -d "$SRC" ]; then
	mkdir -p build/dl build/src
	[ -f "$TARBALL" ] || curl -fsSL -o "$TARBALL" \
		"https://www.haproxy.org/download/${VERSION%.*}/src/haproxy-$VERSION.tar.gz"
	echo "$SHA256  $TARBALL" | shasum -a 256 -c -
	tar xzf "$TARBALL" -C build/src
fi

# AWS-LC, linked statically: the tests' image has not got it
LIB=USE_OPENSSL=1
case $VARIANT in awslc*)
	AWSLC=5.19.0
	AWSLC_SHA256=c11806b5b53c781916d31e1e966ba68ee76d5c3ec30e0b11fab25702736a2929
	AWSLC_TAR=build/dl/aws-lc-$AWSLC.tar.gz
	AWSLC_DIR=build/aws-lc-$AWSLC
	LIB="USE_OPENSSL_AWSLC=1 SSL_INC=/work/$AWSLC_DIR/include SSL_LIB=/work/$AWSLC_DIR/lib"
	if [ ! -f "$AWSLC_DIR/lib/libssl.a" ]; then
		mkdir -p build/dl
		[ -f "$AWSLC_TAR" ] || curl -fsSL -o "$AWSLC_TAR" \
			"https://github.com/aws/aws-lc/archive/refs/tags/v$AWSLC.tar.gz"
		echo "$AWSLC_SHA256  $AWSLC_TAR" | shasum -a 256 -c -
		docker build -q -t haproxy-xngin-awslc - <<-EOF
			FROM $IMAGE
			RUN apt-get update && apt-get install -y --no-install-recommends cmake g++ \
			    && rm -rf /var/lib/apt/lists/*
		EOF
		docker run --rm -v "$PWD:/work" -w /tmp haproxy-xngin-awslc sh -ec "
			tar xzf /work/$AWSLC_TAR
			cmake -S aws-lc-$AWSLC -B b -DCMAKE_BUILD_TYPE=RelWithDebInfo -DBUILD_SHARED_LIBS=OFF \
				-DDISABLE_GO=ON -DDISABLE_PERL=ON -DBUILD_TESTING=OFF -DBUILD_TOOL=OFF \
				-DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_INSTALL_PREFIX=/work/$AWSLC_DIR
			make -C b -j\$(nproc) install"
	fi ;;
esac

# the tree is made again when the patches changed
OUT=build/$VARIANT
PATCHES=
case $VARIANT in
stock) ;;
one)   PATCHES=$(ls patches/0001-*.patch) ;;
*)     PATCHES=$(ls patches/*.patch) ;;
esac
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
	TARGET=linux-glibc $LIB USE_PCRE2=1 USE_QUIC=1 \
	EXTRA_MAKE=xngin $FLAGS"
