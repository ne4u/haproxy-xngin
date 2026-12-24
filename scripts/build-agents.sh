#!/bin/sh
# Builds nginx-xngin's example agents for the dev image into build/agents/bin.
# Its checkout is mounted read-only; caches and output stay under build/agents.
set -eu
cd "$(dirname "$0")/.."
AGENTS=${XNGIN_AGENTS:-$PWD/../nginx-xngin/agents}
AGENTS=$(cd "$AGENTS" && pwd)
OUT=$PWD/build/agents
mkdir -p "$OUT/bin"

docker run --rm -v "$AGENTS:/src:ro" -v "$OUT:/out" -w /src/go \
	-e GOCACHE=/out/gocache -e GOMODCACHE=/out/gomod -e CGO_ENABLED=0 -e GOFLAGS=-buildvcs=false \
	golang:1.26-trixie go build -o /out/bin/edge-guard ./cmd/edge-guard > "$OUT/go.log" 2>&1 &
go=$!
docker run --rm -v "$AGENTS:/src:ro" -v "$OUT:/out" -w /src/rust \
	-e CARGO_HOME=/out/cargo -e CARGO_TARGET_DIR=/out/target \
	rust:1-slim-trixie sh -c 'cargo build --release --locked -j 8 --example mini_waf \
		--example crs_waf --example leak_watch &&
		cd /out/target/release/examples && cp mini_waf crs_waf leak_watch /out/bin/' \
	> "$OUT/rust.log" 2>&1 &
rust=$!
rc=0
wait $go || { rc=1; tail -20 "$OUT/go.log"; }
wait $rust || { rc=1; tail -20 "$OUT/rust.log"; }
ls -l "$OUT/bin"
exit $rc
