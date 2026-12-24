#!/bin/sh
# Builds corex-plat's policy agent for the dev image into build/agents/bin.
#   scripts/build-policy-agent.sh [corex-plat checkout]
# The checkout is mounted read-only; caches and output stay under build/agents.
set -eu
cd "$(dirname "$0")/.."
COREX=$(cd "${1:-$PWD/../corex-plat}" && pwd)
OUT=$PWD/build/agents
mkdir -p "$OUT/bin"
docker run --rm -v "$COREX/policy-agent:/src/policy-agent:ro" -v "$COREX/crates:/src/crates:ro" \
	-v "$OUT:/out" -w /src/policy-agent \
	-e CARGO_HOME=/out/cargo -e CARGO_TARGET_DIR=/out/target-policy \
	-e CARGO_PROFILE_RELEASE_LTO=off -e CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 \
	rust:1-slim-trixie sh -c 'cargo build --release --locked -j 6 --bin policy-agent &&
		cp /out/target-policy/release/policy-agent /out/bin/'
