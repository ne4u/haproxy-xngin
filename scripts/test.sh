#!/bin/sh
# Runs the tests inside the dev image: scripts/test.sh [plain|asan|one|awslc|awslc-asan|codec] [pytest args]
# codec: only the parsers, on mutated input, themselves built with the sanitizers
set -eu
cd "$(dirname "$0")/.."
VARIANT=plain
PRE=
case ${1:-} in
plain|asan|one|awslc|awslc-asan) VARIANT=$1; shift ;;
codec)	shift; set -- tests/test_codec.py tests/test_fp.py "$@"
	PRE='PYTHONMALLOC=malloc LD_PRELOAD=$(gcc -print-file-name=libasan.so) XNGIN_CFLAGS=-fsanitize=address,undefined' ;;
esac
HARNESS=${XNGIN_HARNESS:-$PWD/../nginx-xngin/test/harness}
HARNESS=$(cd "$HARNESS" && pwd)
exec docker run --rm --init -v "$PWD:/work" -v "$HARNESS:/harness:ro" \
	-v "$HARNESS/../conformance:/conformance:ro" -e XNGIN_VECTORS=/conformance/vectors.json \
	-e XNGIN_HARNESS=/harness -e HAPROXY=/work/build/$VARIANT/haproxy \
	-e PYTHONDONTWRITEBYTECODE=1 \
	-e ASAN_OPTIONS=detect_leaks=0:abort_on_error=0:exitcode=99 \
	-e UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=0 \
	haproxy-xngin-dev sh -c "$PRE exec python3 -m pytest -p no:cacheprovider -q \"\$@\"" sh "${@:-tests}"
