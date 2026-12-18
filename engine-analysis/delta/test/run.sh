#!/bin/sh
# The test of the shim on a desktop (an arm64 one: the forwarders are arm64 code): a fake engine with the engine's
# 149 exports, the shim built for the host with stand-ins for Android's headers, and driver.c over them.
# Usage: run.sh [work dir]
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SRC="$(cd "$HERE/.." && pwd)"
WORK="${1:-$(mktemp -d)}"
mkdir -p "$WORK"
CC="${CC:-cc}"
python3 - "$SRC/exports.txt" "$WORK/fake_engine.c" <<'PY'
import sys
names = [l.strip() for l in open(sys.argv[1]) if l.strip()]
with open(sys.argv[2], "w") as f:
    f.write("/* the fake engine of the test: one function per name of exports.txt, each returning its number */\n")
    f.write("int JNI_OnLoad(void *vm, void *reserved) { (void)vm; (void)reserved; return 0x00010006; }\n")
    for i, n in enumerate(names):
        if n != "JNI_OnLoad":
            f.write("int %s(void) { return %d; }\n" % (n, 1000 + i))
PY
"$CC" -std=gnu11 -O0 -fPIC -shared -Wl,-z,max-page-size=16384 -o "$WORK/libzstd-jni-1.5.7-6.real.so" "$WORK/fake_engine.c"
"$CC" -std=gnu11 -O2 -fPIC -shared -fno-stack-protector -Wall -Wextra -Wno-unused-parameter -DBUILD_TAG='"test"' -I"$HERE/stubs" \
    -Wl,-z,max-page-size=16384 -o "$WORK/libzstd-jni-1.5.7-6.so" "$SRC/shim.c" "$SRC/forwarders.S" -ldl -lpthread
"$CC" -std=gnu11 -O1 -I"$HERE/stubs" -o "$WORK/driver" "$HERE/driver.c" -ldl
nm -D --defined-only "$WORK/libzstd-jni-1.5.7-6.so" | awk '$2 == "T" && $3 !~ /^_(init|fini)$/ {print $3}' | sort -u > "$WORK/exported"
sort -u "$SRC/exports.txt" > "$WORK/expected"
if ! cmp -s "$WORK/exported" "$WORK/expected"; then echo "FAIL the host build does not export exactly exports.txt"; diff "$WORK/expected" "$WORK/exported" || true; exit 1; fi
echo "ok   the host build of the shim exports exactly the $(wc -l < "$WORK/expected" | tr -d ' ') names"
export LD_LIBRARY_PATH="$WORK"
export DELTA_DUMP_DIR="$WORK"
rm -f "$WORK"/engine-test-*.dmp "$WORK"/test-log.txt
"$WORK/driver" "$WORK" 2> "$WORK/driver.err"
rc=$?
echo "--- the shim's log ---"
cat "$WORK/test-log.txt" 2>/dev/null || true
exit $rc
