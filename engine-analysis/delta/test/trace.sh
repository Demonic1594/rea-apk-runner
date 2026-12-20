#!/bin/sh
# The trace-only build of the shim (DELTA_KEEP_LICENCE=0) for another engine than Delta's, on a desktop (arm64: the
# forwarders are arm64 code): a fake engine with the exports of the given list (every export a function that returns
# 0, JNI_OnLoad answering 1.6), the shim built for the host with stand-ins for Android's headers, and a loader that does
# what Android does with it: dlopen, then JNI_OnLoad. It is checked that the shim exports exactly the list, that
# JNI_OnLoad answers what the engine's did, that the engine was written out at the load (the dump "load"), and that the
# log says what a passive build does: nothing relayed or stubbed, no stand-in, no tick.
# Usage: trace.sh <work dir> <exports.txt> [tag]
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
SRC="$(cd "$HERE/.." && pwd)"
WORK="$1"
EXPORTS="$2"
TAG="${3:-trace}"
mkdir -p "$WORK/engine" "$WORK/trace"
CC="${CC:-cc}"
python3 "$SRC/gen_forwarders.py" "$EXPORTS" "$WORK/engine" > /dev/null
python3 - "$EXPORTS" "$WORK/fake_engine.c" <<'PY'
import sys
names = [l.strip() for l in open(sys.argv[1]) if l.strip() and not l.startswith("#")]
with open(sys.argv[2], "w") as f:
    f.write("/* the fake engine of the trace test: one function per exported name */\n#include <jni.h>\n")
    for n in names:
        if n != "JNI_OnLoad":
            f.write("int %s(void) { return 0; }\n" % n)
    f.write("JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) { (void)vm; (void)reserved; return JNI_VERSION_1_6; }\n")
PY
"$CC" -std=gnu11 -O0 -fPIC -shared -I"$HERE/stubs" -o "$WORK/libzstd-jni-1.5.7-6.real.so" "$WORK/fake_engine.c"
. /tmp/opencode/venv/bin/activate
python3 "$SRC/certs.py" "$WORK/certs.h" > /dev/null
BR="$WORK/bearssl"
"$SRC/bearssl.sh" "$CC" "-std=c11 -O2 -DBR_64 -fvisibility=hidden -fPIC" "$BR" > /dev/null
BSRC=$(cat "$BR/src-dir")
"$CC" -std=gnu11 -O2 -fPIC -fvisibility=hidden -Wall -Wextra -Wno-unused-parameter -I"$BSRC/inc" -I"$SRC" -I"$WORK" -c "$SRC/standin.c" -o "$BR/standin.o"
"$CC" -std=gnu11 -O2 -fPIC -shared -fno-stack-protector -fno-omit-frame-pointer -Wall -Wextra -Wno-unused-parameter -DDELTA_KEEP_LICENCE=0 \
    -DBUILD_TAG="\"$TAG\"" -I"$HERE/stubs" -I"$WORK/engine" -Wl,-z,max-page-size=16384 -o "$WORK/libzstd-jni-1.5.7-6.so" "$SRC/shim.c" "$WORK/engine/forwarders.S" \
    "$BR/standin.o" "$BR/libbearssl.a" -ldl -lpthread -lm
nm -D --defined-only "$WORK/libzstd-jni-1.5.7-6.so" | awk '$2 == "T" && $3 !~ /^_(init|fini)$/ {print $3}' | sort -u > "$WORK/exported"
sort -u "$EXPORTS" > "$WORK/expected"
if ! cmp -s "$WORK/exported" "$WORK/expected"; then echo "FAIL the shim does not export exactly the given list"; diff "$WORK/expected" "$WORK/exported" | head -n 10 || true; exit 1; fi
echo "ok   the shim exports exactly the $(wc -l < "$WORK/expected" | tr -d ' ') names of the list"
cat > "$WORK/loader.c" <<'C'
#include <dlfcn.h>
#include <stdio.h>
#include <jni.h>
int main(void) {
    void *shim = dlopen("libzstd-jni-1.5.7-6.so", RTLD_NOW | RTLD_LOCAL);
    if (!shim) { printf("FAIL the shim does not load: %s\n", dlerror()); return 1; }
    jint (*onload)(JavaVM *, void *) = (jint (*)(JavaVM *, void *))dlsym(shim, "JNI_OnLoad");
    jint r = onload ? onload((JavaVM *)0, (void *)0) : -1;
    printf("%s the shim's JNI_OnLoad answers 0x%x\n", r == 0x10006 ? "ok  " : "FAIL", (unsigned)r);
    return r == 0x10006 ? 0 : 1;
}
C
"$CC" -std=gnu11 -O1 -I"$HERE/stubs" -o "$WORK/loader" "$WORK/loader.c" -ldl
rm -f "$WORK"/*.dmp "$WORK/$TAG-log.txt"
set +e
LD_LIBRARY_PATH="$WORK" DELTA_DUMP_DIR="$WORK" DELTA_DUMP_TRACE_DIR="$WORK/trace" "$WORK/loader"
rc=$?
set -e
sleep 1
L="$WORK/$TAG-log.txt"
for needle in "dump load: written" "the engine's JNI_OnLoad returned" "no directory is writable"; do :; done
if [ $rc -eq 0 ] && grep -q "dump load: written" "$L" && ls "$WORK"/engine-"$TAG"-load.dmp > /dev/null 2>&1; then echo "ok   the engine is written out at the load ($WORK/engine-$TAG-load.dmp)"; else echo "FAIL the engine was not written out at the load"; grep -a "dump" "$L" | head -n 5; rc=1; fi
if grep -q "raw: .* are relayed\|helper: [0-9]* of\|stand-in: listening\|tick: the game's tick (" "$L"; then echo "FAIL the passive build relayed, stubbed, listened or replaced something:"; grep -a "raw: \|helper: \|stand-in: \|tick: the game" "$L" | head -n 5; rc=1; else echo "ok   nothing relayed, stubbed, listened or replaced (no raw relays, no helper stubs, no stand-in, no tick)"; fi
exit $rc
