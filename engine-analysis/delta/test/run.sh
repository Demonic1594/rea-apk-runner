#!/bin/sh
# The test of the shim on a desktop (an arm64 one: the forwarders are arm64 code): a fake engine with the engine's
# 149 exports, the shim built for the host with stand-ins for Android's headers, and driver.c over them.
# The stand-in (standin.c) is built in, with certificates made for the test (certs.py); its own test (standin_test.py
# with standin_server.c: it needs Python's cryptography package) runs when the interpreter has it.
# Usage: run.sh [work dir]
#   BEARSSL_SRC in the environment: BearSSL's unpacked sources (else its tarball is fetched into the work directory)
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
    f.write("/* the fake engine of the test: one function per name of exports.txt, each returning its number; then what the\n   test of the hooks needs: an engine that reads the clock, opens a file, logs, and leaves, through the imports the shim watches */\n")
    f.write('#define _GNU_SOURCE\n#include <stdlib.h>\n#include <time.h>\n#include <sys/time.h>\n#include <fcntl.h>\n#include <unistd.h>\n#include <stdio.h>\n#include <sys/stat.h>\n#include <sys/socket.h>\n#include <netdb.h>\n#include <stdarg.h>\n#include <pthread.h>\n#include <errno.h>\n#include <dlfcn.h>\n#include <string.h>\n#include <arpa/inet.h>\n#include <jni.h>\n#include <jni_table.h>\n\n')
    for i, n in enumerate(names):
        if n != "JNI_OnLoad":
            f.write("int %s(void) { return %d; }\n" % (n, 1000 + i))
    f.write('''
long fake_now(void) { struct timespec ts; clock_gettime(CLOCK_REALTIME, &ts); return ts.tv_sec; }
long fake_mono(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return ts.tv_sec; }
long fake_time(void) { return (long)time(NULL); }
long fake_day(void) { struct timeval tv; gettimeofday(&tv, 0); return tv.tv_sec; }
int fake_open(void) { int fd = open("/dev/null", O_WRONLY); if (fd >= 0) close(fd); return fd; }
int fake_stat(void) { struct stat st; return stat("/dev/null", &st); }
FILE *fake_fopen(void) { FILE *f = fopen("/dev/null", "r"); if (f) fclose(f); return f; }
void fake_touch(void) {
    /* every watched import the desktop has (26: fopen64 and three of Android's own are not among them): so that the fake engine holds a slot for each */
    void *volatile p[40];
    int k = 0;
    p[k++] = (void *)clock_gettime; p[k++] = (void *)gettimeofday; p[k++] = (void *)time; p[k++] = (void *)clock;
    p[k++] = (void *)open; p[k++] = (void *)fopen; p[k++] = (void *)stat; p[k++] = (void *)lstat; p[k++] = (void *)fstat;
    p[k++] = (void *)mkdir; p[k++] = (void *)unlink; p[k++] = (void *)remove; p[k++] = (void *)rename; p[k++] = (void *)readlink;
    p[k++] = (void *)getaddrinfo; p[k++] = (void *)socket; p[k++] = (void *)connect; p[k++] = (void *)sendto; p[k++] = (void *)recvfrom;
    p[k++] = (void *)getpid; p[k++] = (void *)gettid; p[k++] = (void *)syscall; p[k++] = (void *)abort; p[k++] = (void *)pthread_cond_timedwait; p[k++] = (void *)dlsym;
    (void)p;
}
void fake_exit(int status) { exit(status); }
long fake_wait(void) {
    /* waits a fifth of a second of the engine's clock with a wait until an absolute moment; returns how long it took in ms
       (+100000 if it did not end by the time-out) */
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER, *mp = &m;
    pthread_cond_t c = PTHREAD_COND_INITIALIZER, *cp = &c;
    struct timespec now, until, a, b;
    clock_gettime(CLOCK_REALTIME, &now);
    until.tv_sec = now.tv_sec; until.tv_nsec = now.tv_nsec + 200000000L;
    if (until.tv_nsec >= 1000000000L) { until.tv_nsec -= 1000000000L; until.tv_sec++; }
    clock_gettime(CLOCK_MONOTONIC, &a);
    pthread_mutex_lock(mp);
    int r = pthread_cond_timedwait(cp, mp, &until);
    pthread_mutex_unlock(mp);
    clock_gettime(CLOCK_MONOTONIC, &b);
    return (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000 + (r == ETIMEDOUT ? 0 : 100000);
}
long fake_raw(long clock, struct timespec *ts) {
    /* the engine's own call to the kernel: the number in a register, one instruction, no library */
    register long x8 asm("x8") = 113; register long x0 asm("x0") = clock; register long x1 asm("x1") = (long)ts;
    asm volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory", "cc");
    return x0;
}
long fake_raw_day(struct timeval *tv) {
    register long x8 asm("x8") = 169; register long x0 asm("x0") = (long)tv; register long x1 asm("x1") = 0;
    asm volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory", "cc");
    return x0;
}
long fake_raw_keep(struct timespec *ts) {
    /* two registers hold known values across the call: a real call leaves them, and so must a relay */
    register long x8 asm("x8") = 113; register long x0 asm("x0") = 0; register long x1 asm("x1") = (long)ts;
    register long x9 asm("x9") = 0x123456789ABCDEF; register long x15 asm("x15") = 0x1555AAAA5555AAA9;
    long r9, r15;
    asm volatile("svc #0" : "+r"(x0), "+r"(x9), "+r"(x15) : "r"(x8), "r"(x1) : "memory", "cc");
    r9 = x9; r15 = x15;
    if (x0 != 0) return -1;
    if (r9 != 0x123456789ABCDEF) return -2;
    if (r15 != 0x1555AAAA5555AAA9) return -3;
    return 0;
}
long fake_raw_tid(void) {
    register long x8 asm("x8") = 178; register long x0 asm("x0") = 0;
    asm volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory", "cc");
    return x0;
}
long fake_via_dlsym(void) {
    int (*fn)(clockid_t, struct timespec *) = (int (*)(clockid_t, struct timespec *))dlsym(RTLD_DEFAULT, "clock_gettime");
    struct timespec ts;
    if (!fn) return -1;
    if (fn(CLOCK_REALTIME, &ts) != 0) return -2;
    return ts.tv_sec;
}
int fake_resolve(const char *host) { struct addrinfo *res = 0; int r = getaddrinfo(host, "443", 0, &res); if (r == 0) freeaddrinfo(res); return r; }
int fake_unlink(const char *path) { return unlink(path); }      /* the engine takes a file away, as it does the licence's */
int fake_stat_lic(const char *path) { struct stat st; return stat(path, &st); }   /* the engine asks whether its licence is there */
int fake_connect_to(const char *ip, int port) {                   /* the engine connects to an address; 0, or the negative of the error */
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)port);
    inet_pton(AF_INET, ip, &a.sin_addr);
    int r = connect(fd, (struct sockaddr *)&a, sizeof a), e = errno;
    close(fd);
    return r == 0 ? 0 : -e;
}
long fake_helper(long a, long b) { volatile char pad[96]; pad[0] = (char)a; return a + b + pad[0]; }   /* a helper as the engine's for the licence: it begins with the allocation of its stack frame */
__attribute__((visibility("hidden"))) long fake_helper_inner(long a, long b) { volatile char pad[32]; pad[0] = (char)a; (void)pad; return a + b + 1; }
/* a helper that begins with a call, as the engine's function that checks the licence does (the compiler here would not make one itself) */
long fake_helper_call(long a, long b);
__asm__(".text\\n.globl fake_helper_call\\n.type fake_helper_call, %function\\nfake_helper_call:\\n  bl fake_helper_inner\\n  ret\\n.size fake_helper_call, .-fake_helper_call\\n");
''')
PY
cat >> "$WORK/fake_engine.c" <<'C'
/* the engine as Java sees it: its JNI_OnLoad asks for the table of its thread, registers its natives, and finds the
   Java it will call; a native, called by Java with a table of its own, asks Java for the time and for a string */
static jclass g_system, g_secure, g_version, g_metrics, g_props;
static jmethodID m_time, m_get, m_prop;
static jfieldID f_sdk, f_width, f_height, f_dpi;
jlong fake_native_start(JNIEnv *env, jclass c, jint a, jstring s) {
    (void)c; (void)s;
    jlong t = JNI_TABLE(env)->CallStaticLongMethod(env, g_system, m_time);
    jobject id = JNI_TABLE(env)->CallStaticObjectMethod(env, g_secure, m_get, (jobject)0, (jstring) "android_id");
    const char *u = JNI_TABLE(env)->GetStringUTFChars(env, id, 0);
    jlong r = t + (u ? (jlong)strlen(u) : 0) + a + (u ? (jlong)u[0] : 0);   /* the first character too: so that the test can tell one string of sixteen from another */
    JNI_TABLE(env)->ReleaseStringUTFChars(env, id, u);
    /* the other facts of the phone the engine asks Java for: the Android level, the screen, a system property */
    jobject m = (jobject) "the screen";
    jobject ser = JNI_TABLE(env)->CallStaticObjectMethod(env, g_props, m_prop, (jstring) "ro.serialno", (jstring) "");
    const char *sv = JNI_TABLE(env)->GetStringUTFChars(env, ser, 0);
    r += JNI_TABLE(env)->GetStaticIntField(env, g_version, f_sdk) + JNI_TABLE(env)->GetIntField(env, m, f_width) +
         JNI_TABLE(env)->GetIntField(env, m, f_height) + JNI_TABLE(env)->GetIntField(env, m, f_dpi) + (sv ? (jlong)strlen(sv) : 0) + (sv ? (jlong)sv[0] : 0);
    JNI_TABLE(env)->ReleaseStringUTFChars(env, ser, sv);
    return r;
}
jstring fake_native_context(JNIEnv *env, jclass c) { (void)c; return JNI_TABLE(env)->NewStringUTF(env, "https://platoboost.com/key/1/check?x=1"); }
void *fake_native_quote(JNIEnv *env, jclass c, void *b) { (void)env; (void)c; return b; }   /* a native of another class: its own table, as before */
jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    (void)reserved;
    JNIEnv *env = NULL;
    if (!vm || JNI_INVOKE(vm)->GetEnv(vm, (void **)&env, JNI_VERSION_1_6) != JNI_OK || !env)
        return JNI_VERSION_1_6;
    jclass c = JNI_TABLE(env)->FindClass(env, "com/roblox/gloop/Loader");
    JNINativeMethod m[2] = {{"nativeStart", "(ILjava/lang/String;)J", (void *)fake_native_start},
                            {"nativeContext", "()Ljava/lang/String;", (void *)fake_native_context}};
    JNI_TABLE(env)->RegisterNatives(env, c, m, 2);
    jclass q = JNI_TABLE(env)->FindClass(env, "com/roblox/engine/jni/NativeQuoteInterface");   /* as the engine does: natives of other classes too */
    JNINativeMethod qm[1] = {{"requestResponseContinue", "([B)[B", (void *)fake_native_quote}};
    JNI_TABLE(env)->RegisterNatives(env, q, qm, 1);
    g_system = JNI_TABLE(env)->FindClass(env, "java/lang/System");
    m_time = JNI_TABLE(env)->GetStaticMethodID(env, g_system, "currentTimeMillis", "()J");
    g_secure = JNI_TABLE(env)->FindClass(env, "android/provider/Settings$Secure");
    m_get = JNI_TABLE(env)->GetStaticMethodID(env, g_secure, "getString", "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;");
    g_version = JNI_TABLE(env)->FindClass(env, "android/os/Build$VERSION");
    f_sdk = JNI_TABLE(env)->GetStaticFieldID(env, g_version, "SDK_INT", "I");
    g_metrics = JNI_TABLE(env)->FindClass(env, "android/util/DisplayMetrics");
    f_width = JNI_TABLE(env)->GetFieldID(env, g_metrics, "widthPixels", "I");
    f_height = JNI_TABLE(env)->GetFieldID(env, g_metrics, "heightPixels", "I");
    f_dpi = JNI_TABLE(env)->GetFieldID(env, g_metrics, "densityDpi", "I");
    g_props = JNI_TABLE(env)->FindClass(env, "android/os/SystemProperties");
    m_prop = JNI_TABLE(env)->GetStaticMethodID(env, g_props, "get", "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;");
    return JNI_VERSION_1_6;
}
C
python3 - "$WORK/fake_bundle.c" <<'FAKEBUNDLE'                       # the engine's bundle of roots as the engine has it
import base64, sys
def root(name, size):                                           # a root's place: its name's line, a line of =, a fingerprint's line, its text
    body = base64.b64encode(b"\xff" * size).decode()             # bytes no certificate can be made of: the stand-in takes no root from them, and asks no real service
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return name + "\n" + "=" * max(6, len(name)) + "\n# Fingerprint (SHA-256): 00:00\n-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"
text = "## Bundle of CA Root Certificates\n##\n## of the test\n##\n" + root("Hellenic Fake Root One", 1200) + "\n" + root("GlobalSign Fake Root Two", 900) + "\n" + root("Fake Root Three", 2400) + "\n" + root("Fake Root Four", 2400) + "\n"
with open(sys.argv[1], "w") as f:
    f.write("/* Made by run.sh: a text of the engine's own that it may change. Two roots: the first of a kind the shim prefers to take the place of, the second of a kind it never takes */\n")
    f.write('char fake_bundle[] = "%s";\n' % text.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n"))
    f.write("char *fake_bundle_text(void) { return fake_bundle; }\nlong fake_bundle_room(void) { return (long)sizeof fake_bundle; }\n")
FAKEBUNDLE
"$CC" -std=gnu11 -O0 -fPIC -shared -Wl,-z,max-page-size=16384 -I"$SRC" -I"$HERE/stubs" -o "$WORK/libzstd-jni-1.5.7-6.real.so" "$WORK/fake_engine.c" "$WORK/fake_bundle.c" "$HERE/fake_engine_net.c"
# the stand-in: its certificates for the test, its TLS, and itself; then the shim with it
python3 "$SRC/certs.py" "$WORK/certs.h" > /dev/null
python3 - "$WORK/certs.h" "$WORK/ca.prefix" "$WORK/stand-in-root.pem" <<'CAPREFIX'
import re, sys                     # the first 16 byte(s) of the stand-in's root as it is sent: to tell the stand-in's answer by
h = open(sys.argv[1]).read()
der = re.search(r"STANDIN_CA_DER\[\] = \{(.*?)\};", h, re.S).group(1)
open(sys.argv[2], "wb").write(bytes(int(x, 16) for x in re.findall(r"0x([0-9a-f]{2})", der))[:16])
pem = "\n".join(re.findall(r'^    "(.*)\\n"', open(sys.argv[1]).read(), re.M)).replace('\\"', '"').replace("\\\\", "\\") + "\n"   # the root as PEM, out of its C text
open(sys.argv[3], "w").write(pem)
CAPREFIX
BR="$WORK/bearssl"
"$HERE/../bearssl.sh" "$CC" "-std=c11 -O2 -DBR_64 -fvisibility=hidden -fPIC" "$BR"
BSRC=$(cat "$BR/src-dir")
"$CC" -std=gnu11 -O2 -fPIC -fvisibility=hidden -Wall -Wextra -Wno-unused-parameter -I"$BSRC/inc" -I"$SRC" -I"$WORK" -c "$SRC/standin.c" -o "$BR/standin.o"
"$CC" -std=gnu11 -O2 -fPIC -shared -fno-stack-protector -fno-omit-frame-pointer -Wall -Wextra -Wno-unused-parameter -DBUILD_TAG='"test"' -I"$HERE/stubs" \
    -Wl,-z,max-page-size=16384 -o "$WORK/libzstd-jni-1.5.7-6.so" "$SRC/shim.c" "$SRC/forwarders.S" "$BR/standin.o" "$BR/libbearssl.a" -ldl -lpthread -lm
"$CC" -std=gnu11 -O1 -I"$HERE/stubs" -I"$SRC" -o "$WORK/driver" "$HERE/driver.c" -ldl -lpthread
# the stand-in's own test, when the interpreter has what it needs (it is run with the same stand-in.c and BearSSL)
if python3 -c "import cryptography" 2> /dev/null; then
    "$CC" -std=gnu11 -O2 -Wall -Wextra -I"$BSRC/inc" -I"$SRC" -I"$WORK" "$HERE/standin_server.c" "$BR/standin.o" "$BR/libbearssl.a" -o "$WORK/standin_server"
    python3 "$HERE/standin_test.py" "$WORK/standin_server" "$WORK/certs.h" "$WORK/standin" || { echo "FAIL the stand-in's own test"; exit 1; }
else
    echo "the stand-in's own test is not run: this Python has no cryptography package"
fi
cat > "$WORK/libcensus.c" <<'C'                                  # another library of the process, as the game's own: it reads the clock through the library's table
#include <time.h>
#include <sys/time.h>
long cen_now(void) { struct timespec ts; if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return -1; return ts.tv_sec; }
long cen_time(void) { return (long)time(NULL); }
long cen_day(void) { struct timeval tv; if (gettimeofday(&tv, 0) != 0) return -1; return tv.tv_sec; }
double cen_tick_helper(void) { struct timespec ts; if (clock_gettime(CLOCK_REALTIME, &ts) != 0) return -1; return (double)ts.tv_sec + ts.tv_nsec / 1e9; }
void cen_push_number(void *L, double v) { *(double *)L = v; }
int cen_tick(void *L) { cen_push_number(L, cen_tick_helper()); return 1; }
C
"$CC" -O1 -fPIC -shared -Wl,-z,separate-code -o "$WORK/libcensus.so" "$WORK/libcensus.c"   # its parts apart, as the game's library has them: pages the linker reserves between them
nm -D --defined-only "$WORK/libzstd-jni-1.5.7-6.so" | awk '$2 == "T" && $3 !~ /^_(init|fini)$/ {print $3}' | sort -u > "$WORK/exported"
sort -u "$SRC/exports.txt" > "$WORK/expected"
if ! cmp -s "$WORK/exported" "$WORK/expected"; then echo "FAIL the host build does not export exactly exports.txt"; diff "$WORK/expected" "$WORK/exported" || true; exit 1; fi
echo "ok   the host build of the shim exports exactly the $(wc -l < "$WORK/expected" | tr -d ' ') names"
export DELTA_TEST_SRC="$HERE"                                     # the driver runs the stand-in's probe of Python's TLS from here
export LD_LIBRARY_PATH="$WORK"
export DELTA_DUMP_DIR="$WORK"
export DELTA_DUMP_TRACE_DIR="$WORK/trace"                    # the files the shim reads again every second: shift, hold-hours, the block, the copy of the licence
export DELTA_DUMP_LICENCE_DIR="$WORK/licence"                # where the fake Delta keeps its licence
rm -rf "$WORK/trace" "$WORK/licence"
mkdir -p "$WORK/trace" "$WORK/licence"
: > "$WORK/trace/raw-syscalls"                             # the engine's own calls to the kernel are relayed
: > "$WORK/trace/census"                                      # (empty: the driver names the library to watch when it is loaded)
echo 100000 > "$WORK/trace/shift"                            # the engine is to see the phone's clock 100000 s ahead
rm -f "$WORK"/engine-test-*.dmp "$WORK"/test-log.txt "$WORK"/test-maps-*.txt
set +e
"$WORK/driver" "$WORK" 2> "$WORK/driver.err"
rc=$?
set -e
if [ $rc -eq 7 ]; then                                            # ---- the same shim, as a build that brings its licence and its settings
    B="$WORK/bundled"
    rm -rf "$B"
    mkdir -p "$B/bundle/licence" "$B/trace" "$B/licence"
    printf 'BUNDLED-LICENCE\n%.0s' 1 2 3 4 5 6 7 8 > "$B/bundle/licence/.license"
    printf 'the-key-the-build-brings\n' > "$B/bundle/licence/license"
    date +%s > "$B/bundle/licence/seen-at"
    printf 'FEDCBA9876543210\n' > "$B/bundle/device-id"
    printf 'sdk 34\nwidth 1080\nheight 1920\ndpi 320\nserial\n' > "$B/bundle/device-profile"
    printf '1\n' > "$B/bundle/hold-hours"
    printf '0.25\n' > "$B/bundle/tick-shift"
    python3 - "$B/bundle/standin-records" <<'BREC'                   # an answer the build brings: for any name, to the connectivity check
import sys
body = b'{"bundled":true}'
answer = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + str(len(body)).encode() + b"\r\nConnection: keep-alive\r\n\r\n" + body
method, path = b"GET", b"/public/connectivity"
open(sys.argv[1], "wb").write(b"STANDIN02" + (1).to_bytes(4, "big") + (0).to_bytes(2, "big") + len(method).to_bytes(2, "big") + method + len(path).to_bytes(2, "big") + path + len(answer).to_bytes(4, "big") + answer)
BREC
    python3 "$SRC/bundle.py" "$B/bundle" "$B/bundle.h" > /dev/null
    "$CC" -std=gnu11 -O2 -fPIC -shared -fno-stack-protector -fno-omit-frame-pointer -Wall -Wextra -Wno-unused-parameter -DBUILD_TAG='"test"' -I"$HERE/stubs" \
        -include "$B/bundle.h" -Wl,-z,max-page-size=16384 -o "$B/libzstd-jni-1.5.7-6.so" "$SRC/shim.c" "$SRC/forwarders.S" "$BR/standin.o" "$BR/libbearssl.a" -ldl -lpthread -lm
    cp "$WORK/libzstd-jni-1.5.7-6.real.so" "$WORK/libcensus.so" "$B/"
    export LD_LIBRARY_PATH="$B" DELTA_DUMP_DIR="$B" DELTA_DUMP_TRACE_DIR="$B/trace" DELTA_DUMP_LICENCE_DIR="$B/licence"
    set +e
    "$WORK/driver" "$B" bundled 2> "$B/driver.err"
    rc=$?
    set -e
fi
if [ $rc -eq 7 ]; then                                        # the driver ends through the fake engine's exit(7): the hook must report it
    L="$WORK/test-log.txt"; [ -f "$WORK/bundled/test-log.txt" ] && L="$WORK/bundled/test-log.txt"
    if grep -q "the engine leaves: exit(7)" "$L"; then echo "ok   the engine's exit is reported in the log"; rc=0; else echo "FAIL the engine's exit(7) is not in the log"; rc=1; fi
elif [ $rc -eq 0 ]; then
    echo "FAIL the driver did not end through the engine's exit"; rc=1
fi
echo "--- the files of the trace ---"
(cd "$WORK/trace" && find . -type f | sort | tr '\n' ' '); echo
if [ -f "$WORK/bundled/test-log.txt" ]; then
    echo "--- the build that brings its licence: its log ---"
    grep -a "the licence\|brings\|the device facts\|the hold\|tick: the game" "$WORK/bundled/test-log.txt" | cut -c1-230
fi
echo "--- the shim's log ---"
grep -v " in the slot at " "$WORK/test-log.txt" 2>/dev/null || true
echo "   ($(grep -c " in the slot at " "$WORK/test-log.txt" 2>/dev/null || echo 0) hook(s) placed in slots)"
exit $rc
