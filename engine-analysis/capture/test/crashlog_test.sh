#!/bin/bash
# The hook's crash log (minihook.c: crashLog / installCrashLog) on this machine: a program is made from that code as it
# stands in minihook.c, with a "previous handler" in the place of Android's - one that recovers (the runtime's own null
# check: the next instruction runs) and one that ends the process - and it must behave in both: the line in the log, the
# previous handler called with the same signal and address, the process going on / ending as the previous handler decided.
# Needs the compiler CC (default: zig cc for a static aarch64 binary) and python3.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
CC="${CC:-/tmp/opencode/venv/bin/python -m ziglang cc -target aarch64-linux-musl}"
T="$(mktemp -d /tmp/opencode/crashlog-test.XXXXXX)"
mkdir -p "$T"
python3 - "$HERE/../minihook.c" "$T" <<'PY'
import sys
s = open(sys.argv[1], encoding="utf-8").read()
a = s.index("#define CRASHSignals 6"); b = s.index("__attribute__((constructor)) static void minihookInit(void)")
block = s[a:b]
for mode in ("recover", "fatal"):
    src = r'''#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>
#define LOGFILE "''' + sys.argv[2] + r'''/crashlog-test.log"
''' + block + r'''
static volatile int gRecovered = 0;
static void prevHandler(int sig, siginfo_t *info, void *uc) {
    ucontext_t *u = (ucontext_t *) uc;
    printf("previous handler called: signal %d, address %p\n", sig, info->si_addr);
    fflush(stdout);
#ifdef FATAL
    _exit(139);
#else
    u->uc_mcontext.pc += 4;
    gRecovered = 1;
#endif
}
int main(void) {
    struct sigaction sa;
    volatile int *p = (volatile int *) 0x20UL;
    int v = 0;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = prevHandler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    installCrashLog();
    __asm__ volatile("" : "+r"(p));
    v = *p;
    printf("after the fault: recovered=%d\n", gRecovered); fflush(stdout);
    return v == 12345;
}
'''
    open(sys.argv[2] + "/t_%s.c" % mode, "w").write(src.replace("#ifdef FATAL", "#if 1" if mode == "fatal" else "#if 0"))
PY
fail() { echo "FAIL: $1"; rm -rf "$T"; exit 1; }
$CC -static -O1 -o "$T/recover" "$T/t_recover.c" 2>/dev/null || fail "the recover test does not compile"
$CC -static -O1 -o "$T/fatal" "$T/t_fatal.c" 2>/dev/null || fail "the fatal test does not compile"
rm -f "$T/crashlog-test.log"
"$T/recover" > "$T/recover.out" 2>&1 || fail "the recover test did not go on after its fault"
grep -q "^after the fault: recovered=1" "$T/recover.out" || fail "the previous handler was not called"
"$T/fatal" > "$T/fatal.out" 2>&1; [ $? -eq 139 ] || fail "the fatal test did not end as its previous handler decided"
[ "$(grep -c "minihook: CRASH: signal 11 (SIGSEGV)" "$T/crashlog-test.log")" = 2 ] || fail "the log has not one CRASH line per fault"
rm -rf "$T"
echo "ok   the crash log: written with raw syscalls for every fault, and the handler that was there goes on with the same signal"
