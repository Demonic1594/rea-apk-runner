/* minihook - stands in for the instrumentation library (librs_utils_jni.so) in an APK, with no script
   engine at all. It does exactly one thing: the packed engine opens its own APK (path from dladdr, two
   levels up) with a raw openat system call; this library sends that one open to the copy of the original
   APK instead, so that the engine's start-up call reads genuine bytes. Nothing else is touched: no
   thread that outlives the first second, no socket, no script, no trace of any tool.

   The engine's openat wrapper (in 1.9.1 at engine+0x1356068; elsewhere in other builds):
       mov x1, x0 ; mov x0, #-100 ; mov w8, #56 ; mov w2, #0x80000
       mov x3, xzr ; svc #0 ; cmn x0, #4 ; b.eq back-to-mov-x0 ; cmp x0, #0 ; ... ; ret
   It is found by these eight words (the engine is rebuilt for every release), not by a fixed address.
   The four words from mov x3,xzr to the retry branch (16 bytes) are replaced by
       ldr x16, +8 ; br x16 ; <the 64-bit address of the stub>
   and the stub (minihook_stub, in this library) compares the path in x1 with the engine's own APK path,
   sends x1 to the copy when they match, and then runs the replaced four instructions itself:
   the system call, the EINTR retry, and the return to the instruction after the retry branch.       */
#define _GNU_SOURCE 1
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <pthread.h>
#include <time.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>
#include <signal.h>
#include <ucontext.h>
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

#define ENGINE "libzstd-jni-1.5.7-6.so"
#define HOOK_OFF 0x1356078            /* where the wrapper was in 1.9.1: tried first */
#define INSN1 0xaa1f03e3u             /* mov x3, xzr */
#define INSN2 0xd4000001u             /* svc #0 */
#define INSN3 0xb100101fu             /* cmn x0, #4 */
#define INSN4 0x54ffff40u             /* b.eq back to "mov x0, #-100" (the retry) */
/* the wrapper as a whole: recognised by its eight words, so that it is found wherever the engine build
   of the day has put it (the engine is rebuilt for every release):
       mov x1, x0 ; mov x0, #-100 ; mov w8, #56 ; mov w2, #0x80000 ; mov x3, xzr ; svc #0 ; cmn x0, #4 ; b.eq retry */
#define WRAPPER_WORDS 8
#define SCAN_LIMIT 0x3000000          /* the engine's first code segment lies in the first 48 MiB */
static const uint32_t WRAPPER[WRAPPER_WORDS] = {
    0xaa0003e1u, 0x92800c60u, 0x52800708u, 0x52a00102u, INSN1, INSN2, INSN3, INSN4,
};
#define LOGFILE "/storage/emulated/0/KawaiiDebug/minihook.log"
#define DEFAULT_REDIRECT "/storage/emulated/0/KawaiiDebug/base-original.apk"
#define STAGED_FILE "/storage/emulated/0/KawaiiDebug/orig-apk-path.txt"

/* what the stub needs: the engine's own APK path, the copy's path, where to return to */
__attribute__((visibility("hidden"))) uint64_t g_stub_expected, g_stub_redirect, g_stub_back;

/* The stub, in the library's own code (reached through a 64-bit address, so any distance). It is entered
   with x0 = -100 (AT_FDCWD), x1 = the path, x2 = the flags, x8 = 56 (openat), x3 = anything. It touches
   only x16, x17, x3 (cleared by the replaced instruction anyway) and x4.                                     */
__asm__(
    ".text\n"
    ".balign 8\n"
    ".globl minihook_stub\n"
    ".hidden minihook_stub\n"
    ".type minihook_stub, %function\n"
    "minihook_stub:\n"
    "    stp x16, x17, [sp, #-16]!\n"
    "    ldr x16, g_stub_expected\n"
    "    mov x17, x1\n"
    "1:  ldrb w3, [x16], #1\n"
    "    ldrb w4, [x17], #1\n"
    "    cmp w3, w4\n"
    "    b.ne 2f\n"
    "    cbnz w3, 1b\n"
    "    ldr x1, g_stub_redirect\n"
    "2:  mov x3, xzr\n"
    "    ldp x16, x17, [sp], #16\n"
    "3:  svc #0\n"
    "    cmn x0, #4\n"
    "    b.ne 4f\n"
    "    mov x0, #-100\n"                  /* the engine's retry on EINTR: the first argument again */
    "    b 3b\n"
    "4:  ldr x16, g_stub_back\n"
    "    br x16\n"
    ".size minihook_stub, .-minihook_stub\n"
);
extern const uint32_t minihook_stub[];

static char gExpected[1024];
static char gRedirect[1024];
static int gCapOn = 0;                                   /* the capture (capture.c, at the end of this file) is switched on */
static int gCapExecOnly;                               /* KawaiiDebug/capture-exec instead of KawaiiDebug/capture: only the two natives of a script execution (capture.c) */
static uintptr_t gCapHookAddr = 0;                      /* where this library patched the engine's openat wrapper */
static void captureStart(void);

static void logf(const char *fmt, ...) {
    FILE *f = fopen(LOGFILE, "a");
    va_list ap;
    if (!f) return;
    {
        struct timespec ts;
        struct tm tm;
        clock_gettime(CLOCK_REALTIME, &ts);
        gmtime_r(&ts.tv_sec, &tm);
        fprintf(f, "minihook: [%02d:%02d:%02d.%03d UTC] ", tm.tm_hour, tm.tm_min, tm.tm_sec, (int) (ts.tv_nsec / 1000000));
    }
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fputc('\n', f);
    fclose(f);
}

static void writeFile(const char *path, const char *text) {
    FILE *f = fopen(path, "w");
    if (!f) return;
    fputs(text, f);
    fputc('\n', f);
    fclose(f);
}

/* the engine's own library path from /proc/self/maps (the first mapping of it) and its load address */
static uintptr_t engineBase(void) {
    FILE *f = fopen("/proc/self/maps", "r");
    char line[2048];
    uintptr_t best = 0;
    gExpected[0] = 0;
    if (!f) return 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long start, end, offset;
        char perms[8], path[1200];
        path[0] = 0;
        /* start-end perms offset major:minor inode path */
        if (sscanf(line, "%lx-%lx %7s %lx %*x:%*x %*x %1199s", &start, &end, perms, &offset, path) < 4) continue;
        if (!strstr(path, "/" ENGINE)) continue;
        if (offset != 0) continue;
        if (best == 0 || start < best) {
            best = start;
            strncpy(gExpected, path, sizeof gExpected - 1);
            gExpected[sizeof gExpected - 1] = 0;
        }
    }
    fclose(f);
    return best;
}

static void signalReady(const char *why) {
    char text[128];
    snprintf(text, sizeof text, "ok minihook %s pid %d %ld", why, (int) getpid(), (long) time(NULL));
    writeFile("/storage/emulated/0/KawaiiDebug/ready", text);
    if (gCapOn && strcmp(why, "patched") == 0) captureStart();
}

/* the engine's openat wrapper: at the place it had in 1.9.1 (only if that address is mapped), or by
   scanning the engine's executable mappings for its eight words. 0 when it is not there - yet */
static uintptr_t findWrapper(uintptr_t base, int scan, int *matches) {
    FILE *f = fopen("/proc/self/maps", "r");
    char line[2048];
    uintptr_t found = 0, want = base + HOOK_OFF;
    int covered = 0;
    *matches = 0;
    if (!f) return 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long start, end;
        char perms[8], path[1200];
        path[0] = 0;
        if (sscanf(line, "%lx-%lx %7s %*x %*x:%*x %*x %1199s", &start, &end, perms, path) < 3) continue;
        if (perms[0] != 'r' || perms[2] != 'x') continue;
        if (want >= start && want + 4 * WRAPPER_WORDS <= end) covered = 1;
        if (!scan || start < base + 0x1000 || start >= base + SCAN_LIMIT) continue;
        {
            const uint32_t *p = (const uint32_t *) start, *e = (const uint32_t *) (end - 4 * WRAPPER_WORDS);
            for (; p <= e; p++) {
                int k;
                if (p[0] != WRAPPER[0]) continue;
                for (k = 1; k < WRAPPER_WORDS && p[k] == WRAPPER[k]; k++) {}
                if (k == WRAPPER_WORDS) {
                    if (!found) found = (uintptr_t) (p + 4);
                    (*matches)++;
                }
            }
        }
    }
    fclose(f);
    if (covered) {
        const uint32_t *site = (const uint32_t *) want;
        int k;
        for (k = 0; k < WRAPPER_WORDS && site[k - 4] == WRAPPER[k]; k++) {}
        if (k == WRAPPER_WORDS) return want;
    }
    return found;
}

/* one attempt: is the engine mapped, is its openat wrapper there, then the stub page and the branch */
static int tryPatch(int quiet, int scan) {
    uintptr_t base, page, hook;
    uint32_t *site;
    long pageSize = sysconf(_SC_PAGESIZE);
    char *slash;
    int n = 0;

    base = engineBase();
    if (!base) return 0;
    /* the engine's own APK: its library path without /lib/arm64/<file>, plus base.apk */
    slash = strrchr(gExpected, '/');
    if (slash) *slash = 0;                       /* .../lib/arm64 */
    slash = strrchr(gExpected, '/');
    if (slash) *slash = 0;                       /* .../lib */
    slash = strrchr(gExpected, '/');
    if (slash) *slash = 0;                       /* the application's directory */
    strncat(gExpected, "/base.apk", sizeof gExpected - strlen(gExpected) - 1);

    hook = findWrapper(base, scan, &n);
    site = (uint32_t *) hook;
    if (!hook) {
        /* mapped but not yet the engine's code (its code is generated at load): keep watching */
        if (!quiet) logf("init: the engine is mapped at 0x%lx but its openat wrapper is not there for now - watching for it", (unsigned long) base);
        return 0;
    }
    if (n > 1 && !quiet) logf("init: the openat wrapper's words were found %d time(s); taking the first at engine+0x%lx", n, (unsigned long) (hook - base));
    g_stub_expected = (uint64_t) (uintptr_t) gExpected;
    g_stub_redirect = (uint64_t) (uintptr_t) gRedirect;
    g_stub_back = (uint64_t) (hook + 16);
    page = hook & ~((uintptr_t) pageSize - 1);
    if (mprotect((void *) page, (size_t) pageSize, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
        logf("init: the engine's code page could not be made writable - nothing is redirected");
        return -1;
    }
    site[0] = 0x58000050u;                        /* ldr x16, +8: the 64-bit literal below */
    site[1] = 0xd61f0200u;                        /* br x16 */
    site[2] = (uint32_t) (uintptr_t) minihook_stub;
    site[3] = (uint32_t) ((uint64_t) (uintptr_t) minihook_stub >> 32);
    __builtin___clear_cache((char *) site, (char *) (site + 4));
    mprotect((void *) page, (size_t) pageSize, PROT_READ | PROT_EXEC);
    writeFile("/storage/emulated/0/KawaiiDebug/minihook.state", "patched");
    gCapHookAddr = hook;
    logf("init: pid %d, the engine at 0x%lx is patched (openat wrapper at engine+0x%lx, stub at %p); the open of \"%s\" goes to \"%s\"",
         (int) getpid(), (unsigned long) base, (unsigned long) (hook - base), (const void *) minihook_stub, gExpected, gRedirect);
    return 1;
}

/* the engine's library is loaded by the start-up call itself, right after this library: watch for it
   (the library's pages are in /proc/self/maps before its constructor runs, so the branch is in place
   before the engine's first instruction) */
static void *waitForEngine(void *unused) {
    int i, r;
    uintptr_t base;
    struct timespec ts = {0, 300000};            /* 300 us */
    for (i = 0; i < 100000; i++) {               /* up to ~60 s */
        r = tryPatch(1, i % 32 == 0);              /* the whole scan only now and then: the quick look every time */
        if (r > 0) { signalReady("patched"); return NULL; }
        if (r < 0) { logf("watch: giving up (pid %d)", (int) getpid()); return NULL; }
        if (i == 3000) {
            base = engineBase();
            if (base) logf("watch: pid %d, the engine is mapped at 0x%lx but its openat wrapper is not there yet - still watching", (int) getpid(), (unsigned long) base);
            else logf("watch: pid %d, the engine's library is still not mapped (%d looks) - still watching", (int) getpid(), i);
        }
        nanosleep(&ts, NULL);
    }
    logf("watch: the engine's library was never mapped here (pid %d)", (int) getpid());
    return NULL;
}

/* =====================================================================================================================
   Code patches of the engine, for the vendor build at hand (1.9.4). Only with the file KawaiiDebug/patch-engine,
   and each one only where its expected words are found (the protected segment is encrypted until the engine starts,
   so this is tried again and again). Found with the emulator: engine-analysis/REPORT-vm-of-the-engine.md, section 9.
   1. The expiry of the authorisation capability in nativeAuthorizationValid is one of them (the thirteenth): a
      one-word patch there (`ldr x10, [x9, x8]` -> `mov x10, xzr`) made every conditional jump of that kind take its
      first entry, and the engine's bootstrap refused to start.
   2. The stubs (STUB_PATCHES below): 29 sites, 36 branches: at the instruction where the machine copies the stream
      address a conditional jump chose, this branch's refused address is replaced by its accepted one: the server's
      permit in nativeQueue (lines 1 to 6): 20 sites, 46 checks; the signature of the lease in nativeAuthorize: 13
      sites, 13 checks; the expiry of the authorisation capability in nativeAuthorizationValid: 1 site, 1 check. So
      the licence passes whatever the vendor's server says, and with no server at all. (Found with the emulator, one
      check at a time: engine-analysis/pipeline.py, and section 9 of engine-analysis/REPORT-vm-of-the-engine.md; the
      same words are written there for the emulator.)
      Not in the table: the other tests of the age of the authorisation (six were found and tried, in the two natives
      of a script). Each is a loop (the test, a block that runs once and jumps back to the test), and a stub there
      also turns the legitimate second passage: the block runs twice in a genuine run (measured:
      nativeBeginExecution's stream leaves the truth at fetch 43,425). The application keeps the lease fresh
      instead (NoKey: a new lease before a script when the last one is 40 s old); engine-analysis/pipeline.py
      finds such a jump and says so.                                                                      */
#define PATCH_FLAG "/storage/emulated/0/KawaiiDebug/patch-engine"
struct StubPatch { unsigned long site, cave; uint32_t reg, refuse[3], accept[3], npairs, words[2]; const char *what; uint32_t reg2; };
/* site: the instruction of the machine where the stream address a conditional jump chose is copied (reg: the
   register it is in there); refuse: this branch's refused address, accept: its accepted one; words: the two the
   branch and its save displace (the second may read the flags: they are kept). cave: 64 zeroed bytes in the
   protected segment, per stub. engine-analysis/patchkit-stubgen.py has the same for the emulator.
   reg2: 0xff when the register at the site holds the chosen position as an offset; 0xfe when it holds it as an
   address, the engine's base plus the position (the stub carries the base with it); below 31 in the copies of
   the jump where the chosen address stays absolute in the register that is the
   pointer of the stream, and the register the site compares only holds its offset (the key the fields are
   decoded with). There the pointer is made anew too (base + the accepted offset), in a stub that takes x17
   as a second scratch register (the site saves both); its two displaced words must not be PC-relative,
   since they run in the cave. Such a site serves every jump of its shape, so it carries one comparison per
   branch (npairs, refuse[]/accept[]).
   0xfd: the middle kind (1.9.4). The site is the instruction that chooses the position itself and the one
   after it, because a call follows them at once; the first displaced word runs before the comparison (it is
   the load that reads the refused position), the flags it leaves are kept, the second word runs after the
   replacement. Offset kind only.
   0xfc: the same with one displaced word, when the instruction after the choosing one is a branch: the site
   holds the branch to the stub alone (words[1] is only what must be there), and the stub goes back to it. */
static const struct StubPatch STUB_PATCHES[] = {
    {0x2463310, 0x2459100, 8, {0x2ae7f81}, {0x2ae8030}, 1, {0x9adb2285, 0xaa03f10d}, "line 5 of the permit (nativeQueue): test 1 of the chain permit-queue-5", 0xffu},
    {0x24ecb6c, 0x2459140, 14, {0x29e1c5b}, {0x29e1b94}, 1, {0xaa0b03e2, 0xaa2902f6}, "the signature of the lease (nativeAuthorize): test 1 of the chain sig-authorize", 0xffu},
    {0x25dc7c0, 0x2459180, 14, {0x2bc7e8b, 0x2de8e28}, {0x2bc7dc6, 0x2de8d5d}, 2, {0x1adc23ad, 0x4b0d03ed}, "line 6 of the permit (nativeQueue): test 6 of the chain permit-queue-6; the signature of the lease (nativeAuthorize): test 2 of the chain sig-authorize", 0xffu},
    {0x2ecb494, 0x24591e0, 9, {0x30f903c}, {0x24a0c88}, 1, {0x1ac52c42, 0x11302445}, "the signature of the lease (nativeAuthorize): test 3 of the chain sig-authorize", 0xffu},
    {0x2efd6a0, 0x2459220, 11, {0x3003eff}, {0x3003fc2}, 1, {0xab0d01ff, 0xaa4e8560}, "line 2 of the permit (nativeQueue): test 8 of the chain permit-queue-2; line 4 of the permit (nativeQueue): test 1 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 5 of the chain permit-queue-6", 0xffu},
    {0x2f66e20, 0x2459260, 3, {0x289324c}, {0x2893325}, 1, {0x1ada254f, 0xf9000483}, "the signature of the lease (nativeAuthorize): test 1 of the chain sig-authorize", 0xffu},
    {0x2fd282c, 0x24592a0, 6, {0x2d3349f}, {0x2d33554}, 1, {0xaa3a035a, 0x2a2803ec}, "line 6 of the permit (nativeQueue): test 1 of the chain permit-queue-6", 0xffu},
    {0x2fe6734, 0x24592e0, 14, {0x28fb2c3}, {0x28fb388}, 1, {0xb116f17b, 0xcb0b03ef}, "line 2 of the permit (nativeQueue): test 7 of the chain permit-queue-2; line 4 of the permit (nativeQueue): test 8 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 4 of the chain permit-queue-6", 0xffu},
    {0x30de2bc, 0x2459320, 9, {0x297c06f}, {0x297bfac}, 1, {0xab16007f, 0xaa16012b}, "the signature of the lease (nativeAuthorize): test 2 of the chain sig-authorize", 0xffu},
    {0x3112664, 0x2459360, 19, {0x2a1d573}, {0x2a1d642}, 1, {0xd3407dc5, 0x8b08010e}, "line 2 of the permit (nativeQueue): test 6 of the chain permit-queue-2; line 4 of the permit (nativeQueue): test 7 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 3 of the chain permit-queue-6", 0xffu},
    {0x3186f84, 0x24593a0, 8, {0x290372d}, {0x2af5dd9}, 1, {0x1adb253d, 0x4a060122}, "line 4 of the permit (nativeQueue): test 2 of the chain permit-queue-4", 0xffu},
    {0x3197224, 0x24593e0, 11, {0x2e2ed42}, {0x2e2ee21}, 1, {0xf8756b0b, 0xb7c8009e}, "line 2 of the permit (nativeQueue): test 4 of the chain permit-queue-2; line 4 of the permit (nativeQueue): test 5 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 1 of the chain permit-queue-6", 0xfcu},
    {0x31a4cc8, 0x2459420, 7, {0x3520642}, {0x3520585}, 1, {0x1ade2ee3, 0x1ad82bce}, "line 2 of the permit (nativeQueue): test 1 of the chain permit-queue-2", 0xffu},
    {0x31d4680, 0x2459460, 10, {0x28df232, 0x2754337}, {0x28df30f, 0x2754404}, 2, {0x93407e6c, 0xeb0b027f}, "line 2 of the permit (nativeQueue): test 2 of the chain permit-queue-2; line 3 of the permit (nativeQueue): test 1 of the chain permit-queue-3; line 4 of the permit (nativeQueue): test 2 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 2 of the chain permit-queue-6", 0xffu},
    {0x31ddf2c, 0x24594c0, 27, {0x27a81f6, 0x2868db5}, {0x28ab158, 0x2868ced}, 2, {0xf900005b, 0xeb0500b9}, "line 1 of the permit (nativeQueue): test 1 of the chain permit-queue-1; the age of the authorisation (nativeAuthorizationValid): test 1 of the chain time-valid", 0xffu},
    {0x32282b4, 0x2459520, 19, {0x2de26f8, 0x2baf204, 0x2ad9f02}, {0x2de2630, 0x2baf13e, 0x2ad9e3f}, 3, {0x2a0a00dd, 0xf9000453}, "line 2 of the permit (nativeQueue): test 3 of the chain permit-queue-2; line 4 of the permit (nativeQueue): test 4 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 2 of the chain permit-queue-6; the signature of the lease (nativeAuthorize): test 3 of the chain sig-authorize", 0xffu},
    {0x3288c18, 0x24595a0, 23, {0x32718ed}, {0x32719a8}, 1, {0xf800e1b7, 0x93407f7a}, "line 1 of the permit (nativeQueue): test 2 of the chain permit-queue-1; line 2 of the permit (nativeQueue): test 3 of the chain permit-queue-2; line 3 of the permit (nativeQueue): test 2 of the chain permit-queue-3; line 4 of the permit (nativeQueue): test 3 of the chain permit-queue-4; line 5 of the permit (nativeQueue): test 2 of the chain permit-queue-5; line 6 of the permit (nativeQueue): test 3 of the chain permit-queue-6", 0xffu},
    {0x328b770, 0x24595e0, 28, {0x3321fe8}, {0x3321f1a}, 1, {0x1a87d33a, 0xdac00c7e}, "line 1 of the permit (nativeQueue): test 3 of the chain permit-queue-1; line 3 of the permit (nativeQueue): test 3 of the chain permit-queue-3; line 5 of the permit (nativeQueue): test 3 of the chain permit-queue-5", 0xffu},
    {0x3291cfc, 0x2459620, 4, {0x292a850, 0x2a2a832}, {0x292a77f, 0x2a2a771}, 2, {0x93407d56, 0xca1a00a3}, "line 2 of the permit (nativeQueue): test 2 of the chain permit-queue-2; line 4 of the permit (nativeQueue): test 3 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 3 of the chain permit-queue-6; the signature of the lease (nativeAuthorize): test 3 of the chain sig-authorize", 0xffu},
    {0x3292294, 0x2459680, 3, {0x2cb2ea6}, {0x27a0612}, 1, {0x4a0e02ae, 0x4b1602c8}, "line 2 of the permit (nativeQueue): test 1 of the chain permit-queue-2; line 4 of the permit (nativeQueue): test 1 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 1 of the chain permit-queue-6", 0xfeu},
    {0x332c9ac, 0x24596c0, 2, {0x290a520}, {0x290a43f}, 1, {0x1a88a067, 0x9ad92b4b}, "the signature of the lease (nativeAuthorize): test 4 of the chain sig-authorize", 0xffu},
    {0x339c5d8, 0x2459700, 7, {0x36ba670}, {0x36ba5a9}, 1, {0x8a38017d, 0x2a3503ef}, "line 2 of the permit (nativeQueue): test 5 of the chain permit-queue-2; line 4 of the permit (nativeQueue): test 6 of the chain permit-queue-4; line 6 of the permit (nativeQueue): test 2 of the chain permit-queue-6", 0xffu},
    {0x34224f0, 0x2459740, 7, {0x277b366}, {0x277b2a3}, 1, {0x0a2b0316, 0x71228817}, "the signature of the lease (nativeAuthorize): test 2 of the chain sig-authorize", 0xffu},
    {0x34697c4, 0x2459780, 12, {0x2de7ad1}, {0x2de7a20}, 1, {0xd12241c9, 0xaa15ed87}, "the signature of the lease (nativeAuthorize): test 4 of the chain sig-authorize", 0xfeu},
    {0x3487cc8, 0x24597c0, 29, {0x301209c}, {0x3011fc5}, 1, {0x51009ddb, 0x8a21002a}, "the signature of the lease (nativeAuthorize): test 1 of the chain sig-authorize", 0xffu},
    {0x34e5c14, 0x2459800, 14, {0x29d7b4a, 0x2ae585c}, {0x29d7a87, 0x2ae5795}, 2, {0xf86d6a6e, 0xf827698e}, "line 6 of the permit (nativeQueue): test 5 of the chain permit-queue-6; the signature of the lease (nativeAuthorize): test 1 of the chain sig-authorize", 0xfdu},
    {0x360b49c, 0x2459860, 23, {0x2e87d19}, {0x290c2ff}, 1, {0xda9fc3e2, 0xdac00e95}, "line 6 of the permit (nativeQueue): test 4 of the chain permit-queue-6", 0xffu},
    {0x362e308, 0x24598a0, 27, {0x32890b4}, {0x3288fdc}, 1, {0x6a220289, 0xaa1903f6}, "line 4 of the permit (nativeQueue): test 1 of the chain permit-queue-4", 0xffu},
    {0x375f790, 0x24598e0, 29, {0x2c69416}, {0x2c6934c}, 1, {0xf863683d, 0x5400008c}, "the signature of the lease (nativeAuthorize): test 4 of the chain sig-authorize", 0xfdu},
};
static unsigned gStubDone = 0;
static int gPatchLeft = (int) (sizeof STUB_PATCHES / sizeof STUB_PATCHES[0]);

static int unprotect(uintptr_t page, long pagesz) {
    return mprotect((void *) page, (size_t) pagesz, PROT_READ | PROT_WRITE | PROT_EXEC);
}

/* 0: the engine's words are not there yet (encrypted), -1: not this engine, 1: done */
static int patchStub(unsigned long base, const struct StubPatch *sp) {
    long pagesz = sysconf(_SC_PAGESIZE);
    uint32_t stub[64], place[2], gone = 0x14000000u | ((sp->cave - sp->site) >> 2 & 0x3ffffffu);   /* gone: the one word of a site of the one-word middle kind: the branch to the stub */
    volatile uint32_t *s = (volatile uint32_t *) (base + sp->site), *c = (volatile uint32_t *) (base + sp->cave);
    uintptr_t ps = (uintptr_t) s & ~((uintptr_t) pagesz - 1), pc = (uintptr_t) c & ~((uintptr_t) pagesz - 1), pc2 = pc + (uintptr_t) pagesz;
    int i, k, n = (int) sp->npairs, two = sp->reg2 < 31 && sp->reg2 != 0xfeu && sp->reg2 != 0xfdu && sp->reg2 != 0xfcu, absolute = sp->reg2 == 0xfeu,
        middle = sp->reg2 == 0xfdu, mone = sp->reg2 == 0xfcu, nw = 14, nplace = 2, lk, lcommon, lskip, top;
    if (pagesz <= 0) return -1;
    for (i = 0; i < 2; i++) if (s[i] != sp->words[i]) {
        if (s[0] == 0xf81f0ff0u || s[0] == 0xa9be47f0u || (mone && s[0] == gone)) return 1;   /* already there (another thread of ours, or a second call) */
        return 0;
    }
    /* the site saves x16 (and x17) below the stack pointer and branches to the cave; the stub keeps the flags
       (under the stack pointer, next to them), replaces the refused address by the accepted one, and runs the two
       displaced words */
    stub[0] = 0xd53b4210u;                                            /* mrs x16, nzcv */
    stub[2] = 0xd2800000u | ((sp->refuse[0] & 0xffffu) << 5) | 16u;   /* movz x16, #lo */
    stub[3] = 0xf2a00000u | ((sp->refuse[0] >> 16) << 5) | 16u;      /* movk x16, #hi, lsl #16 */
    stub[4] = 0xeb00001fu | (16u << 16) | (sp->reg << 5);            /* cmp x<reg>, x16 */
    place[1] = 0x14000000u | ((((long) sp->cave) - ((long) sp->site + 4)) >> 2 & 0x3ffffffu);            /* b to the stub */
    if (absolute && n == 1) {
        /* The register holds the chosen position as an address (the engine's base + the position): the stub carries
           the base with it, three words per position (48 bits). */
        unsigned long long fr = base + sp->refuse[0], ac = base + sp->accept[0];
        stub[1] = 0xf90007f0u;                                        /* str x16, [sp, #8] */
        stub[2] = 0xd2800000u | ((fr & 0xffffu) << 5) | 16u;          /* movz x16, #lo */
        stub[3] = 0xf2a00000u | (((fr >> 16) & 0xffffu) << 5) | 16u; /* movk x16, #mid, lsl #16 */
        stub[4] = 0xf2c00000u | (((fr >> 32) & 0xffffu) << 5) | 16u; /* movk x16, #hi, lsl #32 */
        stub[5] = 0xeb00001fu | (16u << 16) | (sp->reg << 5);        /* cmp x<reg>, x16 */
        stub[6] = 0x54000081u;                                        /* b.ne over the three words below */
        stub[7] = 0xd2800000u | ((ac & 0xffffu) << 5) | sp->reg;
        stub[8] = 0xf2a00000u | (((ac >> 16) & 0xffffu) << 5) | sp->reg;
        stub[9] = 0xf2c00000u | (((ac >> 32) & 0xffffu) << 5) | sp->reg;
        stub[10] = 0xf94007f0u;                                       /* ldr x16, [sp, #8] */
        stub[11] = 0xd51b4210u;                                       /* msr nzcv, x16 */
        stub[12] = sp->words[0];                                      /* the two displaced words */
        stub[13] = sp->words[1];
        stub[14] = 0xf84107f0u;                                       /* ldr x16, [sp], #16 */
        stub[15] = 0x14000000u | ((((long) sp->site + 8) - ((long) sp->cave + 15 * 4)) >> 2 & 0x3ffffffu);   /* b back */
        nw = 16;
        place[0] = 0xf81f0ff0u;                                       /* str x16, [sp, #-16]! */
    } else if (middle && n == 1) {
        /* The middle kind (1.9.4, the second gate of the lease's signature): the site is the instruction that chooses
           the position itself and the one after it, because a call follows them at once. In the stub the first
           displaced word runs first (it is the load that reads the refused position), the flags it leaves are kept in
           a frame of their own, then compared and replaced, then the flags back, the second word, x16 back. */
        stub[0] = sp->words[0];                                    /* d0 */
        stub[1] = 0xd53b4210u;                                     /* mrs x16, nzcv */
        stub[2] = 0xf81f0ff0u;                                     /* str x16, [sp, #-16]! */
        stub[3] = 0xd2800000u | ((sp->refuse[0] & 0xffffu) << 5) | 16u;   /* movz x16, #lo */
        stub[4] = 0xf2a00000u | ((sp->refuse[0] >> 16) << 5) | 16u;       /* movk x16, #hi, lsl #16 */
        stub[5] = 0xeb00001fu | (16u << 16) | (sp->reg << 5);         /* cmp x<reg>, x16 */
        stub[6] = 0x54000061u;                                     /* b.ne over the two words below */
        stub[7] = 0xd2800000u | ((sp->accept[0] & 0xffffu) << 5) | sp->reg;   /* movz x<reg>, #lo */
        stub[8] = 0xf2a00000u | ((sp->accept[0] >> 16) << 5) | sp->reg;      /* movk x<reg>, #hi, lsl #16 */
        stub[9] = 0xf84107f0u;                                     /* ldr x16, [sp], #16: the flags */
        stub[10] = 0xd51b4210u;                                    /* msr nzcv, x16 */
        stub[11] = sp->words[1];                                   /* d1 */
        stub[12] = 0xf84107f0u;                                    /* ldr x16, [sp], #16: x16 back */
        stub[13] = 0x14000000u | ((((long) sp->site + 8) - ((long) sp->cave + 13 * 4)) >> 2 & 0x3ffffffu);   /* b back */
        place[0] = 0xf81f0ff0u;                                    /* str x16, [sp, #-16]! */
        nw = 14;
    } else if (mone && n == 1) {
        /* The middle kind with one displaced word (1.9.4, the fourth test of the permit's second line): the
           instruction after the one that chooses is a branch, which would not mean the same in the cave. The site
           holds the branch to the stub alone; the stub saves x16 itself, runs the choosing word, keeps the flags it
           leaves, compares and replaces, puts the flags and x16 back, and goes to the instruction after the site. */
        stub[0] = 0xf81f0ff0u;                                     /* str x16, [sp, #-16]! */
        stub[1] = sp->words[0];                                    /* d0 */
        stub[2] = 0xd53b4210u;                                     /* mrs x16, nzcv */
        stub[3] = 0xf81f0ff0u;                                     /* str x16, [sp, #-16]! */
        stub[4] = 0xd2800000u | ((sp->refuse[0] & 0xffffu) << 5) | 16u;   /* movz x16, #lo */
        stub[5] = 0xf2a00000u | ((sp->refuse[0] >> 16) << 5) | 16u;       /* movk x16, #hi, lsl #16 */
        stub[6] = 0xeb00001fu | (16u << 16) | (sp->reg << 5);         /* cmp x<reg>, x16 */
        stub[7] = 0x54000061u;                                     /* b.ne over the two words below */
        stub[8] = 0xd2800000u | ((sp->accept[0] & 0xffffu) << 5) | sp->reg;   /* movz x<reg>, #lo */
        stub[9] = 0xf2a00000u | ((sp->accept[0] >> 16) << 5) | sp->reg;      /* movk x<reg>, #hi, lsl #16 */
        stub[10] = 0xf84107f0u;                                    /* ldr x16, [sp], #16: the flags */
        stub[11] = 0xd51b4210u;                                    /* msr nzcv, x16 */
        stub[12] = 0xf84107f0u;                                    /* ldr x16, [sp], #16: x16 back */
        stub[13] = 0x14000000u | ((((long) sp->site + 4) - ((long) sp->cave + 13 * 4)) >> 2 & 0x3ffffffu);   /* b back: to the word after the site */
        place[0] = gone;                                           /* b to the stub */
        nplace = 1;
        nw = 14;
    } else if (!two && n == 1) {
        /* the chosen address is an offset in the register at the site: compared and replaced */
        stub[1] = 0xf90007f0u;                                        /* str x16, [sp, #8] */
        stub[5] = 0x54000061u;                                        /* b.ne over the two words below */
        stub[6] = 0xd2800000u | ((sp->accept[0] & 0xffffu) << 5) | sp->reg;   /* movz x<reg>, #lo */
        stub[7] = 0xf2a00000u | ((sp->accept[0] >> 16) << 5) | sp->reg;      /* movk x<reg>, #hi, lsl #16 */
        stub[8] = 0xf94007f0u;                                        /* ldr x16, [sp, #8] */
        stub[9] = 0xd51b4210u;                                        /* msr nzcv, x16 */
        stub[10] = sp->words[0];                                      /* the two displaced words */
        stub[11] = sp->words[1];
        stub[12] = 0xf84107f0u;                                       /* ldr x16, [sp], #16 */
        stub[13] = 0x14000000u | ((((long) sp->site + 8) - ((long) sp->cave + 13 * 4)) >> 2 & 0x3ffffffu);   /* b back */
        place[0] = 0xf81f0ff0u;                                       /* str x16, [sp, #-16]! */
        nw = 14;
    } else {
        /* Every other stub: one comparison per branch (npairs), each with its own replacement. The second kind with
           one branch is the same layout. cw: the words that put a refused position into x16 (three when it is an
           address); rw: the words of one replacement. */
        int cw = absolute ? 3 : 2, rw = two ? 3 : (absolute ? 4 : 3);
        top = mone ? 4 : (middle ? 3 : 2);                         /* the prologue: with the middle kind d0 first, then its flags in a frame of their own */
        if (mone) {
            stub[0] = 0xf81f0ff0u;                                 /* str x16, [sp, #-16]!: the site is the branch alone */
            stub[1] = sp->words[0];                                /* d0 */
            stub[2] = 0xd53b4210u;                                 /* mrs x16, nzcv */
            stub[3] = 0xf81f0ff0u;                                 /* str x16, [sp, #-16]! */
        } else if (middle) {
            stub[0] = sp->words[0];                                /* d0 */
            stub[1] = 0xd53b4210u;                                 /* mrs x16, nzcv */
            stub[2] = 0xf81f0ff0u;                                 /* str x16, [sp, #-16]! */
        } else {
            stub[1] = two ? 0xf9000bf0u : 0xf90007f0u;              /* str x16, [sp, #16] / [sp, #8] */
        }
        if (n == 1) {
            stub[5] = 0x540000a1u;                                    /* b.ne over the four words below */
            stub[6] = 0xd2800000u | ((sp->accept[0] & 0xffffu) << 5) | sp->reg;   /* movz x<reg>, #lo */
            stub[7] = 0xf2a00000u | ((sp->accept[0] >> 16) << 5) | sp->reg;      /* movk x<reg>, #hi, lsl #16 */
            stub[8] = 0xcb000000u | (16u << 16) | (sp->reg2 << 5) | 17u;  /* sub x17, x<reg2>, x16   (the engine's base) */
            stub[9] = 0x8b000000u | (sp->reg << 16) | (17u << 5) | sp->reg2;   /* add x<reg2>, x17, x<reg> */
            stub[10] = 0xf9400bf0u;                                   /* ldr x16, [sp, #16] */
            stub[11] = 0xd51b4210u;                                   /* msr nzcv, x16 */
            stub[12] = sp->words[0];                                  /* the two displaced words */
            stub[13] = sp->words[1];
            nw = 16;
            lskip = 10;
        } else {
            lk = top + (cw + 2) * n;                                 /* the branch over the replacements */
            lcommon = lk + 1 + rw * n;                               /* the replacements, then the pointer, made anew (the second kind) */
            lskip = lcommon + (two ? 2 : 0);                         /* the flags back, the two words, the registers back */
            for (k = 0; k < n; k++) {
                unsigned long long fr = base + sp->refuse[k], ac = base + sp->accept[k];
                i = top + (cw + 2) * k;
                if (absolute) {
                    stub[i] = 0xd2800000u | ((fr & 0xffffu) << 5) | 16u;          /* movz x16, #lo */
                    stub[i + 1] = 0xf2a00000u | (((fr >> 16) & 0xffffu) << 5) | 16u;
                    stub[i + 2] = 0xf2c00000u | (((fr >> 32) & 0xffffu) << 5) | 16u;
                } else {
                    stub[i] = 0xd2800000u | ((sp->refuse[k] & 0xffffu) << 5) | 16u;
                    stub[i + 1] = 0xf2a00000u | ((sp->refuse[k] >> 16) << 5) | 16u;
                }
                stub[i + cw] = 0xeb00001fu | (16u << 16) | (sp->reg << 5);            /* cmp x<reg>, x16 */
                stub[i + cw + 1] = 0x54000000u | ((unsigned) ((lk + 1 + rw * k) - (i + cw + 1)) << 5); /* b.eq to the replacement */
                i = lk + 1 + rw * k;                                /* (the branch over the replacements sits at lk: the first one starts after it: until 1.9.4 no stub had more than one branch, and it was written over) */
                if (absolute) {
                    stub[i] = 0xd2800000u | ((ac & 0xffffu) << 5) | sp->reg;
                    stub[i + 1] = 0xf2a00000u | (((ac >> 16) & 0xffffu) << 5) | sp->reg;
                    stub[i + 2] = 0xf2c00000u | (((ac >> 32) & 0xffffu) << 5) | sp->reg;
                } else {
                    stub[i] = 0xd2800000u | ((sp->accept[k] & 0xffffu) << 5) | sp->reg;
                    stub[i + 1] = 0xf2a00000u | ((sp->accept[k] >> 16) << 5) | sp->reg;
                }
                stub[i + rw - 1] = 0x14000000u | (unsigned) (lcommon - (i + rw - 1));   /* b on: to the pointer, or past it */
            }
            i = top + (cw + 2) * n;
            stub[i] = 0x14000000u | (unsigned) (lskip - i);        /* b over the replacements */
            if (two) {
                stub[lcommon] = 0xcb000000u | (16u << 16) | (sp->reg2 << 5) | 17u;       /* sub x17, x<reg2>, x16 */
                stub[lcommon + 1] = 0x8b000000u | (sp->reg << 16) | (17u << 5) | sp->reg2;   /* add x<reg2>, x17, x<reg> */
            }
            if (mone) {
                stub[lskip] = 0xf84107f0u;                           /* ldr x16, [sp], #16: the flags d0 left */
                stub[lskip + 1] = 0xd51b4210u;                       /* msr nzcv, x16; then the two words everyone ends with */
                nw = lskip + 4;
            } else if (middle) {
                stub[lskip] = 0xf84107f0u;                           /* ldr x16, [sp], #16: the flags d0 left */
                stub[lskip + 1] = 0xd51b4210u;                       /* msr nzcv, x16 */
                stub[lskip + 2] = sp->words[1];                      /* d1 (d0 ran first) */
                stub[lskip + 3] = 0xf84107f0u;                       /* ldr x16, [sp], #16: x16 back */
                nw = lskip + 5;
            } else {
                stub[lskip] = two ? 0xf9400bf0u : 0xf94007f0u;       /* ldr x16, [sp, #16] / [sp, #8] */
                stub[lskip + 1] = 0xd51b4210u;                       /* msr nzcv, x16 */
                stub[lskip + 2] = sp->words[0];                      /* the two displaced words */
                stub[lskip + 3] = sp->words[1];
                nw = lskip + 6;
            }
        }
        stub[nw - 2] = two ? 0xa8c247f0u : 0xf84107f0u;             /* ldp x16, x17, [sp], #32 / ldr x16, [sp], #16 */
        stub[nw - 1] = 0x14000000u | ((((long) sp->site + (mone ? 4 : 8)) - ((long) sp->cave + (nw - 1) * 4)) >> 2 & 0x3ffffffu);   /* b back */
        if (mone) {
            place[0] = gone;                                       /* the site is the branch to the stub alone */
            nplace = 1;
        } else {
            place[0] = two ? 0xa9be47f0u : 0xf81f0ff0u;             /* stp x16, x17, [sp, #-32]! / str x16, [sp, #-16]! */
        }
    }
    for (i = 0; i < nw; i++) if (c[i] != 0) {
        logf("patch: engine+0x%lx is not the zeroed cave a stub was written for - %s is left alone", sp->cave, sp->what);
        return -1;
    }
    if (unprotect(pc, pagesz) != 0 || unprotect(pc2, pagesz) != 0 || unprotect(pc + 2 * (uintptr_t) pagesz, pagesz) != 0) {   /* a stub may straddle pages */
        mprotect((void *) pc, (size_t) pagesz, PROT_READ | PROT_EXEC); mprotect((void *) pc2, (size_t) pagesz, PROT_READ | PROT_EXEC);
        mprotect((void *) (pc + 2 * (uintptr_t) pagesz), (size_t) pagesz, PROT_READ | PROT_EXEC);
        logf("patch: the cave's pages could not be made writable (%s)", sp->what);
        return -1;
    }
    if (unprotect(ps, pagesz) != 0) {
        mprotect((void *) pc, (size_t) pagesz, PROT_READ | PROT_EXEC); mprotect((void *) pc2, (size_t) pagesz, PROT_READ | PROT_EXEC);
        mprotect((void *) (pc + 2 * (uintptr_t) pagesz), (size_t) pagesz, PROT_READ | PROT_EXEC);
        logf("patch: the page of engine+0x%lx could not be made writable (%s)", sp->site, sp->what);
        return -1;
    }
    for (i = 0; i < nw; i++) c[i] = stub[i];
    __builtin___clear_cache((char *) c, (char *) (c + nw));
    for (i = 0; i < nplace; i++) s[i] = place[i];
    __builtin___clear_cache((char *) s, (char *) (s + nplace));
    mprotect((void *) ps, (size_t) pagesz, PROT_READ | PROT_EXEC);
    mprotect((void *) pc, (size_t) pagesz, PROT_READ | PROT_EXEC);
    mprotect((void *) pc2, (size_t) pagesz, PROT_READ | PROT_EXEC);
    mprotect((void *) (pc + 2 * (uintptr_t) pagesz), (size_t) pagesz, PROT_READ | PROT_EXEC);
    logf("patch: pid %d, %s is made to pass (stub at engine+0x%lx, %d word(s), branch at engine+0x%lx)", (int) getpid(), sp->what, sp->cave, nw, sp->site);
    return 1;
}

static int patchEngine(void) {
    uintptr_t base = engineBase();
    long pagesz = sysconf(_SC_PAGESIZE);
    int i, r;
    unsigned bit;
    if (!base || pagesz <= 0) return gPatchLeft;
    for (i = 0; i < (int) (sizeof STUB_PATCHES / sizeof STUB_PATCHES[0]); i++) {
        bit = 1u << i;
        if (gStubDone & bit) continue;
        r = patchStub(base, &STUB_PATCHES[i]);
        if (r != 0) gPatchLeft--;
        if (r > 0) gStubDone |= bit;
    }
    return gPatchLeft;
}

static void *patchThread(void *unused) {
    struct timespec ts = {0, 50000000};          /* 50 ms */
    int i;
    for (i = 0; i < 2400 && patchEngine() > 0; i++) nanosleep(&ts, NULL);   /* up to 2 minutes */
    if (gPatchLeft > 0) logf("patch: %d of the engine's code patches were never placed (pid %d)", gPatchLeft, (int) getpid());
    return NULL;
}

/* =====================================================================================================================
   Why a process died (build 14). The six fatal signals are caught: SIGSEGV, SIGBUS, SIGABRT, SIGILL, SIGFPE and SIGTRAP.
   What is known is written to this log with raw syscalls - the signal, the address it hit, the instruction, the stack -
   and then the handler that was there when this library was loaded is called with the same signal, as the kernel would
   have called it: the runtime recovers its own null checks there (so a line here is a crash only when nothing follows
   it), and a real crash goes on to Android's dialog and tombstone as before. Java's uncaught exceptions are written to
   nokey.log by NoKey.watchCrashes.                                                                                           */
#define CRASHSignals 6
static const int crashSignals[CRASHSignals] = {SIGSEGV, SIGBUS, SIGABRT, SIGILL, SIGFPE, SIGTRAP};
static struct sigaction gCrashPrev[CRASHSignals];

static void crashLog(int sig, siginfo_t *info, void *uc) {
    char buf[640];
    ucontext_t *u = (ucontext_t *) uc;
    struct timespec ts;
    unsigned long pc = (unsigned long) u->uc_mcontext.pc, sp = (unsigned long) u->uc_mcontext.sp, lr = (unsigned long) u->uc_mcontext.regs[30];
    unsigned long far = (unsigned long) (info ? info->si_addr : NULL);
    struct sigaction *prev = NULL;
    int i, fd, n;
    for (i = 0; i < CRASHSignals; i++) if (crashSignals[i] == sig) { prev = &gCrashPrev[i]; break; }
    clock_gettime(CLOCK_REALTIME, &ts);
    n = snprintf(buf, sizeof buf, "minihook: CRASH: signal %d%s: at address 0x%lx, instruction 0x%lx, lr 0x%lx, sp 0x%lx, thread %d, %ld s since the epoch%s\n",
                 sig, sig == SIGSEGV ? " (SIGSEGV)" : sig == SIGBUS ? " (SIGBUS)" : sig == SIGABRT ? " (SIGABRT)" : sig == SIGILL ? " (SIGILL)" : sig == SIGFPE ? " (SIGFPE)" : " (SIGTRAP)",
                 far, pc, lr, sp, (int) syscall(SYS_gettid), (long) ts.tv_sec,
                 far < 0x10000 ? " (a low address: maybe one of the runtime's own null checks, which it recovers from)" : "");
    fd = open(LOGFILE, O_WRONLY | O_APPEND | O_CLOEXEC | O_CREAT, 0666);
    if (fd >= 0) {
        if (n > 0) syscall(SYS_write, fd, buf, n);
        close(fd);
    }
    /* on to the handler that was there when this library was loaded, called as the kernel would have called it */
    if (prev && (prev->sa_flags & SA_SIGINFO) && prev->sa_sigaction != NULL) { prev->sa_sigaction(sig, info, uc); return; }
    if (prev && prev->sa_handler != SIG_DFL && prev->sa_handler != SIG_IGN && prev->sa_handler != NULL) { prev->sa_handler(sig); return; }
    signal(sig, SIG_DFL);
    syscall(SYS_tgkill, (long) getpid(), (long) syscall(SYS_gettid), sig);
}

static void installCrashLog(void) {
    struct sigaction sa, old;
    int i;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = crashLog;
    sa.sa_flags = SA_SIGINFO;
    for (i = 0; i < CRASHSignals; i++)
        if (sigaction(crashSignals[i], &sa, &old) == 0) gCrashPrev[i] = old;
}

__attribute__((constructor)) static void minihookInit(void) {
    installCrashLog();
    FILE *f;
    pthread_t thread;

    f = fopen(STAGED_FILE, "r");
    if (f) {
        struct stat st;
        gRedirect[0] = 0;
        if (fgets(gRedirect, sizeof gRedirect, f)) gRedirect[strcspn(gRedirect, "\r\n")] = 0;
        fclose(f);
        if (gRedirect[0] != '/' || stat(gRedirect, &st) != 0 || st.st_size < 1000000) gRedirect[0] = 0;
    }
    if (!gRedirect[0]) strcpy(gRedirect, DEFAULT_REDIRECT);
    gCapExecOnly = access("/storage/emulated/0/KawaiiDebug/capture-exec", F_OK) == 0;
    gCapOn = access("/storage/emulated/0/KawaiiDebug/capture", F_OK) == 0 || gCapExecOnly;

    if (access(PATCH_FLAG, F_OK) == 0) {
        logf("patch: the file %s is there: the engine's code patches of this build are put in as soon as it is decrypted", PATCH_FLAG);
        if (pthread_create(&thread, NULL, patchThread, NULL) == 0) pthread_detach(thread);
    }
    if (tryPatch(0, 1) > 0) { signalReady("patched"); return; }
    logf("init: the engine's library is not mapped yet (pid %d) - watching for it", (int) getpid());
    writeFile("/storage/emulated/0/KawaiiDebug/minihook.state", "watching");
    signalReady("watching");
    if (pthread_create(&thread, NULL, waitForEngine, NULL) == 0) pthread_detach(thread);
}

/* =====================================================================================================================
   The device id.
   The nonce the engine presents to the vendor's server (the device, to the server) is derived from ANDROID_ID,
   which the engine reads itself through Java: Settings.Secure.getString(ctx.getContentResolver(), "android_id").
   With the file KawaiiDebug/android_id.txt present (16 hex characters), the three CallStaticObjectMethod entries
   of the Java function table answer exactly that question with the file's id; every other call goes on untouched.
   The Java side (NoKey.androidId) reads the same file, so the whole application is one consistent "device".     */
#include <jni.h>

#define ANDROID_ID_FILE "/storage/emulated/0/KawaiiDebug/android_id.txt"

static jmethodID gGetString = NULL;
static jstring gFakeId = NULL;
static char gFakeText[64];
static int gIdAsks = 0;
static jobject (*gOrigV)(JNIEnv *, jclass, jmethodID, va_list);
static jobject (*gOrigA)(JNIEnv *, jclass, jmethodID, const jvalue *);

static int asksAndroidId(JNIEnv *env, jstring name) {
    const char *s;
    int hit;
    if (name == NULL) return 0;
    s = (*env)->GetStringUTFChars(env, name, NULL);
    if (s == NULL) { (*env)->ExceptionClear(env); return 0; }
    hit = strcmp(s, "android_id") == 0;
    (*env)->ReleaseStringUTFChars(env, name, s);
    return hit;
}

static jobject answered(JNIEnv *env, jobject real) {
    gIdAsks++;
    if (gIdAsks <= 4) {
        const char *s = (real != NULL) ? (*env)->GetStringUTFChars(env, real, NULL) : NULL;
        logf("jni: Settings.Secure.getString(android_id) (ask %d): the device says \"%s\" - answering \"%s\"", gIdAsks, s ? s : "null", gFakeText);
        if (s != NULL) (*env)->ReleaseStringUTFChars(env, real, s);
    }
    return gFakeId;
}

static jobject callV(JNIEnv *env, jclass clazz, jmethodID mid, va_list args) {
    jobject real;
    int fake = 0;
    if (mid == gGetString && gFakeId != NULL) {
        va_list copy;
        jstring name;
        va_copy(copy, args);
        va_arg(copy, jobject);                     /* the ContentResolver */
        name = va_arg(copy, jstring);              /* the name */
        va_end(copy);
        fake = asksAndroidId(env, name);
    }
    real = gOrigV(env, clazz, mid, args);
    return fake ? answered(env, real) : real;
}

static jobject callVar(JNIEnv *env, jclass clazz, jmethodID mid, ...) {
    jobject r;
    va_list args;
    va_start(args, mid);
    r = callV(env, clazz, mid, args);
    va_end(args);
    return r;
}

static jobject callA(JNIEnv *env, jclass clazz, jmethodID mid, const jvalue *args) {
    jobject real;
    int fake = 0;
    if (mid == gGetString && gFakeId != NULL && args != NULL) fake = asksAndroidId(env, (jstring) args[1].l);
    real = gOrigA(env, clazz, mid, args);
    return fake ? answered(env, real) : real;
}

static void makeWritable(void *p) {
    long pagesz = sysconf(_SC_PAGESIZE);
    uintptr_t page = (uintptr_t) p & ~((uintptr_t) pagesz - 1);
    mprotect((void *) page, (size_t) pagesz, PROT_READ | PROT_WRITE);
}

static void installIdAnswer(JNIEnv *env) {
    struct JNINativeInterface *table = *(struct JNINativeInterface **) env;
    jclass cls;
    jmethodID mid;
    jstring s;
    FILE *f;
    char text[64];
    size_t n;
    int i;

    f = fopen(ANDROID_ID_FILE, "r");
    if (!f) return;
    text[0] = 0;
    if (fgets(text, sizeof text, f)) text[strcspn(text, "\r\n")] = 0;
    fclose(f);
    n = strlen(text);
    for (i = 0; i < 16; i++) if (!((text[i] >= '0' && text[i] <= '9') || (text[i] >= 'a' && text[i] <= 'f'))) n = 0;
    if (n != 16) { logf("jni: android_id.txt is not a 16-hex-character id (\"%.20s\") - the device's own id stays", text); return; }
    strcpy(gFakeText, text);

    cls = (*env)->FindClass(env, "android/provider/Settings$Secure");
    if (cls == NULL) { (*env)->ExceptionClear(env); logf("jni: Settings$Secure was not found - the device's own id stays"); return; }
    mid = (*env)->GetStaticMethodID(env, cls, "getString", "(Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String;");
    if (mid == NULL) { (*env)->ExceptionClear(env); logf("jni: Settings$Secure.getString was not found - the device's own id stays"); return; }
    s = (*env)->NewStringUTF(env, gFakeText);
    gFakeId = (*env)->NewGlobalRef(env, s);
    gGetString = mid;
    gOrigV = table->CallStaticObjectMethodV;
    gOrigA = table->CallStaticObjectMethodA;
    makeWritable(&table->CallStaticObjectMethod);
    makeWritable(&table->CallStaticObjectMethodV);
    makeWritable(&table->CallStaticObjectMethodA);
    table->CallStaticObjectMethod = (jobject (*)(JNIEnv *, jclass, jmethodID, ...)) callVar;
    table->CallStaticObjectMethodV = callV;
    table->CallStaticObjectMethodA = callA;
    logf("jni: the device id is answered from android_id.txt (\"%s\"); the Java function table at %p is patched (pid %d)", gFakeText, (void *) table, (int) getpid());
}

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env = NULL;
    (void) reserved;
    if ((*vm)->GetEnv(vm, (void **) &env, JNI_VERSION_1_6) != JNI_OK || env == NULL) {
        logf("jni: no Java environment when the library was loaded - the device's own id stays");
        return JNI_VERSION_1_6;
    }
    installIdAnswer(env);
    return JNI_VERSION_1_6;
}

#include "capture.c"
