/* The dump shim of Delta (2.750.2046-03): libzstd-jni-1.5.7-6.so.

Delta's engine library is the file the app loads as the compression library zstd-jni (Roblox's own code loads it by
that name; Delta's loader class only declares its natives, which the library registers from JNI_OnLoad). The engine's
code is packed: 19,661 functions encrypted in 11.8 MB, made plain by an obfuscated initialiser when the library is
loaded, and obfuscated afresh at every build, its text encrypted too: it cannot be read, only watched. This shim takes
the library's name in the APK; the real library sits next to it as libzstd-jni-1.5.7-6.real.so. When the app loads
"its" library, this one:

  1. loads the real one with dlopen (its initialisers run there, the unpacker with them);
  2. fills the table the generated forwarders.S jumps through, one entry per exported function;
  3. puts its own functions between the engine and the library for the imports it watches (hooks): what the engine
     opens, whom it asks the network for, what it logs, how it leaves, and the clock it reads; and, asked of it by the
     file raw-syscalls, takes the engine's own calls to the kernel (svc #0 in its code) through relays of its own, The engine's clock is
     the phone's plus a shift read from a file, so that it can be moved while the app runs, and it is held: it never
     goes past a few hours after the moment the engine's licence was first seen, so that the licence does not run out;
  4. keeps a copy of the licence files, and makes the files the copy's again before the engine starts when they are
     gone or another build's;
  5. starts a thread that writes the real library's mapped memory to storage, and one that reads the files of the
     trace again every second;
  6. calls the real JNI_OnLoad with the arguments it was given, and returns what it returns.

So the app sees its library, the engine is on disk in plain, and its doings at the boundary of the world are in the log.
Nothing of the app's Java side is touched.

The dumps (engine-<build>-<t>.dmp, t = t0, t1, late, t30): a header, then for each loadable segment its memory as
it is mapped, memsz bytes a time. <build>-log.txt says what happened: the dumps, the hooks, and what they saw.
maps-<build>-<t>.txt has the engine's lines of /proc/self/maps.

The files of the trace are in /sdcard/KawaiiDebug/delta-trace and are read again every second: shift (added to the
engine's wall clock: CLOCK_REALTIME, gettimeofday, time), hold-hours, real-time-callers, block, block-licensed,
no-restore, and licence/ (the copy of the licence). Each is described where it is read.

Build: build.sh (the Android NDK). The repack of the APK and its signing: repack.py, rename.py,
.github/workflows/delta-dump.yml.
*/
#define _GNU_SOURCE
#include <ctype.h>
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <link.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <math.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#ifdef __ANDROID__
#include <sys/system_properties.h>
#else
int __system_property_get(const char *name, char *value);       /* Android's; named here so that the test on a desktop builds */
#endif
#include <android/log.h>
#include <jni.h>
#include "names.h"
#include "jni_table.h"
#include "standin.h"

/* What the build brings: bundle.h, made by bundle.py from the build's sealed bundle and given to the compiler by
   build.sh (DELTA_BUNDLE_H). A build can bring a licence made under a fixed device id — so that it belongs to no
   phone — and the settings that go with it. The macros BUNDLE_... exist only when the build brings the thing; the
   files of the trace folder stand above them. Such a build sets itself up: install, start, and the licence is in
   place before the engine first looks for it. */

#define REAL_NAME     "libzstd-jni-1.5.7-6.real.so"
#define SHIM_VERSION  "1"
#define LOG_TAG       "DeltaDump"
#ifndef BUILD_TAG
#define BUILD_TAG     "delta"                                   /* which build this shim is in: it names the files */
#endif
#define MAX_SEGS      24
#define TRACE_DIR     "/storage/emulated/0/KawaiiDebug/" BUILD_TAG "-trace"   /* each build's files of the trace are its own: Delta's are delta-trace, as before */
#define LICENCE_DIR   "/storage/emulated/0/Delta/Internals/Cache"
static const char *const LICENCE_NAMES[] = {".license", "license"}; /* Delta's licence: two files in that folder */
#ifndef DELTA_KEEP_LICENCE
#define DELTA_KEEP_LICENCE 1                                       /* 0: this build does not keep Delta's licence (a build that only traces) */
#endif

__attribute__((visibility("hidden"))) void *g_fwd[kNameCount];   /* forwarders.S jumps through this table */

static char g_dir[PATH_MAX];                                       /* where the dumps go: the first of the candidates below that is writable */

struct module {
    uintptr_t base;
    const Elf64_Phdr *phdr;
    size_t phnum;
    char name[PATH_MAX];
    int found;
};

#pragma pack(push, 1)
struct seg {
    uint64_t vaddr, memsz, filesz, flags;                         /* as in the program header; vaddr is relative to base */
};
struct hdr {
    char magic[8];                                                /* "DELTADMP" */
    uint32_t version, nseg;
    uint64_t base;                                                /* the load address: segment i lives at base + vaddr */
    uint64_t when_ms;                                             /* CLOCK_REALTIME, milliseconds */
    char name[256];                                               /* the engine's path as it is mapped */
    struct seg seg[MAX_SEGS];
};
#pragma pack(pop)

static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}

static pthread_mutex_t g_log_lock = PTHREAD_MUTEX_INITIALIZER;

static void say(const char *fmt, ...) {
    char line[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    __android_log_print(ANDROID_LOG_INFO, LOG_TAG, "%s", line);
    pthread_mutex_lock(&g_log_lock);
    if (g_dir[0]) {        char p[PATH_MAX];
        snprintf(p, sizeof p, "%s/" BUILD_TAG "-log.txt", g_dir);
        FILE *f = fopen(p, "a");
        if (f) {
            time_t t = time(NULL);
            struct tm tm;
            localtime_r(&t, &tm);
            fprintf(f, "%02d:%02d:%02d %s\n", tm.tm_hour, tm.tm_min, tm.tm_sec, line);
            fclose(f);
        }
    }
    pthread_mutex_unlock(&g_log_lock);
}

static int mkdirs(const char *path) {
    char buf[PATH_MAX];
    snprintf(buf, sizeof buf, "%s", path);
    for (char *p = buf + 1; *p; p++) {
        if (*p != '/')
            continue;
        *p = 0;
        int r = mkdir(buf, 0775);
        *p = '/';
        if (r != 0 && errno != EEXIST)
            return -1;
    }
    return (mkdir(buf, 0775) == 0 || errno == EEXIST) ? 0 : -1;
}

static int writable(const char *dir) {
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s/.probe", dir);
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        return 0;
    ssize_t n = write(fd, "ok", 2);
    close(fd);
    unlink(p);
    return n == 2;
}

/* The first that works: the shared storage the app may write with the access to all files it asks for at its start
   (and that a reader on the phone can reach), then the app's own directories (always writable, harder to reach). */
static void pick_dir(void) {
    static const char *const candidates[] = {
        "/storage/emulated/0/KawaiiDebug/delta-dump",
        "/storage/emulated/0/Delta/Internals/Cache/delta-dump",
        "/data/data/com.roblox.client/files/delta-dump",
        "/data/user/0/com.roblox.client/cache/delta-dump",
        NULL,
    };
    const char *forced = getenv("DELTA_DUMP_DIR");              /* the test on a desktop names the directory with it; no app has it */
    if (forced && *forced && mkdirs(forced) == 0 && writable(forced)) {
        snprintf(g_dir, sizeof g_dir, "%s", forced);
        return;
    }
    for (int i = 0; candidates[i]; i++) {
        if (mkdirs(candidates[i]) == 0 && writable(candidates[i])) {
            snprintf(g_dir, sizeof g_dir, "%s", candidates[i]);
            return;
        }
    }
    g_dir[0] = 0;
}

static int write_all(int fd, const void *buf, size_t n) {
    const char *p = (const char *)buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += w;
        n -= (size_t)w;
    }
    return 0;
}
static int find_module(struct dl_phdr_info *info, size_t size, void *data) {
    struct module *m = (struct module *)data;
    (void)size;
    const char *n = info->dlpi_name;
    if (!n || !*n)
        return 0;
    const char *b = strrchr(n, '/');
    b = b ? b + 1 : n;
    if (strcmp(b, REAL_NAME) != 0)
        return 0;
    m->base = info->dlpi_addr;
    m->phdr = info->dlpi_phdr;
    m->phnum = info->dlpi_phnum;
    snprintf(m->name, sizeof m->name, "%s", n);
    m->found = 1;
    return 1;
}


static void write_maps(const struct module *m, const char *tag) {
    char p[PATH_MAX], line[1024];
    snprintf(p, sizeof p, "%s/maps-" BUILD_TAG "-%s.txt", g_dir, tag);
    FILE *in = fopen("/proc/self/maps", "r"), *out = fopen(p, "w");
    if (!in || !out) {
        if (in)
            fclose(in);
        if (out)
            fclose(out);
        return;
    }
    while (fgets(line, sizeof line, in))
        if (strstr(line, REAL_NAME))
            fputs(line, out);
    fclose(in);
    fclose(out);
}

/* One page the kernel will not read for us is written as zeros and counted: the dump keeps its layout. */
static int write_range(int fd, const void *addr, size_t n, uint64_t *zero_pages) {
    const char *p = (const char *)addr;
    static const char zeros[4096];
    while (n > 0) {
        size_t chunk = n > (1u << 20) ? (1u << 20) : n;
        ssize_t w = write(fd, p, chunk);
        if (w >= 0) {
            p += w;
            n -= (size_t)w;
            continue;
        }
        if (errno == EINTR)
            continue;
        if (errno != EFAULT)
            return -1;
        /* page by page for the rest of this chunk */
        for (size_t k = 0; k < chunk; k += 4096) {
            size_t pg = chunk - k > 4096 ? 4096 : chunk - k;
            ssize_t r = write(fd, p + k, pg);
            if (r == (ssize_t)pg)
                continue;
            if (r < 0 && errno != EFAULT)
                return -1;
            if (write_all(fd, zeros, pg) != 0)
                return -1;
            (*zero_pages)++;
        }
        p += chunk;
        n -= chunk;
    }
    return 0;
}

static int dump(const char *tag) {
    int written = 0;
    struct module m;
    memset(&m, 0, sizeof m);
    dl_iterate_phdr(find_module, &m);
    if (!m.found) {
        say("dump %s: the engine is not mapped", tag);
        return 0;
    }
    if (!g_dir[0])
        pick_dir();
    if (!g_dir[0]) {
        say("dump %s: no directory is writable (is the access to all files granted to the app?)", tag);
        return 0;
    }
    struct hdr h;
    memset(&h, 0, sizeof h);
    memcpy(h.magic, "DELTADMP", 8);
    h.version = 1;
    h.base = (uint64_t)m.base;
    h.when_ms = now_ms();
    snprintf(h.name, sizeof h.name, "%s", m.name);
    for (size_t i = 0; i < m.phnum && h.nseg < MAX_SEGS; i++) {
        if (m.phdr[i].p_type != PT_LOAD)
            continue;
        struct seg *s = &h.seg[h.nseg++];
        s->vaddr = m.phdr[i].p_vaddr;
        s->memsz = m.phdr[i].p_memsz;
        s->filesz = m.phdr[i].p_filesz;
        s->flags = m.phdr[i].p_flags;
    }
    char p[PATH_MAX];
    snprintf(p, sizeof p, "%s/engine-" BUILD_TAG "-%s.dmp", g_dir, tag);
    int fd = open(p, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        say("dump %s: cannot open %s: %s", tag, p, strerror(errno));
        return 0;
    }
    uint64_t total = 0, zero_pages = 0;
    int bad = write_all(fd, &h, sizeof h) != 0;
    for (uint32_t i = 0; !bad && i < h.nseg; i++) {
        size_t n = (size_t)h.seg[i].memsz;
        if (write_range(fd, (const void *)(m.base + h.seg[i].vaddr), n, &zero_pages) != 0)
            bad = 1;
        else
            total += n;
    }
    fsync(fd);
    close(fd);
    write_maps(&m, tag);
    written = !bad;
    say("dump %s: %s %s: %d segment(s), %llu bytes of memory%s, the engine at 0x%llx", tag, bad ? "FAILED" : "written", p,
         (int)h.nseg, (unsigned long long)total, zero_pages ? " (unreadable pages written as zeros)" : "", (unsigned long long)m.base);
    return written;
}

/* =====================================================================================================================
   What the engine asks of the world. The engine calls the library through one table of slots (its GOT: the linker fills
   each with the address of an imported function when the library is loaded). After the load, the slots of the imports
   watched here are made to point at the functions below, which note the call and do what the engine asked for. The
   engine's own code is not touched: it is obfuscated, and need not be read for this.
   ===================================================================================================================== */

static void *g_handle;                                          /* the engine, as dlopen gave it */
static uintptr_t g_base, g_end;                                 /* where the engine is mapped */

static int in_engine(uintptr_t a) {
    return g_base <= a && a < g_end;
}

static const char *where(uintptr_t a) {                        /* an address as "E+0x..." in the engine, or as it is */
    static char buf[2][48];
    static int k;
    char *b = buf[k++ & 1];
    if (in_engine(a))
        snprintf(b, 48, "E+0x%llx", (unsigned long long)(a - g_base));
    else
        snprintf(b, 48, "0x%llx", (unsigned long long)a);
    return b;
}

#define CALLER ((uintptr_t)__builtin_return_address(0))
/* to log: the first `limit` calls, then one in a thousand (each place of use keeps its own count) */
#define TRACE(limit, ...) do { \
    static unsigned long n_ = 0, said_ = 0; \
    n_++; \
    if (said_ < (unsigned long)(limit) || n_ % 1000 == 0) { \
        said_++; \
        say(__VA_ARGS__); \
    } \
} while (0)

/* ------------------------------------------------------------------ the files of the trace
   A directory on the shared storage (TRACE_DIR; the test on a desktop names another with DELTA_DUMP_TRACE_DIR). A thread
   of the shim reads them again every second, so that they can be changed while the app runs:
     shift                a number of seconds (it may be negative) added to the engine's wall clock
     hold-hours           how many hours after the moment its licence was first seen the engine's clock is not to go on:
                          4 unless the file says otherwise, 0 for no hold
     real-time-callers    the places in the engine that are to be given the real time although the clock is held, one
                          "E+0x..." a line; the file replaces the places named in this source
     block                hosts the engine is never to reach: a part of a name on each line
     block-licensed       hosts the engine is not to reach once a licence has been seen (platoboost and 0e.nz, the key
                          service, unless the file says otherwise)
     no-restore           while this file exists, licence files that are gone are not put back
     licence/.license     the copy of the licence files
     licence/license
     licence/seen-at      when the copy was made: the moment the licence was first seen
     licence/previous/    the licence before the one in the copy
     licence/not-ours/    licence files that lay in Delta's folder and were not the copy's: put aside, not thrown away
     raw-syscalls         (of the first builds: while it exists, the engine's own calls to the kernel, svc #0 in its
                          code, are relayed by the shim, as the calls through the library are)
     no-raw               while this file exists they are not relayed (they are unless it does)
     census               libraries (a part of the file's name on each line) whose reads of the wall clock are counted,
                          place by place: every ten seconds the log says which read how often (nothing is changed);
                          libroblox, the game's, unless the file says otherwise
     held-callers         places of those libraries (the name, +, the distance from the library's start, in hex) that
                          are given the engine's clock, held as the engine's is. None by default: the window's clock
                          (os.date, os.time) shows the phone's time; its count is taken from the tick, which is held
     no-tick              while it exists, the game's tick is left alone
     tick-shift           hours (they may be negative, and fractions): how far the game's tick is moved for the
                          scripts. A count the window takes from the tick (its time left) shows another number then
     tick-place           another tick for another build of the game's library: the name, +, the function's distance
                          from the library's start, the helper's, the pusher's, the first word, in hex
     jni-watch            while it exists at the app's start, the engine is given the shim's tables in place of Java's,
                          and what it asks of Java is written down ("jni:" lines: names, and lengths of strings). It may
                          hold a number: the start of this build from which that begins (1 for an empty file)
     jni-starts           the shim's count of the starts of this build (for the number in jni-watch)
     jni-watch-failed     made when the watching begins, taken away when the run has stood a minute: while it is there
                          a start leaves the watching off (a run that died with it on is not followed by another). Not
                          when a fixed id is given (device-id, or the build's): the tables answer for the id
     helper-hooks-failed  the same valve for the stubs at the engine's helpers
     helper-hooks         the engine's helpers for the licence that say who asks them: a distance from the engine's
                          start in hex, a name, on each line (the eight of this build unless the file says otherwise)
     no-helper-hooks      while it exists, they are left alone
     device-id            sixteen hexadecimal characters: the id the engine is given when it asks Java for the device's
                          (Settings.Secure.getString), in place of the phone's own. A licence made under it belongs to
                          no phone: it works wherever the build shows the same one. Never written down. The tables
                          are put in the engine's way from the first start then, whatever jni-watch says
     block-addresses      while it exists, the block holds by address too, and the engine's connections to public DNS
                          resolvers are refused (its way around a refused name). Not by default: with the key service
                          out of reach the engine refuses its licence at once (seen on the phone)
     device-profile       facts of the phone the engine is given in place of the phone's own, a name and a value on each
                          line: sdk N, width N, height N, dpi N, serial TEXT (serial alone: empty). What the engine
                          reads of them is written down as numbers
     jni-classes          a part of a class's name on each line: the natives of those classes, and only those, are
                          wrapped (gloop, the engine's loader class, unless the file says otherwise)
     standin-records      what the stand-in keeps of the key service's answers, for each kind of request (a name, a
                          method, a path without its query): the whole answer, never anything of the request. The file
                          is the build's and the phone's alone. Deleted, the next request of each kind is asked of the
                          real service again and kept anew
     standin-off          while it exists, the stand-in leads nothing: the engine talks to the key service itself
     standin-ask          while it exists, nothing is answered from the recordings: the real service is asked every
                          time (answers are still kept)
     standin-addresses    addresses (a.b.c.d, a.b.c.d/bits, or IPv6; one on each line) whose connections of the
                          engine's are led to the stand-in as well as Cloudflare's ranges: for an address of the key
                          service that lies elsewhere

   A file that is not there leaves the build its defaults: the key service is not reached once a licence was seen,
   the engine's own calls to the kernel are relayed, the clock of the engine is held, the game's tick answers with
   the held time, and the licence is kept (a request of the engine to take its files away is answered as done and
   not carried out). So on a phone where nobody writes the files, one key entered once is the end of it.
   The clocks that measure durations (CLOCK_MONOTONIC, ...) are left alone. */
static const char *const DEFAULT_BLOCK_LICENSED[] = {"platoboost", "0e.nz"};
static const char *const DEFAULT_CENSUS[] = {"libroblox"};
/* Places in other libraries that are held by default: none. The window's clock (os.date, os.time) is the phone's; the
   count in the window is taken from tick(), which answers with the held time. This build's places, for the file:
   libroblox.so+0x415c188 (os.date's read of the clock) and libroblox.so+0x415c6dc (os.time's, and DateTime.now's) */
static const char *const DEFAULT_HELD_CALLERS[] = {NULL};
enum {
    F_SHIFT, F_HOLD, F_REAL, F_BLOCK, F_BLOCK_LICENCED, F_NORESTORE,
    F_LIC_DIR, F_LIC_DOT, F_LIC_KEY, F_SEEN, F_PREV_DIR, F_PREV_DOT, F_PREV_KEY, F_NOTOURS_DIR, F_NOTOURS_DOT, F_NOTOURS_KEY, F_RAW,
    F_CENSUS, F_HELD, F_NORAW, F_NOTICK, F_TICKPLACE, F_JNI, F_JNI_CLASSES, F_JNI_STARTS, F_JNI_FAILED, F_HELPER_HOOKS, F_NO_HELPER_HOOKS, F_HELPER_FAILED,
    F_DEVID, F_PROFILE, F_TICKSHIFT, F_BLOCKADDR,
    F_STANDIN_REC, F_STANDIN_OFF, F_STANDIN_ASK, F_STANDIN_ADDR,
    F_COUNT
};
static const char *const TRACE_FILES[F_COUNT] = {
    "shift", "hold-hours", "real-time-callers", "block", "block-licensed", "no-restore",
    "licence", "licence/.license", "licence/license", "licence/seen-at", "licence/previous", "licence/previous/.license",
    "licence/previous/license", "licence/not-ours", "licence/not-ours/.license", "licence/not-ours/license", "raw-syscalls", "census", "held-callers", "no-raw", "no-tick",
    "tick-place", "jni-watch", "jni-classes", "jni-starts", "jni-watch-failed", "helper-hooks", "no-helper-hooks",
    "helper-hooks-failed", "device-id", "device-profile", "tick-shift", "block-addresses",
    "standin-records", "standin-off", "standin-ask", "standin-addresses",
};
static char g_trace[F_COUNT][PATH_MAX];
static char g_lic[2][PATH_MAX];                                    /* the licence files, where Delta keeps them */
#define TP(f) (g_trace[(f)])

static void paths_init(void) {                                     /* once, before anything else of the trace is used */
    const char *dir = getenv("DELTA_DUMP_TRACE_DIR");              /* the test on a desktop names the directory with it; no app has it */
    for (int i = 0; i < F_COUNT; i++)
        snprintf(g_trace[i], sizeof g_trace[i], "%s/%s", (dir && *dir) ? dir : TRACE_DIR, TRACE_FILES[i]);
    const char *ldir = getenv("DELTA_DUMP_LICENCE_DIR");           /* and the folder of the licence */
    for (int i = 0; i < 2; i++)
        snprintf(g_lic[i], sizeof g_lic[i], "%s/%s", (ldir && *ldir) ? ldir : LICENCE_DIR, LICENCE_NAMES[i]);
}

static double number_in(const char *path, double fallback) {
    FILE *f = fopen(path, "r");
    double v;
    if (!f)
        return fallback;
    int ok = fscanf(f, "%lf", &v) == 1;
    fclose(f);
    return ok ? v : fallback;
}

static const char *time_text(long long t) {
    static char buf[2][40];
    static int k;
    time_t tt = (time_t)t;
    struct tm tm;
    gmtime_r(&tt, &tm);
    strftime(buf[k++ & 1], 40, "%Y-%m-%d %H:%M:%S UTC", &tm);
    return buf[(k + 1) & 1];
}

/* ------------------------------------------------------------------ the clock: the shift, and the hold
   The engine's wall clock is the phone's plus a shift (the file shift). And it is held: a licence lasts a fixed time
   from the moment it was made, and the engine drops it when its clock passes that time. Asked of the engine with its
   clock two days ahead, it showed the key screen after one look at its clock and its licence files, with no call to any
   server. So the engine's clock is never let past hold-hours after the moment its licence was first seen (the licence
   file is written anew at every start, byte for byte the same: its own time tells nothing; the moment is kept with the
   copy). No licence seen: no hold.
   The places in the engine that read the clock for its network stack are given the real time: a secure connection has
   to see it (a certificate is checked against it). They are return addresses in this build of the engine (every build
   is obfuscated afresh: the addresses are others in another), named by the trace's "clock:" lines that come between
   its network calls: those of the certificate's check, and of the resolver's and the connection's timing. */
#ifdef BUNDLE_HOLD_HOURS
#define HOLD_HOURS BUNDLE_HOLD_HOURS                              /* the build brings it */
#else
#define HOLD_HOURS 4.0
#endif
#ifdef BUNDLE_TICK_SHIFT
#define TICK_SHIFT_DEFAULT BUNDLE_TICK_SHIFT                      /* the build brings it */
#else
#define TICK_SHIFT_DEFAULT 0.0
#endif
#ifdef BUNDLE_SEEN_AT
#define SEEN_DEFAULT ((double)BUNDLE_SEEN_AT)                     /* the build brings the licence's moment: the hold counts from the first moment, before any file can be read */
#else
#define SEEN_DEFAULT 0.0
#endif
#if defined(BUNDLE_LICENCE_DOT_LEN) && defined(BUNDLE_LICENCE_KEY_LEN) && defined(BUNDLE_SEEN_AT)
#define HAS_BUNDLE_LICENCE 1                                    /* the build brings a licence: it counts as seen from the first moment (the hold, the block) */
#endif
static const uintptr_t REAL_TIME_CALLERS[] = {0xeb72f4, 0xeb775c, 0xeb7f70, 0xde5398, 0x10e6cb0};

static pthread_mutex_t g_tune = PTHREAD_MUTEX_INITIALIZER;        /* one reader of the files at a time; the engine's side reads the memory without it */
static long long g_shift, g_seen, g_hold;
static double g_tick_shift;                                      /* in seconds: how far the game's tick is moved for the scripts (tick-shift) */
static int g_asked_new;                                         /* a name the engine was refused is new: its addresses are to be looked up (the tuner) */
static int g_licensed;                                             /* a licence has been seen: the copy is there */
static int g_block_cur;
static char g_block[2][2][64][64];                                 /* [the two buffers][the two lists][a name] */
static int g_block_n[2][2];
static int g_real_cur;
static uintptr_t g_real[2][96];
static int g_real_n[2];
/* ---- the places of other libraries that are to be given the engine's clock (the file "held-callers") */
struct held_list {
    char name[64][64];
    uintptr_t off[64];
    int n;
};
static struct held_list g_held[2];
static int g_held_cur;


/* The lines of a file that are not empty; a file that is not there gives the defaults (none when there are none) */
static void read_names(const char *path, char out[64][64], int *n, const char *const *defaults, int ndefaults) {
    *n = 0;
    FILE *f = fopen(path, "r");
    if (!f) {
        for (int i = 0; i < ndefaults && *n < 64; i++)
            snprintf(out[(*n)++], 64, "%s", defaults[i]);
        return;
    }
    char line[96];
    while (*n < 64 && fgets(line, sizeof line, f)) {
        for (int i = 0; line[i]; i++)
            if (line[i] == '\n' || line[i] == '\r' || line[i] == ' ' || line[i] == '\t')
                line[i] = 0;
        if (line[0])
            snprintf(out[(*n)++], 64, "%s", line);
    }
    fclose(f);
}

static int read_offsets(const char *path, uintptr_t *out, int max) {
    int n = 0;
    FILE *f = fopen(path, "r");
    if (!f)
        return 0;
    char line[96];
    while (n < max && fgets(line, sizeof line, f)) {
        const char *p = strstr(line, "0x");
        if (!p)
            continue;
        char *end;
        unsigned long long v = strtoull(p + 2, &end, 16);
        if (end != p + 2)
            out[n++] = (uintptr_t)v;
    }
    fclose(f);
    return n;
}

/* "libroblox.so+0x1234": the name and the distance from the library's start, in the list (64 at most) */
static void held_place(const char *text, struct held_list *list) {
    char line[160];
    snprintf(line, sizeof line, "%s", text);
    char *plus = strrchr(line, '+');
    if (!plus || plus == line || strncmp(plus + 1, "0x", 2) != 0 || list->n >= 64)
        return;
    uintptr_t off = (uintptr_t)strtoull(plus + 3, NULL, 16);
    int k = list->n++;
    *plus = 0;
    snprintf(list->name[k], 64, "%s", line);
    list->off[k] = off;
}

/* The device id as the engine is to see it: sixteen hexadecimal characters in the file "device-id", in place of the
   phone's own when Java is asked for it (Settings.Secure.getString). Nothing else of the file is taken, and the id is
   never written down. A licence made under a fixed id belongs to no phone: it works wherever the build shows the same
   one. */
static char g_devid[17];
static int g_devid_said;

/* The other facts of the phone the engine asks Java for: the Android level (Build$VERSION.SDK_INT), the screen
   (DisplayMetrics.widthPixels, heightPixels, densityDpi), and the property it asks SystemProperties for (the serial
   number's, empty on Android 10 and later). The file "device-profile" fixes them, a name and a value on each line
   (sdk, width, height, dpi, serial: `serial` alone for an empty one): the engine is given them in place of the
   phone's own, so that a licence made under them, and a fixed id, works wherever the same files are. What the
   engine reads is written down: the numbers; of the serial only its length. */
struct device_profile {
    int sdk, width, height, dpi;                                   /* -1: not fixed */
    int serial_n;                                                  /* -1: not fixed */
    char serial[64];
};
static struct device_profile g_profile;
static int g_profile_said;

static void profile_read(void) {
    struct device_profile p;
    memset(&p, 0, sizeof p);
    p.sdk = p.width = p.height = p.dpi = p.serial_n = -1;
    FILE *f = fopen(TP(F_PROFILE), "r");
    if (f) {
        char line[160];
        while (fgets(line, sizeof line, f)) {
            char name[32], value[96];
            for (int i = 0; line[i]; i++)
                if (line[i] == '\n' || line[i] == '\r')
                    line[i] = 0;
            if (sscanf(line, "%31s %95s", name, value) != 2)
                value[0] = 0;
            long n = strtol(value, NULL, 10);
            if (strcmp(name, "sdk") == 0 && n > 0)
                p.sdk = (int)n;
            else if (strcmp(name, "width") == 0 && n > 0)
                p.width = (int)n;
            else if (strcmp(name, "height") == 0 && n > 0)
                p.height = (int)n;
            else if (strcmp(name, "dpi") == 0 && n > 0)
                p.dpi = (int)n;
            else if (strcmp(name, "serial") == 0) {
                snprintf(p.serial, sizeof p.serial, "%s", value);
                p.serial_n = (int)strlen(p.serial);
            }
        }
        fclose(f);
    }
    else {                                                       /* no file: what the build brings */
#ifdef BUNDLE_SDK
        p.sdk = BUNDLE_SDK;
#endif
#ifdef BUNDLE_WIDTH
        p.width = BUNDLE_WIDTH;
#endif
#ifdef BUNDLE_HEIGHT
        p.height = BUNDLE_HEIGHT;
#endif
#ifdef BUNDLE_DPI
        p.dpi = BUNDLE_DPI;
#endif
#ifdef BUNDLE_SERIAL
        snprintf(p.serial, sizeof p.serial, "%s", BUNDLE_SERIAL);
        p.serial_n = (int)strlen(p.serial);
#endif
    }
    if (memcmp(&p, &g_profile, sizeof p) == 0)
        return;
    g_profile = p;
    if (p.sdk > 0 || p.width > 0 || p.height > 0 || p.dpi > 0 || p.serial_n >= 0) {
        g_profile_said = 0;
        say("the device facts: the engine is given fixed ones from now on (sdk %d, width %d, height %d, dpi %d, serial a string of %d character(s)); %s%s%s",
            p.sdk, p.width, p.height, p.dpi, p.serial_n, access(TP(F_PROFILE), R_OK) == 0 ? "named in the file " : "brought by the build",
            access(TP(F_PROFILE), R_OK) == 0 ? TP(F_PROFILE) : "", access(TP(F_PROFILE), R_OK) == 0 ? ", where it names them" : ", where the file names none");
    } else if (g_profile_said)
        say("the device facts: the file %s fixes nothing any more: the phone's own again", TP(F_PROFILE));
}

static void devid_read(void) {
    static int was;                                               /* 0: the phone's own id; 1: a fixed one; 2: a file that is no id */
    int now = 0;
    char id[17] = {0};                                           /* read into this, and put in place at the end: what the engine is given is never empty in between */
    FILE *f = fopen(TP(F_DEVID), "r");
    if (f) {
        char line[64];
        if (fgets(line, sizeof line, f)) {
            int n = 0;
            while (n < 16 && isxdigit((unsigned char)line[n]))
                n++;
            if (n == 16 && (line[n] == 0 || line[n] == '\n' || line[n] == '\r' || line[n] == ' ')) {
                memcpy(id, line, 16);
                id[16] = 0;
                now = 1;
            } else
                now = 2;
        }
        fclose(f);
    }
    int brought = 0;                                             /* a fixed id the build brings, when the file is not there */
#ifdef BUNDLE_DEVICE_ID
    if (now == 0) {
        memcpy(id, BUNDLE_DEVICE_ID, 17);
        now = 1;
        brought = 1;
    }
#endif
    if (now != 2)
        memcpy(g_devid, id, sizeof id);                          /* not a file that is no id: then what was given stays given */
    else
        g_devid[0] = 0;
    if (now == was)
        return;
    was = now;
    if (now == 1) {
        g_devid_said = 0;
        if (brought)
            say("the device id: from now on Java's answer to the engine is a fixed one, which the build brings (never written down)");
        else
            say("the device id: from now on Java's answer to the engine is a fixed one, from the file %s (never written down)", TP(F_DEVID));
    } else if (now == 2)
        say("the device id: the file %s does not hold sixteen hexadecimal characters, as Android's id does: it is not used", TP(F_DEVID));
    else if (g_devid_said)
        say("the device id: the file %s is gone: Java answers with the phone's own again", TP(F_DEVID));
}

#if DELTA_KEEP_LICENCE
static void named_refresh(void);                               /* below, with the stand-in: the addresses of the file standin-addresses */
static void standin_refused(void);                             /* below: the engine refused the licence, and what the stand-in kept before is not kept */
#endif

/* Reads the files of the trace and sets what the engine is given from them. Says what changed. */
static void tune_refresh(void) {
    static int first = 1;
    pthread_mutex_lock(&g_tune);
    devid_read();
    profile_read();
    double hours = number_in(TP(F_HOLD), HOLD_HOURS);
    long long shift = (long long)number_in(TP(F_SHIFT), 0.0), seen = (long long)number_in(TP(F_SEEN), SEEN_DEFAULT), hold = 0;
    double tick_shift = number_in(TP(F_TICKSHIFT), TICK_SHIFT_DEFAULT) * 3600.0, tick_was = g_tick_shift;
    if (hours > 0 && seen > 0)
        hold = seen + (long long)(hours * 3600.0);
    int licensed = access(TP(F_LIC_DOT), R_OK) == 0 && access(TP(F_LIC_KEY), R_OK) == 0;
#ifdef HAS_BUNDLE_LICENCE
    licensed = 1;                                                 /* what the build brings is seen, before its copy can be made (the storage is not writable yet) */
#endif
    int nb = g_block_cur ^ 1, nr = g_real_cur ^ 1, hr = g_held_cur ^ 1;
    g_held[hr].n = 0;
    {
        FILE *f = fopen(TP(F_HELD), "r");
        for (int di = 0; !f && di < (int)(sizeof DEFAULT_HELD_CALLERS / sizeof DEFAULT_HELD_CALLERS[0]) && DEFAULT_HELD_CALLERS[di]; di++)
            held_place(DEFAULT_HELD_CALLERS[di], &g_held[hr]);
        char line[160];
        while (f && fgets(line, sizeof line, f) && g_held[hr].n < 64) {
            for (int i = 0; line[i]; i++)
                if (line[i] == '\n' || line[i] == '\r' || line[i] == ' ' || line[i] == '\t')
                    line[i] = 0;
            if (line[0])
                held_place(line, &g_held[hr]);
        }
        if (f)
            fclose(f);
    }
    read_names(TP(F_BLOCK), g_block[nb][0], &g_block_n[nb][0], NULL, 0);
    read_names(TP(F_BLOCK_LICENCED), g_block[nb][1], &g_block_n[nb][1], DEFAULT_BLOCK_LICENSED, (int)(sizeof DEFAULT_BLOCK_LICENSED / sizeof DEFAULT_BLOCK_LICENSED[0]));
    int n = read_offsets(TP(F_REAL), g_real[nr], 96), from_file = n > 0;
    if (!from_file)
        for (n = 0; n < (int)(sizeof REAL_TIME_CALLERS / sizeof REAL_TIME_CALLERS[0]); n++)
            g_real[nr][n] = REAL_TIME_CALLERS[n];
    g_real_n[nr] = n;
    long long shift_was = g_shift, hold_was = g_hold;
    g_tick_shift = tick_shift;
    int block_was = g_block_n[g_block_cur][0] * 1000 + g_block_n[g_block_cur][1];
    g_shift = shift;
    g_seen = seen;
    g_hold = hold;
    g_licensed = licensed;
    int held_was = g_held[g_held_cur].n;
    __atomic_store_n(&g_block_cur, nb, __ATOMIC_RELEASE);
    __atomic_store_n(&g_real_cur, nr, __ATOMIC_RELEASE);
    __atomic_store_n(&g_held_cur, hr, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_tune);
    int block_now = g_block_n[nb][0] * 1000 + g_block_n[nb][1];
    if (first || g_held[hr].n != held_was)
        say("the places of other libraries given the engine's clock (held-callers): %d", g_held[hr].n);
    if (first || shift != shift_was)
        say("the engine's clock runs %+lld s against the phone's (the file %s)", shift, TP(F_SHIFT));
    if (first || tick_shift != tick_was)
        say("tick: the game's tick is moved by %g hour(s) for the scripts (%s%s)", tick_shift / 3600.0,
            access(TP(F_TICKSHIFT), R_OK) == 0 ? "the file " :
#ifdef BUNDLE_TICK_SHIFT
            "brought by the build, where there is no file",
#else
            "the shim's default: no file, and the build brings none",
#endif
            access(TP(F_TICKSHIFT), R_OK) == 0 ? TP(F_TICKSHIFT) : "");
    if (first || hold != hold_was)
        say(hold ? "the hold: the licence was first seen at %s; the engine's clock will not go past %s (%g h after it)"
                 : "the hold: none (no licence seen yet, or hold-hours is 0)",
            hold ? time_text(seen) : "", hold ? time_text(hold) : "", hours);
    if (first || block_now != block_was) {
        __atomic_store_n(&g_asked_new, 1, __ATOMIC_RELAXED);      /* the names blocked changed: their addresses are looked up again */
        say("the block: %d name(s) in \"block\", %d in \"block-licensed\" (they count once a licence has been seen)", g_block_n[nb][0], g_block_n[nb][1]);
    }
    if (first)
        say("the places given the real time: %d, %s", n, from_file ? "named in the file real-time-callers" : "as named in the shim (this build of the engine)");
    first = 0;
#if DELTA_KEEP_LICENCE
    named_refresh();                                             /* the addresses of the file standin-addresses, whose connections are led too */
#endif
}

static int real_time_caller(uintptr_t a) {
    if (!in_engine(a))
        return 0;
    uintptr_t off = a - g_base;
    int cur = __atomic_load_n(&g_real_cur, __ATOMIC_ACQUIRE), yes = 0;
    for (int i = 0; i < g_real_n[cur] && !yes; i++)
        yes = g_real[cur][i] == off;
    return yes;
}

/* The engine's wall clock: the phone's, shifted, and not past the hold, unless the place that asks is given the real
   time. *held says whether it is the hold that the engine got. */
static long long engine_time(long long sec, uintptr_t caller, int *held) {
    *held = 0;
    if (real_time_caller(caller))
        return sec;                                               /* given the real time: neither shifted nor held */
    sec += g_shift;
    long long hold = g_hold;
    if (hold && sec > hold) {
        sec = hold;
        *held = 1;
    }
    return sec;
}

/* Which calls are written down: the first three of each place of use in the engine, then one in five hundred of it */
static int trace_this(uintptr_t caller) {
    static struct {
        uintptr_t a;
        unsigned long n;
    } t[128];
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&lock);
    int i = 0;
    while (i < 127 && t[i].a && t[i].a != caller)
        i++;
    if (t[i].a != caller)
        t[i].a = caller;                                           /* a free place, or the one of all the others */
    unsigned long n = ++t[i].n;
    pthread_mutex_unlock(&lock);
    return n <= 3 || n % 500 == 0;
}

#define CLOCK_UNWATCHED (clk == CLOCK_MONOTONIC || clk == CLOCK_MONOTONIC_RAW || clk == CLOCK_MONOTONIC_COARSE || clk == CLOCK_PROCESS_CPUTIME_ID || clk == CLOCK_THREAD_CPUTIME_ID)

static const char *clock_note(uintptr_t caller, int held) {
    return real_time_caller(caller) ? " (given the real time)" : held ? " (held)" : "";
}

static int (*real_clock_gettime)(clockid_t, struct timespec *);
static int (*real_gettimeofday)(struct timeval *, void *);
static time_t (*real_time)(time_t *);
static clock_t (*real_clock)(void);

static int hook_clock_gettime(clockid_t clk, struct timespec *ts) {
    int r = real_clock_gettime(clk, ts);
    int held = 0;
    if (r == 0 && ts && (clk == CLOCK_REALTIME || clk == CLOCK_REALTIME_COARSE))
        ts->tv_sec = (time_t)engine_time((long long)ts->tv_sec, CALLER, &held);
    if (clk >= 0 && clk < 16 && !CLOCK_UNWATCHED && trace_this(CALLER))
        say("clock: clock_gettime(%d) from %s%s", (int)clk, where(CALLER), clock_note(CALLER, held));
    return r;
}

static int hook_gettimeofday(struct timeval *tv, void *tz) {
    int r = real_gettimeofday(tv, tz);
    int held = 0;
    if (r == 0 && tv)
        tv->tv_sec = (time_t)engine_time((long long)tv->tv_sec, CALLER, &held);
    if (trace_this(CALLER))
        say("clock: gettimeofday from %s%s", where(CALLER), clock_note(CALLER, held));
    return r;
}

static time_t hook_time(time_t *t) {
    time_t r = real_time(t);
    int held = 0;
    long long v = engine_time((long long)r, CALLER, &held);
    if (t)
        *t = (time_t)v;
    if (trace_this(CALLER))
        say("clock: time from %s%s", where(CALLER), clock_note(CALLER, held));
    return (time_t)v;
}

static clock_t hook_clock(void) {
    if (trace_this(CALLER))
        say("clock: clock from %s", where(CALLER));
    return real_clock();
}

/* A wait until an absolute time (pthread_cond_timedwait) is on the phone's clock, whatever clock the engine was
   told: the library reads the clock itself. The engine computes the moment from the clock it reads (the shift, the
   hold), so the moment is brought back to the phone's clock, and the wait lasts what the engine meant. Every
   condition variable of the engine is on the phone's clock: it does not import pthread_condattr_setclock. */
static int (*real_pthread_cond_timedwait)(pthread_cond_t *, pthread_mutex_t *, const struct timespec *);

static long long engine_offset(void) {                           /* what the engine's clock reads, less the phone's */
    struct timespec now;
    int held;
    clock_gettime(CLOCK_REALTIME, &now);                         /* the shim's own call: the real time */
    return engine_time((long long)now.tv_sec, 0, &held) - (long long)now.tv_sec;
}

static int hook_pthread_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *abstime) {
    struct timespec adj;
    if (abstime) {
        adj = *abstime;
        adj.tv_sec -= engine_offset();
        abstime = &adj;
    }
    return real_pthread_cond_timedwait(c, m, abstime);
}

/* ------------------------------------------------------------------ files */
static int (*real_open)(const char *, int, ...);
static FILE *(*real_fopen)(const char *, const char *);
static FILE *(*real_fopen64)(const char *, const char *);
static int (*real_stat)(const char *, struct stat *);
static int (*real_lstat)(const char *, struct stat *);
static int (*real_fstat)(int, struct stat *);
static int (*real_mkdir)(const char *, mode_t);
static int (*real_unlink)(const char *);
static int (*real_remove)(const char *);
static int (*real_rename)(const char *, const char *);
static ssize_t (*real_readlink)(const char *, char *, size_t);

static int hook_open(const char *path, int flags, ...) {
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    int r = real_open(path, flags, mode);
    TRACE(250, "file: open(\"%s\", 0x%x) -> %d, from %s", path ? path : "(null)", flags, r, where(CALLER));
    return r;
}

static FILE *hook_fopen(const char *path, const char *mode) {
    FILE *r = real_fopen(path, mode);
    TRACE(250, "file: fopen(\"%s\", \"%s\") -> %s, from %s", path ? path : "(null)", mode ? mode : "", r ? "opened" : "failed", where(CALLER));
    return r;
}

static FILE *hook_fopen64(const char *path, const char *mode) {
    FILE *r = real_fopen64(path, mode);
    TRACE(250, "file: fopen64(\"%s\", \"%s\") -> %s, from %s", path ? path : "(null)", mode ? mode : "", r ? "opened" : "failed", where(CALLER));
    return r;
}

static int licence_ensure(int periodic);                         /* below: the engine looks for its licence, and it is there */

static int hook_stat(const char *path, struct stat *st) {
    if (path && (strcmp(path, g_lic[0]) == 0 || strcmp(path, g_lic[1]) == 0))
        licence_ensure(0);
    int r = real_stat(path, st);
    TRACE(120, "file: stat(\"%s\") -> %d%s, from %s", path ? path : "(null)", r, (r == 0 && st && S_ISDIR(st->st_mode)) ? ", a directory" : "", where(CALLER));
    return r;
}

static int hook_lstat(const char *path, struct stat *st) {
    if (path && (strcmp(path, g_lic[0]) == 0 || strcmp(path, g_lic[1]) == 0))
        licence_ensure(0);
    int r = real_lstat(path, st);
    TRACE(60, "file: lstat(\"%s\") -> %d, from %s", path ? path : "(null)", r, where(CALLER));
    return r;
}

static int hook_fstat(int fd, struct stat *st) {
    int r = real_fstat(fd, st);
    TRACE(3, "file: fstat(%d) -> %d, from %s", fd, r, where(CALLER));
    return r;
}

static int hook_mkdir(const char *path, mode_t mode) {
    int r = real_mkdir(path, mode);
    TRACE(40, "file: mkdir(\"%s\") -> %d, from %s", path ? path : "(null)", r, where(CALLER));
    return r;
}

/* The licence is kept by this build (there is a copy): a request of the engine to take its files away — the app's
   "remove key", or the removal after a check that failed — is answered as done, and not carried out. The files stay
   what they are, and the next start finds them. Only while there is a copy: what this build does not keep goes. */
static int licence_kept(const char *path) {
    if (!path || access(TP(F_LIC_DOT), R_OK) != 0 || access(TP(F_LIC_KEY), R_OK) != 0)
        return 0;
    return strcmp(path, g_lic[0]) == 0 || strcmp(path, g_lic[1]) == 0;
}

static void licence_kept_said(const char *path, const char *how) {
    static int said;
#if DELTA_KEEP_LICENCE
    standin_refused();                                          /* the engine takes its licence for refused: an answer kept just before is not one to answer with again */
#endif
    if (said++ < 4)
        say("the licence: the engine asked to %s %s: answered as done, and not carried out (the licence is kept)", how, path);
}

static int hook_unlink(const char *path) {
    if (licence_kept(path)) {
        licence_kept_said(path, "unlink");
        return 0;
    }
    int r = real_unlink(path);
    TRACE(40, "file: unlink(\"%s\") -> %d, from %s", path ? path : "(null)", r, where(CALLER));
    return r;
}

static int hook_remove(const char *path) {
    if (licence_kept(path)) {
        licence_kept_said(path, "remove");
        return 0;
    }
    int r = real_remove(path);
    TRACE(40, "file: remove(\"%s\") -> %d, from %s", path ? path : "(null)", r, where(CALLER));
    return r;
}

static int hook_rename(const char *from, const char *to) {
    if (licence_kept(from)) {
        licence_kept_said(from, "rename");
        return 0;
    }
    int r = real_rename(from, to);
    TRACE(40, "file: rename(\"%s\", \"%s\") -> %d, from %s", from ? from : "(null)", to ? to : "(null)", r, where(CALLER));
    return r;
}

static ssize_t hook_readlink(const char *path, char *buf, size_t n) {
    ssize_t r = real_readlink(path, buf, n);
    TRACE(20, "file: readlink(\"%s\") -> %d, from %s", path ? path : "(null)", (int)r, where(CALLER));
    return r;
}

/* ------------------------------------------------------------------ the licence, kept safe
   Delta's licence is two files in a folder of the shared storage: .license and license. The engine drops them when it
   will not have the licence (asked of it with its clock two days ahead, it did), and so does every other build of Delta
   that starts and finds a licence that is not its own: the licence is bound to the application's identity, and another
   signing key is another identity. A copy of both is kept in the directory of the trace, with the moment it was first
   seen (the hold is counted from it). Before the engine starts, the files are made the copy's again: put back when
   they are gone, put back over others' when what lies there is not the copy's (those are put aside, not thrown away).
   While the engine runs, the copy follows the files: a licence that changed is a new one, entered in this app. The
   file "no-restore" stops the putting back. */
#if DELTA_KEEP_LICENCE
static int same_content(const char *a, const char *b) {
    struct stat sa, sb;
    if (stat(a, &sa) != 0 || stat(b, &sb) != 0 || sa.st_size != sb.st_size || sa.st_size == 0 || sa.st_size > (1 << 20))
        return 0;
    FILE *fa = fopen(a, "rb"), *fb = fopen(b, "rb");
    if (!fa || !fb) {
        if (fa)
            fclose(fa);
        if (fb)
            fclose(fb);
        return 0;
    }
    int same = 1;
    char ba[4096], bb[4096];
    while (same) {
        size_t na = fread(ba, 1, sizeof ba, fa), nb = fread(bb, 1, sizeof bb, fb);
        if (na != nb || memcmp(ba, bb, na) != 0)
            same = 0;
        if (na == 0)
            break;
    }
    fclose(fa);
    fclose(fb);
    return same;
}

static int copy_file(const char *from, const char *to) {
    FILE *f = fopen(from, "rb");
    if (!f)
        return -1;
    int fd = open(to, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        fclose(f);
        return -1;
    }
    char buf[8192];
    ssize_t n;
    int bad = 0;
    while ((n = (ssize_t)fread(buf, 1, sizeof buf, f)) > 0)
        if (write_all(fd, buf, (size_t)n) != 0) {
            bad = 1;
            break;
        }
    if (ferror(f))
        bad = 1;
    fclose(f);
    close(fd);
    return bad ? -1 : 0;
}

static int settled(const char *path) {                             /* there, not empty, and not written in the last three seconds */
    struct stat st;
    return stat(path, &st) == 0 && st.st_size > 0 && time(NULL) - st.st_mtime >= 3;
}

static const int COPY_OF[2] = {F_LIC_DOT, F_LIC_KEY};

/* A licence of this app has its shape: a few hundred bytes to a few (the first file), and a line (the key). Anything
   else in their place is not a licence — a file emptied or cut by the app — and is not taken for a new one: the copy
   stays, and the next start makes the files the copy's again. */
static long long g_lic_size[2];                                 /* what the last look found in Delta's folder */

static int licence_shaped(void) {
    struct stat st;
    g_lic_size[0] = stat(g_lic[0], &st) == 0 ? (long long)st.st_size : -1;
    g_lic_size[1] = stat(g_lic[1], &st) == 0 ? (long long)st.st_size : -1;
    return g_lic_size[0] >= 64 && g_lic_size[0] <= (64 << 10) && g_lic_size[1] >= 4 && g_lic_size[1] <= 4096;
}

/* While the engine runs: the copy follows the files. A licence that changed is a new one, entered in this app: the
   copy is made again, and the moment it was first seen with it. The licence the copy held before is kept as the
   previous one. Returns 1 if the copy was made anew. */
static int licence_follow(void) {
    if (access(g_lic[0], R_OK) != 0 || access(g_lic[1], R_OK) != 0)
        return 0;
    for (int i = 0; i < 2; i++)
        if (!settled(g_lic[i]))
            return 0;                                              /* still being written: the next look */
    int changed = 0;
    if (!licence_shaped()) {                                     /* what lies there is no licence: kept or not, it is not taken for one */
        static time_t said[2];
        int k = access(TP(F_LIC_DOT), R_OK) == 0 ? 0 : 1;        /* a copy is kept, or none is */
        if (time(NULL) - said[k] > 30) {
            said[k] = time(NULL);
            if (k == 0)
                say("the licence: what lies in Delta's folder is not a licence's shape (%lld and %lld bytes): the copy is kept, and the files are made its again at the next start", g_lic_size[0], g_lic_size[1]);
            else
                say("the licence: what lies in Delta's folder is not a licence's shape (%lld and %lld bytes): it is not taken as a licence", g_lic_size[0], g_lic_size[1]);
        }
        return 0;
    }
    for (int i = 0; i < 2; i++) {
        if (access(TP(COPY_OF[i]), R_OK) == 0 && same_content(g_lic[i], TP(COPY_OF[i])))
            continue;
        if (access(TP(COPY_OF[i]), R_OK) == 0 && mkdirs(TP(F_PREV_DIR)) == 0)
            copy_file(TP(COPY_OF[i]), TP(F_PREV_DOT + i));
        if (mkdirs(TP(F_LIC_DIR)) != 0 || copy_file(g_lic[i], TP(COPY_OF[i])) != 0) {
            say("the licence: the copy of %s could not be made in %s", LICENCE_NAMES[i], TP(F_LIC_DIR));
            return 0;
        }
        changed++;
    }
    if (changed) {
        FILE *f = fopen(TP(F_SEEN), "w");                          /* the moment this licence was first seen */
        if (f) {
            fprintf(f, "%.0f\n", (double)time(NULL));
            fclose(f);
        }
        say("the licence: %s in %s (first seen now: the hold is counted from it)", changed == 2 ? "a copy of both files is kept" : "the copy is brought up to date", TP(F_LIC_DIR));
        tune_refresh();
    }
    return changed;
}

/* Before the engine starts: the licence files are made the copy's again. Returns 1 if a file was put back. */
static int bundle_licence(void);                                /* below */

static int keep_licence(void) {
    if (access(TP(F_LIC_DOT), R_OK) != 0 || access(TP(F_LIC_KEY), R_OK) != 0) {
        if (!bundle_licence())                                    /* the build brings a licence: its copy is the one kept */
            return licence_follow();                               /* no copy, and the build brings none: what lies there is taken as ours */
    }
    if (access(TP(F_NORESTORE), F_OK) == 0)
        return 0;
    char ldir[PATH_MAX];                                          /* Delta's folder may not exist yet on a phone where the app has just been installed */
    snprintf(ldir, sizeof ldir, "%s", g_lic[0]);
    char *slash = strrchr(ldir, '/');
    if (slash && slash > ldir) {
        *slash = 0;
        mkdirs(ldir);
    }
    int put = 0, others = 1;
    for (int i = 0; i < 2; i++) {
        int there = access(g_lic[i], R_OK) == 0;
        if (there && same_content(g_lic[i], TP(COPY_OF[i])))
            continue;
        if (!there)
            others = 0;
        if (there) {                                               /* not ours: another build's licence; kept aside, not thrown away */
            if (mkdirs(TP(F_NOTOURS_DIR)) == 0)
                copy_file(g_lic[i], TP(F_NOTOURS_DOT + i));
        }
        if (copy_file(TP(COPY_OF[i]), g_lic[i]) == 0)
            put++;
        else
            say("the licence: %s could not be put back from %s", LICENCE_NAMES[i], TP(COPY_OF[i]));
    }
    if (put)
        say("the licence: %s: %d of its 2 file(s) put back from the copy%s", others ? "files not ours lay in Delta's folder" : "the engine did not find its licence",
            put, others ? " (the others' are kept in licence/not-ours)" : "");
    return put != 0;
}

/* The licence the build brings. Its copy in the trace folder is made from the bundle when there is none, with the
   moment the licence was first seen (the hold is counted from it, as on the phone the licence was made on). Returns 1
   when the copy was made. Nothing is written down of it. */
static int bundle_licence(void) {
#ifdef HAS_BUNDLE_LICENCE
    if (access(TP(F_LIC_DOT), R_OK) == 0 && access(TP(F_LIC_KEY), R_OK) == 0)
        return 0;
    if (mkdirs(TP(F_LIC_DIR)) != 0)
        return 0;                                                  /* not writable yet (the access to all files is asked for at the app's start) */
    FILE *f = fopen(TP(F_LIC_DOT), "wb");
    if (!f)
        return 0;
    size_t a = fwrite(BUNDLE_LICENCE_DOT, 1, BUNDLE_LICENCE_DOT_LEN, f);
    fclose(f);
    f = fopen(TP(F_LIC_KEY), "wb");
    size_t b = f ? fwrite(BUNDLE_LICENCE_KEY, 1, BUNDLE_LICENCE_KEY_LEN, f) : 0;
    if (f)
        fclose(f);
    f = fopen(TP(F_SEEN), "w");
    if (f) {
        fprintf(f, "%.0f\n", (double)BUNDLE_SEEN_AT);
        fclose(f);
    }
    if (a != BUNDLE_LICENCE_DOT_LEN || b != BUNDLE_LICENCE_KEY_LEN) {
        remove(TP(F_LIC_DOT));
        remove(TP(F_LIC_KEY));
        say("the licence: the build brings one, but its copy could not be made in %s", TP(F_LIC_DIR));
        return 0;
    }
    say("the licence: the build brings one: its copy is kept in %s, first seen %s", TP(F_LIC_DIR), time_text(BUNDLE_SEEN_AT));
    return 1;
#else
    return 0;
#endif
}

/* The engine is about to look for its licence (it asks the library whether the files are there): they are there. Only
   what is missing is put back — a licence that is not the copy's is left alone here, and becomes the copy's or is
   replaced at the next start, as ever. So a build that brings its licence sets itself up on a phone where the app
   has just been installed, as soon as the storage can be written. Returns 1 when a file was put back. */
static int licence_ensure(int periodic) {
    static uint64_t last;
    uint64_t now = now_ms();
    if (periodic) {                                                /* the thread that reads the files looks once a second; the engine's own look is answered at once */
        if (now - last < 1000)
            return 0;
        last = now;
    }
    int made = bundle_licence(), put = 0;
    for (int i = 0; i < 2; i++)
        if (access(TP(COPY_OF[i]), R_OK) == 0 && access(g_lic[i], R_OK) != 0 && copy_file(TP(COPY_OF[i]), g_lic[i]) == 0)
            put++;
    if (made || put) {
        say("the licence: the engine looked for it and it was not there: %d of its 2 file(s) put back from the copy", put);
        tune_refresh();
    }
    return put != 0;
}
#endif

#if !DELTA_KEEP_LICENCE
static int licence_ensure(int periodic) {                        /* a build that keeps no licence puts none back */
    (void)periodic;
    return 0;
}
#endif

/* ------------------------------------------------------------------ the engine's own system calls
   Part of the engine does not ask the library: it holds its own stubs, obfuscated (the number of the call is worked
   out through arithmetic), that put the number in a register and go to the kernel with one instruction, svc #0. What
   they do passes every hook of the library's table: the clock the engine shows in the corner of its window kept the
   real time while every read through the table was held.
   So each svc #0 in the engine's code is replaced by a jump to a relay of the shim's, written on a page next to the
   engine. The relay saves the registers, makes the call itself, shows it to raw_after (a clock that was read is moved
   as the engine's clock; a file that is touched is written down), puts everything back as the call left it, and goes on
   where the instruction was. The old word and the new are each a whole instruction, so the exchange is safe while the
   engine's threads run; nothing of the engine is read but that word. It is done only while the file "raw-syscalls" of
   the trace exists. (arm64 only.) */
static const char *syscall_name(long n) {
    switch (n) {
        case 29: return "ioctl"; case 34: return "mkdirat"; case 35: return "unlinkat"; case 36: return "symlinkat"; case 37: return "linkat";
        case 38: return "renameat"; case 48: return "faccessat"; case 53: return "fchmodat"; case 54: return "fchownat"; case 56: return "openat";
        case 57: return "close"; case 61: return "getdents64"; case 62: return "lseek"; case 63: return "read"; case 64: return "write";
        case 72: return "pselect6"; case 73: return "ppoll"; case 78: return "readlinkat"; case 79: return "newfstatat"; case 80: return "fstat";
        case 88: return "utimensat"; case 93: return "exit"; case 94: return "exit_group"; case 98: return "futex"; case 101: return "nanosleep";
        case 113: return "clock_gettime"; case 114: return "clock_getres"; case 115: return "clock_nanosleep"; case 117: return "ptrace";
        case 129: return "kill"; case 131: return "tgkill"; case 167: return "prctl"; case 169: return "gettimeofday"; case 172: return "getpid";
        case 178: return "gettid"; case 215: return "munmap"; case 222: return "mmap"; case 226: return "mprotect"; case 260: return "wait4";
        case 281: return "execveat"; case 291: return "statx"; case 439: return "faccessat2";
        default: return NULL;
    }
}

/* Which calls are written down, by a number: the first three of each, then one in five hundred of it */
static int key_trace(long key) {
    static struct {
        long k;
        unsigned long n;
    } t[192];
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&lock);
    int i = 0;
    while (i < 191 && t[i].n && t[i].k != key)
        i++;
    if (!t[i].n)
        t[i].k = key;                                              /* a free place, or the one of all the others */
    unsigned long n = ++t[i].n;
    pthread_mutex_unlock(&lock);
    return n <= 3 || n % 500 == 0;
}

/* A text out of the engine's memory, as it can be written down (a path): at most 150 characters, others as '.' */
static const char *text_at(const char *p) {
    static char buf[2][160];
    static int k;
    char *b = buf[k++ & 1];
    int i;
    for (i = 0; i < 150 && p[i]; i++) {
        unsigned char c = (unsigned char)p[i];
        b[i] = (c >= 32 && c != 127) ? (char)c : '.';
    }
    b[i] = 0;
    return buf[(k + 1) & 1];
}

static int g_raw_n;                                              /* the engine's places of direct calls (the sites) */
static uintptr_t g_raw_site[240];

/* What a call to the kernel made directly by the engine did (args as they were given, result as it came). Returns
   the result the engine is to see. */
static long raw_after(const long *args, long number, long result, uintptr_t site, uintptr_t lr) {
    int held = 0;
    site = site < (uintptr_t)g_raw_n ? g_raw_site[site] : 0;       /* the relay gives the site's number */
    if (result == 0 && number == 113 && (args[0] == CLOCK_REALTIME || args[0] == CLOCK_REALTIME_COARSE) && args[1]) {
        struct timespec *ts = (struct timespec *)(uintptr_t)args[1];
        ts->tv_sec = (time_t)engine_time((long long)ts->tv_sec, lr, &held);
        if (key_trace(113))
            say("raw: clock_gettime(CLOCK_REALTIME) at %s, called from %s%s", where(site), where(lr), clock_note(lr, held));
        return 0;
    }
    if (result == 0 && number == 169 && args[0]) {
        struct timeval *tv = (struct timeval *)(uintptr_t)args[0];
        tv->tv_sec = (time_t)engine_time((long long)tv->tv_sec, lr, &held);
        if (key_trace(169))
            say("raw: gettimeofday at %s, called from %s%s", where(site), where(lr), clock_note(lr, held));
        return 0;
    }
    if (key_trace(number + 7)) {
        const char *path = "";
        int with_path = 0;
        switch (number) {                                          /* the calls whose second argument is a path */
            case 34: case 35: case 36: case 37: case 38: case 48: case 53: case 54: case 56: case 78: case 79: case 88: case 291: case 439:
                with_path = 1;
                break;
            default:
                break;
        }
        if (with_path && args[1] && result != -EFAULT)             /* the kernel read it (or found nothing there): it can be read */
            path = text_at((const char *)(uintptr_t)args[1]);
        const char *name = syscall_name(number);
        say("raw: %s(0x%lx, 0x%lx, 0x%lx)%s%s%s -> %ld, at %s, called from %s", name ? name : "call", args[0], args[1], args[2],
            *path ? " \"" : "", path, *path ? "\"" : "", result, where(site), where(lr));
    }
    return result;
}

#if defined(__aarch64__)
#define RAW_WORD      0xD4000001u                                  /* svc #0 */
#define RAW_MAX       240
#define RAW_WORDS     64                                            /* a relay is 62 words at most, on an even word: 64 with the rest */
static size_t g_raw_off[RAW_MAX];
static uint32_t g_raw_code[RAW_MAX * RAW_WORDS];

/* One relay at word w of g_raw_code (on the page it is at page + 4 w): for the site's number site_id; back is where it
   goes on (the word after the call), after is raw_after. Returns the word after the relay. */
static size_t emit_relay(size_t w, long site_id, uintptr_t back, uintptr_t page, uintptr_t after) {
    uint32_t *c = g_raw_code;
    if (w & 1)
        w++;                                                      /* the literal at the end is to lie 8-byte aligned */
#define P(x) (c[w++] = (uint32_t)(x))
#define STPX(a, b, off) P(0xA9000000u | ((unsigned)((off) / 8) << 15) | ((unsigned)(b) << 10) | (31u << 5) | (unsigned)(a))
#define LDPX(a, b, off) P(0xA9400000u | ((unsigned)((off) / 8) << 15) | ((unsigned)(b) << 10) | (31u << 5) | (unsigned)(a))
#define STRX(a, off) P(0xF9000000u | ((unsigned)((off) / 8) << 10) | (31u << 5) | (unsigned)(a))
#define LDRX(a, off) P(0xF9400000u | ((unsigned)((off) / 8) << 10) | (31u << 5) | (unsigned)(a))
#define VOFF(q) ((q) < 8 ? 176 + (q) * 16 : 304 + ((q) - 16) * 16)  /* q0-q7, then q16-q31 */
#define STPQ(a, off) P(0xAD000000u | ((unsigned)((off) / 16) << 15) | (((unsigned)(a) + 1) << 10) | (31u << 5) | (unsigned)(a))
#define LDPQ(a, off) P(0xAD400000u | ((unsigned)((off) / 16) << 15) | (((unsigned)(a) + 1) << 10) | (31u << 5) | (unsigned)(a))
    P(0xD1000000u | (576u << 10) | (31u << 5) | 31u);              /* sub sp, sp, #576 */
    STPX(16, 17, 0);
    STPX(0, 1, 16); STPX(2, 3, 32); STPX(4, 5, 48); STPX(6, 7, 64); STPX(8, 9, 80); STPX(10, 11, 96); STPX(12, 13, 112); STPX(14, 15, 128);
    STRX(30, 144);
    STPQ(0, VOFF(0)); STPQ(2, VOFF(2)); STPQ(4, VOFF(4)); STPQ(6, VOFF(6));
    STPQ(16, VOFF(16)); STPQ(18, VOFF(18)); STPQ(20, VOFF(20)); STPQ(22, VOFF(22)); STPQ(24, VOFF(24)); STPQ(26, VOFF(26)); STPQ(28, VOFF(28)); STPQ(30, VOFF(30));
    P(RAW_WORD);                                                   /* svc #0 */
    STRX(0, 160);                                                  /* the result */
    P(0x91000000u | (16u << 10) | (31u << 5) | 0u);                /* add x0, sp, #16: the arguments as they were */
    LDRX(1, 80);                                                   /* the number (x8 before the call) */
    LDRX(2, 160);                                                  /* the result */
    P(0xD2800000u | (((unsigned long)site_id & 0xFFFFu) << 5) | 16u);   /* movz x16, #site */
    P(0xAA000000u | (16u << 16) | (31u << 5) | 3u);                /* mov x3, x16 */
    LDRX(4, 144);                                                  /* x30 as it was */
    size_t at = w;
    P(0x58000000u | 16u);                                          /* ldr x16, the literal below */
    P(0xD63F0000u | (16u << 5));                                   /* blr x16 */
    STRX(0, 160);                                                  /* the result as raw_after leaves it */
    LDPQ(0, VOFF(0)); LDPQ(2, VOFF(2)); LDPQ(4, VOFF(4)); LDPQ(6, VOFF(6));
    LDPQ(16, VOFF(16)); LDPQ(18, VOFF(18)); LDPQ(20, VOFF(20)); LDPQ(22, VOFF(22)); LDPQ(24, VOFF(24)); LDPQ(26, VOFF(26)); LDPQ(28, VOFF(28)); LDPQ(30, VOFF(30));
    LDPX(16, 17, 0); LDRX(30, 144); LDRX(0, 160);
    LDPX(2, 3, 32); LDPX(4, 5, 48); LDPX(6, 7, 64); LDPX(8, 9, 80); LDPX(10, 11, 96); LDPX(12, 13, 112); LDPX(14, 15, 128);
    LDRX(1, 24);
    P(0x91000000u | (576u << 10) | (31u << 5) | 31u);              /* add sp, sp, #576 */
    uint32_t branch = 0x14000000u | (((unsigned int)(((long long)back - (long long)(page + w * 4)) >> 2)) & 0x03FFFFFFu);   /* a branch counts from its own address */
    P(branch);                                                    /* b back */
    if (w & 1)
        P(0xD503201Fu);                                            /* nop */
    c[at] = 0x58000000u | ((unsigned)(w - at) << 5) | 16u;         /* ldr x16, the literal */
    P((uint32_t)(after & 0xFFFFFFFFu));
    P((uint32_t)((uint64_t)after >> 32));
#undef P
#undef STPX
#undef LDPX
#undef STRX
#undef LDRX
#undef VOFF
#undef STPQ
#undef LDPQ
    return w;
}

/* A page that can hold code within reach of a branch (128 MB) of a range of the process.
   Where the memory is free is not guessed at, one address after another: the map of the memory (/proc/self/maps)
   says it, and the page taken lies next to the range — the first page of the first free place above it, else the
   last page of the last free place below it. A kernel that knows MAP_FIXED_NOREPLACE refuses a place that is taken
   (another thread may have taken it since the map was read: the map is then read again, twice at most); one that
   does not know the flag says EINVAL, and the page is then asked for with its address as a hint, which the kernel
   follows when the place is free (its answer is checked). Every address asked of the kernel is a whole page: a
   kernel that knows the flag refuses one that is not, with EINVAL — which is how the first build on the phone took
   its own unaligned addresses for a kernel without the flag, and gave up after one try on each side.
   When the memory is taken all round, a page is borrowed from what the linker reserved for the alignment of a
   library's segments and never uses: a mapping without rights that lies between two mapped parts of one file (on
   Android it has no name: the linker reserves a library's room without a name first and maps the parts over it),
   nearest first; such a page is given back as it was (near_release). A page the linker keeps as a guard after a
   library is not between two parts of one file, and is left alone, unless the same file is mapped again right
   after it. NULL when there is no page; the log then says what the map held in reach. */
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#define NEAR_REACH ((uintptr_t)120 << 20)                           /* a branch reaches 128 MB: the rest is for the page and the stub */

static int g_near_borrowed;                                         /* the page map_near gave last was borrowed: not to be unmapped */

static void *near_take(uintptr_t at, size_t size, long page) {     /* a free page, by its address */
    at &= ~((uintptr_t)page - 1);
    size = (size + (size_t)page - 1) & ~((size_t)page - 1);
    int flags = MAP_PRIVATE | MAP_ANONYMOUS;
    void *p = mmap((void *)at, size, PROT_READ | PROT_WRITE, flags | MAP_FIXED_NOREPLACE, -1, 0);
    if (p == (void *)at) {
        g_near_borrowed = 0;
        return p;
    }
    if (p != MAP_FAILED) {                                          /* cannot be: the kernel took the flag and chose another place */
        munmap(p, size);
        return NULL;
    }
    if (errno != EINVAL)                                            /* taken, or not allowed */
        return NULL;
    p = mmap((void *)at, size, PROT_READ | PROT_WRITE, flags, -1, 0);   /* the flag is not known here: the address is a hint */
    if (p == MAP_FAILED)
        return NULL;
    if (p != (void *)at) {                                          /* the kernel chose another place: of no use here */
        munmap(p, size);
        return NULL;
    }
    g_near_borrowed = 0;
    return p;
}

static void near_release(void *p, size_t size) {                   /* a page that is not used after all */
    if (!p)
        return;
    if (g_near_borrowed)
        mprotect(p, size, PROT_NONE);                               /* a library's: back as it was */
    else
        munmap(p, size);
    g_near_borrowed = 0;
}

struct near_candidates {                                            /* what one reading of the map offers */
    uintptr_t above, below, pad_above, pad_below;                   /* the page to take: 0 when there is none */
    int frees, pads;                                                /* the free places in reach, and the pages of padding */
    uint64_t free_bytes;
};

static void near_pad(struct near_candidates *c, uintptr_t from, uintptr_t to, size_t size, long page, uintptr_t lo, uintptr_t hi) {
    if (to < from + size)
        return;                                                     /* `from` and `to` are already within the window: what is found lies within reach of both ends */
    c->pads++;
    uintptr_t first = (from + (uintptr_t)page - 1) & ~((uintptr_t)page - 1), last = (to - size) & ~((uintptr_t)page - 1);
    if (!c->pad_above && first >= hi && first + size <= to)         /* the first page above the range */
        c->pad_above = first;
    if (last >= from && last <= lo)                                 /* the last page below the range (the highest wins) */
        c->pad_below = last;
}

static void near_gap(struct near_candidates *c, uintptr_t from, uintptr_t to, size_t size, long page, uintptr_t lo, uintptr_t hi) {
    if (to <= from)
        return;
    c->frees++;                                                     /* a free place in reach */
    c->free_bytes += to - from;
    if (to < from + size)
        return;
    uintptr_t first = (from + (uintptr_t)page - 1) & ~((uintptr_t)page - 1), last = (to - size) & ~((uintptr_t)page - 1);
    if (!c->above && first >= hi && first + size <= to)             /* the first free page above the range */
        c->above = first;
    if (last >= from && last <= lo)                                 /* the last free page below the range (the highest wins) */
        c->below = last;
}

static void near_scan(struct near_candidates *c, size_t size, long page, uintptr_t lowest, uintptr_t highest, uintptr_t lo, uintptr_t hi) {
    FILE *fp = fopen("/proc/self/maps", "r");
    if (!fp)
        return;
    char line[1024], prev[512] = {0}, prev_perm[5] = {0}, path[512], perm[8];
    struct { uintptr_t start, end; char owner[512]; int set; } pad;   /* a stretch without rights after a mapped part of a file: the file's next part tells */
    memset(&pad, 0, sizeof pad);
    uintptr_t cursor = lowest;
    while (fgets(line, sizeof line, fp)) {
        uintptr_t start, end;
        int used = 0;
        perm[0] = 0;
        if (sscanf(line, "%lx-%lx %7s %*x %*x:%*x %*d %n", &start, &end, perm, &used) < 3)
            break;
        snprintf(path, sizeof path, "%s", used > 0 && used < (int)sizeof line ? line + used : "");
        path[strcspn(path, "\n")] = 0;
        if (end <= lowest) {
            snprintf(prev, sizeof prev, "%s", path);
            snprintf(prev_perm, sizeof prev_perm, "%s", perm);
            continue;
        }
        if (start >= highest)
            break;
        if (start > cursor)                                         /* free from the cursor to this mapping */
            near_gap(c, cursor, start < highest ? start : highest, size, page, lo, hi);
        if (strncmp(perm, "---p", 4) == 0) {                        /* a mapping without rights */
            if (pad.set) {
                pad.end = end;                                      /* more of it: one gap */
            } else if (prev[0] && strncmp(prev_perm, "---p", 4) != 0 && (!path[0] || strcmp(path, prev) == 0)) {
                pad.set = 1;                                        /* after a mapped part of a file, without a name or with its name: the next line tells */
                pad.start = start;
                pad.end = end;
                snprintf(pad.owner, sizeof pad.owner, "%s", prev);
            }
        } else {
            if (pad.set && path[0] && strcmp(path, pad.owner) == 0)   /* the file's next part: it was the gap between them */
                near_pad(c, pad.start > lowest ? pad.start : lowest, pad.end < highest ? pad.end : highest, size, page, lo, hi);
            pad.set = 0;
        }
        if (end > cursor)
            cursor = end;
        snprintf(prev, sizeof prev, "%s", path);
        snprintf(prev_perm, sizeof prev_perm, "%s", perm);
    }
    fclose(fp);
    near_gap(c, cursor, highest, size, page, lo, hi);               /* free after the last mapping */
}

static void *map_near(size_t size, uintptr_t lo, uintptr_t hi) {
    long page = sysconf(_SC_PAGESIZE);
    /* the window lies within reach of both ends of the range: from a branch's reach from the far end back to the range.
       An engine of 19 MB has its page at most 100 MB beyond either end, and never more than 120 MB from a site */
    uintptr_t lowest = hi > NEAR_REACH ? hi - NEAR_REACH : 0x10000, highest = lo + NEAR_REACH;
    struct near_candidates c;
    memset(&c, 0, sizeof c);
    void *p = NULL;
    for (int attempt = 0; attempt < 3 && !p; attempt++) {
        memset(&c, 0, sizeof c);
        near_scan(&c, size, page, lowest, highest, lo, hi);
        if (c.above)
            p = near_take(c.above, size, page);
        if (!p && c.below)
            p = near_take(c.below, size, page);
        if (!c.above && !c.below)
            break;                                                  /* nothing free in reach: the map would say the same again */
    }
    if (p) {
        say("map: a page of %u byte(s) at 0x%llx, %s the range (%d free place(s) in reach, %lld MB; %d page(s) of a library's alignment padding)",
            (unsigned)size, (unsigned long long)p, (uintptr_t)p >= hi ? "above" : "below", c.frees, (unsigned long long)(c.free_bytes >> 20), c.pads);
        return p;
    }
    size_t whole = (size + (size_t)page - 1) & ~((size_t)page - 1);
    for (int side = 0; side < 2; side++) {                         /* nothing free could be taken: a library's padding, above then below */
        uintptr_t at = side ? c.pad_below : c.pad_above;
        if (!at || mprotect((void *)at, whole, PROT_READ | PROT_EXEC) != 0)
            continue;                                              /* executable first: a file's page that was writable before is refused */
        if (mprotect((void *)at, whole, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) {
            mprotect((void *)at, whole, PROT_NONE);
            continue;
        }
        g_near_borrowed = 1;                                       /* written through, then executable only, as the callers do */
        say("map: a page of %u byte(s) at 0x%llx borrowed from the alignment padding of a library, %s the range (the memory in reach is taken: %d free place(s))",
            (unsigned)size, (unsigned long long)at, at >= hi ? "above" : "below", c.frees);
        return (void *)at;
    }
    say("map: no page of %u byte(s) within reach of 0x%llx..0x%llx: the memory is taken all round (%d free place(s), %lld MB; %d page(s) of padding; %s)",
        (unsigned)size, (unsigned long long)lo, (unsigned long long)hi, c.frees, (unsigned long long)(c.free_bytes >> 20), c.pads,
        access("/proc/self/maps", R_OK) == 0 ? "the map could be read" : "the map of the memory cannot be read");
    return NULL;
}

static int prot_of(uintptr_t a);                                   /* how the page of a is mapped (below, with the hooks) */

static int install_raw(void) {
    static int once;
    if (once) {                                                   /* JNI_OnLoad asked again: the relays are in place */
        say("raw: the engine's direct calls to the kernel are relayed already");
        return 1;
    }
    once = 1;
    struct module m;
    memset(&m, 0, sizeof m);
    dl_iterate_phdr(find_module, &m);
    if (!m.found) {
        say("raw: the engine is not mapped");
        return 0;
    }
    for (size_t i = 0; i < m.phnum && g_raw_n < RAW_MAX; i++) {     /* the sites: every svc #0 in the engine's code */
        if (m.phdr[i].p_type != PT_LOAD || !(m.phdr[i].p_flags & PF_X))
            continue;
        const uint32_t *w = (const uint32_t *)(void *)(m.base + m.phdr[i].p_vaddr);
        for (size_t k = 0; k < m.phdr[i].p_filesz / 4 && g_raw_n < RAW_MAX; k++)
            if (w[k] == RAW_WORD)
                g_raw_site[g_raw_n++] = (uintptr_t)(w + k);
    }
    if (!g_raw_n) {
        say("raw: the engine's code holds no direct call to the kernel");
        return 0;
    }
    long page = sysconf(_SC_PAGESIZE);
    size_t size = (((size_t)g_raw_n * RAW_WORDS * 4) + (size_t)page - 1) & ~((size_t)page - 1);
    uint8_t *mem = map_near(size, g_base, g_end);
    if (!mem) {
        say("raw: no page for the relays within reach of the engine's %d place(s) of direct calls: none is relayed", g_raw_n);
        g_raw_n = 0;
        return 0;
    }
    size_t w = 0;
    for (int i = 0; i < g_raw_n; i++) {
        g_raw_off[i] = w;
        w = emit_relay(w, i, g_raw_site[i] + 4, (uintptr_t)mem, (uintptr_t)&raw_after);
    }
    memcpy(mem, g_raw_code, w * 4);
    __builtin___clear_cache((char *)mem, (char *)mem + w * 4);
    if (mprotect(mem, size, PROT_READ | PROT_EXEC) != 0) {
        say("raw: the page of the relays cannot be made executable: %s", strerror(errno));
        near_release(mem, size);
        g_raw_n = 0;
        return 0;
    }
    int done = 0;
    for (int i = 0; i < g_raw_n; i++) {                            /* the exchange: one word for one word */
        uintptr_t relay = (uintptr_t)mem + g_raw_off[i] * 4;
        long long d = (long long)relay - (long long)g_raw_site[i];
        if (d >= (1LL << 27) || d < -(1LL << 27)) {
            say("raw: the relay for %s is out of reach", where(g_raw_site[i]));
            break;
        }
        uintptr_t pg = g_raw_site[i] & ~((uintptr_t)page - 1);
        int prot = prot_of(g_raw_site[i]);
        if (mprotect((void *)pg, (size_t)page, PROT_READ | PROT_EXEC | PROT_WRITE) != 0) {
            say("raw: the page of %s cannot be made writable: %s", where(g_raw_site[i]), strerror(errno));
            break;
        }
        *(volatile uint32_t *)g_raw_site[i] = 0x14000000u | ((unsigned int)(d >> 2) & 0x03FFFFFFu);   /* b the relay */
        __builtin___clear_cache((char *)g_raw_site[i], (char *)g_raw_site[i] + 4);
        if (prot & (PROT_READ | PROT_EXEC | PROT_WRITE))
            mprotect((void *)pg, (size_t)page, prot);
        done++;
    }
    say("raw: %d of the engine's %d direct calls to the kernel are relayed (the first at %s, the last at %s; the relays lie on a page at 0x%llx)",
        done, g_raw_n, where(g_raw_site[0]), where(g_raw_site[g_raw_n - 1]), (unsigned long long)mem);
    return done != 0;
}
#else
static int install_raw(void) {
    say("raw: not on this processor");
    return 0;
}
#endif

/* What the engine looks up by name (dlsym) is written down; the clock's names are given the shim's functions, so that
   a call made through what it gets is a call through the hooks. */
static void *(*real_dlsym)(void *, const char *);

static long name_key(const char *s) {                              /* a name as a number, for the counting */
    unsigned long h = 1469598103934665603ul;
    while (*s)
        h = (h ^ (unsigned char)*s++) * 1099511628211ul;
    return (long)(h | 1);
}

static void *hook_dlsym(void *handle, const char *name) {
    void *r = real_dlsym(handle, name);
    const char *given = NULL;
    if (name) {
        if (strcmp(name, "clock_gettime") == 0) {
            r = (void *)hook_clock_gettime;
            given = " (given the shim's clock_gettime)";
        } else if (strcmp(name, "gettimeofday") == 0) {
            r = (void *)hook_gettimeofday;
            given = " (given the shim's gettimeofday)";
        } else if (strcmp(name, "time") == 0) {
            r = (void *)hook_time;
            given = " (given the shim's time)";
        }
        if (key_trace(name_key(name)))
            say("the engine looks up \"%s\"%s", text_at(name), given ? given : "");
    }
    return r;
}

/* ------------------------------------------------------------------ the network: whom, never what (it is ciphered by the engine itself) */
static int (*real_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static int (*real_socket)(int, int, int);
static int (*real_connect)(int, const struct sockaddr *, socklen_t);
static ssize_t (*real_sendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
static ssize_t (*real_recvfrom)(int, void *, size_t, int, struct sockaddr *, socklen_t *);

/* Is the host named in "block", or in "block-licensed" once a licence has been seen? 1 or 2 for the list it is
   named in, 0 for no. */
static int blocked(const char *host) {
    if (!host)
        return 0;
    int cur = __atomic_load_n(&g_block_cur, __ATOMIC_ACQUIRE);
    for (int i = 0; i < g_block_n[cur][0]; i++)
        if (strstr(host, g_block[cur][0][i]))
            return 1;
    if (g_licensed)
        for (int i = 0; i < g_block_n[cur][1]; i++)
            if (strstr(host, g_block[cur][1][i]))
                return 2;
    return 0;
}

/* ---- the block by address, for when it is asked for (the file "block-addresses"). A name refused at the library is
   not the end of it: the engine asks a public DNS resolver for it over a direct connection (seen on the phone:
   connect(8.8.8.8:443), the query, then a connection to the name's address). With the file there, every name the
   engine asks for and is refused is remembered, looked up by the shim itself with the phone's resolver (again every
   half minute), and connections to its addresses are refused as well; and connections to the public resolvers are
   refused for the engine, whatever the name.
   It is not done by default, and must not be: on the phone (19 Dec, 22:57) a fresh install with the key service out
   of reach in every way read its licence files, asked the service, got nothing, and at once decided the licence was
   invalid and tried to remove it. The engine needs to reach that service at every start. What it asks it is not
   known; that it decides with its own clock is shown by the two starts after the first key's real end (15:18 and
   17:23 that day), in which the service was reached as ever and the licence was accepted. So the way to it stays
   open: the name is refused at the library, as the files "block" and "block-licensed" say, and the engine's own way
   around that is left to it. */
struct addr_set {
    struct in_addr v4[48];
    struct in6_addr v6[48];
    int n4, n6;
};
static struct addr_set g_addr[2];
static int g_addr_cur;
static int g_addr_said = -1;
static char g_asked[16][96];                                      /* the names the engine asked for and was refused */
static int g_asked_n;
static pthread_mutex_t g_asked_lock = PTHREAD_MUTEX_INITIALIZER;
static const char *const RESOLVERS4[] = {
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "149.112.112.10", "208.67.222.222", "208.67.220.220",
    "94.140.14.14", "94.140.15.15", "185.228.168.9", "76.76.19.19", "114.114.114.114", "223.5.5.5", "119.29.29.29", "180.76.76.76",
    "64.6.64.6", "156.154.150.1", NULL,
};
static const char *const RESOLVERS6[] = {
    "2001:4860:4860::8888", "2001:4860:4860::8844", "2606:4700:4700::1111", "2606:4700:4700::1001", "2620:fe::fe", "2620:fe::9",
    "2620:119::35", "2620:119::53", "2a10:50c0::ad1", "2a10:50c0::ad2", "2400:3200::1", "2400:da00::6666", NULL,
};

static void asked_name(const char *host) {
    if (!host || !*host)
        return;
    pthread_mutex_lock(&g_asked_lock);
    int known = 0;
    for (int i = 0; i < g_asked_n && !known; i++)
        known = strcmp(g_asked[i], host) == 0;
    if (!known && g_asked_n < 16) {
        snprintf(g_asked[g_asked_n], sizeof g_asked[0], "%s", host);
        g_asked_n++;
        g_asked_new = 1;
    }
    pthread_mutex_unlock(&g_asked_lock);
}

static int blocked_active(void) {                                /* is a name blocked now? (the resolver is refused only then) */
    int cur = __atomic_load_n(&g_block_cur, __ATOMIC_ACQUIRE);
    return g_block_n[cur][0] > 0 || (g_licensed && g_block_n[cur][1] > 0);
}

static void addr_refresh(void) {
    char names[16][96];
    int n;
    pthread_mutex_lock(&g_asked_lock);
    n = g_asked_n;
    memcpy(names, g_asked, sizeof names);
    pthread_mutex_unlock(&g_asked_lock);
    int cur = __atomic_load_n(&g_addr_cur, __ATOMIC_ACQUIRE), nb = cur ^ 1;
    struct addr_set set;
    memset(&set, 0, sizeof set);
    for (int i = 0; i < n; i++) {
        struct addrinfo hints, *res = NULL;
        memset(&hints, 0, sizeof hints);
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        if (!blocked(names[i]))                                   /* no longer blocked: its addresses are not refused any more */
            continue;
        if (getaddrinfo(names[i], "443", &hints, &res) != 0)
            continue;
        for (struct addrinfo *p = res; p && set.n4 + set.n6 < 96; p = p->ai_next) {
            if (p->ai_family == AF_INET && p->ai_addrlen >= sizeof(struct sockaddr_in)) {
                struct in_addr a = ((struct sockaddr_in *)(void *)p->ai_addr)->sin_addr;
                int seen = 0;
                for (int k = 0; k < set.n4 && !seen; k++)
                    seen = set.v4[k].s_addr == a.s_addr;
                if (!seen && set.n4 < 48)
                    set.v4[set.n4++] = a;
            } else if (p->ai_family == AF_INET6 && p->ai_addrlen >= sizeof(struct sockaddr_in6)) {
                struct in6_addr a = ((struct sockaddr_in6 *)(void *)p->ai_addr)->sin6_addr;
                int seen = 0;
                for (int k = 0; k < set.n6 && !seen; k++)
                    seen = memcmp(&set.v6[k], &a, sizeof a) == 0;
                if (!seen && set.n6 < 48)
                    set.v6[set.n6++] = a;
            }
        }
        freeaddrinfo(res);
    }
    g_addr[nb] = set;
    __atomic_store_n(&g_addr_cur, nb, __ATOMIC_RELEASE);
    if (set.n4 + set.n6 != g_addr_said) {
        g_addr_said = set.n4 + set.n6;
        if (g_addr_said)
            say("net: the names the engine was refused point at %d address(es), looked up by the shim itself: connections to them are refused too, and so are the engine's connections to public DNS resolvers", g_addr_said);
    }
}

/* Is the engine to be refused this address? 1: a public DNS resolver (the engine asks it over a direct connection);
   2: an address of a name it was refused. 0: no. */
static int route_refused(const struct sockaddr *addr, socklen_t len) {
    if (!addr || access(TP(F_BLOCKADDR), R_OK) != 0)             /* only when the file "block-addresses" asks for it */
        return 0;
    int cur = __atomic_load_n(&g_addr_cur, __ATOMIC_ACQUIRE);
    struct in_addr v4;
    int port = 0, have4 = 0;
    const struct in6_addr *v6 = NULL;
    if (addr->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)(const void *)addr;
        v4 = a->sin_addr;
        port = ntohs(a->sin_port);
        have4 = 1;
    } else if (addr->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)(const void *)addr;
        port = ntohs(a->sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&a->sin6_addr)) {
            memcpy(&v4, &a->sin6_addr.s6_addr[12], sizeof v4);
            have4 = 1;
        } else
            v6 = &a->sin6_addr;
    } else
        return 0;
    struct in_addr t4;
    struct in6_addr t6;
    int resolver = blocked_active() && (port == 443 || port == 853 || port == 53);
    if (have4) {
        if (resolver)
            for (int i = 0; RESOLVERS4[i]; i++)
                if (inet_pton(AF_INET, RESOLVERS4[i], &t4) == 1 && t4.s_addr == v4.s_addr)
                    return 1;
        for (int i = 0; i < g_addr[cur].n4; i++)
            if (g_addr[cur].v4[i].s_addr == v4.s_addr)
                return 2;
    } else if (v6) {
        if (resolver)
            for (int i = 0; RESOLVERS6[i]; i++)
                if (inet_pton(AF_INET6, RESOLVERS6[i], &t6) == 1 && memcmp(&t6, v6, sizeof t6) == 0)
                    return 1;
        for (int i = 0; i < g_addr[cur].n6; i++)
            if (memcmp(&g_addr[cur].v6[i], v6, sizeof t6) == 0)
                return 2;
    }
    return 0;
}

static int hook_getaddrinfo(const char *host, const char *serv, const struct addrinfo *hints, struct addrinfo **res) {
    int b = blocked(host);
    if (b) {
        TRACE(40, "net: getaddrinfo(\"%s\") refused: the file \"block%s\" names it", host ? host : "(null)", b == 2 ? "-licensed" : "");
        asked_name(host);
        return EAI_FAIL;
    }
    int r = real_getaddrinfo(host, serv, hints, res);
    TRACE(60, "net: getaddrinfo(\"%s\", \"%s\") -> %d, from %s", host ? host : "(null)", serv ? serv : "(null)", r, where(CALLER));
    return r;
}

static int hook_socket(int domain, int type, int protocol) {
    int r = real_socket(domain, type, protocol);
    TRACE(30, "net: socket(%d, %d, %d) -> %d, from %s", domain, type, protocol, r, where(CALLER));
    return r;
}

static int hook_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    char text[80] = "?";
    if (addr && addr->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
        struct sockaddr_in *a = (struct sockaddr_in *)(void *)addr;
        unsigned char *ip = (unsigned char *)(void *)&a->sin_addr;
        snprintf(text, sizeof text, "%u.%u.%u.%u:%u", ip[0], ip[1], ip[2], ip[3], (unsigned)ntohs(a->sin_port));
    } else if (addr && addr->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)(void *)addr;
        char buf[INET6_ADDRSTRLEN + 1] = "?";
        inet_ntop(AF_INET6, &a->sin6_addr, buf, sizeof buf);
        snprintf(text, sizeof text, "[%s]:%u", buf, (unsigned)ntohs(a->sin6_port));
    }
    int why = route_refused(addr, len);
    if (why) {
        TRACE(60, "net: connect(%s) refused: %s", text, why == 1 ? "a public DNS resolver, which the engine asks over a direct connection"
                                                                  : "an address of a name the engine was refused (the files \"block\" or \"block-licensed\" name it)");
        errno = ECONNREFUSED;
        return -1;
    }
    struct sockaddr_storage to;
    socklen_t tolen = sizeof to;
    int led = standin_leads(addr, len) && standin_lead(fd, addr, len, &to, &tolen);   /* to the key service's addresses: led to the stand-in */
    int r = led ? real_connect(fd, (struct sockaddr *)&to, tolen) : real_connect(fd, addr, len);
    if (led) {
        if (r == 0 || errno == EINPROGRESS)
            standin_led(fd);                                     /* the destination is kept for the stand-in, by the port this socket speaks from */
        else
            standin_unled(fd);
        TRACE(40, "net: connect(%s) is led to the stand-in (%s)", text, r == 0 ? "the connection stands" : "it is being made");
        return r;
    }
    TRACE(60, "net: connect(%s) -> %d, from %s", text, r, where(CALLER));
    return r;
}

static ssize_t hook_sendto(int fd, const void *buf, size_t n, int flags, const struct sockaddr *addr, socklen_t len) {
    int why = route_refused(addr, len);                          /* a name asked of a resolver without a connection (plain DNS) */
    if (why) {
        TRACE(20, "net: sendto(...) to %s refused", why == 1 ? "a public DNS resolver" : "an address of a name the engine was refused");
        errno = ECONNREFUSED;
        return -1;
    }
    ssize_t r = real_sendto(fd, buf, n, flags, addr, len);
    TRACE(30, "net: sendto(%d, %d byte(s)) -> %d, from %s", fd, (int)n, (int)r, where(CALLER));
    return r;
}

static ssize_t hook_recvfrom(int fd, void *buf, size_t n, int flags, struct sockaddr *addr, socklen_t *len) {
    ssize_t r = real_recvfrom(fd, buf, n, flags, addr, len);
    TRACE(30, "net: recvfrom(%d) -> %d, from %s", fd, (int)r, where(CALLER));
    return r;
}

#if DELTA_KEEP_LICENCE                                   /* the stand-in is the licence's business: a build that only traces has none */
/* =====================================================================================================================
   The stand-in for the key service (standin.c).
   The engine asks its key service at every start, and with the service out of reach it refuses its licence at once
   (19 Dec). So it is not cut off: it is answered. The connections the engine makes to that service are led to the
   stand-in, a small server of the shim's on the loopback; the stand-in passes the first request of each kind on to
   the real service and keeps the answer, and answers every later request of that kind from the recording. The real
   service is asked once, and never again: whatever it would then say about a key's end is not heard.

   For the engine to trust the stand-in, one of the roots in the engine's own bundle of roots (curl's, 113 of them,
   plain in the engine's memory) is made the stand-in's root: the certificate the stand-in presents is signed by it.
   The bundle lies in the engine from the moment it is loaded, so the exchange is made before the engine's JNI_OnLoad,
   and looked at again after it and now and then while the engine runs.

   Which connections are led: those of the engine's to port 443 of Cloudflare's ranges (behind which the service
   lies: its names answer with addresses of 104.21, 104.24 and 172.67), to the addresses of the names the engine was
   refused (looked up by the shim itself, as for the block by address), and to those of the file "standin-addresses".
   The stand-in reads the server's name out of the engine's hello, and answers only for the names its certificate is
   for (the key service's); any other led connection it passes on to where it was going, byte for byte, so nothing
   else the engine does is disturbed. (The engine's connections to the public DNS resolvers it asks are not led.)
   ===================================================================================================================== */

static void standin_line(const char *text) {
    say("%s", text);
}

/* An answer is kept only while the licence is in place: an answer about a key entered new, or one given while the
   licence's files are gone, is not one to answer the engine with from then on. */
static int standin_may_record(void) {
    return g_licensed && licence_shaped();
}

/* ---- the addresses of the file "standin-addresses": networks, a.b.c.d, a.b.c.d/bits, or IPv6, one on each line */
struct lead_named {
    struct in_addr v4[16];
    int bits4[16];
    struct in6_addr v6[16];
    int n4, n6;
};
static struct lead_named g_named[2];
static int g_named_cur;

static void named_refresh(void) {
    struct lead_named set;
    memset(&set, 0, sizeof set);
    FILE *f = fopen(TP(F_STANDIN_ADDR), "r");
    char line[128];
    while (f && fgets(line, sizeof line, f) && set.n4 + set.n6 < 32) {
        char *t = line, *slash;
        while (*t == ' ' || *t == '\t')
            t++;
        size_t n = strlen(t);
        while (n && (t[n - 1] == '\n' || t[n - 1] == '\r' || t[n - 1] == ' ' || t[n - 1] == '\t'))
            t[--n] = 0;
        if (!*t || *t == '#')
            continue;
        struct in_addr a;
        struct in6_addr a6;
        slash = strchr(t, '/');
        if (slash)
            *slash = 0;
        if (inet_pton(AF_INET, t, &a) == 1) {
            int bits = slash ? atoi(slash + 1) : 32, seen = 0;
            if (bits < 0)
                bits = 0;
            if (bits > 32)
                bits = 32;
            a.s_addr &= htonl(bits ? (uint32_t)(0xFFFFFFFFu << (32 - bits)) : 0);
            for (int i = 0; i < set.n4 && !seen; i++)
                seen = set.v4[i].s_addr == a.s_addr && set.bits4[i] == bits;
            if (!seen && set.n4 < 16) {
                set.v4[set.n4] = a;
                set.bits4[set.n4] = bits;
                set.n4++;
            }
        } else if (!slash && inet_pton(AF_INET6, t, &a6) == 1) {
            int seen = 0;
            for (int i = 0; i < set.n6 && !seen; i++)
                seen = memcmp(&set.v6[i], &a6, sizeof a6) == 0;
            if (!seen && set.n6 < 16)
                set.v6[set.n6++] = a6;
        }
    }
    if (f)
        fclose(f);
    g_named[g_named_cur ^ 1] = set;
    __atomic_store_n(&g_named_cur, g_named_cur ^ 1, __ATOMIC_RELEASE);
}

/* The shim's own addresses, whose connections of the engine's are led to the stand-in too: those of the file
   "standin-addresses", on any port; and those of the names the engine was refused (as route_refused refuses them) on
   port 443, where the key service is. */
static int standin_extra(const struct sockaddr *addr, socklen_t len) {
    struct in_addr mapped;
    const struct in_addr *v4 = NULL;
    const struct in6_addr *v6 = NULL;
    unsigned port = 0;
    if (addr->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)(const void *)addr;
        port = ntohs(a->sin_port);
        v4 = &a->sin_addr;
    } else if (addr->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)(const void *)addr;
        port = ntohs(a->sin6_port);
        if (IN6_IS_ADDR_V4MAPPED(&a->sin6_addr)) {
            memcpy(&mapped, &a->sin6_addr.s6_addr[12], sizeof mapped);
            v4 = &mapped;
        } else
            v6 = &a->sin6_addr;
    } else
        return 0;
    int ac = __atomic_load_n(&g_addr_cur, __ATOMIC_ACQUIRE), nc = __atomic_load_n(&g_named_cur, __ATOMIC_ACQUIRE);
    if (v4) {
        for (int i = 0; i < g_named[nc].n4; i++) {
            int bits = g_named[nc].bits4[i];
            if ((v4->s_addr & htonl(bits ? (uint32_t)(0xFFFFFFFFu << (32 - bits)) : 0)) == g_named[nc].v4[i].s_addr)
                return 1;
        }
        if (port != 443)
            return 0;
        for (int i = 0; i < g_addr[ac].n4; i++)
            if (g_addr[ac].v4[i].s_addr == v4->s_addr)
                return 1;
    } else {
        for (int i = 0; i < g_named[nc].n6; i++)
            if (memcmp(&g_named[nc].v6[i], v6, sizeof *v6) == 0)
                return 1;
        if (port != 443)
            return 0;
        for (int i = 0; i < g_addr[ac].n6; i++)
            if (memcmp(&g_addr[ac].v6[i], v6, sizeof *v6) == 0)
                return 1;
    }
    return 0;
}

/* ---- the stand-in's root in the engine's bundle of roots
   The bundle is curl's (the "## Bundle of CA Root Certificates" text of mk-ca-bundle): its roots one after another, each
   with its name's line, a line of =, and a line of fingerprint before its text. The stand-in's root is written in the
   place of one of them: the same number of bytes, so that nothing moves and nothing else in the engine is touched.
   Which one: a root that is of no use to anything the engine may legitimately reach (the roots Cloudflare's
   certificates hang from, and the other great issuers', are never taken), and that has the room. */
static const char *g_bundle;                                   /* the bundle in the engine's memory: a text that ends with a 0 */
static size_t g_bundle_len;
static uintptr_t g_root_at;                                    /* where the stand-in's root lies in it */
static char g_root_took[96];                                   /* whose place it took */

static int ca_swap(int again) {
    static int said;
    if (!g_bundle) {
        static const char head[] = "## Bundle of CA Root Certificates";
        struct module m;
        memset(&m, 0, sizeof m);
        dl_iterate_phdr(find_module, &m);
        if (!m.found)
            return 0;
        for (size_t i = 0; i < m.phnum && !g_bundle; i++) {
            if (m.phdr[i].p_type != PT_LOAD || !(m.phdr[i].p_flags & PF_W))
                continue;
            const char *s = (const char *)(m.base + m.phdr[i].p_vaddr), *e = s + m.phdr[i].p_filesz;
            const char *h = e - s > (long)sizeof head ? memmem(s, (size_t)(e - s), head, sizeof head - 1) : NULL;
            const char *z = h ? memchr(h, 0, (size_t)(e - h)) : NULL;
            if (h && z && (size_t)(z - h) >= 2048) {              /* the bundle is 189 KB; less than this is not one */
                g_bundle = h;
                g_bundle_len = (size_t)(z - h);
            }
        }
        if (!g_bundle) {
            if (!said)
                say("the engine holds no bundle of roots that can be told: the stand-in's root takes the place of none, and the engine will not trust the stand-in");
            said = 1;
            return 0;
        }
        say("the engine's bundle of roots: %zu byte(s) at %s", g_bundle_len, where((uintptr_t)g_bundle));
    }
    const char *pem = standin_root_pem();
    size_t plen = strlen(pem);
    if (g_root_at && memcmp((const void *)g_root_at, pem, plen) == 0)
        return 1;
    if (g_root_at && again)
        say("the engine's bundle of roots was made as it was: the stand-in's root takes its place again");
    /* the roots of no use to anything the engine may legitimately reach, in the order they are preferred */
    static const char *const PREF[] = {
        "Hellenic", "TunTrust", "vTrus", "GLOBALTRUST", "NAVER", "CFCA", "Comsign", "TrustAsia", "LAWtrust", "DigitalTrust", "Chambers of Commerce", "ACCVRAIZ1",
        "Microsec", "E-Tugra", "Hongkong Post", "SecureSign", "TWCA", "Teliasonera", "Certigna", "NetLock", "LuxTrust", "SwissSign", "OISTE", "XRamp", NULL,
    };
    /* never: the issuers behind Cloudflare and the other great ones, and the roots of Roblox's and Google's own */
    static const char *const NEVER[] = {
        "GlobalSign", "DigiCert", "Sectigo", "USERTrust", "Comodo", "ISRG", "Let's Encrypt", "Google", "GTS", "SSL.com", "Amazon", "Entrust", "GoDaddy", "Starfield",
        "Microsoft", "IdenTrust", "QuoVadis", "Thawte", "GeoTrust", "VeriSign", "Symantec", "Equifax", "Network Solutions", "SecureTrust", "AffirmTrust", "Cybertrust",
        "Secure Global", "Visa", "Apple", "Baltimore", "Telstra", "Trustwave", "Swisscom", "DST", "Buypass", "Actalis", "Certum", "D-TRUST", "Secom", "VRK", "Sonera",
        "GTS Root", "WE1", "R10", "R11", "E5", "E6", "Roblox", NULL,
    };
    const char *b = g_bundle, *limit = b + g_bundle_len, *p = b;
    const char *best = NULL;
    char best_label[96] = "";
    size_t best_room = 0;
    int best_rank = 0;
    for (;;) {
        const char *begin = limit - p >= 40 ? memmem(p, (size_t)(limit - p), "-----BEGIN CERTIFICATE-----", 27) : NULL;
        if (!begin)
            break;
        const char *end = limit - begin >= 25 ? memmem(begin, (size_t)(limit - begin), "-----END CERTIFICATE-----", 25) : NULL;
        if (!end)
            break;
        const char *be = end + 25;                              /* after the root's text */
        if (be < limit && *be == '\n')
            be++;
        /* where this root's place begins: the lines before its text are its name's, a line of =, and a line of
           fingerprint (mk-ca-bundle's way); they are taken in, one by one, until a line of another kind comes: an empty
           one, or one of the bundle's own head (## ...) */
        const char *rs = begin;
        for (int back = 0; back < 4; back++) {
            const char *le = rs;                                /* the end of the line before */
            if (le <= b || le[-1] != '\n')
                break;
            le--;
            const char *ls = le;
            while (ls > b && ls[-1] != '\n')
                ls--;
            int equal = 1, name = 1, kind;
            for (const char *q = ls; q < le; q++) {
                equal &= *q == '=';
                name &= (unsigned char)*q >= 32 && (unsigned char)*q < 127 && *q != '#';
            }
            kind = le > ls && equal ? 1 : le > ls && *ls == '#' ? 2 : le > ls && name ? 3 : 0;
            if (!kind || (kind == 2 && le - ls >= 2 && ls[1] == '#'))
                break;
            rs = ls;
        }
        size_t room = (size_t)(be - rs);
        char label[96];
        size_t ln = 0;
        for (const char *q = rs; q < begin && ln < 90;) {      /* its name: the first line of its place that is neither = nor # */
            const char *e = q;
            while (e < begin && *e != '\n')
                e++;
            if (e > q && *q != '#' && *q != '=' && (size_t)(e - q) < 90) {
                memcpy(label + ln, q, (size_t)(e - q));
                ln += (size_t)(e - q);
                break;
            }
            q = e + 1;
        }
        label[ln] = 0;
        int plain = 1;                                          /* a place is taken only if what lies before the root's text is text of the bundle's own */
        for (const char *q = rs; q < begin; q++)
            if (!((unsigned char)*q >= 32 && (unsigned char)*q < 127) && *q != '\n')
                plain = 0;
        if (plain && room >= plen + 4) {
            int rank = 1, i;
            for (i = 0; NEVER[i]; i++)
                if (strstr(label, NEVER[i]))
                    rank = 0;
            for (i = 0; PREF[i]; i++)
                if (strstr(label, PREF[i]))
                    rank = 1000 - i;
            if (rank > best_rank || (rank == best_rank && best && rank && room < best_room)) {
                best = rs;
                memcpy(best_label, label, sizeof best_label);
                best_room = room;
                best_rank = rank;
            }
        }
        p = be;
    }
    if (!best) {
        say("no root in the engine's bundle has room for the stand-in's (%zu byte(s)): the engine does not get to trust the stand-in", plen);
        return 0;
    }
    unsigned char *w = (unsigned char *)(void *)best, *be = w + best_room;
    size_t left = best_room - plen;
    char first[128];
    snprintf(first, sizeof first, "# Label: \"%.90s\"", best_label);
    const char *lines[2] = {first, "# (this root's place holds the build's own root, the one its stand-in answers with)"};
    for (int i = 0; i < 2 && strlen(lines[i]) + 1 <= left; i++) {   /* what lies here now is said; the rest is lines of # */
        size_t n = strlen(lines[i]);
        memcpy(w, lines[i], n);
        w += n;
        *w++ = '\n';
        left -= n + 1;
    }
    while (left) {
        size_t k = left == 1 ? 0 : left - 1 < 60 ? left - 1 : 60;
        memset(w, '#', k);
        w += k;
        *w++ = '\n';
        left -= k + 1;
    }
    long page = sysconf(_SC_PAGESIZE);
    uintptr_t lo = (uintptr_t)best & ~((uintptr_t)page - 1), hi = ((uintptr_t)be + (uintptr_t)page - 1) & ~((uintptr_t)page - 1);
    mprotect((void *)lo, hi - lo, PROT_READ | PROT_WRITE);       /* it is the engine's writable data; in case it was made otherwise */
    memcpy(be - plen, pem, plen);
    g_root_at = (uintptr_t)(be - plen);
    snprintf(g_root_took, sizeof g_root_took, "%.90s", best_label);
    say("the stand-in's root takes the place of \"%s\" in the engine's bundle (%s: %zu byte(s) of root in a place of %zu)", g_root_took, where(g_root_at), plen, best_room);
    return 1;
}

/* The engine asked to take its licence away: it refused the licence. What the stand-in kept in the two minutes before may
   be the answer it refused on — the real service's word on a key that has really ended — and is not kept: the next start
   asks the service again. What was kept before, on another run, is left alone. */
static void standin_refused(void) {
    standin_forget_recent(120);
}

/* What the files of the trace say of the stand-in, and its recordings to their file when it can be written. */
static void standin_refresh(void) {
    static int was_replay = -1, was_off = -1;
    int replay = access(TP(F_STANDIN_ASK), F_OK) != 0, off = access(TP(F_STANDIN_OFF), F_OK) == 0;
    if (replay != was_replay || off != was_off) {
        was_replay = replay;
        was_off = off;
        standin_mode(replay, off);
        say("the stand-in: %s", off ? "off, while the file standin-off is there: the engine talks to the key service itself" :
                                     replay ? "on: a request of a kind whose answer was kept is answered from the recording" :
                                              "on, asking, while the file standin-ask is there: the real service is asked every time, and the answers are still kept");
    }
    standin_flush();
}

/* At the app's start, before the engine's own code runs: the stand-in's root in the engine's bundle, the roots the real
   service is verified with, the recordings the build brings, and the stand-in's socket. */
static void standin_begin(void) {
    standin_set_logger(standin_line);
    standin_set_recorder(standin_may_record);
    standin_set_extra(standin_extra);
    standin_record_file(TP(F_STANDIN_REC));
#ifdef BUNDLE_STANDIN_RECORDS_LEN
    standin_records_data(BUNDLE_STANDIN_RECORDS, BUNDLE_STANDIN_RECORDS_LEN);   /* what a phone where the build is installed fresh answers from, before ever asking */
#endif
    ca_swap(0);
    if (g_bundle)
        standin_trust_roots(g_bundle, g_bundle_len);
    standin_refresh();
    if (!standin_start())
        say("the stand-in does not run: the engine talks to the key service itself");
}

#endif

/* ------------------------------------------------------------------ what the engine logs, and what it asks of the system */
static int (*real___android_log_vprint)(int, const char *, const char *, va_list);
static int (*real___system_property_get)(const char *, char *);
static int (*real_getpid)(void);
static int (*real_gettid)(void);

static int hook___android_log_vprint(int prio, const char *tag, const char *fmt, va_list ap) {
    char text[600];
    va_list copy;
    text[0] = 0;
    va_copy(copy, ap);
    if (fmt)
        vsnprintf(text, sizeof text, fmt, copy);
    va_end(copy);
    text[sizeof text - 1] = 0;
    TRACE(800, "the engine logs (%s): %s", tag ? tag : "?", text);
    return real___android_log_vprint(prio, tag, fmt, ap);
}

static int hook___system_property_get(const char *name, char *value) {
    int n = real___system_property_get(name, value);          /* the value is not written down: a property can name the phone */
    TRACE(80, "property: %s (%d character(s))", name ? name : "(null)", n);
    return n;
}

static int hook_getpid(void) {
    TRACE(2, "system: getpid from %s", where(CALLER));
    return real_getpid();
}

static int hook_gettid(void) {
    return real_gettid();
}

/* ------------------------------------------------------------------ what the engine asks of Java
   The engine is called by Java (the natives it registers) and asks Java for things through the table Android hands it
   (a JNIEnv; the JavaVM's table for its threads). What it asks matters twice: the licence's identity (it changes with
   the app's signature, and whatever of the phone it holds the engine gets from Java: it reads no property and no file
   of the phone through anything watched), and the time (whether it asks Java for it).
   So, while the file "jni-watch" of the trace exists at the app's start, the engine is given tables of the shim's
   instead: copies of Android's in which the places that name things (a class, a method, a field), that make or read a
   string, that call a method, and that register the engine's natives are replaced. A replacement writes the call down
   — the names, and for a string its length only: never what it says — and does what the engine asked for, with
   Android's own function and the thread's real table. The natives the engine registers are wrapped so that Java's
   call hands the engine the shim's table. Nothing is changed for the engine but that.
   Every place of the shim's table goes through the shim: the watched ones write the call down, the others only do
   what was asked with the thread's real table. A JNIEnv is a pointer to a pointer to the table; the shim's stands in a
   small object of its own, one for each thread (as Android's), with the thread's real one behind it. Only the natives
   of the classes named in the file "jni-classes" are wrapped (the engine's loader class by default): those of any
   other library (the game's own) are registered as they are. (arm64 only, for the wrapping of the natives.) */
#define JNI_MAX_IDS 512
struct jni_named {
    void *id;
    char text[200];                                               /* a class's name, a method's and its signature */
};
static struct jni_named g_jni_ids[JNI_MAX_IDS], g_jni_classes[64];
static int g_jni_ids_n, g_jni_classes_n;
static pthread_mutex_t g_jni_lock = PTHREAD_MUTEX_INITIALIZER;

struct jni_fake {                                                 /* what the engine is handed as a JNIEnv */
    const struct jni_table *table;
    JNIEnv *real;
};
static struct jni_table *g_jni_table;                             /* the shim's: Android's with places replaced */
static struct jni_invoke *g_jni_invoke;                           /* the shim's JavaVM table */
static const struct jni_invoke *g_jni_real_invoke;                /* Android's */
static JavaVM *g_jni_real_vm, *g_jni_fake_vm;                    /* as Android's C jni.h has them: a JavaVM points to the table */
static const struct jni_invoke *g_jni_fake_slot;                  /* what the engine's JavaVM points to: the shim's table */
static pthread_key_t g_jni_key;
static jclass g_jni_string_class;

#define REAL(env) (((const struct jni_fake *)(env))->real)         /* the thread's real JNIEnv, behind the one the engine was given */
#define TBL(env) (JNI_TABLE(REAL(env)))                           /* Android's table */

static void jni_remember(struct jni_named *table, int *n, int max, void *id, const char *text) {
    pthread_mutex_lock(&g_jni_lock);
    int i;
    for (i = 0; i < *n && table[i].id != id; i++);
    if (i == *n && *n < max)
        (*n)++;
    if (i < max) {
        table[i].id = id;
        snprintf(table[i].text, sizeof table[i].text, "%s", text);
    }
    pthread_mutex_unlock(&g_jni_lock);
}

static void jni_text_of(struct jni_named *table, int n, void *id, char *out, size_t size) {
    pthread_mutex_lock(&g_jni_lock);
    int i;
    for (i = 0; i < n && table[i].id != id; i++);
    snprintf(out, size, "%s", i < n ? table[i].text : "?");
    pthread_mutex_unlock(&g_jni_lock);
}

static JNIEnv *jni_fake_of(JNIEnv *real);                         /* below */

/* Where the code that asked Java stands: in the engine as E+0x..., else the library's name and the distance from its
   start (the game's own library asks Java through these tables too, when the engine hands it their pointer) */
static const char *jni_from(uintptr_t a) {
    static char buf[4][112];
    static int k;
    char *b = buf[k++ & 3];
    if (in_engine(a)) {
        snprintf(b, 112, "E+0x%llx", (unsigned long long)(a - g_base));
        return b;
    }
    Dl_info di;                                                  /* as Android's and a desktop's header name it */
    if (dladdr((void *)a, &di) && di.dli_fname) {
        const char *nm = strrchr(di.dli_fname, '/');
        nm = nm ? nm + 1 : di.dli_fname;
        snprintf(b, 112, "%s+0x%llx", nm, (unsigned long long)(a - (uintptr_t)di.dli_fbase));
    } else
        snprintf(b, 112, "0x%llx", (unsigned long long)a);
    return b;
}

/* Java's answers about the device are fixed ones, where files say so: the id (Settings.Secure.getString), and the
   property the engine asks SystemProperties for (the serial number's) */
static jmethodID g_devid_method;                                  /* the id Java gave for Settings.Secure.getString */
static jmethodID g_sysprop_method;                                /* the id Java gave for SystemProperties.get */
static jfieldID g_f_sdk, g_f_width, g_f_height, g_f_dpi;         /* the fields of the Android level and of the screen */

static jobject jni_fixed_object(JNIEnv *env, jmethodID m, jobject r) {
    const char *fixed = NULL;
    if (!r)
        return r;
    if (g_devid[0] && m == g_devid_method) {
        fixed = g_devid;
        if (!g_devid_said++)
            say("jni: the engine asked Java for the device id, and is given the fixed one (sixteen characters, never written down)");
    } else if (g_profile.serial_n >= 0 && m == g_sysprop_method) {
        fixed = g_profile.serial;
        if (!g_profile_said++)
            say("jni: the engine asked Java for a system property, and is given the fixed one (a string of %d character(s))", g_profile.serial_n);
    }
    if (!fixed)
        return r;
    jobject f = TBL(env)->NewStringUTF(REAL(env), fixed);
    return f ? f : r;
}

/* What the engine read of the Android level or of the screen: written down (a number, and whose), and the fixed one
   where there is one */
static jint jni_fact(JNIEnv *env, jfieldID f, jint r, uintptr_t from) {
    static int said[4][2];                                        /* what was written down already: the phone's own, the fixed one */
    const char *name;
    int k, fixed = -1;
    if (f == g_f_sdk) {
        name = "Build$VERSION.SDK_INT", k = 0;
        if (g_profile.sdk > 0)
            fixed = g_profile.sdk;
    } else if (f == g_f_width) {
        name = "DisplayMetrics.widthPixels", k = 1;
        if (g_profile.width > 0)
            fixed = g_profile.width;
    } else if (f == g_f_height) {
        name = "DisplayMetrics.heightPixels", k = 2;
        if (g_profile.height > 0)
            fixed = g_profile.height;
    } else if (f == g_f_dpi) {
        name = "DisplayMetrics.densityDpi", k = 3;
        if (g_profile.dpi > 0)
            fixed = g_profile.dpi;
    } else
        return r;
    if (said[k][fixed >= 0]++ < 3)
        say("jni: the engine reads %s: %d (%s), from %s", name, fixed >= 0 ? fixed : r, fixed >= 0 ? "the fixed one" : "the phone's own", jni_from(from));
    return fixed >= 0 ? fixed : r;
}

/* the calls, written down: which method (by the name its id was given), what came back, and from where it was asked */
static void jni_called(JNIEnv *env, jmethodID m, const char *kind, const char *what, uintptr_t from) {
    char text[200];
    jni_text_of(g_jni_ids, g_jni_ids_n, m, text, sizeof text);
    if (key_trace((long)m))
        say("jni: call %s (%s) -> %s, from %s", text, kind, what, jni_from(from));
}

static void jni_called_v(JNIEnv *env, jmethodID m, const char *kind, uintptr_t from) {
    jni_called(env, m, kind, "nothing", from);
}

static void jni_called_L(JNIEnv *env, jmethodID m, const char *kind, long long v, uintptr_t from) {
    char what[48];
    snprintf(what, sizeof what, "a number of %lld", v);
    jni_called(env, m, kind, what, from);
}

static void jni_called_D(JNIEnv *env, jmethodID m, const char *kind, double v, uintptr_t from) {
    char what[48];
    snprintf(what, sizeof what, "a number of %.6g", v);
    jni_called(env, m, kind, what, from);
}

static void jni_called_O(JNIEnv *env, jmethodID m, const char *kind, jobject r, uintptr_t from) {
    char what[64];
    if (r && g_jni_string_class && !TBL(env)->ExceptionCheck(REAL(env)) && TBL(env)->IsInstanceOf(REAL(env), r, g_jni_string_class))
        snprintf(what, sizeof what, "a string of %d character(s)", (int)TBL(env)->GetStringUTFLength(REAL(env), (jstring)r));
    else
        snprintf(what, sizeof what, r ? "an object" : "nothing");
    jni_called(env, m, kind, what, from);
}

/* a string the engine makes for Java, or reads from Java: its length (and where it is an address on the web, that
   address up to its question mark) */
static void jni_string(JNIEnv *env, const char *s, const char *what, uintptr_t from) {
    char text[140];
    if (!s)
        snprintf(text, sizeof text, "nothing");
    else if (strncmp(s, "http", 4) == 0) {                      /* an address on the web: the host only (a key could sit in the rest) */
        const char *host = strstr(s, "://");
        host = host ? host + 3 : s + 4;
        const char *end = host;
        while (*end && *end != '/' && *end != '?' && *end != ':' && (size_t)(end - host) < 100)
            end++;
        snprintf(text, sizeof text, "an address on the web, on the host %.*s (%d character(s) in all)", (int)(end - host), host, (int)strlen(s));
    }
    else
        snprintf(text, sizeof text, "a string of %d character(s)", (int)strlen(s));
    if (key_trace((long)what))
        say("jni: %s: %s, from %s", what, text, jni_from(from));
}

static jclass wr_FindClass(JNIEnv *env, const char *name) {
    jclass r = TBL(env)->FindClass(REAL(env), name);
    if (r)
        jni_remember(g_jni_classes, &g_jni_classes_n, 64, r, name ? name : "?");
    if (key_trace(name ? name_key(name) : 1))
        say("jni: the class \"%s\"%s, from %s", name ? text_at(name) : "?", r ? "" : " (not found: a Java error is pending)", jni_from((uintptr_t)__builtin_return_address(0)));
    return r;
}

static jmethodID wr_GetMethodID(JNIEnv *env, jclass c, const char *name, const char *sig) {
    jmethodID r = TBL(env)->GetMethodID(REAL(env), c, name, sig);
    char cls[96], text[200];
    jni_text_of(g_jni_classes, g_jni_classes_n, c, cls, sizeof cls);
    snprintf(text, sizeof text, "%s.%s %s", cls, name ? name : "?", sig ? sig : "");
    if (r)
        jni_remember(g_jni_ids, &g_jni_ids_n, JNI_MAX_IDS, r, text);
    if (key_trace(name ? name_key(text) : 1))
        say("jni: the method %s%s, from %s", text, r ? "" : " (not found: a Java error is pending)", jni_from((uintptr_t)__builtin_return_address(0)));
    return r;
}

static jmethodID wr_GetStaticMethodID(JNIEnv *env, jclass c, const char *name, const char *sig) {
    jmethodID r = TBL(env)->GetStaticMethodID(REAL(env), c, name, sig);
    char cls[96], text[200];
    jni_text_of(g_jni_classes, g_jni_classes_n, c, cls, sizeof cls);
    snprintf(text, sizeof text, "%s.%s %s (static)", cls, name ? name : "?", sig ? sig : "");
    if (r) {
        jni_remember(g_jni_ids, &g_jni_ids_n, JNI_MAX_IDS, r, text);
        if (name && strcmp(name, "getString") == 0 && strncmp(cls, "android/provider/Settings$Secure", 32) == 0)
            g_devid_method = r;                                   /* the device id question */
        else if (name && strcmp(name, "get") == 0 && strcmp(cls, "android/os/SystemProperties") == 0)
            g_sysprop_method = r;                                 /* the engine asks for a property by name (the serial number's) */
    }
    if (key_trace(name ? name_key(text) : 1))
        say("jni: the method %s%s, from %s", text, r ? "" : " (not found: a Java error is pending)", jni_from((uintptr_t)__builtin_return_address(0)));
    return r;
}

static jfieldID wr_GetFieldID(JNIEnv *env, jclass c, const char *name, const char *sig) {
    jfieldID r = TBL(env)->GetFieldID(REAL(env), c, name, sig);
    char cls[96];
    jni_text_of(g_jni_classes, g_jni_classes_n, c, cls, sizeof cls);
    if (r && name && strcmp(cls, "android/util/DisplayMetrics") == 0) {   /* the screen: its fields are remembered, to answer for them */
        if (strcmp(name, "widthPixels") == 0)
            g_f_width = r;
        else if (strcmp(name, "heightPixels") == 0)
            g_f_height = r;
        else if (strcmp(name, "densityDpi") == 0)
            g_f_dpi = r;
    }
    if (key_trace(name ? name_key(name) : 1))
        say("jni: the field %s.%s %s%s, from %s", cls, name ? name : "?", sig ? sig : "", r ? "" : " (not found: a Java error is pending)", jni_from((uintptr_t)__builtin_return_address(0)));
    return r;
}

static jfieldID wr_GetStaticFieldID(JNIEnv *env, jclass c, const char *name, const char *sig) {
    jfieldID r = TBL(env)->GetStaticFieldID(REAL(env), c, name, sig);
    char cls[96];
    jni_text_of(g_jni_classes, g_jni_classes_n, c, cls, sizeof cls);
    if (r && name && strcmp(name, "SDK_INT") == 0 && strcmp(cls, "android/os/Build$VERSION") == 0)
        g_f_sdk = r;                                              /* the Android level */
    if (key_trace(name ? name_key(name) : 1))
        say("jni: the field %s.%s %s (static)%s, from %s", cls, name ? name : "?", sig ? sig : "", r ? "" : " (not found: a Java error is pending)", jni_from((uintptr_t)__builtin_return_address(0)));
    return r;
}

static jstring wr_NewStringUTF(JNIEnv *env, const char *s) {
    jstring r = TBL(env)->NewStringUTF(REAL(env), s);
    jni_string(env, s, "the engine makes a string for Java", (uintptr_t)__builtin_return_address(0));
    return r;
}

static const char *wr_GetStringUTFChars(JNIEnv *env, jstring s, jboolean *copy) {
    const char *r = TBL(env)->GetStringUTFChars(REAL(env), s, copy);
    jni_string(env, r, "the engine reads a string from Java", (uintptr_t)__builtin_return_address(0));
    return r;
}

static void wr_GetStringUTFRegion(JNIEnv *env, jstring s, jsize start, jsize n, char *buf) {
    TBL(env)->GetStringUTFRegion(REAL(env), s, start, n, buf);
    if (key_trace(3))
        say("jni: the engine reads %d character(s) of a string of Java (from the %dth)", (int)n, (int)start);
}

static jint wr_GetJavaVM(JNIEnv *env, JavaVM *vm) {
    if (vm)
        *vm = (JavaVM)g_jni_invoke;                                /* the JavaVM the engine is to have: its table is the shim's */
    return JNI_OK;
}

/* ---- the natives: each is given a small relay of its own on a page of the shim's: it keeps the arguments, asks for
   the thread's stand-in table, and hands the native that in place of Android's (the native goes back to Java itself) */
/* the relays of one registration: a fresh page, written, then made executable once (a page that holds relays is
   never written to again: a thread may be in one of them) */
struct jni_relays {
    uint32_t *page;
    size_t used, capacity;
};

static int jni_relays_begin(struct jni_relays *r, size_t count) {
    long ps = sysconf(_SC_PAGESIZE);
    size_t bytes = ((((count * 32) * 4) + (size_t)ps - 1) / (size_t)ps) * (size_t)ps;
    memset(r, 0, sizeof *r);
    r->page = mmap(NULL, bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (r->page == MAP_FAILED) {
        r->page = NULL;
        return 0;
    }
    r->capacity = bytes / 4;
    return 1;
}

static void jni_relays_end(struct jni_relays *r) {
    if (!r->page)
        return;
    __builtin___clear_cache((char *)r->page, (char *)(r->page + r->used));
    if (mprotect(r->page, r->capacity * 4, PROT_READ | PROT_EXEC) != 0) {
        say("jni: the page of the relays cannot be made executable: %s", strerror(errno));
        munmap(r->page, r->capacity * 4);
        r->page = NULL;
    }
}

/* One relay (30 words at most, on an even word: its two addresses lie 8-byte aligned): it keeps the arguments, asks
   for the thread's stand-in table, and hands the native that in place of Android's. */
static void *jni_relay(struct jni_relays *r, void *native) {
    if (!r->page || r->used + 32 > r->capacity)
        return native;                                            /* no room: the native is left as it is */
    if (r->used & 1)
        r->used++;
    uint32_t *c = r->page + r->used;
    r->used += 30;
    size_t w = 0;
#define P(x) (c[w++] = (uint32_t)(x))
#define STPX(a, b, off) P(0xA9000000u | ((unsigned)((off) / 8) << 15) | ((unsigned)(b) << 10) | (31u << 5) | (unsigned)(a))
#define LDPX(a, b, off) P(0xA9400000u | ((unsigned)((off) / 8) << 15) | ((unsigned)(b) << 10) | (31u << 5) | (unsigned)(a))
#define STPQ(a, off) P(0xAD000000u | ((unsigned)((off) / 16) << 15) | (((unsigned)(a) + 1) << 10) | (31u << 5) | (unsigned)(a))
#define LDPQ(a, off) P(0xAD400000u | ((unsigned)((off) / 16) << 15) | (((unsigned)(a) + 1) << 10) | (31u << 5) | (unsigned)(a))
    P(0xA9800000u | (0x66u << 15) | (30u << 10) | (31u << 5) | 29u);  /* stp x29, x30, [sp, #-208]! */
    P(0x910003FDu);                                               /* mov x29, sp */
    STPX(1, 2, 16); STPX(3, 4, 32); STPX(5, 6, 48); STPX(7, 8, 64);
    STPQ(0, 80); STPQ(2, 112); STPQ(4, 144); STPQ(6, 176);
    size_t at = w;
    P(0x58000000u | 16u);                                         /* ldr x16, the address of jni_fake_of (below) */
    P(0xD63F0000u | (16u << 5));                                  /* blr x16 */
    P(0xAA0003E9u);                                               /* mov x9, x0 */
    LDPX(1, 2, 16); LDPX(3, 4, 32); LDPX(5, 6, 48); LDPX(7, 8, 64);
    LDPQ(0, 80); LDPQ(2, 112); LDPQ(4, 144); LDPQ(6, 176);
    P(0xAA0903E0u);                                               /* mov x0, x9 */
    size_t at2 = w;
    P(0x58000000u | 16u);                                         /* ldr x16, the native's address (below) */
    P(0xA8C00000u | (0x1Au << 15) | (30u << 10) | (31u << 5) | 29u);   /* ldp x29, x30, [sp], #208 */
    P(0xD61F0200u);                                               /* br x16 */
    if (w & 1)
        P(0xD503201Fu);
    c[at] = 0x58000000u | ((unsigned)(w - at) << 5) | 16u;
    uint64_t fn = (uint64_t)(uintptr_t)&jni_fake_of;
    memcpy(&c[w], &fn, 8);
    w += 2;
    c[at2] = 0x58000000u | ((unsigned)(w - at2) << 5) | 16u;
    fn = (uint64_t)(uintptr_t)native;
    memcpy(&c[w], &fn, 8);
    w += 2;
#undef P
#undef STPX
#undef LDPX
#undef STPQ
#undef LDPQ
    __builtin___clear_cache((char *)c, (char *)(c + w));
    return c;
}

static const char *const DEFAULT_JNI_CLASSES[] = {"gloop"};               /* the engine's own class (com.roblox.gloop.Loader) */

static jint wr_RegisterNatives(JNIEnv *env, jclass c, const JNINativeMethod *methods, jint n) {
    char cls[96], wanted[64][64];
    int nw = 0;
    jni_text_of(g_jni_classes, g_jni_classes_n, c, cls, sizeof cls);
    read_names(TP(F_JNI_CLASSES), wanted, &nw, DEFAULT_JNI_CLASSES, (int)(sizeof DEFAULT_JNI_CLASSES / sizeof DEFAULT_JNI_CLASSES[0]));
    int relay = 0;
    for (int i = 0; i < nw; i++)
        relay |= strstr(cls, wanted[i]) != NULL;                 /* only the natives of the classes named are wrapped */
    JNINativeMethod wrapped[256];
    jint done = 0, relayed = 0, r = JNI_OK;
    for (jint base = 0; base < n && r == JNI_OK; base += 256) {   /* a piece of 256 at a time, as the stack holds */
        jint k = n - base < 256 ? n - base : 256;
        struct jni_relays relays = {NULL, 0, 0};                   /* nothing of it when the class is not to be relayed */
        int room = relay && jni_relays_begin(&relays, (size_t)k);
        for (jint i = 0; i < k; i++) {
            wrapped[i] = methods[base + i];
            wrapped[i].fnPtr = room ? jni_relay(&relays, methods[base + i].fnPtr) : methods[base + i].fnPtr;
            relayed += wrapped[i].fnPtr != methods[base + i].fnPtr;
            if (key_trace(name_key(methods[base + i].name ? methods[base + i].name : "")))
                say("jni: the engine registers the native \"%s\" %s of %s", methods[base + i].name ? methods[base + i].name : "?",
                    methods[base + i].signature ? methods[base + i].signature : "", cls);
        }
        jni_relays_end(&relays);                                  /* the relays can be run before Java is told of them */
        r = TBL(env)->RegisterNatives(REAL(env), c, wrapped, k);
        done += k;
    }
    say("jni: %d native(s) of %s registered%s", (int)done, cls, !relay ? "" : relayed == n ? "; Java's call hands each the shim's table" : "; the shim's table could not be put in their way");
    return r;
}

static jint wr_vm_GetEnv(JavaVM *vm, void **penv, jint version) {
    jint r = g_jni_real_invoke->GetEnv(g_jni_real_vm, penv, version);
    if (key_trace(1))
        say("jni: the engine asks for the table of its thread (GetEnv 0x%x) -> %d", (unsigned)version, (int)r);
    if (r == JNI_OK && penv && *penv)
        *penv = (void *)jni_fake_of((JNIEnv *)*penv);
    return r;
}

static jint wr_vm_AttachCurrentThread(JavaVM *vm, JNIEnv **penv, void *args) {
    jint r = g_jni_real_invoke->AttachCurrentThread(g_jni_real_vm, penv, args);
    if (key_trace(2))
        say("jni: the engine attaches one of its threads to Java -> %d", (int)r);
    if (r == JNI_OK && penv && *penv)
        *penv = jni_fake_of(*penv);
    return r;
}

static jint wr_vm_AttachCurrentThreadAsDaemon(JavaVM *vm, JNIEnv **penv, void *args) {
    jint r = g_jni_real_invoke->AttachCurrentThreadAsDaemon(g_jni_real_vm, penv, args);
    if (key_trace(3))
        say("jni: the engine attaches one of its threads to Java (a daemon) -> %d", (int)r);
    if (r == JNI_OK && penv && *penv)
        *penv = jni_fake_of(*penv);
    return r;
}

/* The wrappers of the calls: the three forms of each, for the ten types. They do what the engine asked for with the
   thread's real table, and write the call down (jni_called_*). */
static jobject wr_CallObjectMethodV(JNIEnv *env, jobject o, jmethodID m, va_list ap) { jobject r = TBL(env)->CallObjectMethodV(REAL(env), o, m, ap); jni_called_O(env, m, "CallObjectMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jobject wr_CallObjectMethodA(JNIEnv *env, jobject o, jmethodID m, const jvalue *a) { jobject r = TBL(env)->CallObjectMethodA(REAL(env), o, m, a); jni_called_O(env, m, "CallObjectMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jobject wr_CallObjectMethod(JNIEnv *env, jobject o, jmethodID m, ...) { va_list ap; jobject r; va_start(ap, m); r = TBL(env)->CallObjectMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_O(env, m, "CallObjectMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jboolean wr_CallBooleanMethodV(JNIEnv *env, jobject o, jmethodID m, va_list ap) { jboolean r = TBL(env)->CallBooleanMethodV(REAL(env), o, m, ap); jni_called_L(env, m, "CallBooleanMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jboolean wr_CallBooleanMethodA(JNIEnv *env, jobject o, jmethodID m, const jvalue *a) { jboolean r = TBL(env)->CallBooleanMethodA(REAL(env), o, m, a); jni_called_L(env, m, "CallBooleanMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jboolean wr_CallBooleanMethod(JNIEnv *env, jobject o, jmethodID m, ...) { va_list ap; jboolean r; va_start(ap, m); r = TBL(env)->CallBooleanMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_L(env, m, "CallBooleanMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jbyte wr_CallByteMethodV(JNIEnv *env, jobject o, jmethodID m, va_list ap) { jbyte r = TBL(env)->CallByteMethodV(REAL(env), o, m, ap); jni_called_L(env, m, "CallByteMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jbyte wr_CallByteMethodA(JNIEnv *env, jobject o, jmethodID m, const jvalue *a) { jbyte r = TBL(env)->CallByteMethodA(REAL(env), o, m, a); jni_called_L(env, m, "CallByteMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jbyte wr_CallByteMethod(JNIEnv *env, jobject o, jmethodID m, ...) { va_list ap; jbyte r; va_start(ap, m); r = TBL(env)->CallByteMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_L(env, m, "CallByteMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jchar wr_CallCharMethodV(JNIEnv *env, jobject o, jmethodID m, va_list ap) { jchar r = TBL(env)->CallCharMethodV(REAL(env), o, m, ap); jni_called_L(env, m, "CallCharMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jchar wr_CallCharMethodA(JNIEnv *env, jobject o, jmethodID m, const jvalue *a) { jchar r = TBL(env)->CallCharMethodA(REAL(env), o, m, a); jni_called_L(env, m, "CallCharMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jchar wr_CallCharMethod(JNIEnv *env, jobject o, jmethodID m, ...) { va_list ap; jchar r; va_start(ap, m); r = TBL(env)->CallCharMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_L(env, m, "CallCharMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jshort wr_CallShortMethodV(JNIEnv *env, jobject o, jmethodID m, va_list ap) { jshort r = TBL(env)->CallShortMethodV(REAL(env), o, m, ap); jni_called_L(env, m, "CallShortMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jshort wr_CallShortMethodA(JNIEnv *env, jobject o, jmethodID m, const jvalue *a) { jshort r = TBL(env)->CallShortMethodA(REAL(env), o, m, a); jni_called_L(env, m, "CallShortMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jshort wr_CallShortMethod(JNIEnv *env, jobject o, jmethodID m, ...) { va_list ap; jshort r; va_start(ap, m); r = TBL(env)->CallShortMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_L(env, m, "CallShortMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jint wr_CallIntMethodV(JNIEnv *env, jobject o, jmethodID m, va_list ap) { jint r = TBL(env)->CallIntMethodV(REAL(env), o, m, ap); jni_called_L(env, m, "CallIntMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jint wr_CallIntMethodA(JNIEnv *env, jobject o, jmethodID m, const jvalue *a) { jint r = TBL(env)->CallIntMethodA(REAL(env), o, m, a); jni_called_L(env, m, "CallIntMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jint wr_CallIntMethod(JNIEnv *env, jobject o, jmethodID m, ...) { va_list ap; jint r; va_start(ap, m); r = TBL(env)->CallIntMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_L(env, m, "CallIntMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jlong wr_CallLongMethodV(JNIEnv *env, jobject o, jmethodID m, va_list ap) { jlong r = TBL(env)->CallLongMethodV(REAL(env), o, m, ap); jni_called_L(env, m, "CallLongMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jlong wr_CallLongMethodA(JNIEnv *env, jobject o, jmethodID m, const jvalue *a) { jlong r = TBL(env)->CallLongMethodA(REAL(env), o, m, a); jni_called_L(env, m, "CallLongMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jlong wr_CallLongMethod(JNIEnv *env, jobject o, jmethodID m, ...) { va_list ap; jlong r; va_start(ap, m); r = TBL(env)->CallLongMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_L(env, m, "CallLongMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jfloat wr_CallFloatMethodV(JNIEnv *env, jobject o, jmethodID m, va_list ap) { jfloat r = TBL(env)->CallFloatMethodV(REAL(env), o, m, ap); jni_called_D(env, m, "CallFloatMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jfloat wr_CallFloatMethodA(JNIEnv *env, jobject o, jmethodID m, const jvalue *a) { jfloat r = TBL(env)->CallFloatMethodA(REAL(env), o, m, a); jni_called_D(env, m, "CallFloatMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jfloat wr_CallFloatMethod(JNIEnv *env, jobject o, jmethodID m, ...) { va_list ap; jfloat r; va_start(ap, m); r = TBL(env)->CallFloatMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_D(env, m, "CallFloatMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jdouble wr_CallDoubleMethodV(JNIEnv *env, jobject o, jmethodID m, va_list ap) { jdouble r = TBL(env)->CallDoubleMethodV(REAL(env), o, m, ap); jni_called_D(env, m, "CallDoubleMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jdouble wr_CallDoubleMethodA(JNIEnv *env, jobject o, jmethodID m, const jvalue *a) { jdouble r = TBL(env)->CallDoubleMethodA(REAL(env), o, m, a); jni_called_D(env, m, "CallDoubleMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jdouble wr_CallDoubleMethod(JNIEnv *env, jobject o, jmethodID m, ...) { va_list ap; jdouble r; va_start(ap, m); r = TBL(env)->CallDoubleMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_D(env, m, "CallDoubleMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static void wr_CallVoidMethodV(JNIEnv *env, jobject o, jmethodID m, va_list ap) { TBL(env)->CallVoidMethodV(REAL(env), o, m, ap); jni_called_v(env, m, "CallVoidMethod", (uintptr_t)__builtin_return_address(0)); }
static void wr_CallVoidMethodA(JNIEnv *env, jobject o, jmethodID m, const jvalue *a) { TBL(env)->CallVoidMethodA(REAL(env), o, m, a); jni_called_v(env, m, "CallVoidMethod", (uintptr_t)__builtin_return_address(0)); }
static void wr_CallVoidMethod(JNIEnv *env, jobject o, jmethodID m, ...) { va_list ap; va_start(ap, m); TBL(env)->CallVoidMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_v(env, m, "CallVoidMethod", (uintptr_t)__builtin_return_address(0)); }

static jobject wr_CallStaticObjectMethodV(JNIEnv *env, jclass o, jmethodID m, va_list ap) { jobject r = jni_fixed_object(env, m, TBL(env)->CallStaticObjectMethodV(REAL(env), o, m, ap)); jni_called_O(env, m, "CallStaticObjectMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jobject wr_CallStaticObjectMethodA(JNIEnv *env, jclass o, jmethodID m, const jvalue *a) { jobject r = jni_fixed_object(env, m, TBL(env)->CallStaticObjectMethodA(REAL(env), o, m, a)); jni_called_O(env, m, "CallStaticObjectMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jobject wr_CallStaticObjectMethod(JNIEnv *env, jclass o, jmethodID m, ...) { va_list ap; jobject r; va_start(ap, m); r = jni_fixed_object(env, m, TBL(env)->CallStaticObjectMethodV(REAL(env), o, m, ap)); va_end(ap); jni_called_O(env, m, "CallStaticObjectMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jboolean wr_CallStaticBooleanMethodV(JNIEnv *env, jclass o, jmethodID m, va_list ap) { jboolean r = TBL(env)->CallStaticBooleanMethodV(REAL(env), o, m, ap); jni_called_L(env, m, "CallStaticBooleanMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jboolean wr_CallStaticBooleanMethodA(JNIEnv *env, jclass o, jmethodID m, const jvalue *a) { jboolean r = TBL(env)->CallStaticBooleanMethodA(REAL(env), o, m, a); jni_called_L(env, m, "CallStaticBooleanMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jboolean wr_CallStaticBooleanMethod(JNIEnv *env, jclass o, jmethodID m, ...) { va_list ap; jboolean r; va_start(ap, m); r = TBL(env)->CallStaticBooleanMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_L(env, m, "CallStaticBooleanMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jbyte wr_CallStaticByteMethodV(JNIEnv *env, jclass o, jmethodID m, va_list ap) { jbyte r = TBL(env)->CallStaticByteMethodV(REAL(env), o, m, ap); jni_called_L(env, m, "CallStaticByteMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jbyte wr_CallStaticByteMethodA(JNIEnv *env, jclass o, jmethodID m, const jvalue *a) { jbyte r = TBL(env)->CallStaticByteMethodA(REAL(env), o, m, a); jni_called_L(env, m, "CallStaticByteMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jbyte wr_CallStaticByteMethod(JNIEnv *env, jclass o, jmethodID m, ...) { va_list ap; jbyte r; va_start(ap, m); r = TBL(env)->CallStaticByteMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_L(env, m, "CallStaticByteMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jchar wr_CallStaticCharMethodV(JNIEnv *env, jclass o, jmethodID m, va_list ap) { jchar r = TBL(env)->CallStaticCharMethodV(REAL(env), o, m, ap); jni_called_L(env, m, "CallStaticCharMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jchar wr_CallStaticCharMethodA(JNIEnv *env, jclass o, jmethodID m, const jvalue *a) { jchar r = TBL(env)->CallStaticCharMethodA(REAL(env), o, m, a); jni_called_L(env, m, "CallStaticCharMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jchar wr_CallStaticCharMethod(JNIEnv *env, jclass o, jmethodID m, ...) { va_list ap; jchar r; va_start(ap, m); r = TBL(env)->CallStaticCharMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_L(env, m, "CallStaticCharMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jshort wr_CallStaticShortMethodV(JNIEnv *env, jclass o, jmethodID m, va_list ap) { jshort r = TBL(env)->CallStaticShortMethodV(REAL(env), o, m, ap); jni_called_L(env, m, "CallStaticShortMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jshort wr_CallStaticShortMethodA(JNIEnv *env, jclass o, jmethodID m, const jvalue *a) { jshort r = TBL(env)->CallStaticShortMethodA(REAL(env), o, m, a); jni_called_L(env, m, "CallStaticShortMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jshort wr_CallStaticShortMethod(JNIEnv *env, jclass o, jmethodID m, ...) { va_list ap; jshort r; va_start(ap, m); r = TBL(env)->CallStaticShortMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_L(env, m, "CallStaticShortMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jint wr_CallStaticIntMethodV(JNIEnv *env, jclass o, jmethodID m, va_list ap) { jint r = TBL(env)->CallStaticIntMethodV(REAL(env), o, m, ap); jni_called_L(env, m, "CallStaticIntMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jint wr_CallStaticIntMethodA(JNIEnv *env, jclass o, jmethodID m, const jvalue *a) { jint r = TBL(env)->CallStaticIntMethodA(REAL(env), o, m, a); jni_called_L(env, m, "CallStaticIntMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jint wr_CallStaticIntMethod(JNIEnv *env, jclass o, jmethodID m, ...) { va_list ap; jint r; va_start(ap, m); r = TBL(env)->CallStaticIntMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_L(env, m, "CallStaticIntMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jlong wr_CallStaticLongMethodV(JNIEnv *env, jclass o, jmethodID m, va_list ap) { jlong r = TBL(env)->CallStaticLongMethodV(REAL(env), o, m, ap); jni_called_L(env, m, "CallStaticLongMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jlong wr_CallStaticLongMethodA(JNIEnv *env, jclass o, jmethodID m, const jvalue *a) { jlong r = TBL(env)->CallStaticLongMethodA(REAL(env), o, m, a); jni_called_L(env, m, "CallStaticLongMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jlong wr_CallStaticLongMethod(JNIEnv *env, jclass o, jmethodID m, ...) { va_list ap; jlong r; va_start(ap, m); r = TBL(env)->CallStaticLongMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_L(env, m, "CallStaticLongMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jfloat wr_CallStaticFloatMethodV(JNIEnv *env, jclass o, jmethodID m, va_list ap) { jfloat r = TBL(env)->CallStaticFloatMethodV(REAL(env), o, m, ap); jni_called_D(env, m, "CallStaticFloatMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jfloat wr_CallStaticFloatMethodA(JNIEnv *env, jclass o, jmethodID m, const jvalue *a) { jfloat r = TBL(env)->CallStaticFloatMethodA(REAL(env), o, m, a); jni_called_D(env, m, "CallStaticFloatMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jfloat wr_CallStaticFloatMethod(JNIEnv *env, jclass o, jmethodID m, ...) { va_list ap; jfloat r; va_start(ap, m); r = TBL(env)->CallStaticFloatMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_D(env, m, "CallStaticFloatMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jdouble wr_CallStaticDoubleMethodV(JNIEnv *env, jclass o, jmethodID m, va_list ap) { jdouble r = TBL(env)->CallStaticDoubleMethodV(REAL(env), o, m, ap); jni_called_D(env, m, "CallStaticDoubleMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jdouble wr_CallStaticDoubleMethodA(JNIEnv *env, jclass o, jmethodID m, const jvalue *a) { jdouble r = TBL(env)->CallStaticDoubleMethodA(REAL(env), o, m, a); jni_called_D(env, m, "CallStaticDoubleMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jdouble wr_CallStaticDoubleMethod(JNIEnv *env, jclass o, jmethodID m, ...) { va_list ap; jdouble r; va_start(ap, m); r = TBL(env)->CallStaticDoubleMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_D(env, m, "CallStaticDoubleMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static void wr_CallStaticVoidMethodV(JNIEnv *env, jclass o, jmethodID m, va_list ap) { TBL(env)->CallStaticVoidMethodV(REAL(env), o, m, ap); jni_called_v(env, m, "CallStaticVoidMethod", (uintptr_t)__builtin_return_address(0)); }
static void wr_CallStaticVoidMethodA(JNIEnv *env, jclass o, jmethodID m, const jvalue *a) { TBL(env)->CallStaticVoidMethodA(REAL(env), o, m, a); jni_called_v(env, m, "CallStaticVoidMethod", (uintptr_t)__builtin_return_address(0)); }
static void wr_CallStaticVoidMethod(JNIEnv *env, jclass o, jmethodID m, ...) { va_list ap; va_start(ap, m); TBL(env)->CallStaticVoidMethodV(REAL(env), o, m, ap); va_end(ap); jni_called_v(env, m, "CallStaticVoidMethod", (uintptr_t)__builtin_return_address(0)); }

static jobject wr_CallNonvirtualObjectMethodV(JNIEnv *env, jobject o, jclass c, jmethodID m, va_list ap) { jobject r = TBL(env)->CallNonvirtualObjectMethodV(REAL(env), o, c, m, ap); jni_called_O(env, m, "CallNonvirtualObjectMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jobject wr_CallNonvirtualObjectMethodA(JNIEnv *env, jobject o, jclass c, jmethodID m, const jvalue *a) { jobject r = TBL(env)->CallNonvirtualObjectMethodA(REAL(env), o, c, m, a); jni_called_O(env, m, "CallNonvirtualObjectMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jobject wr_CallNonvirtualObjectMethod(JNIEnv *env, jobject o, jclass c, jmethodID m, ...) { va_list ap; jobject r; va_start(ap, m); r = TBL(env)->CallNonvirtualObjectMethodV(REAL(env), o, c, m, ap); va_end(ap); jni_called_O(env, m, "CallNonvirtualObjectMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jboolean wr_CallNonvirtualBooleanMethodV(JNIEnv *env, jobject o, jclass c, jmethodID m, va_list ap) { jboolean r = TBL(env)->CallNonvirtualBooleanMethodV(REAL(env), o, c, m, ap); jni_called_L(env, m, "CallNonvirtualBooleanMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jboolean wr_CallNonvirtualBooleanMethodA(JNIEnv *env, jobject o, jclass c, jmethodID m, const jvalue *a) { jboolean r = TBL(env)->CallNonvirtualBooleanMethodA(REAL(env), o, c, m, a); jni_called_L(env, m, "CallNonvirtualBooleanMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jboolean wr_CallNonvirtualBooleanMethod(JNIEnv *env, jobject o, jclass c, jmethodID m, ...) { va_list ap; jboolean r; va_start(ap, m); r = TBL(env)->CallNonvirtualBooleanMethodV(REAL(env), o, c, m, ap); va_end(ap); jni_called_L(env, m, "CallNonvirtualBooleanMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jbyte wr_CallNonvirtualByteMethodV(JNIEnv *env, jobject o, jclass c, jmethodID m, va_list ap) { jbyte r = TBL(env)->CallNonvirtualByteMethodV(REAL(env), o, c, m, ap); jni_called_L(env, m, "CallNonvirtualByteMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jbyte wr_CallNonvirtualByteMethodA(JNIEnv *env, jobject o, jclass c, jmethodID m, const jvalue *a) { jbyte r = TBL(env)->CallNonvirtualByteMethodA(REAL(env), o, c, m, a); jni_called_L(env, m, "CallNonvirtualByteMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jbyte wr_CallNonvirtualByteMethod(JNIEnv *env, jobject o, jclass c, jmethodID m, ...) { va_list ap; jbyte r; va_start(ap, m); r = TBL(env)->CallNonvirtualByteMethodV(REAL(env), o, c, m, ap); va_end(ap); jni_called_L(env, m, "CallNonvirtualByteMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jchar wr_CallNonvirtualCharMethodV(JNIEnv *env, jobject o, jclass c, jmethodID m, va_list ap) { jchar r = TBL(env)->CallNonvirtualCharMethodV(REAL(env), o, c, m, ap); jni_called_L(env, m, "CallNonvirtualCharMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jchar wr_CallNonvirtualCharMethodA(JNIEnv *env, jobject o, jclass c, jmethodID m, const jvalue *a) { jchar r = TBL(env)->CallNonvirtualCharMethodA(REAL(env), o, c, m, a); jni_called_L(env, m, "CallNonvirtualCharMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jchar wr_CallNonvirtualCharMethod(JNIEnv *env, jobject o, jclass c, jmethodID m, ...) { va_list ap; jchar r; va_start(ap, m); r = TBL(env)->CallNonvirtualCharMethodV(REAL(env), o, c, m, ap); va_end(ap); jni_called_L(env, m, "CallNonvirtualCharMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jshort wr_CallNonvirtualShortMethodV(JNIEnv *env, jobject o, jclass c, jmethodID m, va_list ap) { jshort r = TBL(env)->CallNonvirtualShortMethodV(REAL(env), o, c, m, ap); jni_called_L(env, m, "CallNonvirtualShortMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jshort wr_CallNonvirtualShortMethodA(JNIEnv *env, jobject o, jclass c, jmethodID m, const jvalue *a) { jshort r = TBL(env)->CallNonvirtualShortMethodA(REAL(env), o, c, m, a); jni_called_L(env, m, "CallNonvirtualShortMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jshort wr_CallNonvirtualShortMethod(JNIEnv *env, jobject o, jclass c, jmethodID m, ...) { va_list ap; jshort r; va_start(ap, m); r = TBL(env)->CallNonvirtualShortMethodV(REAL(env), o, c, m, ap); va_end(ap); jni_called_L(env, m, "CallNonvirtualShortMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jint wr_CallNonvirtualIntMethodV(JNIEnv *env, jobject o, jclass c, jmethodID m, va_list ap) { jint r = TBL(env)->CallNonvirtualIntMethodV(REAL(env), o, c, m, ap); jni_called_L(env, m, "CallNonvirtualIntMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jint wr_CallNonvirtualIntMethodA(JNIEnv *env, jobject o, jclass c, jmethodID m, const jvalue *a) { jint r = TBL(env)->CallNonvirtualIntMethodA(REAL(env), o, c, m, a); jni_called_L(env, m, "CallNonvirtualIntMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jint wr_CallNonvirtualIntMethod(JNIEnv *env, jobject o, jclass c, jmethodID m, ...) { va_list ap; jint r; va_start(ap, m); r = TBL(env)->CallNonvirtualIntMethodV(REAL(env), o, c, m, ap); va_end(ap); jni_called_L(env, m, "CallNonvirtualIntMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jlong wr_CallNonvirtualLongMethodV(JNIEnv *env, jobject o, jclass c, jmethodID m, va_list ap) { jlong r = TBL(env)->CallNonvirtualLongMethodV(REAL(env), o, c, m, ap); jni_called_L(env, m, "CallNonvirtualLongMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jlong wr_CallNonvirtualLongMethodA(JNIEnv *env, jobject o, jclass c, jmethodID m, const jvalue *a) { jlong r = TBL(env)->CallNonvirtualLongMethodA(REAL(env), o, c, m, a); jni_called_L(env, m, "CallNonvirtualLongMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jlong wr_CallNonvirtualLongMethod(JNIEnv *env, jobject o, jclass c, jmethodID m, ...) { va_list ap; jlong r; va_start(ap, m); r = TBL(env)->CallNonvirtualLongMethodV(REAL(env), o, c, m, ap); va_end(ap); jni_called_L(env, m, "CallNonvirtualLongMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jfloat wr_CallNonvirtualFloatMethodV(JNIEnv *env, jobject o, jclass c, jmethodID m, va_list ap) { jfloat r = TBL(env)->CallNonvirtualFloatMethodV(REAL(env), o, c, m, ap); jni_called_D(env, m, "CallNonvirtualFloatMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jfloat wr_CallNonvirtualFloatMethodA(JNIEnv *env, jobject o, jclass c, jmethodID m, const jvalue *a) { jfloat r = TBL(env)->CallNonvirtualFloatMethodA(REAL(env), o, c, m, a); jni_called_D(env, m, "CallNonvirtualFloatMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jfloat wr_CallNonvirtualFloatMethod(JNIEnv *env, jobject o, jclass c, jmethodID m, ...) { va_list ap; jfloat r; va_start(ap, m); r = TBL(env)->CallNonvirtualFloatMethodV(REAL(env), o, c, m, ap); va_end(ap); jni_called_D(env, m, "CallNonvirtualFloatMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static jdouble wr_CallNonvirtualDoubleMethodV(JNIEnv *env, jobject o, jclass c, jmethodID m, va_list ap) { jdouble r = TBL(env)->CallNonvirtualDoubleMethodV(REAL(env), o, c, m, ap); jni_called_D(env, m, "CallNonvirtualDoubleMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jdouble wr_CallNonvirtualDoubleMethodA(JNIEnv *env, jobject o, jclass c, jmethodID m, const jvalue *a) { jdouble r = TBL(env)->CallNonvirtualDoubleMethodA(REAL(env), o, c, m, a); jni_called_D(env, m, "CallNonvirtualDoubleMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }
static jdouble wr_CallNonvirtualDoubleMethod(JNIEnv *env, jobject o, jclass c, jmethodID m, ...) { va_list ap; jdouble r; va_start(ap, m); r = TBL(env)->CallNonvirtualDoubleMethodV(REAL(env), o, c, m, ap); va_end(ap); jni_called_D(env, m, "CallNonvirtualDoubleMethod", r, (uintptr_t)__builtin_return_address(0)); return r; }

static void wr_CallNonvirtualVoidMethodV(JNIEnv *env, jobject o, jclass c, jmethodID m, va_list ap) { TBL(env)->CallNonvirtualVoidMethodV(REAL(env), o, c, m, ap); jni_called_v(env, m, "CallNonvirtualVoidMethod", (uintptr_t)__builtin_return_address(0)); }
static void wr_CallNonvirtualVoidMethodA(JNIEnv *env, jobject o, jclass c, jmethodID m, const jvalue *a) { TBL(env)->CallNonvirtualVoidMethodA(REAL(env), o, c, m, a); jni_called_v(env, m, "CallNonvirtualVoidMethod", (uintptr_t)__builtin_return_address(0)); }
static void wr_CallNonvirtualVoidMethod(JNIEnv *env, jobject o, jclass c, jmethodID m, ...) { va_list ap; va_start(ap, m); TBL(env)->CallNonvirtualVoidMethodV(REAL(env), o, c, m, ap); va_end(ap); jni_called_v(env, m, "CallNonvirtualVoidMethod", (uintptr_t)__builtin_return_address(0)); }


static jint wr_vm_DetachCurrentThread(JavaVM *vm) {
    return g_jni_real_invoke->DetachCurrentThread(g_jni_real_vm);
}

static jint wr_vm_DestroyJavaVM(JavaVM *vm) {
    return g_jni_real_invoke->DestroyJavaVM(g_jni_real_vm);
}

/* The shim's table: Android's with the places replaced (done once, when the first real table is seen) */
/* The rest of the table: each does what the engine asked for with the thread's real table, and says nothing. */
static jint fwd_GetVersion(JNIEnv *env) { return TBL(env)->GetVersion(REAL(env)); }
static jclass fwd_DefineClass(JNIEnv *env, const char *a0, jobject a1, const jbyte *a2, jsize a3) { return TBL(env)->DefineClass(REAL(env), a0, a1, a2, a3); }
static jmethodID fwd_FromReflectedMethod(JNIEnv *env, jobject a0) { return TBL(env)->FromReflectedMethod(REAL(env), a0); }
static jfieldID fwd_FromReflectedField(JNIEnv *env, jobject a0) { return TBL(env)->FromReflectedField(REAL(env), a0); }
static jobject fwd_ToReflectedMethod(JNIEnv *env, jclass a0, jmethodID a1, jboolean a2) { return TBL(env)->ToReflectedMethod(REAL(env), a0, a1, a2); }
static jclass fwd_GetSuperclass(JNIEnv *env, jclass a0) { return TBL(env)->GetSuperclass(REAL(env), a0); }
static jboolean fwd_IsAssignableFrom(JNIEnv *env, jclass a0, jclass a1) { return TBL(env)->IsAssignableFrom(REAL(env), a0, a1); }
static jobject fwd_ToReflectedField(JNIEnv *env, jclass a0, jfieldID a1, jboolean a2) { return TBL(env)->ToReflectedField(REAL(env), a0, a1, a2); }
static jint fwd_Throw(JNIEnv *env, jthrowable a0) { return TBL(env)->Throw(REAL(env), a0); }
static jint fwd_ThrowNew(JNIEnv *env, jclass a0, const char *a1) { return TBL(env)->ThrowNew(REAL(env), a0, a1); }
static jthrowable fwd_ExceptionOccurred(JNIEnv *env) { return TBL(env)->ExceptionOccurred(REAL(env)); }
static void fwd_ExceptionDescribe(JNIEnv *env) { TBL(env)->ExceptionDescribe(REAL(env)); }
static void fwd_ExceptionClear(JNIEnv *env) { TBL(env)->ExceptionClear(REAL(env)); }
static void fwd_FatalError(JNIEnv *env, const char *a0) { TBL(env)->FatalError(REAL(env), a0); }
static jint fwd_PushLocalFrame(JNIEnv *env, jint a0) { return TBL(env)->PushLocalFrame(REAL(env), a0); }
static jobject fwd_PopLocalFrame(JNIEnv *env, jobject a0) { return TBL(env)->PopLocalFrame(REAL(env), a0); }
static jobject fwd_NewGlobalRef(JNIEnv *env, jobject a0) { return TBL(env)->NewGlobalRef(REAL(env), a0); }
static void fwd_DeleteGlobalRef(JNIEnv *env, jobject a0) { TBL(env)->DeleteGlobalRef(REAL(env), a0); }
static void fwd_DeleteLocalRef(JNIEnv *env, jobject a0) { TBL(env)->DeleteLocalRef(REAL(env), a0); }
static jboolean fwd_IsSameObject(JNIEnv *env, jobject a0, jobject a1) { return TBL(env)->IsSameObject(REAL(env), a0, a1); }
static jobject fwd_NewLocalRef(JNIEnv *env, jobject a0) { return TBL(env)->NewLocalRef(REAL(env), a0); }
static jint fwd_EnsureLocalCapacity(JNIEnv *env, jint a0) { return TBL(env)->EnsureLocalCapacity(REAL(env), a0); }
static jobject fwd_AllocObject(JNIEnv *env, jclass a0) { return TBL(env)->AllocObject(REAL(env), a0); }
static jobject fwd_NewObject(JNIEnv *env, jclass c, jmethodID m, ...) { va_list ap; va_start(ap, m); jobject r = TBL(env)->NewObjectV(REAL(env), c, m, ap); va_end(ap); return r; }
static jobject fwd_NewObjectV(JNIEnv *env, jclass a0, jmethodID a1, va_list a2) { return TBL(env)->NewObjectV(REAL(env), a0, a1, a2); }
static jobject fwd_NewObjectA(JNIEnv *env, jclass a0, jmethodID a1, const jvalue *a2) { return TBL(env)->NewObjectA(REAL(env), a0, a1, a2); }
static jclass fwd_GetObjectClass(JNIEnv *env, jobject a0) { return TBL(env)->GetObjectClass(REAL(env), a0); }
static jboolean fwd_IsInstanceOf(JNIEnv *env, jobject a0, jclass a1) { return TBL(env)->IsInstanceOf(REAL(env), a0, a1); }
static jobject fwd_GetObjectField(JNIEnv *env, jobject a0, jfieldID a1) { return TBL(env)->GetObjectField(REAL(env), a0, a1); }
static jboolean fwd_GetBooleanField(JNIEnv *env, jobject a0, jfieldID a1) { return TBL(env)->GetBooleanField(REAL(env), a0, a1); }
static jbyte fwd_GetByteField(JNIEnv *env, jobject a0, jfieldID a1) { return TBL(env)->GetByteField(REAL(env), a0, a1); }
static jchar fwd_GetCharField(JNIEnv *env, jobject a0, jfieldID a1) { return TBL(env)->GetCharField(REAL(env), a0, a1); }
static jshort fwd_GetShortField(JNIEnv *env, jobject a0, jfieldID a1) { return TBL(env)->GetShortField(REAL(env), a0, a1); }
static jint fwd_GetIntField(JNIEnv *env, jobject a0, jfieldID a1) {
    return jni_fact(env, a1, TBL(env)->GetIntField(REAL(env), a0, a1), (uintptr_t)__builtin_return_address(0));
}
static jlong fwd_GetLongField(JNIEnv *env, jobject a0, jfieldID a1) { return TBL(env)->GetLongField(REAL(env), a0, a1); }
static jfloat fwd_GetFloatField(JNIEnv *env, jobject a0, jfieldID a1) { return TBL(env)->GetFloatField(REAL(env), a0, a1); }
static jdouble fwd_GetDoubleField(JNIEnv *env, jobject a0, jfieldID a1) { return TBL(env)->GetDoubleField(REAL(env), a0, a1); }
static void fwd_SetObjectField(JNIEnv *env, jobject a0, jfieldID a1, jobject a2) { TBL(env)->SetObjectField(REAL(env), a0, a1, a2); }
static void fwd_SetBooleanField(JNIEnv *env, jobject a0, jfieldID a1, jboolean a2) { TBL(env)->SetBooleanField(REAL(env), a0, a1, a2); }
static void fwd_SetByteField(JNIEnv *env, jobject a0, jfieldID a1, jbyte a2) { TBL(env)->SetByteField(REAL(env), a0, a1, a2); }
static void fwd_SetCharField(JNIEnv *env, jobject a0, jfieldID a1, jchar a2) { TBL(env)->SetCharField(REAL(env), a0, a1, a2); }
static void fwd_SetShortField(JNIEnv *env, jobject a0, jfieldID a1, jshort a2) { TBL(env)->SetShortField(REAL(env), a0, a1, a2); }
static void fwd_SetIntField(JNIEnv *env, jobject a0, jfieldID a1, jint a2) { TBL(env)->SetIntField(REAL(env), a0, a1, a2); }
static void fwd_SetLongField(JNIEnv *env, jobject a0, jfieldID a1, jlong a2) { TBL(env)->SetLongField(REAL(env), a0, a1, a2); }
static void fwd_SetFloatField(JNIEnv *env, jobject a0, jfieldID a1, jfloat a2) { TBL(env)->SetFloatField(REAL(env), a0, a1, a2); }
static void fwd_SetDoubleField(JNIEnv *env, jobject a0, jfieldID a1, jdouble a2) { TBL(env)->SetDoubleField(REAL(env), a0, a1, a2); }
static jobject fwd_GetStaticObjectField(JNIEnv *env, jclass a0, jfieldID a1) { return TBL(env)->GetStaticObjectField(REAL(env), a0, a1); }
static jboolean fwd_GetStaticBooleanField(JNIEnv *env, jclass a0, jfieldID a1) { return TBL(env)->GetStaticBooleanField(REAL(env), a0, a1); }
static jbyte fwd_GetStaticByteField(JNIEnv *env, jclass a0, jfieldID a1) { return TBL(env)->GetStaticByteField(REAL(env), a0, a1); }
static jchar fwd_GetStaticCharField(JNIEnv *env, jclass a0, jfieldID a1) { return TBL(env)->GetStaticCharField(REAL(env), a0, a1); }
static jshort fwd_GetStaticShortField(JNIEnv *env, jclass a0, jfieldID a1) { return TBL(env)->GetStaticShortField(REAL(env), a0, a1); }
static jint fwd_GetStaticIntField(JNIEnv *env, jclass a0, jfieldID a1) {
    return jni_fact(env, a1, TBL(env)->GetStaticIntField(REAL(env), a0, a1), (uintptr_t)__builtin_return_address(0));
}
static jlong fwd_GetStaticLongField(JNIEnv *env, jclass a0, jfieldID a1) { return TBL(env)->GetStaticLongField(REAL(env), a0, a1); }
static jfloat fwd_GetStaticFloatField(JNIEnv *env, jclass a0, jfieldID a1) { return TBL(env)->GetStaticFloatField(REAL(env), a0, a1); }
static jdouble fwd_GetStaticDoubleField(JNIEnv *env, jclass a0, jfieldID a1) { return TBL(env)->GetStaticDoubleField(REAL(env), a0, a1); }
static void fwd_SetStaticObjectField(JNIEnv *env, jclass a0, jfieldID a1, jobject a2) { TBL(env)->SetStaticObjectField(REAL(env), a0, a1, a2); }
static void fwd_SetStaticBooleanField(JNIEnv *env, jclass a0, jfieldID a1, jboolean a2) { TBL(env)->SetStaticBooleanField(REAL(env), a0, a1, a2); }
static void fwd_SetStaticByteField(JNIEnv *env, jclass a0, jfieldID a1, jbyte a2) { TBL(env)->SetStaticByteField(REAL(env), a0, a1, a2); }
static void fwd_SetStaticCharField(JNIEnv *env, jclass a0, jfieldID a1, jchar a2) { TBL(env)->SetStaticCharField(REAL(env), a0, a1, a2); }
static void fwd_SetStaticShortField(JNIEnv *env, jclass a0, jfieldID a1, jshort a2) { TBL(env)->SetStaticShortField(REAL(env), a0, a1, a2); }
static void fwd_SetStaticIntField(JNIEnv *env, jclass a0, jfieldID a1, jint a2) { TBL(env)->SetStaticIntField(REAL(env), a0, a1, a2); }
static void fwd_SetStaticLongField(JNIEnv *env, jclass a0, jfieldID a1, jlong a2) { TBL(env)->SetStaticLongField(REAL(env), a0, a1, a2); }
static void fwd_SetStaticFloatField(JNIEnv *env, jclass a0, jfieldID a1, jfloat a2) { TBL(env)->SetStaticFloatField(REAL(env), a0, a1, a2); }
static void fwd_SetStaticDoubleField(JNIEnv *env, jclass a0, jfieldID a1, jdouble a2) { TBL(env)->SetStaticDoubleField(REAL(env), a0, a1, a2); }
static jstring fwd_NewString(JNIEnv *env, const jchar *a0, jsize a1) { return TBL(env)->NewString(REAL(env), a0, a1); }
static jsize fwd_GetStringLength(JNIEnv *env, jstring a0) { return TBL(env)->GetStringLength(REAL(env), a0); }
static const jchar * fwd_GetStringChars(JNIEnv *env, jstring a0, jboolean *a1) { return TBL(env)->GetStringChars(REAL(env), a0, a1); }
static void fwd_ReleaseStringChars(JNIEnv *env, jstring a0, const jchar *a1) { TBL(env)->ReleaseStringChars(REAL(env), a0, a1); }
static jsize fwd_GetStringUTFLength(JNIEnv *env, jstring a0) { return TBL(env)->GetStringUTFLength(REAL(env), a0); }
static void fwd_ReleaseStringUTFChars(JNIEnv *env, jstring a0, const char *a1) { TBL(env)->ReleaseStringUTFChars(REAL(env), a0, a1); }
static jsize fwd_GetArrayLength(JNIEnv *env, jarray a0) { return TBL(env)->GetArrayLength(REAL(env), a0); }
static jobjectArray fwd_NewObjectArray(JNIEnv *env, jsize a0, jclass a1, jobject a2) { return TBL(env)->NewObjectArray(REAL(env), a0, a1, a2); }
static jobject fwd_GetObjectArrayElement(JNIEnv *env, jobjectArray a0, jsize a1) { return TBL(env)->GetObjectArrayElement(REAL(env), a0, a1); }
static void fwd_SetObjectArrayElement(JNIEnv *env, jobjectArray a0, jsize a1, jobject a2) { TBL(env)->SetObjectArrayElement(REAL(env), a0, a1, a2); }
static jarray fwd_NewBooleanArray(JNIEnv *env, jsize a0) { return TBL(env)->NewBooleanArray(REAL(env), a0); }
static jarray fwd_NewByteArray(JNIEnv *env, jsize a0) { return TBL(env)->NewByteArray(REAL(env), a0); }
static jarray fwd_NewCharArray(JNIEnv *env, jsize a0) { return TBL(env)->NewCharArray(REAL(env), a0); }
static jarray fwd_NewShortArray(JNIEnv *env, jsize a0) { return TBL(env)->NewShortArray(REAL(env), a0); }
static jarray fwd_NewIntArray(JNIEnv *env, jsize a0) { return TBL(env)->NewIntArray(REAL(env), a0); }
static jarray fwd_NewLongArray(JNIEnv *env, jsize a0) { return TBL(env)->NewLongArray(REAL(env), a0); }
static jarray fwd_NewFloatArray(JNIEnv *env, jsize a0) { return TBL(env)->NewFloatArray(REAL(env), a0); }
static jarray fwd_NewDoubleArray(JNIEnv *env, jsize a0) { return TBL(env)->NewDoubleArray(REAL(env), a0); }
static jboolean * fwd_GetBooleanArrayElements(JNIEnv *env, jarray a0, jboolean *a1) { return TBL(env)->GetBooleanArrayElements(REAL(env), a0, a1); }
static jbyte * fwd_GetByteArrayElements(JNIEnv *env, jarray a0, jboolean *a1) { return TBL(env)->GetByteArrayElements(REAL(env), a0, a1); }
static jchar * fwd_GetCharArrayElements(JNIEnv *env, jarray a0, jboolean *a1) { return TBL(env)->GetCharArrayElements(REAL(env), a0, a1); }
static jshort * fwd_GetShortArrayElements(JNIEnv *env, jarray a0, jboolean *a1) { return TBL(env)->GetShortArrayElements(REAL(env), a0, a1); }
static jint * fwd_GetIntArrayElements(JNIEnv *env, jarray a0, jboolean *a1) { return TBL(env)->GetIntArrayElements(REAL(env), a0, a1); }
static jlong * fwd_GetLongArrayElements(JNIEnv *env, jarray a0, jboolean *a1) { return TBL(env)->GetLongArrayElements(REAL(env), a0, a1); }
static jfloat * fwd_GetFloatArrayElements(JNIEnv *env, jarray a0, jboolean *a1) { return TBL(env)->GetFloatArrayElements(REAL(env), a0, a1); }
static jdouble * fwd_GetDoubleArrayElements(JNIEnv *env, jarray a0, jboolean *a1) { return TBL(env)->GetDoubleArrayElements(REAL(env), a0, a1); }
static void fwd_ReleaseBooleanArrayElements(JNIEnv *env, jarray a0, jboolean *a1, jint a2) { TBL(env)->ReleaseBooleanArrayElements(REAL(env), a0, a1, a2); }
static void fwd_ReleaseByteArrayElements(JNIEnv *env, jarray a0, jbyte *a1, jint a2) { TBL(env)->ReleaseByteArrayElements(REAL(env), a0, a1, a2); }
static void fwd_ReleaseCharArrayElements(JNIEnv *env, jarray a0, jchar *a1, jint a2) { TBL(env)->ReleaseCharArrayElements(REAL(env), a0, a1, a2); }
static void fwd_ReleaseShortArrayElements(JNIEnv *env, jarray a0, jshort *a1, jint a2) { TBL(env)->ReleaseShortArrayElements(REAL(env), a0, a1, a2); }
static void fwd_ReleaseIntArrayElements(JNIEnv *env, jarray a0, jint *a1, jint a2) { TBL(env)->ReleaseIntArrayElements(REAL(env), a0, a1, a2); }
static void fwd_ReleaseLongArrayElements(JNIEnv *env, jarray a0, jlong *a1, jint a2) { TBL(env)->ReleaseLongArrayElements(REAL(env), a0, a1, a2); }
static void fwd_ReleaseFloatArrayElements(JNIEnv *env, jarray a0, jfloat *a1, jint a2) { TBL(env)->ReleaseFloatArrayElements(REAL(env), a0, a1, a2); }
static void fwd_ReleaseDoubleArrayElements(JNIEnv *env, jarray a0, jdouble *a1, jint a2) { TBL(env)->ReleaseDoubleArrayElements(REAL(env), a0, a1, a2); }
static void fwd_GetBooleanArrayRegion(JNIEnv *env, jarray a0, jsize a1, jsize a2, jboolean *a3) { TBL(env)->GetBooleanArrayRegion(REAL(env), a0, a1, a2, a3); }
static void fwd_GetByteArrayRegion(JNIEnv *env, jarray a0, jsize a1, jsize a2, jbyte *a3) { TBL(env)->GetByteArrayRegion(REAL(env), a0, a1, a2, a3); }
static void fwd_GetCharArrayRegion(JNIEnv *env, jarray a0, jsize a1, jsize a2, jchar *a3) { TBL(env)->GetCharArrayRegion(REAL(env), a0, a1, a2, a3); }
static void fwd_GetShortArrayRegion(JNIEnv *env, jarray a0, jsize a1, jsize a2, jshort *a3) { TBL(env)->GetShortArrayRegion(REAL(env), a0, a1, a2, a3); }
static void fwd_GetIntArrayRegion(JNIEnv *env, jarray a0, jsize a1, jsize a2, jint *a3) { TBL(env)->GetIntArrayRegion(REAL(env), a0, a1, a2, a3); }
static void fwd_GetLongArrayRegion(JNIEnv *env, jarray a0, jsize a1, jsize a2, jlong *a3) { TBL(env)->GetLongArrayRegion(REAL(env), a0, a1, a2, a3); }
static void fwd_GetFloatArrayRegion(JNIEnv *env, jarray a0, jsize a1, jsize a2, jfloat *a3) { TBL(env)->GetFloatArrayRegion(REAL(env), a0, a1, a2, a3); }
static void fwd_GetDoubleArrayRegion(JNIEnv *env, jarray a0, jsize a1, jsize a2, jdouble *a3) { TBL(env)->GetDoubleArrayRegion(REAL(env), a0, a1, a2, a3); }
static void fwd_SetBooleanArrayRegion(JNIEnv *env, jarray a0, jsize a1, jsize a2, const jboolean *a3) { TBL(env)->SetBooleanArrayRegion(REAL(env), a0, a1, a2, a3); }
static void fwd_SetByteArrayRegion(JNIEnv *env, jarray a0, jsize a1, jsize a2, const jbyte *a3) { TBL(env)->SetByteArrayRegion(REAL(env), a0, a1, a2, a3); }
static void fwd_SetCharArrayRegion(JNIEnv *env, jarray a0, jsize a1, jsize a2, const jchar *a3) { TBL(env)->SetCharArrayRegion(REAL(env), a0, a1, a2, a3); }
static void fwd_SetShortArrayRegion(JNIEnv *env, jarray a0, jsize a1, jsize a2, const jshort *a3) { TBL(env)->SetShortArrayRegion(REAL(env), a0, a1, a2, a3); }
static void fwd_SetIntArrayRegion(JNIEnv *env, jarray a0, jsize a1, jsize a2, const jint *a3) { TBL(env)->SetIntArrayRegion(REAL(env), a0, a1, a2, a3); }
static void fwd_SetLongArrayRegion(JNIEnv *env, jarray a0, jsize a1, jsize a2, const jlong *a3) { TBL(env)->SetLongArrayRegion(REAL(env), a0, a1, a2, a3); }
static void fwd_SetFloatArrayRegion(JNIEnv *env, jarray a0, jsize a1, jsize a2, const jfloat *a3) { TBL(env)->SetFloatArrayRegion(REAL(env), a0, a1, a2, a3); }
static void fwd_SetDoubleArrayRegion(JNIEnv *env, jarray a0, jsize a1, jsize a2, const jdouble *a3) { TBL(env)->SetDoubleArrayRegion(REAL(env), a0, a1, a2, a3); }
static jint fwd_UnregisterNatives(JNIEnv *env, jclass a0) { return TBL(env)->UnregisterNatives(REAL(env), a0); }
static jint fwd_MonitorEnter(JNIEnv *env, jobject a0) { return TBL(env)->MonitorEnter(REAL(env), a0); }
static jint fwd_MonitorExit(JNIEnv *env, jobject a0) { return TBL(env)->MonitorExit(REAL(env), a0); }
static void fwd_GetStringRegion(JNIEnv *env, jstring a0, jsize a1, jsize a2, jchar *a3) { TBL(env)->GetStringRegion(REAL(env), a0, a1, a2, a3); }
static void * fwd_GetPrimitiveArrayCritical(JNIEnv *env, jarray a0, jboolean *a1) { return TBL(env)->GetPrimitiveArrayCritical(REAL(env), a0, a1); }
static void fwd_ReleasePrimitiveArrayCritical(JNIEnv *env, jarray a0, void *a1, jint a2) { TBL(env)->ReleasePrimitiveArrayCritical(REAL(env), a0, a1, a2); }
static const jchar * fwd_GetStringCritical(JNIEnv *env, jstring a0, jboolean *a1) { return TBL(env)->GetStringCritical(REAL(env), a0, a1); }
static void fwd_ReleaseStringCritical(JNIEnv *env, jstring a0, const jchar *a1) { TBL(env)->ReleaseStringCritical(REAL(env), a0, a1); }
static jweak fwd_NewWeakGlobalRef(JNIEnv *env, jobject a0) { return TBL(env)->NewWeakGlobalRef(REAL(env), a0); }
static void fwd_DeleteWeakGlobalRef(JNIEnv *env, jweak a0) { TBL(env)->DeleteWeakGlobalRef(REAL(env), a0); }
static jboolean fwd_ExceptionCheck(JNIEnv *env) { return TBL(env)->ExceptionCheck(REAL(env)); }
static jobject fwd_NewDirectByteBuffer(JNIEnv *env, void *a0, jlong a1) { return TBL(env)->NewDirectByteBuffer(REAL(env), a0, a1); }
static void * fwd_GetDirectBufferAddress(JNIEnv *env, jobject a0) { return TBL(env)->GetDirectBufferAddress(REAL(env), a0); }
static jlong fwd_GetDirectBufferCapacity(JNIEnv *env, jobject a0) { return TBL(env)->GetDirectBufferCapacity(REAL(env), a0); }
static jobjectRefType fwd_GetObjectRefType(JNIEnv *env, jobject a0) { return TBL(env)->GetObjectRefType(REAL(env), a0); }

static int g_jni_built;

static void jni_table_build(const struct jni_table *real) {
    struct jni_table *t = calloc(1, sizeof *t);
    if (!t)
        return;
    memcpy(t, real, sizeof *t);
    t->FindClass = wr_FindClass;
    t->GetMethodID = wr_GetMethodID;
    t->GetStaticMethodID = wr_GetStaticMethodID;
    t->GetFieldID = wr_GetFieldID;
    t->GetStaticFieldID = wr_GetStaticFieldID;
    t->NewStringUTF = wr_NewStringUTF;
    t->GetStringUTFChars = wr_GetStringUTFChars;
    t->GetStringUTFRegion = wr_GetStringUTFRegion;
    t->GetJavaVM = wr_GetJavaVM;
    t->RegisterNatives = wr_RegisterNatives;
    t->GetVersion = fwd_GetVersion;
    t->DefineClass = fwd_DefineClass;
    t->FromReflectedMethod = fwd_FromReflectedMethod;
    t->FromReflectedField = fwd_FromReflectedField;
    t->ToReflectedMethod = fwd_ToReflectedMethod;
    t->GetSuperclass = fwd_GetSuperclass;
    t->IsAssignableFrom = fwd_IsAssignableFrom;
    t->ToReflectedField = fwd_ToReflectedField;
    t->Throw = fwd_Throw;
    t->ThrowNew = fwd_ThrowNew;
    t->ExceptionOccurred = fwd_ExceptionOccurred;
    t->ExceptionDescribe = fwd_ExceptionDescribe;
    t->ExceptionClear = fwd_ExceptionClear;
    t->FatalError = fwd_FatalError;
    t->PushLocalFrame = fwd_PushLocalFrame;
    t->PopLocalFrame = fwd_PopLocalFrame;
    t->NewGlobalRef = fwd_NewGlobalRef;
    t->DeleteGlobalRef = fwd_DeleteGlobalRef;
    t->DeleteLocalRef = fwd_DeleteLocalRef;
    t->IsSameObject = fwd_IsSameObject;
    t->NewLocalRef = fwd_NewLocalRef;
    t->EnsureLocalCapacity = fwd_EnsureLocalCapacity;
    t->AllocObject = fwd_AllocObject;
    t->NewObject = fwd_NewObject;
    t->NewObjectV = fwd_NewObjectV;
    t->NewObjectA = fwd_NewObjectA;
    t->GetObjectClass = fwd_GetObjectClass;
    t->IsInstanceOf = fwd_IsInstanceOf;
    t->GetObjectField = fwd_GetObjectField;
    t->GetBooleanField = fwd_GetBooleanField;
    t->GetByteField = fwd_GetByteField;
    t->GetCharField = fwd_GetCharField;
    t->GetShortField = fwd_GetShortField;
    t->GetIntField = fwd_GetIntField;
    t->GetLongField = fwd_GetLongField;
    t->GetFloatField = fwd_GetFloatField;
    t->GetDoubleField = fwd_GetDoubleField;
    t->SetObjectField = fwd_SetObjectField;
    t->SetBooleanField = fwd_SetBooleanField;
    t->SetByteField = fwd_SetByteField;
    t->SetCharField = fwd_SetCharField;
    t->SetShortField = fwd_SetShortField;
    t->SetIntField = fwd_SetIntField;
    t->SetLongField = fwd_SetLongField;
    t->SetFloatField = fwd_SetFloatField;
    t->SetDoubleField = fwd_SetDoubleField;
    t->GetStaticObjectField = fwd_GetStaticObjectField;
    t->GetStaticBooleanField = fwd_GetStaticBooleanField;
    t->GetStaticByteField = fwd_GetStaticByteField;
    t->GetStaticCharField = fwd_GetStaticCharField;
    t->GetStaticShortField = fwd_GetStaticShortField;
    t->GetStaticIntField = fwd_GetStaticIntField;
    t->GetStaticLongField = fwd_GetStaticLongField;
    t->GetStaticFloatField = fwd_GetStaticFloatField;
    t->GetStaticDoubleField = fwd_GetStaticDoubleField;
    t->SetStaticObjectField = fwd_SetStaticObjectField;
    t->SetStaticBooleanField = fwd_SetStaticBooleanField;
    t->SetStaticByteField = fwd_SetStaticByteField;
    t->SetStaticCharField = fwd_SetStaticCharField;
    t->SetStaticShortField = fwd_SetStaticShortField;
    t->SetStaticIntField = fwd_SetStaticIntField;
    t->SetStaticLongField = fwd_SetStaticLongField;
    t->SetStaticFloatField = fwd_SetStaticFloatField;
    t->SetStaticDoubleField = fwd_SetStaticDoubleField;
    t->NewString = fwd_NewString;
    t->GetStringLength = fwd_GetStringLength;
    t->GetStringChars = fwd_GetStringChars;
    t->ReleaseStringChars = fwd_ReleaseStringChars;
    t->GetStringUTFLength = fwd_GetStringUTFLength;
    t->ReleaseStringUTFChars = fwd_ReleaseStringUTFChars;
    t->GetArrayLength = fwd_GetArrayLength;
    t->NewObjectArray = fwd_NewObjectArray;
    t->GetObjectArrayElement = fwd_GetObjectArrayElement;
    t->SetObjectArrayElement = fwd_SetObjectArrayElement;
    t->NewBooleanArray = fwd_NewBooleanArray;
    t->NewByteArray = fwd_NewByteArray;
    t->NewCharArray = fwd_NewCharArray;
    t->NewShortArray = fwd_NewShortArray;
    t->NewIntArray = fwd_NewIntArray;
    t->NewLongArray = fwd_NewLongArray;
    t->NewFloatArray = fwd_NewFloatArray;
    t->NewDoubleArray = fwd_NewDoubleArray;
    t->GetBooleanArrayElements = fwd_GetBooleanArrayElements;
    t->GetByteArrayElements = fwd_GetByteArrayElements;
    t->GetCharArrayElements = fwd_GetCharArrayElements;
    t->GetShortArrayElements = fwd_GetShortArrayElements;
    t->GetIntArrayElements = fwd_GetIntArrayElements;
    t->GetLongArrayElements = fwd_GetLongArrayElements;
    t->GetFloatArrayElements = fwd_GetFloatArrayElements;
    t->GetDoubleArrayElements = fwd_GetDoubleArrayElements;
    t->ReleaseBooleanArrayElements = fwd_ReleaseBooleanArrayElements;
    t->ReleaseByteArrayElements = fwd_ReleaseByteArrayElements;
    t->ReleaseCharArrayElements = fwd_ReleaseCharArrayElements;
    t->ReleaseShortArrayElements = fwd_ReleaseShortArrayElements;
    t->ReleaseIntArrayElements = fwd_ReleaseIntArrayElements;
    t->ReleaseLongArrayElements = fwd_ReleaseLongArrayElements;
    t->ReleaseFloatArrayElements = fwd_ReleaseFloatArrayElements;
    t->ReleaseDoubleArrayElements = fwd_ReleaseDoubleArrayElements;
    t->GetBooleanArrayRegion = fwd_GetBooleanArrayRegion;
    t->GetByteArrayRegion = fwd_GetByteArrayRegion;
    t->GetCharArrayRegion = fwd_GetCharArrayRegion;
    t->GetShortArrayRegion = fwd_GetShortArrayRegion;
    t->GetIntArrayRegion = fwd_GetIntArrayRegion;
    t->GetLongArrayRegion = fwd_GetLongArrayRegion;
    t->GetFloatArrayRegion = fwd_GetFloatArrayRegion;
    t->GetDoubleArrayRegion = fwd_GetDoubleArrayRegion;
    t->SetBooleanArrayRegion = fwd_SetBooleanArrayRegion;
    t->SetByteArrayRegion = fwd_SetByteArrayRegion;
    t->SetCharArrayRegion = fwd_SetCharArrayRegion;
    t->SetShortArrayRegion = fwd_SetShortArrayRegion;
    t->SetIntArrayRegion = fwd_SetIntArrayRegion;
    t->SetLongArrayRegion = fwd_SetLongArrayRegion;
    t->SetFloatArrayRegion = fwd_SetFloatArrayRegion;
    t->SetDoubleArrayRegion = fwd_SetDoubleArrayRegion;
    t->UnregisterNatives = fwd_UnregisterNatives;
    t->MonitorEnter = fwd_MonitorEnter;
    t->MonitorExit = fwd_MonitorExit;
    t->GetStringRegion = fwd_GetStringRegion;
    t->GetPrimitiveArrayCritical = fwd_GetPrimitiveArrayCritical;
    t->ReleasePrimitiveArrayCritical = fwd_ReleasePrimitiveArrayCritical;
    t->GetStringCritical = fwd_GetStringCritical;
    t->ReleaseStringCritical = fwd_ReleaseStringCritical;
    t->NewWeakGlobalRef = fwd_NewWeakGlobalRef;
    t->DeleteWeakGlobalRef = fwd_DeleteWeakGlobalRef;
    t->ExceptionCheck = fwd_ExceptionCheck;
    t->NewDirectByteBuffer = fwd_NewDirectByteBuffer;
    t->GetDirectBufferAddress = fwd_GetDirectBufferAddress;
    t->GetDirectBufferCapacity = fwd_GetDirectBufferCapacity;
    t->GetObjectRefType = fwd_GetObjectRefType;
    t->CallObjectMethod = wr_CallObjectMethod;
    t->CallObjectMethodV = wr_CallObjectMethodV;
    t->CallObjectMethodA = wr_CallObjectMethodA;
    t->CallBooleanMethod = wr_CallBooleanMethod;
    t->CallBooleanMethodV = wr_CallBooleanMethodV;
    t->CallBooleanMethodA = wr_CallBooleanMethodA;
    t->CallByteMethod = wr_CallByteMethod;
    t->CallByteMethodV = wr_CallByteMethodV;
    t->CallByteMethodA = wr_CallByteMethodA;
    t->CallCharMethod = wr_CallCharMethod;
    t->CallCharMethodV = wr_CallCharMethodV;
    t->CallCharMethodA = wr_CallCharMethodA;
    t->CallShortMethod = wr_CallShortMethod;
    t->CallShortMethodV = wr_CallShortMethodV;
    t->CallShortMethodA = wr_CallShortMethodA;
    t->CallIntMethod = wr_CallIntMethod;
    t->CallIntMethodV = wr_CallIntMethodV;
    t->CallIntMethodA = wr_CallIntMethodA;
    t->CallLongMethod = wr_CallLongMethod;
    t->CallLongMethodV = wr_CallLongMethodV;
    t->CallLongMethodA = wr_CallLongMethodA;
    t->CallFloatMethod = wr_CallFloatMethod;
    t->CallFloatMethodV = wr_CallFloatMethodV;
    t->CallFloatMethodA = wr_CallFloatMethodA;
    t->CallDoubleMethod = wr_CallDoubleMethod;
    t->CallDoubleMethodV = wr_CallDoubleMethodV;
    t->CallDoubleMethodA = wr_CallDoubleMethodA;
    t->CallVoidMethod = wr_CallVoidMethod;
    t->CallVoidMethodV = wr_CallVoidMethodV;
    t->CallVoidMethodA = wr_CallVoidMethodA;
    t->CallStaticObjectMethod = wr_CallStaticObjectMethod;
    t->CallStaticObjectMethodV = wr_CallStaticObjectMethodV;
    t->CallStaticObjectMethodA = wr_CallStaticObjectMethodA;
    t->CallStaticBooleanMethod = wr_CallStaticBooleanMethod;
    t->CallStaticBooleanMethodV = wr_CallStaticBooleanMethodV;
    t->CallStaticBooleanMethodA = wr_CallStaticBooleanMethodA;
    t->CallStaticByteMethod = wr_CallStaticByteMethod;
    t->CallStaticByteMethodV = wr_CallStaticByteMethodV;
    t->CallStaticByteMethodA = wr_CallStaticByteMethodA;
    t->CallStaticCharMethod = wr_CallStaticCharMethod;
    t->CallStaticCharMethodV = wr_CallStaticCharMethodV;
    t->CallStaticCharMethodA = wr_CallStaticCharMethodA;
    t->CallStaticShortMethod = wr_CallStaticShortMethod;
    t->CallStaticShortMethodV = wr_CallStaticShortMethodV;
    t->CallStaticShortMethodA = wr_CallStaticShortMethodA;
    t->CallStaticIntMethod = wr_CallStaticIntMethod;
    t->CallStaticIntMethodV = wr_CallStaticIntMethodV;
    t->CallStaticIntMethodA = wr_CallStaticIntMethodA;
    t->CallStaticLongMethod = wr_CallStaticLongMethod;
    t->CallStaticLongMethodV = wr_CallStaticLongMethodV;
    t->CallStaticLongMethodA = wr_CallStaticLongMethodA;
    t->CallStaticFloatMethod = wr_CallStaticFloatMethod;
    t->CallStaticFloatMethodV = wr_CallStaticFloatMethodV;
    t->CallStaticFloatMethodA = wr_CallStaticFloatMethodA;
    t->CallStaticDoubleMethod = wr_CallStaticDoubleMethod;
    t->CallStaticDoubleMethodV = wr_CallStaticDoubleMethodV;
    t->CallStaticDoubleMethodA = wr_CallStaticDoubleMethodA;
    t->CallStaticVoidMethod = wr_CallStaticVoidMethod;
    t->CallStaticVoidMethodV = wr_CallStaticVoidMethodV;
    t->CallStaticVoidMethodA = wr_CallStaticVoidMethodA;
    t->CallNonvirtualObjectMethod = wr_CallNonvirtualObjectMethod;
    t->CallNonvirtualObjectMethodV = wr_CallNonvirtualObjectMethodV;
    t->CallNonvirtualObjectMethodA = wr_CallNonvirtualObjectMethodA;
    t->CallNonvirtualBooleanMethod = wr_CallNonvirtualBooleanMethod;
    t->CallNonvirtualBooleanMethodV = wr_CallNonvirtualBooleanMethodV;
    t->CallNonvirtualBooleanMethodA = wr_CallNonvirtualBooleanMethodA;
    t->CallNonvirtualByteMethod = wr_CallNonvirtualByteMethod;
    t->CallNonvirtualByteMethodV = wr_CallNonvirtualByteMethodV;
    t->CallNonvirtualByteMethodA = wr_CallNonvirtualByteMethodA;
    t->CallNonvirtualCharMethod = wr_CallNonvirtualCharMethod;
    t->CallNonvirtualCharMethodV = wr_CallNonvirtualCharMethodV;
    t->CallNonvirtualCharMethodA = wr_CallNonvirtualCharMethodA;
    t->CallNonvirtualShortMethod = wr_CallNonvirtualShortMethod;
    t->CallNonvirtualShortMethodV = wr_CallNonvirtualShortMethodV;
    t->CallNonvirtualShortMethodA = wr_CallNonvirtualShortMethodA;
    t->CallNonvirtualIntMethod = wr_CallNonvirtualIntMethod;
    t->CallNonvirtualIntMethodV = wr_CallNonvirtualIntMethodV;
    t->CallNonvirtualIntMethodA = wr_CallNonvirtualIntMethodA;
    t->CallNonvirtualLongMethod = wr_CallNonvirtualLongMethod;
    t->CallNonvirtualLongMethodV = wr_CallNonvirtualLongMethodV;
    t->CallNonvirtualLongMethodA = wr_CallNonvirtualLongMethodA;
    t->CallNonvirtualFloatMethod = wr_CallNonvirtualFloatMethod;
    t->CallNonvirtualFloatMethodV = wr_CallNonvirtualFloatMethodV;
    t->CallNonvirtualFloatMethodA = wr_CallNonvirtualFloatMethodA;
    t->CallNonvirtualDoubleMethod = wr_CallNonvirtualDoubleMethod;
    t->CallNonvirtualDoubleMethodV = wr_CallNonvirtualDoubleMethodV;
    t->CallNonvirtualDoubleMethodA = wr_CallNonvirtualDoubleMethodA;
    t->CallNonvirtualVoidMethod = wr_CallNonvirtualVoidMethod;
    t->CallNonvirtualVoidMethodV = wr_CallNonvirtualVoidMethodV;
    t->CallNonvirtualVoidMethodA = wr_CallNonvirtualVoidMethodA;
    __atomic_store_n(&g_jni_table, t, __ATOMIC_RELEASE);
    g_jni_built = 1;
}

static void jni_real_seen(JNIEnv *real) {                        /* the thread's real table: the first one seen builds the shim's */
    if (!real)
        return;
    if (!g_jni_built) {
        jni_table_build(JNI_TABLE(real));
        jclass s = JNI_TABLE(real)->FindClass(real, "java/lang/String");
        if (s) {
            g_jni_string_class = JNI_TABLE(real)->NewGlobalRef(real, s);
            JNI_TABLE(real)->DeleteLocalRef(real, s);
        }
        say("jni: the shim's tables are in the engine's way: all %d place(s) of Java's interface go through the shim (100 of them write the call down)",
            (int)(sizeof(struct jni_table) / sizeof(void *)));
    }
}

static void jni_fake_free(void *p) {
    free(p);
}

static JNIEnv *jni_fake_of(JNIEnv *real) {
    struct jni_fake *f = pthread_getspecific(g_jni_key);
    if (!f) {
        jni_real_seen(real);
        f = calloc(1, sizeof *f);
        if (!f)
            return real;                                          /* out of memory: the engine has Android's own */
        f->table = __atomic_load_n(&g_jni_table, __ATOMIC_ACQUIRE);
        f->real = real;
        if (!f->table || pthread_setspecific(g_jni_key, f) != 0) {
            free(f);
            return real;
        }
    }
    return (JNIEnv *)f;
}

/* The valve. A part of the shim that has not run on a phone before this build (the watching of Java's interface, the
   stubs at the engine's helpers) must not be able to crash start after start while nobody can look. So, when such a
   part is switched on, a file of the trace is made, and the thread that reads the files again takes it away once the
   run has stood a minute; while the file is there, a start leaves that part off, and says so. Returns 1 when the part
   may be switched on. */
static uint64_t g_valve_since;                                   /* when a valved part was last switched on in this run */

static int valve_open(int file, const char *what) {
    if (access(TP(file), F_OK) == 0) {
        say("%s: left alone in this run: the run before did not stand a minute with it on (the file %s; it is taken away by hand to try again)", what, TP(file));
        return 0;
    }
    FILE *f = fopen(TP(file), "w");
    if (!f)
        return 0;
    fputs("it was switched on in a run that did not stand a minute\n", f);
    fclose(f);
    g_valve_since = now_ms();
    return 1;
}

static void valves_closed(void) {                                /* the run stood a minute: the files go */
    remove(TP(F_JNI_FAILED));
    remove(TP(F_HELPER_FAILED));
    g_valve_since = 0;
}

/* At the app's start (the shim's JNI_OnLoad): the tables the engine will be given are made ready; 0 when they cannot be */
static int jni_begin(JavaVM *vm) {
    if (!vm || !JNI_INVOKE(vm))
        return 0;
    g_jni_real_invoke = JNI_INVOKE(vm);
    g_jni_real_vm = vm;
    struct jni_invoke *inv = calloc(1, sizeof *inv);
    if (!inv)
        return 0;
    memcpy(inv, g_jni_real_invoke, sizeof *inv);
    inv->GetEnv = wr_vm_GetEnv;
    inv->AttachCurrentThread = wr_vm_AttachCurrentThread;
    inv->AttachCurrentThreadAsDaemon = wr_vm_AttachCurrentThreadAsDaemon;
    inv->DetachCurrentThread = wr_vm_DetachCurrentThread;
    inv->DestroyJavaVM = wr_vm_DestroyJavaVM;
    g_jni_invoke = inv;
    g_jni_fake_slot = inv;
    g_jni_fake_vm = (JavaVM *)&g_jni_fake_slot;                /* the engine's JavaVM: a JavaVM * that points to the shim's table */
    if (pthread_key_create(&g_jni_key, jni_fake_free) != 0)
        return 0;
    return 1;
}


/* ------------------------------------------------------------------ who asks the engine's licence helpers
   The engine's calls to its own functions are indirect: each target is worked out at the moment of the call, so the
   callers of a function cannot be found in the code. But a start goes through six small helpers for the licence (found
   by watching its calls to the library: does a file exist; read a file; the time now; remove a file; write a file;
   one more clock), and each begins with the allocation of its stack frame, an instruction that can stand anywhere.
   So that first instruction is exchanged for a jump to a stub of the shim's: the stub keeps the registers, has the
   shim write down where the call came from and the frames above it (the engine keeps frame pointers), puts
   everything back, does the instruction, and goes on with the helper. As with the engine's own calls to the kernel,
   the old word and the new are each a whole instruction.
   The helpers are named in the file "helper-hooks" of the trace: a distance from the engine's start in hex, a name,
   on each line; unless the file says otherwise, the eight of this build (HELPER_HOOKS): the six, and the two that
   ask them — the function that checks the licence and the one that writes the files after it. The first word of
   each is checked: it has to be the allocation of a stack frame, or a call (the stub makes a call again from
   itself, to the same place: Ghidra read the word after the check's `ret` as `__stack_chk_fail`, which is how the
   check's end was told from its start). The file "no-helper-hooks" leaves them alone. */
#define HELPER_MAX 24
static const struct {
    uintptr_t off;
    const char *name;
} HELPER_HOOKS[] = {
    {0xb60190, "exists"}, {0xb60848, "read_file"}, {0xb609c0, "time_now"},
    {0xb64360, "remove_file"}, {0xb62c00, "write_file"}, {0xb645c4, "the_other_clock"},
    {0xb64a20, "the_check"}, {0xb60b1c, "the_writer"},
};
static struct {
    uintptr_t at;
    size_t stub;
    char name[32];
} g_helper[HELPER_MAX];
static int g_helper_n;
static int g_helper_done;

/* a text out of memory that may not be readable: through a pipe, so that the kernel says no instead of the process
   dying (the pipe is made once) */
static int copy_text(const void *p, char *out, size_t max) {
    static int fd[2] = {-1, -1};
    out[0] = 0;
    if (!p || pipe(fd) != 0)
        return 0;
    ssize_t n = write(fd[1], p, max - 1);                       /* what the kernel could read of it */
    char sink[256];
    ssize_t got = 0;
    while (got < n) {
        ssize_t r = read(fd[0], sink + got, (size_t)(n - got));
        if (r <= 0)
            break;
        got += r;
    }
    close(fd[0]);
    close(fd[1]);
    if (got <= 0)
        return 0;
    size_t len = strnlen(sink, (size_t)got);
    memcpy(out, sink, len);
    out[len] = 0;
    return 1;
}

/* The helper was asked for: the place the call came from (the address the helper goes back to), and the frames above */
static void helper_seen(uintptr_t helper, uintptr_t site, uintptr_t fp, uintptr_t a0, uintptr_t a1) {
    (void)a1;
    const char *name = "?";
    for (int i = 0; i < g_helper_n; i++)
        if (g_helper[i].at == helper)
            name = g_helper[i].name;
    if (!key_trace((long)site | 1))
        return;
    char path[152];
    if ((name[0] == 'e' || name[0] == 'r') && copy_text((const void *)(uintptr_t)a0, path, sizeof path))
        say("helper: %s asked from %s, for \"%s\"; the frames above:", name, where(site), path);
    else
        say("helper: %s asked from %s; the frames above:", name, where(site));
    uintptr_t here = (uintptr_t)&name;                            /* this thread's stack is around here; the frames above lie higher */
    if (fp <= here || fp - here > (32u << 20))
        fp = 0;                                                   /* not a frame pointer of this stack (a caller that keeps none) */
    for (int i = 0; i < 16 && fp; i++) {
        uintptr_t *f = (uintptr_t *)(uintptr_t)fp;
        uintptr_t next = f[0], ret = f[1];
        if (next <= fp || next - fp > (1u << 24) || !in_engine(ret))
            break;
        say("      #%d %s", i + 1, where(ret));
        fp = next;
    }
}

/* One stub for one helper. The helper's first word, `first`, is the allocation of its stack frame (it stands anywhere),
   or a call (bl): a call counts from where it stands, so it is made again from the stub, to the same place. */
static size_t emit_helper_stub(uint32_t *c, uintptr_t helper, uint32_t first, uintptr_t stub, uintptr_t seen) {
    size_t w = 0;
#define P(x) (c[w++] = (uint32_t)(x))
#define STPX(a, b, off) P(0xA9000000u | ((unsigned)((off) / 8) << 15) | ((unsigned)(b) << 10) | (31u << 5) | (unsigned)(a))
#define LDPX(a, b, off) P(0xA9400000u | ((unsigned)((off) / 8) << 15) | ((unsigned)(b) << 10) | (31u << 5) | (unsigned)(a))
#define STPQ(a, off) P(0xAD000000u | ((unsigned)((off) / 16) << 15) | (((unsigned)(a) + 1) << 10) | (31u << 5) | (unsigned)(a))
#define LDPQ(a, off) P(0xAD400000u | ((unsigned)((off) / 16) << 15) | (((unsigned)(a) + 1) << 10) | (31u << 5) | (unsigned)(a))
    P(0xA9800000u | (0x5Cu << 15) | (30u << 10) | (31u << 5) | 29u);  /* stp x29, x30, [sp, #-0x120]! */
    P(0x910003FDu);                                               /* mov x29, sp */
    STPX(0, 1, 0x10); STPX(2, 3, 0x20); STPX(4, 5, 0x30); STPX(6, 7, 0x40);
    STPX(8, 9, 0x50); STPX(10, 11, 0x60); STPX(12, 13, 0x70); STPX(14, 15, 0x80);
    STPQ(0, 0x90); STPQ(2, 0xB0); STPQ(4, 0xD0); STPQ(6, 0xF0);
    size_t l1 = w;
    P(0x58000000u | 0u);                                          /* ldr x0, the helper's address */
    P(0xF94003E1u | (1u << 10));                                  /* ldr x1, [sp, #8]: where the helper goes back to (the offsets count in eights) */
    P(0xF94003E2u);                                               /* ldr x2, [sp]: the caller's frame pointer */
    P(0xF94003E3u | (2u << 10));                                  /* ldr x3, [sp, #0x10]: the first argument */
    P(0xF94003E4u | (3u << 10));                                  /* ldr x4, [sp, #0x18]: the second */
    size_t l2 = w;
    P(0x58000000u | 16u);                                         /* ldr x16, helper_seen */
    P(0xD63F0000u | (16u << 5));                                  /* blr x16 */
    LDPX(0, 1, 0x10); LDPX(2, 3, 0x20); LDPX(4, 5, 0x30); LDPX(6, 7, 0x40);
    LDPX(8, 9, 0x50); LDPX(10, 11, 0x60); LDPX(12, 13, 0x70); LDPX(14, 15, 0x80);
    LDPQ(0, 0x90); LDPQ(2, 0xB0); LDPQ(4, 0xD0); LDPQ(6, 0xF0);
    uint64_t to = 0;                                              /* a call's place, when the first word is one */
    if ((first & 0xFC000000u) == 0x94000000u) {                    /* bl: made again from here, to the place it went from the helper */
        long long off = (long long)(int32_t)((first & 0x03FFFFFFu) << 6) >> 4;
        to = (uint64_t)(helper + (uintptr_t)off);
        P(0x580000B0u);                                           /* ldr x16, the place (below: five words on; 16 is the register) */
        P(0xD63F0200u);                                           /* blr x16, while the frame still holds the way back: a call overwrites the register it is kept in */
    }
    P(0xA8C00000u | (0x24u << 15) | (30u << 10) | (31u << 5) | 29u);   /* ldp x29, x30, [sp], #0x120 */
    if (!to)
        P(first);                                                 /* the helper's first instruction, where it stands now */
    uint32_t back = 0x14000000u | ((unsigned int)(((long long)(helper + 4) - (long long)(stub + w * 4)) >> 2) & 0x03FFFFFFu);   /* a branch counts from its own address */
    P(back);                                                      /* b the helper, past its first word */
    if (w & 1)
        P(0xD503201Fu);
    if (to) {                                                     /* a call's place, on an even word */
        memcpy(&c[w], &to, 8);
        w += 2;
    }
    c[l1] = 0x58000000u | ((unsigned)(w - l1) << 5) | 0u;
    uint64_t v = helper;
    memcpy(&c[w], &v, 8);
    w += 2;
    c[l2] = 0x58000000u | ((unsigned)(w - l2) << 5) | 16u;
    v = seen;
    memcpy(&c[w], &v, 8);
    w += 2;
#undef P
#undef STPX
#undef LDPX
#undef STPQ
#undef LDPQ
    return w;
}

/* The helpers read from the file, or the ones of this build */
static void helper_hooks_read(void) {
    g_helper_n = 0;
    FILE *f = fopen(TP(F_HELPER_HOOKS), "r");
    char line[160];
    while (f && fgets(line, sizeof line, f) && g_helper_n < HELPER_MAX) {
        unsigned long long off;
        char name[32] = "";
        for (int i = 0; line[i]; i++)
            if (line[i] == '\n' || line[i] == '\r')
                line[i] = 0;
        if (sscanf(line, "%llx %31s", &off, name) == 2) {
            g_helper[g_helper_n].at = g_base + (uintptr_t)off;
            snprintf(g_helper[g_helper_n].name, sizeof g_helper[g_helper_n].name, "%s", name);
            g_helper_n++;
        }
    }
    if (f)
        fclose(f);
    for (size_t i = 0; !f && i < sizeof HELPER_HOOKS / sizeof HELPER_HOOKS[0]; i++) {
        g_helper[g_helper_n].at = g_base + HELPER_HOOKS[i].off;
        snprintf(g_helper[g_helper_n].name, sizeof g_helper[g_helper_n].name, "%s", HELPER_HOOKS[i].name);
        g_helper_n++;
    }
}

__attribute__((unused)) static int helper_hooks_install(void) {   /* unused by a build that only traces */
    if (g_helper_done || !g_base || access(TP(F_NO_HELPER_HOOKS), F_OK) == 0)
        return g_helper_done;
    helper_hooks_read();
    long page = sysconf(_SC_PAGESIZE);
    int in = 0;
    for (int i = 0; i < g_helper_n; i++) {                        /* only what lies in the engine's code: the rest is not read */
        if (g_helper[i].at < g_base || g_helper[i].at + 4 > g_end)
            g_helper[i].at = 0;
        else
            in++;
    }
    if (!in) {                                                   /* none of them in this engine (another build, or the test's small one) */
        g_helper_done = 0;
        return 0;
    }
    if (!valve_open(F_HELPER_FAILED, "helper: the stubs at the engine's helpers")) {   /* something is to be switched on: the valve */
        g_helper_done = -1;
        return 0;
    }
    uint32_t *code = calloc(HELPER_MAX * 64, sizeof(uint32_t));
    if (!code)
        return 0;
    size_t used = 0;
    for (int i = 0; i < g_helper_n; i++) {
        if (used & 1)
            used++;
        if (!g_helper[i].at)
            continue;
        uint32_t first = *(const uint32_t *)(void *)g_helper[i].at;
        int frame = (first & 0xFF8003FFu) == 0xD10003FFu              /* sub sp, sp, #N */
                 || (first & 0xFFC07FFFu) == 0xA9807BFDu               /* stp x29, x30, [sp, #-N]! */
                 || (first & 0xFC000000u) == 0x94000000u;              /* bl: a function that begins with a call */
        if (!frame) {
            say("helper: %s at %s does not begin with the allocation of a stack frame (0x%x): it is left alone", g_helper[i].name, where(g_helper[i].at), first);
            g_helper[i].at = 0;
            continue;
        }
        g_helper[i].stub = used;                                   /* where its stub lies, in words of the page */
        used += 48;
    }
    uint8_t *mem = map_near(used * 4, g_base, g_end);
    if (!mem) {
        say("helper: no page for the stubs within reach of the engine: the helpers are left alone");
        free(code);
        g_helper_done = -1;
        return 0;
    }
    size_t w = 0;
    for (int i = 0; i < g_helper_n; i++)
        if (g_helper[i].at)
            w = emit_helper_stub(code + g_helper[i].stub, g_helper[i].at, *(const uint32_t *)(void *)g_helper[i].at, (uintptr_t)mem + g_helper[i].stub * 4, (uintptr_t)&helper_seen);
    (void)w;
    memcpy(mem, code, used * 4);
    __builtin___clear_cache((char *)mem, (char *)mem + used * 4);
    if (mprotect(mem, (((used * 4) + (size_t)page - 1) / (size_t)page) * (size_t)page, PROT_READ | PROT_EXEC) != 0) {
        say("helper: the page of the stubs cannot be made executable: %s", strerror(errno));
        near_release(mem, (((used * 4) + (size_t)page - 1) / (size_t)page) * (size_t)page);
        free(code);
        g_helper_done = -1;
        return 0;
    }
    int done = 0;
    for (int i = 0; i < g_helper_n; i++) {
        if (!g_helper[i].at)
            continue;
        uintptr_t stub = (uintptr_t)mem + g_helper[i].stub * 4;
        long long d = (long long)stub - (long long)g_helper[i].at;
        uintptr_t pg = g_helper[i].at & ~((uintptr_t)page - 1);
        int prot = prot_of(g_helper[i].at);
        if (d >= (1LL << 27) || d < -(1LL << 27) || mprotect((void *)pg, (size_t)page, PROT_READ | PROT_EXEC | PROT_WRITE) != 0) {
            say("helper: %s at %s cannot be reached: it is left alone", g_helper[i].name, where(g_helper[i].at));
            continue;
        }
        *(volatile uint32_t *)g_helper[i].at = 0x14000000u | (((unsigned int)(d >> 2)) & 0x03FFFFFFu);   /* b the stub */
        __builtin___clear_cache((char *)g_helper[i].at, (char *)g_helper[i].at + 4);
        if (prot & (PROT_READ | PROT_EXEC | PROT_WRITE))
            mprotect((void *)pg, (size_t)page, prot);
        done++;
    }
    free(code);
    g_helper_done = done;
    say("helper: %d of the engine's %d helper(s) for the licence say who asks them (the stubs are on a page at 0x%llx)", done, in, (unsigned long long)mem);
    return done;
}

/* ------------------------------------------------------------------ how the engine leaves
   With the places in the engine that led there: the return addresses up the chain of frame pointers. */
static void frames(uintptr_t *fp) {
    for (int i = 0; i < 20 && fp; i++) {
        uintptr_t *next = (uintptr_t *)fp[0], ret = fp[1];
        if ((uintptr_t)next <= (uintptr_t)fp || !in_engine(ret))
            break;
        say("      #%d %s", i + 1, where(ret));
        fp = next;
    }
}

static void (*real_exit)(int);
static void (*real__exit)(int);
static void (*real_abort)(void);
static long (*real_syscall)(long, ...);

static void hook_exit(int status) {
    say("the engine leaves: exit(%d), from %s", status, where(CALLER));
    frames((uintptr_t *)__builtin_frame_address(0));
    real_exit(status);
}

static void hook__exit(int status) {
    say("the engine leaves: _exit(%d), from %s", status, where(CALLER));
    frames((uintptr_t *)__builtin_frame_address(0));
    real__exit(status);
}

static void hook_abort(void) {
    say("the engine leaves: abort(), from %s", where(CALLER));
    frames((uintptr_t *)__builtin_frame_address(0));
    real_abort();
}

static long hook_syscall(long n, ...) {
    long a[6] = {0, 0, 0, 0, 0, 0};
    va_list ap;
    va_start(ap, n);
    for (int i = 0; i < 6; i++)
        a[i] = va_arg(ap, long);
    va_end(ap);
    if (n == 129 || n == 131 || n == 93 || n == 94 || n == 117)       /* kill, tgkill, exit, exit_group, ptrace */
        say("the engine's own syscall %ld(%ld, %ld, %ld), from %s", n, a[0], a[1], a[2], where(CALLER));
    long r = real_syscall(n, a[0], a[1], a[2], a[3], a[4], a[5]);
    int held = 0;
    if (r == 0 && n == 113 && (a[0] == CLOCK_REALTIME || a[0] == CLOCK_REALTIME_COARSE) && a[1])     /* a clock read by number */
        ((struct timespec *)(uintptr_t)a[1])->tv_sec = (time_t)engine_time(((struct timespec *)(uintptr_t)a[1])->tv_sec, CALLER, &held);
    else if (r == 0 && n == 169 && a[0])
        ((struct timeval *)(uintptr_t)a[0])->tv_sec = (time_t)engine_time(((struct timeval *)(uintptr_t)a[0])->tv_sec, CALLER, &held);
    if (n == 113 || n == 169) {
        if (key_trace(n + 500))
            say("syscall: %s(0x%lx, 0x%lx) -> %ld, from %s%s", syscall_name(n), a[0], a[1], r, where(CALLER), clock_note(CALLER, held));
    } else if (n != 129 && n != 131 && n != 93 && n != 94 && n != 117 && key_trace(n + 1000))
        say("syscall: %ld, from %s", n, where(CALLER));
    return r;
}

/* ------------------------------------------------------------------ putting them in the engine's table */
struct hook {
    const char *name;                                            /* the import's name */
    void *fn;                                                    /* what the engine will call */
    void **real;                                                 /* where the library's own function is kept */
};

static struct hook g_hook_table[] = {
    {"clock_gettime", (void *)hook_clock_gettime, (void **)&real_clock_gettime},
    {"gettimeofday", (void *)hook_gettimeofday, (void **)&real_gettimeofday},
    {"time", (void *)hook_time, (void **)&real_time},
    {"clock", (void *)hook_clock, (void **)&real_clock},
    {"open", (void *)hook_open, (void **)&real_open},
    {"fopen", (void *)hook_fopen, (void **)&real_fopen},
    {"fopen64", (void *)hook_fopen64, (void **)&real_fopen64},
    {"stat", (void *)hook_stat, (void **)&real_stat},
    {"lstat", (void *)hook_lstat, (void **)&real_lstat},
    {"fstat", (void *)hook_fstat, (void **)&real_fstat},
    {"mkdir", (void *)hook_mkdir, (void **)&real_mkdir},
    {"unlink", (void *)hook_unlink, (void **)&real_unlink},
    {"remove", (void *)hook_remove, (void **)&real_remove},
    {"rename", (void *)hook_rename, (void **)&real_rename},
    {"readlink", (void *)hook_readlink, (void **)&real_readlink},
    {"getaddrinfo", (void *)hook_getaddrinfo, (void **)&real_getaddrinfo},
    {"socket", (void *)hook_socket, (void **)&real_socket},
    {"connect", (void *)hook_connect, (void **)&real_connect},
    {"sendto", (void *)hook_sendto, (void **)&real_sendto},
    {"recvfrom", (void *)hook_recvfrom, (void **)&real_recvfrom},
    {"__android_log_vprint", (void *)hook___android_log_vprint, (void **)&real___android_log_vprint},
    {"__system_property_get", (void *)hook___system_property_get, (void **)&real___system_property_get},
    {"getpid", (void *)hook_getpid, (void **)&real_getpid},
    {"gettid", (void *)hook_gettid, (void **)&real_gettid},
    {"exit", (void *)hook_exit, (void **)&real_exit},
    {"_exit", (void *)hook__exit, (void **)&real__exit},
    {"abort", (void *)hook_abort, (void **)&real_abort},
    {"syscall", (void *)hook_syscall, (void **)&real_syscall},
    {"pthread_cond_timedwait", (void *)hook_pthread_cond_timedwait, (void **)&real_pthread_cond_timedwait},
    {"dlsym", (void *)hook_dlsym, (void **)&real_dlsym},
};

static int prot_of(uintptr_t a) {                              /* how the page of a is mapped (the bits of mprotect), 0 if unknown */
    FILE *f = fopen("/proc/self/maps", "r");
    char line[512];
    int prot = 0;
    if (!f)
        return 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long lo, hi;
        char r, w, x;
        if (sscanf(line, "%lx-%lx %c%c%c", &lo, &hi, &r, &w, &x) == 5 && lo <= a && a < hi) {
            prot = (r == "r"[0] ? PROT_READ : 0) | (w == "w"[0] ? PROT_WRITE : 0) | (x == "x"[0] ? PROT_EXEC : 0);
            break;
        }
    }
    fclose(f);
    return prot;
}

static void patch_slot(uintptr_t slot, void *value) {
    long page = sysconf(_SC_PAGESIZE);
    uintptr_t pg = slot & ~((uintptr_t)page - 1);
    int prot = prot_of(slot);
    if (mprotect((void *)pg, (size_t)page, PROT_READ | PROT_WRITE) != 0)
        say("hook: the page of 0x%llx cannot be made writable: %s", (unsigned long long)slot, strerror(errno));
    *(void *volatile *)slot = value;
    if (prot & (PROT_READ | PROT_WRITE | PROT_EXEC))
        mprotect((void *)pg, (size_t)page, prot);             /* as it was: the linker makes part of the table read-only on purpose */
}

/* The slots of a module through which it calls the functions named in the table are made to point at the table's
   functions (the library's own function is kept first). fallback is where the library's own function is looked for when
   the slot holds nothing usable (the engine's handle for the engine: RTLD_DEFAULT for any other module). Returns the
   number of slots changed; *named, if given, counts the slots of all named imports. */
static int patch_relocations(const Elf64_Rela *r, size_t n, uintptr_t base, uintptr_t symtab, uintptr_t strtab, size_t syment, int *named,
                             const struct hook *table, size_t count, void *fallback, int quiet) {
    int changed = 0;
    for (size_t k = 0; k < n; k++, r++) {
        int type = (int)(r->r_info & 0xffffffffu);
        size_t sym = (size_t)(r->r_info >> 32);
        if ((type != 1025 && type != 1026) || sym == 0)      /* GLOB_DAT and JUMP_SLOT: the slots of named functions */
            continue;
        if (named)
            (*named)++;
        const char *name = (const char *)(strtab + ((const Elf64_Sym *)(symtab + sym * syment))->st_name);
        for (size_t i = 0; i < count; i++) {
            const struct hook *h = &table[i];
            if (strcmp(h->name, name) != 0)
                continue;
            uintptr_t slot = base + (uintptr_t)r->r_offset;     /* an import can have two slots: one for calls, one where its address is taken: both */
            void *cur = *(void *volatile *)slot;
            if (fallback != g_handle)                          /* another module: its slot may hold its own resolver stub */
                cur = dlsym(fallback, name);
            else if (!cur || in_engine((uintptr_t)cur))        /* not bound yet (or bound to the engine's own stub): the library's own */
                cur = dlsym(g_handle, name);
            if (!cur)
                break;
            if (!*h->real)
                *h->real = cur;
            patch_slot(slot, h->fn);
            changed++;
            if (!quiet)
                say("hook: %s, in the slot at E+0x%llx (was %s)", name, (unsigned long long)(slot - g_base), where((uintptr_t)cur));
        }
    }
    return changed;
}

/* What the dynamic section of a loaded module names: 0 when it is not where it was looked for */
static int module_dyn(const struct module *m, uintptr_t *symtab, uintptr_t *strtab, size_t *syment, uintptr_t *rela, size_t *relasz,
                      uintptr_t *jmprel, size_t *pltrelsz) {
    const Elf64_Ehdr *eh = (const Elf64_Ehdr *)(void *)m->base;
    const Elf64_Dyn *dyn = NULL;
    for (size_t i = 0; i < m->phnum; i++)
        if (m->phdr[i].p_type == PT_DYNAMIC)
            dyn = (const Elf64_Dyn *)(void *)(m->base + m->phdr[i].p_vaddr);
    if (!dyn || memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0)
        return 0;
    *syment = sizeof(Elf64_Sym);
    *symtab = *strtab = *rela = *jmprel = 0;
    *relasz = *pltrelsz = 0;
    for (; dyn->d_tag; dyn++) {
        uintptr_t v = (uintptr_t)dyn->d_un.d_ptr;
        if (v && v < m->base)                                 /* the linker may have added the load address already */
            v += m->base;
        switch (dyn->d_tag) {
            case DT_SYMTAB: *symtab = v; break;
            case DT_STRTAB: *strtab = v; break;
            case DT_SYMENT: *syment = dyn->d_un.d_val; break;     /* a number, not an address */
            case DT_RELA: *rela = v; break;
            case DT_RELASZ: *relasz = dyn->d_un.d_val; break;
            case DT_JMPREL: *jmprel = v; break;
            case DT_PLTRELSZ: *pltrelsz = dyn->d_un.d_val; break;
            default: break;
        }
    }
    return *symtab && *strtab && (*rela || *jmprel);
}

static int hook_imports(void) {
    static int once;
    if (once) {                                                   /* JNI_OnLoad asked again: the slots hold the hooks already */
        say("hooks: already between the engine and the library");
        return 1;
    }
    once = 1;
    struct module m;
    memset(&m, 0, sizeof m);
    dl_iterate_phdr(find_module, &m);
    if (!m.found)
        return 0;
    g_base = (uintptr_t)m.base;
    g_end = g_base;
    for (size_t i = 0; i < m.phnum; i++)
        if (m.phdr[i].p_type == PT_LOAD && g_base + m.phdr[i].p_vaddr + m.phdr[i].p_memsz > g_end)
            g_end = g_base + m.phdr[i].p_vaddr + m.phdr[i].p_memsz;
    uintptr_t symtab = 0, strtab = 0, rela = 0, jmprel = 0;
    size_t syment = sizeof(Elf64_Sym), relasz = 0, pltrelsz = 0;
    if (!module_dyn(&m, &symtab, &strtab, &syment, &rela, &relasz, &jmprel, &pltrelsz)) {
        say("hooks: the engine's table of imports is not where it was looked for");
        return 0;
    }
    const size_t count = sizeof g_hook_table / sizeof g_hook_table[0];
    int slots = 0, named = 0;
    if (rela)
        slots += patch_relocations((const Elf64_Rela *)(void *)rela, relasz / sizeof(Elf64_Rela), g_base, symtab, strtab, syment, &named, g_hook_table, count, g_handle, 0);
    if (jmprel)
        slots += patch_relocations((const Elf64_Rela *)(void *)jmprel, pltrelsz / sizeof(Elf64_Rela), g_base, symtab, strtab, syment, &named, g_hook_table, count, g_handle, 0);
    int bound = 0;
    for (size_t i = 0; i < count; i++)
        bound += g_hook_table[i].real != NULL;
    say("hooks: %d of %d watched imports put between the engine and the library (%d slot(s); the engine's table holds %d named slots; the engine is 0x%llx..0x%llx)",
        bound, (int)count, slots, named, (unsigned long long)g_base, (unsigned long long)g_end);
    return 1;
}

/* ------------------------------------------------------------------ the clock as the other libraries of the process read it
   The engine's window shows a clock that kept the real time although every read of the engine's own was held: it comes
   from another library of the process (the game's own code, or the Android side).
   The file "census" of the trace names libraries (a part of the file's name on each line): the slots through which
   they ask the library for the wall clock are made to pass by the shim, which counts each place of use; every ten
   seconds the log says which place read how often (lines "census:"). Nothing is changed for them by that.
   The file "held-callers" names places, as the library's name, +, and the distance from its start in hexadecimal
   (libroblox.so+0x1234): a clock read from one of them is given the engine's clock, held as the engine's is.
   The libraries may be loaded after the engine starts (the game's comes with the game): they are looked for again
   every two seconds. */
struct map_entry {
    uintptr_t start, end, base;                                    /* base: the start of the first piece of that file */
    char name[64];                                                 /* the file's name (a mapping without a name is not kept) */
};
static struct map_entry g_maps[2][2048];
static int g_maps_n[2], g_maps_cur;
static pthread_mutex_t g_maps_lock = PTHREAD_MUTEX_INITIALIZER;

static void maps_refresh(void) {
    pthread_mutex_lock(&g_maps_lock);
    int b = g_maps_cur ^ 1, n = 0;
    FILE *f = fopen("/proc/self/maps", "r");
    char line[1024];
    while (f && fgets(line, sizeof line, f) && n < 2048) {
        unsigned long lo, hi, offset, dmaj, dmin, ino;
        char perms[8];
        int used = 0;
        if (sscanf(line, "%lx-%lx %7s %lx %lx:%lx %lu %n", &lo, &hi, perms, &offset, &dmaj, &dmin, &ino, &used) != 7 || !used)
            continue;                                              /* (the count does not include %n) */
        const char *path = line + used;
        size_t len = strlen(path);
        while (len && (path[len - 1] == '\n' || path[len - 1] == '\r'))
            len--;
        if (!len)
            continue;                                              /* a mapping without a name */
        const char *nm = path;
        for (const char *s = path; *s; s++)                        /* the name alone: what follows the last slash */
            if (*s == '/')
                nm = s + 1;
        struct map_entry *e = &g_maps[b][n];
        memset(e, 0, sizeof *e);
        e->start = (uintptr_t)lo;
        e->end = (uintptr_t)hi;
        snprintf(e->name, sizeof e->name, "%.*s", (int)(len - (size_t)(nm - path)), nm);
        e->base = e->start;
        for (int k = n - 1; k >= 0; k--)                           /* the first piece of that file (the maps come in order of address) */
            if (strcmp(g_maps[b][k].name, e->name) == 0) {
                e->base = g_maps[b][k].base;
                break;
            }
        n++;
    }
    if (f)
        fclose(f);
    g_maps_n[b] = n;
    __atomic_store_n(&g_maps_cur, b, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&g_maps_lock);
}

static const struct map_entry *map_of(uintptr_t a) {
    int cur = __atomic_load_n(&g_maps_cur, __ATOMIC_ACQUIRE), lo = 0, hi = g_maps_n[cur];
    while (lo < hi) {
        int mid = (lo + hi) / 2;
        if (g_maps[cur][mid].start <= a)
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo > 0 && a < g_maps[cur][lo - 1].end ? &g_maps[cur][lo - 1] : NULL;
}

/* An address in the process as it can be written down: in the engine as E+0x...; else the file's name and the
   distance from its start; else as it is */
static const char *where_any(uintptr_t a) {
    static char buf[4][96];
    static int k;
    char *b = buf[k++ & 3];
    if (in_engine(a)) {
        snprintf(b, 96, "E+0x%llx", (unsigned long long)(a - g_base));
        return b;
    }
    const struct map_entry *e = map_of(a);
    if (e)
        snprintf(b, 96, "%s+0x%llx", e->name, (unsigned long long)(a - e->base));
    else
        snprintf(b, 96, "0x%llx", (unsigned long long)a);
    return b;
}

#define CENSUS_MAX 256
struct census_entry {
    uintptr_t caller;
    unsigned char kind;                                            /* 0 clock_gettime, 1 gettimeofday, 2 time */
    unsigned short n_win;
    unsigned n_all;
};
static struct census_entry g_census[CENSUS_MAX];
static int g_census_n;
static pthread_mutex_t g_census_lock = PTHREAD_MUTEX_INITIALIZER;

static void census_note(uintptr_t caller, int kind) {
    pthread_mutex_lock(&g_census_lock);
    int i = 0;
    while (i < g_census_n && !(g_census[i].caller == caller && g_census[i].kind == kind))
        i++;
    if (i == g_census_n && i < CENSUS_MAX) {
        g_census[i].caller = caller;
        g_census[i].kind = (unsigned char)kind;
        g_census_n++;
    } else if (i >= CENSUS_MAX) {
        i = CENSUS_MAX - 1;                                        /* the last place counts for all the others */
    }
    g_census[i].n_win++;
    g_census[i].n_all++;
    pthread_mutex_unlock(&g_census_lock);
}

static int held_caller(uintptr_t a) {
    int cur = __atomic_load_n(&g_held_cur, __ATOMIC_ACQUIRE);
    if (!g_held[cur].n)
        return 0;
    const struct map_entry *e = map_of(a);
    if (!e)
        return 0;
    uintptr_t off = a - e->base;
    for (int i = 0; i < g_held[cur].n; i++)
        if (g_held[cur].off[i] == off && strcmp(g_held[cur].name[i], e->name) == 0)
            return 1;
    return 0;
}

static int (*census_real_clock_gettime)(clockid_t, struct timespec *);
static int (*census_real_gettimeofday)(struct timeval *, void *);
static time_t (*census_real_time)(time_t *);

static int census_clock_gettime(clockid_t clk, struct timespec *ts) {
    int r = census_real_clock_gettime(clk, ts);
    if (r == 0 && ts && (clk == CLOCK_REALTIME || clk == CLOCK_REALTIME_COARSE)) {
        uintptr_t caller = (uintptr_t)__builtin_return_address(0);
        if (held_caller(caller)) {
            int held;
            ts->tv_sec = (time_t)engine_time((long long)ts->tv_sec, 0, &held);
        } else
            census_note(caller, 0);
    }
    return r;
}

static int census_gettimeofday(struct timeval *tv, void *tz) {
    int r = census_real_gettimeofday(tv, tz);
    if (r == 0 && tv) {
        uintptr_t caller = (uintptr_t)__builtin_return_address(0);
        if (held_caller(caller)) {
            int held;
            tv->tv_sec = (time_t)engine_time((long long)tv->tv_sec, 0, &held);
        } else
            census_note(caller, 1);
    }
    return r;
}

static time_t census_time(time_t *t) {
    uintptr_t caller = (uintptr_t)__builtin_return_address(0);
    time_t r = census_real_time(t);
    if (!held_caller(caller)) {
        census_note(caller, 2);
        return r;
    }
    int held;
    r = (time_t)engine_time((long long)r, 0, &held);
    if (t)
        *t = r;
    return r;
}

static const struct hook g_census_table[] = {
    {"clock_gettime", (void *)census_clock_gettime, (void **)&census_real_clock_gettime},
    {"gettimeofday", (void *)census_gettimeofday, (void **)&census_real_gettimeofday},
    {"time", (void *)census_time, (void **)&census_real_time},
};

struct census_module {
    char needle[64];
    char name[80];
    int done;
};
static struct census_module g_census_mod[8];
static int g_census_mod_n, g_census_installed;

struct needle_query {
    const char *needle;
    struct module *m;
};

static int census_find_module(struct dl_phdr_info *info, size_t size, void *data) {   /* the first library whose name holds the needle */
    struct needle_query *q = (struct needle_query *)data;
    (void)size;
    if (!info->dlpi_name || !strstr(info->dlpi_name, q->needle))
        return 0;
    q->m->base = info->dlpi_addr;
    q->m->phdr = info->dlpi_phdr;
    q->m->phnum = info->dlpi_phnum;
    snprintf(q->m->name, sizeof q->m->name, "%s", info->dlpi_name);
    q->m->found = 1;
    return 1;
}


/* Reads the file "census" again and, for a library not seen before, puts the shim between it and the wall clock. */
static void census_install(void) {
    char names[64][64];
    int n = 0;
    read_names(TP(F_CENSUS), names, &n, DEFAULT_CENSUS, (int)(sizeof DEFAULT_CENSUS / sizeof DEFAULT_CENSUS[0]));
    for (int i = 0; i < n; i++) {
        int k;
        for (k = 0; k < g_census_mod_n && strcmp(g_census_mod[k].needle, names[i]) != 0; k++);
        if (k == g_census_mod_n) {
            if (g_census_mod_n >= 8)
                continue;
            memset(&g_census_mod[g_census_mod_n], 0, sizeof g_census_mod[0]);
            snprintf(g_census_mod[g_census_mod_n].needle, sizeof g_census_mod[0].needle, "%s", names[i]);
            g_census_mod_n++;
        } else if (g_census_mod[k].done) {
            continue;
        }
        struct module m;
        memset(&m, 0, sizeof m);
        struct needle_query q = {names[i], &m};
        dl_iterate_phdr(census_find_module, &q);
        if (!m.found) {                                           /* not loaded yet: looked for again in two seconds */
            static char said[8][64];
            static int said_n;
            int k2, known2 = 0;
            for (k2 = 0; k2 < said_n; k2++)
                known2 |= strcmp(said[k2], names[i]) == 0;
            if (!known2 && said_n < 8)
                snprintf(said[said_n++], 64, "%s", names[i]);
            if (!known2)
                say("census: no library loaded yet whose name holds \"%s\" (it is looked for again)", names[i]);
            continue;
        }
        const char *nm = m.name, *s;
        for (s = m.name; *s; s++)
            if (*s == '/')
                nm = s + 1;
        snprintf(g_census_mod[k].name, sizeof g_census_mod[k].name, "%s", nm);
        g_census_mod[k].done = 1;
        uintptr_t symtab = 0, strtab = 0, rela = 0, jmprel = 0;
        size_t syment = sizeof(Elf64_Sym), relasz = 0, pltrelsz = 0;
        int slots = 0;
        if (module_dyn(&m, &symtab, &strtab, &syment, &rela, &relasz, &jmprel, &pltrelsz)) {
            if (rela)
                slots += patch_relocations((const Elf64_Rela *)(void *)rela, relasz / sizeof(Elf64_Rela), m.base, symtab, strtab, syment, NULL, g_census_table, 3, RTLD_DEFAULT, 1);
            if (jmprel)
                slots += patch_relocations((const Elf64_Rela *)(void *)jmprel, pltrelsz / sizeof(Elf64_Rela), m.base, symtab, strtab, syment, NULL, g_census_table, 3, RTLD_DEFAULT, 1);
        }
        if (slots > 0) {
            g_census_installed = 1;
            say("census: the clock as %s reads it is watched: %d slot(s) (the library at 0x%llx)", nm, slots, (unsigned long long)m.base);
        } else
            say("census: %s asks the library for the clock through no slot that could be found", nm);
    }
}

/* ------------------------------------------------------------------ the game's tick
   The time left in the engine's window is counted on tick(), a function of the game's script language: the count is the
   key's end less tick(), and tick() is not a read of the wall clock. It is a starting value and a stopwatch (the game
   made it so on purpose: a changed clock on the phone does not move it), so no hold on any clock reaches it, and it
   kept the real time while all else was held.
   So the game's tick (one function, named "tick" in the game's own table) is given a replacement: it asks the game's
   helper for the real tick, and once the hold is engaged it answers with the held time of the engine's clock (as the
   tick counts: from the epoch, in the phone's own time) plus the part of the time since that is less than half a
   minute. The count in the window then stands still, whether the game's script rounds, floors or ceils it (up to a
   minute under what it was when the hold came); and a script that measures short times with tick() still can, within
   the half minute (twice a minute the tick goes back by up to half a minute).
   The exchange is one instruction for one instruction, as with the engine's own calls (a thread in the function goes
   on; a thread coming to it jumps to the replacement). The first word of the function is compared with the one this
   build of the game's library has: in another build the tick is left alone and the log says so. The file "tick-place"
   of the trace can name another: the library, +, the function's distance from its start, the helper's, the pusher's
   (the function of the script system that puts a number on its stack), and the first word, all in hex. The file
   "no-tick" leaves the game's tick alone. */
#define TICK_PLACE_DEFAULT "libroblox.so+0x23c76d0 0x1fd0708 0x22781ec 0xa9be7bfd"
static double (*game_tick_real)(void);                            /* double (void): the game's own tick */
static unsigned g_tick_asked;                                     /* how often the scripts asked the game's tick since the last report */
static void (*game_push_number)(void *, double);                  /* the script system's: a number onto its stack */
static int g_tick_done;

__attribute__((unused)) static int game_tick(void *L) {           /* the game's "tick" for the scripts (unused by a build that only traces) */
    __atomic_add_fetch(&g_tick_asked, 1u, __ATOMIC_RELAXED);
    double v = game_tick_real();
    if (g_hold) {
        time_t tt = (time_t)g_hold;
        struct tm tm;
        localtime_r(&tt, &tm);                                    /* the tick counts from the epoch in the phone's own time */
        double h = (double)g_hold + (double)tm.tm_gmtoff;
        if (v > h)
            v = h + fmod(v - h, 30.0);                            /* the held time, and the part of the time since that is less than half a minute */
    }
    v += g_tick_shift;                                            /* as far as the file "tick-shift" says: a count taken from the tick shows another number */
    game_push_number(L, v);
    return 1;
}

#if DELTA_KEEP_LICENCE
static int tick_install(void) {
    if (g_tick_done || access(TP(F_NOTICK), F_OK) == 0)
        return g_tick_done;
    char line[256];
    FILE *f = fopen(TP(F_TICKPLACE), "r");
    if (!f)
        snprintf(line, sizeof line, "%s", TICK_PLACE_DEFAULT);
    else {
        if (!fgets(line, sizeof line, f))
            line[0] = 0;
        fclose(f);
    }
    for (int i = 0; line[i]; i++)
        if (line[i] == '\n' || line[i] == '\r')
            line[i] = 0;
    char *plus = strrchr(line, '+');
    unsigned long long fn = 0, helper = 0, push = 0, first = 0;
    if (!plus || plus == line || sscanf(plus + 1, "%llx %llx %llx %llx", &fn, &helper, &push, &first) != 4)
        return 0;
    *plus = 0;
    struct module m;
    memset(&m, 0, sizeof m);
    struct needle_query q = {line, &m};
    dl_iterate_phdr(census_find_module, &q);
    if (!m.found)
        return 0;                                                 /* not loaded yet: looked for again in two seconds */
    uintptr_t at = (uintptr_t)m.base + (uintptr_t)fn;
    if (*(const uint32_t *)(void *)at != (uint32_t)first) {
        say("tick: the game's tick at %s+0x%llx does not begin with the word this build of the game's library has (0x%x): it is left alone", line, fn, *(const uint32_t *)(void *)at);
        g_tick_done = -1;
        return 0;
    }
    long page = sysconf(_SC_PAGESIZE);
    uint8_t *stub = map_near((size_t)page, at, at + 4);
    if (!stub) {
        say("tick: no page for the jump within reach of the game's tick: it is left alone");
        g_tick_done = -1;
        return 0;
    }
    uint32_t code[4] = {0x58000050u, 0xD61F0200u, 0, 0};          /* ldr x16, #8; br x16; the address of the replacement */
    uint64_t replacement = (uint64_t)(uintptr_t)&game_tick;
    memcpy(&code[2], &replacement, sizeof replacement);
    memcpy(stub, code, sizeof code);
    __builtin___clear_cache((char *)stub, (char *)stub + sizeof code);
    if (mprotect(stub, (size_t)page, PROT_READ | PROT_EXEC) != 0) {
        say("tick: the page of the jump cannot be made executable: %s", strerror(errno));
        near_release(stub, (size_t)page);
        g_tick_done = -1;
        return 0;
    }
    game_tick_real = (double (*)(void))(m.base + (uintptr_t)helper);
    game_push_number = (void (*)(void *, double))(m.base + (uintptr_t)push);
    uintptr_t pg = at & ~((uintptr_t)page - 1);
    int prot = prot_of(at);
    if (mprotect((void *)pg, (size_t)page, PROT_READ | PROT_EXEC | PROT_WRITE) != 0) {
        say("tick: the page of the game's tick cannot be made writable: %s", strerror(errno));
        g_tick_done = -1;
        return 0;
    }
    long long d = (long long)(uintptr_t)stub - (long long)at;
    *(volatile uint32_t *)at = 0x14000000u | (((unsigned int)(d >> 2)) & 0x03FFFFFFu);   /* b the stub */
    __builtin___clear_cache((char *)at, (char *)at + 4);
    if (prot & (PROT_READ | PROT_EXEC | PROT_WRITE))
        mprotect((void *)pg, (size_t)page, prot);
    g_tick_done = 1;
    say("tick: the game's tick (%s+0x%llx) answers with the engine's clock when that is held; its helper at +0x%llx, the number is put at +0x%llx", line, fn, helper, push);
    return 1;
}

/* Every ten seconds: whether the scripts ask the game's tick (a count in a window that stands still is asked
   from there: so the next trace says if it is) */
#endif

static void tick_report(void) {
    unsigned n = __atomic_exchange_n(&g_tick_asked, 0u, __ATOMIC_RELAXED);
    if (g_tick_done > 0)
        say("tick: the scripts asked the game's tick %u time(s) in 10 s, and had the held time", n);
}

/* Every ten seconds: which place read the clock how often */
static void census_report(void) {
    if (!g_census_installed)
        return;
    struct census_entry snap[CENSUS_MAX];
    int n;
    pthread_mutex_lock(&g_census_lock);
    n = g_census_n;
    memcpy(snap, g_census, (size_t)n * sizeof snap[0]);
    for (int i = 0; i < n; i++)
        g_census[i].n_win = 0;
    pthread_mutex_unlock(&g_census_lock);
    for (int i = 1; i < n; i++) {                                  /* the busiest first */
        struct census_entry x = snap[i];
        int j = i;
        while (j > 0 && snap[j - 1].n_win < x.n_win) {
            snap[j] = snap[j - 1];
            j--;
        }
        snap[j] = x;
    }
    static const char *const kinds[] = {"clock_gettime", "gettimeofday", "time"};
    int places = 0;
    unsigned others = 0;
    for (int i = 0; i < n; i++) {
        if (!snap[i].n_win)
            continue;
        if (places < 12)
            say("census: %s from %s: %u read(s) in 10 s (%u in all)", kinds[snap[i].kind], where_any(snap[i].caller), snap[i].n_win, snap[i].n_all);
        else
            others += snap[i].n_win;
        places++;
    }
    if (places > 12)
        say("census: and %u read(s) from %d other place(s)", others, places - 12);
}

/* The engine is plain from the moment its initialisers have run, before the app's JNI_OnLoad call returns: the first
   dump comes at once. A build that sits beside the app under another package starts without the access to all files,
   which the app asks for at its start: until a directory is writable (and no longer than three minutes) it is asked
   again every five seconds. The last dump is 30 seconds after the first that worked: by then the engine has run.
   The thread ends there; the licence has a thread of its own from the start. */
static void *dumper(void *arg) {
    (void)arg;
    uint64_t first = 0;
    pick_dir();
    say("the dump thread: at 0.3 s and at 2 s%s", g_dir[0] ? ", then at 30 s" : "; no directory is writable yet: it is tried again every 5 s for three minutes");
    usleep(300 * 1000);
    if (dump("t0"))
        first = now_ms();
    usleep(1700 * 1000);
    if (dump("t1") && !first)
        first = now_ms();
    for (int i = 0; i < 36 && !first; i++) {
        usleep(5000 * 1000);
        if (dump("late"))
            first = now_ms();
    }
    if (!first) {
        say("no dump in three minutes: giving up (no directory ever became writable)");
        return NULL;
    }
    if (now_ms() - first < 30000)
        usleep((useconds_t)(30000 - (now_ms() - first)) * 1000);
    dump("t30");
    say("done: the dumps");
    return NULL;
}

#if DELTA_KEEP_LICENCE
/* While the engine runs, the copy of the licence follows the files (licence_follow). */
static void *keeper(void *arg) {
    (void)arg;
    int present = access(g_lic[0], R_OK) == 0 && access(g_lic[1], R_OK) == 0;
    for (;;) {
        licence_follow();
        int there = access(g_lic[0], R_OK) == 0 && access(g_lic[1], R_OK) == 0;
        if (there != present) {
            present = there;
            if (!there && access(TP(F_LIC_KEY), R_OK) == 0)
                say("the licence: its files are gone (by this engine if a line above says it removed them; else by another build's): they are put back when the engine starts next");
        }
        sleep(2);
    }
    return NULL;
}
#endif

/* Reads the files of the trace again every second: what the engine is given can be changed while the app runs. */
static void *tuner(void *arg) {
    (void)arg;
    for (int tick = 0;; tick++) {
        tune_refresh();
#if DELTA_KEEP_LICENCE
        licence_ensure(1);                                        /* the storage may have become writable just now (the access granted) */
#endif
#if DELTA_KEEP_LICENCE
        standin_refresh();                                        /* what the files say of the stand-in; its recordings to their file when it can be written */
#endif
        if (__atomic_load_n(&g_asked_new, __ATOMIC_RELAXED) || tick % 30 == 29) {   /* the names the engine was refused: their addresses, looked up again */
            __atomic_store_n(&g_asked_new, 0, __ATOMIC_RELAXED);
            addr_refresh();
        }
        if (g_valve_since && now_ms() - g_valve_since > 60000)       /* the valve: the run stood a minute with what was switched on */
            valves_closed();
        if (tick % 2 == 1) {                                      /* the map of the process, and libraries loaded since */
            maps_refresh();
            census_install();
#if DELTA_KEEP_LICENCE
            tick_install();
            ca_swap(1);                                           /* the engine's bundle of roots: the stand-in's root is still in its place */
#endif
        }
        if (tick % 10 == 9) {
            tick_report();
            census_report();
        }
        sleep(1);
    }
    return NULL;
}

static void start_thread(void *(*fn)(void *), const char *what) {
    pthread_t t;
    if (pthread_create(&t, NULL, fn, NULL) == 0)
        pthread_detach(t);
    else
        say("the %s thread could not be started", what);
}

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    pick_dir();                                                   /* first: the log file is in that directory */
    paths_init();
    int watching = 0;
    devid_read();                                                 /* before the engine comes: a fixed id needs the shim's tables in Java's interface */
    if (access(TP(F_JNI), F_OK) == 0 || g_devid[0]) {             /* the engine is to be watched at Java's interface from a start on, or its id is fixed */
        double from = number_in(TP(F_JNI), 1.0), starts = number_in(TP(F_JNI_STARTS), 0.0) + 1.0;
        FILE *sf = fopen(TP(F_JNI_STARTS), "w");
        if (sf) {
            fprintf(sf, "%.0f\n", starts);
            fclose(sf);
        }
        if (starts < from)
            say("jni: the watching of Java's interface begins with start number %.0f of this build (this is number %.0f)", from, starts);
        else if (g_devid[0]) {                                    /* a fixed id is given: the tables are what answer for it, so they are not left out */
            if (remove(TP(F_JNI_FAILED)) == 0)
                say("jni: the valve's file is taken away: the engine is given a fixed id, and without the tables it would be given the phone's own");
            watching = jni_begin(vm);
        } else if (valve_open(F_JNI_FAILED, "jni: the watching of Java's interface"))
            watching = jni_begin(vm);
    }
    say("shim %s: pid %d%s", SHIM_VERSION, (int)getpid(), g_dir[0] ? "" : ": no directory is writable yet (is the access to all files granted to the app?)");
    void *h = dlopen(REAL_NAME, RTLD_NOW | RTLD_LOCAL);
    if (!h) {
        const char *e = dlerror();
        say("dlopen(%s) by its name did not work: %s", REAL_NAME, e ? e : "?");
        Dl_info me;
        char p[PATH_MAX];
        if (dladdr((void *)&JNI_OnLoad, &me) && me.dli_fname) {   /* the real one lies in this shim's own directory */
            snprintf(p, sizeof p, "%s", me.dli_fname);
            char *s = strrchr(p, '/');
            if (s) {
                snprintf(s + 1, sizeof p - (size_t)(s + 1 - p), "%s", REAL_NAME);
                h = dlopen(p, RTLD_NOW | RTLD_LOCAL);
                e = h ? NULL : dlerror();
                say("dlopen(%s): %s%s", p, h ? "loaded" : "failed", e ? e : "");
            }
        }
    }
    if (!h) {
        say("the engine could not be loaded: the app goes on without it");
        return JNI_VERSION_1_6;
    }
    int missing = 0;
    for (int i = 0; i < kNameCount; i++) {
        g_fwd[i] = dlsym(h, kNames[i]);
        if (!g_fwd[i]) {
            missing++;
            say("not in the engine: %s", kNames[i]);
        }
    }
    say("%d of %d exported functions forwarded to the engine", kNameCount - missing, kNameCount);
    g_handle = h;
    hook_imports();
    tune_refresh();                                              /* what the engine is given, from the files of the trace */
#if DELTA_KEEP_LICENCE
    /* the engine's own calls to the kernel are relayed (not while no-raw exists; raw-syscalls forces it) */
    if (access(TP(F_NORAW), F_OK) != 0 || access(TP(F_RAW), F_OK) == 0)
        install_raw();
    helper_hooks_install();                                       /* the engine's helpers for the licence say who asks them */
#else
    /* a build that only traces is passive: the engine's code is not touched where it is not watched. The places the
       shim knows how to stub or relay are Delta's (its helpers, its direct calls to the kernel); in another engine they
       would be so many wrong addresses. So here nothing is relayed or stubbed unless the file raw-syscalls asks for it,
       the game's tick is left alone, and there is no stand-in (the licence is not this build's business) */
    if (access(TP(F_RAW), F_OK) == 0)
        install_raw();
#endif
#if DELTA_KEEP_LICENCE
    keep_licence();                                              /* before the engine starts: its licence files are made the copy's again */
#endif
#if DELTA_KEEP_LICENCE
    named_refresh();
    standin_begin();                                             /* before the engine's own code runs: the stand-in's root is in the engine's bundle */
    start_thread(tuner, "tuner");
#else
    start_thread(tuner, "tuner");
    dump("load");                                                /* the engine is plain from the moment its initialisers have run: written out now, before anything can end the process */
#endif
#if DELTA_KEEP_LICENCE
    start_thread(keeper, "keeper");
#endif
    start_thread(dumper, "dump");
    jint (*onload)(JavaVM *, void *) = (jint (*)(JavaVM *, void *))dlsym(h, "JNI_OnLoad");
    jint r = onload ? onload(watching ? g_jni_fake_vm : vm, reserved) : JNI_VERSION_1_6;
    say("the engine's JNI_OnLoad returned %d", (int)r);
#if DELTA_KEEP_LICENCE
    ca_swap(1);                                                  /* the engine's own start may set its data as it was */
#endif
    return r;
}
