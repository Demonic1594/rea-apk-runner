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

#define REAL_NAME     "libzstd-jni-1.5.7-6.real.so"
#define SHIM_VERSION  "1"
#define LOG_TAG       "DeltaDump"
#ifndef BUILD_TAG
#define BUILD_TAG     "delta"                                   /* which build this shim is in: it names the files */
#endif
#define MAX_SEGS      24
#define TRACE_DIR     "/storage/emulated/0/KawaiiDebug/delta-trace"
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
                          are given the engine's clock, held as the engine's is; unless the file says otherwise the
                          clock of the game's script language (os.date, os.time: DEFAULT_HELD_CALLERS, in this build
                          of the game's library)
     no-tick              while it exists, the game's tick is left alone
     tick-place           another tick for another build of the game's library: the name, +, the function's distance
                          from the library's start, the helper's, the pusher's, the first word, in hex

   A file that is not there leaves the build its defaults: the key service is not reached once a licence was seen,
   the engine's own calls to the kernel are relayed, and the clock of the game's script language is held. So on a
   phone where nobody writes the files, one key entered once is the end of it.
   The clocks that measure durations (CLOCK_MONOTONIC, ...) are left alone. */
static const char *const DEFAULT_BLOCK_LICENSED[] = {"platoboost", "0e.nz"};
static const char *const DEFAULT_CENSUS[] = {"libroblox"};
static const char *const DEFAULT_HELD_CALLERS[] = {"libroblox.so+0x415c188", "libroblox.so+0x415c6dc"};
enum {
    F_SHIFT, F_HOLD, F_REAL, F_BLOCK, F_BLOCK_LICENCED, F_NORESTORE,
    F_LIC_DIR, F_LIC_DOT, F_LIC_KEY, F_SEEN, F_PREV_DIR, F_PREV_DOT, F_PREV_KEY, F_NOTOURS_DIR, F_NOTOURS_DOT, F_NOTOURS_KEY, F_RAW,
    F_CENSUS, F_HELD, F_NORAW, F_NOTICK, F_TICKPLACE,
    F_COUNT
};
static const char *const TRACE_FILES[F_COUNT] = {
    "shift", "hold-hours", "real-time-callers", "block", "block-licensed", "no-restore",
    "licence", "licence/.license", "licence/license", "licence/seen-at", "licence/previous", "licence/previous/.license",
    "licence/previous/license", "licence/not-ours", "licence/not-ours/.license", "licence/not-ours/license", "raw-syscalls", "census", "held-callers", "no-raw", "no-tick",
    "tick-place",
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
#define HOLD_HOURS 4.0
static const uintptr_t REAL_TIME_CALLERS[] = {0xeb72f4, 0xeb775c, 0xeb7f70, 0xde5398, 0x10e6cb0};

static pthread_mutex_t g_tune = PTHREAD_MUTEX_INITIALIZER;        /* one reader of the files at a time; the engine's side reads the memory without it */
static long long g_shift, g_seen, g_hold;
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

/* Reads the files of the trace and sets what the engine is given from them. Says what changed. */
static void tune_refresh(void) {
    static int first = 1;
    pthread_mutex_lock(&g_tune);
    double hours = number_in(TP(F_HOLD), HOLD_HOURS);
    long long shift = (long long)number_in(TP(F_SHIFT), 0.0), seen = (long long)number_in(TP(F_SEEN), 0.0), hold = 0;
    if (hours > 0 && seen > 0)
        hold = seen + (long long)(hours * 3600.0);
    int licensed = access(TP(F_LIC_DOT), R_OK) == 0 && access(TP(F_LIC_KEY), R_OK) == 0;
    int nb = g_block_cur ^ 1, nr = g_real_cur ^ 1, hr = g_held_cur ^ 1;
    g_held[hr].n = 0;
    {
        FILE *f = fopen(TP(F_HELD), "r");
        for (int di = 0; !f && di < (int)(sizeof DEFAULT_HELD_CALLERS / sizeof DEFAULT_HELD_CALLERS[0]); di++)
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
    if (first || hold != hold_was)
        say(hold ? "the hold: the licence was first seen at %s; the engine's clock will not go past %s (%g h after it)"
                 : "the hold: none (no licence seen yet, or hold-hours is 0)",
            hold ? time_text(seen) : "", hold ? time_text(hold) : "", hours);
    if (first || block_now != block_was)
        say("the block: %d name(s) in \"block\", %d in \"block-licensed\" (they count once a licence has been seen)", g_block_n[nb][0], g_block_n[nb][1]);
    if (first)
        say("the places given the real time: %d, %s", n, from_file ? "named in the file real-time-callers" : "as named in the shim (this build of the engine)");
    first = 0;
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

static int hook_stat(const char *path, struct stat *st) {
    int r = real_stat(path, st);
    TRACE(120, "file: stat(\"%s\") -> %d%s, from %s", path ? path : "(null)", r, (r == 0 && st && S_ISDIR(st->st_mode)) ? ", a directory" : "", where(CALLER));
    return r;
}

static int hook_lstat(const char *path, struct stat *st) {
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

static int hook_unlink(const char *path) {
    int r = real_unlink(path);
    TRACE(40, "file: unlink(\"%s\") -> %d, from %s", path ? path : "(null)", r, where(CALLER));
    return r;
}

static int hook_remove(const char *path) {
    int r = real_remove(path);
    TRACE(40, "file: remove(\"%s\") -> %d, from %s", path ? path : "(null)", r, where(CALLER));
    return r;
}

static int hook_rename(const char *from, const char *to) {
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
static int keep_licence(void) {
    if (access(TP(F_LIC_DOT), R_OK) != 0 || access(TP(F_LIC_KEY), R_OK) != 0)
        return licence_follow();                                   /* no copy yet: what lies there is taken as ours */
    if (access(TP(F_NORESTORE), F_OK) == 0)
        return 0;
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

/* A page that can hold code within 128 MB of a range of the process (a jump reaches that far): the first free place
   above it, then below it. NULL when there is none. */
static void *map_near(size_t size, uintptr_t lo, uintptr_t hi) {
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
    const uintptr_t reach = 100u << 20, step = 0x10000;
    const uintptr_t lowest = lo > reach ? lo - reach : 0x10000, highest = hi + reach;
    for (int with_flag = 1; with_flag >= 0; with_flag--) {
        int flags = MAP_PRIVATE | MAP_ANONYMOUS | (with_flag ? MAP_FIXED_NOREPLACE : 0), unknown = 0;
        for (uintptr_t hint = hi + 0x100000; hint < highest; hint += step) {
            void *p = mmap((void *)hint, size, PROT_READ | PROT_WRITE, flags, -1, 0);
            if (p == MAP_FAILED) {
                if (errno == EINVAL && with_flag) {                /* the flag is not known here */
                    unknown = 1;
                    break;
                }
                if (!with_flag)
                    break;
                continue;                                          /* the place is taken: the next one */
            }
            if ((uintptr_t)p >= lowest && (uintptr_t)p < highest)
                return p;
            munmap(p, size);                                       /* the kernel chose another place: of no use here */
            if (!with_flag)
                break;
        }
        if (unknown)
            continue;
        uintptr_t hint = lo > 0x100000 + size ? lo - 0x100000 - size : lowest;
        while (hint > lowest && hint < lo) {
            void *p = mmap((void *)hint, size, PROT_READ | PROT_WRITE, flags, -1, 0);
            if (p == MAP_FAILED) {
                if (errno == EINVAL && with_flag)
                    break;
            } else if ((uintptr_t)p >= lowest && (uintptr_t)p < highest)
                return p;
            else
                munmap(p, size);
            if (!with_flag)
                break;
            hint = hint > lowest + step ? hint - step : lowest;
        }
    }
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
        munmap(mem, size);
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

static int hook_getaddrinfo(const char *host, const char *serv, const struct addrinfo *hints, struct addrinfo **res) {
    int b = blocked(host);
    if (b) {
        TRACE(40, "net: getaddrinfo(\"%s\") refused: the file \"block%s\" names it", host ? host : "(null)", b == 2 ? "-licensed" : "");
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
    int r = real_connect(fd, addr, len);
    TRACE(60, "net: connect(%s) -> %d, from %s", text, r, where(CALLER));
    return r;
}

static ssize_t hook_sendto(int fd, const void *buf, size_t n, int flags, const struct sockaddr *addr, socklen_t len) {
    ssize_t r = real_sendto(fd, buf, n, flags, addr, len);
    TRACE(30, "net: sendto(%d, %d byte(s)) -> %d, from %s", fd, (int)n, (int)r, where(CALLER));
    return r;
}

static ssize_t hook_recvfrom(int fd, void *buf, size_t n, int flags, struct sockaddr *addr, socklen_t *len) {
    ssize_t r = real_recvfrom(fd, buf, n, flags, addr, len);
    TRACE(30, "net: recvfrom(%d) -> %d, from %s", fd, (int)r, where(CALLER));
    return r;
}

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
static void (*game_push_number)(void *, double);                  /* the script system's: a number onto its stack */
static int g_tick_done;

static int game_tick(void *L) {                                   /* the game's "tick" for the scripts */
    double v = game_tick_real();
    if (g_hold) {
        time_t tt = (time_t)g_hold;
        struct tm tm;
        localtime_r(&tt, &tm);                                    /* the tick counts from the epoch in the phone's own time */
        double h = (double)g_hold + (double)tm.tm_gmtoff;
        if (v > h)
            v = h + fmod(v - h, 30.0);                            /* the held time, and the part of the time since that is less than half a minute */
    }
    game_push_number(L, v);
    return 1;
}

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
        munmap(stub, (size_t)page);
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
        if (tick % 2 == 1) {                                      /* the map of the process, and libraries loaded since */
            maps_refresh();
            census_install();
            tick_install();
        }
        if (tick % 10 == 9)
            census_report();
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
    if (access(TP(F_NORAW), F_OK) != 0 || access(TP(F_RAW), F_OK) == 0)   /* the engine's own calls to the kernel are relayed (not while no-raw exists; raw-syscalls of the first builds forces it) */
        install_raw();
#if DELTA_KEEP_LICENCE
    keep_licence();                                              /* before the engine starts: its licence files are made the copy's again */
#endif
    start_thread(tuner, "tuner");
#if DELTA_KEEP_LICENCE
    start_thread(keeper, "keeper");
#endif
    start_thread(dumper, "dump");
    jint (*onload)(JavaVM *, void *) = (jint (*)(JavaVM *, void *))dlsym(h, "JNI_OnLoad");
    jint r = onload ? onload(vm, reserved) : JNI_VERSION_1_6;
    say("the engine's JNI_OnLoad returned %d", (int)r);
    return r;
}
