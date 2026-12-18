/* The dump shim of Delta (2.750.2046-03): libzstd-jni-1.5.7-6.so.

Delta's engine library is the file the app loads as the compression library zstd-jni (Roblox's own code loads it by
that name; Delta's loader class only declares its natives, which the library registers from JNI_OnLoad). The engine's
code is packed: 19,661 functions encrypted in 11.8 MB, made plain by an obfuscated initialiser when the library is
loaded. This shim takes the library's name in the APK; the real library sits next to it as
libzstd-jni-1.5.7-6.real.so. When the app loads "its" library, this one:

  1. loads the real one with dlopen (its initialisers run there, the unpacker with them);
  2. fills the table the generated forwarders.S jumps through, one entry per exported function;
  3. starts a thread that writes the real library's mapped memory to storage, 1.5 s and 30 s after the load;
  4. calls the real JNI_OnLoad with the arguments it was given, and returns what it returns.

So the app sees its library, and the engine is on disk in plain. Nothing of the app's Java side is touched.

The dump (engine-<build>-<tag>.dmp): a header, then for each loadable segment its memory as it is mapped, memsz bytes
a time. <build>-log.txt says what happened; maps-<build>-<tag>.txt has the engine's lines of /proc/self/maps.
The build is the name the workflow gives the shim (-DBUILD_TAG); the tag is t1 or t30.

Build: build.sh <ndk> <output.so> [tag] (the Android NDK). The repack of the APK and its signing: repack.py, .github/workflows/delta-dump.yml.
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
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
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

static void say(const char *fmt, ...) {
    char line[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(line, sizeof line, fmt, ap);
    va_end(ap);
    __android_log_print(ANDROID_LOG_INFO, LOG_TAG, "%s", line);
    if (g_dir[0]) {
        char p[PATH_MAX];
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

/* The engine is plain from the moment its initialisers have run, before the app's JNI_OnLoad call returns: the first
   dump comes at once. A build that sits beside the app under another package starts without the access to all files,
   which the app asks for at its start: until a directory is writable (and no longer than three minutes) it is asked
   again every five seconds. The last dump is 30 seconds after the first that worked: by then the engine has run. */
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
    say("done");
    return NULL;
}

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    pick_dir();                                                   /* first: the log file is in that directory */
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
    pthread_t t;
    if (pthread_create(&t, NULL, dumper, NULL) == 0) {
        pthread_detach(t);
    } else {
        say("the dump thread could not be started");
    }
    jint (*onload)(JavaVM *, void *) = (jint (*)(JavaVM *, void *))dlsym(h, "JNI_OnLoad");
    jint r = onload ? onload(vm, reserved) : JNI_VERSION_1_6;
    say("the engine's JNI_OnLoad returned %d", (int)r);
    return r;
}
