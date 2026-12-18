/* The test of the shim on a desktop: loads the shim as the app would, through its JNI_OnLoad, calls forwarders, waits
   for the first dump and checks it against the memory it was taken from. Built and run by run.sh. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <jni.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <sys/syscall.h>
#include <sys/time.h>

#pragma pack(push, 1)
struct seg { uint64_t vaddr, memsz, filesz, flags; };
struct hdr { char magic[8]; uint32_t version, nseg; uint64_t base, when_ms; char name[256]; struct seg seg[24]; };
#pragma pack(pop)

static int failures;
static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "ok  " : "FAIL", what);
    if (!ok)
        failures++;
}

static int put_text(const char *path, const char *text) {      /* writes the text to the file: 1 if it could */
    FILE *f = fopen(path, "w");
    if (!f)
        return 0;
    fputs(text, f);
    return fclose(f) == 0;
}

static int file_is(const char *path, const char *text) {       /* does the file hold exactly this text? */
    FILE *f = fopen(path, "rb");
    if (!f)
        return 0;
    char buf[256];
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = 0;
    return strcmp(buf, text) == 0;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);                             /* a line is out when it is printed: the last says where a crash is */
    const char *dir = argv[1];
    char p[4096];
    snprintf(p, sizeof p, "%s/libzstd-jni-1.5.7-6.so", dir);
    void *shim = dlopen(p, RTLD_NOW | RTLD_LOCAL);
    if (!shim) {
        printf("FAIL the shim does not load: %s\n", dlerror());
        return 1;
    }
    jint (*onload)(JavaVM *, void *) = (jint (*)(JavaVM *, void *))dlsym(shim, "JNI_OnLoad");
    check(onload && onload((JavaVM *)0x1234, (void *)0x5678) == 0x00010006, "the shim's JNI_OnLoad returns what the engine's did (the engine's got the arguments through)");
    int (*f147)(void) = (int (*)(void))dlsym(shim, "Java_com_github_luben_zstd_Zstd_windowLogMin");
    int (*f1)(void) = (int (*)(void))dlsym(shim, "Java_com_github_luben_zstd_ZstdBufferDecompressingStreamNoFinalizer_createDStreamNative");
    check(f147 && f147() == 1000 + 148 && f1 && f1() == 1000 + 1, "forwarders reach the engine's functions (two tried: the last and the first of the list, each returning its own number)");
    sleep(3);
    snprintf(p, sizeof p, "%s/engine-test-t1.dmp", dir);
    FILE *f = fopen(p, "rb");
    if (!f) {
        printf("FAIL no dump at %s\n", p);
        return 1;
    }
    static struct hdr h;
    if (fread(&h, sizeof h, 1, f) != 1) {
        printf("FAIL the dump is shorter than its header\n");
        return 1;
    }
    check(memcmp(h.magic, "DELTADMP", 8) == 0 && h.version == 1 && h.nseg > 0 && h.nseg <= 24, "the dump has the header: magic, version 1, segment count");
    Dl_info info;
    void *real = dlopen("libzstd-jni-1.5.7-6.real.so", RTLD_NOW | RTLD_NOLOAD);
    check(real != NULL && real != shim, "the engine is loaded as a library of its own beside the shim");
    dladdr((void *)f147, &info);                /* f147 is the shim's forwarder: find the engine's own function */
    void *engine_fn = dlsym(real, "Java_com_github_luben_zstd_Zstd_windowLogMin");
    Dl_info einfo;
    dladdr(engine_fn, &einfo);
    check((uint64_t)einfo.dli_fbase == h.base, "the dump's base is the engine's load address");
    check(strstr(h.name, "libzstd-jni-1.5.7-6.real.so") != NULL, "the dump names the engine's path");
    /* where the engine's function is in the dump: the segment holding it, after those before it */
    uint64_t off = (uint64_t)((char *)engine_fn - (char *)einfo.dli_fbase), file = sizeof h;
    int seg = -1;
    for (uint32_t i = 0; i < h.nseg; i++) {
        if (h.seg[i].vaddr <= off && off < h.seg[i].vaddr + h.seg[i].memsz)
            seg = (int)i;
        if (seg < 0)
            file += h.seg[i].memsz;
    }
    check(seg >= 0 && (h.seg[seg].flags & 1), "the engine's code lies in the dump's executable segment");
    int same = 0;
    if (seg >= 0) {
        unsigned char memory[64], dumped[64];
        memcpy(memory, engine_fn, 64);
        fseek(f, (long)(file + off - h.seg[seg].vaddr), SEEK_SET);
        same = fread(dumped, 1, 64, f) == 64 && memcmp(memory, dumped, 64) == 0;
    }
    check(same, "64 bytes of the engine's code in the dump are the bytes in memory");
    fclose(f);
    snprintf(p, sizeof p, "%s/test-log.txt", dir);
    f = fopen(p, "r");
    char line[1024];
    int forwarded = 0, written = 0;
    while (f && fgets(line, sizeof line, f)) {
        if (strstr(line, "of 149 exported functions forwarded"))
            forwarded = 1;
        if (strstr(line, "written"))
            written = 1;
    }
    if (f)
        fclose(f);
    check(forwarded, "the log says all 149 functions were forwarded");
    check(written, "the log says the dump was written");
    /* the hooks: the fake engine reads the clock, opens a file and stats one, through the slots the shim rewrote */
    long (*fake_now)(void) = (long (*)(void))dlsym(real, "fake_now");
    long (*fake_mono)(void) = (long (*)(void))dlsym(real, "fake_mono");
    long (*fake_time)(void) = (long (*)(void))dlsym(real, "fake_time");
    long (*fake_day)(void) = (long (*)(void))dlsym(real, "fake_day");
    int (*fake_open)(void) = (int (*)(void))dlsym(real, "fake_open");
    int (*fake_stat)(void) = (int (*)(void))dlsym(real, "fake_stat");
    void (*fake_touch)(void) = (void (*)(void))dlsym(real, "fake_touch");
    long (*fake_wait)(void) = (long (*)(void))dlsym(real, "fake_wait");
    long (*fake_raw)(long, struct timespec *) = (long (*)(long, struct timespec *))dlsym(real, "fake_raw");
    long (*fake_raw_day)(struct timeval *) = (long (*)(struct timeval *))dlsym(real, "fake_raw_day");
    long (*fake_raw_keep)(struct timespec *) = (long (*)(struct timespec *))dlsym(real, "fake_raw_keep");
    long (*fake_raw_tid)(void) = (long (*)(void))dlsym(real, "fake_raw_tid");
    long (*fake_via_dlsym)(void) = (long (*)(void))dlsym(real, "fake_via_dlsym");
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    long real_wall = (long)time(NULL), real_mono = ts.tv_sec;
    long shifted = 100000;                                     /* run.sh wrote it to the file of the clock */
    check(fake_now && fake_now() - real_wall >= shifted - 2 && fake_now() - real_wall <= shifted + 2, "the engine's clock_gettime(CLOCK_REALTIME) runs 100000 s ahead, as the file says");
    check(fake_time && fake_time() - real_wall >= shifted - 2 && fake_time() - real_wall <= shifted + 2, "the engine's time() too");
    check(fake_day && fake_day() - real_wall >= shifted - 2 && fake_day() - real_wall <= shifted + 2, "the engine's gettimeofday() too");
    check(fake_mono && fake_mono() - real_mono >= -2 && fake_mono() - real_mono <= 2, "the engine's CLOCK_MONOTONIC is not moved (a clock that measures durations)");
    long w = fake_wait ? fake_wait() : -1;
    check(w >= 150 && w < 5000, "a wait until a moment of the engine's clock (pthread_cond_timedwait) takes its fifth of a second although the clock is shifted: without more it would wait 100000 s");
    check(fake_open && fake_open() >= 0 && fake_stat && fake_stat() == 0, "the engine's open and stat still work through the hooks");
    if (fake_touch)
        fake_touch();
    snprintf(p, sizeof p, "%s/test-log.txt", dir);
    f = fopen(p, "r");
    int hooked = 0, seen_open = 0, seen_stat = 0, seen_raw = 0;
    char names[64][40] = {{0}};
    int nnames = 0;
    while (f && fgets(line, sizeof line, f)) {
        const char *h = strstr(line, "hook: ");
        if (h && strstr(line, " in the slot at ")) {
            hooked++;                                          /* slots */
            char nm[40] = {0};
            sscanf(h + 6, "%39[^,]", nm);
            int known = 0;
            for (int k = 0; k < nnames; k++)
                known |= strcmp(names[k], nm) == 0;
            if (!known && nnames < 64)
                snprintf(names[nnames++], 40, "%s", nm);
        }
        if (strstr(line, "file: open(\"/dev/null\""))
            seen_open = 1;
        if (strstr(line, "file: stat(\"/dev/null\")"))
            seen_stat = 1;
        if (strstr(line, "direct calls to the kernel are relayed"))
            seen_raw = 1;
    }
    if (f)
        fclose(f);
    char what[200];
    snprintf(what, sizeof what, "%d of the engine's imports watched, in %d slot(s) (26 are to be found in the fake engine on a desktop: the other four are fopen64, _exit and Android's log and property calls)", nnames, hooked);
    check(nnames == 26 && hooked > 26, what);
    check(seen_open && seen_stat, "the engine's open and stat are in the log");
    check(seen_raw, "the log says how many of the engine's own calls to the kernel are relayed");

    /* ---- the hold. A licence lies in Delta's folder: the shim copies it while the engine runs. Dated five hours back,
       the hold (4 h after it was first seen) lies one hour back, and the engine's clock, 100000 s ahead by the shift,
       is held there */
    snprintf(p, sizeof p, "%s/licence/.license", dir);
    put_text(p, "licence of the test\n");
    snprintf(p, sizeof p, "%s/licence/license", dir);
    put_text(p, "key of the test\n");
    snprintf(p, sizeof p, "%s/trace/licence/seen-at", dir);
    for (int i = 0; i < 80 && access(p, R_OK) != 0; i++)        /* the files are taken once they are three seconds old; the copy comes with its moment */
        usleep(250000);
    usleep(300000);
    check(access(p, R_OK) == 0, "the licence is copied while the engine runs (licence/ in the directory of the trace), with the moment it was first seen");
    {                                                               /* dated five hours back */
        char text[64];
        snprintf(text, sizeof text, "%ld\n", real_wall - 5 * 3600);
        put_text(p, text);
    }
    sleep(2);                                                      /* the files are read again every second */
    long t0 = (long)time(NULL), m0, v, held_at = real_wall - 3600;   /* the licence is dated from real_wall: the hold lies an hour back from it */
    clock_gettime(CLOCK_MONOTONIC, &ts);
    m0 = ts.tv_sec;
    v = fake_now ? fake_now() : 0;
    check(v && v >= held_at - 3 && v <= held_at + 3, "the hold: a licence dated five hours back holds the engine's clock one hour back (the shift alone would put it 100000 s ahead)");
    v = fake_time ? fake_time() : 0;
    check(v && v >= held_at - 3 && v <= held_at + 3, "time() is held too");
    v = fake_day ? fake_day() : 0;
    check(v && v >= held_at - 3 && v <= held_at + 3, "gettimeofday() too");
    v = fake_mono ? fake_mono() : 0;
    check(v && v >= m0 - 3 && v <= m0 + 3, "CLOCK_MONOTONIC is not held (it measures durations)");
    w = fake_wait ? fake_wait() : -1;
    check(w >= 150 && w < 5000, "the wait takes its fifth of a second although the clock is held: without more it would end at once");
    /* ---- the engine's own calls to the kernel: svc #0 in its code, relayed while the file "raw-syscalls" exists */
    struct timespec rts;
    struct timeval rtv;
    v = fake_raw ? fake_raw(CLOCK_REALTIME, &rts) : -1;
    check(v == 0 && rts.tv_sec >= held_at - 3 && rts.tv_sec <= held_at + 3, "a clock the engine reads with its own call to the kernel (svc #0 in its code) is held too: the call is relayed");
    v = fake_raw ? fake_raw(CLOCK_MONOTONIC, &rts) : -1;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    check(v == 0 && rts.tv_sec >= ts.tv_sec - 3 && rts.tv_sec <= ts.tv_sec + 3, "a duration's clock read so (CLOCK_MONOTONIC) is left alone");
    v = fake_raw_day ? fake_raw_day(&rtv) : -1;
    check(v == 0 && rtv.tv_sec >= held_at - 3 && rtv.tv_sec <= held_at + 3, "and the day's time read so (gettimeofday by its number)");
    v = fake_raw_keep ? fake_raw_keep(&rts) : -1;
    check(v == 0, "the relay leaves the registers as the call leaves them (two known values kept across it)");
    v = fake_raw_tid ? fake_raw_tid() : -1;
    check(v > 0 && v == (long)syscall(SYS_gettid), "a call of another kind through the relay works as before (gettid by its number)");
    v = fake_via_dlsym ? fake_via_dlsym() : -1;
    check(v >= held_at - 3 && v <= held_at + 3, "a clock the engine looks up by name (dlsym) is the shim's: held");
    /* ---- the places given the real time: the place of the engine's own clock_gettime, read from the log, is named in the file */
    snprintf(p, sizeof p, "%s/test-log.txt", dir);
    f = fopen(p, "r");
    char site[32] = "";                                           /* the first line of the kind is fake_now's: it was the engine's first read */
    while (f && fgets(line, sizeof line, f)) {
        const char *q = strstr(line, "clock: clock_gettime(0) from E+0x");
        if (q && !site[0])
            sscanf(q + strlen("clock: clock_gettime(0) from E+0x"), "%31[0-9a-f]", site);
    }
    if (f)
        fclose(f);
    snprintf(p, sizeof p, "%s/trace/real-time-callers", dir);
    {
        char text[64];
        snprintf(text, sizeof text, "E+0x%s\n", site);
        put_text(p, text);
    }
    sleep(2);
    t0 = (long)time(NULL);
    v = fake_now ? fake_now() : 0;
    check(site[0] && v && v >= t0 - 3 && v <= t0 + 3, "a place named in real-time-callers is given the real time: the phone's, neither shifted nor held");
    v = fake_time ? fake_time() : 0;
    check(v && v >= held_at - 3 && v <= held_at + 3, "a place not named is still held (time())");
    /* ---- the clock as other libraries of the process read it: counted (the file "census"), and a place given the engine's clock (held-callers) */
    snprintf(p, sizeof p, "%s/libcensus.so", dir);
    void *cen = dlopen(p, RTLD_NOW | RTLD_LOCAL);
    long (*cen_now)(void) = cen ? (long (*)(void))dlsym(cen, "cen_now") : NULL;
    long (*cen_time)(void) = cen ? (long (*)(void))dlsym(cen, "cen_time") : NULL;
    snprintf(p, sizeof p, "%s/trace/census", dir);
    put_text(p, "libcensus\n");
    sleep(3);                                                      /* the libraries the file names are looked for every two seconds */
    t0 = (long)time(NULL);
    v = cen_now ? cen_now() : -1;
    check(v >= t0 - 3 && v <= t0 + 3, "another library of the process (libcensus.so, as the game's own) reads the clock through the shim now, and has the phone's time: neither shifted nor held");
    for (int i = 0; i < 5; i++)
        if (cen_now)
            cen_now();
    char coff[32] = "";                                            /* the place in libcensus.so that reads the clock, as the log names it */
    for (int w = 0; w < 50 && !coff[0]; w++) {                     /* the count comes every ten seconds */
        usleep(400000);
        snprintf(p, sizeof p, "%s/test-log.txt", dir);
        f = fopen(p, "r");
        while (f && fgets(line, sizeof line, f)) {
            const char *q = strstr(line, "census: clock_gettime from libcensus.so+0x");
            if (q)
                sscanf(q + strlen("census: clock_gettime from libcensus.so+0x"), "%31[0-9a-f]", coff);
        }
        if (f)
            fclose(f);
    }
    check(coff[0], "every ten seconds the log says which place of the other library read the clock, and how often");
    if (coff[0]) {
        char text[96];
        snprintf(text, sizeof text, "libcensus.so+0x%s\n", coff);
        snprintf(p, sizeof p, "%s/trace/held-callers", dir);
        put_text(p, text);
        sleep(2);                                                  /* the file is read again every second */
        v = cen_now ? cen_now() : -1;
        check(v >= held_at - 3 && v <= held_at + 3, "a place named in held-callers is given the engine's clock: held");
        v = cen_time ? cen_time() : -1;
        t0 = (long)time(NULL);
        check(v >= t0 - 3 && v <= t0 + 3, "another place of the same library keeps the phone's time");
    }
    /* ---- the game's tick: the one function the time left in the window is counted on; replaced (the file tick-place names it) */
    int (*cen_tick)(void *) = cen ? (int (*)(void *))dlsym(cen, "cen_tick") : NULL;
    double (*cen_helper)(void) = cen ? (double (*)(void))dlsym(cen, "cen_tick_helper") : NULL;
    void (*cen_push)(void *, double) = cen ? (void (*)(void *, double))dlsym(cen, "cen_push_number") : NULL;
    if (cen_tick && cen_helper && cen_push) {
        Dl_info di;
        dladdr((void *)cen_tick, &di);
        uint32_t first;
        memcpy(&first, (const void *)cen_tick, sizeof first);
        char text[256];
        snprintf(text, sizeof text, "libcensus.so+0x%lx 0x%lx 0x%lx 0x%x\n", (unsigned long)((char *)cen_tick - (const char *)di.dli_fbase),
                 (unsigned long)((char *)cen_helper - (const char *)di.dli_fbase), (unsigned long)((char *)cen_push - (const char *)di.dli_fbase), first);
        snprintf(p, sizeof p, "%s/trace/tick-place", dir);
        put_text(p, text);
        sleep(4);                                                  /* looked for every two seconds */
        double out = 0;
        time_t ht = (time_t)held_at;
        struct tm htm;
        localtime_r(&ht, &htm);
        int n = cen_tick(&out);
        check(n == 1 && out >= (double)held_at + htm.tm_gmtoff - 2 && out < (double)held_at + htm.tm_gmtoff + 31,
              "the game's tick (a starting value and a stopwatch, as the game's own), replaced, answers with the engine's clock once that is held, and the part of the time since that is less than half a minute");
    } else
        check(0, "the fake game's tick is not in the other library");
    /* ---- the block */
    int (*fake_resolve)(const char *) = (int (*)(const char *))dlsym(real, "fake_resolve");
    snprintf(p, sizeof p, "%s/trace/block", dir);
    put_text(p, "localhost\n");
    sleep(2);
    check(fake_resolve && fake_resolve("localhost") != 0, "a host named in \"block\" is not resolved by the engine");
    remove(p);
    snprintf(p, sizeof p, "%s/trace/block-licensed", dir);
    put_text(p, "localhost\n");
    sleep(2);
    check(fake_resolve("localhost") != 0, "a host named in \"block-licensed\" is not resolved once a licence has been seen");
    check(fake_resolve("127.0.0.1") == 0, "a host not named is resolved as before");
    remove(p);
    sleep(2);
    check(fake_resolve("localhost") == 0, "with the files gone, the host is resolved again");
    /* ---- before the engine starts, the licence files are made the copy's again */
    char a[4096], b[4096], c[4096];
    snprintf(a, sizeof a, "%s/licence/.license", dir);
    snprintf(b, sizeof b, "%s/licence/license", dir);
    snprintf(c, sizeof c, "%s/trace/no-restore", dir);
    remove(a);
    remove(b);
    check(onload((JavaVM *)0x1234, (void *)0x5678) == 0x00010006 && file_is(a, "licence of the test\n") && file_is(b, "key of the test\n"),
          "licence files that are gone are put back before the engine starts");
    put_text(c, "no\n");
    remove(a);
    remove(b);
    onload((JavaVM *)0x1234, (void *)0x5678);
    check(access(a, R_OK) != 0 && access(b, R_OK) != 0, "not while the file \"no-restore\" exists");
    remove(c);
    onload((JavaVM *)0x1234, (void *)0x5678);
    check(file_is(a, "licence of the test\n") && file_is(b, "key of the test\n"), "and again once it is gone");
    put_text(a, "another build's licence\n");
    put_text(b, "another build's key\n");
    onload((JavaVM *)0x1234, (void *)0x5678);
    snprintf(p, sizeof p, "%s/trace/licence/not-ours/.license", dir);
    check(file_is(a, "licence of the test\n") && file_is(b, "key of the test\n") && file_is(p, "another build's licence\n"),
          "licence files that are not the copy's (another build's) are replaced by the copy's, and kept aside in licence/not-ours");
    printf("%s in %s\n", failures ? "SOMETHING FAILED" : "ALL GOOD", dir);
    if (failures)
        return 1;
    void (*fake_exit)(int) = (void (*)(int))dlsym(real, "fake_exit");
    fake_exit(7);                                              /* through the hook: the log must say so (run.sh looks) */
    return 0;
}
