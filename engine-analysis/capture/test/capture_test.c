/* =====================================================================================================================
   capture_test.c - the capture's own code against real files, on the runner (kawaii-build.yml, step "0a"):
       <engine .so>   the engine's library, taken out of the APK; it is loaded here the way the linker loads it
       <maps file>    a copy of the /proc/self/maps of the phone
       <out dir>      where the capture writes
   With cc on x86-64: the maps parser, the choice of the running image, the placement of a hook.
   With zig (aarch64, musl, static), under qemu-aarch64: the same, and then a hooked function is really called
   through the stub - its registers as the capture sees them, what comes back, what is written.
   The exit status is 0 when every check passes.                                                            */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>
#include <elf.h>

#define ENGINE "libzstd-jni-1.5.7-6.so"
#define INSN1 0xaa1f03e3u
#define INSN2 0xd4000001u
#define INSN3 0xb100101fu
#define INSN4 0x54ffff40u
#define CAPTURE_DIR gDir                     /* the tests say where the capture writes */
#define CAP_WATCH_QUICK 2                    /* and how long its watch lasts */
#define CAP_WATCH_SLOW 1
static char gDir[700];
static int gFailed = 0;
static uintptr_t gCapHookAddr = 0;          /* what minihook.c has: where it patched the engine's openat wrapper (nothing here) */
static void testlogf(const char *fmt, ...) {
    va_list ap;
    fputs("       log: ", stdout);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putc('\n', stdout);
}
#define logf testlogf
#include "../capture.c"

static unsigned long gPage = 0x1000;
#define BASE 0x700000000000UL
static unsigned long gEnd = 0;
static unsigned long long gVal[CAP_N];
static struct MapLine gMaps[CAP_MAPS_MAX], gMaps2[CAP_MAPS_MAX];
static Elf64_Phdr *gPh;
static int gPhnum;

static void check(int ok, const char *what) {
    printf("  [%s] %s\n", ok ? "ok" : "FAIL", what);
    if (!ok) gFailed++;
}

/* lines of a maps file, as text, kept in the order of their addresses */
struct Line {
    unsigned long start;
    char text[700];
};
static struct Line gLines[80];
static int gNLines = 0;

static void addLine(const char *text) {
    if (gNLines >= (int) (sizeof gLines / sizeof gLines[0])) return;
    gLines[gNLines].start = strtoul(text, NULL, 16);
    snprintf(gLines[gNLines].text, sizeof gLines[gNLines].text, "%s", text);
    gNLines++;
}

static int byStart(const void *a, const void *b) {
    unsigned long x = ((const struct Line *) a)->start, y = ((const struct Line *) b)->start;
    return x < y ? -1 : x > y;
}

/* a virtual address of the library -> where it is in the file */
static unsigned long long foff(unsigned long long vaddr) {
    unsigned long long o = (unsigned long long) -1;
    int i;
    for (i = 0; i < gPhnum; i++)
        if (gPh[i].p_type == PT_LOAD && gPh[i].p_vaddr <= vaddr && vaddr < gPh[i].p_vaddr + gPh[i].p_filesz) o = gPh[i].p_offset + vaddr - gPh[i].p_vaddr;
    return o;
}

static void readPhdrs(FILE *f) {
    Elf64_Ehdr eh;
    fseek(f, 0, SEEK_SET);
    if (fread(&eh, sizeof eh, 1, f) != 1) exit(3);
    gPhnum = eh.e_phnum;
    gPh = (Elf64_Phdr *) malloc((size_t) eh.e_phnum * eh.e_phentsize);
    fseek(f, (long) eh.e_phoff, SEEK_SET);
    if (fread(gPh, eh.e_phentsize, eh.e_phnum, f) != eh.e_phnum) exit(3);
}

/* where the natives are, read from the file by the test itself (not with the capture's code) */
static int nativeValues(const char *path, unsigned long long *val) {
    FILE *f = fopen(path, "rb");
    Elf64_Dyn d;
    Elf64_Sym sym;
    unsigned int hdr[4];
    unsigned long long v, symtab = 0, strtab = 0, gnuhash = 0, dynoff = 0, dynsize = 0, k, n, i, bmax = 0, last = 0;
    int got = 0;
    if (!f) { printf("  %s cannot be read\n", path); return -1; }
    readPhdrs(f);
    for (k = 0; (int) k < gPhnum; k++) if (gPh[k].p_type == PT_DYNAMIC) { dynoff = gPh[k].p_offset; dynsize = gPh[k].p_filesz; }
    for (k = 0; k + sizeof d <= dynsize; k += sizeof d) {
        fseek(f, (long) (dynoff + k), SEEK_SET);
        if (fread(&d, sizeof d, 1, f) != 1 || d.d_tag == DT_NULL) break;
        if (d.d_tag == DT_SYMTAB) symtab = d.d_un.d_ptr;
        else if (d.d_tag == DT_STRTAB) strtab = d.d_un.d_ptr;
        else if (d.d_tag == DT_GNU_HASH) gnuhash = d.d_un.d_ptr;
    }
    if (!symtab || !strtab || !gnuhash) { fclose(f); return -1; }
    fseek(f, (long) foff(gnuhash), SEEK_SET);              /* nbuckets, the first symbol, the bloom filter's size, its shift */
    if (fread(hdr, 4, 4, f) != 4 || !hdr[0]) { fclose(f); return -1; }
    for (i = 0; i < hdr[0] && i < 100000; i++) {
        fseek(f, (long) (foff(gnuhash) + 16 + 8ULL * hdr[2] + 4 * i), SEEK_SET);
        if (fread(&v, 4, 1, f) != 1) break;
        if (v > bmax) bmax = v;
    }
    /* the last chain of the hash ends at the first symbol whose name offset is odd: from the last bucket's first symbol on */
    for (n = bmax; n < 100000; n++) {
        fseek(f, (long) (foff(symtab) + n * sizeof(Elf64_Sym)), SEEK_SET);
        if (fread(&sym, sizeof sym, 1, f) != 1) break;
        if (sym.st_name & 1) break;
    }
    last = n;
    for (n = 1; n <= last; n++) {
        char name[300];
        fseek(f, (long) (foff(symtab) + n * sizeof(Elf64_Sym)), SEEK_SET);
        if (fread(&sym, sizeof sym, 1, f) != 1) break;
        if (!sym.st_name || !sym.st_value) continue;
        fseek(f, (long) (foff(strtab) + sym.st_name), SEEK_SET);
        for (k = 0; k < sizeof name - 1 && fread(name + k, 1, 1, f) == 1 && name[k]; k++) {}
        name[k] = 0;
        for (k = 0; k < (unsigned long) CAP_N; k++)
            if (strcmp(name, CAP_NAMES[k]) == 0) { val[k] = sym.st_value; got++; }
    }
    fclose(f);
    return got;
}

/* the engine's library, mapped the way the linker maps it at BASE: the file-backed pages from the file, the rest
   anonymous; one line of a maps file for each (as they look on the phone: the file's pages named, the rest not) */
static int loadEngine(const char *path, unsigned long base) {
    FILE *f = fopen(path, "rb");
    int fd, i;
    unsigned long hi = 0;
    char line[700];
    if (!f) return -1;
    readPhdrs(f);
    fclose(f);
    fd = open(path, O_RDONLY);
    for (i = 0; i < gPhnum; i++) {
        const Elf64_Phdr *p = &gPh[i];
        unsigned long start, mend, fend;
        int x = (p->p_flags & PF_X) != 0, w = (p->p_flags & PF_W) != 0;
        const char *perms = x ? (w ? "rwxp" : "r-xp") : (w ? "rw-p" : "r--p");
        if (p->p_type != PT_LOAD) continue;
        start = base + (p->p_vaddr & ~(gPage - 1));
        mend = base + ((p->p_vaddr + p->p_memsz + gPage - 1) & ~(gPage - 1));
        fend = base + ((p->p_vaddr + p->p_filesz + gPage - 1) & ~(gPage - 1));
        if (fend > mend) fend = mend;
        if (mmap((void *) start, mend - start, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED) { printf("  mmap at %lx failed: %s\n", start, strerror(errno)); return -1; }
        if (fend > start) {
            if (mmap((void *) start, fend - start, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, p->p_offset & ~(gPage - 1)) == MAP_FAILED) { printf("  mmap of the file at %lx failed: %s\n", start, strerror(errno)); return -1; }
            snprintf(line, sizeof line, "%lx-%lx %s %08lx 00:01 1 %s", start, fend, perms, (unsigned long) (p->p_offset & ~(gPage - 1)), path);
            addLine(line);
        }
        if (mend > fend) {
            snprintf(line, sizeof line, "%lx-%lx %s 00000000 00:00 0", fend, mend, perms);
            addLine(line);
        }
        mprotect((void *) start, mend - start, PROT_READ | (w ? PROT_WRITE : 0) | (x ? PROT_EXEC : 0));
        if (mend > hi) hi = mend;
    }
    close(fd);
    gEnd = hi;
    return 0;
}

static char gFile[900];
static unsigned char *gHeap;               /* the mapping that is "the heap" to the capture */

/* the (skip + 1)-th file of the capture directory whose name begins and ends like this: 0 found, -1 not */
static int findFile(const char *prefix, const char *suffix, int skip) {
    DIR *d = opendir(gDir);
    struct dirent *e;
    int k = 0;
    size_t a = strlen(prefix), b = strlen(suffix);
    gFile[0] = 0;
    if (!d) return -1;
    while ((e = readdir(d)) != NULL) {
        size_t n = strlen(e->d_name);
        if (n > a && n > b && strncmp(e->d_name, prefix, a) == 0 && strcmp(e->d_name + n - b, suffix) == 0 && k++ == skip) {
            snprintf(gFile, sizeof gFile, "%s/%s", gDir, e->d_name);
            closedir(d);
            return 0;
        }
    }
    closedir(d);
    return -1;
}

static char *readFile(const char *path, unsigned long *size) {
    FILE *f = fopen(path, "rb");
    char *buf = NULL;
    long n;
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); return NULL; }
    buf = (char *) malloc((size_t) n + 1);
    if (!buf || fread(buf, 1, (size_t) n, f) != (size_t) n) { fclose(f); free(buf); return NULL; }
    fclose(f);
    buf[n] = 0;
    if (size) *size = (unsigned long) n;
    return buf;
}

static int textHas(const char *path, const char *text) {
    char *buf = readFile(path, NULL);
    int ok = buf && strstr(buf, text) != NULL;
    free(buf);
    return ok;
}

static int jsonIs(const char *path, const char *key, unsigned long long value) {
    char needle[96];
    snprintf(needle, sizeof needle, "\"%s\": \"0x%llx\"", key, value);
    return textHas(path, needle);
}

/* the name of a maps line, read the other way round from the capture's parser: the sixth field, to the end of the line */
static void refName(const char *line, char *out, size_t n) {
    const char *p = line, *name = NULL;
    int fields = 0;
    while (*p && *p != '\n') {
        while (*p == ' ' || *p == '\t') p++;
        if (!*p || *p == '\n') break;
        fields++;
        if (fields == 6) { name = p; break; }
        while (*p && *p != ' ' && *p != '\t' && *p != '\n') p++;
    }
    if (name) snprintf(out, n, "%s", name); else out[0] = 0;
    for (p = out; *p; p++) if (*p == '\n') { *(char *) p = 0; break; }
}

/* 1. the maps of the phone: every line, every name */
static int testMaps(const char *path) {
    FILE *f = fopen(path, "r");
    char line[2048], name[400];
    int n, i = 0, lines = 0, withname = 0, eng = 0, engparsed = 0, art = 0, bad = 0;
    if (!f) { printf("  %s cannot be read\n", path); return -1; }
    gCapMaps = path;
    n = capReadMaps(gMaps, CAP_MAPS_MAX);
    while (fgets(line, sizeof line, f)) {
        unsigned long start = strtoul(line, NULL, 16);
        struct MapLine *m = NULL;
        int j;
        name[0] = 0;
        if (line[0] == '\n') continue;
        lines++;
        refName(line, name, sizeof name);
        if (name[0]) withname++;
        for (j = i; j < n && !m; j++) if (gMaps[j].start == start && gMaps[j].end > gMaps[j].start) m = &gMaps[j];
        if (!m) { bad++; continue; }
        i = j;
        if (strcmp(m->name, name) != 0) { if (bad < 3) printf("       line: %s\n       read: start %lx, name \"%s\"\n", line, m->start, m->name); bad++; }
        if (strstr(name, "/" ENGINE)) eng++;
        if (strstr(m->name, "/" ENGINE)) engparsed++;
        if (strstr(name, "libart.so")) art++;
    }
    fclose(f);
    printf("  the maps of the phone: %d line(s), %d with a name, %d of them %s\n", lines, withname, eng, ENGINE);
    check(n == lines, "every line of the maps file is one mapping");
    check(bad == 0, "every mapping has the name its line has (none lost, none shifted)");
    check(eng > 0 && engparsed == eng, "the engine's mappings are known by their name");
    check(art > 0, "and those of libart.so");
    return 0;
}

/* 2. the engine mapped as the linker maps it, a second read-only mapping of its file below it, other libraries
      around it: the image that runs is found, the natives in it, and their hooks are placed */
static int testImage(const char *path) {
    unsigned long base, end, i;
    uintptr_t entries[CAP_N];
    struct stat st;
    char line[700], mapsfile[900];
    FILE *mf;
    int fd, n, r, k, hooked = 0;
    uint32_t *w, *t;
    for (k = 0; k < CAP_N; k++) { gVal[k] = 0; entries[k] = 0; }
    check(nativeValues(path, gVal) == CAP_N, "the natives are in the library's symbols (read by the test itself)");
    fd = open(path, O_RDONLY);
    if (fstat(fd, &st) != 0 || mmap((void *) 0x500000000000UL, ((unsigned long) st.st_size + gPage - 1) & ~(gPage - 1), PROT_READ, MAP_PRIVATE | MAP_FIXED_NOREPLACE, fd, 0) == MAP_FAILED)
        check(0, "a second, read-only mapping of the engine's file, below the engine (as on the phone)");
    close(fd);
    snprintf(line, sizeof line, "500000000000-%lx r--p 00000000 00:01 1 %s",
             0x500000000000UL + (((unsigned long) st.st_size + gPage - 1) & ~(gPage - 1)), path);
    addLine(line);
    addLine("02000000-12000000 rw-p 00000000 00:00 0                                  [anon:dalvik-main space]");
    addLine("7ffd00000000-7ffd00100000 rw-p 00000000 00:00 0                          [stack]");
    addLine("780c800000-780c9b4000 r--p 00000000 fe:39 55                              /apex/com.android.art/lib64/libart.so");
    addLine("780d600000-780d700000 rw-p 00000000 fe:39 55                              /apex/com.android.art/lib64/libart.so");
    check(loadEngine(path, BASE) == 0, "the library is loaded the way the linker loads it (one mapping per segment part)");
    qsort(gLines, (size_t) gNLines, sizeof gLines[0], byStart);
    snprintf(mapsfile, sizeof mapsfile, "%s-maps-synthetic.txt", gDir);   /* next to the capture's directory, not in it */
    mf = fopen(mapsfile, "w");
    for (i = 0; mf && (int) i < gNLines; i++) fprintf(mf, "%s\n", gLines[i].text);
    if (mf) fclose(mf);
    gCapMaps = mapsfile;
    n = capReadMaps(gMaps2, CAP_MAPS_MAX);
    r = capFindNatives(gMaps2, n, &base, &end, entries, 1);
    check(r == CAP_N, "the natives are found by name in the image that runs");
    check(base == BASE, "the image at its load address is the one that runs, not the read-only copy below it");
    check(end == gEnd, "and its memory ends where its last mapping does");
    r = 1;
    for (k = 0; k < CAP_N; k++) r = r && entries[k] == BASE + (uintptr_t) gVal[k];
    check(r, "each native is at the load address plus what the symbols say");
    gCapThunkPage = capAllocPage(base, end);
    check(gCapThunkPage != 0, "a page for the records, next to the engine");
    if (!gCapThunkPage || base != BASE) return -1;
    for (k = 0; k < CAP_N; k++) gCapEntry[k] = entries[k];
    for (k = 0; k < CAP_N; k++) if (entries[k]) capBuildRecord(k, entries[k]);
    capThunkWritable(0);
    /* two of the natives stand in for real ones: one that starts with a plain instruction, one with a branch */
    w = (uint32_t *) gCapEntry[2];
    mprotect((void *) (gCapEntry[2] & ~(gPage - 1)), 2 * gPage, PROT_READ | PROT_WRITE | PROT_EXEC);
    w[0] = 0xD2800B40u;                                    /* mov x0, #0x5a */
    w[1] = 0xD65F03C0u;                                    /* ret */
    w = (uint32_t *) gCapEntry[1];
    mprotect((void *) (gCapEntry[1] & ~(gPage - 1)), 2 * gPage, PROT_READ | PROT_WRITE | PROT_EXEC);
    w[0] = 0x14000002u;                                    /* b +8 */
    w[1] = 0xD503201Fu;                                    /* nop */
    w[2] = 0xD2800B60u;                                    /* mov x0, #0x5b */
    w[3] = 0xD65F03C0u;                                    /* ret */
    __builtin___clear_cache((char *) gCapEntry[2], (char *) (gCapEntry[2] + 16));
    __builtin___clear_cache((char *) gCapEntry[1], (char *) (gCapEntry[1] + 16));
    n = capReadMaps(gMaps2, CAP_MAPS_MAX);
    capArmAll(gMaps2, &n, &hooked, base);
    check(hooked == ((1 << 1) | (1 << 2)), "the two that have code are caught; the five that have none (zero words) are left alone");
    check(*(uint32_t *) gCapEntry[2] == (0x14000000u | (uint32_t) ((((long) (gCapThunkPage + 256) - (long) gCapEntry[2]) >> 2) & 0x03FFFFFF)),
          "the first word of the plain native is now a branch to its record");
    t = (uint32_t *) (gCapThunkPage + 256);
    check(t[18] == 0xD2800B40u && *(uint64_t *) (t + 23) == gCapEntry[2] + 4, "its record holds the displaced instruction and the way back");
    check(capHook(2) == 1 && gCapFirst[2] == 0xD2800B40u, "a second look leaves it as it is");
    t = (uint32_t *) (gCapThunkPage + 128);
    check(t[18] == NOP_WORD && *(uint64_t *) (t + 23) == gCapEntry[1] + 8, "the native that starts with a branch: nothing to displace, the record goes to the branch's target");
    return 0;
}

/* 2b. the thread the phone starts, against the real maps of this process: the engine is found again, a new page of
      records is made, the two natives that have code are caught once more */
static int testThread(void) {
    unsigned long old = gCapThunkPage, page;
    uint32_t *w;
    w = (uint32_t *) gCapEntry[2];                        /* as if nothing had been hooked yet */
    page = gCapEntry[2] & ~(gPage - 1);
    mprotect((void *) page, 2 * gPage, PROT_READ | PROT_WRITE | PROT_EXEC);
    w[0] = 0xD2800B40u;
    w = (uint32_t *) gCapEntry[1];
    page = gCapEntry[1] & ~(gPage - 1);
    mprotect((void *) page, 2 * gPage, PROT_READ | PROT_WRITE | PROT_EXEC);
    w[0] = 0x14000002u;
    __builtin___clear_cache((char *) gCapEntry[2], (char *) (gCapEntry[2] + 16));
    __builtin___clear_cache((char *) gCapEntry[1], (char *) (gCapEntry[1] + 16));
    gCapMaps = "/proc/self/maps";
    captureThread(NULL);
    check(gCapThunkPage != 0 && gCapThunkPage != old, "the thread found the engine in the real maps of this process and made a page of records next to it");
    check(gCapBase == BASE && gCapEnd == gEnd, "it took the image at the load address, to the end of its last mapping");
    check(access(gDir, W_OK) == 0, "and made the directory the capture writes to (it did not exist)");
    check(*(uint32_t *) gCapEntry[2] == (0x14000000u | (uint32_t) ((((long) (gCapThunkPage + 256) - (long) gCapEntry[2]) >> 2) & 0x03FFFFFF))
          && *(uint32_t *) gCapEntry[1] == (0x14000000u | (uint32_t) ((((long) (gCapThunkPage + 128) - (long) gCapEntry[1]) >> 2) & 0x03FFFFFF)),
          "and caught the two natives that have code");
    return 0;
}

/* 2c. the memory is read with a syscall: what is there is read as it is, and on a real kernel a page that is
      no longer there is counted and nothing crashes (qemu-user, which runs this test, dies on that call itself:
      under it only the copy of what is there is tried) */
static char gSelfMaps[400000];
static int testUnderQemu(void) {
    FILE *f;
    size_t n;
    if (getenv("CAPTEST_UNDER_QEMU")) return 1;
    f = fopen("/proc/self/maps", "r");                  /* under qemu-user these are the maps of the emulator itself */
    if (!f) return 0;
    n = fread(gSelfMaps, 1, sizeof gSelfMaps - 1, f);
    fclose(f);
    gSelfMaps[n] = 0;
    return strstr(gSelfMaps, "qemu") != NULL;
}

static void testReadMemory(void) {
    unsigned long ps = gPage, addr;
    unsigned char *m, *buf = (unsigned char *) malloc(3 * ps);
    long ok;
    m = (unsigned char *) mmap(NULL, 3 * ps, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    check(m != MAP_FAILED && buf != NULL, "three pages are mapped for the test of the copy");
    if (m == MAP_FAILED || !buf) { free(buf); return; }
    memset(m, 0x5a, ps);
    memset(m + ps, 0x3c, ps);
    memset(m + 2 * ps, 0xa5, ps);
    addr = (unsigned long) m;
    gCapUnreadable = 0;
    memset(buf, 0xff, 3 * ps);
    capReadMemory(buf, addr, 3 * ps);
    ok = gCapUnreadable == 0 && buf[0] == 0x5a && buf[ps] == 0x3c && buf[2 * ps] == 0xa5 && buf[3 * ps - 1] == 0xa5;
    check(ok, "a copy through the syscall reads what is there");
    if (testUnderQemu()) {
        printf("  (under qemu: not tried, a copy over a page that is gone)\n");
        munmap(m, 3 * ps);
        free(buf);
        return;
    }
    munmap(m + ps, ps);                                       /* the middle page is taken away: as another thread could do */
    gCapUnreadable = 0;
    memset(buf, 0xff, 3 * ps);
    capReadMemory(buf, addr, 3 * ps);
    ok = gCapUnreadable == 1 && buf[0] == 0x5a && buf[ps - 1] == 0x5a && buf[ps] == 0 && buf[2 * ps - 1] == 0 && buf[2 * ps] == 0xa5 && buf[3 * ps - 1] == 0xa5;
    check(ok, "a copy over a page that is not there any more reads the rest and counts that page");
    munmap(m, ps);
    munmap(m + 2 * ps, ps);
    free(buf);
}

/* 3. what may be moved into the record */
static void testMovable(void) {
    static const uint32_t yes[] = {0xD503201Fu, 0xD503233Fu, 0xD503241Fu, 0xF94003E0u, 0xF90007E0u, 0xF81F0FE0u, 0xB90007E0u, 0x390007E0u, 0x790007E0u, 0xFD000FE0u,
                                   0xA9BF47F0u, 0xA9417BFDu, 0xA8C17BFDu, 0x29107BFDu, 0xAD000FE0u, 0xA9414FFDu, 0xD2800008u, 0xD10143FFu, 0x910003FDu, 0x110003FDu,
                                   0xAA0003E0u, 0xAA0003E1u, 0x2A0003E0u, 0x910003FFu, 0xF100051Fu, 0x52800088u, 0x72800208u, 0x12800008u};
    static const uint32_t no[] = {0x58000050u, 0x14000001u, 0x94000001u, 0x10000001u, 0x90000001u, 0x54000000u, 0x34000000u, 0xD8000001u, 0xD4200000u, 0xD65F03C0u,
                                  0xD63F0000u, 0xEB00001Fu, 0xF9400020u, 0x91000009u, 0x58000190u, 0xD53BD049u};
    size_t i;
    int a = 1, b = 1;
    for (i = 0; i < sizeof yes / sizeof yes[0]; i++) a = a && capMovable(yes[i]);
    for (i = 0; i < sizeof no / sizeof no[0]; i++) b = b && !capMovable(no[i]);
    check(a, "nops, landing pads, loads and stores on the stack, pairs, moves, adds with the stack: may be moved");
    check(b, "anything that depends on where it is (literal loads, adr, branches, calls, returns) is never touched");
}

#ifdef __aarch64__
unsigned long callChecking(unsigned long (*fn)(void));    /* x19 .. x28 filled with known values, the native called,
                                                            back: how many of the ten still hold their value */
unsigned long callWithX16(unsigned long (*fn)(void), unsigned long m16, unsigned long m17);
unsigned long callWithFlags(unsigned long (*fn)(void), unsigned long a, unsigned long b);
__asm__(
    ".text\n"
    ".balign 16\n"
    ".globl callWithX16\n"
    "callWithX16:\n"
    "    mov x16, x1\n"
    "    mov x17, x2\n"
    "    mov x1, #0x11\n"
    "    mov x2, #0x12\n"
    "    mov x3, #0x13\n"
    "    mov x4, #0x14\n"
    "    mov x5, #0x15\n"
    "    mov x6, #0x16\n"
    "    mov x7, #0x17\n"
    "    br x0\n"
    ".balign 16\n"
    ".globl callWithFlags\n"
    "callWithFlags:\n"
    "    stp x29, x30, [sp, #-16]!\n"        /* blr replaces the return address: it is kept */
    "    cmp x1, x2\n"
    "    blr x0\n"
    "    cset x0, eq\n"
    "    ldp x29, x30, [sp], #16\n"
    "    ret\n"
    ".balign 16\n"
    ".globl callChecking\n"
    "callChecking:\n"
    "    stp x29, x30, [sp, #-96]!\n"           /* its own x19 .. x28 are saved: the caller counts on them too */
    "    mov x29, sp\n"
    "    stp x19, x20, [sp, #16]\n"
    "    stp x21, x22, [sp, #32]\n"
    "    stp x23, x24, [sp, #48]\n"
    "    stp x25, x26, [sp, #64]\n"
    "    stp x27, x28, [sp, #80]\n"
    "    mov x19, #-1\n"
    "    mov x20, #-2\n"
    "    mov x21, #-3\n"
    "    mov x22, #-4\n"
    "    mov x23, #-5\n"
    "    mov x24, #-6\n"
    "    mov x25, #-7\n"
    "    mov x26, #-8\n"
    "    mov x27, #-9\n"
    "    mov x28, #-10\n"
    "    blr x0\n"
    "    mov x10, #0\n"
    "    cmn x19, #1\n"
    "    cinc x10, x10, eq\n"
    "    cmn x20, #2\n"
    "    cinc x10, x10, eq\n"
    "    cmn x21, #3\n"
    "    cinc x10, x10, eq\n"
    "    cmn x22, #4\n"
    "    cinc x10, x10, eq\n"
    "    cmn x23, #5\n"
    "    cinc x10, x10, eq\n"
    "    cmn x24, #6\n"
    "    cinc x10, x10, eq\n"
    "    cmn x25, #7\n"
    "    cinc x10, x10, eq\n"
    "    cmn x26, #8\n"
    "    cinc x10, x10, eq\n"
    "    cmn x27, #9\n"
    "    cinc x10, x10, eq\n"
    "    cmn x28, #10\n"
    "    cinc x10, x10, eq\n"
    "    mov x0, x10\n"
    "    ldp x19, x20, [sp, #16]\n"
    "    ldp x21, x22, [sp, #32]\n"
    "    ldp x23, x24, [sp, #48]\n"
    "    ldp x25, x26, [sp, #64]\n"
    "    ldp x27, x28, [sp, #80]\n"
    "    ldp x29, x30, [sp], #96\n"
    "    ret\n");

/* where it dies, if it dies: the faulting instruction and the registers (musl's layout of the context) */
static void onFault(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = (ucontext_t *) ctx;
    char buf[1600];
    int i, n = 0;
    n += snprintf(buf + n, sizeof buf - n, "FAULT: signal %d at %p; pc 0x%llx, sp 0x%llx, fault address 0x%llx, pstate 0x%llx\n", sig, si->si_addr,
                  (unsigned long long) uc->uc_mcontext.pc, (unsigned long long) uc->uc_mcontext.sp, (unsigned long long) uc->uc_mcontext.fault_address,
                  (unsigned long long) uc->uc_mcontext.pstate);
    for (i = 0; i < 31 && n < (int) sizeof buf - 40; i++) n += snprintf(buf + n, sizeof buf - n, " x%d=0x%llx%s", i, (unsigned long long) uc->uc_mcontext.regs[i], i % 8 == 7 ? "\n  " : "");
    write(2, buf, (size_t) n);
    _exit(139);
}

/* the machine words at an address, as hex: to decode them elsewhere */
static void dumpWords(const char *what, const void *at, int count) {
    const uint32_t *w = (const uint32_t *) at;
    int i;
    printf("  the words of %s (%d):", what, count);
    for (i = 0; i < count; i++) printf(" %08x", w[i]);
    putchar('\n');
}

/* 4. the hooked natives, really called */
static int testExecution(void) {
    struct sigaction sa;
    int mfd, k;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = onFault;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    printf("  the stub at %p, the records at 0x%lx, the plain native at 0x%lx, the other at 0x%lx, captureNative at %p, the sp of the test 0x%lx\n",
           (const void *) minihook_capstub, (unsigned long) gCapThunkPage, (unsigned long) gCapEntry[2], (unsigned long) gCapEntry[1], (const void *) captureNative,
           (unsigned long) (uintptr_t) &sa);
    dumpWords("the stub", minihook_capstub, 52);
    dumpWords("the record of the plain native", (const void *) (gCapThunkPage + 256), 24);
    dumpWords("the entry of the plain native", (const void *) gCapEntry[2], 4);
    dumpWords("captureNative", (const void *) captureNative, 12);
    dumpWords("the record of the other native", (const void *) (gCapThunkPage + 128), 24);
    dumpWords("the entry of the other native", (const void *) gCapEntry[1], 4);
    /* a mapping that looks like the Java memory to the capture (its name says dalvik): three pages, the middle one never touched */
    mfd = memfd_create("dalvik-heap-test", 0);
    if (mfd >= 0 && ftruncate(mfd, (off_t) (3 * gPage)) == 0) {
        gHeap = (unsigned char *) mmap(NULL, 3 * gPage, PROT_READ | PROT_WRITE, MAP_SHARED, mfd, 0);
        if (gHeap == MAP_FAILED) gHeap = NULL;
        if (gHeap) {
            gHeap[0] = 0x5A;
            gHeap[2 * gPage] = 0xA5;
        }
    }
    printf("  calling the plain native\n");
    unsigned long (*fa)(void) = (unsigned long (*)(void)) gCapEntry[2];
    unsigned long (*fb)(void) = (unsigned long (*)(void)) gCapEntry[1];
    unsigned long r, off, size, word = 0, ssize = 0, hsize = 0;
    DIR *d;
    struct dirent *e;
    int images = 0;
    char path[1100];
    FILE *f;
    r = fa();
    check(r == 0x5A, "called through the record and the stub, the plain native returns its own value");
    r = callChecking(fa);
    check(r == 10, "the callee-saved registers x19 .. x28 are as they were (10 of 10)");
    r = callWithFlags(fa, 7, 7);
    check(r == 1, "the condition flags too (equal stays equal)");
    r = callWithFlags(fa, 7, 9);
    check(r == 0, "(and unequal stays unequal)");
    r = callWithX16(fa, 0xCAFEBABE12345678UL, 0x0123456789ABCDEFUL);
    check(r == 0x5A, "called with other values in x16 and x17: still its own value");
    r = fb();
    check(r == 0x5B, "a native that starts with a branch runs on from the branch's target and returns its value");
    if (findFile("cap-", "-5-authorizationvalid.ctx.json", 0) == 0)                 /* the fifth call of the plain native is the one with x16 and x17 */
        check(jsonIs(gFile, "pc", gCapEntry[2]) && jsonIs(gFile, "x16", 0xCAFEBABE12345678UL) && jsonIs(gFile, "x17", 0x0123456789ABCDEFUL)
              && jsonIs(gFile, "x1", 0x11) && jsonIs(gFile, "x7", 0x17), "its capture holds the registers as they were at the entry, x16 and x17 included");
    else
        check(0, "the fifth capture of the plain native is written");
    if (findFile("cap-", "-1-authorize.ctx.json", 0) == 0)
        check(jsonIs(gFile, "pc", gCapEntry[1]), "the capture of the other native says where it was entered");
    else
        check(0, "the capture of the other native is written");
    if (findFile("cap-", "-authorizationvalid-stack000.idx", 0) == 0) {
        char *buf = readFile(gFile, NULL);
        if (buf) {
            if (sscanf(buf, "address=%*x size=%lx", &ssize) != 1) ssize = 0;
            free(buf);
        }
    }
    check(ssize > 0, "the stack of the calling thread is saved");
    hsize = 0;
    if (gHeap)                                        /* among the pieces of the first call: the one that holds that mapping */
        for (k = 0; findFile("cap-", ".idx", k) == 0; k++) {
            char *buf = readFile(gFile, NULL);
            unsigned long a = 0, sz = 0;
            if (!buf) break;
            if (strstr(gFile, "-1-authorizationvalid-heap") && sscanf(buf, "address=%lx size=%lx", &a, &sz) == 2 && a && a <= (unsigned long) (uintptr_t) gHeap
                && (unsigned long) (uintptr_t) gHeap < a + sz) {
                strcpy(gFile + strlen(gFile) - 4, ".bin");
                {
                    FILE *hf = fopen(gFile, "rb");
                    if (hf) {
                        unsigned char b0 = 0, b2 = 0;
                        fseek(hf, (long) ((uintptr_t) gHeap - a), SEEK_SET);
                        fread(&b0, 1, 1, hf);
                        fseek(hf, (long) ((uintptr_t) gHeap + 2 * gPage - a), SEEK_SET);
                        fread(&b2, 1, 1, hf);
                        fclose(hf);
                        if (b0 == 0x5A && b2 == 0xA5) hsize = sz;
                    }
                }
                free(buf);
                break;
            }
            free(buf);
        }
    check(hsize == 3 * gPage, "the memory that is not code and not the engine's is saved (that mapping: three pages as one piece, the untouched one inside)");
    snprintf(gFile, sizeof gFile, "%s/cap-%d-1-authorizationvalid-heapmaps.txt", gDir, (int) getpid());
    check(textHas(gFile, "dalvik-heap-test"), "with the list of the mappings it looked at");
    check(findFile("cap-", "-authorizationvalid-data000.idx", 0) == 0, "and the engine's writable memory");
    snprintf(path, sizeof path, "%s/engine-%d/maps.txt", gDir, (int) getpid());
    check(access(path, R_OK) == 0, "and the maps of the process");
    snprintf(path, sizeof path, "%s/engine-%d", gDir, (int) getpid());
    d = opendir(path);
    while (d && (e = readdir(d)) != NULL) {
        if (strncmp(e->d_name, "zstd.", 5) != 0 || sscanf(e->d_name, "zstd.%lx.%*[^.].%lx.bin", &off, &size) != 2) continue;
        images++;
        if (off <= gCapEntry[2] - BASE && gCapEntry[2] - BASE < off + size) {
            snprintf(path, sizeof path, "%s/engine-%d/%s", gDir, (int) getpid(), e->d_name);
            f = fopen(path, "rb");
            if (f) {
                fseek(f, (long) (gCapEntry[2] - BASE - off), SEEK_SET);
                if (fread(&word, 4, 1, f) != 1) word = 0;
                fclose(f);
            }
        }
    }
    if (d) closedir(d);
    check(images >= 6, "the engine's memory is written as the emulator's image (6 mapping(s) or more)");
    check(word == 0xD2800B40u, "with the native's own first instruction, not the branch of the capture");
    return 0;
}
#endif

int main(int argc, char **argv) {
    const char *engine, *mapsfile;
    int a;
    if (argc != 4) { printf("usage: capture_test <engine .so> <maps file> <out dir>\n"); return 2; }
    engine = argv[1];
    mapsfile = argv[2];
    snprintf(gDir, sizeof gDir, "%s", argv[3]);              /* NOT made here: the capture's own code has to make it */
    gPage = (unsigned long) sysconf(_SC_PAGESIZE);
    if (gPage <= 0) gPage = 0x1000;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("== the capture's code, %s\n",
#ifdef __aarch64__
           "aarch64: the parsers, the hooks, and a hooked native really called");
#else
           "another processor: the parsers and the hooks (nothing is executed)");
#endif
    a = testMaps(mapsfile);
    if (a) gFailed++;
    a = testImage(engine);
    if (a) gFailed++;
    testMovable();
    testReadMemory();
    a = testThread();
    if (a) gFailed++;
#ifdef __aarch64__
    a = testExecution();
    if (a) gFailed++;
#endif
    printf("%s: %d check(s) failed\n", gFailed ? "FAILED" : "PASSED", gFailed);
    return gFailed ? 1 : 0;
}
