
/* =====================================================================================================================
   The capture. Only when the file KawaiiDebug/capture exists while this library is loaded (or KawaiiDebug/capture-exec,
   which catches only the two natives of a script execution); otherwise none of
   this runs. It saves, for the emulator, the state of the thread that enters one of the licence natives of the
   engine: the registers (cap-<pid>-<n>-<name>.ctx.json), its whole stack, the engine's writable data, and - once
   at the first sign-in, at the first authorize and at the first check - the rest of the memory of the process that
   can be read and is not code (-heapNNN pieces with heapmaps.txt, the list of the mappings looked at: a page of
   them that was not written was not in memory, which is zero).
   Before any native is touched, the engine's whole memory is written out as the emulator's code image
   (capture-out/engine-<pid>/zstd.<offset>.<perms>.<size>.bin, with maps.txt beside it: one directory per process,
   since the image holds absolute addresses of its own and a later process must not write over an earlier one's).

   How a native is caught: its first instruction is replaced by a branch to a 128-byte record of its own, in a
   page next to the engine.  The record starts with
       stp x16, x17, [sp, #-16]! ; ldr x16, <the record> ; ldr x17, <minihook_capstub> ; br x17
   so x16 points at four words (which native, its entry, where to go back, where to resume).  The stub saves
   every register on the stack (x0 .. x30, x16 and x17 as they were, nzcv, sp, the thread register), calls
   captureNative, restores everything, and jumps to the resume part of the record, which holds the displaced
   first instruction and a jump to where the native would have gone: entry + 4, or - when the first
   instruction was a branch - that branch's target.                                               */
#include <elf.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/uio.h>
#include <sys/syscall.h>

#ifndef CAPTURE_DIR
#define CAPTURE_DIR "/storage/emulated/0/KawaiiDebug/capture-out"
#endif
#define CAP_CALLS 6                                  /* how many calls of each native save their state */
#define CAP_N 9
/* Since 20 Dec 2026 the seventh, bootstrap, is among them: with the Java memory and the native heaps as they are at its entry,
   the emulator can run the bootstrap whole and show what the engine measures and derives there (its key material). */
#define CAP_HEAP_NATIVES 7                           /* the first call of each of these many natives also saves the rest of the memory */
#define CAP_BEGIN 4                                  /* where the two natives of a script execution are in the lists below */
#define CAP_QUEUE 5
#define CAP_QUEUE_LIMIT (512UL << 20)                /* at most this much copied memory waits to be written */
#define CAP_HEAP_LIMIT (3UL << 30)                  /* at most this much memory per dump */
#define CAP_MAPS_MAX 24000                 /* a big process has some 7000 mappings; a thread's stack can come late in the list */
#ifndef CAP_WATCH_QUICK                    /* how long the branches are looked after: every 50 ms this many times, ... */
#define CAP_WATCH_QUICK 1200
#endif
#ifndef CAP_WATCH_SLOW                     /* ... then every second this many (the tests shorten both) */
#define CAP_WATCH_SLOW 300
#endif
#define NOP_WORD 0xD503201Fu

static const char *const CAP_NAMES[CAP_N] = {
    "Java_su_paramore_kawaiilua_ui_KawaiiLuaRuntimeBridge_nativeBeginAuthorization",
    "Java_su_paramore_kawaiilua_ui_KawaiiLuaRuntimeBridge_nativeAuthorize",
    "Java_su_paramore_kawaiilua_ui_KawaiiLuaRuntimeBridge_nativeAuthorizationValid",
    "Java_su_paramore_kawaiilua_ui_KawaiiLuaRuntimeBridge_nativeInstall",
    "Java_su_paramore_kawaiilua_ui_KawaiiLuaRuntimeBridge_nativeBeginExecution",
    "Java_su_paramore_kawaiilua_ui_KawaiiLuaRuntimeBridge_nativeQueue",
    "Java_su_paramore_kawaiilua_ui_KawaiiLuaRuntimeBridge_nativeBootstrap",
    "Java_su_paramore_kawaiilua_ui_KawaiiLuaRuntimeBridge_nativeSuspendExpiredAuthorization",
    "Java_su_paramore_kawaiilua_ui_KawaiiLuaRuntimeBridge_nativeRevokeAuthorization",
};
static const char *const CAP_SHORT[CAP_N] = {"beginauthorization", "authorize", "authorizationvalid", "install", "begin", "queue", "bootstrap", "suspendexpired", "revoke"};

static int gCapExecOnly = 0;                       /* the file KawaiiDebug/capture-exec instead of KawaiiDebug/capture: only the two natives of a
                                                    script execution (nativeBeginExecution, nativeQueue) are caught, each with the memory at its first call */

static int gCapCount[CAP_N];
static int gCapHeapDone[CAP_N];
static int gCapEngineDone = 0;                      /* the engine's memory was written out (at the first call) */
static uintptr_t gCapEntry[CAP_N];
static uint32_t *gCapDisp[CAP_N];                    /* the record's slot for the displaced instruction */
static uint64_t *gCapBack[CAP_N];                    /* the record's slot for the address to go back to */
static uintptr_t gCapThunkPage = 0;                  /* 128 bytes per native, next to the engine */
static uint64_t gCapNativeFn __attribute__((used)) = 0;   /* the address of captureNative, which the stub calls (only the assembly reads this: it must not be dropped) */
static unsigned long gCapBase = 0;                   /* the engine's load address */
static unsigned long gCapEnd = 0;                    /* the end of its last mapping */
static uint32_t gCapFirst[CAP_N];                   /* each native's first instruction as it was */
static pthread_mutex_t gCapMutex = PTHREAD_MUTEX_INITIALIZER;

static int captureNative(uint64_t *info, uint64_t *regs);

#ifdef __aarch64__
__asm__(
    ".text\n"
    ".balign 16\n"
    ".globl minihook_capstub\n"
    ".hidden minihook_capstub\n"
    ".type minihook_capstub, %function\n"
    "minihook_capstub:\n"
    "    sub sp, sp, #0x140\n"
    "    stp x0, x1, [sp, #0x00]\n"
    "    stp x2, x3, [sp, #0x10]\n"
    "    stp x4, x5, [sp, #0x20]\n"
    "    stp x6, x7, [sp, #0x30]\n"
    "    stp x8, x9, [sp, #0x40]\n"
    "    stp x10, x11, [sp, #0x50]\n"
    "    stp x12, x13, [sp, #0x60]\n"
    "    stp x14, x15, [sp, #0x70]\n"
    "    stp x18, x19, [sp, #0x90]\n"
    "    stp x20, x21, [sp, #0xa0]\n"
    "    stp x22, x23, [sp, #0xb0]\n"
    "    stp x24, x25, [sp, #0xc0]\n"
    "    stp x26, x27, [sp, #0xd0]\n"
    "    stp x28, x29, [sp, #0xe0]\n"
    "    str x30, [sp, #0xf0]\n"
    "    mrs x9, nzcv\n"
    "    str x9, [sp, #0xf8]\n"
    "    str x16, [sp, #0x108]\n"
    "    ldp x9, x10, [sp, #0x140]\n"             /* x16 and x17 as they were when the native was entered (the record pushed them) */
    "    stp x9, x10, [sp, #0x110]\n"
    "    add x9, sp, #0x150\n"
    "    str x9, [sp, #0x120]\n"                  /* the sp of the entry */
    "    mrs x9, tpidr_el0\n"
    "    str x9, [sp, #0x128]\n"
    "    mov x0, x16\n"
    "    mov x1, sp\n"
    "    adr x30, 9f\n"
    "    ldr x16, gCapNativeFn\n"                /* the address of captureNative */
    "    br x16\n"
    "9:\n"
    "    ldr x16, [sp, #0x108]\n"
    "    ldr x17, [x16, #24]\n"
    "    ldr x9, [sp, #0xf8]\n"
    "    msr nzcv, x9\n"
    "    ldp x0, x1, [sp, #0x00]\n"
    "    ldp x2, x3, [sp, #0x10]\n"
    "    ldp x4, x5, [sp, #0x20]\n"
    "    ldp x6, x7, [sp, #0x30]\n"
    "    ldp x8, x9, [sp, #0x40]\n"
    "    ldp x10, x11, [sp, #0x50]\n"
    "    ldp x12, x13, [sp, #0x60]\n"
    "    ldp x14, x15, [sp, #0x70]\n"
    "    ldp x18, x19, [sp, #0x90]\n"             /* x16 and x17 stay what they are: scratch registers */
    "    ldp x20, x21, [sp, #0xa0]\n"
    "    ldp x22, x23, [sp, #0xb0]\n"
    "    ldp x24, x25, [sp, #0xc0]\n"
    "    ldp x26, x27, [sp, #0xd0]\n"
    "    ldp x28, x29, [sp, #0xe0]\n"
    "    ldr x30, [sp, #0xf0]\n"
    "    add sp, sp, #0x150\n"
    "    br x17\n"
    ".size minihook_capstub, .-minihook_capstub\n"
);
extern const uint32_t minihook_capstub[];
#else
static uint32_t minihook_capstub[1];               /* another processor (test/capture_test.c on the host): the parsers are tested, nothing is hooked */
#endif
static const char *gCapMaps = "/proc/self/maps";   /* what lists the mappings (the tests pass a file instead) */
static char gCapEngineDir[192];                    /* capture-out/engine-<pid>: the emulator's image of this process */

struct MapLine {
    unsigned long start, end, offset;
    char perms[8];
    char name[400];
};

/* every mapping of the process: start, end, permissions, file offset, name (the rest of the line) */
static int capReadMaps(struct MapLine *out, int max) {
    FILE *f = fopen(gCapMaps, "r");
    char line[2048];
    int n = 0;
    if (!f) return 0;
    while (n < max && fgets(line, sizeof line, f)) {
        struct MapLine *m = &out[n];
        unsigned int maj, min;
        unsigned long long ino;
        char *p;
        int k;
        m->name[0] = 0;
        if (sscanf(line, "%lx-%lx %7s %lx %x:%x %llu", &m->start, &m->end, m->perms, &m->offset, &maj, &min, &ino) != 7) continue;
        p = line;
        for (k = 0; k < 5 && *p; k++) {                        /* start-end, permissions, offset, device, inode: then the name, if there is one */
            while (*p && *p != ' ') p++;
            while (*p == ' ') p++;
        }
        strncpy(m->name, p, sizeof m->name - 1);
        m->name[sizeof m->name - 1] = 0;
        for (p = m->name; *p; p++) if (*p == '\n') { *p = 0; break; }
        if (m->end > m->start) n++;
    }
    fclose(f);
    return n;
}

static int capWriteFile(const char *path, const void *data, unsigned long size) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    const char *p = (const char *) data;
    unsigned long left = size;
    if (fd < 0) return -1;
    while (left) {
        ssize_t w = write(fd, p, left);
        if (w <= 0) { close(fd); return -1; }
        p += w;
        left -= (unsigned long) w;
    }
    close(fd);
    return 0;
}

/* one piece for the emulator: NAME.idx with "address=... size=..." and NAME.bin with the bytes */
static int capWritePiece(const char *stem, const char *tag, int idx, unsigned long addr, const void *data, unsigned long size) {
    char path[1400];
    FILE *f;
    snprintf(path, sizeof path, "%s-%s%03d.idx", stem, tag, idx);
    f = fopen(path, "w");
    if (!f) return -1;
    fprintf(f, "address=0x%lx size=0x%lx\n", addr, size);
    fclose(f);
    snprintf(path, sizeof path, "%s-%s%03d.bin", stem, tag, idx);
    return capWriteFile(path, data, size);
}

/* the dynamic section of the engine's file on disk (the header in memory is scrambled): where its symbol
   and string tables are, as addresses relative to the load address */
static int capDynInfo(const char *path, uintptr_t *symtab, uintptr_t *strtab, uintptr_t *gnuhash) {
    FILE *f = fopen(path, "rb");
    Elf64_Ehdr eh;
    Elf64_Dyn d;
    unsigned long dynoff = 0, dynsize = 0, k;
    int ok = -1;
    if (!f) return -1;
    if (fread(&eh, sizeof eh, 1, f) != 1 || memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0 || eh.e_phnum == 0 || eh.e_phentsize != sizeof(Elf64_Phdr)) goto out;
    for (k = 0; k < eh.e_phnum; k++) {
        Elf64_Phdr ph;
        if (fseek(f, (long) eh.e_phoff + (long) (k * eh.e_phentsize), SEEK_SET) != 0 || fread(&ph, sizeof ph, 1, f) != 1) goto out;
        if (ph.p_type == PT_DYNAMIC) { dynoff = (unsigned long) ph.p_offset; dynsize = (unsigned long) ph.p_filesz; }
    }
    if (!dynoff) goto out;
    for (k = 0; k + sizeof d <= dynsize; k += sizeof d) {
        if (fseek(f, (long) (dynoff + k), SEEK_SET) != 0 || fread(&d, sizeof d, 1, f) != 1) break;
        if (d.d_tag == DT_NULL) break;
        if (d.d_tag == DT_SYMTAB) *symtab = (uintptr_t) d.d_un.d_ptr;
        else if (d.d_tag == DT_STRTAB) *strtab = (uintptr_t) d.d_un.d_ptr;
        else if (d.d_tag == DT_GNU_HASH) *gnuhash = (uintptr_t) d.d_un.d_ptr;
    }
    ok = (*symtab && *strtab && *gnuhash) ? 0 : -1;
out:
    fclose(f);
    return ok;
}

/* is the address inside a mapping of the engine's file that may be read? */
static int capInEngine(const struct MapLine *maps, int n, uintptr_t a) {
    int i;
    for (i = 0; i < n; i++)
        if (a >= maps[i].start && a < maps[i].end) return maps[i].perms[0] == 'r' && strstr(maps[i].name, ENGINE) != NULL;
    return 0;
}

/* the engine's load address, the end of its memory, and its natives by name.  The file can be mapped more
   than once (what the linker mapped, and what the engine mapped when it unpacked itself): the image that
   runs is the one in which the symbol table is where the file's dynamic section says it is */
static int capFindNatives(struct MapLine *maps, int n, unsigned long *base, unsigned long *end, uintptr_t *out, int say) {
    uintptr_t symtab = 0, strtab = 0, gnuhash = 0, nbuckets, bloom_size, nsym, i;
    const uint32_t *buckets;
    const Elf64_Sym *syms;
    const char *path = NULL, *first = NULL;
    int c, found = 0, named = 0;
    unsigned long b, lowest = 0;
    for (c = 0; c < n; c++)                        /* the library's file: the first of its mappings whose file can be read */
        if (strstr(maps[c].name, "/" ENGINE)) {
            named++;
            if (!first) first = maps[c].name;
            if (!path && capDynInfo(maps[c].name, &symtab, &strtab, &gnuhash) == 0) path = maps[c].name;
        }
    if (!path) {
        if (say && named) logf("capture: the dynamic section of %s cannot be read", first);
        if (say && !named) logf("capture: no mapping of %s among the %d line(s) of %s - the capture needs the engine's library", ENGINE, n, gCapMaps);
        return -1;
    }
    *base = 0;
    *end = 0;
    for (c = 0; c < n && !*base; c++)
        if (maps[c].offset == 0 && strstr(maps[c].name, "/" ENGINE)) {
            b = maps[c].start;
            if (!lowest) lowest = b;
            if (!capInEngine(maps, n, (uintptr_t) b + gnuhash) || !capInEngine(maps, n, (uintptr_t) b + symtab) || !capInEngine(maps, n, (uintptr_t) b + strtab)) continue;
            *base = b;                                            /* its mappings: from the load address on, up to 256 MiB */
            for (i = 0; i < (uintptr_t) n; i++)
                if (strstr(maps[i].name, "/" ENGINE) && maps[i].start >= b && maps[i].start < b + 0x10000000UL && maps[i].end > *end) *end = maps[i].end;
        }
    if (!*base) {
        if (say) logf("capture: %s is mapped %d time(s) (the lowest at 0x%lx), but in none of them are the tables at +0x%lx, +0x%lx and +0x%lx inside its own mappings",
                      ENGINE, named, lowest, (unsigned long) gnuhash, (unsigned long) symtab, (unsigned long) strtab);
        return -1;
    }
    for (i = 0; i < (uintptr_t) n; i++) {                         /* what follows directly: the engine's bss */
        const struct MapLine *m = &maps[i];
        if (m->start == *end && m->perms[0] == 'r' && (m->name[0] == 0 || strcmp(m->name, "[anon:.bss]") == 0)) *end = m->end;
    }
    nbuckets = ((const uint32_t *) (*base + gnuhash))[0];
    bloom_size = ((const uint32_t *) (*base + gnuhash))[2];
    if (!nbuckets || nbuckets > 65536 || !bloom_size || (bloom_size & (bloom_size - 1))) { if (say) logf("capture: the hash table at engine+0x%lx is not one (%u bucket(s), bloom %u)", (unsigned long) gnuhash, nbuckets, bloom_size); return -1; }
    buckets = (const uint32_t *) (*base + gnuhash + 16 + 8 * bloom_size);
    syms = (const Elf64_Sym *) (*base + symtab);
    for (nsym = 0, i = 0; i < nbuckets; i++) if (buckets[i] > nsym) nsym = buckets[i];
    if (!nsym || nsym > 0x100000) { if (say) logf("capture: the symbol table at engine+0x%lx does not end where its hash says", (unsigned long) symtab); return -1; }
    while (!(syms[nsym].st_name & 1)) {                           /* the chain of the last bucket ends the table */
        if (++nsym > 0x100000 || !capInEngine(maps, n, (uintptr_t) (syms + nsym))) { if (say) logf("capture: the symbol table at engine+0x%lx runs out of the engine", (unsigned long) symtab); return -1; }
    }
    for (i = 0; i <= nsym; i++) {
        const char *name;
        int j;
        if (!syms[i].st_name || !syms[i].st_value) continue;
        name = (const char *) (*base + strtab + syms[i].st_name);
        for (j = 0; j < CAP_N; j++)
            if (!out[j] && !(gCapExecOnly && j != CAP_BEGIN && j != CAP_QUEUE) && strcmp(name, CAP_NAMES[j]) == 0) { out[j] = *base + (uintptr_t) syms[i].st_value; found++; }
    }
    return found;
}

static int capHasNative(const struct MapLine *m) {
    int j;
    for (j = 0; j < CAP_N; j++) if (gCapEntry[j] >= m->start && gCapEntry[j] + 4 <= m->end) return 1;
    return 0;
}

/* is this address inside a mapping that may be read? */
static int capReadable(const struct MapLine *maps, int n, uintptr_t a) {
    int i;
    for (i = 0; i < n; i++) if (maps[i].perms[0] == 'r' && a >= maps[i].start && a < maps[i].end) return 1;
    return 0;
}

/* the engine's whole memory, as the emulator reads it (emu.py: dump-b4/zstd.<offset>.<perms>.<size>.bin) */
static int capDumpEngine(struct MapLine *maps, int n, unsigned long base) {
    char engine[1200], path[1400];
    unsigned long lo = ~0UL, hi = 0;
    int i, count = 0;
    engine[0] = 0;
    lo = base;
    hi = gCapEnd;
    for (i = 0; i < n && !engine[0]; i++)
        if (strstr(maps[i].name, "/" ENGINE)) {
            strncpy(engine, maps[i].name, sizeof engine - 1);
            engine[sizeof engine - 1] = 0;
        }
    if (!engine[0] || !gCapThunkPage) return -1;
    mkdir(CAPTURE_DIR, 0755);
    snprintf(gCapEngineDir, sizeof gCapEngineDir, "%s/engine-%d", CAPTURE_DIR, (int) getpid());
    mkdir(gCapEngineDir, 0755);
    snprintf(path, sizeof path, "%s/maps.txt", gCapEngineDir);
    {
        FILE *in = fopen(gCapMaps, "r"), *out = fopen(path, "w");
        int c;
        if (in && out) while ((c = fgetc(in)) != EOF) fputc(c, out);
        if (in) fclose(in);
        if (out) fclose(out);
    }
    for (i = 0; i < n; i++) {
        struct MapLine *m = &maps[i];
        int mine = strcmp(m->name, engine) == 0;
        int anon = (m->name[0] == 0 || strcmp(m->name, "[anon:.bss]") == 0) && m->start >= lo && m->end <= hi;
        unsigned long size = m->end - m->start;
        if (m->start < lo || m->start >= hi || m->perms[0] != 'r' || !(mine || anon) || size > (256UL << 20)) continue;
        if ((m->start & ~(uintptr_t) 0xFFF) == (gCapThunkPage & ~(uintptr_t) 0xFFF)) continue;
        snprintf(path, sizeof path, "%s/zstd.%07lx.%.3s.%lx.bin", gCapEngineDir, m->start - lo, m->perms, size);
        if (capWriteFile(path, (const void *) m->start, size) != 0) { logf("capture: the mapping at 0x%lx could not be written", m->start); continue; }
        if ((gCapHookAddr >= m->start && gCapHookAddr + 16 <= m->end) || capHasNative(m)) {   /* what this library patched: the originals go into the image */
            int fd = open(path, O_WRONLY), j;
            if (fd >= 0) {
                if (gCapHookAddr >= m->start && gCapHookAddr + 16 <= m->end) {
                    uint32_t orig[4] = {INSN1, INSN2, INSN3, INSN4};
                    if (pwrite(fd, orig, sizeof orig, (off_t) (gCapHookAddr - m->start)) != (ssize_t) sizeof orig) logf("capture: the openat wrapper could not be restored in the image");
                }
                for (j = 0; j < CAP_N; j++)
                    if (gCapEntry[j] >= m->start && gCapEntry[j] + 4 <= m->end && gCapFirst[j])
                        if (pwrite(fd, &gCapFirst[j], 4, (off_t) (gCapEntry[j] - m->start)) != 4) logf("capture: the first instruction of %s could not be restored in the image", CAP_SHORT[j]);
                close(fd);
            }
        }
        count++;
    }
    return count;
}

/* what the natives may read outside the engine: everything that can be read and is not code and is not the
   engine's own - the Java memory, the native heaps (the system's and the engine's own arena), the data of the
   libraries, the threads' stacks, and the smaller read-only data of the libraries.  Only pages that are in
   memory are written */
static int capIsMemory(const struct MapLine *m) {
    if (m->start >= gCapBase && m->end <= gCapEnd) return 0;    /* the engine: its memory is the image */
    if (m->name[0] == 0 || m->name[0] == '[') {                 /* anonymous, with or without a name */
        if (m->perms[2] == 'x' && (strstr(m->name, "dalvik") || strstr(m->name, "jit"))) return 0;   /* the runtime's code caches */
        return m->perms[0] == 'r';
    }
    if (strncmp(m->name, "/dev/", 5) == 0) return 0;            /* a device is not memory to read */
    if (strstr(m->name, "kgsl") || strstr(m->name, "dmabuf") || strstr(m->name, "gralloc")) return 0;   /* graphics buffers */
    if (m->perms[0] != 'r' || m->perms[2] == 'x') return 0;      /* a file's code is the file's */
    if (m->perms[1] == 'w') return 1;                           /* a file's writable data */
    return m->end - m->start <= (2UL << 20);                    /* a file's smaller read-only data: tables, strings */
}

/* the rest of the memory is copied at once, on the thread that entered the native (a fraction of a second),
      and written by another thread: the application is not held up for the writing */
struct CapChunk {
    unsigned long addr, len;
    int idx;
    unsigned char *data;
    char *stem;
    struct CapChunk *next;
};
static struct CapChunk *gCapQueueHead = NULL, *gCapQueueTail = NULL;
static unsigned long gCapQueued = 0;
static pthread_mutex_t gCapQueueMutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gCapQueueSpace = PTHREAD_COND_INITIALIZER, gCapQueueWork = PTHREAD_COND_INITIALIZER;
static int gCapWriterFailed = 0;
static unsigned long gCapUnreadable = 0;                    /* pages of the process the capture could not read */
static unsigned long gCapLost = 0;                          /* pieces of memory that could not be taken (no room for a copy) */

/* The memory is copied with a syscall, not with memcpy: while the capture runs, the other threads of the
   application go on changing the mappings of the process (a page given back, made inaccessible, taken away),
   and a read through a page that is no longer there kills the application - which is what the first capture
   build with the fast copy did on the phone.  process_vm_readv on our own process answers with an error
   instead.  What cannot be read page by page stays zero, as a page that is not in memory would, and is counted.
   Called through syscall(): the C libraries do not all declare process_vm_readv alike */
static ssize_t capVmRead(unsigned char *dst, unsigned long src, size_t len) {
    struct iovec local, remote;
    local.iov_base = dst; local.iov_len = len;
    remote.iov_base = (void *) src; remote.iov_len = len;
    return (ssize_t) syscall(SYS_process_vm_readv, getpid(), &local, 1UL, &remote, 1UL, 0UL);
}

static long capPageSize(void) {
    static long ps = 0;
    if (!ps) ps = sysconf(_SC_PAGESIZE);
    return ps > 0 ? ps : 4096;
}

static void capReadMemory(unsigned char *dst, unsigned long src, unsigned long len) {
    ssize_t r;
    unsigned long done = 0, ps = (unsigned long) capPageSize();
    if (!len) return;
    r = capVmRead(dst, src, (size_t) len);
    if (r == (ssize_t) len) return;
    if (r < 0 && (errno == ENOSYS || errno == EPERM)) {        /* not to be had here: the direct copy */
        memcpy(dst, (const void *) src, len);
        return;
    }
    if (r > 0) done = (unsigned long) r;
    memset(dst + done, 0, len - done);
    for (; done + ps <= len; done += ps) {                     /* page by page from where the big read stopped */
        if (capVmRead(dst + done, src + done, (size_t) ps) != (ssize_t) ps) gCapUnreadable++;
    }
}

static void *capWriter(void *unused) {
    (void) unused;
    for (;;) {
        struct CapChunk *c;
        pthread_mutex_lock(&gCapQueueMutex);
        while (!gCapQueueHead) pthread_cond_wait(&gCapQueueWork, &gCapQueueMutex);
        c = gCapQueueHead;
        gCapQueueHead = c->next;
        if (!gCapQueueHead) gCapQueueTail = NULL;
        gCapQueued -= c->len;
        pthread_cond_broadcast(&gCapQueueSpace);
        pthread_mutex_unlock(&gCapQueueMutex);
        if (capWritePiece(c->stem, "heap", c->idx, c->addr, c->data, c->len) != 0) gCapWriterFailed = 1;
        free(c->data);
        free(c->stem);
        free(c);
    }
    return NULL;
}

static void capQueue(const char *stem, int idx, unsigned long addr, unsigned long len) {
    struct CapChunk *c = (struct CapChunk *) malloc(sizeof *c);
    if (!c) return;
    c->data = (unsigned char *) malloc(len);
    c->stem = (char *) malloc(strlen(stem) + 1);
    if (!c->data || !c->stem) { free(c->data); free(c->stem); free(c); gCapLost++; return; }
    capReadMemory(c->data, addr, len);                        /* the copy, on the calling thread */
    strcpy(c->stem, stem);
    c->addr = addr;
    c->len = len;
    c->idx = idx;
    c->next = NULL;
    pthread_mutex_lock(&gCapQueueMutex);
    if (!gCapQueueHead) {                                     /* the writer starts with the first piece */
        pthread_t t;
        if (pthread_create(&t, NULL, capWriter, NULL) == 0) pthread_detach(t);
        else gCapWriterFailed = 1;
    }
    while (gCapQueued > CAP_QUEUE_LIMIT && !gCapWriterFailed) pthread_cond_wait(&gCapQueueSpace, &gCapQueueMutex);
    if (gCapQueueTail) gCapQueueTail->next = c; else gCapQueueHead = c;
    gCapQueueTail = c;
    gCapQueued += c->len;
    pthread_cond_broadcast(&gCapQueueWork);
    pthread_mutex_unlock(&gCapQueueMutex);
}

/* the memory the natives may read outside the engine: only the pages that are in memory are taken */
static unsigned long capDumpHeap(const char *stem, struct MapLine *maps, int n, int *pieces) {
    long pagesz = sysconf(_SC_PAGESIZE);
    unsigned long total = 0, chunkmax;
    unsigned char *vec;
    char path[1400];
    FILE *list;
    int i, idx = 0;
    *pieces = 0;
    if (pagesz <= 0) return 0;
    snprintf(path, sizeof path, "%s-heapmaps.txt", stem);      /* the mappings this looked at: what was not written is zero */
    list = fopen(path, "w");
    if (list) setvbuf(list, NULL, _IONBF, 0);                 /* every mapping is in the list before it is looked at */
    chunkmax = (unsigned long) pagesz * 65536;
    vec = (unsigned char *) malloc(65536);
    if (!vec) return 0;
    for (i = 0; i < n && total < CAP_HEAP_LIMIT; i++) {
        struct MapLine *m = &maps[i];
        unsigned long size = m->end - m->start, off;
        if (!capIsMemory(m)) continue;
        if (list) fprintf(list, "%lx-%lx %s %s\n", m->start, m->end, m->perms, m->name);
        if (size > (2048UL << 20)) continue;
        for (off = 0; off < size && total < CAP_HEAP_LIMIT; off += chunkmax) {
            unsigned long chunk = size - off, np, k;
            if (chunk > chunkmax) chunk = chunkmax;
            np = chunk / (unsigned long) pagesz;
            if (mincore((void *) (m->start + off), chunk, vec) != 0) continue;
            k = 0;
            while (k < np) {
                unsigned long run, len;
                if (!(vec[k] & 1)) { k++; continue; }
                run = k;
                for (;;) {
                    unsigned long gap = 0;
                    k++;
                    while (gap < 16 && k + gap < np && !(vec[k + gap] & 1)) gap++;
                    if (gap < 16 && k + gap < np) k += gap;       /* a short hole of untouched (zero) pages, then more */
                    else break;
                }
                len = (k - run) * (unsigned long) pagesz;
                capQueue(stem, idx++, m->start + off + run * (unsigned long) pagesz, len);
                total += len;
            }
        }
    }
    free(vec);
    if (list) fclose(list);
    *pieces = idx;
    logf("capture: the rest of the memory is read: %lu MiB in %d piece(s); the writer thread goes on writing them", total >> 20, idx);
    if (gCapUnreadable) logf("capture: %lu page(s) of the memory could not be read and are left as zero", gCapUnreadable);
    if (gCapLost) logf("capture: %lu piece(s) of memory could not be taken for want of room", gCapLost);
    return total;
}

/* can this instruction be executed at another address? (everything here is: it does not use the program
   counter) */
static int capMovable(uint32_t w) {
    uint32_t top = w >> 24, t = w >> 22, rn = (w >> 5) & 31;
    if ((w & 0xFFFFF01Fu) == 0xD503201Fu || (w & 0xFFFFF01Fu) == 0xD503241Fu || (w & 0xFFFFF01Fu) == 0xD503249Fu
        || (w & 0xFFFFF01Fu) == 0xD503251Fu) return 1;                      /* nop, yield, paciasp, bti */
    if (rn == 31 && (top == 0xF8 || top == 0xF9 || top == 0xB8 || top == 0xB9 || top == 0x38 || top == 0x39 || top == 0x78 || top == 0x79
                     || top == 0xFC || top == 0xFD || top == 0xBC || top == 0xBD || top == 0x3C || top == 0x3D || top == 0x7C || top == 0x7D))
        return 1;                                                          /* one load or store with the stack as base */
    if (rn == 31 && ((t >= 0x0A0 && t <= 0x0B7) || (t >= 0x1A0 && t <= 0x1B7) || (t >= 0x2A0 && t <= 0x2B7)))
        return 1;                                                          /* a pair, with the stack as base */
    if ((w & 0x1F800000u) == 0x12800000u || (w & 0x1F800000u) == 0x52800000u || (w & 0x1F800000u) == 0x72800000u) return 1;   /* movn, movz, movk */
    if ((w & 0x1F000000u) == 0x11000000u && (rn == 31 || (w & 31) == 31)) return 1;                                              /* add / sub with the stack */
    if ((w & 0xFFE0FFE0u) == 0xAA0003E0u || (w & 0xFFE0FFE0u) == 0x2A0003E0u) return 1;                                              /* mov register, register */
    return 0;
}

/* a page for the records, within reach of a short branch from the natives */
static uintptr_t capAllocPage(unsigned long lo, unsigned long hi) {
    long pagesz = sysconf(_SC_PAGESIZE), k;
    if (pagesz <= 0) return 0;
    for (k = 1; k < 4096; k++) {
        void *p = mmap((void *) ((hi + (unsigned long) pagesz * (unsigned long) k) & ~((uintptr_t) pagesz - 1)), (size_t) pagesz,
                       PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (p != MAP_FAILED) return (uintptr_t) p;
        p = mmap((void *) ((lo - (unsigned long) pagesz * (unsigned long) k) & ~((uintptr_t) pagesz - 1)), (size_t) pagesz,
                 PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (p != MAP_FAILED) return (uintptr_t) p;
    }
    return 0;
}

/* the page of the records: writable only while one is written */
static void capThunkWritable(int on) {
    long pagesz = sysconf(_SC_PAGESIZE);
    if (pagesz > 0) mprotect((void *) gCapThunkPage, (size_t) pagesz, on ? (PROT_READ | PROT_WRITE | PROT_EXEC) : (PROT_READ | PROT_EXEC));
}

/* the record of one native: 128 bytes, laid out as the comment at the top says */
static void capBuildRecord(int which, uintptr_t entry) {
    uint32_t *t = (uint32_t *) (gCapThunkPage + 128 * (uintptr_t) which);
    uint64_t *rec = (uint64_t *) (t + 6);
    memset(t, 0, 128);
    t[0] = 0xA9BF47F0u;                                     /* stp x16, x17, [sp, #-16]! */
    t[1] = 0x580001B0u;                                     /* ldr x16, the word at +56: the record */
    t[2] = 0x580001D1u;                                     /* ldr x17, the word at +64: the stub */
    t[3] = 0xD61F0220u;                                     /* br x17 */
    rec[0] = (uint64_t) which;
    rec[1] = (uint64_t) entry;
    rec[2] = (uint64_t) (entry + 4);
    rec[3] = (uint64_t) (uintptr_t) (t + 18);                /* the resume part */
    *(uint64_t *) (t + 14) = (uint64_t) (uintptr_t) rec;
    *(uint64_t *) (t + 16) = (uint64_t) (uintptr_t) minihook_capstub;
    t[18] = NOP_WORD;                                       /* the displaced instruction */
    t[19] = 0x58000090u;                                    /* ldr x16, the word at +92: where to go back to */
    t[20] = 0xD61F0200u;                                    /* br x16 */
    *(uint64_t *) (t + 23) = (uint64_t) (entry + 4);
    gCapNativeFn = (uint64_t) (uintptr_t) captureNative;  /* the stub calls captureNative; the record holds the stub's address */
    gCapDisp[which] = t + 18;
    gCapBack[which] = (uint64_t *) (t + 23);
    __builtin___clear_cache((char *) t, (char *) (t + 32));
}

/* the branch at the native's entry; 1 in place, 0 the native's code is not there yet, -1 impossible */
static int capHook(int which) {
    uintptr_t entry = gCapEntry[which], page, thunk = gCapThunkPage + 128 * (uintptr_t) which;
    uint32_t *w = (uint32_t *) entry, first = *w;
    long pagesz = sysconf(_SC_PAGESIZE), delta;
    uintptr_t target = 0;
    int isBranch = (first & 0xFC000000u) == 0x14000000u;
    int r;
    if (!isBranch && !capMovable(first)) return 0;
    if (isBranch) {
        long imm = (long) (first & 0x03FFFFFFu);
        if (imm & 0x02000000) imm -= 0x04000000;
        target = entry + (uintptr_t) (4 * imm);
        if (target == thunk) return 1;                      /* in place already */
    }
    delta = (long) thunk - (long) entry;
    r = (delta > 120L * 1024 * 1024 || delta < -120L * 1024 * 1024 || pagesz <= 0) ? -1 : 0;
    page = entry & ~((uintptr_t) pagesz - 1);
    if (r == 0 && mprotect((void *) page, (size_t) pagesz, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) r = -1;
    if (r == 0) {
        capThunkWritable(1);
        gCapFirst[which] = first;
        if (isBranch) {
            *gCapDisp[which] = NOP_WORD;                    /* the branch is replayed by the record's jump */
            *gCapBack[which] = (uint64_t) target;
        } else {
            *gCapDisp[which] = first;
            *gCapBack[which] = (uint64_t) (entry + 4);
        }
        __builtin___clear_cache((char *) gCapDisp[which], (char *) (gCapDisp[which] + 1));
        capThunkWritable(0);
        *w = 0x14000000u | ((uint32_t) ((delta >> 2) & 0x03FFFFFF));
        __builtin___clear_cache((char *) w, (char *) (w + 1));
        r = 1;
    }
    if (r >= 0) mprotect((void *) page, (size_t) pagesz, PROT_READ | PROT_EXEC);
    return r;
}

/* called by the stub on the thread that entered the native, with every register as it was */
static int captureNative(uint64_t *info, uint64_t *regs) {
    int which = (int) info[0], call, n = 0, i, nd = 0, pieces = 0;
    unsigned long sp = (unsigned long) regs[36], pc = (unsigned long) info[1], heap = 0;
    unsigned long stackLo = 0, stackHi = 0;
    struct timespec now;
    unsigned long long bootns = 0;
    char stem[1400], path[1400];
    struct MapLine *maps;
    FILE *f;
    pthread_mutex_lock(&gCapMutex);
    call = ++gCapCount[which];
    if (call > CAP_CALLS) { pthread_mutex_unlock(&gCapMutex); return 0; }
    logf("capture: %s, call %d: entered (sp 0x%lx, lr 0x%lx); the registers are saved next", CAP_SHORT[which], call, sp, (unsigned long) regs[30]);
    snprintf(stem, sizeof stem, "%s/cap-%d-%d-%s", CAPTURE_DIR, (int) getpid(), call, CAP_SHORT[which]);
    snprintf(path, sizeof path, "%s.ctx.json", stem);
    mkdir(CAPTURE_DIR, 0755);
    f = fopen(path, "w");
    if (!f) {
        logf("capture: %s cannot be written (%s)", path, strerror(errno));
        pthread_mutex_unlock(&gCapMutex);
        return 0;
    }
    clock_gettime(CLOCK_REALTIME, &now);
    {
        struct timespec boot;
        clock_gettime(CLOCK_BOOTTIME, &boot);                  /* what the engine's own clock calls read (syscall 113, clock 7) */
        bootns = (unsigned long long) boot.tv_sec * 1000000000ULL + (unsigned long long) boot.tv_nsec;
    }
    fprintf(f, "{\"pid\": %d, \"tid\": %ld, \"time\": %ld.%09ld, \"base\": \"0x%lx\", \"at\": \"the entry of %s, call %d\", \"native\": \"%s\", \"call\": %d, "
             "\"pc\": \"0x%lx\", \"sp\": \"0x%lx\", \"nzcv\": \"0x%llx\", \"tpidr_el0\": \"0x%llx\", \"boottime_ns\": %llu, \"regs\": {",
             (int) getpid(), (long) syscall(SYS_gettid), (long) now.tv_sec, (long) now.tv_nsec, gCapBase, CAP_SHORT[which], call, CAP_NAMES[which], call,
             pc, sp, (unsigned long long) regs[31], (unsigned long long) regs[37], bootns);
    for (i = 0; i < 31; i++)
        fprintf(f, "%s\"x%d\": \"0x%llx\"", i ? ", " : "", i, (unsigned long long) (i == 16 || i == 17 ? regs[34 + i - 16] : regs[i]));
    fprintf(f, "}}\n");
    fclose(f);
    logf("capture: %s, call %d: the registers are in %s.ctx.json", CAP_SHORT[which], call, stem);
    maps = (struct MapLine *) malloc(sizeof(struct MapLine) * CAP_MAPS_MAX);
    if (maps) n = capReadMaps(maps, CAP_MAPS_MAX);
    if (!gCapEngineDone && n) {                           /* once, with the engine's code certainly whole */
        gCapEngineDone = 1;
        i = capDumpEngine(maps, n, gCapBase);
        logf("capture: the engine's memory is written out for the emulator: %d mapping(s)", i);
    }
    for (i = 0; i < n; i++) {
        const struct MapLine *m = &maps[i];
        if (sp >= m->start && sp < m->end && m->perms[0] == 'r') {   /* the thread's whole stack, with its thread storage */
            stackLo = m->start;
            stackHi = m->end;
            break;
        }
    }
    if (stackHi > stackLo) capWritePiece(stem, "stack", 0, stackLo, (const void *) stackLo, stackHi - stackLo);
    for (i = 0; i < n; i++) {
        struct MapLine *m = &maps[i];
        if (m->perms[1] == 'w' && m->start >= gCapBase && m->start < gCapEnd && (strstr(m->name, "/" ENGINE) || m->name[0] == 0 || strcmp(m->name, "[anon:.bss]") == 0)
            && m->start != (gCapThunkPage & ~(uintptr_t) 0xFFF))
            if (capWritePiece(stem, "data", nd, m->start, (const void *) m->start, m->end - m->start) == 0) nd++;
    }
    logf("capture: %s, call %d: the stack 0x%lx..0x%lx and %d engine piece(s) are written", CAP_SHORT[which], call, stackLo, stackHi, nd);
    {   unsigned long queued;
        pthread_mutex_lock(&gCapQueueMutex);
        queued = gCapQueued;
        pthread_mutex_unlock(&gCapQueueMutex);
        if (queued || gCapWriterFailed) logf("capture: %lu MiB of an earlier capture are still being written%s", queued >> 20, gCapWriterFailed ? " (a piece could not be written)" : "");
    }
    if (!gCapHeapDone[which] && which < CAP_HEAP_NATIVES) {
        gCapHeapDone[which] = 1;
        heap = capDumpHeap(stem, maps, n, &pieces);
    }
    logf("capture: %s, call %d: registers, stack %#lx..%#lx, %d engine piece(s), %d Java piece(s) (%lu KiB)",
         CAP_SHORT[which], call, stackLo, stackHi, nd, pieces, heap >> 10);
    free(maps);
    pthread_mutex_unlock(&gCapMutex);
    return 0;
}

static void capArm(int which, int *hooked, unsigned long base) {
    int r;
    if (!gCapEntry[which]) return;
    r = capHook(which);
    if (r > 0) {
        if (!(*hooked & (1 << which))) logf("capture: %s is caught from now on (entry at engine+0x%lx, its first word was %08x)", CAP_SHORT[which], gCapEntry[which] - base, gCapFirst[which]);
        *hooked |= 1 << which;
    }
}

/* the branches in place; a native whose code is not mapped yet waits for the next look */
static void capArmAll(struct MapLine *maps, int *np, int *hooked, unsigned long base) {
    int i, n = *np, pending = 0;
    for (i = 0; i < CAP_N; i++) if (gCapEntry[i] && !(*hooked & (1 << i))) pending++;
    if (pending && maps) { n = capReadMaps(maps, CAP_MAPS_MAX); *np = n; }
    for (i = 0; i < CAP_N; i++) {
        if (!gCapEntry[i] || (!(*hooked & (1 << i)) && !capReadable(maps, n, (uintptr_t) gCapEntry[i]))) continue;
        capArm(i, hooked, base);
    }
}

static void *captureThread(void *unused) {
    struct MapLine *maps;
    int n, i, tries, hooked = 0;
    uintptr_t entries[CAP_N];
    unsigned long lo, hi;
    (void) unused;
    maps = (struct MapLine *) malloc(sizeof(struct MapLine) * CAP_MAPS_MAX);
    for (tries = 0; tries < 600; tries++) {                /* up to 6 s for the engine's running image */
        n = maps ? capReadMaps(maps, CAP_MAPS_MAX) : 0;
        for (i = 0; i < CAP_N; i++) entries[i] = 0;
        lo = hi = 0;
        i = n ? capFindNatives(maps, n, &lo, &hi, entries, tries == 599) : -1;
        if (i >= 0) break;
        usleep(10000);
    }
    if (i < 0) { if (n == 0) logf("capture: %s cannot be read - nothing is captured", gCapMaps); else logf("capture: the engine's running image is not found - nothing is captured"); free(maps); return NULL; }
    gCapBase = lo;
    gCapEnd = hi;
    logf("capture: the engine at 0x%lx .. 0x%lx; %d of %d natives found by name", lo, hi, i, CAP_N);
    if (mkdir(CAPTURE_DIR, 0755) != 0 && errno != EEXIST)     /* before the first native comes: everything is written below it */
        logf("capture: %s cannot be made (%s) - nothing can be saved", CAPTURE_DIR, strerror(errno));
    gCapThunkPage = capAllocPage(lo, hi);
    if (!gCapThunkPage) { logf("capture: no page for the records next to the engine - nothing is captured"); free(maps); return NULL; }
    for (i = 0; i < CAP_N; i++) gCapEntry[i] = entries[i];
    for (i = 0; i < CAP_N; i++) if (entries[i]) capBuildRecord(i, entries[i]);
    capThunkWritable(0);
    capArmAll(maps, &n, &hooked, lo);                      /* the natives first: the sign-in must not slip by */
    logf("capture: armed; %d of %d natives are caught", __builtin_popcount((unsigned) hooked), CAP_N);
    for (tries = 0; tries < CAP_WATCH_QUICK + CAP_WATCH_SLOW; tries++) {   /* code that comes late, or a branch the engine wrote over */
        if (tries == CAP_WATCH_QUICK) logf("capture: still watching; %d of %d natives are caught", __builtin_popcount((unsigned) hooked), CAP_N);
        usleep(tries < 1200 ? 50000 : 1000000);
        capArmAll(maps, &n, &hooked, lo);
    }
    logf("capture: done watching; %d of %d natives are caught", __builtin_popcount((unsigned) hooked), CAP_N);
    free(maps);
    return NULL;
}

static void captureStart(void) {
    pthread_t thread;
    if (pthread_create(&thread, NULL, captureThread, NULL) == 0) pthread_detach(thread);
    else logf("capture: no thread - nothing is captured");
}
