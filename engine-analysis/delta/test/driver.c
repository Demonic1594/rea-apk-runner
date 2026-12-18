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

int main(int argc, char **argv) {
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
    printf("%s in %s\n", failures ? "SOMETHING FAILED" : "ALL GOOD", dir);
    return failures ? 1 : 0;
}
