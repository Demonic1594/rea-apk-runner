/* The test of the shim on a desktop: loads the shim as the app would, through its JNI_OnLoad, calls forwarders, waits
   for the first dump and checks it against the memory it was taken from. Built and run by run.sh. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <link.h>
#include <jni.h>
#include <jni_table.h>
#include <string.h>
#include <stdarg.h>
#include <signal.h>
#include <unistd.h>
#include <ucontext.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <errno.h>
#include <pthread.h>
#include <sys/wait.h>

#pragma pack(push, 1)
struct seg { uint64_t vaddr, memsz, filesz, flags; };
struct hdr { char magic[8]; uint32_t version, nseg; uint64_t base, when_ms; char name[256]; struct seg seg[24]; };
#pragma pack(pop)

/* A small Java for the test: the tables the engine is given, and what they answer. A class is its name; a string is its
   characters; a method is its name. */
static struct jni_table g_j;
static struct jni_invoke g_v;
static JavaVM g_vm;                                            /* as Android's: the value points to the table */
static struct JNIEnv_ g_env;
static jlong g_java_ms;
static const char *const g_android_id = "0123456789abcdef";
static JNINativeMethod g_natives[8], g_others[8];                /* the natives of the engine's own class, and of another class */
static jint g_natives_n, g_others_n;

static jclass j_FindClass(JNIEnv *e, const char *name) { (void)e; return (jclass)name; }
static jmethodID j_GetStaticMethodID(JNIEnv *e, jclass c, const char *name, const char *sig) { (void)e; (void)c; (void)sig; return (jmethodID)name; }
static jfieldID j_GetFieldID(JNIEnv *e, jclass c, const char *name, const char *sig) { (void)e; (void)c; (void)sig; return (jfieldID)name; }
static jfieldID j_GetStaticFieldID(JNIEnv *e, jclass c, const char *name, const char *sig) { (void)e; (void)c; (void)sig; return (jfieldID)name; }
static jint j_GetStaticIntField(JNIEnv *e, jclass c, jfieldID f) { (void)e; (void)c; return strcmp((const char *)f, "SDK_INT") == 0 ? 33 : 0; }   /* the phone's own facts of the test: Android 33 */
static jint j_GetIntField(JNIEnv *e, jobject o, jfieldID f) {
    (void)e; (void)o;
    return strcmp((const char *)f, "widthPixels") == 0 ? 1000 : strcmp((const char *)f, "heightPixels") == 0 ? 2000 : strcmp((const char *)f, "densityDpi") == 0 ? 300 : 0;   /* a screen of 1000 by 2000, 300 dpi */
}
static jmethodID j_GetMethodID(JNIEnv *e, jclass c, const char *name, const char *sig) { (void)e; (void)c; (void)sig; return (jmethodID)name; }
static jboolean j_ExceptionCheck(JNIEnv *e) { (void)e; return 0; }
static jstring j_NewStringUTF(JNIEnv *e, const char *s) { (void)e; return (jstring)s; }
static jsize j_GetStringUTFLength(JNIEnv *e, jstring s) { (void)e; return s ? (jsize)strlen((const char *)s) : 0; }
static const char *j_GetStringUTFChars(JNIEnv *e, jstring s, jboolean *copy) { (void)e; if (copy) *copy = 0; return (const char *)s; }
static void j_ReleaseStringUTFChars(JNIEnv *e, jstring s, const char *u) { (void)e; (void)s; (void)u; }
static void j_GetStringUTFRegion(JNIEnv *e, jstring s, jsize a, jsize n, char *b) { (void)e; (void)s; (void)a; (void)n; (void)b; }
static jboolean j_IsInstanceOf(JNIEnv *e, jobject o, jclass c) { (void)e; return c && strcmp((const char *)c, "java/lang/String") == 0 && o != NULL; }
static jobject j_NewGlobalRef(JNIEnv *e, jobject o) { (void)e; return o; }
static void j_DeleteLocalRef(JNIEnv *e, jobject o) { (void)e; (void)o; }
static jint j_GetJavaVM(JNIEnv *e, JavaVM *vm) { (void)e; if (vm) *vm = (JavaVM)&g_v; return 0; }
static jlong j_CallStaticLongMethodV(JNIEnv *e, jclass c, jmethodID m, va_list ap) {
    (void)e; (void)c; (void)ap;
    return strcmp((const char *)m, "currentTimeMillis") == 0 ? g_java_ms : 0;
}
static jobject j_CallStaticObjectMethodV(JNIEnv *e, jclass c, jmethodID m, va_list ap) {
    (void)e; (void)c;
    if (strcmp((const char *)m, "getString") == 0) {
        (void)va_arg(ap, jobject);
        (void)va_arg(ap, jstring);
        return (jobject)g_android_id;
    }
    if (strcmp((const char *)m, "get") == 0) {                   /* SystemProperties.get: the phone's serial number's property, as the test's phone gives it */
        (void)va_arg(ap, jstring);
        (void)va_arg(ap, jstring);
        return (jobject) "REALSERIAL";
    }
    return NULL;
}
static jlong j_CallStaticLongMethod(JNIEnv *e, jclass c, jmethodID m, ...) { va_list ap; va_start(ap, m); jlong r = j_CallStaticLongMethodV(e, c, m, ap); va_end(ap); return r; }
static jobject j_CallStaticObjectMethod(JNIEnv *e, jclass c, jmethodID m, ...) { va_list ap; va_start(ap, m); jobject r = j_CallStaticObjectMethodV(e, c, m, ap); va_end(ap); return r; }
static jint j_RegisterNatives(JNIEnv *e, jclass c, const JNINativeMethod *m, jint n) {
    (void)e;
    JNINativeMethod *into = strstr((const char *)c, "gloop") ? g_natives : g_others;
    jint *count = into == g_natives ? &g_natives_n : &g_others_n;
    *count = n < 8 ? n : 8;
    for (jint i = 0; i < *count; i++)
        into[i] = m[i];
    return 0;
}
static jint v_GetEnv(JavaVM *vm, void **penv, jint version) { (void)vm; (void)version; *penv = (void *)&g_env; return 0; }
static jint v_Attach(JavaVM *vm, JNIEnv **penv, void *a) { (void)vm; (void)a; *penv = (JNIEnv *)&g_env; return 0; }   /* a JNIEnv is a pointer to the table pointer */
static jint v_Detach(JavaVM *vm) { (void)vm; return 0; }

static void java_make(void) {
    memset(&g_j, 0, sizeof g_j);
    g_j.FindClass = j_FindClass; g_j.GetStaticMethodID = j_GetStaticMethodID; g_j.GetMethodID = j_GetMethodID;
    g_j.ExceptionCheck = j_ExceptionCheck; g_j.NewStringUTF = j_NewStringUTF; g_j.GetStringUTFLength = j_GetStringUTFLength;
    g_j.GetStringUTFChars = j_GetStringUTFChars; g_j.ReleaseStringUTFChars = j_ReleaseStringUTFChars; g_j.GetStringUTFRegion = j_GetStringUTFRegion;
    g_j.IsInstanceOf = j_IsInstanceOf; g_j.NewGlobalRef = j_NewGlobalRef; g_j.DeleteLocalRef = j_DeleteLocalRef; g_j.GetJavaVM = j_GetJavaVM;
    g_j.CallStaticLongMethodV = j_CallStaticLongMethodV; g_j.CallStaticLongMethod = j_CallStaticLongMethod;
    g_j.CallStaticObjectMethodV = j_CallStaticObjectMethodV; g_j.CallStaticObjectMethod = j_CallStaticObjectMethod;
    g_j.RegisterNatives = j_RegisterNatives;
    g_j.GetFieldID = j_GetFieldID; g_j.GetStaticFieldID = j_GetStaticFieldID; g_j.GetIntField = j_GetIntField; g_j.GetStaticIntField = j_GetStaticIntField;
    memset(&g_v, 0, sizeof g_v);
    g_v.GetEnv = v_GetEnv; g_v.AttachCurrentThread = v_Attach; g_v.AttachCurrentThreadAsDaemon = v_Attach; g_v.DetachCurrentThread = v_Detach;
    g_env.functions = (const struct JNINativeInterface_ *)&g_j;
    g_vm = (JavaVM)&g_v;
}

static int failures;
#define LICENCE_TEXT "LICENCE-OF-THE-TEST: a licence's first file has at least sixty-four bytes; this line is long enough to pass for one\n"
#define KEY_TEXT "key of the test\n"
#define PHONE_FACTS (33 + 1000 + 2000 + 300 + 10 + 'R')          /* what the test's phone answers about itself: the Android level, the screen, the serial property (with its first character) */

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

/* where a crash is: the faulting instruction and the registers */
static void crash(int sig, siginfo_t *si, void *ctx) {
    ucontext_t *uc = (ucontext_t *)ctx;
    fprintf(stderr, "CRASH signal %d at %p: pc 0x%llx lr 0x%llx sp 0x%llx x0 0x%llx x1 0x%llx x2 0x%llx x8 0x%llx x9 0x%llx x16 0x%llx x17 0x%llx\n", sig, si->si_addr,
            (unsigned long long)uc->uc_mcontext.pc, (unsigned long long)uc->uc_mcontext.regs[30], (unsigned long long)uc->uc_mcontext.sp,
            (unsigned long long)uc->uc_mcontext.regs[0], (unsigned long long)uc->uc_mcontext.regs[1], (unsigned long long)uc->uc_mcontext.regs[2],
            (unsigned long long)uc->uc_mcontext.regs[8], (unsigned long long)uc->uc_mcontext.regs[9], (unsigned long long)uc->uc_mcontext.regs[16], (unsigned long long)uc->uc_mcontext.regs[17]);
    Dl_info di;
    if (dladdr((void *)(uintptr_t)uc->uc_mcontext.pc, &di))
        fprintf(stderr, "CRASH the pc is in %s+0x%llx\n", di.dli_fname, (unsigned long long)((uintptr_t)uc->uc_mcontext.pc - (uintptr_t)di.dli_fbase));
    if (dladdr((void *)(uintptr_t)uc->uc_mcontext.regs[30], &di))
        fprintf(stderr, "CRASH the lr is in %s+0x%llx\n", di.dli_fname, (unsigned long long)((uintptr_t)uc->uc_mcontext.regs[30] - (uintptr_t)di.dli_fbase));
    _exit(99);
}

/* The phone's first start, again. The first build asked the kernel for one page a megabyte above the engine and one a
   megabyte below it, by addresses that were not whole pages; it took the kernel's refusal for "the flag is not known
   here", and then made one try on each side with the address as a hint. Here the two pages are taken before the
   engine comes (the one above by what lies there already, or now; the one below, with nothing free between it and the
   engine), and a page in reach must still be found: by reading the map, not by habit. The engine lies where a look
   at it put it: the kernel has the same place for it once more. */
static long g_ps;
static uintptr_t g_look_base, g_look_end;
static char g_engine_path[512];
static int g_epad;                                                /* the pages of padding made by hand below the engine: 3 when all */
static void *take(void *at, size_t size) {                       /* a page without rights, where nothing lies: NULL when something does */
    void *p = mmap(at, size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    return p == MAP_FAILED ? NULL : p;
}
static int engine_span(struct dl_phdr_info *i, size_t n, void *d) {
    (void)n;
    if (!strstr(i->dlpi_name, "libzstd-jni-1.5.7-6.real.so"))
        return 0;
    uintptr_t *out = d, end = 0;
    for (int k = 0; k < i->dlpi_phnum; k++)
        if (i->dlpi_phdr[k].p_type == 1) {
            uintptr_t e = i->dlpi_phdr[k].p_vaddr + i->dlpi_phdr[k].p_memsz;
            if (e > end)
                end = e;
        }
    out[0] = (uintptr_t)i->dlpi_addr;
    out[1] = end;
    snprintf(g_engine_path, sizeof g_engine_path, "%s", i->dlpi_name);
    return 1;
}
static int engine_where(uintptr_t *out) {
    out[0] = out[1] = 0;
    dl_iterate_phdr(engine_span, out);
    return out[1] != 0;
}
static struct { uintptr_t start, end; } g_filled[4096];
static int g_filled_n;
static void fill_gap(uintptr_t from, uintptr_t to) {
    uintptr_t a = (from + (uintptr_t)g_ps - 1) & ~((uintptr_t)g_ps - 1), b = to & ~((uintptr_t)g_ps - 1);
    if (b <= a + (uintptr_t)g_ps)
        return;
    void *p = mmap((void *)a, b - a, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p != MAP_FAILED && g_filled_n < 4096) {
        g_filled[g_filled_n].start = a;
        g_filled[g_filled_n].end = b;
        g_filled_n++;
    }
}
/* What the linker leaves between the parts of a library: a page without rights between two mapped parts of one file.
   On the phone the linker reserves a library's room without a name first, so the page has no name (`nameless`); the
   loader here maps those pages readable instead, so it is made by hand: three pages just below an address, of the
   file, without rights, of the file. How many were mapped (3 when all). */
/* Is the stretch [from, to) free: no mapping of the process lies in it? (the map is read afresh) */
static int stretch_is_free(uintptr_t from, uintptr_t to) {
    FILE *f = fopen("/proc/self/maps", "r");
    char line[1024];
    int free_ = 1;
    while (f && fgets(line, sizeof line, f)) {
        uintptr_t start, end;
        if (sscanf(line, "%lx-%lx", &start, &end) != 2)
            break;
        if (start < to && end > from)
            free_ = 0;
    }
    if (f)
        fclose(f);
    return free_;
}

/* The highest free stretch of `size` byte(s) that ends at most at `below_top` (a gap between two mappings of the
   process, or above the lowest one): its start, or 0 when there is none */
static uintptr_t free_stretch_below(size_t size, uintptr_t below_top) {
    FILE *f = fopen("/proc/self/maps", "r");
    static uintptr_t spans[8192][2];
    int n = 0;
    char line[1024];
    while (f && fgets(line, sizeof line, f) && n < 8192) {
        if (sscanf(line, "%lx-%lx", &spans[n][0], &spans[n][1]) == 2)
            n++;
    }
    if (f)
        fclose(f);
    for (int i = n - 1; i >= 0; i--) {                           /* the gap before each mapping, from the highest down */
        uintptr_t gap_end = spans[i][0], gap_start = i > 0 ? spans[i - 1][1] : 0x10000;
        if (gap_end <= below_top && gap_end >= gap_start + size)
            return gap_end - size;
    }
    return 0;
}

/* A page without rights between two mapped parts of a file, as the linker on the phone leaves one between the parts of
   a library: three pages of the file mapped by hand, the middle one without rights (the loader here maps those pages
   readable instead). Where: right below `below` when those three pages are free — under a library just loaded that is
   not so here: what the linker keeps about a library it loads is often put right under it; then the highest free
   stretch below. Nothing lying there is ever written over: the mappings are made only where nothing is
   (MAP_FIXED_NOREPLACE), and all three are undone when one fails. 3 when made, else 0. */
static int padding_of(const char *path, char *below, int nameless) {
    int fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    long ps = g_ps;
    size_t size = (size_t)(3 * ps);
    uintptr_t at = stretch_is_free((uintptr_t)below - size, (uintptr_t)below) ? (uintptr_t)below - size : free_stretch_below(size, (uintptr_t)below);
    if (!at || at & ((uintptr_t)ps - 1)) {
        close(fd);
        return 0;
    }
    void *a = mmap((void *)at, (size_t)ps, PROT_READ, MAP_PRIVATE | MAP_FIXED_NOREPLACE, fd, 0);
    void *b = a == MAP_FAILED ? a : mmap((void *)(at + ps), (size_t)ps, PROT_NONE, (nameless ? MAP_ANONYMOUS : 0) | MAP_PRIVATE | MAP_FIXED_NOREPLACE, nameless ? -1 : fd, 0);
    void *c = b == MAP_FAILED ? b : mmap((void *)(at + 2 * ps), (size_t)ps, PROT_READ, MAP_PRIVATE | MAP_FIXED_NOREPLACE, fd, 0);
    close(fd);
    if (a != (void *)at || b != (void *)(at + ps) || c != (void *)(at + 2 * ps)) {   /* nothing is half made */
        if (a == (void *)at)
            munmap(a, (size_t)ps);
        if (b == (void *)(at + ps))
            munmap(b, (size_t)ps);
        if (c == (void *)(at + 2 * ps))
            munmap(c, (size_t)ps);
        return 0;
    }
    return 3;
}
static void take_habit_pages(void) {
    g_ps = sysconf(_SC_PAGESIZE);
    void *look = dlopen("libzstd-jni-1.5.7-6.real.so", RTLD_NOW | RTLD_LOCAL);   /* where the kernel puts the engine */
    uintptr_t w[2] = {0, 0};
    if (!look || !engine_where(w)) {
        if (look)
            dlclose(look);
        return;
    }
    dlclose(look);
    g_look_base = w[0];
    g_look_end = w[1];
    g_epad = padding_of(g_engine_path, (char *)w[0], 1);        /* at once: nothing else has had the place below the engine yet; as on the phone: without a name */
    uintptr_t above = (w[0] + w[1] + 0x100000 + (uintptr_t)g_ps - 1) & ~((uintptr_t)g_ps - 1);
    take((void *)above, (size_t)g_ps * 4);                       /* taken already by what lies there, or now */
    take((void *)(w[0] - 0x100000 - 0x10000), 0x10000);          /* a megabyte and a quarter below the engine: nothing free between */
}

/* Every free place within reach of an address is taken (pages without rights), and let go again: the memory is then
   "taken all round" it, as far as the shim can see */
static int fill_around(uintptr_t center, uintptr_t reach) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f)
        return -1;
    char line[1024];
    uintptr_t from = center > reach ? center - reach : 0x10000, to = center + reach, cursor = from;
    while (fgets(line, sizeof line, f)) {
        uintptr_t start, end;
        if (sscanf(line, "%lx-%lx", &start, &end) != 2)
            break;
        if (end <= from)
            continue;
        if (start >= to)
            break;
        if (start > cursor)
            fill_gap(cursor, start);
        if (end > cursor)
            cursor = end;
    }
    fclose(f);
    if (cursor < to)
        fill_gap(cursor, to);
    return g_filled_n;
}
static void unfill(void) {
    for (int i = 0; i < g_filled_n; i++)
        munmap((void *)g_filled[i].start, g_filled[i].end - g_filled[i].start);
    g_filled_n = 0;
}

/* The same shim, as a build that brings its licence and its settings (run.sh compiles it with a bundle): on a phone
   where the app has just been installed there is nothing in the trace folder and nothing in Delta's folder. */
static const char *const BUNDLED_DOT = "BUNDLED-LICENCE\nBUNDLED-LICENCE\nBUNDLED-LICENCE\nBUNDLED-LICENCE\nBUNDLED-LICENCE\nBUNDLED-LICENCE\nBUNDLED-LICENCE\nBUNDLED-LICENCE\n";
static const char *const BUNDLED_KEY = "the-key-the-build-brings\n";

static int file_starts(const char *path, const char *text) {    /* does the file hold this text at its start? */
    FILE *f = fopen(path, "rb");
    if (!f)
        return 0;
    size_t n = strlen(text);
    char buf[600];
    size_t got = fread(buf, 1, n < sizeof buf ? n : sizeof buf, f);
    fclose(f);
    return got == n && memcmp(buf, text, n) == 0;
}

/* ---- the stand-in (the stand-in for the key service: standin.c) */
static long read_file(const char *dir, const char *name, unsigned char *buf, long cap) {   /* a file of the work directory: its bytes, or -1 */
    char path[4096];
    snprintf(path, sizeof path, "%s%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (!f)
        return -1;
    long n = (long)fread(buf, 1, (size_t)cap, f);
    fclose(f);
    return n;
}

/* An echo server of the test on the loopback: it sends back what it is given, until the other side ends its say */
static int g_echo_fd = -1;

static void *echo_serve(void *arg) {
    int fd = *(int *)arg;
    free(arg);
    for (;;) {
        unsigned char b[4096];
        ssize_t k = recv(fd, b, sizeof b, 0);
        if (k <= 0)
            break;
        ssize_t w = send(fd, b, (size_t)k, 0);
        (void)w;
    }
    close(fd);
    return NULL;
}

static void *echo_accept(void *arg) {
    (void)arg;
    for (;;) {
        int fd = accept(g_echo_fd, NULL, NULL), *c;
        pthread_t t;
        if (fd < 0)
            break;
        c = malloc(sizeof *c);
        if (c)
            *c = fd;
        if (!c || pthread_create(&t, NULL, echo_serve, c) != 0) {
            free(c);
            close(fd);
        } else
            pthread_detach(t);
    }
    return NULL;
}

static int echo_start(void) {                                   /* listens on the loopback: its port, or 0 */
    struct sockaddr_in a;
    socklen_t al = sizeof a;
    pthread_t t;
    g_echo_fd = socket(AF_INET, SOCK_STREAM, 0);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(0x7F000001);
    if (g_echo_fd < 0 || bind(g_echo_fd, (struct sockaddr *)&a, sizeof a) != 0 || listen(g_echo_fd, 8) != 0 ||
        getsockname(g_echo_fd, (struct sockaddr *)&a, &al) != 0 || pthread_create(&t, NULL, echo_accept, NULL) != 0)
        return 0;
    pthread_detach(t);
    return ntohs(a.sin_port);
}

/* Python's TLS as the engine's, against the stand-in, trusting the root named alone (standin_probe.py): 0 when it was
   answered; 1 when it could not be run (no interpreter told of, none there). With `ask` (a path and what the body is
   to be), the request is made and its body compared; else only the handshake is asked for. */
static int probe(const char *port, const char *pem, const char *path, const char *expected) {
    const char *src = getenv("DELTA_TEST_SRC");
    char script[4096];
    pid_t pid;
    int status = 0;
    if (!src)
        return 1;
    snprintf(script, sizeof script, "%s/standin_probe.py", src);
    pid = fork();
    if (pid < 0)
        return 1;
    if (pid == 0) {
        if (path)
            execlp("python3", "python3", script, port, pem, path, expected, (char *)NULL);
        else
            execlp("python3", "python3", script, port, pem, (char *)NULL);
        _exit(127);
    }
    if (waitpid(pid, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) == 127)
        return 1;
    return WEXITSTATUS(status) == 0 ? 0 : -1;
}

static int bundled(const char *dir) {
    char p[4096], a[4096], b[4096], ca[4096], cb[4096], line[1024];
    snprintf(a, sizeof a, "%s/licence/.license", dir);
    snprintf(b, sizeof b, "%s/licence/license", dir);
    snprintf(ca, sizeof ca, "%s/trace/licence/.license", dir);
    snprintf(cb, sizeof cb, "%s/trace/licence/license", dir);
    long long moment = 0;
    {
        snprintf(p, sizeof p, "%s/bundle/licence/seen-at", dir);
        FILE *f = fopen(p, "r");                                  /* the bundle's moment: the shim was given it compiled in */
        if (f && fgets(line, sizeof line, f))
            moment = atoll(line);
        if (f)
            fclose(f);
    }
    remove(ca);
    remove(cb);
    snprintf(p, sizeof p, "%s/trace/licence/seen-at", dir);
    remove(p);                                                    /* a phone where the app has just been installed: no copy, no moment */
    remove(a);
    remove(b);
    check(access(a, R_OK) != 0 && access(b, R_OK) != 0 && access(ca, R_OK) != 0, "a phone where the app has just been installed: no licence in Delta's folder, and no copy");
    snprintf(p, sizeof p, "%s/libzstd-jni-1.5.7-6.so", dir);
    void *shim = dlopen(p, RTLD_NOW | RTLD_LOCAL);
    if (!shim) {
        printf("FAIL the shim does not load: %s\n", dlerror());
        return 1;
    }
    jint (*onload)(JavaVM *, void *) = (jint (*)(JavaVM *, void *))dlsym(shim, "JNI_OnLoad");
    check(onload && onload(&g_vm, (void *)0x5678) == 0x00010006, "the shim's JNI_OnLoad returns what the engine's did");
    void *real = dlopen("libzstd-jni-1.5.7-6.real.so", RTLD_NOW | RTLD_NOLOAD);
    void *own = real ? dlsym(real, "fake_native_start") : NULL;
    check(g_natives_n == 2 && g_natives[0].fnPtr != own, "a build that brings a fixed id gives the engine the shim's tables from the first start (no file is needed for it)");
    check(access(a, R_OK) == 0 && access(b, R_OK) == 0 && file_starts(a, BUNDLED_DOT) && file_starts(b, BUNDLED_KEY), "before the engine starts, the licence the build brings is in Delta's folder by itself");
    check(access(ca, R_OK) == 0 && access(cb, R_OK) == 0, "and its copy is kept in the trace folder by itself");
    {
        long long seen = 0;
        snprintf(p, sizeof p, "%s/trace/licence/seen-at", dir);
        FILE *f = fopen(p, "r");
        if (f && fgets(line, sizeof line, f))
            seen = atoll(line);
        if (f)
            fclose(f);
        check(seen == moment && moment > 0, "with the moment the licence was first seen, as the build brings it (the hold is counted from it)");
    }
    {
        g_java_ms = (jlong)time(NULL) * 1000 + 7;
        JNIEnv *env = (JNIEnv *)&g_env;
        jlong (*native)(JNIEnv *, jclass, jint, jstring) = (jlong (*)(JNIEnv *, jclass, jint, jstring))g_natives[0].fnPtr;
        jlong r = native ? native(env, (jclass) "com/roblox/gloop/Loader", 5, NULL) : -1;
        check(r == g_java_ms + 16 + 5 + 'F' + 34 + 1080 + 1920 + 320, "the engine is given the fixed id the build brings, and the fixed Android level and screen (the density too, and the property empty)");
    }
    int (*fake_unlink)(const char *) = real ? (int (*)(const char *))dlsym(real, "fake_unlink") : NULL;
    int (*fake_stat_lic)(const char *) = real ? (int (*)(const char *))dlsym(real, "fake_stat_lic") : NULL;
    {                                                           /* the valve must not switch the tables off when a fixed id is given */
        char vpath[4096];
        snprintf(vpath, sizeof vpath, "%s/trace/jni-watch-failed", dir);
        put_text(vpath, "it was switched on in a run that did not stand a minute\n");   /* as after a start that was closed at once */
        g_natives_n = 0;
        onload(&g_vm, (void *)0x5678);
        check(g_natives_n == 2 && g_natives[0].fnPtr != own && access(vpath, R_OK) != 0, "a start that follows one closed within a minute still gives the engine the shim's tables (a fixed id is given: no valve), and takes the valve's file away");
    }
    check(fake_unlink && fake_stat_lic, "the fake engine can look for its licence, and take a file away");
    check(fake_unlink && fake_unlink(a) == 0 && access(a, R_OK) == 0, "the licence the build brings is kept: the engine's request to take it away is not carried out");
    remove(a);
    remove(b);
    check(fake_stat_lic && fake_stat_lic(a) == 0 && access(a, R_OK) == 0 && access(b, R_OK) == 0, "when the engine looks for its licence and it is not there, it is put back first (both files)");
    {
        FILE *f = fopen(a, "w");                                   /* a licence that is not the copy's, of a licence's size */
        if (f) {
            for (int i = 0; i < 8; i++)
                fputs("ANOTHER-LICENCE\n", f);
            fclose(f);
        }
    }
    check(fake_stat_lic && fake_stat_lic(a) == 0 && !file_starts(a, BUNDLED_DOT), "a licence that is not the copy's is not replaced while the engine runs (it becomes the copy's, or is replaced, at the next start)");
    onload(&g_vm, (void *)0x5678);
    check(file_starts(a, BUNDLED_DOT), "at the next start it is replaced by the copy's");
    {
        snprintf(p, sizeof p, "%s/test-log.txt", dir);
        FILE *f = fopen(p, "r");
        int brings = 0, said_id = 0, said_facts = 0, said_hold = 0, said_tick = 0, said_back = 0;
        while (f && fgets(line, sizeof line, f)) {
            brings |= strstr(line, "the licence: the build brings one") != NULL;
            said_id |= strstr(line, "a fixed one, which the build brings") != NULL;
            said_facts |= strstr(line, "brought by the build") != NULL;
            said_hold |= strstr(line, "(1 h after it)") != NULL;
            said_tick |= strstr(line, "moved by 0.25 hour(s) for the scripts (brought by the build") != NULL;
            said_back |= strstr(line, "the engine looked for it and it was not there") != NULL;
        }
        if (f)
            fclose(f);
        check(brings && said_id && said_facts, "the log says what the build brings (the licence, the fixed id, the fixed facts), and nothing of the key");
        check(said_hold && said_tick, "the hold and the tick's shift are the build's when no file names them");
        {
            int first_hold = -1, brings_at = -1, n = 0;             /* the hold is counted from the first moment: before the copy is made, before any file can be read */
            snprintf(p, sizeof p, "%s/test-log.txt", dir);
            f = fopen(p, "r");
            while (f && fgets(line, sizeof line, f)) {
                if (first_hold < 0 && strstr(line, "the hold: the licence was first seen at"))
                    first_hold = n;
                if (brings_at < 0 && strstr(line, "the licence: the build brings one"))
                    brings_at = n;
                n++;
            }
            if (f)
                fclose(f);
            check(first_hold >= 0 && brings_at >= 0 && first_hold < brings_at, "on a phone where the app has just been installed, the hold is engaged before the licence's copy is made: the engine's clock never runs ahead of it, not even in the first start");
        }
        check(said_back, "the log says that the licence was put back when the engine looked for it");
    }
    /* ---- the stand-in on a phone where the build is installed fresh: a request of a kind the build brings an answer for
         is answered with it, and no real service is asked */
    {
        char *(*bundle_text)(void) = (char *(*)(void))dlsym(real, "fake_bundle_text");
        char *bundle = bundle_text ? bundle_text() : NULL;
        const char *bb = bundle ? strstr(bundle, "-----BEGIN CERTIFICATE-----") : NULL;
        const char *be = bb ? strstr(bb, "-----END CERTIFICATE-----") : NULL;
        long pn = bb && be ? (long)(be + 25 - bb) : 0;
        static char pem[2048], pempath[4096], lpath[4096], port_text[16] = "";
        int port = 0, brings = 0, asked = 0, pr, wrote = 0;
        snprintf(lpath, sizeof lpath, "%s/test-log.txt", dir);
        FILE *lf = fopen(lpath, "r");
        while (lf && fgets(line, sizeof line, lf)) {
            const char *at = strstr(line, "stand-in: listening on the loopback, port ");
            brings |= strstr(line, "the build brings 1 recording(s)") != NULL;
            asked |= strstr(line, "exchange ") != NULL && strstr(line, "passed on to the real service") != NULL;
            if (at)
                sscanf(at + strlen("stand-in: listening on the loopback, port "), "%d", &port);
        }
        if (lf)
            fclose(lf);
        check(brings && port > 0, "the log says the build brings a recording, and the stand-in listens");
        if (pn > 300 && pn < (long)sizeof pem - 1) {
            memcpy(pem, bb, (size_t)pn);
            pem[pn] = 0;
            snprintf(pempath, sizeof pempath, "%s/engine-root.pem", dir);
            wrote = put_text(pempath, pem);
        }
        snprintf(port_text, sizeof port_text, "%d", port);
        pr = port > 0 && wrote ? probe(port_text, pempath, "/public/connectivity", "{\"bundled\":true}") : 1;
        check(pr != -1, pr == 0 ? "on a phone where the build is installed fresh, a request of a kind the build brings an answer for is answered with that answer"
                                : pr == 1 ? "Python's TLS is not there, or the stand-in's port or the root was not had: that was not run" : "the request of a kind the build brings an answer for was not answered with it (Python's TLS says so)");
        {
            snprintf(lpath, sizeof lpath, "%s/test-log.txt", dir);
            FILE *lf = fopen(lpath, "r");
            int passed = 0, replayed = 0;
            while (lf && fgets(line, sizeof line, lf)) {
                passed |= strstr(line, "exchange ") != NULL && strstr(line, "passed on to the real service") != NULL;
                replayed |= strstr(line, "exchange 1: answered from the recording") != NULL;
            }
            if (lf)
                fclose(lf);
            check(!passed && (replayed || pr == 1), "and the real service was not asked for it (answered from the recording the build brings)");
        }
        (void)asked;
    }
    return 2;
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);                             /* a line is out when it is printed: the last says where a crash is */
    java_make();
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = crash;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGILL, &sa, NULL);
    const char *dir = argv[1];
    char p[4096];
    if (argc > 2 && strcmp(argv[2], "bundled") == 0) {            /* the build that brings its licence: these checks, then out through the engine's exit */
        (void)bundled(dir);
        printf("%s in %s (a build that brings its licence)\n", failures ? "SOMETHING FAILED" : "ALL GOOD", dir);
        if (failures)
            return 1;
        void *eng = dlopen("libzstd-jni-1.5.7-6.real.so", RTLD_NOW | RTLD_NOLOAD);
        void (*fake_exit)(int) = eng ? dlsym(eng, "fake_exit") : NULL;
        if (fake_exit)
            fake_exit(7);
        return 2;
    }
    snprintf(p, sizeof p, "%s/libzstd-jni-1.5.7-6.so", dir);
    void *shim = dlopen(p, RTLD_NOW | RTLD_LOCAL);
    if (!shim) {
        printf("FAIL the shim does not load: %s\n", dlerror());
        return 1;
    }
    take_habit_pages();                                           /* before the engine comes */
    jint (*onload)(JavaVM *, void *) = (jint (*)(JavaVM *, void *))dlsym(shim, "JNI_OnLoad");
    check(onload && onload(&g_vm, (void *)0x5678) == 0x00010006, "the shim's JNI_OnLoad returns what the engine's did (the engine's got the arguments through)");
    check(g_natives_n == 2 && g_natives[0].fnPtr != NULL, "the engine registered its 2 natives with Java, through the JavaVM it was given");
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
    {
        uintptr_t w[2] = {0, 0};
        check(engine_where(w) && w[0] == g_look_base, "the engine lies where the look put it, with the page the first build asked for below it taken, and nothing free between");
    }
    void *own_quote = dlsym(real, "fake_native_quote");
    check(g_others_n == 1 && g_others[0].fnPtr == own_quote, "the natives of a class that is not named in jni-classes are registered as they are (the other class's, one native)");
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
    put_text(p, LICENCE_TEXT);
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
        /* what the linker leaves between the parts of a library on the phone: a page without rights between two mapped
           parts of one file (the loader here maps those pages readable instead, so it is made by hand, below the library) */
        int padding = padding_of(p, (char *)di.dli_fbase, 0);     /* p still names libcensus.so: this one with the file's name */
        int filled = fill_around((uintptr_t)cen_tick, (uintptr_t)127 << 20);   /* the memory is taken all round the tick */
        sleep(4);                                                  /* looked for every two seconds */
        unfill();
        int borrowed = 0, no_page = 0;
        snprintf(p, sizeof p, "%s/test-log.txt", dir);
        f = fopen(p, "r");
        while (f && fgets(line, sizeof line, f)) {
            borrowed |= strstr(line, "borrowed from the alignment padding of a library") != NULL;
            no_page |= strstr(line, "no page of ") != NULL;
        }
        if (f)
            fclose(f);
        snprintf(text, sizeof text, "with every free place within reach of the tick taken (%d taken), a page is borrowed from what the linker reserved between the parts of the game's library, and the tick is replaced all the same", filled);
        check(filled > 0 && padding == 3 && borrowed && !no_page, text);
        double out = 0;
        time_t ht = (time_t)held_at;
        struct tm htm;
        localtime_r(&ht, &htm);
        int n = cen_tick(&out);
        check(n == 1 && out >= (double)held_at + htm.tm_gmtoff - 2 && out < (double)held_at + htm.tm_gmtoff + 31,
              "the game's tick (a starting value and a stopwatch, as the game's own), replaced, answers with the engine's clock once that is held, and the part of the time since that is less than half a minute");
        {
            char spath[4096];
            snprintf(spath, sizeof spath, "%s/trace/tick-shift", dir);
            put_text(spath, "-2\n");                           /* two hours back */
            sleep(2);                                          /* the files are read again every second */
            double moved = 0;
            cen_tick(&moved);
            check(moved >= out - 7200.0 - 31 && moved <= out - 7200.0 + 31, "with -2 in tick-shift, the tick the scripts get is two hours earlier (a count taken from it is two hours longer)");
            put_text(spath, "0.5\n");
            sleep(2);
            cen_tick(&moved);
            check(moved >= out + 1800.0 - 31 && moved <= out + 1800.0 + 31, "and with 0.5, half an hour later");
            remove(spath);
            sleep(2);
        }
    } else
        check(0, "the fake game's tick is not in the other library");
    /* ---- what the engine asks of Java: with the file "jni-watch" (a number: from which start of the build on), the engine
       is given the shim's tables; a run that did not stand a minute with them is not followed by another that has them */
    {
        char npath[4096], fpath[4096], spath[4096];
        snprintf(npath, sizeof npath, "%s/trace/jni-watch", dir);
        snprintf(fpath, sizeof fpath, "%s/trace/jni-watch-failed", dir);
        snprintf(spath, sizeof spath, "%s/trace/jni-starts", dir);
        put_text(npath, "2\n");                                 /* from the second start of the build on */
        void *own = dlsym(real, "fake_native_start");
        g_natives_n = 0;
        onload(&g_vm, (void *)0x5678);                           /* the first start: not watched */
        check(g_natives_n == 2 && g_natives[0].fnPtr == own && file_is(spath, "1\n"),
              "the starts of the build are counted (jni-starts), and with 2 in jni-watch the first is not watched: Java gets the engine's own natives");
        g_natives_n = 0;
        check(onload && onload(&g_vm, (void *)0x5678) == 0x00010006 && g_natives_n == 2 && g_natives[0].fnPtr != own,
              "from the second start on the engine's JNI_OnLoad goes through the shim's tables, and its natives are registered behind the shim's relays");
        check(file_is(spath, "2\n") && file_is(fpath, "it was switched on in a run that did not stand a minute\n"),
              "while the run has not stood a minute with the watching on, the valve's file is there (the thread that reads the files takes it away after a minute)");
        g_java_ms = (jlong)time(NULL) * 1000 + 7;
        JNIEnv *env = (JNIEnv *)&g_env;                         /* Java's own table, as Java hands it to a native */
        jlong (*native)(JNIEnv *, jclass, jint, jstring) = (jlong (*)(JNIEnv *, jclass, jint, jstring))g_natives[0].fnPtr;
        jlong r = native ? native(env, (jclass) "com/roblox/gloop/Loader", 5, NULL) : -1;
        check(r == g_java_ms + (jlong)strlen(g_android_id) + 5 + g_android_id[0] + PHONE_FACTS, "a native called by Java with Java's own table asks Java through the shim's, and gets Java's answers (the time, a string of 16 characters, the Android level, the screen, a property)");
        {
            char dpath[4096];
            snprintf(dpath, sizeof dpath, "%s/trace/device-id", dir);
            snprintf(p, sizeof p, "%s/test-log.txt", dir);
            int before = 0;                                       /* the lines there are now */
            f = fopen(p, "r");
            while (f && fgets(line, sizeof line, f))
                before++;
            if (f)
                fclose(f);
            put_text(dpath, "FEDCBA9876543210\n");                /* sixteen hexadecimal characters, as Android's id */
            check(file_is(dpath, "FEDCBA9876543210\n"), "the file device-id is written for the test");
            sleep(2);                                              /* the files are read again every second */
            r = native ? native(env, (jclass) "com/roblox/gloop/Loader", 5, NULL) : -1;
            check(r == g_java_ms + 16 + 5 + 'F' + PHONE_FACTS, "with sixteen hexadecimal characters in device-id, the native is given that id in place of Java's answer (the same length: the first character tells)");
            char ppath[4096];
            snprintf(ppath, sizeof ppath, "%s/trace/device-profile", dir);
            put_text(ppath, "sdk 34\nwidth 1080\nheight 1920\nserial\n");   /* the Android level and the screen fixed; the density left the phone's; the property empty */
            sleep(2);                                              /* the files are read again every second */
            r = native ? native(env, (jclass) "com/roblox/gloop/Loader", 5, NULL) : -1;
            char what[400];
            snprintf(what, sizeof what, "with a device profile, the Android level and the screen's size are the fixed ones, the density not named stays the phone's, and the property is the empty fixed one (got %lld, expected %lld)", (long long)r, (long long)(g_java_ms + 16 + 5 + 'F' + 34 + 1080 + 1920 + 300));
            check(r == g_java_ms + 16 + 5 + 'F' + 34 + 1080 + 1920 + 300, what);
            remove(ppath);
            put_text(dpath, "not an id\n");
            sleep(2);
            r = native ? native(env, (jclass) "com/roblox/gloop/Loader", 5, NULL) : -1;
            check(r == g_java_ms + 16 + 5 + g_android_id[0] + PHONE_FACTS, "a file that is not sixteen hexadecimal characters is not used, and a profile that is gone: Java's answers again");
            remove(dpath);
            sleep(2);
            snprintf(p, sizeof p, "%s/test-log.txt", dir);
            f = fopen(p, "r");
            int fixed_said = 0, from_said = 0, facts_said = 0, lines = 0;
            while (f && fgets(line, sizeof line, f)) {
                if (lines++ < before)
                    continue;
                fixed_said |= strstr(line, "asked Java for the device id, and is given the fixed one") != NULL;
                from_said |= strstr(line, "jni: call android/provider/Settings$Secure.getString") != NULL && strstr(line, ", from ") != NULL;
                facts_said |= (strstr(line, "the engine reads Build$VERSION.SDK_INT: 33 (the phone's own)") != NULL) | 2;   /* the phone's own: 1 */
                facts_said |= (strstr(line, "the engine reads DisplayMetrics.widthPixels: 1080 (the fixed one)") != NULL) | 4;   /* a fixed one: 2 */
            }
            if (f)
                fclose(f);
            check(fixed_said, "the log says that the engine asked for the device id and was given the fixed one (and never what it is)");
            check(from_said, "the lines about Java's interface say from where each call was asked");
            check(facts_said == 7, "the log says what the engine read of the Android level and of the screen: the phone's own numbers, and the fixed ones where the profile says so");
        }
        jstring (*native2)(JNIEnv *, jclass) = (jstring (*)(JNIEnv *, jclass))g_natives[1].fnPtr;
        jstring url = native2 ? native2(env, (jclass) "com/roblox/gloop/Loader") : NULL;
        check(url && strncmp((const char *)url, "https://", 8) == 0, "a native that makes a string for Java still gets what it made");
        g_natives_n = 0;
        onload(&g_vm, (void *)0x5678);                           /* a third start while the valve's file is there */
        check(g_natives_n == 2 && g_natives[0].fnPtr == own, "while the valve's file is there (the run before died with the watching on), a start leaves the watching off");
        remove(fpath);
        remove(npath);
        remove(spath);
    }
    /* ---- the engine's helpers for the licence say who asks them (the file helper-hooks names them) */
    {
        long (*fake_helper)(long, long) = real ? (long (*)(long, long))dlsym(real, "fake_helper") : NULL;
        long (*fake_helper_call)(long, long) = real ? (long (*)(long, long))dlsym(real, "fake_helper_call") : NULL;
        Dl_info di;
        uint32_t call_first = 0;
        if (fake_helper_call)
            memcpy(&call_first, (const void *)fake_helper_call, sizeof call_first);
        check(fake_helper_call && (call_first & 0xFC000000u) == 0x94000000u, "the second helper of the test begins with a call, as the engine's function that checks the licence does");
        if (fake_helper && fake_helper_call && dladdr((void *)fake_helper, &di)) {
            char text[160];
            snprintf(text, sizeof text, "%lx the_helper\n%lx the_helper_that_begins_with_a_call\n", (unsigned long)((char *)fake_helper - (const char *)di.dli_fbase),
                     (unsigned long)((char *)fake_helper_call - (const char *)di.dli_fbase));
            snprintf(p, sizeof p, "%s/trace/helper-hooks", dir);
            put_text(p, text);
            /* the phone's first start, so far as the first build could see: no free page in reach of the engine when its
               start asks for one. The stubs are then on a page borrowed from what the linker reserves between a library's parts */
            int epad = g_epad;
            int efilled = fill_around(g_look_base + g_look_end / 2, (uintptr_t)127 << 20);
            check(onload && onload(&g_vm, (void *)0x5678) == 0x00010006, "a start after the file names the helper");
            unfill();
            int eborr = 0;
            snprintf(p, sizeof p, "%s/test-log.txt", dir);
            f = fopen(p, "r");
            while (f && fgets(line, sizeof line, f))
                eborr += strstr(line, "borrowed from the alignment padding of a library") != NULL;
            if (f)
                fclose(f);
            snprintf(text, sizeof text, "with every free place within reach of the engine taken at its start (%d taken), the stubs at its helpers are on a page borrowed from what the linker reserves between a library's parts", efilled);
            check(efilled > 0 && epad == 3 && eborr >= 1, text);
            char hpath[4096];
            snprintf(hpath, sizeof hpath, "%s/trace/helper-hooks-failed", dir);
            check(file_is(hpath, "it was switched on in a run that did not stand a minute\n"), "the stubs at the engine's helpers have the same valve: the file is there until the run has stood a minute");
            remove(hpath);
            long plain = 20 + 3 + 20;
            long through = fake_helper(20, 3);
            check(through == plain, "the helper, its first word exchanged for a jump to the shim's stub, gives the same answer (the stub does the word and goes on)");
            check(fake_helper_call(20, 3) == 24 && fake_helper_call(5, 5) == 11, "the helper that begins with a call gives the same answers through its stub (the call is made again from the stub, to the same place)");
        } else
            check(0, "the fake engine's helper is not found");
    }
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
    /* ---- the block holds by address: the engine asks a public resolver over a direct connection for a name it is refused, then connects by address */
    {
        int (*fake_connect_to)(const char *, int) = real ? (int (*)(const char *, int))dlsym(real, "fake_connect_to") : NULL;
        struct sockaddr_in la;
        socklen_t al = sizeof la;
        int ls = socket(AF_INET, SOCK_STREAM, 0);
        memset(&la, 0, sizeof la);
        la.sin_family = AF_INET;
        la.sin_addr.s_addr = htonl(0x7F000001);
        int listening = ls >= 0 && bind(ls, (struct sockaddr *)&la, sizeof la) == 0 && listen(ls, 4) == 0 && getsockname(ls, (struct sockaddr *)&la, &al) == 0;
        int lp = listening ? ntohs(la.sin_port) : 0;
        check(fake_connect_to && listening && fake_connect_to("127.0.0.1", lp) == 0, "by default the way to the refused name's address is left open (the engine needs to reach its key service: with the way closed it refuses its licence)");
        char apath[4096];
        snprintf(apath, sizeof apath, "%s/trace/block-addresses", dir);
        put_text(apath, "1\n");                                /* the block by address, when it is asked for */
        sleep(3);                                              /* the shim looks the refused name up itself within a second or two */
        check(fake_connect_to && listening && fake_connect_to("127.0.0.1", lp) == -ECONNREFUSED, "a name the engine was refused: connections to its address are refused too (the engine would ask a public resolver for the name and connect by address)");
        check(fake_connect_to && fake_connect_to("8.8.8.8", 443) == -ECONNREFUSED, "while a name is blocked, the engine's connection to a public DNS resolver is refused (it asks it over a direct connection)");
        char lpath[4096];
        snprintf(lpath, sizeof lpath, "%s/test-log.txt", dir);
        f = fopen(lpath, "r");
        int said_addr = 0, said_resolver = 0;
        while (f && fgets(line, sizeof line, f)) {
            said_addr |= strstr(line, "refused: an address of a name the engine was refused") != NULL;
            said_resolver |= strstr(line, "refused: a public DNS resolver, which the engine asks over a direct connection") != NULL;
        }
        if (f)
            fclose(f);
        check(said_addr && said_resolver, "the log says that both were refused, and why");
        remove(apath);
        snprintf(p, sizeof p, "%s/trace/block-licensed", dir);   /* p again names the file of the block, as it did before this part */
        remove(p);
        sleep(3);
        check(fake_connect_to && fake_connect_to("127.0.0.1", lp) == 0, "with the block gone, the connection to that address is made again");
        if (listening)
            close(ls);
    }
    sleep(2);
    check(fake_resolve("localhost") == 0, "with the files gone, the host is resolved again");
    /* ---- the stand-in: its root in the engine's bundle of roots; the engine's connection to the key service's address
         answered by it; a connection that is no TLS for the key service passed on to where it was going */
    {
        char *(*bundle_text)(void) = (char *(*)(void))dlsym(real, "fake_bundle_text");
        long (*bundle_room)(void) = (long (*)(void))dlsym(real, "fake_bundle_room");
        long (*hello_to)(const char *, int, const char *, unsigned char *, long) = (long (*)(const char *, int, const char *, unsigned char *, long))dlsym(real, "fake_hello_to");
        long (*say_to)(const char *, int, const unsigned char *, long, unsigned char *, long) =
            (long (*)(const char *, int, const unsigned char *, long, unsigned char *, long))dlsym(real, "fake_say_to");
        char *bundle = bundle_text ? bundle_text() : NULL;
        long room = bundle_room ? bundle_room() : 0;
        static unsigned char root[8192], back[65536];
        unsigned char caprefix[16];
        char path[4096], lpath[4096], pem[2048], port_text[16] = "";
        long rootn = read_file(dir, "/stand-in-root.pem", root, sizeof root - 2), can, n;
        int port = 0;
        if (rootn >= 0)
            root[rootn] = 0;
        can = read_file(dir, "/ca.prefix", caprefix, sizeof caprefix);
        check(bundle_text && bundle_room && hello_to && say_to && bundle && room > 6000, "the fake engine holds a bundle of roots, and connects through the library as its own would");
        check(rootn > 300 && bundle && strstr(bundle, (const char *)root) != NULL, "the stand-in's root is in the engine's bundle of roots (as the certificates of the test hold it)");
        check(bundle && (long)strlen(bundle) + 1 == room, "and the bundle is as long as it was: nothing moved");
        check(bundle && strstr(bundle, "# Label: \"Hellenic Fake Root One\"") != NULL && strstr(bundle, "-----END CERTIFICATE-----\n\nGlobalSign Fake Root Two\n") != NULL,
              "it took the place of the root of the kind the shim prefers; the one of the kind it never takes is whole");
        {
            int begins = 0, comments = 0;
            const char *t = bundle, *r, *q;
            while (t && (t = strstr(t, "-----BEGIN CERTIFICATE-----")) != NULL) {
                begins++;
                t += 27;
            }
            r = bundle ? strstr(bundle, (const char *)root) : NULL;   /* between the bundle's head and the stand-in's root: lines of # alone */
            q = bundle ? strstr(bundle, "## of the test\n") : NULL;
            comments = r && q;
            if (comments)
                for (q += strlen("## of the test\n"); q < r;) {
                    const char *e = strchr(q, '\n');
                    if (!e || *q != '#') {
                        comments = 0;
                        break;
                    }
                    q = e + 1;
                }
            check(begins == 4 && comments, "what is left of the root that was there is lines of # alone (four roots in the bundle, as before)");
        }
        n = hello_to ? hello_to("104.21.55.44", 443, "api.platoboost.me", back, (long)sizeof back) : -1;
        check(n > 5 && back[0] == 22 && back[1] == 3 && back[5] == 2 && can == 16 && memmem(back, (size_t)n, caprefix, 16) != NULL,
              "a connection of the engine to the key service's address (Cloudflare's, port 443), naming the key service, is answered by the stand-in: a server's hello comes back, with the stand-in's root in the chain");
        {
            int eport = echo_start();
            snprintf(path, sizeof path, "%s/trace/standin-addresses", dir);
            check(eport > 0 && put_text(path, "127.0.0.1\n"), "the file standin-addresses names the loopback, where an echo server of the test listens");
            sleep(2);
            n = eport > 0 && say_to ? say_to("127.0.0.1", eport, (const unsigned char *)"PING", 4, back, (long)sizeof back) : -1;
            check(n == 4 && memcmp(back, "PING", 4) == 0, "a connection of the engine to an address of the file, which is no TLS for the key service, is passed on byte for byte");
            snprintf(path, sizeof path, "%s/trace/standin-off", dir);
            check(put_text(path, "1\n"), "the file standin-off is written");
            sleep(2);
            n = eport > 0 && say_to ? say_to("127.0.0.1", eport, (const unsigned char *)"PONG", 4, back, (long)sizeof back) : -1;
            check(n == 4 && memcmp(back, "PONG", 4) == 0, "while it is there the engine's connection is not led: it goes where it said");
            remove(path);
            snprintf(path, sizeof path, "%s/trace/standin-ask", dir);
            put_text(path, "1\n");
            sleep(2);
            remove(path);
            snprintf(path, sizeof path, "%s/trace/standin-addresses", dir);
            remove(path);
            sleep(2);
        }
        snprintf(lpath, sizeof lpath, "%s/test-log.txt", dir);
        f = fopen(lpath, "r");
        int said_root = 0, said_bundle = 0, said_listen = 0, said_led = 0, said_answers = 0, said_passed = 0, said_roots = 0, said_off = 0, said_ask = 0, said_on = 0;
        while (f && fgets(line, sizeof line, f)) {
            const char *at = strstr(line, "stand-in: listening on the loopback, port ");
            said_root |= strstr(line, "the stand-in's root takes the place of \"Hellenic Fake Root One\"") != NULL;
            said_bundle |= strstr(line, "the engine's bundle of roots:") != NULL;
            said_roots |= strstr(line, "taken from its bundle") != NULL;
            said_led |= strstr(line, "is led to the stand-in") != NULL;
            said_answers |= strstr(line, "the stand-in answers") != NULL;
            said_passed |= strstr(line, "passed on untouched") != NULL;
            said_off |= strstr(line, "the stand-in: off,") != NULL;
            said_ask |= strstr(line, "the stand-in: on, asking") != NULL;
            said_on |= strstr(line, "the stand-in: on: a request") != NULL;
            if (at && sscanf(at + strlen("stand-in: listening on the loopback, port "), "%d", &port) == 1)
                said_listen = 1;
        }
        if (f)
            fclose(f);
        check(said_bundle && said_root && said_roots, "the log says where the engine's bundle of roots is, whose place the stand-in's root took, and with how many roots the real service is verified");
        check(said_listen && said_led && said_answers && said_passed, "the log says the stand-in listens, which connection of the engine's was led to it, which it answered, and which it passed on");
        check(said_off && said_ask && said_on, "the log says what the files standin-off and standin-ask do while they are there, and that the stand-in is on when they are gone");
        {
            /* the root as it lies in the engine's bundle: Python's TLS trusts it alone against the stand-in */
            const char *b = bundle ? strstr(bundle, "-----BEGIN CERTIFICATE-----") : NULL;
            const char *e = b ? strstr(b, "-----END CERTIFICATE-----") : NULL;
            long pn = b && e ? (long)(e + 25 - b) : 0;
            int wrote = 0, pr;
            if (pn > 300 && pn < (long)sizeof pem - 1) {
                memcpy(pem, b, (size_t)pn);
                pem[pn] = 0;
                snprintf(path, sizeof path, "%s/engine-root.pem", dir);
                wrote = put_text(path, pem);
            }
            snprintf(port_text, sizeof port_text, "%d", port);
            pr = said_listen && wrote ? probe(port_text, path, NULL, NULL) : 1;
            check(pr == 0 || pr == 1, pr == 0 ? "a client that trusts the root found in the engine's bundle alone trusts the stand-in (Python's TLS, as the engine's, is answered over it)"
                                              : "Python's TLS is not there to be the engine against the stand-in: that was not run");
            (void)lpath;
        }
    }
    /* ---- before the engine starts, the licence files are made the copy's again */
    char a[4096], b[4096], c[4096];
    snprintf(a, sizeof a, "%s/licence/.license", dir);
    snprintf(b, sizeof b, "%s/licence/license", dir);
    snprintf(c, sizeof c, "%s/trace/no-restore", dir);
    remove(a);
    remove(b);
    check(onload(&g_vm, (void *)0x5678) == 0x00010006 && file_is(a, LICENCE_TEXT) && file_is(b, "key of the test\n"),
          "licence files that are gone are put back before the engine starts");
    put_text(c, "no\n");
    remove(a);
    remove(b);
    onload(&g_vm, (void *)0x5678);
    check(access(a, R_OK) != 0 && access(b, R_OK) != 0, "not while the file \"no-restore\" exists");
    remove(c);
    onload(&g_vm, (void *)0x5678);
    check(file_is(a, LICENCE_TEXT) && file_is(b, "key of the test\n"), "and again once it is gone");
    remove(a);
    remove(b);
    snprintf(c, sizeof c, "%s/licence", dir);
    rmdir(c);                                                    /* a phone where the app has just been installed: Delta's folder is not there yet */
    check(access(c, R_OK) != 0, "the folder of the licence is gone for the next start");
    onload(&g_vm, (void *)0x5678);
    check(file_is(a, LICENCE_TEXT) && file_is(b, "key of the test\n"), "the folder is made, and the licence files are put back before the engine starts");
    put_text(a, "another build's licence\n");
    put_text(b, "another build's key\n");
    onload(&g_vm, (void *)0x5678);
    snprintf(p, sizeof p, "%s/trace/licence/not-ours/.license", dir);
    check(file_is(a, LICENCE_TEXT) && file_is(b, "key of the test\n") && file_is(p, "another build's licence\n"),
          "licence files that are not the copy's (another build's) are replaced by the copy's, and kept aside in licence/not-ours");
    /* ---- the licence is kept: the engine's request to take its files away is not carried out; and what is not a licence does not become the copy */
    {
        int (*fake_unlink)(const char *) = real ? (int (*)(const char *))dlsym(real, "fake_unlink") : NULL;
        char ca[4096], cb[4096];
        snprintf(ca, sizeof ca, "%s/trace/licence/.license", dir);   /* the copy */
        snprintf(cb, sizeof cb, "%s/trace/licence/license", dir);
        snprintf(p, sizeof p, "%s/scratch.tmp", dir);
        put_text(p, "scratch\n");
        check(fake_unlink && fake_unlink(p) == 0 && access(p, R_OK) != 0, "the engine can still take any other file away (a scratch file is gone)");
        check(fake_unlink && fake_unlink(a) == 0 && fake_unlink(b) == 0 && access(a, R_OK) == 0 && access(b, R_OK) == 0,
              "while a copy is kept, the engine's request to take the licence files away is answered as done, and the files are still there");
        put_text(a, "\n");                                       /* the engine empties the files, as a broken state would */
        put_text(b, "\n");
        sleep(4);                                              /* the keeper looks twice */
        check(file_is(ca, LICENCE_TEXT) && file_is(cb, KEY_TEXT), "while a copy is kept, files in Delta's folder that are no licence's shape do not replace the copy");
        onload(&g_vm, (void *)0x5678);
        check(file_is(a, LICENCE_TEXT) && file_is(b, KEY_TEXT), "and the next start makes the files the copy's again");
        for (int t = 0; t < 50 && (access(ca, R_OK) == 0 || access(cb, R_OK) == 0); t++) {   /* the copy away: on this storage a file can take a moment to go */
            remove(ca);
            remove(cb);
            usleep(100000);
        }
        put_text(a, "\n");
        put_text(b, "\n");
        sleep(6);                                              /* a file is looked at once it is three seconds old: the keeper has looked by now */
        check(access(ca, R_OK) != 0 && access(cb, R_OK) != 0, "with nothing kept, what is no licence's shape is not taken for one (no copy is made of it)");
        check(fake_unlink && fake_unlink(a) == 0 && access(a, R_OK) != 0, "with nothing kept, the engine's request to take a licence file away is carried out");
        /* the licence of the test again, for what follows */
        put_text(ca, LICENCE_TEXT);
        put_text(cb, KEY_TEXT);
        onload(&g_vm, (void *)0x5678);
        check(file_is(a, LICENCE_TEXT) && file_is(b, KEY_TEXT), "the licence of the test is back in place");
    }
    /* the lines of the JNI watching: each looked for in the log */
    static const char *const j_needles[] = {
        "jni: the class \"java/lang/System\"",
        "jni: the method java/lang/System.currentTimeMillis ()J (static)",
        "jni: call java/lang/System.currentTimeMillis ()J (static) (CallStaticLongMethod) -> a number of",
        "jni: call android/provider/Settings$Secure.getString (Landroid/content/ContentResolver;Ljava/lang/String;)Ljava/lang/String; (static) (CallStaticObjectMethod) -> a string of 16 character(s)",
        "jni: the engine reads a string from Java: a string of 16 character(s)",
        "jni: 2 native(s) of com/roblox/gloop/Loader registered; Java's call hands each the shim's table",
        "jni: the engine makes a string for Java: an address on the web, on the host platoboost.com (",
        "jni: the watching of Java's interface: left alone in this run",
        "helper: the_helper asked from ",
        "helper: 2 of the engine's 2 helper(s) for the licence say who asks them",
        "helper: the_helper_that_begins_with_a_c asked from ",
    };
    int j_seen[11] = {0};
    snprintf(p, sizeof p, "%s/test-log.txt", dir);
    f = fopen(p, "r");
    while (f && fgets(line, sizeof line, f))
        for (int k = 0; k < 11; k++)
            j_seen[k] += strstr(line, j_needles[k]) != NULL;
    if (f)
        fclose(f);
    check(j_seen[0] && j_seen[1], "the log names the class and the method the engine asked Java for");
    check(j_seen[2], "the log says the engine called java.lang.System.currentTimeMillis, and what came back (as a number)");
    check(j_seen[3] && j_seen[4], "the log says a string of 16 characters came from Settings.Secure.getString, and that the engine read it: its length, never what it says");
    check(j_seen[5], "the log says the natives were registered so that Java's call hands each the shim's table");
    check(j_seen[6], "a web address the engine makes for Java is written down by its host only (the rest could hold a key)");
    check(j_seen[7], "the log says when a start leaves the watching off because of the valve");
    check(j_seen[8] && j_seen[9], "the log says who asked the engine's helper, and that both helpers were given their stubs");
    check(j_seen[10], "the log says who asked the helper that begins with a call (the stub took its first word)");
    {
        snprintf(p, sizeof p, "%s/test-log.txt", dir);
        f = fopen(p, "r");
        int pages = 0, lacks = 0, relays_off = 0;
        while (f && fgets(line, sizeof line, f)) {
            pages += strstr(line, "map: a page of ") != NULL;
            lacks += strstr(line, "map: no page of ") != NULL;
            relays_off |= strstr(line, "cannot be made executable") != NULL;
        }
        if (f)
            fclose(f);
        check(pages >= 3 && !lacks, "with the two pages taken that the first build asked for first, pages for the relays, the helpers' stubs and the tick are still found: the log says where each lies (three lines or more), and never that there is none");
        check(!relays_off, "no page of relays or stubs failed to become executable (the natives of the class that is not relayed are registered without any relay page)");
    {
        snprintf(p, sizeof p, "%s/test-log.txt", dir);
        f = fopen(p, "r");
        int kept_said = 0, no_shape_said = 0;
        while (f && fgets(line, sizeof line, f)) {
            kept_said |= strstr(line, "answered as done, and not carried out (the licence is kept)") != NULL;
            no_shape_said |= strstr(line, "bytes): it is not taken as a licence") != NULL;   /* and what was no licence, with nothing kept, was not taken */
        }
        if (f)
            fclose(f);
        check(kept_said && no_shape_said, "the log says that the licence was kept against the engine's request, and that what lay in Delta's folder was no licence");
    }
    }
    printf("%s in %s\n", failures ? "SOMETHING FAILED" : "ALL GOOD", dir);
    if (failures)
        return 1;
    void (*fake_exit)(int) = (void (*)(int))dlsym(real, "fake_exit");
    fake_exit(7);                                              /* through the hook: the log must say so (run.sh looks) */
    return 0;
}
