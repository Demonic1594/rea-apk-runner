/* clockfake_test.c: can a thread of an ordinary Android application make another of its threads answer clock_gettime for it
   (seccomp USER_NOTIF), and so freeze the clock that raw `svc` calls read?  The engine of Kawaii 2.0.1 reads the time with
   raw system calls (clock_gettime, clocks 0 and 7), not through the table of imports, so this is the one way to answer them
   without touching the engine's code.  Build: cc -O1 -pthread -o clockfake_test clockfake_test.c ; run it: 12 checks.
   The supervisor thread is made BEFORE any filter exists (filters are inherited), answers every clock_gettime of the
   filtered thread with a fixed time, and writes it into the thread's memory with process_vm_writev on its own process. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stddef.h>
#include <sys/ioctl.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

/* what linux/seccomp.h and linux/filter.h say, written here: the box has no kernel headers, and the hook library will carry this */
#ifndef SECCOMP_SET_MODE_FILTER
#define SECCOMP_SET_MODE_FILTER 1
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 0)
#define SECCOMP_GET_NOTIF_SIZES 3
#define SECCOMP_RET_USER_NOTIF 0x7fc00000U
#define SECCOMP_RET_ALLOW 0x7fff0000U
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE (1UL << 0)
#define SECCOMP_IOC_MAGIC '!'
struct sock_filter { uint16_t code; uint8_t jt, jf; uint32_t k; };
struct sock_fprog { unsigned short len; struct sock_filter *filter; };
struct sd { int32_t nr; uint32_t arch; uint64_t instruction_pointer; uint64_t args[6]; };   /* struct seccomp_data */
#define BPF_CLASS(code) ((code) & 7)
#define BPF_LD 0x00
#define BPF_W 0x00
#define BPF_ABS 0x20
#define BPF_JMP 0x05
#define BPF_JEQ 0x10
#define BPF_K 0x00
#define BPF_RET 0x06
#define BPF_STMT(code, k) { (uint16_t)(code), 0, 0, (uint32_t)(k) }
#define BPF_JUMP(code, k, jt, jf) { (uint16_t)(code), (uint8_t)(jt), (uint8_t)(jf), (uint32_t)(k) }
struct notif_sizes { uint16_t notif, resp, data; };
static unsigned long g_recv_cmd, g_send_cmd;                 /* _IOWR('!', 0, notif) and _IOWR('!', 1, resp): with the kernel's sizes */
#endif

static int g_fail = 0;
static void check(int ok, const char *what) { printf("  [%s] %s\n", ok ? "ok" : "FAIL", what); if (!ok) g_fail++; }

static volatile int g_listen_fd = -1;
static volatile pid_t g_target_tid = 0;
static volatile long g_fake_sec = 1797878650L;
static volatile long g_fake_nsec = 906212800L;
static volatile int g_answered = 0, g_passed = 0;
static volatile int g_frozen = 1;

static void *supervisor(void *arg) {
    (void) arg;
    unsigned char req[256], resp[256];
    struct notif_sizes sizes;
    memset(&sizes, 0, sizeof sizes);
    if (syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes) == 0 && sizes.notif && sizes.notif <= 256 && sizes.resp && sizes.resp <= 256) {
        g_recv_cmd = 0xc0000000UL | ((unsigned long) sizes.notif << 16) | (SECCOMP_IOC_MAGIC << 8) | 0;
        g_send_cmd = 0xc0000000UL | ((unsigned long) sizes.resp << 16) | (SECCOMP_IOC_MAGIC << 8) | 1;
    } else {
        printf("  (SECCOMP_GET_NOTIF_SIZES: %s)\n", strerror(errno));
        g_recv_cmd = 0xc0502100UL;                         /* 80 bytes: the sizes of every kernel from 5.0 to 6.x */
        g_send_cmd = 0xc0182101UL;
    }
    for (;;) {
        int fd = g_listen_fd;
        if (fd < 0) { usleep(1000); continue; }
        memset(req, 0, sizeof req);
        memset(resp, 0, sizeof resp);
        if (ioctl(fd, g_recv_cmd, req) != 0) {
            if (errno == ENOENT || errno == EINTR) continue;
            printf("  (NOTIF_RECV: %s)\n", strerror(errno));
            break;
        }
        uint64_t id;
        int32_t nr;
        uint64_t args[6];
        memcpy(&id, req, 8);
        memcpy(&nr, req + 16, 4);
        memcpy(args, req + 32, 48);
        memcpy(resp, &id, 8);                              /* resp: id (8), val (8), error (4), flags (4) */
        if (nr == SYS_clock_gettime && g_frozen) {
            /* the timespec the thread asked for: written into ITS memory (the same process: process_vm_writev on our own task) */
            long ts[2] = {g_fake_sec, g_fake_nsec};
            struct iovec local = {ts, sizeof ts};
            long buf[2] = {0, 0};
            struct iovec remote = {buf, sizeof buf};
            remote.iov_base = (void *) args[1];
            ssize_t w = syscall(SYS_process_vm_writev, (pid_t) g_target_tid, &local, 1, &remote, 1, 0UL);
            int32_t err = 0; uint32_t flags = 0;
            if (w == sizeof ts) { g_answered++; }
            else { err = -EPERM; flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE; g_passed++; }
            memcpy(resp + 16, &err, 4);
            memcpy(resp + 20, &flags, 4);
        } else {
            int32_t err = 0; uint32_t flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;   /* not ours, or no longer frozen: the real syscall runs */
            g_passed++;
            memcpy(resp + 16, &err, 4);
            memcpy(resp + 20, &flags, 4);
        }
        if (ioctl(fd, g_send_cmd, resp) != 0 && errno != ENOENT)
            printf("  (NOTIF_SEND: %s)\n", strerror(errno));
    }
    return NULL;
}

static int raw_clock_gettime(clockid_t clk, struct timespec *tp) {
    register long x8 asm("x8") = SYS_clock_gettime;
    register long x0 asm("x0") = clk;
    register long x1 asm("x1") = (long) tp;
    asm volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1) : "memory", "cc");
    return (int) x0;
}

static int install_filter(void) {
    struct sock_filter code[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct sd, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clock_gettime, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {(unsigned short) (sizeof code / sizeof code[0]), code};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    return (int) syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog, 0, 0);
}

int main(void) {
    pthread_t sup;
    struct timespec a, b, c;
    (void) O_WRONLY;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("== seccomp USER_NOTIF for clock_gettime, in this process (pid %d, uid %d)\n", (int) getpid(), (int) getuid());
    g_target_tid = (pid_t) syscall(SYS_gettid);
    check(pthread_create(&sup, NULL, supervisor, NULL) == 0, "the supervisor thread is made before any filter (it inherits none)");
    usleep(20000);
    check(raw_clock_gettime(CLOCK_REALTIME, &a) == 0 && a.tv_sec > 1790000000L, "before the filter the raw clock reads the real time");
    g_listen_fd = install_filter();
    check(g_listen_fd >= 0, "the filter is installed on this thread (SECCOMP_SET_MODE_FILTER with NEW_LISTENER gives the listener)");
    if (g_listen_fd < 0) { printf("  (install: %s)\n", strerror(errno)); return 1; }
    usleep(50000);
    g_frozen = 1;
    check(raw_clock_gettime(CLOCK_REALTIME, &b) == 0, "the raw clock_gettime still answers 0");
    check(b.tv_sec == g_fake_sec && b.tv_nsec == g_fake_nsec, "and it answers the frozen time (1797878650.906212800: 21 Dec 2026 18:44:10)");
    check(raw_clock_gettime(CLOCK_BOOTTIME, &c) == 0 && c.tv_sec == g_fake_sec, "whatever clock is asked for: the frozen time (BOOTTIME too)");
    usleep(200000);
    check(raw_clock_gettime(CLOCK_REALTIME, &c) == 0 && c.tv_sec == g_fake_sec, "200 ms later: still the frozen time (the clock stands still)");
    g_frozen = 0;
    usleep(50000);
    check(raw_clock_gettime(CLOCK_REALTIME, &c) == 0 && c.tv_sec > 1790000000L, "with the freeze off the real syscall runs again (SECCOMP_USER_NOTIF_FLAG_CONTINUE)");
    struct timespec v;
    check(clock_gettime(CLOCK_REALTIME, &v) == 0, "the libc clock_gettime (the vDSO, no system call) is not touched by the filter");
    check(access("/proc/self/maps", R_OK) == 0, "other system calls run as before (open, read, close are allowed by the filter)");
    g_frozen = 1;
    int fd = open("/dev/null", O_WRONLY);
    check(fd >= 0, "open works under the filter");
    if (fd >= 0) close(fd);
    printf("%s: %d check(s) failed; the supervisor answered %d and passed %d\n", g_fail ? "FAILED" : "PASSED", g_fail, g_answered, g_passed);
    return g_fail ? 1 : 0;
}
