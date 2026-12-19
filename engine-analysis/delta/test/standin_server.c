/* The stand-in on a desktop, as the test drives it (test/standin_test.py): three things.
     standin_server serve BUNDLE.pem UPSTREAM_PORT RECORDINGS PORTFILE ROOTPEM [BROUGHT]
          listens, logs to its output, verifies the real service with the roots of BUNDLE.pem, asks it at the test's own
          server on the loopback (UPSTREAM_PORT), keeps its recordings in RECORDINGS (and reads BROUGHT first, as a
          build's), tells its port in PORTFILE and the root it presents in ROOTPEM; runs until it is ended
     standin_server leads ADDR:PORT ...      for each address: is a connection of the engine's to it led to the stand-in?
     standin_server relay ECHO_PORT          the shim's part of a connection that is not the key service's: the echo
          server's address is the shim's own list, a socket is led to the stand-in, which is to pass on what the socket
          sends to the echo server and back, byte for byte */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <ucontext.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "standin.h"

static void line(const char *text) {
    printf("%s\n", text);
    fflush(stdout);
}

/* If the stand-in dies under the test (arm64, built with frame pointers): where, as addresses for addr2line. The
   frames are walked by hand: a frame record holds the next one and the address to go back to */
static void crash(int sig, siginfo_t *info, void *context) {
    ucontext_t *u = context;
    uintptr_t pc = u->uc_mcontext.pc, fp = u->uc_mcontext.regs[29];
    fprintf(stderr, "CRASH signal %d at 0x%llx (0x%llx); frames:", sig, (unsigned long long)pc, (unsigned long long)(uintptr_t)info->si_addr);
    for (int i = 0; i < 48 && fp > 0x1000 && !(fp & 7); i++) {
        fprintf(stderr, " 0x%llx", (unsigned long long)pc);
        pc = ((uintptr_t *)fp)[1];
        fp = ((uintptr_t *)fp)[0];
    }
    fprintf(stderr, "\n");
    _exit(99);
}

static void *slurp(const char *path, size_t *len) {
    FILE *f = fopen(path, "rb");
    unsigned char *data;
    long n;
    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END) != 0 || (n = ftell(f)) < 0 || n > (64L << 20)) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    data = malloc((size_t)n + 1);
    if (!data) {
        fclose(f);
        return NULL;
    }
    *len = fread(data, 1, (size_t)n, f);
    fclose(f);
    data[*len] = 0;
    return data;
}

/* A client's hello as TLS sends it, with the server's name: enough for the stand-in to tell the server by */
static size_t hello(unsigned char *b, const char *name) {
    size_t nl = strlen(name), ed = 5 + nl, el = 4 + ed, body = 43 + el, rl = 4 + body, n = 0;   /* el: what follows its field; rl: the record, head and all */
    b[n++] = 22;
    b[n++] = 3;
    b[n++] = 1;
    b[n++] = (unsigned char)(rl >> 8);
    b[n++] = (unsigned char)rl;
    b[n++] = 1;
    b[n++] = (unsigned char)(body >> 16);                       /* the handshake message's length: its body's */
    b[n++] = (unsigned char)(body >> 8);
    b[n++] = (unsigned char)body;
    b[n++] = 3;
    b[n++] = 3;
    memset(b + n, 0x42, 32);
    n += 32;
    b[n++] = 0;                                                  /* no session id */
    b[n++] = 0;
    b[n++] = 2;
    b[n++] = 0xC0;
    b[n++] = 0x2B;                                               /* one cipher suite */
    b[n++] = 1;
    b[n++] = 0;                                                  /* no compression */
    b[n++] = (unsigned char)(el >> 8);
    b[n++] = (unsigned char)el;
    b[n++] = 0;
    b[n++] = 0;                                                  /* the server name */
    b[n++] = (unsigned char)(ed >> 8);
    b[n++] = (unsigned char)ed;
    b[n++] = (unsigned char)((3 + nl) >> 8);
    b[n++] = (unsigned char)(3 + nl);
    b[n++] = 0;
    b[n++] = (unsigned char)(nl >> 8);
    b[n++] = (unsigned char)nl;
    memcpy(b + n, name, nl);
    n += nl;
    return n;
}

static int send_all(int fd, const unsigned char *p, size_t n) {
    while (n) {
        ssize_t w = send(fd, p, n, 0);
        if (w < 0)
            return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static unsigned short g_echo_port;

/* The shim's own list of addresses whose connections are led too: here the echo server's alone */
static int extra(const struct sockaddr *addr, socklen_t len) {
    const struct sockaddr_in *a = (const struct sockaddr_in *)(const void *)addr;
    return addr->sa_family == AF_INET && len >= sizeof *a && a->sin_addr.s_addr == htonl(0x7F000001) && ntohs(a->sin_port) == g_echo_port;
}

static int leads_mode(int argc, char **argv) {
    if (!standin_start())
        return 2;
    for (int i = 2; i < argc; i++) {
        char text[64], *colon;
        struct sockaddr_storage a;
        socklen_t len;
        memset(&a, 0, sizeof a);
        snprintf(text, sizeof text, "%s", argv[i]);
        colon = strrchr(text, ':');
        if (!colon)
            return 2;
        *colon = 0;
        if (text[0] == '[') {                                    /* [v6]:port */
            struct sockaddr_in6 *s = (struct sockaddr_in6 *)&a;
            size_t n = strlen(text) - 2;
            s->sin6_family = AF_INET6;
            s->sin6_port = htons((unsigned short)atoi(colon + 1));
            memmove(text, text + 1, n);
            text[n] = 0;
            inet_pton(AF_INET6, text, &s->sin6_addr);
            len = sizeof *s;
        } else {
            struct sockaddr_in *s = (struct sockaddr_in *)&a;
            s->sin_family = AF_INET;
            s->sin_port = htons((unsigned short)atoi(colon + 1));
            inet_pton(AF_INET, text, &s->sin_addr);
            len = sizeof *s;
        }
        printf("%s %d\n", argv[i], standin_leads((struct sockaddr *)&a, len));
    }
    return 0;
}

static int relay_mode(const char *echo) {
    struct sockaddr_in orig;
    struct sockaddr_storage to;
    socklen_t tolen = sizeof to;
    unsigned char out[4096], back[4096];
    struct timeval tv;
    int fd, port, one = 1, got = 0, bad;
    size_t n, total;
    g_echo_port = (unsigned short)atoi(echo);
    standin_set_extra(extra);
    standin_set_logger(line);
    port = standin_start();
    if (!port)
        return 2;
    memset(&orig, 0, sizeof orig);
    orig.sin_family = AF_INET;
    orig.sin_port = htons(g_echo_port);
    orig.sin_addr.s_addr = htonl(0x7F000001);
    if (!standin_leads((struct sockaddr *)&orig, sizeof orig)) {
        printf("RELAY FAILED: the echo server's address is not led, although the shim names it\n");
        return 1;
    }
    {
        struct sockaddr_in other = orig;
        other.sin_port = htons(g_echo_port == 65535 ? 65534 : g_echo_port + 1);
        if (standin_leads((struct sockaddr *)&other, sizeof other)) {
            printf("RELAY FAILED: another address of the loopback is led\n");
            return 1;
        }
    }
    fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0 || !standin_lead(fd, (struct sockaddr *)&orig, sizeof orig, &to, &tolen)) {
        printf("RELAY FAILED: no lead\n");
        return 1;
    }
    if (connect(fd, (struct sockaddr *)&to, tolen) != 0) {
        standin_unled(fd);
        printf("RELAY FAILED: connect\n");
        return 1;
    }
    standin_led(fd);
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    tv.tv_sec = 10;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    n = hello(out, "other.example");                             /* a server the stand-in's certificate is not for */
    memcpy(out + n, "AND THEN SOME BYTES THAT ARE NO TLS AT ALL", 42);   /* what the engine would send after its hello */
    total = n + 42;
    if (send_all(fd, out, total) != 0) {
        printf("RELAY FAILED: send\n");
        return 1;
    }
    while (got < (int)total) {
        ssize_t r = recv(fd, back + got, total - (size_t)got, 0);
        if (r <= 0)
            break;
        got += (int)r;
    }
    bad = got != (int)total || memcmp(out, back, total) != 0;
    close(fd);
    usleep(100000);                                              /* the stand-in's thread ends: its line is to be in the output */
    printf("RELAY %s %d byte(s) back of %zu\n", bad ? "FAILED" : "OK", got, total);
    {                                                            /* the same hello, for the key service's name: the stand-in answers it (a server's hello comes back) */
        int fd2 = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), got2 = 0;
        tolen = sizeof to;
        n = hello(out, "api.platoboost.me");
        if (fd2 < 0 || !standin_lead(fd2, (struct sockaddr *)&orig, sizeof orig, &to, &tolen) || connect(fd2, (struct sockaddr *)&to, tolen) != 0) {
            close(fd2);
            return 1;
        }
        standin_led(fd2);
        if (send_all(fd2, out, n) != 0) {
            close(fd2);
            return 1;
        }
        setsockopt(fd2, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        while (got2 < (int)sizeof back) {
            ssize_t r = recv(fd2, back + got2, sizeof back - (size_t)got2, 0);
            if (r <= 0)
                break;
            got2 += (int)r;
        }
        close(fd2);
        usleep(100000);
        bad = got2 < 10 || back[0] != 22 || back[1] != 3 || back[5] != 2;
        printf("HELLO %s %d byte(s) back\n", bad ? "FAILED" : "OK", got2);
        return bad ? 1 : 0;
    }
}

static void refused(int sig) {                                 /* SIGUSR1: as the shim does when the engine takes its licence for refused (there: the last two minutes) */
    (void)sig;
    standin_forget_recent(1);
}

int main(int argc, char **argv) {
    struct sigaction su;
    signal(SIGPIPE, SIG_IGN);
    memset(&su, 0, sizeof su);
    su.sa_handler = refused;
    sigaction(SIGUSR1, &su, NULL);
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = crash;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGABRT, &sa, NULL);
    sigaction(SIGFPE, &sa, NULL);
    if (argc >= 2 && strcmp(argv[1], "leads") == 0)
        return leads_mode(argc, argv);
    if (argc == 3 && strcmp(argv[1], "relay") == 0)
        return relay_mode(argv[2]);
    if ((argc != 7 && argc != 8) || strcmp(argv[1], "serve") != 0) {
        fprintf(stderr, "standin_server serve BUNDLE.pem UPSTREAM_PORT RECORDINGS PORTFILE ROOTPEM [BROUGHT] | leads ADDR:PORT ... | relay ECHO_PORT\n");
        return 2;
    }
    size_t len = 0;
    unsigned char *bundle = slurp(argv[2], &len);
    if (!bundle) {
        fprintf(stderr, "standin_server: %s cannot be read\n", argv[2]);
        return 2;
    }
    standin_set_logger(line);
    standin_trust_roots((const char *)bundle, len);
    standin_upstream("127.0.0.1", (unsigned short)atoi(argv[3]));
    standin_record_file(argv[4]);
    if (argc == 8) {
        size_t blen = 0;
        unsigned char *brought = slurp(argv[7], &blen);
        if (!brought) {
            fprintf(stderr, "standin_server: %s cannot be read\n", argv[7]);
            return 2;
        }
        standin_records_data(brought, blen);
    }
    int port = standin_start();
    if (!port)
        return 2;
    FILE *f = fopen(argv[5], "w");
    if (f) {
        fprintf(f, "%d\n", port);
        fclose(f);
    }
    f = fopen(argv[6], "w");
    if (f) {
        fputs(standin_root_pem(), f);
        fclose(f);
    }
    printf("READY %d\n", port);
    fflush(stdout);
    for (;;) {                                                   /* as the shim does: now and then, the recordings reach their file when it can be written */
        sleep(1);
        standin_flush();
    }
    return 0;
}
