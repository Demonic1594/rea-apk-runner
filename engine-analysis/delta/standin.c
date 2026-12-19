/* The stand-in: the shim's own small server for the engine's key service.
   The engine asks its key service at every start (seen on the phone, 19 Dec: with the service out of reach it refuses
   its licence at once). The connections the engine makes to that service are led here, to the loopback (shim.c, in its
   place between the engine and the library). The engine trusts the certificate presented here because one of the
   roots in its own embedded bundle of roots is made the stand-in's root (shim.c, in the engine's memory). The first
   request of each kind is passed on to the real service and the answer is recorded; every later request of that kind
   is answered from the recording, so that the real service is asked once, and never again — whatever it would then
   say about a key's end.

   How a connection is told apart: the first bytes of a TLS connection are the client's hello, in the clear; it names
   the server it wants (SNI). A connection for one of the names the stand-in's certificate is for (the key service's)
   is answered here; any other is passed on to where the engine was going, byte for byte, so that nothing else the
   engine does is disturbed. The engine does not send a hello, or names nothing: passed on just the same.

   TLS is BearSSL (MIT licence), compiled into the shim. The certificates are made for the build by certs.py: a root
   for the build, and a leaf for the key service's names signed by it. The stand-in verifies the real service with the
   engine's own roots, read from the engine's bundle.

   What is written down of the exchanges: the method, the path without its query, the lengths; the status and the
   length of the answer. Never a query, a header's value, or a body: they may hold the key. The recordings hold
   whole answers (not requests); they lie in the trace folder beside the copy of the licence, and a build may bring
   them (bundle.py), so that a phone where the build is installed fresh never asks the real service at all. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <bearssl.h>
#include "certs.h"
#include "standin.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define HEAD_MAX   (32u << 10)
#define BODY_MAX   (8u << 20)
#define ANSWER_MAX (8u << 20)
#define PEEK_MAX   (64u << 10)
#define RECORD_MAX 64
#define ANCHOR_MAX 200
#define LEAD_MAX   64

static const char BEGIN_CERT[] = "-----BEGIN CERTIFICATE-----";
static const char END_CERT[] = "-----END CERTIFICATE-----";

/* ------------------------------------------------------------------ state */
struct record {
    char *host;                                                  /* the name it was asked of; nothing: any host (a recording of the first form, or a build's) */
    char *method;                                                /* as the engine sent it */
    char *path;                                                  /* without its query: the query may hold the key, and is not kept */
    unsigned char *answer;                                       /* the real service's answer, whole */
    size_t answer_len;
    time_t kept_at;                                              /* when it was kept on this run; 0 for one that was read from a file or a build */
};
static struct record g_records[RECORD_MAX];
static int g_records_n, g_records_dirty, g_file_loaded;
static pthread_mutex_t g_records_lock = PTHREAD_MUTEX_INITIALIZER;
static char g_record_path[PATH_MAX];

static int g_listen4 = -1, g_listen6 = -1, g_port, g_off, g_replay = 1;
static void (*g_line)(const char *);
static int (*g_may_record)(void);
static int (*g_extra)(const struct sockaddr *, socklen_t);
static const char *g_up_host;                                    /* where the real service is asked instead of its name: the test on a desktop */
static unsigned short g_up_port;
static unsigned g_led, g_connections, g_exchanges, g_replayed_n, g_recorded_n, g_passed_n, g_relayed_n;
static pthread_mutex_t g_count_lock = PTHREAD_MUTEX_INITIALIZER;

static unsigned g_count(unsigned *n) {                          /* one more; the number of this one */
    pthread_mutex_lock(&g_count_lock);
    unsigned number = ++*n;
    pthread_mutex_unlock(&g_count_lock);
    return number;
}
static void g_bump(unsigned *n) {
    pthread_mutex_lock(&g_count_lock);
    ++*n;
    pthread_mutex_unlock(&g_count_lock);
}

/* The destination a led connection was going to: by the port the engine's socket spoke from */
struct lead {
    int fd;                                                      /* the engine's socket while the connection is made: -1 once it is */
    unsigned short port;                                         /* 0 until the connection stands */
    struct sockaddr_storage addr;
    socklen_t len;
    time_t when;
};
static struct lead g_leads[LEAD_MAX];
static pthread_mutex_t g_lead_lock = PTHREAD_MUTEX_INITIALIZER;

static br_x509_trust_anchor g_anchors[ANCHOR_MAX];              /* the engine's own roots: the real service is verified with them */
static br_x509_decoder_context g_decoders[ANCHOR_MAX];          /* the decoded keys lie in these: they stay */
static size_t g_anchors_n;

/* ------------------------------------------------------------------ what is said */
static void say(const char *fmt, ...) {
    if (!g_line)
        return;
    char text[600], line[700];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof text, fmt, ap);
    va_end(ap);
    snprintf(line, sizeof line, "stand-in: %s", text);
    g_line(line);
}

static const char *addr_text(const struct sockaddr *sa, char *buf, size_t size) {
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)(const void *)sa;
        char b[INET_ADDRSTRLEN] = "?";
        inet_ntop(AF_INET, &a->sin_addr, b, sizeof b);
        snprintf(buf, size, "%s:%u", b, (unsigned)ntohs(a->sin_port));
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)(const void *)sa;
        char b[INET6_ADDRSTRLEN] = "?";
        inet_ntop(AF_INET6, &a->sin6_addr, b, sizeof b);
        snprintf(buf, size, "[%s]:%u", b, (unsigned)ntohs(a->sin6_port));
    } else
        snprintf(buf, size, "an address of family %d", (int)sa->sa_family);
    return buf;
}

/* ------------------------------------------------------------------ sockets */
static void socket_setup(int fd, int seconds) {
    struct timeval tv;
    tv.tv_sec = seconds;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}

/* Some bytes, or more than was asked for at most: > 0; 0 at the end of the stream; -1 on an error */
static int recv_some(int fd, void *buf, size_t len) {
    for (;;) {
        ssize_t r = recv(fd, buf, len, 0);
        if (r < 0 && errno == EINTR)
            continue;
        return r < 0 ? -1 : (int)r;
    }
}

static int send_all(int fd, const void *buf, size_t len) {
    const unsigned char *p = buf;
    while (len) {
        ssize_t w = send(fd, p, len, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        p += w;
        len -= (size_t)w;
    }
    return 0;
}

static int connect_limited(const struct sockaddr *sa, socklen_t len, int seconds) {   /* a connect with a time limit */
    int fd = socket(sa->sa_family, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    int r = connect(fd, sa, len);
    if (r < 0 && errno != EINPROGRESS) {
        close(fd);
        return -1;
    }
    if (r < 0) {
        struct pollfd p;
        p.fd = fd;
        p.events = POLLOUT;
        p.revents = 0;
        if (poll(&p, 1, seconds * 1000) <= 0 || !(p.revents & POLLOUT)) {
            close(fd);
            return -1;
        }
        int err = 0;
        socklen_t el = sizeof err;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err != 0) {
            close(fd);
            return -1;
        }
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0)
        fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    return fd;
}

/* A TLS engine's stream: what was read ahead of it (the client's hello), then the socket */
struct stream {
    int fd;
    unsigned char *pre;
    size_t pre_len, pre_pos;
};

static int stream_read(void *ctx, unsigned char *buf, size_t len) {
    struct stream *s = ctx;
    if (s->pre_pos < s->pre_len) {
        size_t n = s->pre_len - s->pre_pos;
        if (n > len)
            n = len;
        memcpy(buf, s->pre + s->pre_pos, n);
        s->pre_pos += n;
        return (int)n;
    }
    int r = recv_some(s->fd, buf, len);
    return r == 0 ? -1 : r;                                      /* the end of the stream is an error to TLS: nothing more will come */
}

/* What a TLS engine is to send, all of it. It is told how many bytes went out (0 would mean: none, and it would send
   the same record again). */
static int stream_write(void *ctx, const unsigned char *buf, size_t len) {
    return send_all(((struct stream *)ctx)->fd, buf, len) != 0 ? -1 : (len > INT_MAX ? INT_MAX : (int)len);
}

/* Runs a TLS engine until application data can flow: the handshake. 0 when it stands. */
static int handshake(br_ssl_engine_context *eng, struct stream *s) {
    for (;;) {
        unsigned state = br_ssl_engine_current_state(eng);
        if (state & BR_SSL_CLOSED)
            return -1;
        if (state & (BR_SSL_SENDAPP | BR_SSL_RECVAPP))
            return 0;
        if (state & BR_SSL_SENDREC) {
            unsigned char *buf;
            size_t len;
            buf = br_ssl_engine_sendrec_buf(eng, &len);
            if (!buf || !len || stream_write(s, buf, len) < 0)
                return -1;
            br_ssl_engine_sendrec_ack(eng, len);
        } else if (state & BR_SSL_RECVREC) {
            unsigned char *buf;
            size_t len;
            buf = br_ssl_engine_recvrec_buf(eng, &len);
            if (!buf || !len)
                return -1;
            int r = stream_read(s, buf, len);
            if (r <= 0)
                return -1;
            br_ssl_engine_recvrec_ack(eng, (size_t)r);
        } else
            return -1;
    }
}

/* Says that the stand-in closes, without waiting for the other side to say it too */
static void close_notify(br_ssl_engine_context *eng, struct stream *s) {
    if (br_ssl_engine_current_state(eng) & BR_SSL_CLOSED)
        return;
    br_ssl_engine_close(eng);
    for (;;) {
        unsigned state = br_ssl_engine_current_state(eng);
        unsigned char *buf;
        size_t len;
        if (!(state & BR_SSL_SENDREC) || (state & BR_SSL_CLOSED))
            break;
        buf = br_ssl_engine_sendrec_buf(eng, &len);
        if (!buf || !len || stream_write(s, buf, len) < 0)
            break;
        br_ssl_engine_sendrec_ack(eng, len);
    }
}

static const char *alert_text(unsigned alert) {
    switch (alert) {
    case BR_ALERT_HANDSHAKE_FAILURE: return "handshake failure";
    case BR_ALERT_BAD_CERTIFICATE: return "bad certificate";
    case BR_ALERT_CERTIFICATE_REVOKED: return "certificate revoked";
    case BR_ALERT_CERTIFICATE_EXPIRED: return "certificate expired";
    case BR_ALERT_CERTIFICATE_UNKNOWN: return "certificate unknown";
    case BR_ALERT_ILLEGAL_PARAMETER: return "illegal parameter";
    case BR_ALERT_UNKNOWN_CA: return "unknown CA";
    case BR_ALERT_ACCESS_DENIED: return "access denied";
    case BR_ALERT_DECODE_ERROR: return "decode error";
    case BR_ALERT_DECRYPT_ERROR: return "decrypt error";
    case BR_ALERT_PROTOCOL_VERSION: return "protocol version";
    case BR_ALERT_INSUFFICIENT_SECURITY: return "insufficient security";
    case BR_ALERT_INTERNAL_ERROR: return "internal error";
    case BR_ALERT_USER_CANCELED: return "user canceled";
    case BR_ALERT_NO_APPLICATION_PROTOCOL: return "no application protocol in common (ALPN)";
    default: return "unnamed";
    }
}

/* What a TLS engine says when it stopped: its error, in words where known. */
static const char *tls_error(unsigned err, char *buf, size_t size) {
    const char *what = NULL;
    switch (err) {
    case 0: what = "closed under it"; break;
    case BR_ERR_IO: what = "the stream failed"; break;
    case BR_ERR_NO_RANDOM: what = "no randomness"; break;
    case BR_ERR_BAD_VERSION: what = "no version of TLS in common"; break;
    case BR_ERR_BAD_HANDSHAKE: what = "a malformed message"; break;
    case BR_ERR_BAD_PARAM: what = "an invalid parameter"; break;
    case BR_ERR_UNSUPPORTED_VERSION: what = "an unsupported version"; break;
    case BR_ERR_X509_NOT_TRUSTED: what = "the other side's certificate is not signed by a root given"; break;
    case BR_ERR_X509_EXPIRED: what = "the other side's certificate is out of date"; break;
    case BR_ERR_X509_BAD_SERVER_NAME: what = "the other side's certificate is not for the name asked"; break;
    case BR_ERR_X509_BAD_SIGNATURE: what = "the other side's chain has a bad signature"; break;
    default: break;
    }
    if (err >= BR_ERR_RECV_FATAL_ALERT && err < BR_ERR_RECV_FATAL_ALERT + 256)
        snprintf(buf, size, "%u: the other side sent a fatal alert (%s)", err, alert_text(err - BR_ERR_RECV_FATAL_ALERT));
    else if (err >= BR_ERR_SEND_FATAL_ALERT && err < BR_ERR_SEND_FATAL_ALERT + 256)
        snprintf(buf, size, "%u: the stand-in sent a fatal alert (%s)", err, alert_text(err - BR_ERR_SEND_FATAL_ALERT));
    else
        snprintf(buf, size, "%u%s%s", err, what ? ": " : "", what ? what : "");
    return buf;
}

/* ------------------------------------------------------------------ the client's hello: which server it names */
/* Reads the start of a TLS connection until the client's hello is whole in `buf` (at most `cap` bytes are read; all
   that was read stays in the buffer for whoever goes on with the connection).
   1: the hello is whole, and `name` holds the server it names (nothing when it names none);
   0: what came is not a client's hello (an alert, or something that is not TLS): what was read is in `buf`;
  -1: the connection ended before that could be told. */
static int peek_hello(int fd, unsigned char *buf, size_t cap, size_t *used, char *name, size_t name_size) {
    size_t len = 0, at = 0;                                      /* at: where the handshake record being read begins (the hello starts in the first) */
    unsigned long need = 0, have = 0;
    name[0] = 0;
    *used = 0;
    for (;;) {
        while (len < at + 5) {                                   /* the record's head */
            int r = len < cap ? recv_some(fd, buf + len, cap - len) : -1;
            if (r <= 0) {
                *used = len;
                return -1;
            }
            len += (size_t)r;
        }
        const unsigned char *rh = buf + at;
        if (rh[0] != 22) {                                       /* not a handshake record */
            *used = len;
            return 0;
        }
        unsigned long rl = ((unsigned long)rh[3] << 8) | rh[4];
        if (rl > 16384 || rl < 4 || at + 5 + rl > cap) {
            *used = len;
            return 0;
        }
        while (len < at + 5 + rl) {
            int r = recv_some(fd, buf + len, at + 5 + rl - len);
            if (r <= 0) {
                *used = len;
                return -1;
            }
            len += (size_t)r;
        }
        if (!have) {
            if (rh[5] != 1) {                                    /* the first message is not a client's hello */
                *used = len;
                return 0;
            }
            need = 4 + (((unsigned long)rh[6] << 16) | ((unsigned long)rh[7] << 8) | rh[8]);
        }
        have += rl;
        if (have >= need)
            break;
        at += 5 + rl;                                            /* the hello goes on in the next record */
    }
    *used = len;
    const unsigned char *b = buf + 9, *end = b + (need - 4);     /* the first record's head (5), the handshake head (4): the hello's body */
    size_t p = 34;                                               /* the version, the random */
    if (end - b < 34 || p + 1 > (size_t)(end - b))
        return 1;
    p += 1 + b[p];                                               /* the session id */
    if (p + 2 > (size_t)(end - b))
        return 1;
    p += 2 + ((size_t)b[p] << 8 | b[p + 1]);                     /* the cipher suites */
    if (p + 1 > (size_t)(end - b))
        return 1;
    p += 1 + b[p];                                               /* the compression methods */
    if (p + 2 > (size_t)(end - b))
        return 1;
    size_t el = (size_t)b[p] << 8 | b[p + 1], e = p + 2;
    if (e + el > (size_t)(end - b))
        return 1;
    for (p = e; p + 4 <= e + el;) {
        unsigned t = (unsigned)b[p] << 8 | b[p + 1];
        size_t l = (size_t)b[p + 2] << 8 | b[p + 3], q = p + 4;
        if (q + l > e + el)
            break;
        if (t == 0 && l >= 5) {                                  /* the server name */
            size_t list = (size_t)b[q] << 8 | b[q + 1], r = q + 2;
            if (r + list <= q + l) {
                while (r + 3 <= q + l) {
                    unsigned nt = b[r];
                    size_t nl = (size_t)b[r + 1] << 8 | b[r + 2];
                    r += 3;
                    if (r + nl > q + l)
                        break;
                    if (nt == 0) {                               /* a host name */
                        size_t n = 0;
                        while (n < nl && n + 1 < name_size && (unsigned char)b[r + n] >= 32 && b[r + n] < 127) {
                            name[n] = (char)b[r + n];
                            n++;
                        }
                        name[n] = 0;
                        break;
                    }
                    r += nl;
                }
            }
        }
        p += 4 + l;
    }
    return 1;
}

/* Is this the name of a server the stand-in's certificate is for? (the names of certs.py: exact, or "*.domain" for one
   label under a domain) */
static int name_ours(const char *name) {
    size_t n = strlen(name);
    if (!n)
        return 0;
    for (size_t i = 0; i < sizeof STANDIN_NAMES / sizeof STANDIN_NAMES[0]; i++) {
        const char *pat = STANDIN_NAMES[i];
        if (pat[0] == '*' && pat[1] == '.') {
            size_t d = strlen(pat) - 1;                          /* the domain, with its dot */
            if (n > d && strcasecmp(name + n - d, pat + 1) == 0 && !memchr(name, '.', n - d - 1))
                return 1;
        } else if (strcasecmp(name, pat) == 0)
            return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ passed on, byte for byte */
static void relay(int fd, const struct sockaddr *sa, socklen_t slen, const unsigned char *first, size_t n) {
    int up = connect_limited(sa, slen, 10);
    if (up < 0)
        return;
    int one = 1;
    setsockopt(up, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    unsigned char *buf = malloc(64u << 10);
    if (!buf || (n && send_all(up, first, n) != 0)) {
        free(buf);
        close(up);
        return;
    }
    int from_engine = 1, from_there = 1;                        /* until each side has ended its say */
    for (;;) {
        struct pollfd p[2];
        memset(p, 0, sizeof p);
        p[0].fd = fd;
        p[0].events = from_engine ? POLLIN : 0;
        p[1].fd = up;
        p[1].events = from_there ? POLLIN : 0;
        int r = poll(p, 2, 60000);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (r == 0)
            break;                                               /* a minute with nothing either way */
        if (from_engine && (p[0].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t k = recv(fd, buf, 64u << 10, 0);
            if (k <= 0) {                                        /* the engine said all it had: the other side is told, and what it answers still comes back */
                from_engine = 0;
                shutdown(up, SHUT_WR);
            } else if (send_all(up, buf, (size_t)k) != 0)
                break;
        }
        if (from_there && (p[1].revents & (POLLIN | POLLHUP | POLLERR))) {
            ssize_t k = recv(up, buf, 64u << 10, 0);
            if (k <= 0) {
                from_there = 0;
                shutdown(fd, SHUT_WR);
            } else if (send_all(fd, buf, (size_t)k) != 0)
                break;
        }
    }
    free(buf);
    close(up);
}

/* ------------------------------------------------------------------ HTTP as it comes */
struct http_head {
    char *first;                                                 /* the request or status line */
    char *name[64], *value[64];                                  /* the headers, pointing into the text */
    int n;
};

/* Cuts a head (its lines ended by a line's end, its last line empty) into its lines. 1 when it is a head. */
static int head_cut(char *text, struct http_head *h) {
    memset(h, 0, sizeof *h);
    h->first = text;
    char *p = strchr(text, '\n');
    if (!p)
        return 0;
    *p++ = 0;
    while (*p) {
        char *eol = strchr(p, '\n');
        if (!eol)
            return 0;
        *eol = 0;
        if (eol > p && eol[-1] == '\r')
            eol[-1] = 0;
        if (!*p)
            return 1;                                            /* the empty line: the end of the head */
        if (h->n < 64) {
            char *c = strchr(p, ':');
            if (c) {
                *c = 0;
                char *v = c + 1;
                while (*v == ' ' || *v == '\t')
                    v++;
                h->name[h->n] = p;
                h->value[h->n] = v;
                h->n++;
            }
        }
        p = eol + 1;
    }
    return 0;
}

static const char *head_get(const struct http_head *h, const char *name) {
    for (int i = 0; i < h->n; i++)
        if (h->name[i] && strcasecmp(h->name[i], name) == 0)
            return h->value[i];
    return NULL;
}

/* Reads a head (to its empty line) from a TLS stream into `buf`, as it came. Its length, or -1. */
static long read_head(br_sslio_context *ioc, char *buf, size_t max) {
    size_t n = 0;
    for (;;) {
        if (n + 1 >= max || br_sslio_read(ioc, buf + n, 1) <= 0)
            return -1;
        n++;
        if (n >= 4 && buf[n - 4] == '\r' && buf[n - 3] == '\n' && buf[n - 2] == '\r' && buf[n - 1] == '\n')
            break;
    }
    buf[n] = 0;
    return (long)n;
}

/* Reads a line (to its line's end) from a TLS stream, as it came. Its length, or -1. */
static long read_line(br_sslio_context *ioc, char *buf, size_t max) {
    size_t n = 0;
    for (;;) {
        if (n + 1 >= max || br_sslio_read(ioc, buf + n, 1) <= 0)
            return -1;
        n++;
        if (buf[n - 1] == '\n')
            break;
    }
    buf[n] = 0;
    return (long)n;
}

struct buf {
    unsigned char *data;
    size_t len, cap;
};

static void buf_free(struct buf *b) {
    free(b->data);
    memset(b, 0, sizeof *b);
}

static int buf_put(struct buf *b, const void *data, size_t len, size_t max) {
    if (len > max || b->len + len > max)
        return -1;
    if (b->len + len > b->cap) {
        size_t cap = b->cap ? b->cap * 2 : 8192;
        while (cap < b->len + len)
            cap *= 2;
        unsigned char *p = realloc(b->data, cap);
        if (!p)
            return -1;
        b->data = p;
        b->cap = cap;
    }
    if (len)
        memcpy(b->data + b->len, data, len);
    b->len += len;
    return 0;
}

/* Reads the body of an answer after its head, as it came (a body in chunks keeps its framing). 0 when whole. */
static int read_answer_body(br_sslio_context *ioc, const struct http_head *h, int status, struct buf *a, int *close_delimited) {
    const char *te = head_get(h, "Transfer-Encoding"), *cl = head_get(h, "Content-Length");
    unsigned char tmp[16384];
    *close_delimited = 0;
    if ((status >= 100 && status < 200) || status == 204 || status == 304)
        return 0;                                                /* no body by the rules of HTTP */
    if (te && strcasestr(te, "chunked")) {
        for (;;) {                                               /* a chunk: its length in hex, a line's end, the bytes, a line's end; the last has length 0 */
            char line[256];
            long m = read_line(ioc, line, sizeof line);
            if (m < 0 || buf_put(a, line, (size_t)m, ANSWER_MAX) != 0)
                return -1;
            unsigned long size = strtoul(line, NULL, 16);
            int last = size == 0;                                 /* the chunk of length 0 ends the body: its own length, before its bytes are counted */
            if (size > ANSWER_MAX)
                return -1;
            while (size) {
                size_t k = size > sizeof tmp ? sizeof tmp : size;
                int r = br_sslio_read(ioc, tmp, k);
                if (r <= 0 || buf_put(a, tmp, (size_t)r, ANSWER_MAX) != 0)
                    return -1;
                size -= (size_t)r;
            }
            m = read_line(ioc, line, sizeof line);
            if (m < 0 || buf_put(a, line, (size_t)m, ANSWER_MAX) != 0)
                return -1;
            if (last) {
                while (m > 2) {                                  /* after the last chunk: trailers, then an empty line */
                    m = read_line(ioc, line, sizeof line);
                    if (m < 0 || buf_put(a, line, (size_t)m, ANSWER_MAX) != 0)
                        return -1;
                }
                break;
            }
        }
        return 0;
    }
    if (cl) {
        long left = atol(cl);
        while (left > 0) {
            size_t k = (size_t)left > sizeof tmp ? sizeof tmp : (size_t)left;
            int r = br_sslio_read(ioc, tmp, k);
            if (r <= 0 || buf_put(a, tmp, (size_t)r, ANSWER_MAX) != 0)
                return -1;
            left -= r;
        }
        return 0;
    }
    *close_delimited = 1;                                        /* no length given: the answer ends with the connection */
    for (;;) {
        int r = br_sslio_read(ioc, tmp, sizeof tmp);
        if (r < 0)
            break;
        if (r == 0 || buf_put(a, tmp, (size_t)r, ANSWER_MAX) != 0)
            return -1;
    }
    return 0;
}

/* Reads an answer whole: its head and its body as it came. The status, or -1. */
static int read_answer(br_sslio_context *ioc, struct buf *a, int *close_delimited) {
    char *head = malloc(HEAD_MAX), *cut = NULL;                   /* the head as it came, and a copy to cut (the cutting writes over it) */
    struct http_head h;
    int status = -1;
    long n = head ? read_head(ioc, head, HEAD_MAX) : -1;
    if (n >= 0) {
        cut = malloc((size_t)n + 1);
        if (cut) {
            memcpy(cut, head, (size_t)n);
            cut[n] = 0;
        }
    }
    if (n >= 0 && cut && head_cut(cut, &h) && h.first) {
        int code = 0;
        if (sscanf(h.first, "HTTP/%*d.%*d %d", &code) != 1)
            code = 0;
        if (buf_put(a, head, (size_t)n, ANSWER_MAX) == 0 && read_answer_body(ioc, &h, code, a, close_delimited) == 0)
            status = code;
    }
    free(cut);
    free(head);
    return status;
}

/* Reads the body of a request: by its Content-Length, or in chunks (the framing taken off: the bytes themselves).
   `chunked` says which it was. 0 when whole. */
static int read_request_body(br_sslio_context *ioc, const struct http_head *h, struct buf *body, int *chunked) {
    const char *cl = head_get(h, "Content-Length"), *te = head_get(h, "Transfer-Encoding");
    unsigned char tmp[16384];
    *chunked = 0;
    if (te && strcasestr(te, "chunked")) {
        *chunked = 1;
        for (;;) {
            char line[256];
            long m = read_line(ioc, line, sizeof line);
            if (m < 0)
                return -1;
            unsigned long size = strtoul(line, NULL, 16);
            int last = size == 0;
            if (size > BODY_MAX)
                return -1;
            while (size) {
                size_t k = size > sizeof tmp ? sizeof tmp : size;
                int r = br_sslio_read(ioc, tmp, k);
                if (r <= 0 || buf_put(body, tmp, (size_t)r, BODY_MAX) != 0)
                    return -1;
                size -= (size_t)r;
            }
            m = read_line(ioc, line, sizeof line);
            if (m < 0)
                return -1;
            if (last) {
                while (m > 2) {                                  /* trailers, then an empty line */
                    m = read_line(ioc, line, sizeof line);
                    if (m < 0)
                        return -1;
                }
                break;
            }
        }
        return 0;
    }
    if (cl) {
        unsigned long long n = strtoull(cl, NULL, 10);
        if (n > BODY_MAX)
            return -1;
        while (n) {
            size_t k = n > sizeof tmp ? sizeof tmp : (size_t)n;
            int r = br_sslio_read(ioc, tmp, k);
            if (r <= 0 || buf_put(body, tmp, (size_t)r, BODY_MAX) != 0)
                return -1;
            n -= (unsigned long long)r;
        }
    }
    return 0;
}

/* Of an answer kept whole: its status (0 when its first line is not a status line), and whether it ends with the
   connection (no length, not in chunks) */
static int answer_facts(const unsigned char *a, size_t len, int *close_delimited) {
    *close_delimited = 0;
    size_t head = 0;
    while (head + 4 <= len && memcmp(a + head, "\r\n\r\n", 4) != 0)
        head++;
    if (head + 4 > len)
        return 0;
    char *cut = malloc(head + 5);                               /* the head with the empty line that ends it */
    if (!cut)
        return 0;
    memcpy(cut, a, head + 4);
    cut[head + 4] = 0;
    struct http_head h;
    int status = 0;
    if (head_cut(cut, &h) && h.first && sscanf(h.first, "HTTP/%*d.%*d %d", &status) != 1)
        status = 0;
    if (!((status >= 100 && status < 200) || status == 204 || status == 304) && !head_get(&h, "Content-Length") &&
        !(head_get(&h, "Transfer-Encoding") && strcasestr(head_get(&h, "Transfer-Encoding"), "chunked")))
        *close_delimited = 1;
    free(cut);
    return status;
}

/* ------------------------------------------------------------------ recordings */
static void record_clear(struct record *r) {
    free(r->host);
    free(r->method);
    free(r->path);
    free(r->answer);
    memset(r, 0, sizeof *r);
}

/* Under the lock: the recording of this request — of this host, the latest first; else one for any host — by method and
   path without the query; NULL when there is none. */
static struct record *record_find(const char *host, const char *method, const char *path) {
    size_t plain = strcspn(path, "?");
    struct record *loose = NULL;
    for (int i = g_records_n - 1; i >= 0; i--) {
        struct record *r = &g_records[i];
        if (strcmp(r->method, method) != 0)
            continue;
        if (strncmp(r->path, path, plain) != 0 || r->path[plain] != 0)
            continue;
        if (r->host[0]) {
            if (strcasecmp(r->host, host) == 0)
                return r;
        } else if (!loose)
            loose = r;
    }
    return loose;
}

/* Under the lock: the recording takes the place of the one for that request, or is added; the oldest goes when full.
   The recording, or NULL when it could not be kept. */
static struct record *record_put(const char *host, const char *method, const char *path, const unsigned char *answer, size_t len) {
    char plain[2048];
    size_t n = strcspn(path, "?");
    if (n >= sizeof plain)
        return NULL;
    memcpy(plain, path, n);
    plain[n] = 0;
    path = plain;
    struct record *r = record_find(host, method, path);        /* what lies there for it — this host's own, or one for any host — is replaced in its place */
    if (r)
        record_clear(r);
    else if (g_records_n < RECORD_MAX)
        r = &g_records[g_records_n++];
    else {
        record_clear(&g_records[0]);                           /* the oldest goes when full */
        memmove(&g_records[0], &g_records[1], (size_t)(RECORD_MAX - 1) * sizeof g_records[0]);
        r = &g_records[RECORD_MAX - 1];
    }
    r->host = strdup(host);
    r->method = strdup(method);
    r->path = strdup(path);
    r->answer = malloc(len ? len : 1);
    if (!r->host || !r->method || !r->path || !r->answer) {
        record_clear(r);
        return NULL;
    }
    memcpy(r->answer, answer, len);
    r->answer_len = len;
    return r;                                                    /* kept_at stays 0: the caller says when it was kept */
}

static unsigned get16(const unsigned char *p) {
    return (unsigned)p[0] << 8 | p[1];
}

static uint32_t get32(const unsigned char *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

/* Under the lock: the recordings as a file or a bundle holds them, in either form. The number taken, or -1 when it is
   not the recordings' (what could be taken before that was). `old` says whether it was the first form. */
static int records_take(const unsigned char *p, size_t len, int *old) {
    int second;
    uint32_t count;
    size_t at;
    int taken = 0;
    if (len < 13 || memcmp(p, "STANDIN0", 8) != 0 || (p[8] != '1' && p[8] != '2'))
        return -1;
    second = p[8] == '2';
    *old |= !second;
    count = get32(p + 9);
    if (count > RECORD_MAX)
        return -1;
    at = 13;
    for (uint32_t i = 0; i < count; i++) {
        uint16_t hl = 0, m, pl;
        uint32_t al;
        char host[256] = "", method[64], path[2048];
        if (second) {
            if (at + 2 > len)
                return -1;
            hl = (uint16_t)get16(p + at);
            at += 2;
            if (at + hl > len)
                return -1;
            if (hl < sizeof path && hl) {
                memcpy(host, p + at, hl);
                host[hl] = 0;
            } else
                host[0] = 0;
            at += hl;
        }
        if (at + 2 > len)
            return -1;
        m = (uint16_t)get16(p + at);
        at += 2;
        if (at + m > len)
            return -1;
        if (m < sizeof method) {
            memcpy(method, p + at, m);
            method[m] = 0;
        } else
            method[0] = 0;
        at += m;
        if (at + 2 > len)
            return -1;
        pl = (uint16_t)get16(p + at);
        at += 2;
        if (at + pl > len)
            return -1;
        if (pl < sizeof path) {
            memcpy(path, p + at, pl);
            path[pl] = 0;                                       /* of the first form, the query goes: it is not kept */
            path[strcspn(path, "?")] = 0;
        } else
            path[0] = 0;
        at += pl;
        if (at + 4 > len)
            return -1;
        al = get32(p + at);
        at += 4;
        if (al > ANSWER_MAX || at + al > len)
            return -1;
        if (method[0] && path[0] && record_put(host, method, path, p + at, al))
            taken++;
        at += al;
    }
    return taken;
}

/* Under the lock: the recordings to their file, through a temporary one */
static int records_save(void) {
    if (!g_record_path[0])
        return 0;
    char tmp[PATH_MAX + 4];
    snprintf(tmp, sizeof tmp, "%s.tmp", g_record_path);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        return -1;
    int bad = 0;
    bad |= write(fd, "STANDIN02", 9) != 9;
    unsigned char h[8];
    h[0] = (unsigned char)(g_records_n >> 24);
    h[1] = (unsigned char)(g_records_n >> 16);
    h[2] = (unsigned char)(g_records_n >> 8);
    h[3] = (unsigned char)g_records_n;
    bad |= write(fd, h, 4) != 4;
    for (int i = 0; i < g_records_n && !bad; i++) {               /* a recording: the host's length, the host; the method's, the method; the path's, the path; the answer's, the answer */
        const struct record *r = &g_records[i];
        size_t hl = strlen(r->host), m = strlen(r->method), pl = strlen(r->path), al = r->answer_len;
        h[0] = (unsigned char)(hl >> 8);
        h[1] = (unsigned char)hl;
        bad |= write(fd, h, 2) != 2;
        bad |= write(fd, r->host, hl) != (ssize_t)hl;
        h[0] = (unsigned char)(m >> 8);
        h[1] = (unsigned char)m;
        bad |= write(fd, h, 2) != 2;
        bad |= write(fd, r->method, m) != (ssize_t)m;
        h[0] = (unsigned char)(pl >> 8);
        h[1] = (unsigned char)pl;
        bad |= write(fd, h, 2) != 2;
        bad |= write(fd, r->path, pl) != (ssize_t)pl;
        h[0] = (unsigned char)(al >> 24);
        h[1] = (unsigned char)(al >> 16);
        h[2] = (unsigned char)(al >> 8);
        h[3] = (unsigned char)al;
        bad |= write(fd, h, 4) != 4;
        if (al)
            bad |= write(fd, r->answer, al) != (ssize_t)al;
    }
    if (close(fd) != 0)
        bad = 1;
    if (bad || rename(tmp, g_record_path) != 0) {
        remove(tmp);
        return -1;
    }
    return 0;
}

static void records_load(void) {
    FILE *f = g_record_path[0] ? fopen(g_record_path, "rb") : NULL;
    if (!f)
        return;                                                  /* not there, or not to be read yet: it is looked for again */
    unsigned char *data = NULL;
    size_t len = 0, cap = 0;
    long file_size = -1;
    if (fseek(f, 0, SEEK_END) == 0)
        file_size = ftell(f);
    if (file_size >= 0 && file_size <= 64L << 20) {
        rewind(f);
        cap = (size_t)file_size;
        data = malloc(cap + 1);
        if (data)
            len = fread(data, 1, cap, f);
    }
    fclose(f);
    int taken = -1, old = 0;
    if (data) {
        pthread_mutex_lock(&g_records_lock);
        taken = records_take(data, len, &old);
        if (taken >= 0 && old) {                                 /* the first form: the file is written again, without the queries */
            g_records_dirty = 1;
            if (records_save() == 0)
                g_records_dirty = 0;
        }
        pthread_mutex_unlock(&g_records_lock);
        free(data);
    }
    if (taken >= 0) {
        g_file_loaded = 1;
        say("%d recording(s) read from %s%s", taken, g_record_path, old ? " (of the first form: written again, without the queries)" : "");
    }
}

/* ------------------------------------------------------------------ the engine's roots, for the stand-in's own verification of the real service */
static size_t b64(const unsigned char *src, size_t len, unsigned char *dst) {   /* base64 as PEM holds it */
    size_t n = 0;
    unsigned acc = 0;
    int bits = 0;
    for (size_t i = 0; i < len; i++) {
        int c = src[i], v;
        if (c >= 'A' && c <= 'Z')
            v = c - 'A';
        else if (c >= 'a' && c <= 'z')
            v = c - 'a' + 26;
        else if (c >= '0' && c <= '9')
            v = c - '0' + 52;
        else if (c == '+')
            v = 62;
        else if (c == '/')
            v = 63;
        else
            continue;
        acc = (acc << 6) | (unsigned)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            dst[n++] = (unsigned char)((acc >> bits) & 0xFF);
        }
    }
    return n;
}

struct dn_catcher {
    unsigned char data[1024];                                    /* the name's bytes, taken as the decoder hands them: in pieces, some from its own stack */
    size_t len;
    int broken;
};

static void dn_append(void *ctx, const void *buf, size_t len) {
    struct dn_catcher *c = ctx;
    if (!len)
        return;
    if (c->len + len > sizeof c->data) {
        c->broken = 1;
        return;
    }
    memcpy(c->data + c->len, buf, len);
    c->len += len;
}

int standin_trust_roots(const char *bundle, size_t len) {
    const unsigned char *p = (const unsigned char *)bundle, *limit = p + len;
    size_t n = 0;
    if (!bundle)
        return 0;
    while (p + sizeof BEGIN_CERT < limit && n < ANCHOR_MAX) {
        const unsigned char *b = memmem(p, (size_t)(limit - p), BEGIN_CERT, sizeof BEGIN_CERT - 1);
        if (!b)
            break;
        const unsigned char *e = memmem(b, (size_t)(limit - b), END_CERT, sizeof END_CERT - 1);
        if (!e)
            break;
        b += sizeof BEGIN_CERT - 1;
        size_t room = (size_t)(e - b);
        unsigned char *der = malloc(room);
        if (!der)
            break;
        size_t m = b64(b, room, der);
        struct dn_catcher cat;
        memset(&cat, 0, sizeof cat);
        br_x509_decoder_context *dc = &g_decoders[n];            /* the decoded key lies in the decoder: it stays for the life of the process */
        br_x509_decoder_init(dc, dn_append, &cat);
        br_x509_decoder_push(dc, der, m);
        free(der);
        const br_x509_pkey *pk = br_x509_decoder_get_pkey(dc);
        if (pk && !cat.broken && cat.len) {
            unsigned char *dn = malloc(cat.len);                 /* the root's name as it is encoded: it stays where it is */
            if (!dn)
                break;
            memcpy(dn, cat.data, cat.len);
            g_anchors[n].dn.data = dn;
            g_anchors[n].dn.len = cat.len;
            g_anchors[n].flags = BR_X509_TA_CA;
            g_anchors[n].pkey = *pk;
            n++;
        }
        p = e + sizeof END_CERT - 1;
    }
    g_anchors_n = n;
    say("the real service is verified with the engine's own roots: %zu taken from its bundle", n);
    return (int)n;
}

/* ------------------------------------------------------------------ the real service */
struct request {
    char method[24], path[2048], version[16];                     /* the path with its query */
    char host[256], sni[256];                                     /* host: as the Host header says, else the name it asked for */
    struct http_head *h;
    struct buf body;
    int chunked;
};

static int put(br_sslio_context *ioc, const char *s) {
    return br_sslio_write_all(ioc, s, strlen(s));
}

/* The request is passed on to the real service and the answer read whole into `a`. The status, or -1. */
static int upstream(const struct request *x, struct buf *a, int *close_delimited) {
    if (!g_anchors_n) {
        say("the real service is not asked: the engine's roots are not known here");
        return -1;
    }
    if (!x->host[0]) {
        say("the real service is not asked: the request names no host");
        return -1;
    }
    const char *up_host = g_up_host ? g_up_host : x->host;
    char port_text[8];
    snprintf(port_text, sizeof port_text, "%u", (unsigned)(g_up_host ? g_up_port : 443));
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(up_host, port_text, &hints, &res) != 0 || !res) {
        say("the real service %s could not be found by name", x->host);
        return -1;
    }
    int fd = -1;
    for (struct addrinfo *r = res; r && fd < 0; r = r->ai_next)
        fd = connect_limited(r->ai_addr, r->ai_addrlen, 10);
    freeaddrinfo(res);
    if (fd < 0) {
        say("the real service %s could not be connected to", x->host);
        return -1;
    }
    socket_setup(fd, 20);
    struct stream st;
    memset(&st, 0, sizeof st);
    st.fd = fd;
    br_ssl_client_context cc;
    br_x509_minimal_context xc;
    br_sslio_context ioc;
    unsigned char *iobuf = malloc(BR_SSL_BUFSIZE_BIDI);          /* the engine's record buffers: BearSSL keeps them apart from its context */
    char line[256];
    int host_sent = 0, bad = 0;
    br_ssl_client_init_full(&cc, &xc, g_anchors, g_anchors_n);
    if (!iobuf) {
        close(fd);
        return -1;
    }
    br_ssl_engine_set_buffer(&cc.eng, iobuf, BR_SSL_BUFSIZE_BIDI, 1);
    time_t now = time(NULL);
    br_x509_minimal_set_time(&xc, (uint32_t)(now / 86400 + 719528), (uint32_t)(now % 86400));   /* its days are counted from 1 January of the year 0: 719528 lie before 1970 */
    int status = -1;
    if (br_ssl_client_reset(&cc, x->sni[0] ? x->sni : x->host, 0) == 1) {
        br_sslio_init(&ioc, &cc.eng, stream_read, &st, stream_write, &st);
        if (handshake(&cc.eng, &st) != 0) {
            char text[96];
            say("the real service %s: the connection did not stand (%s)", x->host, tls_error(br_ssl_engine_last_error(&cc.eng), text, sizeof text));
            goto out;
        }
    } else
        goto out;
    /* the request as it came, the connection closed after the answer; a body in chunks is given its length instead */
    bad |= put(&ioc, x->method) || put(&ioc, " ") || put(&ioc, x->path) || put(&ioc, " ") || put(&ioc, x->version) || put(&ioc, "\r\n");
    for (int i = 0; i < x->h->n && !bad; i++) {
        const char *nm = x->h->name[i];
        if (!nm || strcasecmp(nm, "Connection") == 0 || strcasecmp(nm, "Keep-Alive") == 0 || strcasecmp(nm, "Proxy-Connection") == 0 ||
            strcasecmp(nm, "Transfer-Encoding") == 0 || strcasecmp(nm, "Content-Length") == 0 || strcasecmp(nm, "Expect") == 0)
            continue;
        host_sent |= strcasecmp(nm, "Host") == 0;
        bad |= put(&ioc, nm) || put(&ioc, ": ") || put(&ioc, x->h->value[i]) || put(&ioc, "\r\n");
    }
    if (!host_sent) {
        snprintf(line, sizeof line, "Host: %s\r\n", x->host);
        bad |= put(&ioc, line);
    }
    if (x->body.len || x->chunked) {
        snprintf(line, sizeof line, "Content-Length: %zu\r\n", x->body.len);
        bad |= put(&ioc, line);
    }
    bad |= put(&ioc, "Connection: close\r\n\r\n");
    if (x->body.len)
        bad |= br_sslio_write_all(&ioc, x->body.data, x->body.len) != 0;
    bad |= br_sslio_flush(&ioc) != 0;
    if (!bad)
        status = read_answer(&ioc, a, close_delimited);
    if (!bad && status < 0)
        say("the real service %s: its answer could not be read whole", x->host);
out:
    close(fd);
    free(iobuf);
    return status;
}

/* ------------------------------------------------------------------ one connection of the engine's */
/* One request on a connection the engine speaks TLS on. 1 when the connection may go on (the engine keeps it, and the
   answer was given whole), 0 when it is to close. */
static int exchange(br_sslio_context *ioc, struct http_head *h, struct request *x, int *keep) {
    x->h = h;                                                    /* the request's head, cut into its lines: it is passed on from it */
    const char *host = head_get(h, "Host");
    snprintf(x->host, sizeof x->host, "%s", host ? host : x->sni);
    char *colon = strchr(x->host, ':');
    if (colon && x->host[0] != '[')
        *colon = 0;                                              /* the port after the name */
    *keep = 0;
    const char *expect = head_get(h, "Expect");
    if (expect && strcasestr(expect, "100-continue") && put(ioc, "HTTP/1.1 100 Continue\r\n\r\n") != 0)
        return 0;
    if (read_request_body(ioc, h, &x->body, &x->chunked) != 0) {
        say("exchange: the request's body could not be read whole; the connection is closed");
        return 0;
    }
    unsigned number = g_count(&g_exchanges);
    int plain = (int)strcspn(x->path, "?");
    say("exchange %u: the engine asks %s %.*s%s of %s (%d header(s), a body of %zu byte(s))", number, x->method, plain, x->path,
        x->path[plain] ? " (with a query)" : "", x->host, h->n, x->body.len);
    struct buf a;
    memset(&a, 0, sizeof a);
    int status = -1, close_delimited = 0, from_recording = 0;
    const char *how;
    pthread_mutex_lock(&g_records_lock);
    struct record *r = g_replay ? record_find(x->host, x->method, x->path) : NULL;
    if (r) {
        if (buf_put(&a, r->answer, r->answer_len, ANSWER_MAX) == 0)
            from_recording = 1;
        else
            buf_free(&a);
    }
    pthread_mutex_unlock(&g_records_lock);
    if (from_recording) {
        g_bump(&g_replayed_n);
        status = answer_facts(a.data, a.len, &close_delimited);
        how = "answered from the recording";
    } else {
        g_bump(&g_passed_n);
        status = upstream(x, &a, &close_delimited);
        if (status < 0)
            how = "no answer: the real service could not be asked";
        else {
            how = "passed on to the real service";
            if (status >= 200 && status < 300) {
                if (g_may_record && !g_may_record())
                    how = "passed on to the real service (not kept: the licence is not in place now)";
                else {
                    pthread_mutex_lock(&g_records_lock);
                    struct record *kept = record_put(x->host, x->method, x->path, a.data, a.len);
                    if (kept) {
                        kept->kept_at = time(NULL);
                        how = "passed on to the real service, and kept";
                        g_bump(&g_recorded_n);
                        g_records_dirty = 1;                   /* to the file now, when it can be written; else it is tried again by standin_flush */
                        if (records_save() == 0)
                            g_records_dirty = 0;
                    }
                    pthread_mutex_unlock(&g_records_lock);
                }
            }
        }
    }
    int given = 0;
    if (a.len)
        given = br_sslio_write_all(ioc, a.data, a.len) == 0 && br_sslio_flush(ioc) == 0;
    if (a.len && !given)
        how = "the answer could not be given";
    if (!given) {
        put(ioc, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        br_sslio_flush(ioc);
    }
    if (given)
        say("exchange %u: %s; status %d; an answer of %zu byte(s)", number, how, status, a.len);
    else
        say("exchange %u: %s; the engine is told 502", number, how);
    buf_free(&a);
    *keep = given && !close_delimited && !(head_get(h, "Connection") && strcasestr(head_get(h, "Connection"), "close"));
    return given;
}

static void serve_tls(int fd, unsigned char *peek, size_t used, const char *sni) {
    br_ssl_server_context sc;
    br_sslio_context ioc;
    br_x509_certificate chain[2];
    br_ec_private_key sk;
    unsigned char key_d[STANDIN_KEY_D_LEN];
    unsigned char *iobuf = malloc(BR_SSL_BUFSIZE_BIDI);          /* the engine's record buffers: BearSSL keeps them apart from its context */
    struct stream st;
    memset(&st, 0, sizeof st);
    st.fd = fd;
    st.pre = peek;
    st.pre_len = used;
    if (!iobuf)
        return;
    memcpy(key_d, STANDIN_KEY_D, sizeof key_d);                 /* a copy for each connection: the signer works on it */
    chain[0].data = (unsigned char *)STANDIN_LEAF_DER;
    chain[0].data_len = STANDIN_LEAF_DER_LEN;
    chain[1].data = (unsigned char *)STANDIN_CA_DER;
    chain[1].data_len = STANDIN_CA_DER_LEN;
    sk.curve = BR_EC_secp256r1;
    sk.x = key_d;
    sk.xlen = sizeof key_d;
    br_ssl_server_init_full_ec(&sc, chain, 2, BR_KEYTYPE_EC, &sk);
    br_ssl_engine_set_buffer(&sc.eng, iobuf, BR_SSL_BUFSIZE_BIDI, 1);
    if (br_ssl_server_reset(&sc) != 1 || handshake(&sc.eng, &st) != 0) {
        char text[96];
        say("the engine's connection for %s did not finish its handshake with the stand-in (%s)", sni, tls_error(br_ssl_engine_last_error(&sc.eng), text, sizeof text));
        free(iobuf);
        return;
    }
    br_sslio_init(&ioc, &sc.eng, stream_read, &st, stream_write, &st);
    for (;;) {                                                   /* a connection may carry more than one request */
        char *head = malloc(HEAD_MAX);
        struct http_head h;
        struct request x;
        long n = head ? read_head(&ioc, head, HEAD_MAX) : -1;
        memset(&x, 0, sizeof x);
        snprintf(x.sni, sizeof x.sni, "%s", sni);
        int keep = 0;
        if (n >= 0 && head_cut(head, &h) && h.first && sscanf(h.first, "%23s %2047s %15s", x.method, x.path, x.version) == 3 &&
            (strcmp(x.version, "HTTP/1.1") == 0 || strcmp(x.version, "HTTP/1.0") == 0))
            exchange(&ioc, &h, &x, &keep);
        else if (n >= 0)
            say("what the engine sent for %s is not an HTTP/1 request (its head has %ld byte(s)): the connection is closed", sni, n);
        free(head);
        buf_free(&x.body);
        if (!keep)
            break;
    }
    close_notify(&sc.eng, &st);
    free(iobuf);
}

static int take_lead(int fd, struct lead *out) {                /* where this connection was going: by the port the engine spoke from */
    struct sockaddr_storage peer;
    socklen_t pl = sizeof peer;
    if (getpeername(fd, (struct sockaddr *)&peer, &pl) != 0)
        return 0;
    unsigned short port = peer.ss_family == AF_INET ? ntohs(((struct sockaddr_in *)&peer)->sin_port)
                                                    : peer.ss_family == AF_INET6 ? ntohs(((struct sockaddr_in6 *)&peer)->sin6_port) : 0;
    if (!port)
        return 0;
    int found = 0;
    for (int wait = 0; wait < 100 && !found; wait++) {          /* the shim notes the port as soon as the connection stands */
        pthread_mutex_lock(&g_lead_lock);
        for (int i = 0; i < LEAD_MAX && !found; i++)
            if (g_leads[i].len && g_leads[i].port == port) {
                *out = g_leads[i];
                memset(&g_leads[i], 0, sizeof g_leads[i]);
                found = 1;
            }
        int pending = 0;
        for (int i = 0; i < LEAD_MAX; i++)
            pending |= g_leads[i].len && g_leads[i].port == 0;
        pthread_mutex_unlock(&g_lead_lock);
        if (!found && pending)
            usleep(2000);
    }
    return found;
}

static void *serve(void *arg) {
    int fd = *(int *)arg;
    free(arg);
    socket_setup(fd, 30);
    struct lead lead;
    memset(&lead, 0, sizeof lead);
    int led = take_lead(fd, &lead);
    unsigned char *peek = malloc(PEEK_MAX);
    char name[256], what[96], going_to[96];
    size_t used = 0;
    int seen = peek ? peek_hello(fd, peek, PEEK_MAX, &used, name, sizeof name) : -1;
    snprintf(what, sizeof what, "%s", seen == 1 ? (name[0] ? "a hello naming a server" : "a hello naming no server") : used ? "no client's hello" : "nothing");
    if (led)                                                     /* where it was going */
        addr_text((struct sockaddr *)&lead.addr, going_to, sizeof going_to);
    else
        snprintf(going_to, sizeof going_to, "a destination that is not known");
    g_count(&g_connections);
    if (seen != 1) {
        g_bump(&g_relayed_n);
        if (led) {
            say("a connection of the engine to %s came with %s: passed on untouched", going_to, what);
            relay(fd, (struct sockaddr *)&lead.addr, lead.len, peek, used);
        } else
            say("a connection to the stand-in from elsewhere came with %s: closed", what);
    } else if (!name_ours(name)) {
        g_bump(&g_relayed_n);
        if (led) {
            say("a connection of the engine to %s, for %s: not a name the stand-in answers for; passed on untouched", going_to, name[0] ? name : "no name");
            relay(fd, (struct sockaddr *)&lead.addr, lead.len, peek, used);
        } else
            say("a connection to the stand-in (%s), for %s: not a name the stand-in answers for, and its destination is not known: closed", what, name[0] ? name : "no name");
    } else {
        g_bump(&g_led);
        say("a connection of the engine for %s (it was going to %s): the stand-in answers", name, going_to);
        serve_tls(fd, peek, used, name);
    }
    free(peek);
    close(fd);
    return NULL;
}

static void *accept_loop(void *arg) {
    (void)arg;
    for (;;) {
        struct pollfd p[2];
        int n = 0;
        memset(p, 0, sizeof p);
        if (g_listen4 >= 0) {
            p[n].fd = g_listen4;
            p[n].events = POLLIN;
            n++;
        }
        if (g_listen6 >= 0) {
            p[n].fd = g_listen6;
            p[n].events = POLLIN;
            n++;
        }
        if (!n)
            return NULL;
        if (poll(p, (nfds_t)n, -1) < 0) {
            if (errno == EINTR)
                continue;
            return NULL;
        }
        for (int i = 0; i < n; i++) {
            if (!(p[i].revents & POLLIN))
                continue;
            int fd = accept4(p[i].fd, NULL, NULL, SOCK_CLOEXEC);
            if (fd < 0)
                continue;
            int *c = malloc(sizeof *c);
            pthread_t t;
            pthread_attr_t at;
            if (c)
                *c = fd;                                          /* before the thread starts: it reads it */
            pthread_attr_init(&at);
            pthread_attr_setstacksize(&at, 256u << 10);           /* a system may give a thread little (musl: 128 KiB): the handshake and the answers need more; and a stack is mapped and unmapped with each connection, so no more than that */
            if (!c || pthread_create(&t, &at, serve, c) != 0) {
                free(c);
                close(fd);
            } else
                pthread_detach(t);
            pthread_attr_destroy(&at);
        }
    }
}

/* ------------------------------------------------------------------ whom the connections are led by */
/* Cloudflare's ranges as it publishes them (cloudflare.com/ips; the same list since 2019): the key service lies behind
   them (seen: its names answer with addresses of 104.21, 104.24 and 172.67). */
static const char *const CF4[] = {
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20",
    "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    NULL,
};
static const char *const CF6[] = {
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32", NULL,
};
static uint32_t g_cf4[16][2];                                    /* the network, and its mask (as the wire holds them) */
static int g_cf4_n;
static struct in6_addr g_cf6_net[8];
static int g_cf6_bits[8], g_cf6_n;

static void cf_init(void) {
    for (int i = 0; CF4[i] && g_cf4_n < 16; i++) {
        char text[32], *slash;
        struct in_addr a;
        snprintf(text, sizeof text, "%s", CF4[i]);
        slash = strchr(text, '/');
        if (!slash)
            continue;
        *slash = 0;
        if (inet_pton(AF_INET, text, &a) != 1)
            continue;
        int bits = atoi(slash + 1);
        if (bits < 0 || bits > 32)
            continue;
        uint32_t mask = htonl(bits ? (uint32_t)(0xFFFFFFFFu << (32 - bits)) : 0);   /* as the wire holds it, like the address */
        g_cf4[g_cf4_n][0] = a.s_addr & mask;
        g_cf4[g_cf4_n][1] = mask;
        g_cf4_n++;
    }
    for (int i = 0; CF6[i] && g_cf6_n < 8; i++) {
        char text[48], *slash;
        snprintf(text, sizeof text, "%s", CF6[i]);
        slash = strchr(text, '/');
        if (!slash)
            continue;
        *slash = 0;
        if (inet_pton(AF_INET6, text, &g_cf6_net[g_cf6_n]) != 1)
            continue;
        g_cf6_bits[g_cf6_n] = atoi(slash + 1);
        g_cf6_n++;
    }
}

static int in_cf4(struct in_addr a) {
    for (int i = 0; i < g_cf4_n; i++)
        if ((a.s_addr & g_cf4[i][1]) == g_cf4[i][0])
            return 1;
    return 0;
}

static int in_cf6(const struct in6_addr *a) {
    for (int i = 0; i < g_cf6_n; i++) {
        int full = g_cf6_bits[i] / 8, rest = g_cf6_bits[i] % 8, same = 1;
        for (int k = 0; k < 16 && same; k++) {
            unsigned char m = k < full ? 0xFF : k == full ? (unsigned char)(0xFF << (8 - rest)) : 0;
            same = (a->s6_addr[k] & m) == (g_cf6_net[i].s6_addr[k] & m);
        }
        if (same)
            return 1;
    }
    return 0;
}

/* Fills the loopback address the stand-in listens on, of the family the engine asked for. 1 when filled. */
static int standin_redirect(const struct sockaddr *addr, struct sockaddr_storage *to, socklen_t *tolen) {
    memset(to, 0, sizeof *to);
    if (addr->sa_family == AF_INET6 && g_listen6 >= 0) {
        struct sockaddr_in6 *a = (struct sockaddr_in6 *)to;
        a->sin6_family = AF_INET6;
        a->sin6_addr = in6addr_loopback;
        a->sin6_port = htons((unsigned short)g_port);
        *tolen = sizeof *a;
    } else {
        if (g_listen4 < 0)
            return 0;
        struct sockaddr_in *a = (struct sockaddr_in *)to;
        a->sin_family = AF_INET;
        a->sin_addr.s_addr = htonl(0x7F000001);
        a->sin_port = htons((unsigned short)g_port);
        *tolen = sizeof *a;
    }
    return 1;
}

int standin_leads(const struct sockaddr *addr, socklen_t len) {
    if (!standin_port() || !addr)
        return 0;
    unsigned port;
    const struct in_addr *v4 = NULL;
    const struct in6_addr *v6 = NULL;
    if (addr->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)(const void *)addr;
        port = ntohs(a->sin_port);
        v4 = &a->sin_addr;
    } else if (addr->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)(const void *)addr;
        port = ntohs(a->sin6_port);
        v6 = &a->sin6_addr;
    } else
        return 0;
    if (g_extra && g_extra(addr, len))
        return 1;                                               /* the shim's own addresses count on any port */
    if (port != 443)
        return 0;
    return v4 ? in_cf4(*v4) : in_cf6(v6);
}

int standin_lead(int fd, const struct sockaddr *addr, socklen_t len, struct sockaddr_storage *to, socklen_t *tolen) {
    if (!standin_port() || !addr || len > sizeof((struct lead *)0)->addr)
        return 0;
    if (!standin_redirect(addr, to, tolen))
        return 0;
    struct lead *slot = NULL;
    time_t now = time(NULL);
    pthread_mutex_lock(&g_lead_lock);
    for (int i = 0; i < LEAD_MAX; i++)
        if (!g_leads[i].len) {
            slot = &g_leads[i];
            break;
        }
    if (!slot) {
        slot = &g_leads[0];
        for (int i = 1; i < LEAD_MAX; i++)
            if (g_leads[i].when < slot->when)
                slot = &g_leads[i];
    }
    memset(slot, 0, sizeof *slot);
    memcpy(&slot->addr, addr, len);
    slot->len = len;
    slot->fd = fd;
    slot->when = now;
    pthread_mutex_unlock(&g_lead_lock);
    return 1;
}

void standin_led(int fd) {
    struct sockaddr_storage me;
    socklen_t ml = sizeof me;
    if (getsockname(fd, (struct sockaddr *)&me, &ml) != 0)
        return;
    unsigned short port = me.ss_family == AF_INET ? ntohs(((struct sockaddr_in *)&me)->sin_port)
                                                  : me.ss_family == AF_INET6 ? ntohs(((struct sockaddr_in6 *)&me)->sin6_port) : 0;
    if (!port)
        return;
    pthread_mutex_lock(&g_lead_lock);
    for (int i = 0; i < LEAD_MAX; i++)
        if (g_leads[i].len && g_leads[i].port == 0 && g_leads[i].fd == fd) {
            g_leads[i].port = port;
            g_leads[i].fd = -1;
        }
    pthread_mutex_unlock(&g_lead_lock);
}

void standin_unled(int fd) {
    pthread_mutex_lock(&g_lead_lock);
    for (int i = 0; i < LEAD_MAX; i++)
        if (g_leads[i].len && g_leads[i].port == 0 && g_leads[i].fd == fd)
            memset(&g_leads[i], 0, sizeof g_leads[i]);
    pthread_mutex_unlock(&g_lead_lock);
}

/* ------------------------------------------------------------------ what the shim asks */
int standin_start(void) {
    if (g_port)
        return g_port;
    if (!g_cf4_n && !g_cf6_n)
        cf_init();
    struct sockaddr_in a4;
    memset(&a4, 0, sizeof a4);
    a4.sin_family = AF_INET;
    a4.sin_addr.s_addr = htonl(0x7F000001);
    g_listen4 = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (g_listen4 >= 0 && (bind(g_listen4, (struct sockaddr *)&a4, sizeof a4) != 0 || listen(g_listen4, 16) != 0)) {
        close(g_listen4);
        g_listen4 = -1;
    }
    struct sockaddr_in6 a6;
    memset(&a6, 0, sizeof a6);
    a6.sin6_family = AF_INET6;
    a6.sin6_addr = in6addr_loopback;
    g_listen6 = socket(AF_INET6, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (g_listen6 >= 0) {
        int one = 1, port = 0;
        setsockopt(g_listen6, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof one);
        struct sockaddr_in name;
        socklen_t nl = sizeof name;
        if (g_listen4 >= 0 && getsockname(g_listen4, (struct sockaddr *)&name, &nl) == 0)
            port = name.sin_port;                                /* the same port on both */
        a6.sin6_port = (unsigned short)port;
        if (bind(g_listen6, (struct sockaddr *)&a6, sizeof a6) != 0 || listen(g_listen6, 16) != 0) {
            close(g_listen6);
            g_listen6 = -1;
        }
    }
    if (g_listen4 < 0 && g_listen6 < 0) {
        say("no port could be had on the loopback: the stand-in does not run");
        return 0;
    }
    struct sockaddr_storage name;
    socklen_t nl = sizeof name;
    getsockname(g_listen4 >= 0 ? g_listen4 : g_listen6, (struct sockaddr *)&name, &nl);
    g_port = ntohs(name.ss_family == AF_INET ? ((struct sockaddr_in *)&name)->sin_port : ((struct sockaddr_in6 *)&name)->sin6_port);
    pthread_t t;
    if (pthread_create(&t, NULL, accept_loop, NULL) != 0) {
        g_port = 0;
        return 0;
    }
    pthread_detach(t);
    say("listening on the loopback, port %d (%s%s)", g_port, g_listen4 >= 0 ? "IPv4" : "", g_listen6 >= 0 ? " and IPv6" : "");
    if (!g_file_loaded)
        records_load();                                          /* what was kept before (it is looked for again by standin_flush) */
    return g_port;
}

int standin_port(void) {
    return g_off ? 0 : g_port;
}

void standin_record_file(const char *path) {
    snprintf(g_record_path, sizeof g_record_path, "%s", path ? path : "");
}

void standin_records_data(const void *data, size_t len) {
    if (!data || !len)
        return;
    int old = 0;
    pthread_mutex_lock(&g_records_lock);
    int taken = records_take(data, len, &old);
    pthread_mutex_unlock(&g_records_lock);
    say("the build brings %d recording(s)%s", taken > 0 ? taken : 0, taken < 0 ? " (its data is not the recordings': none taken)" : "");
}

void standin_upstream(const char *host, unsigned short port) {
    g_up_host = host;
    g_up_port = port;
}

void standin_mode(int replay, int off) {
    g_replay = replay;
    g_off = off;
}

void standin_set_logger(void (*line)(const char *)) {
    g_line = line;
}

void standin_set_recorder(int (*may_record)(void)) {
    g_may_record = may_record;
}

void standin_set_extra(int (*is_extra)(const struct sockaddr *, socklen_t)) {
    g_extra = is_extra;
}

const char *standin_root_pem(void) {
    return STANDIN_CA_PEM;
}

void standin_flush(void) {                                       /* called again and again by the shim: the recordings reach their file when it can be written */
    if (!g_record_path[0])
        return;
    if (!g_file_loaded)
        records_load();
    pthread_mutex_lock(&g_records_lock);
    int dirty = g_records_dirty;
    pthread_mutex_unlock(&g_records_lock);
    if (!dirty)
        return;
    pthread_mutex_lock(&g_records_lock);
    if (records_save() == 0)
        g_records_dirty = 0;
    pthread_mutex_unlock(&g_records_lock);
}

unsigned standin_forget_recent(unsigned seconds) {              /* the engine refused the licence: what was kept shortly before may be what it refused on */
    time_t now = time(NULL);
    int forgot = 0, kept_n = 0;
    pthread_mutex_lock(&g_records_lock);
    for (int i = 0; i < g_records_n; i++) {
        struct record r = g_records[i];
        if (r.kept_at && now - r.kept_at <= seconds) {
            record_clear(&g_records[i]);
            forgot++;
        } else {
            g_records[kept_n++] = r;
        }
    }
    memset(g_records + kept_n, 0, (size_t)(g_records_n - kept_n) * sizeof g_records[0]);
    g_records_n = kept_n;
    if (forgot) {
        g_records_dirty = 1;
        if (records_save() == 0)
            g_records_dirty = 0;
    }
    pthread_mutex_unlock(&g_records_lock);
    if (forgot)
        say("%d answer(s) kept in the last %u s are not kept: the engine refused the licence after them (the next start asks the real service again)", forgot, seconds);
    return (unsigned)forgot;
}

void standin_counts(unsigned *led, unsigned *exchanges, unsigned *replayed, unsigned *recorded) {
    pthread_mutex_lock(&g_count_lock);
    if (led)
        *led = g_led;
    if (exchanges)
        *exchanges = g_exchanges;
    if (replayed)
        *replayed = g_replayed_n;
    if (recorded)
        *recorded = g_recorded_n;
    pthread_mutex_unlock(&g_count_lock);
}
