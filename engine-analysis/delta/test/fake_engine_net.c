/* Part of the fake engine of the test (run.sh writes the rest): what the test of the stand-in asks of an engine.
   The engine connects to an address through the library (the shim is between), as its HTTP library would. */
#include <errno.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

static int open_to(const char *ip, int port, int seconds) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a;
    struct timeval tv;
    if (fd < 0)
        return -errno;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_port = htons((unsigned short)port);
    inet_pton(AF_INET, ip, &a.sin_addr);
    if (connect(fd, (struct sockaddr *)&a, sizeof a) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    tv.tv_sec = seconds;
    tv.tv_usec = 0;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    return fd;
}

static long read_back(int fd, unsigned char *back, long cap) {
    long got = 0;
    while (got < cap) {
        ssize_t k = recv(fd, back + got, (size_t)(cap - got), 0);
        if (k <= 0)
            break;
        got += k;
    }
    close(fd);
    return got > 0 ? got : -ECONNRESET;
}

/* The engine connects, names a server as TLS does in its hello, and reads what comes back: the bytes, or the negative of an error */
long fake_hello_to(const char *ip, int port, const char *sni, unsigned char *back, long cap) {
    size_t nl = strlen(sni), ed = 5 + nl, el = 4 + ed, body = 43 + el, rl = 4 + body, n = 0;   /* el: what follows its field; rl: the record, head and all */
    unsigned char h[512];
    int fd = open_to(ip, port, 2), r;
    if (fd < 0)
        return fd;
    h[n++] = 22;
    h[n++] = 3;
    h[n++] = 1;
    h[n++] = (unsigned char)(rl >> 8);
    h[n++] = (unsigned char)rl;
    h[n++] = 1;
    h[n++] = (unsigned char)(body >> 16);                              /* the handshake message's length: its body's */
    h[n++] = (unsigned char)(body >> 8);
    h[n++] = (unsigned char)body;
    h[n++] = 3;
    h[n++] = 3;
    memset(h + n, 0x42, 32);
    n += 32;
    h[n++] = 0;                                                  /* no session id */
    h[n++] = 0;
    h[n++] = 2;
    h[n++] = 0xC0;
    h[n++] = 0x2B;                                               /* one cipher suite */
    h[n++] = 1;
    h[n++] = 0;                                                  /* no compression */
    h[n++] = (unsigned char)(el >> 8);
    h[n++] = (unsigned char)el;
    h[n++] = 0;
    h[n++] = 0;                                                  /* the server name */
    h[n++] = (unsigned char)(ed >> 8);
    h[n++] = (unsigned char)ed;
    h[n++] = (unsigned char)((3 + nl) >> 8);
    h[n++] = (unsigned char)(3 + nl);
    h[n++] = 0;
    h[n++] = (unsigned char)(nl >> 8);
    h[n++] = (unsigned char)nl;
    memcpy(h + n, sni, nl);
    n += nl;
    r = (int)send(fd, h, n, 0);
    if (r != (int)n) {
        close(fd);
        return -ECONNRESET;
    }
    return read_back(fd, back, cap);
}

/* The engine connects, says its say, ends its side, and reads what comes back */
long fake_say_to(const char *ip, int port, const unsigned char *data, long n, unsigned char *back, long cap) {
    int fd = open_to(ip, port, 5), r;
    if (fd < 0)
        return fd;
    r = n > 0 ? (int)send(fd, data, (size_t)n, 0) : 0;
    if (r != (int)n) {
        close(fd);
        return -ECONNRESET;
    }
    shutdown(fd, SHUT_WR);
    return read_back(fd, back, cap);
}
