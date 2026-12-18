/* A stand-in for Android's log header, for the test of the shim on a desktop (test/run.sh). */
#ifndef STUB_ANDROID_LOG_H
#define STUB_ANDROID_LOG_H
#include <stdarg.h>
#define ANDROID_LOG_INFO 4
#include <stdio.h>
static inline __attribute__((format(printf, 3, 4))) int __android_log_print(int prio, const char *tag, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "logcat | %s: ", tag);
    int n = vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    return n;
}
#endif
