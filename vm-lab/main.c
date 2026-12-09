/* vmlab - runs one program of the VM:  vmlab run FILE [arg ...]   (arguments and the result are 64-bit integers) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>
#include "vm.h"

const char *vm_strerror(int err) {
    switch (err) {
    case VM_OK: return "ok";
    case VM_ERR_IMAGE: return "not a program of this machine";
    case VM_ERR_PC: return "the program ran past its end";
    case VM_ERR_CODE: return "unknown instruction";
    case VM_ERR_STACK: return "stack";
    case VM_ERR_DIV: return "division by zero";
    case VM_ERR_BUDGET: return "the program did not finish";
    default: return "?";
    }
}

static uint8_t *read_file(const char *path, uint32_t *size) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (n <= 0) { fclose(f); return NULL; }
    uint8_t *buf = (uint8_t *)malloc((size_t)n);
    if (!buf) { fclose(f); return NULL; }
    if (fread(buf, 1, (size_t)n, f) != (size_t)n) { free(buf); fclose(f); return NULL; }
    fclose(f);
    *size = (uint32_t)n;
    return buf;
}

int main(int argc, char **argv) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s run FILE [arg ...]\n", argv[0]);
        return 2;
    }
    uint32_t size = 0;
    uint8_t *image = read_file(argv[2], &size);
    if (!image) {
        fprintf(stderr, "%s: cannot read\n", argv[2]);
        return 2;
    }
    static vm_ctx vm;
    int r = vm_load(&vm, image, size);
    if (r) {
        fprintf(stderr, "%s\n", vm_strerror(r));
        return 3;
    }
    int64_t args[VM_MAX_ARGS];
    int nargs = 0;
    for (int i = 3; i < argc && nargs < VM_MAX_ARGS; i++) {
        errno = 0;
        args[nargs++] = (int64_t)strtoll(argv[i], NULL, 0);
    }
    if (nargs != vm.nargs) {
        fprintf(stderr, "this program takes %d argument(s), %d given\n", vm.nargs, nargs);
        return 2;
    }
    int64_t result = 0;
    r = vm_run(&vm, args, nargs, &result);
    if (r) {
        fprintf(stderr, "error: %s\n", vm_strerror(r));
        return 3;
    }
    printf("%lld\n", (long long)result);
    return 0;
}
