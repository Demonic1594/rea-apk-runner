#ifndef VM_H
#define VM_H
#include <stdint.h>

#define VM_HEADER_SIZE   32
#define VM_MAX_ARGS      8
#define VM_MAX_LOCALS    64
#define VM_STACK_DEPTH   256
#define VM_MAX_CODE      65536
#define VM_STEP_BUDGET   2000000u

#define VM_OK            0
#define VM_ERR_IMAGE     1
#define VM_ERR_PC        2
#define VM_ERR_CODE      3
#define VM_ERR_STACK     4
#define VM_ERR_DIV       5
#define VM_ERR_BUDGET    6

typedef struct {
    /* the program */
    const uint8_t *code;
    uint32_t len;
    uint64_t k0, k1, iv;
    /* fetch cursor: pc = next byte to fetch, dc = bytes already folded into the keystream state s */
    uint32_t pc, dc;
    uint64_t s;
    uint8_t prev;
    /* machine */
    uint64_t st[VM_STACK_DEPTH];
    int32_t sp;
    int64_t locals[VM_MAX_LOCALS];
    int64_t args[VM_MAX_ARGS];
    int nargs, nlocals;
} vm_ctx;

#ifdef __cplusplus
extern "C" {
#endif
int vm_load(vm_ctx *vm, const uint8_t *image, uint32_t size);
/* returns 0 and the program's result, or one of VM_ERR_* */
int vm_run(vm_ctx *vm, const int64_t *args, int nargs, int64_t *result);
const char *vm_strerror(int err);
#ifdef __cplusplus
}
#endif
#endif
