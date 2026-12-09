/*
 * vm.c - a small virtual machine in the style of a protected native library.
 *
 * Design (each point is something that also exists in real protected engines):
 *  - The program is an encrypted byte stream. Its keystream is chained over the CIPHERTEXT of all
 *    earlier bytes, so one changed byte corrupts everything after it, and a byte can only be read by
 *    starting from the beginning of the stream ("fetch cursor" below).
 *  - The key of a program sits obfuscated in its header; it is unmasked with constants of the VM.
 *  - The interpreter is flattened: one loop, an indirect jump through a table of handler addresses,
 *    and handlers that only set the next state (no switch, no calls between handlers).
 *  - The opcodes are arbitrary byte values; a 256-entry table maps a byte to its handler.
 *  - On AArch64 every pass of the loop runs a "bl .+4" style stub (the link register points at the
 *    next instruction for a moment), which confuses return-address based tracers.
 *  - No library is used by the VM itself; the stack and the locals live in the context.
 */
#include <stdint.h>
#include <string.h>
#include "vm.h"

#define VM_OPC_PUSHI 0x7B
#define VM_OPC_ARG   0x14
#define VM_OPC_LOAD  0xC6
#define VM_OPC_STORE 0x39
#define VM_OPC_ADD   0x52
#define VM_OPC_SUB   0xE1
#define VM_OPC_MUL   0x2D
#define VM_OPC_DIV   0x94
#define VM_OPC_MOD   0x48
#define VM_OPC_NEG   0xB3
#define VM_OPC_AND   0x61
#define VM_OPC_OR    0xD8
#define VM_OPC_XOR   0x0A
#define VM_OPC_NOT   0x85
#define VM_OPC_SHL   0x3E
#define VM_OPC_SHR   0xF2
#define VM_OPC_EQ    0x27
#define VM_OPC_NE    0x9C
#define VM_OPC_LT    0x55
#define VM_OPC_LE    0xAA
#define VM_OPC_GT    0x11
#define VM_OPC_GE    0x76
#define VM_OPC_JMP   0xCB
#define VM_OPC_JZ    0x40
#define VM_OPC_JNZ   0xBD
#define VM_OPC_POP   0x6F
#define VM_OPC_DUP   0x1E
#define VM_OPC_SWAP  0xE7
#define VM_OPC_RET   0x99

#define VM_KEY_MASK0 0x5C3A9E17B4D2F608ULL
#define VM_KEY_MASK1 0xA6E3C0F71D9B4582ULL

#if defined(__aarch64__) && defined(VM_ANTITRACE)
#define VM_ANTITRACE_STEP() __asm__ volatile("mov x16, x30\n\tbl 1f\n1:\tmov x30, x16" ::: "x16", "x30", "memory")
#else
#define VM_ANTITRACE_STEP() ((void)0)
#endif

static inline uint64_t vm_rotl(uint64_t x, unsigned r) { return (x << r) | (x >> (64 - r)); }

/* one step of the keystream: depends on the position counter (through s) and on the previous ciphertext byte */
static inline uint64_t vm_step(uint64_t s, uint8_t prev) {
    s = s * 0xD6E8FEB86659FD93ULL + 0x9E3779B97F4A7C15ULL;
    s ^= (uint64_t)prev * 0xFF51AFD7ED558CCDULL;
    s = vm_rotl(s, 31);
    s ^= s >> 29;
    return s;
}

static inline uint8_t vm_ks(uint64_t s, uint32_t i) {
    return (uint8_t)(s >> 24) ^ (uint8_t)s ^ (uint8_t)(i * 0x5B);
}

static inline int64_t vm_sext64(uint64_t v) { return (int64_t)v; }

int vm_load(vm_ctx *vm, const uint8_t *image, uint32_t size) {
    if (size < VM_HEADER_SIZE) return VM_ERR_IMAGE;
    if (memcmp(image, "KVML", 4) != 0 || image[4] != 1) return VM_ERR_IMAGE;
    vm->nargs = image[5];
    vm->nlocals = image[6];
    if (vm->nargs > VM_MAX_ARGS || vm->nlocals > VM_MAX_LOCALS) return VM_ERR_IMAGE;
    uint64_t k0 = 0, k1 = 0, iv = 0;
    for (int i = 0; i < 8; i++) k0 = (k0 << 8) | image[8 + i];
    for (int i = 0; i < 8; i++) k1 = (k1 << 8) | image[16 + i];
    for (int i = 0; i < 8; i++) iv = (iv << 8) | image[24 + i];
    vm->k0 = k0 ^ VM_KEY_MASK0;
    vm->k1 = k1 ^ VM_KEY_MASK1;
    vm->code = image + VM_HEADER_SIZE;
    vm->len = size - VM_HEADER_SIZE;
    if (vm->len == 0 || vm->len > VM_MAX_CODE) return VM_ERR_IMAGE;
    vm->iv = iv;
    return 0;
}

/* brings the decrypt cursor up to the program counter: everything before it is folded into the state */
static void vm_resync(vm_ctx *vm) {
    if (vm->pc == vm->dc) return;
    vm->dc = 0;
    vm->s = vm->k0 ^ vm->k1 ^ vm->iv;
    vm->prev = (uint8_t)(vm->iv >> 56);
    while (vm->dc < vm->pc) {
        uint8_t c = vm->code[vm->dc];
        vm->s = vm_step(vm->s, vm->prev);
        vm->prev = c;
        vm->dc++;
    }
}

static int vm_fetch8(vm_ctx *vm, uint8_t *out) {
    if (vm->pc >= vm->len) return VM_ERR_PC;
    vm_resync(vm);
    uint8_t c = vm->code[vm->pc];
    vm->s = vm_step(vm->s, vm->prev);
    *out = c ^ vm_ks(vm->s, vm->pc);
    vm->prev = c;
    vm->pc++;
    vm->dc = vm->pc;
    return 0;
}

static int vm_fetch_i32(vm_ctx *vm, int32_t *out) {
    uint8_t b[4];
    for (int i = 0; i < 4; i++) {
        int r = vm_fetch8(vm, &b[i]);
        if (r) return r;
    }
    uint32_t v = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
    *out = (int32_t)v;
    return 0;
}

/* signed LEB128 */
static int vm_fetch_varint(vm_ctx *vm, int64_t *out) {
    uint64_t result = 0;
    unsigned shift = 0;
    for (;;) {
        uint8_t b;
        int r = vm_fetch8(vm, &b);
        if (r) return r;
        if (shift < 64) result |= (uint64_t)(b & 0x7F) << shift;
        shift += 7;
        if (!(b & 0x80)) {
            if (shift < 64 && (b & 0x40)) result |= ~(0ULL) << shift;
            break;
        }
        if (shift > 70) return VM_ERR_CODE;
    }
    *out = (int64_t)result;
    return 0;
}

static inline int vm_push(vm_ctx *vm, int64_t v) {
    if (vm->sp >= VM_STACK_DEPTH) return VM_ERR_STACK;
    vm->st[vm->sp++] = (uint64_t)v;
    return 0;
}

static inline int vm_pop(vm_ctx *vm, int64_t *v) {
    if (vm->sp <= 0) return VM_ERR_STACK;
    *v = (int64_t)vm->st[--vm->sp];
    return 0;
}

enum {
    ST_FETCH = 0, ST_PUSHI, ST_ARG, ST_LOAD, ST_STORE,
    ST_ADD, ST_SUB, ST_MUL, ST_DIV, ST_MOD, ST_NEG,
    ST_AND, ST_OR, ST_XOR, ST_NOT, ST_SHL, ST_SHR,
    ST_EQ, ST_NE, ST_LT, ST_LE, ST_GT, ST_GE,
    ST_JMP, ST_JZ, ST_JNZ, ST_POP, ST_DUP, ST_SWAP, ST_RET, ST_BAD, ST_COUNT
};

static uint8_t vm_state_of[256] = {
    [VM_OPC_PUSHI] = ST_PUSHI, [VM_OPC_ARG] = ST_ARG, [VM_OPC_LOAD] = ST_LOAD, [VM_OPC_STORE] = ST_STORE,
    [VM_OPC_ADD] = ST_ADD, [VM_OPC_SUB] = ST_SUB, [VM_OPC_MUL] = ST_MUL, [VM_OPC_DIV] = ST_DIV,
    [VM_OPC_MOD] = ST_MOD, [VM_OPC_NEG] = ST_NEG, [VM_OPC_AND] = ST_AND, [VM_OPC_OR] = ST_OR,
    [VM_OPC_XOR] = ST_XOR, [VM_OPC_NOT] = ST_NOT, [VM_OPC_SHL] = ST_SHL, [VM_OPC_SHR] = ST_SHR,
    [VM_OPC_EQ] = ST_EQ, [VM_OPC_NE] = ST_NE, [VM_OPC_LT] = ST_LT, [VM_OPC_LE] = ST_LE,
    [VM_OPC_GT] = ST_GT, [VM_OPC_GE] = ST_GE, [VM_OPC_JMP] = ST_JMP, [VM_OPC_JZ] = ST_JZ,
    [VM_OPC_JNZ] = ST_JNZ, [VM_OPC_POP] = ST_POP, [VM_OPC_DUP] = ST_DUP, [VM_OPC_SWAP] = ST_SWAP,
    [VM_OPC_RET] = ST_RET,
};
/* filled once so that every byte that is not an opcode leads to the error state */
static int vm_states_ready = 0;
static void vm_init_states(void) {
    if (vm_states_ready) return;
    for (int i = 0; i < 256; i++) if (vm_state_of[i] == 0) vm_state_of[i] = ST_BAD;
    vm_states_ready = 1;
}

int vm_run(vm_ctx *vm, const int64_t *args, int nargs, int64_t *result) {
    static const void *const vm_table[ST_COUNT] = {
        &&L_FETCH, &&L_PUSHI, &&L_ARG, &&L_LOAD, &&L_STORE,
        &&L_ADD, &&L_SUB, &&L_MUL, &&L_DIV, &&L_MOD, &&L_NEG,
        &&L_AND, &&L_OR, &&L_XOR, &&L_NOT, &&L_SHL, &&L_SHR,
        &&L_EQ, &&L_NE, &&L_LT, &&L_LE, &&L_GT, &&L_GE,
        &&L_JMP, &&L_JZ, &&L_JNZ, &&L_POP, &&L_DUP, &&L_SWAP, &&L_RET, &&L_BAD,
    };
    int state = ST_FETCH;
    int err = 0;
    vm_init_states();
    uint32_t budget = VM_STEP_BUDGET;
    int64_t a, b;
    uint8_t op;
    int32_t rel;
    int32_t imm;

    vm->pc = 0;
    vm->dc = 0;
    vm->s = vm->k0 ^ vm->k1 ^ vm->iv;
    vm->prev = (uint8_t)(vm->iv >> 56);
    vm->sp = 0;
    memset(vm->locals, 0, sizeof(vm->locals));
    memset(vm->args, 0, sizeof(vm->args));
    for (int i = 0; i < nargs && i < VM_MAX_ARGS; i++) vm->args[i] = args[i];

    for (;;) {
dispatch:
        if (--budget == 0) return VM_ERR_BUDGET;
        VM_ANTITRACE_STEP();
        goto *vm_table[state];
L_FETCH:
        err = vm_fetch8(vm, &op);
        if (err) return err;
        state = vm_state_of[op];
        goto dispatch;
L_PUSHI:
        err = vm_fetch_varint(vm, &a);
        if (err) return err;
        err = vm_push(vm, a);
        if (err) return err;
        state = ST_FETCH; goto dispatch;
L_ARG:
        err = vm_fetch8(vm, &op);
        if (err) return err;
        if (op >= VM_MAX_ARGS) return VM_ERR_CODE;
        err = vm_push(vm, vm->args[op]);
        if (err) return err;
        state = ST_FETCH; goto dispatch;
L_LOAD:
        err = vm_fetch8(vm, &op);
        if (err) return err;
        if (op >= VM_MAX_LOCALS) return VM_ERR_CODE;
        err = vm_push(vm, vm->locals[op]);
        if (err) return err;
        state = ST_FETCH; goto dispatch;
L_STORE:
        err = vm_fetch8(vm, &op);
        if (err) return err;
        if (op >= VM_MAX_LOCALS) return VM_ERR_CODE;
        err = vm_pop(vm, &a);
        if (err) return err;
        vm->locals[op] = a;
        state = ST_FETCH; goto dispatch;
L_ADD:
        if ((err = vm_pop(vm, &b)) || (err = vm_pop(vm, &a))) return err;
        if ((err = vm_push(vm, (int64_t)((uint64_t)a + (uint64_t)b)))) return err;
        state = ST_FETCH; goto dispatch;
L_SUB:
        if ((err = vm_pop(vm, &b)) || (err = vm_pop(vm, &a))) return err;
        if ((err = vm_push(vm, (int64_t)((uint64_t)a - (uint64_t)b)))) return err;
        state = ST_FETCH; goto dispatch;
L_MUL:
        if ((err = vm_pop(vm, &b)) || (err = vm_pop(vm, &a))) return err;
        if ((err = vm_push(vm, (int64_t)((uint64_t)a * (uint64_t)b)))) return err;
        state = ST_FETCH; goto dispatch;
L_DIV:
        if ((err = vm_pop(vm, &b)) || (err = vm_pop(vm, &a))) return err;
        if (b == 0) return VM_ERR_DIV;
        if (a == INT64_MIN && b == -1) { if ((err = vm_push(vm, a))) return err; }
        else if ((err = vm_push(vm, a / b))) return err;
        state = ST_FETCH; goto dispatch;
L_MOD:
        if ((err = vm_pop(vm, &b)) || (err = vm_pop(vm, &a))) return err;
        if (b == 0) return VM_ERR_DIV;
        if (a == INT64_MIN && b == -1) { if ((err = vm_push(vm, 0))) return err; }
        else if ((err = vm_push(vm, a % b))) return err;
        state = ST_FETCH; goto dispatch;
L_NEG:
        if ((err = vm_pop(vm, &a))) return err;
        if ((err = vm_push(vm, (int64_t)(0 - (uint64_t)a)))) return err;
        state = ST_FETCH; goto dispatch;
L_AND:
        if ((err = vm_pop(vm, &b)) || (err = vm_pop(vm, &a))) return err;
        if ((err = vm_push(vm, (int64_t)((uint64_t)a & (uint64_t)b)))) return err;
        state = ST_FETCH; goto dispatch;
L_OR:
        if ((err = vm_pop(vm, &b)) || (err = vm_pop(vm, &a))) return err;
        if ((err = vm_push(vm, (int64_t)((uint64_t)a | (uint64_t)b)))) return err;
        state = ST_FETCH; goto dispatch;
L_XOR:
        if ((err = vm_pop(vm, &b)) || (err = vm_pop(vm, &a))) return err;
        if ((err = vm_push(vm, (int64_t)((uint64_t)a ^ (uint64_t)b)))) return err;
        state = ST_FETCH; goto dispatch;
L_NOT:
        if ((err = vm_pop(vm, &a))) return err;
        if ((err = vm_push(vm, (int64_t)(~(uint64_t)a)))) return err;
        state = ST_FETCH; goto dispatch;
L_SHL:
        if ((err = vm_pop(vm, &b)) || (err = vm_pop(vm, &a))) return err;
        if ((err = vm_push(vm, (int64_t)((uint64_t)a << ((uint64_t)b & 63))))) return err;
        state = ST_FETCH; goto dispatch;
L_SHR:
        if ((err = vm_pop(vm, &b)) || (err = vm_pop(vm, &a))) return err;
        if ((err = vm_push(vm, a >> ((uint64_t)b & 63)))) return err;
        state = ST_FETCH; goto dispatch;
L_EQ:
        if ((err = vm_pop(vm, &b)) || (err = vm_pop(vm, &a))) return err;
        if ((err = vm_push(vm, a == b))) return err;
        state = ST_FETCH; goto dispatch;
L_NE:
        if ((err = vm_pop(vm, &b)) || (err = vm_pop(vm, &a))) return err;
        if ((err = vm_push(vm, a != b))) return err;
        state = ST_FETCH; goto dispatch;
L_LT:
        if ((err = vm_pop(vm, &b)) || (err = vm_pop(vm, &a))) return err;
        if ((err = vm_push(vm, a < b))) return err;
        state = ST_FETCH; goto dispatch;
L_LE:
        if ((err = vm_pop(vm, &b)) || (err = vm_pop(vm, &a))) return err;
        if ((err = vm_push(vm, a <= b))) return err;
        state = ST_FETCH; goto dispatch;
L_GT:
        if ((err = vm_pop(vm, &b)) || (err = vm_pop(vm, &a))) return err;
        if ((err = vm_push(vm, a > b))) return err;
        state = ST_FETCH; goto dispatch;
L_GE:
        if ((err = vm_pop(vm, &b)) || (err = vm_pop(vm, &a))) return err;
        if ((err = vm_push(vm, a >= b))) return err;
        state = ST_FETCH; goto dispatch;
L_JMP:
        imm = (int32_t)vm->pc - 1;
        err = vm_fetch_i32(vm, &rel);
        if (err) return err;
        vm->pc = (uint32_t)(imm + rel);
        state = ST_FETCH; goto dispatch;
L_JZ:
        imm = (int32_t)vm->pc - 1;
        err = vm_fetch_i32(vm, &rel);
        if (err) return err;
        if ((err = vm_pop(vm, &a))) return err;
        if (a == 0) vm->pc = (uint32_t)(imm + rel);
        state = ST_FETCH; goto dispatch;
L_JNZ:
        imm = (int32_t)vm->pc - 1;
        err = vm_fetch_i32(vm, &rel);
        if (err) return err;
        if ((err = vm_pop(vm, &a))) return err;
        if (a != 0) vm->pc = (uint32_t)(imm + rel);
        state = ST_FETCH; goto dispatch;
L_POP:
        if ((err = vm_pop(vm, &a))) return err;
        state = ST_FETCH; goto dispatch;
L_DUP:
        if (vm->sp <= 0) return VM_ERR_STACK;
        a = (int64_t)vm->st[vm->sp - 1];
        if ((err = vm_push(vm, a))) return err;
        state = ST_FETCH; goto dispatch;
L_SWAP:
        if (vm->sp < 2) return VM_ERR_STACK;
        a = (int64_t)vm->st[vm->sp - 1];
        vm->st[vm->sp - 1] = vm->st[vm->sp - 2];
        vm->st[vm->sp - 2] = (uint64_t)a;
        state = ST_FETCH; goto dispatch;
L_RET:
        if ((err = vm_pop(vm, &a))) return err;
        *result = a;
        return 0;
L_BAD:
        return VM_ERR_CODE;
    }
}
