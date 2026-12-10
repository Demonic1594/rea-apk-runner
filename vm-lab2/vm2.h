#ifndef VM2_H
#define VM2_H
/*
 * vm2 - the runtime of the second sample pack. There is no interpreter loop here and no opcode table:
 * every instruction of a protected function is its own piece of code (a "handler") that reads its
 * fields from a byte stream, decodes them with a rolling key, does its work, and jumps to the next
 * handler through a computed address. This header only holds the state and the field decoders.
 */
#include <stdint.h>
#include <string.h>

typedef struct vm2_state vm2_state;
typedef int (*vm2_fn)(vm2_state *);

struct vm2_state {
    uint64_t K;                /* the rolling key: every decoded field is folded into it */
    const uint8_t *code;       /* the piece of the stream being read */
    uint64_t ip;               /* the fetch pointer: it runs DOWNWARD, 0 = the lowest byte */
    int64_t slot[64];          /* the variables of the function (args first, then locals, then temporaries) */
    uint64_t j[8];             /* scratch that the handlers churn */
    int64_t result;
};

typedef struct {
    const uint8_t *code;       /* a piece of the stream */
    uint32_t ip;               /* where the block starts in it */
    uint64_t key;              /* the key the block starts with */
} vm2_blk;

#if defined(__aarch64__) && defined(VM_ANTITRACE)
#define VM2_ANTITRACE() __asm__ volatile("mov x16, x30\n\tbl 1f\n1:\tmov x30, x16" ::: "x16", "x30", "memory")
#else
#define VM2_ANTITRACE() ((void)0)
#endif

static inline uint16_t vm2_le16(const uint8_t *p) { return (uint16_t)(p[0] | ((unsigned)p[1] << 8)); }
static inline uint32_t vm2_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t vm2_le64(const uint8_t *p) { return (uint64_t)vm2_le32(p) | ((uint64_t)vm2_le32(p + 4) << 32); }

static inline uint32_t vm2_ror(uint32_t x, unsigned r, unsigned bits) {
    uint32_t m = (bits == 32) ? 0xffffffffu : ((1u << bits) - 1u);
    x &= m;
    r &= bits - 1;
    return r ? ((x >> r) | (x << (bits - r))) & m : x;
}
static inline uint32_t vm2_rol(uint32_t x, unsigned r, unsigned bits) { return vm2_ror(x, (bits - (r & (bits - 1))) & (bits - 1), bits); }
static inline uint64_t vm2_ror64(uint64_t x, unsigned r) { r &= 63; return r ? (x >> r) | (x << (64 - r)) : x; }
static inline uint32_t vm2_rev32(uint32_t x) {
    return (x << 24) | ((x & 0xff00u) << 8) | ((x >> 8) & 0xff00u) | (x >> 24);
}
static inline uint64_t vm2_bswap64(uint64_t x) {
    return ((uint64_t)vm2_rev32((uint32_t)x) << 32) | vm2_rev32((uint32_t)(x >> 32));
}

/* ---- the field decoders: read (downward), XOR with the key, permute, fold into the key ---- */
static inline uint32_t vm2_f8(vm2_state *S, unsigned R, unsigned V) {
    uint32_t x;
    S->ip -= 1;
    x = S->code[S->ip];
    x ^= (uint32_t)S->K & 0xffu;
    if (V == 0) x = vm2_ror(x, R, 8);
    else if (V == 1) x = vm2_rol(x, R, 8);
    else x = vm2_ror((x - (uint32_t)(S->K >> 56)) & 0xffu, R, 8);
    x &= 0xffu;
    S->K ^= x;
    return x;
}

static inline uint32_t vm2_f16(vm2_state *S, unsigned R, unsigned V) {
    uint32_t x;
    S->ip -= 2;
    x = vm2_le16(S->code + S->ip);
    x ^= (uint32_t)S->K & 0xffffu;
    if (V == 0) x = vm2_ror(x, R, 16);
    else if (V == 1) x = vm2_rol(x, R, 16);
    else x = vm2_ror((x - (uint32_t)(S->K >> 48)) & 0xffffu, R, 16);
    x &= 0xffffu;
    S->K ^= x;
    return x;
}

static inline int32_t vm2_f32(vm2_state *S, unsigned R, unsigned V) {
    uint32_t x;
    S->ip -= 4;
    x = vm2_le32(S->code + S->ip);
    x ^= (uint32_t)S->K;
    if (V == 0) x = vm2_ror(x, R, 32);
    else if (V == 1) x = vm2_rev32(x);
    else x = vm2_rol(x, R, 32);
    S->K ^= x;
    return (int32_t)x;
}

static inline uint64_t vm2_f64(vm2_state *S, unsigned R, unsigned V) {
    uint64_t x;
    S->ip -= 8;
    x = vm2_le64(S->code + S->ip);
    x ^= S->K;
    if (V == 0) x = vm2_ror64(x, R);
    else if (V == 1) x = vm2_bswap64(x);
    else x = vm2_ror64(x, (64 - (R & 63)) & 63);
    S->K ^= x;
    return x;
}

/* the machine's arithmetic: 64-bit two's complement with wraparound */
#define VM2_ADD(a, b) ((int64_t)((uint64_t)(a) + (uint64_t)(b)))
#define VM2_SUB(a, b) ((int64_t)((uint64_t)(a) - (uint64_t)(b)))
#define VM2_MUL(a, b) ((int64_t)((uint64_t)(a) * (uint64_t)(b)))
#define VM2_SHL(a, n) ((int64_t)((uint64_t)(a) << ((uint64_t)(n) & 63)))
#define VM2_SHR(a, n) ((a) >> ((uint64_t)(n) & 63))
#define VM2_DIV(a, b) ((b) == -1 ? (int64_t)(0 - (uint64_t)(a)) : (a) / (b))   /* INT64_MIN / -1 would trap on a division instruction */
#define VM2_MOD(a, b) ((b) == -1 ? 0 : (a) % (b))

#endif
