/* zword.h: zword's C-like pseudocode as compilable C.
 *
 * zword prints C with fixed-width semantics (docs/pseudocode-semantics.md):
 * integer values use fixed widths, scalar SSE lanes use float or double,
 * infix operators appear only where C computes the exact N-bit result, and
 * every other operation is an intrinsic whose name carries the operation and
 * the widths. A register name stands for that register's value at function
 * entry; `vN` are the function's variables.
 *
 * This header gives those names meaning so the text compiles and runs:
 *
 *  - the fixed-width types, `flags_t` and the `INTn_MIN` spellings;
 *  - entry-value variables for every register name the text may read
 *    (x86-64 and AArch64), filled by zr_shim_enter() before the call;
 *  - width-generic helpers zw_* for the intrinsic families whose names
 *    carry widths (`__rotate_left32`, `__extract64_8_at8`,
 *    `__flags_x86_subtract_subtract64`, `__x86_cond_ne`, ...). A name maps
 *    to its helper by a rule of its spelling; the replay translator emits one
 *    `#define` per name the text uses (benchmarks/replay/native-replay/
 *    translate.py, ZW_FAMILIES), so the header needs no list of widths;
 *  - zw_arm_udiv32() and its siblings, the quotient of an ARM division whose
 *    divisor may be zero, called by these names in the text;
 *  - zw_effect(), the IR effects zword prints as `__kind_fields(reg=value,
 *    ...)` with results read as `.reg` or written to `&reg=var`;
 *  - stops for what zword marks as not expressible: `__opaque`,
 *    `__unknown_continuation`, `__int2c`, `__jump_indirect`, `__function_end`, unknown values. Reaching
 *    one ends the run with that reason: the text claims nothing there.
 *
 * It is written for the freestanding replay runtime (zr_runtime.h) but uses
 * nothing from it except zr_stop and the entry-state struct. */
#ifndef ZWORD_H
#define ZWORD_H

typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned long long uint64_t;
typedef signed char int8_t;
typedef short int16_t;
typedef int int32_t;
typedef long long int64_t;
typedef unsigned __int128 uint128_t;
typedef __int128 int128_t;
typedef unsigned __int128 zw_u128;
typedef unsigned long long uintptr_t;
typedef _Bool bool;
typedef unsigned long long flags_t;
/* A pointer to a function as the text calls one: unspecified parameters and
 * a 64-bit result. A slot or global that holds only functions' addresses is
 * declared with it (`extern code_ptr_t g_1400353a0;`), and a function
 * designator is stored to it without a cast (`g_1400353a0 = sub_140005460;`). */
typedef uint64_t (*code_ptr_t)();
#define true 1
#define false 0
#define INT8_MIN (-128)
#define INT16_MIN (-32768)
#define INT32_MIN (-2147483647 - 1)
#define INT64_MIN (-9223372036854775807LL - 1)
#define INT128_MIN ((int128_t)((uint128_t)1 << 127))

#define __u128(hi, lo) ((((zw_u128)(uint64_t)(hi)) << 64) | (uint64_t)(lo))

/* ------------------------------------------------------- entry registers */
static uint64_t rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15;
static uint64_t rip, fs_base, gs_base, rflags;
static bool df; /* direction flag at entry: clear, as the ABIs require */
static flags_t flags;
static uint128_t xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12,
    xmm13, xmm14, xmm15;
static uint64_t x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18,
    x19, x20, x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp, pc;
static flags_t nzcv;
static uint64_t tpidr_el0, tpidrro_el0;
/* AArch64 floating-point state at entry. The replay harness zeroes the
 * vector registers in both runs and enters with FPCR and FPSR clear. */
static uint64_t fpcr, fpsr;
/* x86 MXCSR at entry, as zword's text names it: the control fields
 * (`mxcsr`, the processor's default 0x1f80: every exception masked, round
 * to nearest) and the exception flags (`mxcsr_status`, clear). */
static uint64_t mxcsr = 0x1f80, mxcsr_status;
static uint128_t v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15, v16, v17, v18, v19,
    v20, v21, v22, v23, v24, v25, v26, v27, v28, v29, v30, v31;

static void zr_shim_enter(void) {
    const zr_u64 *g = zr_entry.gpr;
#if defined(__x86_64__)
    rax = g[0], rcx = g[1], rdx = g[2], rbx = g[3], rsp = g[4], rbp = g[5], rsi = g[6], rdi = g[7];
    r8 = g[8], r9 = g[9], r10 = g[10], r11 = g[11], r12 = g[12], r13 = g[13], r14 = g[14], r15 = g[15];
    rip = zr_entry.pc, fs_base = zr_entry.fs_base, gs_base = zr_entry.gs_base;
#else
    uint64_t *x[31] = {&x0, &x1, &x2, &x3, &x4, &x5, &x6, &x7, &x8, &x9, &x10, &x11, &x12, &x13, &x14, &x15,
                       &x16, &x17, &x18, &x19, &x20, &x21, &x22, &x23, &x24, &x25, &x26, &x27, &x28, &x29, &x30};
    for (int i = 0; i < 31; i++) *x[i] = g[i];
    sp = g[31], pc = zr_entry.pc;
#endif
}

/* --------------------------------------------------------- value helpers */
static inline zw_u128 zw_mask(int bits) {
    return bits >= 128 ? ~(zw_u128)0 : (((zw_u128)1 << bits) - 1);
}
static inline zw_u128 zw_sign(int bits, zw_u128 v) {
    v &= zw_mask(bits);
    if (bits < 128 && (v >> (bits - 1)) & 1) v |= ~zw_mask(bits);
    return v;
}
/* 128-bit unsigned division by shift and subtract (no runtime library). */
static zw_u128 zw_udivmod(zw_u128 n, zw_u128 d, zw_u128 *rem) {
    zw_u128 q = 0, r = 0;
    for (int i = 127; i >= 0; i--) {
        r = (r << 1) | ((n >> i) & 1);
        if (r >= d) {
            r -= d;
            q |= (zw_u128)1 << i;
        }
    }
    if (rem) *rem = r;
    return q;
}
static unsigned zw_count_mod(zw_u128 count, int bits) {
    zw_u128 r;
    zw_udivmod(count, (zw_u128)bits, &r);
    return (unsigned)r;
}

enum {
    ZW_OP_ADD, ZW_OP_SUBTRACT, ZW_OP_MULTIPLY, ZW_OP_XOR, ZW_OP_AND, ZW_OP_OR, ZW_OP_SHIFT_LEFT,
    ZW_OP_SHIFT_RIGHT, ZW_OP_SHIFT_ARITHMETIC_RIGHT, ZW_OP_ROTATE_RIGHT, ZW_OP_X86_SHIFT_LEFT,
    ZW_OP_X86_SHIFT_RIGHT, ZW_OP_X86_SHIFT_ARITHMETIC_RIGHT, ZW_OP_ROTATE_LEFT, ZW_OP_X86_BIT_FIELD_EXTRACT,
    ZW_OP_X86_ZERO_HIGH_BITS, ZW_OP_BIT_DEPOSIT, ZW_OP_BIT_EXTRACT
};

/* The IR's binary operators (src/ir.rs BinaryOp) at `bits`. Plain shifts
 * and rotates are width-limited: a count at or above the width gives zero
 * (sign fill for the arithmetic shift); rotates take the count modulo the
 * width; the x86 shifts mask the count to 6 bits at 64 and 5 bits
 * otherwise first. */
static zw_u128 zw_bin(int op, int bits, zw_u128 a, zw_u128 b) {
    zw_u128 m = zw_mask(bits), r = 0;
    a &= m;
    zw_u128 count = b;
    switch (op) {
    case ZW_OP_ADD: r = a + b; break;
    case ZW_OP_SUBTRACT: r = a - b; break;
    case ZW_OP_MULTIPLY: r = a * b; break;
    case ZW_OP_XOR: r = a ^ b; break;
    case ZW_OP_AND: r = a & b; break;
    case ZW_OP_OR: r = a | b; break;
    case ZW_OP_X86_SHIFT_LEFT: count &= bits == 64 ? 63 : 31; /* fall through */
    case ZW_OP_SHIFT_LEFT: r = count >= (zw_u128)bits ? 0 : a << (int)count; break;
    case ZW_OP_X86_SHIFT_RIGHT: count &= bits == 64 ? 63 : 31; /* fall through */
    case ZW_OP_SHIFT_RIGHT: r = count >= (zw_u128)bits ? 0 : a >> (int)count; break;
    case ZW_OP_X86_SHIFT_ARITHMETIC_RIGHT: count &= bits == 64 ? 63 : 31; /* fall through */
    case ZW_OP_SHIFT_ARITHMETIC_RIGHT: {
        zw_u128 s = zw_sign(bits, a);
        int c = count >= (zw_u128)bits ? bits - 1 : (int)count;
        r = (zw_u128)((int128_t)s >> c);
        break;
    }
    case ZW_OP_ROTATE_RIGHT: {
        int c = (int)zw_count_mod(count, bits);
        r = c ? (a >> c) | (a << (bits - c)) : a;
        break;
    }
    case ZW_OP_ROTATE_LEFT: {
        int c = (int)zw_count_mod(count, bits);
        r = c ? (a << c) | (a >> (bits - c)) : a;
        break;
    }
    case ZW_OP_X86_BIT_FIELD_EXTRACT: {
        int start = (int)(b & 0xff), len = (int)((b >> 8) & 0xff);
        if (start >= bits || len == 0) r = 0;
        else r = (a >> start) & zw_mask(len > 127 ? 127 : len);
        break;
    }
    case ZW_OP_X86_ZERO_HIGH_BITS: {
        int n = (int)(b & 0xff);
        r = n >= bits ? a : a & zw_mask(n);
        break;
    }
    case ZW_OP_BIT_DEPOSIT: {
        int k = 0;
        for (int i = 0; i < bits; i++)
            if ((b >> i) & 1) r |= ((a >> k++) & 1) << i;
        break;
    }
    case ZW_OP_BIT_EXTRACT: {
        int k = 0;
        for (int i = 0; i < bits; i++)
            if ((b >> i) & 1) r |= ((a >> i) & 1) << k++;
        break;
    }
    default: zr_stop("zw_bin operator");
    }
    return r & m;
}

enum { ZW_PRED_EQ, ZW_PRED_NE, ZW_PRED_ULT, ZW_PRED_ULE, ZW_PRED_UGT, ZW_PRED_UGE, ZW_PRED_SLT, ZW_PRED_SLE,
       ZW_PRED_SGT, ZW_PRED_SGE };
static bool zw_cmp(int pred, int bits, zw_u128 a, zw_u128 b) {
    zw_u128 m = zw_mask(bits);
    a &= m, b &= m;
    int128_t sa = (int128_t)zw_sign(bits, a), sb = (int128_t)zw_sign(bits, b);
    switch (pred) {
    case ZW_PRED_EQ: return a == b;
    case ZW_PRED_NE: return a != b;
    case ZW_PRED_ULT: return a < b;
    case ZW_PRED_ULE: return a <= b;
    case ZW_PRED_UGT: return a > b;
    case ZW_PRED_UGE: return a >= b;
    case ZW_PRED_SLT: return sa < sb;
    case ZW_PRED_SLE: return sa <= sb;
    case ZW_PRED_SGT: return sa > sb;
    default: return sa >= sb;
    }
}
static zw_u128 zw_not(int bits, zw_u128 a) { return ~a & zw_mask(bits); }
static zw_u128 zw_neg(int bits, zw_u128 a) { return (0 - a) & zw_mask(bits); }
static zw_u128 zw_zext(int from, int bits, zw_u128 a) { return a & zw_mask(from) & zw_mask(bits); }
static zw_u128 zw_sext(int from, int bits, zw_u128 a) { return zw_sign(from, a) & zw_mask(bits); }
/* Bits lo .. lo+bits of a `from`-bit value. */
static zw_u128 zw_extract(int from, int bits, int lo, zw_u128 a) {
    return ((a & zw_mask(from)) >> lo) & zw_mask(bits);
}
/* `into` with bits lo .. lo+width replaced by v. */
static zw_u128 zw_insert(int width, int bits, int lo, zw_u128 into, zw_u128 v) {
    zw_u128 field = zw_mask(width) << lo;
    return ((into & ~field) | ((v << lo) & field)) & zw_mask(bits);
}
static zw_u128 zw_load(int bits, zw_u128 addr) {
    if (bits % 8) zr_stop("load of a width that is not whole bytes");
    zw_u128 v = 0;
    const unsigned char *p = (const unsigned char *)(uintptr_t)(uint64_t)addr;
    for (int i = 0; i < bits / 8; i++) v |= (zw_u128)p[i] << (8 * i);
    return v;
}
static void zw_store(int bits, zw_u128 addr, zw_u128 v) {
    if (bits % 8) zr_stop("store of a width that is not whole bytes");
    unsigned char *p = (unsigned char *)(uintptr_t)(uint64_t)addr;
    for (int i = 0; i < bits / 8; i++) p[i] = (unsigned char)(v >> (8 * i));
}
/* The System V x86-64 variadic prologue, `__x86_save_vector_arguments(p, c)`
 * (source-expressions layer): when `c` holds (al, the number of vector
 * registers the caller passed, is not zero), xmm0..xmm7 as they were at
 * entry are stored from `p` on, 16 bytes each, in order. */
static void zw_save_vector_arguments(zw_u128 area, int c) {
    const uint128_t *saved[8] = {&xmm0, &xmm1, &xmm2, &xmm3, &xmm4, &xmm5, &xmm6, &xmm7};
    if (!c) return;
    for (int i = 0; i < 8; i++) zw_store(128, area + (zw_u128)(16 * i), *saved[i]);
}
static zw_u128 zw_bswap(int lane, int bits, zw_u128 a) {
    zw_u128 r = 0;
    for (int base = 0; base < bits; base += lane)
        for (int i = 0; i < lane / 8; i++)
            r |= ((a >> (base + 8 * i)) & 0xff) << (base + lane - 8 - 8 * i);
    return r & zw_mask(bits);
}
static zw_u128 zw_clz(int bits, zw_u128 a) {
    int n = 0;
    for (int i = bits - 1; i >= 0 && !((a >> i) & 1); i--) n++;
    return (zw_u128)n;
}
/* High half of the 2*bits product of two bits-wide operands. */
static zw_u128 zw_mulh(int is_signed, int bits, zw_u128 a, zw_u128 b) {
    if (bits > 64) zr_stop("multiply high above 64 bits");
    if (is_signed) {
        int128_t p = (int128_t)(int64_t)(uint64_t)zw_sign(bits, a) * (int128_t)(int64_t)(uint64_t)zw_sign(bits, b);
        return ((zw_u128)p >> bits) & zw_mask(bits);
    }
    zw_u128 p = (a & zw_mask(bits)) * (b & zw_mask(bits));
    return (p >> bits) & zw_mask(bits);
}
static zw_u128 zw_repeat(int lane, int bits, zw_u128 a) {
    zw_u128 r = 0;
    for (int i = 0; i < bits; i += lane) r |= (a & zw_mask(lane)) << i;
    return r;
}

/* ------------------------------------------------------------------ flags */
/* x86 flags are an EFLAGS image (CF 0, PF 2, AF 4, ZF 6, SF 7, OF 11);
 * AArch64 flags an NZCV image (N 31, Z 30, C 29, V 28) tagged by bit 63. */
#define ZW_A64_TAG (1ULL << 63)
/* What an x86 multiply or divide leaves undefined (Intel SDM: MUL, IMUL, DIV,
 * IDIV, "Flags Affected"): SF, ZF, AF and PF, and after a divide CF and OF
 * too. The processor's own values are not in the text, so a read stops. */
#define ZW_X86_NO_SZAP (1ULL << 62)
#define ZW_X86_NO_CO (1ULL << 61)
static void zw_x86_defined(flags_t f, flags_t read) {
    if (((f & ZW_X86_NO_SZAP) && (read & 0xd4)) || ((f & ZW_X86_NO_CO) && (read & 0x801)))
        zr_stop("read of a flag a multiply or divide leaves undefined");
}
enum { ZW_RULE_AARCH64_ADD, ZW_RULE_AARCH64_SUBTRACT, ZW_RULE_AARCH64_ADD_CARRY, ZW_RULE_AARCH64_SUBTRACT_CARRY,
       ZW_RULE_AARCH64_LOGIC, ZW_RULE_ARM32_ADD, ZW_RULE_ARM32_SUBTRACT, ZW_RULE_ARM32_LOGIC_KEEP_CV,
       ZW_RULE_ARM32_LOGIC_CLEAR_C, ZW_RULE_ARM32_LOGIC_SET_C, ZW_RULE_X86_ADD, ZW_RULE_X86_SUBTRACT,
       ZW_RULE_X86_ADD_CARRY, ZW_RULE_X86_SUBTRACT_BORROW, ZW_RULE_X86_LOGIC, ZW_RULE_X86_INCREMENT,
       ZW_RULE_X86_DECREMENT, ZW_RULE_X86_SHIFT, ZW_RULE_X86_SIGNED_MULTIPLY, ZW_RULE_X86_ROTATE,
       ZW_RULE_X86_ANDN, ZW_RULE_X86_BLSI, ZW_RULE_X86_BLSR, ZW_RULE_X86_BLSMSK, ZW_RULE_X86_BEXTR,
       ZW_RULE_X86_BZHI, ZW_RULE_X86_STORE_AH };

static int zw_parity8(zw_u128 r) {
    unsigned v = (unsigned)(r & 0xff);
    v ^= v >> 4;
    v ^= v >> 2;
    v ^= v >> 1;
    return !(v & 1);
}
static flags_t zw_x86_szp(int bits, zw_u128 r) {
    r &= zw_mask(bits);
    return (flags_t)((zw_parity8(r) << 2) | ((r == 0) << 6) | ((int)((r >> (bits - 1)) & 1) << 7));
}
static flags_t zw_a64_nz(int bits, zw_u128 r) {
    r &= zw_mask(bits);
    return ZW_A64_TAG | ((flags_t)((r >> (bits - 1)) & 1) << 31) | ((flags_t)(r == 0) << 30);
}

/* `__flags_<rule>_<op><bits>(a, b[, prev])`: the flags an operation sets by
 * the IR's FlagRule (src/ir.rs). args[1..n]. */
static flags_t zw_flags(int rule, int op, int bits, zr_u64 n, const zw_u128 *args) {
    zw_u128 m = zw_mask(bits), a = args[1] & m, b = n > 1 ? args[2] & m : 0;
    flags_t prev = n > 2 ? (flags_t)args[3] : 0;
    int cin = (int)(prev & 1);
    if (rule == ZW_RULE_X86_ADD_CARRY || rule == ZW_RULE_X86_SUBTRACT_BORROW) zw_x86_defined(prev, 1);
    zw_u128 r;
    flags_t f;
    switch (rule) {
    case ZW_RULE_X86_ADD:
    case ZW_RULE_X86_ADD_CARRY:
    case ZW_RULE_X86_INCREMENT: {
        zw_u128 c = rule == ZW_RULE_X86_ADD_CARRY ? (zw_u128)cin : 0;
        r = (a + b + c) & m;
        int cf = bits < 128 ? (int)(((a + b + c) >> bits) & 1) : (r < a || (c && r == a));
        f = zw_x86_szp(bits, r) | (flags_t)(((a ^ b ^ r) >> 4) & 1) << 4;
        f |= (flags_t)((((a ^ r) & (b ^ r)) >> (bits - 1)) & 1) << 11;
        f |= rule == ZW_RULE_X86_INCREMENT ? (prev & (1 | ZW_X86_NO_CO)) : (flags_t)cf;
        return f;
    }
    case ZW_RULE_X86_SUBTRACT:
    case ZW_RULE_X86_SUBTRACT_BORROW:
    case ZW_RULE_X86_DECREMENT: {
        zw_u128 c = rule == ZW_RULE_X86_SUBTRACT_BORROW ? (zw_u128)cin : 0;
        r = (a - b - c) & m;
        int cf = a < b + c || (c && b == m);
        f = zw_x86_szp(bits, r) | (flags_t)(((a ^ b ^ r) >> 4) & 1) << 4;
        f |= (flags_t)((((a ^ b) & (a ^ r)) >> (bits - 1)) & 1) << 11;
        f |= rule == ZW_RULE_X86_DECREMENT ? (prev & (1 | ZW_X86_NO_CO)) : (flags_t)cf;
        return f;
    }
    case ZW_RULE_X86_LOGIC:
        r = zw_bin(op, bits, a, b);
        return zw_x86_szp(bits, r);
    case ZW_RULE_X86_SHIFT: {
        int count = (int)(b & (bits == 64 ? 63 : 31));
        if (count == 0) return prev;
        r = zw_bin(op, bits, a, (zw_u128)count);
        f = zw_x86_szp(bits, r);
        int cf;
        if (op == ZW_OP_X86_SHIFT_LEFT || op == ZW_OP_SHIFT_LEFT)
            cf = count <= bits ? (int)((a >> (bits - count)) & 1) : 0;
        else if (op == ZW_OP_X86_SHIFT_RIGHT || op == ZW_OP_SHIFT_RIGHT)
            cf = count <= bits ? (int)((a >> (count - 1)) & 1) : 0;
        else
            cf = (int)((zw_sign(bits, a) >> (count - 1 < bits ? count - 1 : bits - 1)) & 1);
        f |= (flags_t)cf;
        if (count == 1) {
            int of;
            if (op == ZW_OP_X86_SHIFT_LEFT || op == ZW_OP_SHIFT_LEFT) of = (int)((r >> (bits - 1)) & 1) ^ cf;
            else if (op == ZW_OP_X86_SHIFT_RIGHT || op == ZW_OP_SHIFT_RIGHT) of = (int)((a >> (bits - 1)) & 1);
            else of = 0;
            f |= (flags_t)of << 11;
        }
        return f;
    }
    case ZW_RULE_X86_SIGNED_MULTIPLY: {
        if (bits > 64) zr_stop("signed multiply flags above 64 bits");
        int128_t p = (int128_t)(int64_t)(uint64_t)zw_sign(bits, a) * (int128_t)(int64_t)(uint64_t)zw_sign(bits, b);
        int fits = (int128_t)zw_sign(bits, (zw_u128)p) == p;
        return ZW_X86_NO_SZAP | (fits ? 0 : (1 | (1 << 11)));
    }
    case ZW_RULE_X86_ROTATE: {
        int count = (int)(b & (bits == 64 ? 63 : 31));
        if (count == 0) return prev;
        r = zw_bin(op, bits, a, (zw_u128)count);
        f = prev & ~(1 | (1 << 11) | ZW_X86_NO_CO);
        int cf = op == ZW_OP_ROTATE_LEFT ? (int)(r & 1) : (int)((r >> (bits - 1)) & 1);
        f |= (flags_t)cf;
        if ((count % bits) == 1 || count == 1) {
            int of = op == ZW_OP_ROTATE_LEFT ? (int)((r >> (bits - 1)) & 1) ^ cf
                                             : (int)(((r >> (bits - 1)) ^ (r >> (bits - 2))) & 1);
            f |= (flags_t)of << 11;
        }
        return f;
    }
    case ZW_RULE_X86_ANDN:
        r = (~a & b) & m;
        return zw_x86_szp(bits, r) & ~(flags_t)(1 << 2);
    case ZW_RULE_AARCH64_ADD:
    case ZW_RULE_AARCH64_ADD_CARRY: {
        zw_u128 c = rule == ZW_RULE_AARCH64_ADD_CARRY ? (zw_u128)((prev >> 29) & 1) : 0;
        r = (a + b + c) & m;
        f = zw_a64_nz(bits, r);
        f |= (flags_t)(((a + b + c) >> bits) & 1) << 29;
        f |= (flags_t)((((a ^ r) & (b ^ r)) >> (bits - 1)) & 1) << 28;
        return f;
    }
    case ZW_RULE_AARCH64_SUBTRACT:
    case ZW_RULE_AARCH64_SUBTRACT_CARRY: {
        /* a + ~b + carry, carry 1 for a plain subtraction. */
        zw_u128 c = rule == ZW_RULE_AARCH64_SUBTRACT_CARRY ? (zw_u128)((prev >> 29) & 1) : 1;
        zw_u128 nb = ~b & m;
        zw_u128 full = a + nb + c;
        r = full & m;
        f = zw_a64_nz(bits, r);
        f |= (flags_t)((full >> bits) & 1) << 29;
        f |= (flags_t)((((a ^ b) & (a ^ r)) >> (bits - 1)) & 1) << 28;
        return f;
    }
    case ZW_RULE_AARCH64_LOGIC:
        r = zw_bin(op, bits, a, b);
        return zw_a64_nz(bits, r);
    default:
        zr_stop("flag rule not in zword.h");
    }
}

enum { ZW_FLAG_CARRY, ZW_FLAG_PARITY, ZW_FLAG_ADJUST, ZW_FLAG_ZERO, ZW_FLAG_SIGN, ZW_FLAG_OVERFLOW, ZW_FLAG_NEGATIVE };
static bool zw_flag(int which, flags_t f) {
    if (f & ZW_A64_TAG) {
        switch (which) {
        case ZW_FLAG_NEGATIVE: case ZW_FLAG_SIGN: return (f >> 31) & 1;
        case ZW_FLAG_ZERO: return (f >> 30) & 1;
        case ZW_FLAG_CARRY: return (f >> 29) & 1;
        case ZW_FLAG_OVERFLOW: return (f >> 28) & 1;
        default: zr_stop("AArch64 flag without an x86 meaning");
        }
    }
    int bit;
    switch (which) {
    case ZW_FLAG_CARRY: bit = 0; break;
    case ZW_FLAG_PARITY: bit = 2; break;
    case ZW_FLAG_ADJUST: bit = 4; break;
    case ZW_FLAG_ZERO: bit = 6; break;
    case ZW_FLAG_SIGN: case ZW_FLAG_NEGATIVE: bit = 7; break;
    default: bit = 11; break;
    }
    zw_x86_defined(f, (flags_t)1 << bit);
    return (f >> bit) & 1;
}
enum { ZW_CC_O, ZW_CC_NO, ZW_CC_B, ZW_CC_AE, ZW_CC_E, ZW_CC_NE, ZW_CC_BE, ZW_CC_A, ZW_CC_S, ZW_CC_NS, ZW_CC_P,
       ZW_CC_NP, ZW_CC_L, ZW_CC_GE, ZW_CC_LE, ZW_CC_G };
static bool zw_x86_cond(int cc, flags_t f) {
    /* The flags each pair of conditions reads: OF; CF; ZF; CF, ZF; SF; PF;
     * SF, OF; ZF, SF, OF. */
    static const flags_t read[8] = {0x800, 0x1, 0x40, 0x41, 0x80, 0x4, 0x880, 0x8c0};
    zw_x86_defined(f, read[cc >> 1]);
    int cf = f & 1, pf = (f >> 2) & 1, zf = (f >> 6) & 1, sf = (f >> 7) & 1, of = (f >> 11) & 1;
    int r;
    switch (cc >> 1) {
    case 0: r = of; break;
    case 1: r = cf; break;
    case 2: r = zf; break;
    case 3: r = cf | zf; break;
    case 4: r = sf; break;
    case 5: r = pf; break;
    case 6: r = sf != of; break;
    default: r = zf | (sf != of); break;
    }
    return (cc & 1) ? !r : r;
}
enum { ZW_ACC_EQ, ZW_ACC_NE, ZW_ACC_HS, ZW_ACC_LO, ZW_ACC_MI, ZW_ACC_PL, ZW_ACC_VS, ZW_ACC_VC, ZW_ACC_HI,
       ZW_ACC_LS, ZW_ACC_GE, ZW_ACC_LT, ZW_ACC_GT, ZW_ACC_LE };
static bool zw_arm_cond(int cc, flags_t f) {
    int n = (f >> 31) & 1, z = (f >> 30) & 1, c = (f >> 29) & 1, v = (f >> 28) & 1;
    int r;
    switch (cc >> 1) {
    case 0: r = z; break;
    case 1: r = c; break;
    case 2: r = n; break;
    case 3: r = v; break;
    case 4: r = c && !z; break;
    case 5: r = n == v; break;
    default: r = !z && n == v; break;
    }
    return (cc & 1) ? !r : r;
}

/* ---------------------------------------------------------------- effects */
/* The register state an effect reads and writes, by register name. `set`
 * says which fields the text gave. */
typedef struct {
    uint64_t rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8, r9, r10, r11, r12, r13, r14, r15, flags, df;
    uint64_t x0, x1, x2, x3, x4, x5, x6, x7, x8, x9, x10, x11, x12, x13, x14, x15, x16, x17, x18, x19, x20,
        x21, x22, x23, x24, x25, x26, x27, x28, x29, x30, sp, nzcv;
    /* AArch64 floating-point control and status, and the SIMD registers an
     * effect names (`fpcr=fpcr, v0=..., &v0=v6`). */
    uint64_t fpcr, fpsr;
    zw_u128 v0, v1, v2, v3, v4, v5, v6, v7, v8, v9, v10, v11, v12, v13, v14, v15, v16, v17, v18, v19, v20,
        v21, v22, v23, v24, v25, v26, v27, v28, v29, v30, v31;
    /* The value an operation reads that is no register of its own: an AArch64
     * TIndex immediate or the source of an x86 bit count (`src=(uint32_t)v4`,
     * `src=*(uint16_t*)(rcx + 8)`). */
    uint64_t src;
    /* AArch64 PAC-LR with a constant second modifier, including zero. */
    uint64_t pc_modifier;
    /* The operands of an ARM effect whose roles its registers do not show,
     * in the instruction's order (`src1=v1, src2=v2, fpcr=fpcr` for
     * `fdiv d0, d1, d2`; `src1=x0, src2=5` for `ccmp x0, #5, ...`), each the
     * whole register or the constant, and the value and address of an
     * exclusive store (`value=x0, address=x1`). */
    zw_u128 src1, src2, src3, src4;
    uint64_t value, address;
    /* x86 SSE registers and the MXCSR state an effect names: `mxcsr` holds
     * the control fields (bits 6-15), `mxcsr_status` the exception flags
     * (bits 0-5). */
    zw_u128 xmm0, xmm1, xmm2, xmm3, xmm4, xmm5, xmm6, xmm7, xmm8, xmm9, xmm10, xmm11, xmm12, xmm13, xmm14,
        xmm15;
    uint64_t mxcsr, mxcsr_status;
    zw_u128 set;
} zw_state;
enum { ZW_rax, ZW_rcx, ZW_rdx, ZW_rbx, ZW_rsp, ZW_rbp, ZW_rsi, ZW_rdi, ZW_r8, ZW_r9, ZW_r10, ZW_r11, ZW_r12,
       ZW_r13, ZW_r14, ZW_r15, ZW_flags, ZW_df, ZW_x0, ZW_x1, ZW_x2, ZW_x3, ZW_x4, ZW_x5, ZW_x6, ZW_x7, ZW_x8, ZW_x9,
       ZW_x10, ZW_x11, ZW_x12, ZW_x13, ZW_x14, ZW_x15, ZW_x16, ZW_x17, ZW_x18, ZW_x19, ZW_x20, ZW_x21, ZW_x22,
       ZW_x23, ZW_x24, ZW_x25, ZW_x26, ZW_x27, ZW_x28, ZW_x29, ZW_x30, ZW_sp, ZW_nzcv, ZW_fpcr, ZW_fpsr,
       ZW_v0, ZW_v1, ZW_v2, ZW_v3, ZW_v4, ZW_v5, ZW_v6, ZW_v7, ZW_v8, ZW_v9, ZW_v10, ZW_v11, ZW_v12, ZW_v13,
       ZW_v14, ZW_v15, ZW_v16, ZW_v17, ZW_v18, ZW_v19, ZW_v20, ZW_v21, ZW_v22, ZW_v23, ZW_v24, ZW_v25, ZW_v26,
       ZW_v27, ZW_v28, ZW_v29, ZW_v30, ZW_v31, ZW_src, ZW_src1, ZW_src2, ZW_src3, ZW_src4, ZW_value, ZW_address,
       ZW_xmm0, ZW_xmm1, ZW_xmm2, ZW_xmm3, ZW_xmm4, ZW_xmm5,
       ZW_xmm6, ZW_xmm7, ZW_xmm8, ZW_xmm9, ZW_xmm10, ZW_xmm11, ZW_xmm12, ZW_xmm13, ZW_xmm14, ZW_xmm15, ZW_mxcsr,
       ZW_mxcsr_status, ZW_pc_modifier };
#define ZW_HAS(reg) ((zw_u128)1 << ZW_##reg)

static int zw_starts(const char *s, const char *prefix) {
    while (*prefix)
        if (*s++ != *prefix++) return 0;
    return 1;
}
static int zw_has(const char *s, const char *part) {
    for (; *s; s++)
        if (zw_starts(s, part)) return 1;
    return 0;
}
/* The width an effect's name gives: the number after the first `bits`
 * that is followed by one (`reverse_bits_bits64` is 64). */
static int zw_bits_of(const char *s) {
    for (; *s; s++)
        if (zw_starts(s, "bits") && s[4] >= '0' && s[4] <= '9') {
            int v = 0;
            for (s += 4; *s >= '0' && *s <= '9'; s++) v = v * 10 + (*s - '0');
            return v;
        }
    return 0;
}
/* The one general register the text gave besides the implicit ones. */
static uint64_t zw_operand(zw_state s, zw_u128 implicit) {
    zw_u128 other = s.set & ~(zw_u128)implicit;
    if (!other || (other & (other - 1))) zr_stop("effect operand is not one register");
    const uint64_t *regs = &s.rax;
    for (int i = 0; i < 17; i++)
        if (other == ((zw_u128)1 << i)) return regs[i];
    zr_stop("effect operand");
}

#if defined(__aarch64__)
/* AArch64 pointer authentication (FEAT_PAuth), the effects zword prints as
 * `__aarch64_pointer_auth_<key>_<op>(...)` with key ia, ib, da or db and op
 * sign, authenticate or strip (docs/pseudocode-semantics.md, "AArch64").
 * Keys are per-process system state, so the only exact meaning is the
 * instruction's own: it runs here, on the executing thread's keys, through
 * x17 (pointer) and x16 (modifier). A failed authentication stops the run:
 * the hardware traps (FEAT_FPAC) or yields a pointer that faults when used,
 * and the text claims the authenticated pointer.
 *
 * The text lists the pointer register and the modifier register, if any:
 * sp for the SP forms, another general register for the register forms.
 * With two general registers listed, each is computed as the pointer with
 * the other as modifier, so the field the text reads (`.x30`, `.x17`, ...)
 * is the instruction's result. One general register alone is the
 * zero-modifier form (PACIZA, AUTIBZ, ...) or a strip. */
static uint64_t zw_a64_pac(int key, int op, uint64_t pointer, uint64_t modifier) {
    register uint64_t x17 __asm__("x17") = pointer;
    register uint64_t x16 __asm__("x16") = modifier;
    /* 0xdac10000 | opcode << 10 | Rn << 5 | Rd, Rd = x17, Rn = x16; XPAC*
     * with Rn = 31. */
    switch (op * 4 + key) {
    case 0: __asm__ volatile(".inst 0xdac10211" : "+r"(x17) : "r"(x16)); break; /* pacia */
    case 1: __asm__ volatile(".inst 0xdac10611" : "+r"(x17) : "r"(x16)); break; /* pacib */
    case 2: __asm__ volatile(".inst 0xdac10a11" : "+r"(x17) : "r"(x16)); break; /* pacda */
    case 3: __asm__ volatile(".inst 0xdac10e11" : "+r"(x17) : "r"(x16)); break; /* pacdb */
    case 4: __asm__ volatile(".inst 0xdac11211" : "+r"(x17) : "r"(x16)); break; /* autia */
    case 5: __asm__ volatile(".inst 0xdac11611" : "+r"(x17) : "r"(x16)); break; /* autib */
    case 6: __asm__ volatile(".inst 0xdac11a11" : "+r"(x17) : "r"(x16)); break; /* autda */
    case 7: __asm__ volatile(".inst 0xdac11e11" : "+r"(x17) : "r"(x16)); break; /* autdb */
    case 8: case 9: __asm__ volatile(".inst 0xdac143f1" : "+r"(x17)); break;     /* xpaci */
    default: __asm__ volatile(".inst 0xdac147f1" : "+r"(x17)); break;            /* xpacd */
    }
    return x17;
}
/* `op` 0 sign, 1 authenticate, 2 strip, without trapping: an
 * authentication succeeds exactly when signing the stripped pointer under
 * the same key and modifier gives the pointer back (that is the check AUT*
 * makes), and its result is then the stripped pointer. Returns 0 for a
 * failed authentication. */
static int zw_a64_pac_checked(int key, int op, uint64_t pointer, uint64_t modifier, uint64_t *out) {
    if (op != 1) {
        *out = zw_a64_pac(key, op, pointer, modifier);
        return 1;
    }
    uint64_t stripped = zw_a64_pac(key, 2, pointer, 0);
    if (zw_a64_pac(key, 0, stripped, modifier) != pointer) return 0;
    *out = stripped;
    return 1;
}
static zw_state zw_a64_pointer_auth(const char *name, zw_state s) {
    /* zw_a64_pac takes at most one modifier. Never discard the signing PC
     * and sign or authenticate with just SP. */
    if (s.set & ZW_HAS(pc_modifier)) zr_stop("pointer authentication with PC modifier");
    const char *rest = name + sizeof("aarch64_pointer_auth_") - 1;
    int key = zw_starts(rest, "ia_") ? 0 : zw_starts(rest, "ib_") ? 1 : zw_starts(rest, "da_") ? 2
            : zw_starts(rest, "db_") ? 3 : -1;
    if (key < 0) zr_stop(name);
    rest += 3;
    int op = zw_starts(rest, "sign") ? 0 : zw_starts(rest, "authenticate") ? 1 : zw_starts(rest, "strip") ? 2 : -1;
    if (op < 0) zr_stop(name);
    zw_state o = s;
    uint64_t *regs = &o.x0;
    const uint64_t *in = &s.x0;
    int listed[31], count = 0;
    for (int i = 0; i < 31; i++)
        if (s.set & ((zw_u128)1 << (ZW_x0 + i))) listed[count++] = i;
    int with_sp = (s.set & ZW_HAS(sp)) != 0;
    if (count == 1) {
        uint64_t modifier = with_sp ? s.sp : 0;
        if (!zw_a64_pac_checked(key, op, in[listed[0]], modifier, &regs[listed[0]]))
            zr_stop("pointer authentication fails");
    } else if (count == 2 && !with_sp) {
        /* Which register is the pointer is not in the text: both orders are
         * computed, and an authentication fails in at most the order the
         * text does not read. Both failing is a failed check. */
        int first = zw_a64_pac_checked(key, op, in[listed[0]], in[listed[1]], &regs[listed[0]]);
        int second = zw_a64_pac_checked(key, op, in[listed[1]], in[listed[0]], &regs[listed[1]]);
        if (!first && !second) zr_stop("pointer authentication fails");
    } else {
        zr_stop("pointer authentication operands");
    }
    return o;
}
#endif

/* The one AArch64 general register the text gave. */
static uint64_t zw_a64_operand(zw_state s) {
    zw_u128 regs = s.set & ((zw_u128)((1ULL << 31) - 1) << ZW_x0);
    if (!regs || (regs & (regs - 1))) zr_stop("effect operand is not one register");
    const uint64_t *x = &s.x0;
    for (int i = 0; i < 31; i++)
        if (regs == ((zw_u128)1 << (ZW_x0 + i))) return x[i];
    zr_stop("effect operand");
}

/* An effect with one destination register: the text names the destination
 * only where it reads the result (`.rcx`, `.x1`), so every general-register
 * field of the result holds the destination's value. */
static zw_state zw_one_result(zw_state o, uint64_t value) {
    uint64_t *x86 = &o.rax;
    for (int i = 0; i < 16; i++) x86[i] = value;
    uint64_t *a64 = &o.x0;
    for (int i = 0; i < 31; i++) a64[i] = value;
    return o;
}

/* RBIT (IR Aarch64ReverseBits) at 32 and 64 bits of the source register the
 * text gives; a 32-bit result clears the upper half. */
static zw_state zw_a64_reverse_bits(int bits, zw_state s) {
    uint64_t v = zw_a64_operand(s), r = 0;
    if (bits != 32 && bits != 64) zr_stop("reverse bits width");
    for (int i = 0; i < bits; i++)
        if ((v >> i) & 1) r |= 1ULL << (bits - 1 - i);
    return zw_one_result(s, r);
}

/* The x86 bit scans and counts (IR X86BitCount), as the Intel SDM defines
 * them: `x86_bit_count_<op>_bits<N>(src=<source>[, <root>=<prior>])`.
 * The source is `src`, already the N-bit value read (a register narrowed to
 * N bits or a memory read); a 16-bit destination keeps bits 16-63 of its
 * root, whose prior value is the one other register given; a 32-bit one
 * clears bits 32-63. Flags (EFLAGS image): BSF/BSR set ZF for a zero
 * source; POPCNT clears OF, SF, AF, CF and PF and sets ZF for a zero
 * source; LZCNT/TZCNT set CF for a zero source and ZF for a zero count.
 * Flags the SDM leaves undefined are 0. A BSF or BSR of zero leaves its
 * destination undefined, which the text cannot give: it stops. A name
 * without a width, or without `src`, has no input in the text: it stops
 * (the form batch 5 printed, `x86_bit_count_population(rcx=...)`). */
static zw_state zw_x86_bit_count(const char *name, int bits, zw_state s) {
    if ((bits != 16 && bits != 32 && bits != 64) || !(s.set & ZW_HAS(src)))
        zr_stop("x86 bit count: the text gives neither the operand width nor the source");
    const char *op = name + sizeof("x86_bit_count_") - 1;
    uint64_t v = s.src & (uint64_t)zw_mask(bits), r = 0;
    flags_t f = 0;
    int lead = 0, trail = 0;
    while (lead < bits && !((v >> (bits - 1 - lead)) & 1)) lead++;
    while (trail < bits && !((v >> trail) & 1)) trail++;
    if (zw_starts(op, "forward_scan_") || zw_starts(op, "reverse_scan_")) {
        if (v == 0) zr_stop("x86 bit scan of zero: the destination is undefined");
        r = zw_starts(op, "forward_scan_") ? (uint64_t)trail : (uint64_t)(bits - 1 - lead);
    } else if (zw_starts(op, "population_")) {
        for (int i = 0; i < bits; i++) r += (v >> i) & 1;
        f = (flags_t)(v == 0) << 6;
    } else if (zw_starts(op, "leading_zeros_") || zw_starts(op, "trailing_zeros_")) {
        r = zw_starts(op, "leading_zeros_") ? (uint64_t)lead : (uint64_t)trail;
        f = (flags_t)(v == 0) | (flags_t)(r == 0) << 6;
    } else {
        zr_stop("x86 bit count operation");
    }
    if (zw_starts(op, "forward_scan_") || zw_starts(op, "reverse_scan_")) f = 0;
    if (bits == 16) r = (zw_operand(s, ZW_HAS(src)) & ~(uint64_t)0xffff) | r;
    zw_state o = zw_one_result(s, r);
    o.flags = f;
    return o;
}

/* Single-precision VFP and SSE inputs retain their representation. */
static inline uint32_t zw_bits32(float x) {
    uint32_t bits;
    memcpy(&bits, &x, sizeof(bits));
    return bits;
}

#if defined(__x86_64__)
/* x86 SSE scalar floating point (IR X86Float), printed as
 * `x86_float_bits<N>[_integer_bits<M>]_<op>(xmmK=<prior>, mxcsr=<control>,
 * [mxcsr_status=<flags>,] src=<source>)`: the one XMM register given is the
 * register whose low lane is the left operand and whose other lanes the
 * result keeps; `src` holds the source's bits (an XMM low lane, a general
 * register or a memory read). The instruction itself runs here under the
 * given MXCSR, so rounding, DAZ/FTZ and the exception flags are the
 * processor's. A state with an unmasked exception would fault: it stops. */
typedef double zw_v2d __attribute__((vector_size(16)));
static zw_v2d zw_as_v2d(zw_u128 u) {
    zw_v2d v;
    memcpy(&v, &u, 16);
    return v;
}
static zw_u128 zw_from_v2d(zw_v2d v) {
    zw_u128 u;
    memcpy(&u, &v, 16);
    return u;
}
/* The number after `key` in an effect's name, or 0. */
static int zw_number_after(const char *s, const char *key) {
    for (; *s; s++)
        if (zw_starts(s, key)) {
            const char *k = key;
            while (*k) k++, s++;
            int v = 0;
            for (; *s >= '0' && *s <= '9'; s++) v = v * 10 + (*s - '0');
            return v;
        }
    return 0;
}
static zw_state zw_x86_float(const char *name, zw_state s) {
    int bits = zw_bits_of(name), ibits = zw_number_after(name, "integer_bits");
    const zw_u128 *x = &s.xmm0;
    zw_u128 given = s.set & ((zw_u128)0xffff << ZW_xmm0);
    int dst = -1;
    for (int i = 0; i < 16; i++)
        if (given == ((zw_u128)1 << (ZW_xmm0 + i))) dst = i;
    int to_int = zw_has(name, "_to_signed");
    if ((bits != 32 && bits != 64) || !(s.set & ZW_HAS(src)) || (!to_int && dst < 0) || (to_int && given))
        zr_stop("x86 float: the text does not give the operands");
    uint64_t control = (s.set & ZW_HAS(mxcsr)) ? s.mxcsr : mxcsr;
    uint64_t status = (s.set & ZW_HAS(mxcsr_status)) ? s.mxcsr_status : 0;
    if ((control & 0x1f80) != 0x1f80) zr_stop("x86 float with unmasked MXCSR exceptions");
    uint32_t csr = (uint32_t)((control & 0xffc0) | (status & 0x3f)), saved, after;
    /* The source in the low lane: 32 bits of a single-precision value or of
     * a 32-bit integer, 64 bits otherwise. */
    int source_bits = zw_has(name, "_from_signed") ? ibits : zw_has(name, "_widen") ? 32
                      : zw_has(name, "_narrow") ? 64 : bits;
    uint64_t source = source_bits == 32 ? (s.src & 0xffffffffULL) : s.src;
    zw_v2d a = zw_as_v2d(dst >= 0 ? x[dst] : 0);
    zw_v2d b = zw_as_v2d((zw_u128)source);
    uint64_t integer = 0;
    unsigned char zf = 0, pf = 0, cf = 0;
    int compare = 0, known = 1;
    __asm__ volatile("stmxcsr %0" : "=m"(saved));
    __asm__ volatile("ldmxcsr %0" : : "m"(csr));
#define ZW_SSE(op) __asm__ volatile(op " %1, %0" : "+x"(a) : "x"(b))
#define ZW_CMP(op) __asm__ volatile(op " %3, %4" : "=@ccz"(zf), "=@ccp"(pf), "=@ccc"(cf) : "x"(b), "x"(a))
#define ZW_TO_INT(op, type) do { type r_; __asm__ volatile(op " %1, %0" : "=r"(r_) : "x"(b)); integer = r_; } while (0)
    if (zw_has(name, "_add")) { if (bits == 64) ZW_SSE("addsd"); else ZW_SSE("addss"); }
    else if (zw_has(name, "_subtract")) { if (bits == 64) ZW_SSE("subsd"); else ZW_SSE("subss"); }
    else if (zw_has(name, "_multiply")) { if (bits == 64) ZW_SSE("mulsd"); else ZW_SSE("mulss"); }
    else if (zw_has(name, "_divide")) { if (bits == 64) ZW_SSE("divsd"); else ZW_SSE("divss"); }
    else if (zw_has(name, "_minimum")) { if (bits == 64) ZW_SSE("minsd"); else ZW_SSE("minss"); }
    else if (zw_has(name, "_maximum")) { if (bits == 64) ZW_SSE("maxsd"); else ZW_SSE("maxss"); }
    else if (zw_has(name, "_square_root")) { if (bits == 64) ZW_SSE("sqrtsd"); else ZW_SSE("sqrtss"); }
    else if (zw_has(name, "_widen") && bits == 64) ZW_SSE("cvtss2sd");
    else if (zw_has(name, "_narrow") && bits == 32) ZW_SSE("cvtsd2ss");
    else if (zw_has(name, "_compare_unordered")) {
        compare = 1;
        if (bits == 64) ZW_CMP("ucomisd"); else ZW_CMP("ucomiss");
    } else if (zw_has(name, "_compare_ordered")) {
        compare = 1;
        if (bits == 64) ZW_CMP("comisd"); else ZW_CMP("comiss");
    } else if (zw_has(name, "_from_signed") && ibits == 32) {
        uint32_t v = (uint32_t)source;
        if (bits == 64) __asm__ volatile("cvtsi2sdl %1, %0" : "+x"(a) : "r"(v));
        else __asm__ volatile("cvtsi2ssl %1, %0" : "+x"(a) : "r"(v));
    } else if (zw_has(name, "_from_signed") && ibits == 64) {
        uint64_t v = source;
        if (bits == 64) __asm__ volatile("cvtsi2sdq %1, %0" : "+x"(a) : "r"(v));
        else __asm__ volatile("cvtsi2ssq %1, %0" : "+x"(a) : "r"(v));
    } else if (to_int && (ibits == 32 || ibits == 64)) {
        int truncate = zw_has(name, "_truncate");
        if (ibits == 32 && bits == 64) { if (truncate) ZW_TO_INT("cvttsd2si", uint32_t); else ZW_TO_INT("cvtsd2si", uint32_t); }
        else if (ibits == 32) { if (truncate) ZW_TO_INT("cvttss2si", uint32_t); else ZW_TO_INT("cvtss2si", uint32_t); }
        else if (bits == 64) { if (truncate) ZW_TO_INT("cvttsd2si", uint64_t); else ZW_TO_INT("cvtsd2si", uint64_t); }
        else { if (truncate) ZW_TO_INT("cvttss2si", uint64_t); else ZW_TO_INT("cvtss2si", uint64_t); }
    } else {
        known = 0;
    }
#undef ZW_SSE
#undef ZW_CMP
#undef ZW_TO_INT
    __asm__ volatile("stmxcsr %0" : "=m"(after));
    __asm__ volatile("ldmxcsr %0" : : "m"(saved));
    if (!known) zr_stop(name);
    zw_state o = s;
    o.mxcsr_status = after & 0x3f;
    if (compare) {
        /* ZF, PF and CF from the comparison; OF, SF and AF cleared. */
        o.flags = (flags_t)cf | (flags_t)pf << 2 | (flags_t)zf << 6;
    } else if (to_int) {
        o = zw_one_result(o, integer);
    } else {
        zw_u128 r = zw_from_v2d(a);
        zw_u128 *ox = &o.xmm0;
        for (int i = 0; i < 16; i++) ox[i] = r;
    }
    return o;
}

/* The same SSE operations when only the scalar lane is used. Copy the
 * representation at integer boundaries, including signed zeros and NaNs.
 * The operation still runs under the supplied MXCSR. Its status flags
 * and the high lanes do not reach a reader in the scalar rendering. */
static inline float zw_as_float(uint32_t bits) {
    float x;
    memcpy(&x, &bits, sizeof(x));
    return x;
}
static inline double zw_as_double(uint64_t bits) {
    double x;
    memcpy(&x, &bits, sizeof(x));
    return x;
}
static inline uint64_t zw_bits64(double x) {
    uint64_t bits;
    memcpy(&bits, &x, sizeof(bits));
    return bits;
}
#define ZW_SCALAR_SSE(name, op, type, bits)                                          \
    static inline type name(uint64_t control, type a, type b) {                      \
        zw_state in = {.mxcsr = control, .xmm0 = zw_bits##bits(a),                   \
                       .src = zw_bits##bits(b),                                      \
                       .set = ZW_HAS(mxcsr) | ZW_HAS(xmm0) | ZW_HAS(src)};           \
        return zw_as_##type(zw_x86_float("x86_float_bits" #bits "_" #op, in).xmm0); \
    }
ZW_SCALAR_SSE(zw_addss, add, float, 32)
ZW_SCALAR_SSE(zw_subss, subtract, float, 32)
ZW_SCALAR_SSE(zw_mulss, multiply, float, 32)
ZW_SCALAR_SSE(zw_divss, divide, float, 32)
ZW_SCALAR_SSE(zw_addsd, add, double, 64)
ZW_SCALAR_SSE(zw_subsd, subtract, double, 64)
ZW_SCALAR_SSE(zw_mulsd, multiply, double, 64)
ZW_SCALAR_SSE(zw_divsd, divide, double, 64)
#undef ZW_SCALAR_SSE
#endif

/* The explicit operand of an x86 one-operand multiply or divide
 * (`x86_wide_multiply_`, `x86_divide_`), which also read RAX, and RDX for a
 * divide. Text of the explicit-operands layer (profile bit 46) gives the
 * operand as `src`, the value the instruction reads, whatever it is
 * (`src=rdx`, `src=*(uint64_t*)(rcx + 8)`), and names only those implicit
 * registers. Earlier text named every register the instruction reads, so an
 * operand that is RAX or RDX left no register of its own (`mul rdx` printed
 * `rax=..., rdx=...`) and a memory operand left only its address registers;
 * there the one general register besides RAX and RDX is taken, as before,
 * and every other form stops. An 8-bit divide takes its dividend from AX
 * alone, and a 16-bit multiply keeps the upper bits of RDX. */
static uint64_t zw_explicit_operand(zw_state s, int bits, int divide) {
    int rdx = divide ? bits != 8 : bits == 16;
    zw_u128 implicit = ZW_HAS(rax) | (rdx ? ZW_HAS(rdx) : 0);
    if ((s.set & implicit) != implicit) zr_stop("effect input is not in the text");
    if (s.set & ZW_HAS(src)) return s.src;
    return zw_operand(s, ZW_HAS(rax) | ZW_HAS(rdx));
}

/* The low and high results of a one-operand multiply or divide, each `bits`
 * wide: AL and AH, AX and DX (the other bits of RAX and RDX are kept), EAX
 * and EDX (the upper halves become 0), or RAX and RDX. */
static zw_state zw_x86_halves(zw_state o, int bits, zw_u128 low, zw_u128 high) {
    uint64_t mask = (uint64_t)zw_mask(bits), l = (uint64_t)low & mask, h = (uint64_t)high & mask;
    if (bits == 8) {
        o.rax = (o.rax & ~0xffffULL) | h << 8 | l;
    } else if (bits == 16) {
        o.rax = (o.rax & ~mask) | l;
        o.rdx = (o.rdx & ~mask) | h;
    } else {
        o.rax = l;
        o.rdx = h;
    }
    return o;
}

/* X86WideMultiply and X86Divide on the operand `src` gives, or a register
 * operand of the text before it (above), x86 string stores and moves
 * (direction flag clear), CPUID and RDTSC on an x86-64 host, AArch64 RBIT and
 * the x86 bit counts above. AArch64 MRS, MSR and
 * barriers also use this interface. The final zr_stop(name) reports them
 * because replay has no model of system registers or memory ordering. */
static zw_state zw_effect(const char *name, zw_state s) {
    zw_state o = s;
    int bits = zw_bits_of(name);
    if (zw_starts(name, "x86_bit_count_")) return zw_x86_bit_count(name, bits, s);
    /* MFENCE, LFENCE and SFENCE: one thread has nothing to order. */
    if (zw_starts(name, "mfence") || zw_starts(name, "lfence") || zw_starts(name, "sfence")) return o;
    if (zw_starts(name, "aarch64_reverse_bits_")) return zw_a64_reverse_bits(bits, s);
    int whole = bits == 8 || bits == 16 || bits == 32 || bits == 64;
    if (zw_starts(name, "x86_wide_multiply_") && whole) {
        uint64_t m = zw_explicit_operand(s, bits, 0);
        zw_u128 low, high;
        int fits;
        if (zw_has(name, "signed")) {
            int128_t p = (int128_t)(int64_t)(uint64_t)zw_sign(bits, s.rax) * (int128_t)(int64_t)(uint64_t)zw_sign(bits, m);
            low = (zw_u128)p, high = (zw_u128)p >> bits;
            fits = (int128_t)zw_sign(bits, low) == p;
        } else {
            zw_u128 p = (zw_u128)(s.rax & (uint64_t)zw_mask(bits)) * (m & (uint64_t)zw_mask(bits));
            low = p, high = p >> bits;
            fits = high == 0;
        }
        /* CF and OF: the product does not fit in the operand's width. */
        o.flags = ZW_X86_NO_SZAP | (fits ? 0 : (1 | (1 << 11)));
        return zw_x86_halves(o, bits, low, high);
    }
    if (zw_starts(name, "x86_divide_") && whole) {
        uint64_t d = zw_explicit_operand(s, bits, 1) & (uint64_t)zw_mask(bits);
        if (d == 0) zr_stop("divide by zero");
        zw_u128 upper = (bits == 8 ? s.rax >> 8 : s.rdx) & (uint64_t)zw_mask(bits);
        zw_u128 n = (upper << bits) | (s.rax & (uint64_t)zw_mask(bits));
        o.flags = ZW_X86_NO_SZAP | ZW_X86_NO_CO;
        if (zw_has(name, "signed")) {
            /* Truncating signed division of the 2*bits dividend. */
            int128_t sn = (int128_t)zw_sign(2 * bits, n);
            int128_t sd = (int128_t)zw_sign(bits, d);
            zw_u128 un = sn < 0 ? (zw_u128)0 - (zw_u128)sn : (zw_u128)sn;
            zw_u128 ud = sd < 0 ? (zw_u128)0 - (zw_u128)sd : (zw_u128)sd;
            zw_u128 ur, uq = zw_udivmod(un, ud, &ur);
            int128_t q = ((sn < 0) != (sd < 0)) ? -(int128_t)uq : (int128_t)uq;
            int128_t r = sn < 0 ? -(int128_t)ur : (int128_t)ur;
            if ((int128_t)zw_sign(bits, (zw_u128)q) != q) zr_stop("divide overflow");
            return zw_x86_halves(o, bits, (zw_u128)q, (zw_u128)r);
        }
        zw_u128 r, q = zw_udivmod(n, d, &r);
        if (q > zw_mask(bits)) zr_stop("divide overflow");
        return zw_x86_halves(o, bits, q, r);
    }
#if defined(__x86_64__)
    if (zw_starts(name, "x86_float_")) return zw_x86_float(name, s);
    if (zw_starts(name, "x86_system_cpuid")) {
        /* The host's own answer, as the original instruction gets it. */
        uint32_t a, b, c, d;
        __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"((uint32_t)s.rax), "c"((uint32_t)s.rcx));
        o.rax = a, o.rbx = b, o.rcx = c, o.rdx = d;
        return o;
    }
    if (zw_starts(name, "x86_system_rdtsc")) {
        /* The time-stamp counter is machine state: the instruction itself
         * reads it, as the original does (EDX:EAX, upper halves cleared). */
        uint32_t a, d;
        __asm__ volatile("rdtsc" : "=a"(a), "=d"(d));
        o.rax = a, o.rdx = d;
        return o;
    }
#endif
    if (zw_starts(name, "x86_string_") && (zw_has(name, "_store") || zw_has(name, "_move"))) {
        int size = bits / 8;
        int repeat = zw_has(name, "_count");
        uint64_t count = repeat ? s.rcx : 1;
        if (size < 1 || size > 8) zr_stop("string element size");
        for (uint64_t i = 0; i < count; i++) {
            if (zw_has(name, "_store"))
                memcpy((void *)(uintptr_t)o.rdi, &o.rax, (unsigned long)size);
            else {
                memmove((void *)(uintptr_t)o.rdi, (void *)(uintptr_t)o.rsi, (unsigned long)size);
                o.rsi += (uint64_t)size;
            }
            o.rdi += (uint64_t)size;
        }
        if (repeat) o.rcx = 0;
        return o;
    }
#if defined(__aarch64__)
    if (zw_starts(name, "aarch64_pointer_auth_")) return zw_a64_pointer_auth(name, s);
#endif
    zr_stop(name);
}

#define zw_unknown(name) (zr_stop("unknown value " name), (uint64_t)0)

/* A 16-byte result returned in a register pair (pair-results layer,
 * docs/pseudocode-semantics.md "Pair results"): `low` in the integer return
 * register (rax, x0), `high` in the next (rdx, x1). System V AMD64 and
 * AAPCS64 return an unsigned __int128 in the same two registers, low half
 * first, so a function declared `uint128_t` returning this value leaves
 * both halves where the original code does. */
#define zw_pair(low, high) \
    ((uint128_t)(uint64_t)(low) | (uint128_t)(uint64_t)(high) << 64)

/* --------------------------------------------------- ARM integer division */
/* The quotient of UDIV and SDIV (Arm ARM "UDIV", "SDIV"; AArch64 and ARM32,
 * with the divide-by-zero trap of the M profile off), printed by these names
 * where the function does not show that C's `/` computes it: the dividend,
 * then the divisor, each the register's bits. A zero divisor gives 0. SDIV
 * truncates toward zero and keeps the low bits of its result, so the most
 * negative value over -1 is that value again. */
static inline uint32_t zw_arm_udiv32(uint32_t n, uint32_t d) { return d == 0 ? 0 : n / d; }
static inline uint64_t zw_arm_udiv64(uint64_t n, uint64_t d) { return d == 0 ? 0 : n / d; }
static inline uint32_t zw_arm_sdiv32(uint32_t n, uint32_t d) {
    if (d == 0) return 0;
    /* By -1 is a negation, which never overflows on the bits. */
    if (d == 0xffffffffU) return 0U - n;
    return (uint32_t)((int32_t)n / (int32_t)d);
}
static inline uint64_t zw_arm_sdiv64(uint64_t n, uint64_t d) {
    if (d == 0) return 0;
    if (d == 0xffffffffffffffffULL) return 0ULL - n;
    return (uint64_t)((int64_t)n / (int64_t)d);
}

/* ------------------------------------------ arm64e pointer authentication */
/* The modifier an arm64e signed pointer from a Mach-O chained fixup is
 * signed with (docs/macho-chained-fixups.md): the 16-bit discriminator
 * alone, or, for an address-diversified slot, blended into bits 48..63 of
 * the slot address, as ptrauth_blend_discriminator() of <ptrauth.h>. */
static inline uint64_t zw_arm64e_blend(uint64_t slot, uint16_t discriminator) {
    return (slot & 0x0000ffffffffffffULL) | ((uint64_t)discriminator << 48);
}

#endif
