/* A 32-bit result that 64-bit arithmetic goes on with, and a choice between a
   signed and an unsigned 32-bit value for a 64-bit variable. */
#include <stdint.h>

#define N __attribute__((noinline))
#define K 0x2345678bu
/* Two readers behind the join keep it one variable. */
#define USE uint64_t *o = (uint64_t *)p; o[2] = v; o[3] = v + 1; return 0
/* Keeps the branch. */
#define KEEP __asm__ volatile("")

/* The remainder or the quotient, read as the 64-bit register it stands in. */
N uint64_t rem_times(uint32_t a, uint32_t b) { return (uint64_t)(a % b) * K; }
N uint64_t quo_times(uint32_t a, uint32_t b) { return (uint64_t)(a / b) * K; }
N uint64_t rem_plus(uint32_t a, uint32_t b) { return (uint64_t)(a % b) + 0xfffffff0u; }
N uint64_t rem_minus(uint32_t a, uint32_t b, uint32_t c) { return (uint64_t)(a % b) - c; }
N uint64_t rem_negated(uint32_t a, uint32_t b) { return -(uint64_t)(a % b); }
N uint64_t rem_inverted(uint32_t a, uint32_t b) { return ~(uint64_t)(a % b); }
N uint64_t rem_shifted(uint32_t a, uint32_t b) { return (uint64_t)(a % b) << 9; }
N uint64_t rem_by_quo(uint32_t a, uint32_t b, uint32_t c) { return (uint64_t)(a % b) * (a / c); }
N uint64_t two_rems(uint32_t a, uint32_t b, uint32_t c) { return (uint64_t)(a % b) + (a % c); }
N uint64_t signed_rem_times(int32_t a, int32_t b) { return (uint64_t)(uint32_t)(a % b) * K; }
N uint64_t signed_quo_plus(int32_t a, int32_t b) { return (uint64_t)(uint32_t)(a / b) + 0xfffffff0u; }

/* Its number alone is enough. */
N uint64_t rem_alone(uint32_t a, uint32_t b) { return a % b; }
N uint64_t rem_stored(uint32_t a, uint32_t b, uint64_t *p) { p[1] = a % b; return 0; }
N uint64_t rem_masked(uint32_t a, uint32_t b, uint64_t c) { return (uint64_t)(a % b) & c; }
N uint64_t rem_below(uint32_t a, uint32_t b, uint64_t c) { return (uint64_t)(a % b) < c; }
N uint32_t rem_narrow(uint32_t a, uint32_t b) { return (a % b) * K; }
N int64_t signed_rem(int32_t a, int32_t b) { return (int64_t)(a % b) * K; }

/* Both halves of a 32-bit product, by the instruction that has both. */
#if defined __x86_64__
#define HALVES(op) uint64_t low, high; __asm__(op " %k3" : "=a"(low), "=d"(high) : "0"((uint64_t)a), "r"(b) : "cc")
#define UNSIGNED_HALVES HALVES("mull")
#define SIGNED_HALVES HALVES("imull")
#else
#define HALVES(product) uint64_t whole = (uint64_t)(product), low = (uint32_t)whole, high = whole >> 32
#define UNSIGNED_HALVES HALVES((uint64_t)a * b)
#define SIGNED_HALVES HALVES((int64_t)(int32_t)a * (int32_t)b)
#endif
N uint64_t low_half_times(uint32_t a, uint32_t b) { UNSIGNED_HALVES; (void)high; return low * K; }
N uint64_t high_half_plus(uint32_t a, uint32_t b) { UNSIGNED_HALVES; (void)low; return high + 0xfffffff0u; }
N uint64_t signed_high_half_times(uint32_t a, uint32_t b) { SIGNED_HALVES; (void)low; return high * K; }

/* One arm is signed and narrow, the other unsigned with 32 bits. */
N uint64_t word_or_shifted(uint32_t c, uint32_t a, int32_t *p) { int64_t v; if (c & 1) { KEEP; v = *p; } else { KEEP; v = a >> 3; } USE; }
N uint64_t half_or_shifted(uint32_t c, uint32_t a, int16_t *p) { int64_t v; if (c & 1) { KEEP; v = *p; } else { KEEP; v = a >> 3; } USE; }
N uint64_t byte_or_shifted(uint32_t c, uint32_t a, int8_t *p) { int64_t v; if (c & 1) { KEEP; v = *p; } else { KEEP; v = a >> 3; } USE; }
N uint64_t shifted_or_word(uint32_t c, uint32_t a, int32_t *p) { int64_t v; if (c & 1) { KEEP; v = a >> 3; } else { KEEP; v = *p; } USE; }
N uint64_t word_or_loaded(uint32_t c, uint32_t *q, int32_t *p) { int64_t v; if (c & 1) { KEEP; v = p[1]; } else { KEEP; v = q[2]; } USE; }
N uint64_t word_or_large(uint32_t c, int32_t *p) { int64_t v; if (c & 1) { KEEP; v = *p; } else { KEEP; v = 0xfffffff0u; } USE; }
N uint64_t one_of_three(uint32_t c, uint32_t a, int32_t *p) { int64_t v; if (c & 1) { KEEP; if (c & 2) { KEEP; v = *p; } else { KEEP; v = a >> 3; } } else { KEEP; v = p[1]; } USE; }
/* Both arms are signed, or the unsigned one has fewer or more than 32 bits. */
N uint64_t word_or_word(uint32_t c, int32_t *q, int32_t *p) { int64_t v; if (c & 1) { KEEP; v = *p; } else { KEEP; v = q[1]; } USE; }
N uint64_t byte_or_half(uint32_t c, uint16_t *q, int8_t *p) { int64_t v; if (c & 1) { KEEP; v = *p; } else { KEEP; v = q[1]; } USE; }
N uint64_t word_or_whole(uint32_t c, uint64_t a, int32_t *p) { int64_t v; if (c & 1) { KEEP; v = *p; } else { KEEP; v = a; } USE; }
N uint64_t half_or_word(uint32_t c, uint32_t a, int16_t *p) { uint32_t v; if (c & 1) { KEEP; v = *p; } else { KEEP; v = a >> 3; } USE; }
