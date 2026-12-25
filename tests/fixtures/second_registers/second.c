/* The second result register (r1) after a call, as GCC -O2 compiles it. */
#include <stdint.h>
#include <string.h>

#define LOCAL static __attribute__((noinline, noclone))

struct stream {
    int32_t mode;
    int32_t width;
    uint64_t total;
    double ratio;
};

/* Writes r0 and r3 only: GCC keeps the caller's r1 over a call of it. */
LOCAL int broken(const struct stream *s) { return s == 0 || s->mode != 3; }

__attribute__((noinline)) int set_width(struct stream *s, int width) {
    if (broken(s))
        return -2;
    s->width = width;
    return 0;
}

/* Two levels, neither of which writes r1. */
LOCAL int inner(int v) { return v * 3; }
LOCAL int outer(int v) { return inner(v) + 1; }
__attribute__((noinline)) int through_two(int v, int w) { return outer(v) + w; }

/* Kept over two calls before it is used, the second time as an argument. */
LOCAL int twice(int v) { return v * 2; }
LOCAL int product(int a, int b) { return a * b; }
__attribute__((noinline)) int over_two(int v, int w) { return inner(twice(v)) + w; }
__attribute__((noinline)) int as_argument(int v, int w) { return product(twice(v), w) + 1; }

/* A result in r0 and r1. */
LOCAL uint64_t total(const struct stream *s) { return s->total + 1; }
__attribute__((noinline)) uint32_t high_half(const struct stream *s) { return total(s) >> 32; }

/* The same, handed over from floating-point code: vmov r0, r1, d0. */
LOCAL __attribute__((pcs("aapcs"))) double ratio(const struct stream *s, int n) {
    return s->ratio * n;
}
__attribute__((noinline)) uint32_t sign_of_ratio(const struct stream *s, int n) {
    union { double d; uint32_t w[2]; } u;
    u.d = ratio(s, n);
    return u.w[1];
}
