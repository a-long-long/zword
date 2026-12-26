/* Run each function of shared.c and the compiled pseudocode of it from the
 * same random memory and arguments; compare the memory and the result. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uintptr_t W;
typedef W (*fn)(W, W, W, W);
struct row { const char *name; fn a, b; int result; };
#define X(n, r) extern W n(W, W, W, W), z_##n(W, W, W, W);
#include "list.h"
#undef X
#define X(n, r) { #n, n, z_##n, r },
static const struct row rows[] = {
#include "list.h"
};
static uint64_t seed = 88172645463325252u;
static W rnd(void) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return (W)(seed >> 8); }
int main(void) {
    int bad = 0, results = 0;
    for (unsigned i = 0; i < sizeof rows / sizeof *rows; i++) {
        unsigned fails = 0;
        results += rows[i].result;
        for (int t = 0; t < 20000; t++) {
            W base[16], m[16] __attribute__((aligned(16))), r[3], out[2], mem[2][16];
            for (int k = 0; k < 16; k++) base[k] = rnd() & 1 ? 0 : rnd();
            for (int k = 0; k < 3; k++) r[k] = rnd() & 1 ? rnd() % 4 : rnd();
            for (int side = 0; side < 2; side++) {
                memcpy(m, base, sizeof base);
                out[side] = (side ? rows[i].b : rows[i].a)(r[0], (W)m, r[1], r[2]);
                memcpy(mem[side], m, sizeof base);
            }
            fails += memcmp(mem[0], mem[1], sizeof base) || (rows[i].result && out[0] != out[1]);
        }
        if (fails) printf("DIFF %s: %u of 20000\n", rows[i].name, fails), bad++;
    }
    printf("compared %u, %d with a result, different %d\n",
           (unsigned)(sizeof rows / sizeof *rows), results, bad);
    return bad != 0;
}
