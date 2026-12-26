/* Run each function of forms.S and the compiled pseudocode of the same
 * function from the same random memory and registers, and compare the memory
 * they leave and the value they return. See README.md. */
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint32_t (*fn)(uint32_t, uint32_t, uint32_t, uint32_t);
struct row { const char *name; fn a, b; int result; };
uint32_t helper(uint32_t x);
uint32_t target(uint32_t *p, uint32_t a) { p[2] = a; return a ^ 0x55u; }
#define X(n, r) extern uint32_t n(uint32_t,uint32_t,uint32_t,uint32_t), z_##n(uint32_t,uint32_t,uint32_t,uint32_t);
#include "list.h"
#undef X
#define X(n, r) { #n, n, z_##n, r },
static const struct row rows[] = {
#include "list.h"
};
static uint32_t seed = 12345;
static uint32_t rnd(void) { seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5; return seed; }
int main(void) {
    int bad = 0;
    static const uint32_t pick[] = {0,1,2,5,6,0x7fffffffu,0x80000000u,0xffffffffu};
    for (unsigned i = 0; i < sizeof rows / sizeof *rows; i++) {
        unsigned fails = 0, taken = 0;
        for (int t = 0; t < 20000; t++) {
            uint32_t base[64], m1[64] __attribute__((aligned(16))), r[3];
            uint32_t out[2], mem[2][64];
            for (int k = 0; k < 64; k++) base[k] = rnd();
            base[31] = (uint32_t)(uintptr_t)target;
            for (int k = 0; k < 3; k++) r[k] = rnd() & 1 ? pick[rnd() & 7] : rnd();
            for (int side = 0; side < 2; side++) {
                memcpy(m1, base, sizeof base);
                out[side] = (side ? rows[i].b : rows[i].a)((uint32_t)(uintptr_t)&m1[32], r[0], r[1], r[2]);
                memcpy(mem[side], m1, sizeof base);
            }
            taken += memcmp(mem[0], base, sizeof base) != 0;
            if (memcmp(mem[0], mem[1], sizeof base) || (rows[i].result && out[0] != out[1])) fails++;
        }
        printf("%-14s %s fails=%u wrote=%u of 20000\n", rows[i].name, fails ? "DIFF" : "same", fails, taken);
        bad += fails != 0;
    }
    printf("functions different: %d of %u\n", bad, (unsigned)(sizeof rows / sizeof *rows));
    return bad != 0;
}
