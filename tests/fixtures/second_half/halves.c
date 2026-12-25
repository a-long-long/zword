/* Results of 64 bits in two registers of 32. See README.md. */
typedef unsigned long long u64;
#define ALONE __attribute__((noinline, visibility("default")))
#define OWN __attribute__((noinline, visibility("hidden")))
/* Another definition could take its place, so its callers know nothing of it. */
#define WEAK __attribute__((noinline, weak, visibility("hidden")))
volatile unsigned sink;

/* Nothing in the file calls these: the second register is left with a value
 * the function wrote, and nothing says that it is one half of the result. */
ALONE u64 open_pair(unsigned a, unsigned b) { return (u64)(a ^ b) << 32 | (a + b); }
ALONE u64 open_loaded(const u64 *at) { return *at; }
ALONE u64 open_product(unsigned a, unsigned b) { return (u64)a * b; }
ALONE long long open_signed(int a) { return a; }
/* The halves are the arguments, exchanged. */
#define JOIN (long long)((u64)(unsigned)high << 32 | (unsigned)low)
ALONE long long wide_join(int high, int low) { return JOIN; }

/* Each of these has a caller that reads the second register. */
OWN u64 read_pair(unsigned a, unsigned b) { return (u64)(a & b) << 32 | (a - b); }
OWN u64 read_loaded(const u64 *at) { return at[1]; }
OWN u64 read_product(unsigned a, unsigned b) { return (u64)(a + 1) * b; }
OWN long long read_join(int high, int low) { sink = 4; return JOIN; }
/* The high half is 0. */
WEAK u64 read_small(unsigned a, const u64 *at) { return (unsigned)*at + a; }
/* Both halves: which one the second register holds depends on the byte order. */
#define READ(call) { u64 value = (u64)(call); sink = (unsigned)(value >> 32); sink = (unsigned)value; }
ALONE void reads(unsigned a, unsigned b, const u64 *at)
{
    READ(read_pair(a, b))
    READ(read_loaded(at))
    READ(read_product(a, b))
    READ(read_join(a, b))
    READ(read_small(a, at))
}

ALONE unsigned one_loaded(const unsigned *at, unsigned b);

/* What a function hands on from one that returns two registers: the text shows
 * the first only. */
ALONE u64 hands_on(const u64 *at) { sink = 1; return read_loaded(at + 2); }
ALONE u64 hands_back(const u64 *at)
{
    u64 value = read_loaded(at + 3);
    sink = 2;
    return value;
}
ALONE unsigned hands_one(const unsigned *at) { sink = 3; return one_loaded(at + 1, 5); }

/* Results of one register. Where a division or a product leaves a value in the
 * other one, it is no part of the result. */
#ifndef NO_DIVISION
ALONE unsigned one_quotient(unsigned a, unsigned b) { return a / b; }
ALONE unsigned one_rest(unsigned a, unsigned b) { return a % b; }
#endif
ALONE unsigned one_high(unsigned a, unsigned b) { return (unsigned)((u64)a * b >> 32); }
ALONE int one_third(int a) { return a / 3; }
ALONE unsigned one_loaded(const unsigned *at, unsigned b) { return at[0] + at[1] * b; }
ALONE unsigned one_loop(const unsigned *at, unsigned count)
{
    unsigned sum = 0;
    while (count--)
        sum = sum * 33 ^ *at++;
    return sum;
}
ALONE void none(unsigned *at, unsigned a) { at[0] = a; at[1] = a + 1; }
