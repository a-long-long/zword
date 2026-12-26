/* A result that callers hand on. `count1` to `count5` return a number. Each
 * is called once, by the first of a chain of one to five callers that return
 * it (`levelN_1` ... `levelN_N`), storing a flag after the call so that the
 * call is not a jump. The last of the chain has two callers: `ignoreN` calls
 * it and overwrites the result; `jumpN` ends in `jmp levelN_N`, and `_start` uses
 * what it returns. `alone` has the same chain without a `jump`: nobody reads
 * its result. */
#define KEEP __attribute__((noinline, noclone, noipa)) static
#define CLEAR(...) __asm__ volatile("xorl %%eax, %%eax\n\txorl %%edx, %%edx\n\txorps %%xmm0, %%xmm0" ::: "rax", "rdx", "xmm0")

typedef struct { long low, high; } Pair;
volatile int flag, sink;

/* The section's start, whose address the program headers hold. */
KEEP void first(void) { flag = 8; }

#define COUNT(name, by)                          \
    KEEP int name(int *p) {                      \
        int n = 0;                               \
        while (p[n]) n++;                        \
        p[0] = n;                                \
        return n * by;                           \
    }
#define UP(name, below)                          \
    KEEP int name(int *p) {                      \
        int r = below(p);                        \
        flag = 1;                                \
        return r;                                \
    }
#define ENDS(n, last)                            \
    KEEP void ignore##n(int *p) { last(p); CLEAR(); flag = 2; } \
    KEEP int jump##n(int *p) { p[1]++; return last(p); }

COUNT(count1, 3)
UP(level1_1, count1)
ENDS(1, level1_1)

COUNT(count2, 5)
UP(level2_1, count2) UP(level2_2, level2_1)
ENDS(2, level2_2)

COUNT(count3, 7)
UP(level3_1, count3) UP(level3_2, level3_1) UP(level3_3, level3_2)
ENDS(3, level3_3)

COUNT(count4, 9)
UP(level4_1, count4) UP(level4_2, level4_1) UP(level4_3, level4_2)
UP(level4_4, level4_3)
ENDS(4, level4_4)

COUNT(count5, 11)
UP(level5_1, count5) UP(level5_2, level5_1) UP(level5_3, level5_2)
UP(level5_4, level5_3) UP(level5_5, level5_4)
ENDS(5, level5_5)

COUNT(alone, 13)
UP(alone_1, alone) UP(alone_2, alone_1)
KEEP void ignore_alone(int *p) { alone_2(p); CLEAR(); flag = 2; }

/* `swap_low` replaces the first half of the pair and hands the second on. */
KEEP Pair pair(long *p) { Pair r = {p[0] * 3, p[1] * 5}; p[0] = 0; return r; }
KEEP Pair swap_low(long *p) { Pair r = pair(p); flag = 3; r.low = 7; return r; }
KEEP void ignore_pair(long *p) { swap_low(p); CLEAR(); flag = 4; }
KEEP Pair jump_pair(long *p) { p[1]++; return swap_low(p); }

/* `same` is a return alone: its argument stays in XMM0. */
KEEP double same(double x) { return x; }
KEEP void ignore_same(void) { same(1.5); CLEAR(); first(); flag = 6; }
KEEP double jump_same(double x) { flag = 7; return same(x); }

/* `relay` returns what `twice` left in XMM0, through `relay_up`. */
KEEP double twice(double x) { return x + x; }
KEEP double relay(double x) { double r = twice(x); flag = 9; return r; }
KEEP double relay_up(double x) { double r = relay(x); flag = 10; return r; }
KEEP void ignore_relay(void) { relay_up(1.5); CLEAR(); first(); flag = 11; }
KEEP double jump_relay(double x) { flag = 12; return relay_up(x); }

void _start(void) {
    int a[4] = {1, 2, 0, 0};
    long b[2] = {3, 4};
    int total = 0;
    first();
#define RUN(n) ignore##n(a); total += jump##n(a);
    RUN(1) RUN(2) RUN(3) RUN(4) RUN(5)
    ignore_alone(a);
    ignore_pair(b);
    Pair r = jump_pair(b);
    total += (int)(r.low + r.high);
    ignore_same();
    total += (int)jump_same(total);
    ignore_relay();
    total += (int)jump_relay(total);
    sink = total;
    __asm__ volatile("syscall" :: "a"(60), "D"(0));
    __builtin_unreachable();
}
