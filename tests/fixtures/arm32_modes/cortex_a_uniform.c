/* A stripped ARMv7-A image, all A32, in the style of u-boot's callbacks: the
 * entry calls twenty functions by BL, and stores the address of `pointed`,
 * which it holds in a literal pool, in a variable that it later calls
 * through. No call, symbol or relocation in the stripped file reaches
 * `pointed` or names its mode. */
volatile int sink;
int (*volatile slot)(int);

#define LEAF(n) \
    __attribute__((noinline, target("arm"))) int leaf##n(int x) { return x * (n + 3) + n; }
LEAF(0) LEAF(1) LEAF(2) LEAF(3) LEAF(4) LEAF(5) LEAF(6) LEAF(7) LEAF(8) LEAF(9)
LEAF(10) LEAF(11) LEAF(12) LEAF(13) LEAF(14) LEAF(15) LEAF(16) LEAF(17) LEAF(18) LEAF(19)

__attribute__((noinline, target("arm"))) int pointed(int x) { return (x ^ 0x5a5) + 0x77; }

__attribute__((noinline, target("arm"), noreturn)) void _start(void) {
    int s = 0;
    slot = pointed;
    s += leaf0(sink) + leaf1(sink) + leaf2(sink) + leaf3(sink) + leaf4(sink);
    s += leaf5(sink) + leaf6(sink) + leaf7(sink) + leaf8(sink) + leaf9(sink);
    s += leaf10(sink) + leaf11(sink) + leaf12(sink) + leaf13(sink) + leaf14(sink);
    s += leaf15(sink) + leaf16(sink) + leaf17(sink) + leaf18(sink) + leaf19(sink);
    sink = s + slot(sink);
    for (;;) {
    }
}
