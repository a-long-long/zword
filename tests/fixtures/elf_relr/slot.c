/* `noted` returns a value that its only call ignores. Its address is in a
 * slot at an offset that is even and not a multiple of four, so a relative
 * relocation there is the only sign of the second use. */
struct __attribute__((packed)) entry {
    unsigned short kind;
    long (*handler)(long);
};
static long total;
/* First, because the program headers hold the address of the first function. */
long total_now(void) {
    return total;
}
static __attribute__((noinline)) long noted(long value) {
    total += value;
    return total * 3;
}
__attribute__((aligned(8))) const volatile struct entry handlers[2] = {{1, noted}, {2, 0}};
__attribute__((noinline)) long record(long value) {
    noted(value + 1);
    return value ^ 5;
}
