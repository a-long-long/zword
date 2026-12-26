/* Built as A32. */
extern int sceImportArm(int handle);
extern int apply(unsigned index, int value);
extern int counter;
extern const char greeting[];
static int leaf_a(int v) { return v ^ 0x55; }
static int leaf_b(int v) { return v / 7; }
static int leaf_c(int v) { return sceImportArm(v) + 1; }
int (*const picks[])(int) = {leaf_a, leaf_b, leaf_c};
__attribute__((noinline)) int arm_checksum(const unsigned char *data, unsigned length) {
    unsigned sum = 0x1234;
    for (unsigned i = 0; i < length; i++) sum = (sum << 5 | sum >> 27) ^ data[i];
    return (int)(sum + counter);
}
__attribute__((noinline)) int arm_pick(int which, int value) {
    if (which == 0) return apply(1, value) + greeting[3];
    return picks[(unsigned)which % 3](value);
}
int exported_arm(int value) { return arm_pick(value, sceImportArm(value)); }
void __aeabi_unwind_cpp_pr0(void) {}
void __aeabi_unwind_cpp_pr1(void) {}
