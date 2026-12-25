/* The other unit: see gears.c. */
union load {
    long whole;
    short half[2];
};

struct axle {
    short length;
    union load load;
    const char *label;
};

long axle_total;
char axle_mark[16] = "axle";
/* Its place in the debug information is an offset in thread-local storage, by
 * a relocation that states no address. */
__thread int axle_spin = 3;

extern void axle_break(int length) __attribute__((cold, noreturn));

__attribute__((noinline)) long axle_weigh(struct axle *axle, long extra)
{
    axle_total += axle->load.whole;
    return axle_total + extra;
}

__attribute__((noinline)) const char *axle_label(struct axle *axle)
{
    return axle->length ? axle->label : axle_mark;
}

/* The call goes to .text.unlikely: a function in two ranges. */
__attribute__((noinline)) int axle_check(struct axle *checked)
{
    if (checked->length < 0)
        axle_break(checked->length);
    return checked->length * 2;
}
