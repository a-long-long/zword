/* Functions whose returns leave the integer return register in more than
 * one way, for the explicit-returns layer (semantic profile bit 99). The
 * images are read, never run. */
struct node {
    long value;
    struct node *next;
};

extern long note(long value);
extern void free(void *pointer);
extern char *strchr(const char *s, int c);
extern unsigned long strlen(const char *s);
long counter;
long other;
char buffer[16];

/* Every return sets the result. */
__attribute__((noinline)) long sum_list(struct node *list, long limit)
{
    long sum = 0;
    if (!list)
        return 0;
    if (limit <= 0)
        return -1;
    while (list && limit--) {
        sum += list->value;
        list = list->next;
    }
    return sum;
}

/* One return gives the first argument back as it came, behind a write of
 * `counter` that gives the path a return instruction of its own; the other
 * computes the result. On AArch64 the argument arrives in the return
 * register. */
__attribute__((noinline)) long scale_or_keep(long value, long *slot)
{
    if (!slot) {
        counter--;
        return value;
    }
    return *slot * 3;
}

/* No result in the source: one path leaves the return register as it
 * came, the other leaves what `note` returned. */
__attribute__((noinline)) void report(long *slot)
{
    if (!slot)
        return;
    note(*slot);
    counter++;
}

/* The same with three ways out. */
__attribute__((noinline)) void report_twice(long *slot, long *other)
{
    if (!slot)
        return;
    if (!other) {
        counter--;
        return;
    }
    note(*slot);
    note(*other);
    counter++;
}

/* No result in the source: one path ends behind `free`, whose prototype
 * declares no result; the other leaves what `note` returned. */
__attribute__((noinline)) void release(long *slot, void *block)
{
    if (!slot) {
        free(block);
        counter--;
        return;
    }
    note(*slot);
    counter++;
}

/* Every return gives a value, one of them the second argument. */
__attribute__((noinline)) long pick(long *slot, long fallback)
{
    if (!slot)
        return fallback;
    if (*slot < 0)
        return 0;
    return note(*slot);
}

/* No return gives a value. */
__attribute__((noinline)) void bump(long *slot)
{
    if (!slot)
        return;
    if (*slot < 0) {
        counter--;
        return;
    }
    counter += *slot;
}

/* One return hands the argument back, which the function reads nowhere
 * else; the other computes a result. On AArch64 the argument arrives in
 * the return register and the function lists no parameter. */
__attribute__((noinline)) long hand_back(long value)
{
    if (counter) {
        counter--;
        return value;
    }
    return note(7) + 1;
}

/* One return sets the result. The other returns the argument where
 * `other` is set, behind a call that makes the function keep it in a saved
 * register, and a computed value elsewhere: the two meet before the
 * return. On AArch64 the argument arrives in the return register and the
 * function reads it nowhere else. */
__attribute__((noinline)) long hand_join(long value)
{
    if (counter < 0) {
        counter = 0;
        return 5;
    }
    if (other)
        free(&other);
    else
        value = note(7) + 1;
    other++;
    return value;
}

/* No result in the source, and no caller in the image. One path ends
 * behind `free`, whose prototype declares no result, the other behind
 * `note`; a store after each call gives each path a return instruction of
 * its own. Nothing writes the result register after either call. */
__attribute__((noinline)) void settle_slot(long *slot, void *block, long *out)
{
    if (!slot) {
        free(block);
        *out = (long)out;
        return;
    }
    note(*slot);
    out[1] = (long)out;
}

/* Typed returns: one path gives the first argument back untouched, behind
 * a write of `counter` that gives it a return instruction of its own; the
 * other gives the result of `strchr`. On AArch64 the argument arrives in
 * the return register. */
__attribute__((noinline)) char *skip(char *s, long *n)
{
    char *r;
    if (!n) {
        counter--;
        return s;
    }
    *n = (long)strlen(s);
    r = strchr(s, 'a');
    n[1] = (long)n;
    return r;
}

#ifdef __x86_64__
/* One return sets the result; the other hands back what XGETBV left in
 * RAX. Zword does not model XGETBV: the instruction is opaque and RAX is
 * unknown behind it. */
__attribute__((noinline)) unsigned long feature_bits(long *slot)
{
    unsigned long low, high;
    if (!slot) {
        counter--;
        return 3;
    }
    __asm__ volatile("xgetbv" : "=a"(low), "=d"(high) : "c"(0));
    counter++;
    return low;
}
#endif

int main(void)
{
    struct node tail = {2, 0}, head = {1, &tail};
    long out = 0;
    char *found = skip(buffer, &out);
    /* `report` and `report_twice` have no caller here: a result that every
     * caller in the image ignores is dropped by another layer. */
    release(&out, &tail);
    bump(&out);
    return (int)(sum_list(&head, 2) + scale_or_keep(1, &out) + pick(&out, 3) + found[0]);
}
