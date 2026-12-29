/* Calls whose last arguments the caller only received, or got from another
   call. Built by build.sh. */
#define ALONE __attribute__((noipa, visibility("protected")))

struct sum {
    long total, seen;
};

struct text {
    const char *at;
    long length;
};

/* Reads all three of its arguments. */
ALONE void adds(struct sum *sum, const char *bytes, long count)
{
    for (long at = 0; at < count; at++)
        sum->total += bytes[at];
    sum->seen += count;
}

/* Hands on what it received as the second and the third argument. */
ALONE long hashes(long seed, const char *bytes, long count)
{
    struct sum sum = {seed, 1};
    adds(&sum, bytes, count);
    return sum.total ^ sum.seen;
}

ALONE long looks(const struct text *text)
{
    return text->at[text->length - 1];
}

/* Puts its second and its third argument into a structure of its own. */
ALONE long wraps(struct sum *sum, const char *bytes, long count)
{
    struct text text = {bytes, count};
    return looks(&text) + sum->total;
}

ALONE long wraps_all(struct sum *sums, const char *bytes, long count)
{
    return wraps(sums + 1, bytes, count) + 1;
}

/* Reads one argument. */
ALONE void clears(struct sum *sum)
{
    sum->total = 0;
    sum->seen = 0;
}

/* What it received behind the first argument is none of `clears`. */
ALONE long starts(struct sum *sums, long unused, long more)
{
    clears(sums + 1);
    return 3;
}

/* Reads the first argument and the third. */
ALONE long skips(const long *from, long unused, long at)
{
    return from[at];
}

/* Hands on both of the registers behind the first. */
ALONE long passes(const long *from, long unused, long at)
{
    return skips(from + 2, unused, at) + 1;
}

/* Reads its last argument for one kind alone. */
ALONE long takes(struct sum *to, const struct sum *from, int kind, long more)
{
    if (kind == 5 && from->seen != more)
        return 1;
    to->total = kind;
    return 0;
}

/* Returns two words. */
ALONE struct text cuts(const char *bytes, long count)
{
    while (count > 0 && bytes[count - 1] == ' ')
        count--;
    while (count > 0 && *bytes == ' ')
        bytes++, count--;
    return (struct text){bytes, count};
}

/* The third argument is the second word that `cuts` returned. */
ALONE long measures(const char *bytes, long count)
{
    struct sum sum = {0, 0};
    struct text text = cuts(bytes, count);
    adds(&sum, text.at, text.length);
    return sum.total + sum.seen;
}

/* Keeps the registers behind its two parameters for `va_arg`. */
ALONE long totals(long count, const long *weights, ...)
{
    __builtin_va_list list;
    long total = 0;
    __builtin_va_start(list, weights);
    for (long at = 0; at < count; at++)
        total += weights[at] * __builtin_va_arg(list, long);
    __builtin_va_end(list);
    return total;
}

/* Received a third argument and passes two. */
ALONE long nothing(const long *weights, const long *others, long unused)
{
    return totals(0, others) + 1;
}

/* Hands on what it received as the second argument to a function that reads
   one. */
ALONE void resets(struct sum *sum, long unused)
{
    clears(sum);
}

ALONE long resets_all(struct sum *sums, long unused)
{
    resets(sums + 1, unused);
    return 5;
}

/* Reads its second argument by moving it to the place of the first. */
ALONE void resets_other(struct sum *unused, struct sum *sum)
{
    clears(sum);
}

ALONE long resets_second(struct sum *sums, struct sum *sum)
{
    resets_other(sums + 1, sum);
    return 7;
}

/* The second argument is what it received on one path, and set on the other.
   The third is what it received on both. */
ALONE long hashes_any(long seed, const char *bytes, long count)
{
    static const char none[64] = "none";
    struct sum sum = {seed, 1};
    if (!bytes)
        bytes = none;
    adds(&sum, bytes, count);
    return sum.total - sum.seen;
}

ALONE void grows(struct sum *sum, long by)
{
    sum->seen += by;
}

/* Has a third argument for some kinds, as `open` does. The compiler keeps that
   one register for `va_arg`. */
ALONE long opens(const long *from, long kind, ...)
{
    long more = 0;
    if (kind & 64) {
        __builtin_va_list list;
        __builtin_va_start(list, kind);
        more = __builtin_va_arg(list, long);
        __builtin_va_end(list);
    }
    return from[kind] + more;
}

/* Received a third argument and passes two. */
ALONE long opens_two(const long *from, long unused, long more)
{
    return opens(from + 1, from[0]) + 1;
}

/* Reads its second argument only where the first is not zero. */
ALONE long fails(long kind, const long *more)
{
    return kind ? more[kind] : -1;
}

/* `lseek`: the kernel takes three arguments, which the instruction does not say. */
ALONE long moves_to(int file, long to, int from)
{
    register long x0 __asm__("x0") = file, x1 __asm__("x1") = to;
    register long x2 __asm__("x2") = from, x8 __asm__("x8") = 62;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    return x0;
}

/* Received six arguments and passes three. */
ALONE long moves_all(const int *files, long to, int from, long a, long b, long c)
{
    return moves_to(files[1], to, from) + 1;
}

/* Ends in a jump to `adds`, which reads the other two arguments. */
ALONE void adds_next(struct sum *sum, const char *bytes, long count)
{
    adds(sum + 1, bytes, count);
}

ALONE long asks_next(struct sum *sums, const char *bytes, long count)
{
    adds_next(sums + 1, bytes, count);
    return 9;
}

/* What only assembly shows for certain.
   writes(sum **, bytes, count): the registers are put away around a call that
   stands on one path, and brought back.
   loses(sum **, bytes, count): only the second is.
   puts_away(sum, number): stores both, and reads neither word again.
   asks_puts_away(sum, number): hands on what it received.
   asks_fails(number, number): passes zero alone.
   asks_twice(number, number): hands on what it received to `asks_fails`.
   asks_kind(sum, kind): received less than `takes` reads.
   hands_kind(sum, kind), asks_hands_kind(sum, kind): the same one call away.
   sums(words), asks_sums(words): a loop whose variable has no first value.
   counts(words): makes a system call behind a call that stands on one path.
   asks_counts(words, number): received more than it passes.
   spills(sum, number, number): puts the second and the third away around a call
   that stands on one path, computes with them, and then keeps them in its frame
   over another call.
   asks_spills(sum, number, number): hands on what it received.
   late(words, kind, ...): stores the third register for one kind, and reads it
   then, as `opens` can be compiled.
   asks_late(words, kind, number): received more than it passes.
   saves_state(words): stores all argument registers.
   asks_saves_state(words, number): received more than it passes. */
__asm__(
    ".text\n"
    ".globl writes\n"
    ".protected writes\n"
    ".type writes, %function\n"
    "writes:\n"
    "    stp x29, x30, [sp, #-48]!\n"
    "    stp x19, x20, [sp, #16]\n"
    "    str x21, [sp, #32]\n"
    "    mov x29, sp\n"
    "    ldr x19, [x0]\n"
    "    ldr x8, [x19, #8]\n"
    "    cbnz x8, 1f\n"
    "    mov x20, x1\n"
    "    mov x21, x2\n"
    "    mov x0, x19\n"
    "    mov w1, #16\n"
    "    bl grows\n"
    "    mov x1, x20\n"
    "    mov x2, x21\n"
    "1:\n"
    "    mov x0, x19\n"
    "    bl adds\n"
    "    ldr x0, [x19]\n"
    "    ldr x21, [sp, #32]\n"
    "    ldp x19, x20, [sp, #16]\n"
    "    ldp x29, x30, [sp], #48\n"
    "    ret\n"
    ".size writes, . - writes\n"
    ".globl loses\n"
    ".protected loses\n"
    ".type loses, %function\n"
    "loses:\n"
    "    stp x29, x30, [sp, #-32]!\n"
    "    stp x19, x20, [sp, #16]\n"
    "    mov x29, sp\n"
    "    ldr x19, [x0]\n"
    "    ldr x8, [x19, #8]\n"
    "    cbnz x8, 1f\n"
    "    mov x20, x1\n"
    "    mov x0, x19\n"
    "    mov w1, #16\n"
    "    bl grows\n"
    "    mov x1, x20\n"
    "1:\n"
    "    mov x0, x19\n"
    "    bl adds\n"
    "    ldr x0, [x19]\n"
    "    ldp x19, x20, [sp, #16]\n"
    "    ldp x29, x30, [sp], #32\n"
    "    ret\n"
    ".size loses, . - loses\n"
    ".globl puts_away\n"
    ".protected puts_away\n"
    ".type puts_away, %function\n"
    "puts_away:\n"
    "    stp x29, x30, [sp, #-32]!\n"
    "    mov x29, sp\n"
    "    stp x0, x1, [sp, #16]\n"
    "    bl clears\n"
    "    ldp x29, x30, [sp], #32\n"
    "    ret\n"
    ".size puts_away, . - puts_away\n"
    ".globl asks_puts_away\n"
    ".protected asks_puts_away\n"
    ".type asks_puts_away, %function\n"
    "asks_puts_away:\n"
    "    stp x29, x30, [sp, #-16]!\n"
    "    mov x29, sp\n"
    "    add x0, x0, #16\n"
    "    bl puts_away\n"
    "    mov w0, #9\n"
    "    ldp x29, x30, [sp], #16\n"
    "    ret\n"
    ".size asks_puts_away, . - asks_puts_away\n"
    ".globl asks_fails\n"
    ".protected asks_fails\n"
    ".type asks_fails, %function\n"
    "asks_fails:\n"
    "    stp x29, x30, [sp, #-16]!\n"
    "    mov x29, sp\n"
    "    mov x0, #0\n"
    "    bl fails\n"
    "    add x0, x0, #1\n"
    "    ldp x29, x30, [sp], #16\n"
    "    ret\n"
    ".size asks_fails, . - asks_fails\n"
    ".globl asks_twice\n"
    ".protected asks_twice\n"
    ".type asks_twice, %function\n"
    "asks_twice:\n"
    "    stp x29, x30, [sp, #-16]!\n"
    "    mov x29, sp\n"
    "    add x0, x0, #1\n"
    "    bl asks_fails\n"
    "    add x0, x0, #1\n"
    "    ldp x29, x30, [sp], #16\n"
    "    ret\n"
    ".size asks_twice, . - asks_twice\n"
    ".globl asks_kind\n"
    ".protected asks_kind\n"
    ".type asks_kind, %function\n"
    "asks_kind:\n"
    "    stp x29, x30, [sp, #-32]!\n"
    "    mov x29, sp\n"
    "    mov w2, w1\n"
    "    mov x1, x0\n"
    "    add x0, sp, #16\n"
    "    bl takes\n"
    "    ldp x29, x30, [sp], #32\n"
    "    ret\n"
    ".size asks_kind, . - asks_kind\n"
    ".globl hands_kind\n"
    ".protected hands_kind\n"
    ".type hands_kind, %function\n"
    "hands_kind:\n"
    "    mov w2, w1\n"
    "    mov x1, x0\n"
    "    add x0, x0, #16\n"
    "    b takes\n"
    ".size hands_kind, . - hands_kind\n"
    ".globl asks_hands_kind\n"
    ".protected asks_hands_kind\n"
    ".type asks_hands_kind, %function\n"
    "asks_hands_kind:\n"
    "    stp x29, x30, [sp, #-16]!\n"
    "    mov x29, sp\n"
    "    add x0, x0, #16\n"
    "    bl hands_kind\n"
    "    add x0, x0, #1\n"
    "    ldp x29, x30, [sp], #16\n"
    "    ret\n"
    ".size asks_hands_kind, . - asks_hands_kind\n"
    ".globl sums\n"
    ".protected sums\n"
    ".type sums, %function\n"
    "sums:\n"
    "    mov x9, #0\n"
    "    mov x10, #0\n"
    "1:\n"
    "    ldr x8, [x0], #8\n"
    "    cbz x9, 2f\n"
    "    add x10, x10, x3\n"
    "2:\n"
    "    mov x3, x8\n"
    "    add x9, x9, #1\n"
    "    cmp x9, #4\n"
    "    b.ne 1b\n"
    "    mov x0, x10\n"
    "    ret\n"
    ".size sums, . - sums\n"
    ".globl asks_sums\n"
    ".protected asks_sums\n"
    ".type asks_sums, %function\n"
    "asks_sums:\n"
    "    stp x29, x30, [sp, #-16]!\n"
    "    mov x29, sp\n"
    "    add x0, x0, #16\n"
    "    bl sums\n"
    "    add x0, x0, #1\n"
    "    ldp x29, x30, [sp], #16\n"
    "    ret\n"
    ".size asks_sums, . - asks_sums\n"
    ".globl counts\n"
    ".protected counts\n"
    ".type counts, %function\n"
    "counts:\n"
    "    stp x29, x30, [sp, #-32]!\n"
    "    str x19, [sp, #16]\n"
    "    mov x29, sp\n"
    "    mov x19, x0\n"
    "    ldr x9, [x0]\n"
    "    cbz x9, 1f\n"
    "    bl clears\n"
    "1:\n"
    "    ldr x0, [x19, #8]\n"
    "    mov x8, #57\n"
    "    svc #0\n"
    "    ldr x19, [sp, #16]\n"
    "    ldp x29, x30, [sp], #32\n"
    "    ret\n"
    ".size counts, . - counts\n"
    ".globl asks_counts\n"
    ".protected asks_counts\n"
    ".type asks_counts, %function\n"
    "asks_counts:\n"
    "    stp x29, x30, [sp, #-16]!\n"
    "    mov x29, sp\n"
    "    add x0, x0, #16\n"
    "    bl counts\n"
    "    add x0, x0, #1\n"
    "    ldp x29, x30, [sp], #16\n"
    "    ret\n"
    ".size asks_counts, . - asks_counts\n"
    ".globl spills\n"
    ".protected spills\n"
    ".type spills, %function\n"
    "spills:\n"
    "    stp x29, x30, [sp, #-64]!\n"
    "    stp x19, x20, [sp, #32]\n"
    "    str x21, [sp, #48]\n"
    "    mov x29, sp\n"
    "    mov x19, x0\n"
    "    ldr x8, [x0]\n"
    "    cbz x8, 1f\n"
    "    mov x20, x1\n"
    "    mov x21, x2\n"
    "    bl clears\n"
    "    mov x1, x20\n"
    "    mov x2, x21\n"
    "1:\n"
    "    add x9, x1, x2\n"
    "    cbz x9, 2f\n"
    "    mov x0, x19\n"
    "    stp x1, x2, [sp, #16]\n"
    "    bl clears\n"
    "    ldp x1, x2, [sp, #16]\n"
    "    sub x9, x1, x2\n"
    "2:\n"
    "    mov x0, x9\n"
    "    ldr x21, [sp, #48]\n"
    "    ldp x19, x20, [sp, #32]\n"
    "    ldp x29, x30, [sp], #64\n"
    "    ret\n"
    ".size spills, . - spills\n"
    ".globl asks_spills\n"
    ".protected asks_spills\n"
    ".type asks_spills, %function\n"
    "asks_spills:\n"
    "    stp x29, x30, [sp, #-16]!\n"
    "    mov x29, sp\n"
    "    add x0, x0, #16\n"
    "    bl spills\n"
    "    add x0, x0, #1\n"
    "    ldp x29, x30, [sp], #16\n"
    "    ret\n"
    ".size asks_spills, . - asks_spills\n"
    ".globl late\n"
    ".protected late\n"
    ".type late, %function\n"
    "late:\n"
    "    sub sp, sp, #16\n"
    "    cmp x1, #64\n"
    "    b.ne 1f\n"
    "    str x2, [sp, #8]\n"
    "    add x1, x1, x2\n"
    "1:\n"
    "    ldr x0, [x0, x1, lsl #3]\n"
    "    add sp, sp, #16\n"
    "    ret\n"
    ".size late, . - late\n"
    ".globl asks_late\n"
    ".protected asks_late\n"
    ".type asks_late, %function\n"
    "asks_late:\n"
    "    stp x29, x30, [sp, #-16]!\n"
    "    mov x29, sp\n"
    "    add x0, x0, #8\n"
    "    bl late\n"
    "    add x0, x0, #1\n"
    "    ldp x29, x30, [sp], #16\n"
    "    ret\n"
    ".size asks_late, . - asks_late\n"
    ".globl saves_state\n"
    ".protected saves_state\n"
    ".type saves_state, %function\n"
    "saves_state:\n"
    "    stp x0, x1, [x0]\n"
    "    stp x2, x3, [x0, #16]\n"
    "    stp x4, x5, [x0, #32]\n"
    "    stp x6, x7, [x0, #48]\n"
    "    ret\n"
    ".size saves_state, . - saves_state\n"
    ".globl asks_saves_state\n"
    ".protected asks_saves_state\n"
    ".type asks_saves_state, %function\n"
    "asks_saves_state:\n"
    "    stp x29, x30, [sp, #-16]!\n"
    "    mov x29, sp\n"
    "    add x0, x0, #64\n"
    "    bl saves_state\n"
    "    mov w0, #9\n"
    "    ldp x29, x30, [sp], #16\n"
    "    ret\n"
    ".size asks_saves_state, . - asks_saves_state\n");
