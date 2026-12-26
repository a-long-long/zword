/* Functions that return what a call through a pointer returned. Nothing in
   them tells which register that is; what the callers do with it may. */
#define KEPT __attribute__((noinline, noclone, noipa, visibility("default")))
/* The callers as without optimization, where a result is first stored. */
#define PLAIN KEPT __attribute__((optimize("O0")))

typedef double (*get_double)(void *);
typedef float (*get_float)(void *);
typedef long (*get_long)(void *);
struct source { get_double get; void *state; };
struct single { get_float get; void *state; };
struct number { get_long get; void *state; };

double sin(double value);
extern double sum;
extern float single_sum;
extern long count;

/* The callers compute with it. */
KEPT double computed(struct source *from) { return from->get(from->state); }
KEPT void use_computed(struct source *from) { sum += computed(from); }
KEPT float computed_single(struct single *from) { return from->get(from->state); }
KEPT void use_computed_single(struct single *from) { single_sum += computed_single(from); }
/* They give it to a function that takes one. */
KEPT double given(struct source *from) { return from->get(from->state); }
KEPT void use_given(struct source *from) { sum = sin(given(from)); }
/* They store it, and nothing else. */
KEPT double stored(struct source *from) { return from->get(from->state); }
PLAIN void use_stored(struct source *from, double *to) { *to = stored(from); }
KEPT float stored_single(struct single *from) { return from->get(from->state); }
PLAIN void use_stored_single(struct single *from, float *to) { *to = stored_single(from); }
/* A caller hands it on, and its caller computes. */
KEPT double passed(struct source *from) { return from->get(from->state); }
KEPT __attribute__((optimize("no-optimize-sibling-calls"))) double passes(struct source *from) {
    count++;
    return passed(from);
}
KEPT void use_passes(struct source *from) { sum += passes(from); }
KEPT double jumped(struct source *from) { return from->get(from->state); }
KEPT double jumps(struct source *from) { count++; return jumped(from + 1); }
KEPT void use_jumps(struct source *from) { sum += jumps(from); }

/* The callers use the integer. */
KEPT long whole(struct number *from) { return from->get(from->state); }
KEPT void use_whole(struct number *from) { count += whole(from); }
/* One takes the integer and one the floating-point value. */
KEPT double disputed(struct source *from) { return from->get(from->state); }
KEPT void use_disputed(struct source *from) { sum += disputed(from); }
KEPT void use_disputed_whole(struct number *from) {
    count += ((long (*)(struct number *))disputed)(from);
}
/* Two widths. */
KEPT double widths(struct source *from) { return from->get(from->state); }
KEPT void use_widths(struct source *from) { sum += widths(from); }
KEPT void use_widths_single(struct single *from) {
    single_sum += ((float (*)(struct single *))widths)(from);
}

/* No caller says anything: there is none, or it only hands the result on. */
KEPT double alone(struct source *from) { return from->get(from->state); }
KEPT double ends(struct source *from) { return from->get(from->state); }
KEPT __attribute__((optimize("no-optimize-sibling-calls"))) double passes_ends(struct source *from) {
    count++;
    return ends(from);
}
/* A caller stores the whole vector register, or two of them in a row, which
   is how one that keeps them all looks. */
KEPT double saved_whole(struct source *from) { return from->get(from->state); }
KEPT double saved_two(struct source *from) { return from->get(from->state); }
/* The only caller goes on through a pointer in the middle of its code, where
   nothing says what it does. */
KEPT double lost(struct source *from) { return from->get(from->state); }

/* One path ends in a function that is known to return an integer. */
KEPT long next(long value) { return value + 1; }
KEPT long either(struct number *from, long value) {
    if (value > 3)
        return next(value);
    return from->get(from->state);
}

#ifdef __x86_64__
__asm__(".globl use_saved_whole\n.type use_saved_whole, @function\nuse_saved_whole:\n"
        " push %rbx\n call saved_whole@PLT\n movups %xmm0, (%rbx)\n xor %eax, %eax\n"
        " pop %rbx\n ret\n.size use_saved_whole, .-use_saved_whole\n"
        ".globl use_saved_two\n.type use_saved_two, @function\nuse_saved_two:\n"
        " push %rbx\n call saved_two@PLT\n movsd %xmm0, (%rbx)\n movsd %xmm1, 8(%rbx)\n"
        " xor %eax, %eax\n pop %rbx\n ret\n.size use_saved_two, .-use_saved_two\n"
        ".globl use_lost\n.type use_lost, @function\nuse_lost:\n"
        " push %rbx\n mov %rdi, %rbx\n call lost@PLT\n mov (%rbx), %rcx\n jmp *%rcx\n"
        ".size use_lost, .-use_lost\n");
#elif defined __arm__
#ifdef __thumb__
__asm__(".thumb\n");
#else
__asm__(".arm\n");
#endif
__asm__(".syntax unified\n.p2align 2\n"
        ".globl use_saved_whole\n.type use_saved_whole, %function\nuse_saved_whole:\n"
        " push {r4, lr}\n bl saved_whole(PLT)\n vst1.64 {d0-d1}, [r4]\n mov r0, #0\n"
        " pop {r4, pc}\n.size use_saved_whole, .-use_saved_whole\n"
        ".globl use_saved_two\n.type use_saved_two, %function\nuse_saved_two:\n"
        " push {r4, lr}\n bl saved_two(PLT)\n vstr d0, [r4]\n vstr d1, [r4, #8]\n"
        " mov r0, #0\n pop {r4, pc}\n.size use_saved_two, .-use_saved_two\n"
        ".globl use_lost\n.type use_lost, %function\nuse_lost:\n"
        " push {r4, lr}\n mov r4, r0\n bl lost(PLT)\n ldr r1, [r4]\n bx r1\n"
        ".size use_lost, .-use_lost\n");
#else
__asm__(".globl use_saved_whole\n.type use_saved_whole, %function\nuse_saved_whole:\n"
        " stp x29, x30, [sp, -32]!\n str x19, [sp, 16]\n bl saved_whole\n str q0, [x19]\n"
        " mov w0, 0\n ldr x19, [sp, 16]\n ldp x29, x30, [sp], 32\n ret\n"
        ".size use_saved_whole, .-use_saved_whole\n"
        ".globl use_saved_two\n.type use_saved_two, %function\nuse_saved_two:\n"
        " stp x29, x30, [sp, -32]!\n str x19, [sp, 16]\n bl saved_two\n stp d0, d1, [x19]\n"
        " mov w0, 0\n ldr x19, [sp, 16]\n ldp x29, x30, [sp], 32\n ret\n"
        ".size use_saved_two, .-use_saved_two\n"
        ".globl use_lost\n.type use_lost, %function\nuse_lost:\n"
        " stp x29, x30, [sp, -32]!\n str x19, [sp, 16]\n mov x19, x0\n bl lost\n"
        " ldr x1, [x19]\n br x1\n.size use_lost, .-use_lost\n");
#endif
