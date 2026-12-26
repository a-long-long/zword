/* As in float_results.c, for x64 Windows. */
#define KEPT __attribute__((noinline, noclone))

struct value { union { double number; long long integer; } as; int tag; };
struct state { struct value *top; struct value *base; double sum; long long count; };

extern void fail(struct state *s, int index);
extern double convert(struct state *s, int index, int *found);

static KEPT struct value *slot(struct state *s, int index) {
    struct value *at = s->base + index;
    if (at >= s->top)
        return s->base;
    return at;
}
KEPT double number(struct state *s, int index) {
    struct value *at = slot(s, index);
    if (at->tag != 3)
        fail(s, index);
    return at->as.number;
}
KEPT int use_number(struct state *s) { s->sum = number(s, 1) * number(s, 2); return 1; }
KEPT __attribute__((stack_protect)) double guarded(struct state *s, int index) {
    int found;
    double value = convert(s, index, &found);
    if (!found)
        fail(s, index);
    return value;
}
KEPT int use_guarded(struct state *s) { s->sum = guarded(s, 1) * guarded(s, 2); return 1; }
/* A value in each register, and a caller that reads both. */
__asm__(".intel_syntax noprefix\n"
        ".globl read_both\n"
        ".def read_both; .scl 2; .type 32; .endef\n"
        ".seh_proc read_both\n"
        "read_both:\n"
        ".seh_endprologue\n"
        "mov rax, [rcx]\n"
        "movsd xmm0, [rcx+8]\n"
        "addsd xmm0, xmm0\n"
        "ret\n"
        ".seh_endproc\n"
        ".globl use_read_both\n"
        ".def use_read_both; .scl 2; .type 32; .endef\n"
        ".seh_proc use_read_both\n"
        "use_read_both:\n"
        "push rbx\n"
        ".seh_pushreg rbx\n"
        "sub rsp, 32\n"
        ".seh_stackalloc 32\n"
        ".seh_endprologue\n"
        "mov rbx, rcx\n"
        "call read_both\n"
        "mov [rbx+16], rax\n"
        "movsd [rbx+24], xmm0\n"
        "add rsp, 32\n"
        "pop rbx\n"
        "ret\n"
        ".seh_endproc\n"
        ".att_syntax\n");
