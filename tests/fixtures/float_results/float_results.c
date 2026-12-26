/* Functions that set RAX and XMM0 on their way to a return, and what their
   callers read of the two. Compiled by GCC; the source says which is the
   result. */
#include <complex.h>
#include <math.h>
#include <stdio.h>

#define KEPT __attribute__((noinline, noclone))
#define HIDDEN __attribute__((visibility("hidden")))

struct value { union { double number; long integer; } as; int tag; };
struct state { struct value *top; struct value *base; double sum; long count; };

extern void fail(struct state *s, int index);

/* As Lua's luaL_checknumber: the result of a lookup is in RAX, the number the
   function returns in XMM0. */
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
KEPT void use_number(struct state *s) { s->sum = number(s, 1) * number(s, 2); }

/* With the stack protector, which leaves its check in RAX. */
#define GUARDED __attribute__((stack_protect))
extern double convert(struct state *s, int index, int *found);
KEPT GUARDED double guarded(struct state *s, int index) {
    int found;
    double value = convert(s, index, &found);
    if (!found)
        fail(s, index);
    return value;
}
KEPT int use_guarded(struct state *s) { s->sum = guarded(s, 1) * guarded(s, 2); return 1; }
KEPT GUARDED double guarded_below(struct state *s, int index) {
    int found;
    double value = convert(s, index, &found);
    if (!found)
        fail(s, index);
    return value;
}
HIDDEN KEPT double hands_guarded_on(struct state *s) { s->count++; return guarded_below(s, 4); }
KEPT int use_guarded_on(struct state *s) { s->sum = hands_guarded_on(s) + 1; return 1; }
/* A caller without a result leaves RAX as it is; its own caller overwrites
   it. The second one's callers are not in the image. */
KEPT GUARDED double guarded_inner(struct state *s, int index) {
    int found;
    double value = convert(s, index, &found);
    if (!found)
        fail(s, index);
    return value;
}
HIDDEN KEPT void stores_inner(struct state *s) { s->sum = guarded_inner(s, 5); }
KEPT int use_inner(struct state *s) { stores_inner(s); return 1; }
KEPT GUARDED double guarded_unknown(struct state *s, int index) {
    int found;
    double value = convert(s, index, &found);
    if (!found)
        fail(s, index);
    return value;
}
KEPT void stores_unknown(struct state *s) { s->sum = guarded_unknown(s, 6); }
/* Its caller, in calls.S, tests the x87 status word in AX after the call. */
KEPT GUARDED double guarded_status(struct state *s, int index) {
    int found;
    double value = convert(s, index, &found);
    if (!found)
        fail(s, index);
    return value;
}
KEPT GUARDED double complex guarded_both(struct state *s, int index) {
    int found;
    double value = convert(s, index, &found);
    if (!found)
        fail(s, index);
    return value + s->sum * I;
}
KEPT int use_guarded_both(struct state *s) {
    double complex z = guarded_both(s, 1);
    s->sum = creal(z) + cimag(z);
    return 1;
}

/* The same through a caller that returns it. */
KEPT double number_below(struct state *s, int index) {
    struct value *at = slot(s, index);
    if (at->tag != 3)
        fail(s, index);
    return at->as.number;
}
KEPT double hands_on(struct state *s) { s->count++; return number_below(s, 4); }
KEPT void use_handed_on(struct state *s) { s->sum = hands_on(s) + 1; }

/* An integer result beside a computation in XMM0; the caller converts it. */
KEPT long rounded(struct state *s, int index) {
    struct value *at = slot(s, index);
    s->sum = at->as.number * 0.5;
    return at->as.integer + 1;
}
KEPT void use_rounded(struct state *s) { s->sum = (double)rounded(s, 1); }

/* Two halves, in XMM0 and XMM1. */
KEPT double complex both(struct state *s, int index) {
    struct value *at = slot(s, index);
    if (at->tag != 3)
        fail(s, index);
    return at->as.number + at[1].as.number * I;
}
KEPT void use_both(struct state *s) {
    double complex z = both(s, 1);
    s->sum = creal(z) + cimag(z);
}

/* A floating-point value and an integer come back in XMM0 and RAX, whichever
   stands first. Each function has a caller that uses the value, the integer,
   or both. */
struct measured { double value; long count; };
struct counted { long count; double value; };
#define HALVES(linkage, type, name)                                            \
    linkage KEPT struct type name(struct state *s, int index) {                \
        struct value *at = slot(s, index);                                     \
        struct type both = { .value = at->as.number, .count = at[1].as.integer }; \
        return both;                                                           \
    }
#define BY_VALUE(linkage, type, name)                                          \
    HALVES(linkage, type, name)                                                \
    KEPT int use_##name(struct state *s) { s->sum = name(s, 1).value; return 1; }
#define BY_COUNT(linkage, type, name)                                          \
    HALVES(linkage, type, name)                                                \
    KEPT int use_##name(struct state *s) { s->count = name(s, 1).count; return 1; }
#define BY_BOTH(linkage, type, name)                                           \
    HALVES(linkage, type, name)                                                \
    KEPT int use_##name(struct state *s) {                                     \
        struct type both = name(s, 1);                                         \
        s->sum = both.value;                                                   \
        s->count = both.count;                                                 \
        return 1;                                                              \
    }
BY_VALUE(, measured, measured_value)
BY_COUNT(, measured, measured_count)
BY_BOTH(, measured, measured_pair)
BY_VALUE(HIDDEN, measured, measured_value_inner)
BY_COUNT(HIDDEN, measured, measured_count_inner)
BY_BOTH(HIDDEN, measured, measured_pair_inner)
BY_VALUE(, counted, counted_value)
BY_COUNT(, counted, counted_count)
BY_BOTH(, counted, counted_pair)
BY_VALUE(HIDDEN, counted, counted_value_inner)
BY_COUNT(HIDDEN, counted, counted_count_inner)
BY_BOTH(HIDDEN, counted, counted_pair_inner)
KEPT struct measured measured_zero(struct state *s, int index) {
    struct measured both = { .value = slot(s, index)->as.number, .count = 0 };
    return both;
}
KEPT int use_measured_zero(struct state *s) { s->sum = measured_zero(s, 1).value; return 1; }

/* AL is zero for the call, and no part of the result. */
extern void trace(const char *format, ...);
KEPT double traced(struct state *s, int index) {
    double value = slot(s, index)->as.number;
    trace("read");
    return value;
}
KEPT int use_traced(struct state *s) { s->sum = traced(s, 1); return 1; }

/* The caller hands the result to the next call: of a function here, of an
   import with a declaration, of a variadic one. */
#define LIKE_GUARDED(name)                                                     \
    KEPT GUARDED double name(struct state *s, int index) {                     \
        int found;                                                             \
        double value = convert(s, index, &found);                              \
        if (!found)                                                            \
            fail(s, index);                                                    \
        return value;                                                          \
    }
static double total;
HIDDEN KEPT void sink(double value) { total += value; }
LIKE_GUARDED(guarded_sunk)
KEPT int use_sunk(struct state *s) { sink(guarded_sunk(s, 1)); return 1; }
LIKE_GUARDED(guarded_import)
KEPT int use_import(struct state *s) { s->sum = exp(guarded_import(s, 1)); return 1; }
LIKE_GUARDED(guarded_printed)
KEPT int use_printed(struct state *s) { printf("%g\n", guarded_printed(s, 1)); return 1; }

/* The caller returns it behind a stack protector's check of its own. */
LIKE_GUARDED(guarded_far)
KEPT GUARDED double guards_on(struct state *s) {
    int found;
    convert(s, 7, &found);
    return guarded_far(s, found);
}
KEPT int use_guards_on(struct state *s) { s->sum = guards_on(s) + 1; return 1; }
/* Its caller, in calls.S, overwrites RAX and returns XMM0 as it is. */
LIKE_GUARDED(guarded_alone)

/* What a function ends in a jump to gives its result. */
KEPT double ends_in_number(struct state *s) { s->count++; return number(s, 3); }
KEPT double ends_in_import(double value) { return exp(value * 0.5); }
KEPT float ends_in_float(float value) { return expf(value * 0.5f); }
KEPT long ends_in_integer(struct state *s) { s->count++; return rounded(s, 2); }
struct source { double (*get)(void *state); void *state; };
KEPT double ends_in_pointer(struct source *from) { return from->get(from->state); }
KEPT int use_pointer(struct source *from, struct state *s) { s->sum = ends_in_pointer(from) * 2; return 1; }
KEPT double ends_in_unread(struct source *from) { return from->get(from->state); }
/* The same where it calls that function and returns behind the call. */
#define CALLS KEPT __attribute__((optimize("no-optimize-sibling-calls")))
CALLS double calls_number(struct state *s) { s->count++; return number(s, 3); }
CALLS double calls_deeper(struct state *s) { s->count++; return calls_number(s); }
CALLS double calls_import(double value) { return exp(value * 0.5); }
CALLS float calls_float(float value) { return expf(value * 0.5f); }
CALLS double calls_either(struct state *s, int index) {
    if (index > 3)
        return number(s, index);
    return exp(s->sum);
}
CALLS double calls_itself(struct state *s, int index) {
    if (index == 0)
        return s->sum;
    s->count++;
    return calls_itself(s, index - 1);
}
CALLS double complex calls_both(struct state *s) { s->count++; return both(s, 3); }
CALLS long calls_integer(struct state *s) { s->count++; return rounded(s, 2); }
/* A path that returns another integer leaves the question to the callers. */
CALLS long calls_or_counts(struct state *s, int index) {
    if (index == 0)
        return s->count;
    return rounded(s, index);
}
CALLS long calls_and_counts(struct state *s) { number(s, 3); return s->count + 1; }
CALLS double calls_pointer(struct source *from) { return from->get(from->state); }
/* It returns a value on one path and ends in the jump on the other. */
KEPT double number_or_next(struct state *s, int index) {
    struct value *at = slot(s, index);
    if (at->tag != 3)
        return number(s, index + 1);
    return at->as.number;
}
KEPT int use_number_or_next(struct state *s) { s->sum = number_or_next(s, 1) + 1; return 1; }
