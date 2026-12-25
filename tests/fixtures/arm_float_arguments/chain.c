/* The callee only hands its argument on, by a call without a stub. */
#include <stdarg.h>
#define KEEP __attribute__((noinline, noipa))
#define DIRECT KEEP __attribute__((visibility("protected")))

extern int next_number(void);
DIRECT int triple(int a) { return a * 3; }
DIRECT int above(int a) { return triple(a) + 1; }
DIRECT double root(double x) { return x / 2.0; }
DIRECT int below(double x) { return (int)root(x) + 1; }

/* What a caller has in R2 and R3 comes to `fail`, and is no argument. */
DIRECT int fail(int *state, const char *text, ...) {
    va_list rest;
    va_start(rest, text);
    *state = text[0] + va_arg(rest, int);
    va_end(rest);
    return *state;
}
DIRECT int stop(int *state) { return fail(state, "too big") + 1; }

KEEP int above_next(void) { return above(next_number()) + 2; }
KEEP int limited(int *state, int n, int a, int b) { return n > 9 ? stop(state) + 1 : a * n + b; }

/* `long_name` saves LR itself and jumps to `short_name`, which adds R3 to its
   own push of LR to make room (Thumb-2). `name_of` leaves a pointer of its own
   in R3. */
DIRECT int short_name(int *state, const char *text, int size) {
    int all = size;
    while (size > 0) all = all * 31 + text[--size];
    int first = next_number();
    return next_number() * first + all;
}
DIRECT int long_name(int *state, const char *text, int size) {
    if (size < 40) return short_name(state, text, size);
    state[0] = next_number() + size;
    state[1] = next_number() + text[size];
    return state[0];
}
struct name { const char *text; int size; };
KEEP int name_of(int *state, struct name **last) {
    struct name *name = last[1];
    return long_name(state, name->text + 1, name->size - 2) + 1;
}
/* The function hands on what it received, and nothing in R3. */
KEEP int same_name(int *state, const char *text, int size) { return short_name(state, text, size); }

/* `checked` compares 8 bytes, which leaves a word of its own in R3. `put_sum`
   leaves one in R1, which is empty in front of the 8 bytes of `put`. */
extern long long next_wide(void);
DIRECT int wrong(int *state, int at, const char *text) {
    int first = next_number();
    state[at] = first + text[first];
    return next_number();
}
KEEP int checked(int *state, int count) {
    long long wide = next_wide();
    if (wide < 0) wide += count;
    else if (wide > count) wide = count;
    if (wide < 1) return wrong(state, 1, "too low") + 1;
    return count - (int)wide;
}
DIRECT int put(int *state, long long wide) {
    state[0] = (int)wide;
    state[1] = (int)(wide >> 32);
    return next_number();
}
KEEP int put_sum(int *state, int *list) { return put(state, list[1] + (long long)list[list[2]]) + 1; }

/* `report` hands `code` on to the handler and uses it for nothing else. */
typedef void handler(const char *, const char *, int, int);
__attribute__((visibility("hidden"))) handler *on_error;
DIRECT void report(const char *reason, const char *file, int line, int code) {
    if (on_error) {
        on_error(reason, file, line, code);
        return;
    }
    while (next_number() < reason[line]) next_number();
    if (file[0]) next_wide();
}
KEEP int failed(int *state) {
    if (state[2] == 0) {
        report("no room", "chain.c", 12, 4);
        return 4;
    }
    return state[1];
}
