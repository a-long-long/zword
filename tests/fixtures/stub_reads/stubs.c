// A library that calls its own exported functions through its PLT. The callers
// use the registers behind the arguments for values of their own.
#include <stdarg.h>

typedef unsigned long word;
#define ALONE __attribute__((noinline))

typedef struct { word rows, columns, step, *cells; } matrix;

volatile word last_line;

void (*handler)(const char *why, word line);

// What the function behind the pointer reads is not known.
ALONE int reports(const char *why, word line) {
    if (handler) {
        handler(why, line);
        return 20;
    }
    last_line = line;
    return 20;
}

// It reads its second argument only to hand it on.
ALONE int warns(const char *why, word line) {
    last_line = 0;
    return reports(why, line);
}

// It only moves its arguments, and jumps to the stub of `warns`.
ALONE int turns(word line, const char *why) {
    return warns(why, line);
}

// Nothing in the code reads the second argument.
ALONE int ignores(const char *why, word line) {
    (void)line;
    last_line = (word)why;
    return 21;
}

int is_square(const matrix *a, const matrix *b, const matrix *c, const matrix *d) {
    if (c->rows != d->columns) return reports("not square", 7);
    if (a->rows != b->columns) return warns("no product", 8);
    if (a->columns != b->rows) return ignores("no product", 9);
    return 0;
}

// Its own value is in the register of a third argument, and nothing reads it
// after the call.
int fits(const matrix *a, const matrix *b) {
    word cells = a->rows * a->columns, room = b->rows * b->columns;
    if (cells > room) {
        warns("too large", 13);
        return 22;
    }
    last_line = room - cells;
    return 0;
}

int is_wide(const matrix *a) {
    if (a->rows > a->columns) return turns(14, "too narrow");
    return 0;
}

ALONE int solves(int order, int upper, int turned, int unit, word size, const word *cells,
                 word step, const word *one) {
    last_line = order + upper + turned + unit + size + *cells + step + *one;
    return 0;
}

// `a->columns` is in the register of a fifth argument when `reports` is
// called: it is the fifth one of `solves`.
int solve(int upper, int turned, int unit, const matrix *a, const matrix *x) {
    if (a->rows != a->columns) {
        reports("not square", 10);
        return 20;
    }
    if (x->rows != a->columns) {
        warns("wrong length", 11);
        return 19;
    }
    solves(101, upper, turned, unit, a->columns, a->cells, a->step, x->cells);
    return 0;
}

// The code of `choose` takes nothing, and `chosen` takes three.
static int sums(word a, word b, word c) { return (int)(a + b * c); }
static int (*choose(void))(word, word, word) { return sums; }
__attribute__((ifunc("choose"))) int chosen(word a, word b, word c);

int asks_chosen(const matrix *a) { return chosen(a->rows, a->columns, a->step) + 1; }

// Variable arguments. The compiler keeps every register that may hold one, and
// on x86-64 asks AL whether there are floating-point ones.
ALONE int logs(int level, const char *format, ...) {
    va_list rest;
    va_start(rest, format);
    for (; *format; format++) {
        if (*format == 'f') last_line += (word)va_arg(rest, double);
        else last_line += va_arg(rest, word) + level;
    }
    va_end(rest);
    return level;
}

// Only integers: AL is not asked.
ALONE int adds(int count, ...) {
    va_list rest;
    va_start(rest, count);
    word sum = 0;
    while (count--) sum += va_arg(rest, word);
    va_end(rest);
    last_line = sum;
    return 23;
}

// One of them at most: the compiler keeps one register.
ALONE int opens(const char *path, int flags, ...) {
    word mode = 0;
    if (flags & 0x40) {
        va_list rest;
        va_start(rest, flags);
        mode = va_arg(rest, word);
        va_end(rest);
    }
    last_line = mode + (word)path;
    return 24;
}

int asks_variadic(const matrix *a) {
    logs(1, "ddd", a->rows, a->columns, a->step);
    adds(3, a->rows, a->columns, a->step);
    opens("file", 0x40, 0644);
    return 0;
}

// Another file may bring its own, and this one is there for want of it.
__attribute__((weak)) ALONE int weakly(word line) {
    last_line = line;
    return 25;
}

int asks_weakly(const matrix *a, const matrix *b) {
    if (a->rows != b->columns) return weakly(12) + 1;
    return 0;
}

// An instruction for AES stands in front of the read of the last argument.
#ifdef __aarch64__
#include <arm_neon.h>

__attribute__((target("+aes"))) ALONE int encrypts(const unsigned char *key,
                                                   const unsigned char *from, unsigned char *to) {
    vst1q_u8(to, vaeseq_u8(vld1q_u8(from), vld1q_u8(key)));
    return 29;
}

int asks_encryption(const unsigned char *key, const unsigned char *from, unsigned char *to) {
    if (*to) return encrypts(key, from, to) + 1;
    return 0;
}
#endif

// Structures by value: two registers for the first one. The second one is on
// the stack of x86-64, and ARM64 passes its address.
typedef struct { word low, high; } pair;
typedef struct { word parts[4]; } parts;

ALONE int takes_pair(word line, pair both) {
    last_line = line + both.low * both.high;
    return 26;
}

ALONE int takes_low(word line, pair both) {
    last_line = line + both.low;
    return 27;
}

ALONE int takes_parts(word line, parts all, word more) {
    last_line = line + all.parts[1] + more;
    return 28;
}

int asks_structures(const matrix *a, const pair *both, const parts *all) {
    takes_pair(1, *both);
    takes_low(2, *both);
    takes_parts(3, *all, a->step);
    return 0;
}
