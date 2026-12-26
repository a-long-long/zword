/* System V AMD64: floating-point arguments the caller never writes itself.
   It received them, or the call before left them (see README.md).
   Analysed only, never run. */
#define KEEP __attribute__((noinline, noipa))
extern double pow(double, double);
extern double unknown_import(double, double);
extern double (*hook)(double, double);
struct pair { double re, im; };

KEEP double sum(double a, double b) { return a * a + b * b; }
KEEP float scale(float a, int n) { return a * n; }
KEEP double root(double a) { return a * 0.5 + 1; }
KEEP long ints(long a, long b) { return a * 3 + b; }
KEEP struct pair turn(struct pair z) { struct pair r = { z.im * 2, z.re * 3 }; return r; }
KEEP double seven(long a, long b, long c, long d, long e, long f, long g, double x) {
    return a + b * c - d * e + f * g + x;
}

/* Callees that hand on what they take: to a function, an import, a pointer. */
KEEP double through(double a, double b) { return sum(a, b); }
KEEP double raised(double a, double b) { return pow(a, b); }
KEEP double unknown(double a, double b) { return unknown_import(a, b); }
KEEP double indirect(double a, double b) { return hook(a, b); }

/* The caller's own parameters. */
KEEP double own(double a, double b) { return sum(a, b) + 1; }
KEEP float own_mixed(int n, float a) { return scale(a, n) + 1; }
KEEP double own_through(double a, double b) { return through(a, b) + 1; }
KEEP double own_raised(double a, double b) { return raised(a, b) + 1; }
KEEP double own_seven(const long *p, double x) {
    return seven(p[0], p[1], p[2], p[3], p[4], p[5], p[6], x) + 1;
}
/* What the call before left. */
KEEP double nested(double a, double b) { return root(sum(a, b)) + 1; }
KEEP double nested_pair(const struct pair *p) { struct pair r = turn(turn(*p)); return r.re - r.im; }
/* Nothing is known of the function behind these two. */
KEEP double own_unknown(double a, double b) { return unknown(a, b) + 1; }
KEEP double own_indirect(double a, double b) { return indirect(a, b) + 1; }
/* No floating-point argument. */
KEEP long plain(long a) { return ints(a, 9) + 1; }
KEEP double integers_first(long a, double x) { return ints(a, 5) + x; }
