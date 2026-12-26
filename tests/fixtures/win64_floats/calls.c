/* Calls of msvcrt functions with floating-point parameters, and joins of
 * their results. Every function is exported and stands alone; the argument
 * order of each call is chosen so that no register already holds it. */

#define API __declspec(dllexport) __attribute__((noinline))
#define LIB __declspec(dllimport)

LIB double floor(double), ceil(double), sqrt(double), sin(double), cos(double);
LIB double pow(double, double), atan2(double, double), fmod(double, double);
LIB double ldexp(double, int), frexp(double, int *), modf(double, double *);
LIB float cosf(float), sinf(float), powf(float, float), fmodf(float, float);
LIB int printf(const char *, ...);
LIB int abs(int);

/* One parameter, alone, computed, loaded and as a tail call. */
API double one_tail(double x) { return floor(x); }
API double one_second(int n, double x) { return floor(x) + n; }
API double one_loaded(int n, const double *p) { return ceil(p[n]) + 1.0; }
API float one_float(int n, const float *p) { return cosf(p[n] + 1.0f) * 2.0f; }
API double nested(double x) { return floor(sin(x)) + 1.0; }

/* Two floating-point parameters: positions 0 and 1. */
API double two_swapped(double x, double y) { return pow(y, x) + 1.0; }
API double two_from_memory(const double *p) { return atan2(p[1], p[0]) + 1.0; }
API double two_after_int(int n, double x, double y) { return fmod(y, x) + n; }
API float two_floats(const float *p) { return powf(p[3], p[2]) + 1.0f; }

/* A floating-point and an integer parameter: XMM0 and RDX. */
API double mixed_int(int n, double x) { return ldexp(x, n + 3) + 1.0; }
API double mixed_pointer(int *e, double x) { return frexp(x, e) + *e; }
API double mixed_local(double x) { double whole; double part = modf(x, &whole); return whole - part; }

/* Two branches that each call, and a use after the join. */
API double join_calls(int n, double x) {
    double r;
    if (n > 3) r = sin(x); else r = cos(x);
    return r * 2.0;
}
API double join_three(int n, double x) {
    double r;
    if (n == 1) r = sin(x); else if (n == 2) r = cos(x); else r = sqrt(x);
    return r * 2.0;
}
API double join_load(int n, double x, const double *p) {
    double r;
    if (n > 3) r = sin(x); else r = p[1];
    return r * 2.0;
}
API double join_overwritten(int n, double x, const double *p) {
    double r;
    if (n > 3) { r = sin(x); } else { p[2] > cos(x) ? (void)0 : (void)0; r = cos(x) + p[1]; }
    return r * 2.0;
}
API float join_floats(int n, float x) {
    float r;
    if (n > 3) r = sinf(x); else r = cosf(x);
    return r * 2.0f;
}
API double join_loop(int n, double x) {
    double r = sin(x);
    while (n-- > 0) r = (n & 1) ? cos(r) : floor(r);
    return r * 2.0;
}

/* Controls: a variadic callee and one without such a parameter. */
API int variadic(int n, double x) { return printf("%d %g\n", n, x) + 1; }
API int integers(int n, double x) { return abs(n - 7) + (int)x; }

int __stdcall DllMain(void *a, unsigned b, void *c) { (void)a; (void)b; (void)c; return 1; }
