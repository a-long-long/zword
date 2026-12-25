/* Floating-point arguments at calls. Every callee is a function of this file
   (the compiler may not inline it), an import, or a pointer. */
#ifdef _WIN32
#define KEEP __declspec(dllexport) __attribute__((noinline))
#define IMPORT __declspec(dllimport)
int _fltused;
#elif defined(__clang__)
#define KEEP __attribute__((noinline))
#else
#define KEEP __attribute__((noinline, noipa))
#endif
#ifndef IMPORT
#define IMPORT extern
#endif
extern double sin(double);
extern double ldexp(double, int);
extern float atan2f(float, float);
IMPORT int printf(const char *, ...);
extern int unknown_import(double, int);
struct vec3 { double x, y, z; };
struct vec2f { float x, y; };
IMPORT double sink;
IMPORT double (*hook)(double, float);

KEEP double add(double a, double b) { return a + b; }
KEEP float half(float a) { return a * 0.5f; }
KEEP double mixed(int n, double a, float b, const int *p) { return n + a * b + *p; }
KEEP double nine(double a, double b, double c, double d, double e, double f, double g, double h,
                 double i) {
    return a - b * c - d * e - f * g - h * i;
}
KEEP double length(struct vec3 v) { return v.x * v.x + v.y * v.y + v.z * v.z; }
KEEP float area(struct vec2f v) { return v.x * v.y; }
KEEP int whole(int a, int b) { return a * b + 1; }
KEEP double second(double unused, double b) { return b + 1; }
KEEP double own_variadic(int n, ...) {
    __builtin_va_list list;
    double total = 0;
    __builtin_va_start(list, n);
    while (n-- > 0)
        total += __builtin_va_arg(list, double);
    __builtin_va_end(list);
    return total;
}

KEEP double call_doubles(const double *p) { return add(p[0], p[1]) + 1; }
KEEP float call_float(const float *p) { return half(p[3]) + 1; }
KEEP double call_mixed(const double *p, int *q) { return mixed(7, p[2], (float)p[3], q) + 1; }
KEEP double call_nine(const double *p) {
    return nine(p[0], p[1], p[2], p[3], p[4], p[5], p[6], p[7], p[8]) + 1;
}
KEEP double call_struct(const struct vec3 *p) { return length(*p) + 1; }
KEEP float call_struct_floats(const struct vec2f *p) { return area(*p) + 1; }
KEEP double call_import(const double *p) { return sin(p[1]) + 1; }
KEEP double call_import_mixed(const double *p, int n) { return ldexp(p[1], n + 1) + 1; }
KEEP float call_import_floats(const float *p) { return atan2f(p[1], p[0]) + 1; }
KEEP int call_printf(const double *p, int n) { return printf("%d %f %g\n", n, p[0], p[2]) + 1; }
KEEP int call_unknown(const double *p) { return unknown_import(p[4], 5) + 1; }
KEEP double call_pointer(const double *p) { return hook(p[0], (float)p[1]) + 1; }
KEEP double call_own_variadic(const double *p) { return own_variadic(2, p[0], p[1]) + 1; }
KEEP double call_twice(const double *p) { return add(add(p[0], p[1]), 2.5) + 1; }
KEEP double call_tail(const double *p) { return add(p[1], p[0]); }
KEEP double hand_on(int n, double x) { return mixed(n + 1, x, 1.5f, &n) + 1; }
KEEP double recurse(double x, int n) { return n ? recurse(x * 2, n - 1) + 1 : x; }
/* No floating-point argument, whatever a register still holds. */
KEEP int leftover(const double *p, int n) {
    sink = p[0] * p[1];
    return whole(n, 3) + 1;
}
KEEP double unread(const double *p) { return second(p[0], p[1]) + 1; }
