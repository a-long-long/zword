/* What each function leaves in the floating-point result registers. */
struct box { long id; double w; float f; };
struct pair { double re, im; };
struct mixed { long n; double w; };
#define N __attribute__((noinline))
N double own_d(double x) { __asm__ volatile(""); return x; }
N double sin(double x) { __asm__ volatile(""); return x; }
double get_d(const struct box *b) { return b->w; }
float get_f(const struct box *b) { return b->f; }
double const_d(void) { return 0.5; }
float const_f(void) { return 0.5f; }
double second_d(double a, double b) { return b; }
float second_f(float a, float b) { return b; }
double call_own(double x) { return own_d(x); }
double call_sin(double x) { return sin(x); }
struct pair pair_make(double a, double b) { return (struct pair){ b, a }; }
struct mixed mixed_make(long n, double w) { return (struct mixed){ n, w }; }
void drop_own(double x) { own_d(x); }
void nothing(double x) { }
int int_second(int a, int b) { return b; }
#ifndef SOFT
N double twice(double x) { return x + x; }
double call_twice(double x) { return twice(x); }
double sum_d(double a, double b) { return a + b; }
double local_d(double x) { double r = own_d(x); drop_own(x); return r; }
#endif
void store_d(struct box *b, double w) { b->w = w; }
void _start(void) { for (;;) ; }
