/* Floating-point results in R0 and R1: of the C library under the base AAPCS32,
 * and of a run-time helper and a variadic function under both variants. */
extern double sin(double), exp(double), log(double);
extern float sinf(float);
extern double average(int count, ...);
extern void take(void *to, double value);
#define HIDDEN __attribute__((visibility("hidden")))
HIDDEN float stored;

double twice(double x) { return sin(x) * 2.0; }
double nested(double x) { return exp(log(x)) + 1.0; }
void pushed(void *to, double x) { take(to, sin(x)); }
float single(float x) { return sinf(x) + 1.0f; }
float single_tail(float x) { return sinf(x); }
float single_kept(float x) { return stored = sinf(x); }
double from_long(long long x) { return (double)x; }
double variadic(void) { return average(2, 1.0, 2.0) * 2.0; }
/* Nothing shows that `number` leaves two words, and both of its results go on. */
extern double atan2(double, double), number(void *from, int which);
double angle(void *from) { double y = number(from, 1); return atan2(y, number(from, 2)) * 2.0; }
