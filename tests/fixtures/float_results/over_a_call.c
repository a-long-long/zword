/* A result that stays in the floating-point register over a call. The compiler
   sees that `count` and `clear` do not touch the register (-fipa-ra). */
#define LOCAL __attribute__((noinline, noclone)) static
#define PUBLIC __attribute__((visibility("default")))

static int counter;
static double sum;

LOCAL void count(void) { counter++; }
LOCAL int next(int by) { return counter += by; }
LOCAL double twice(double x) { return x + x; }
/* Uses the register itself. */
LOCAL void scale(double *to) { *to *= 4.0; }
/* Reads the value it returns. */
LOCAL double add(double x) { return sum = x + 1.0; }

PUBLIC double kept(double x) { double r = twice(x); count(); return r; }
PUBLIC double kept_over_two(double x) { double r = twice(x); count(); next(3); return r; }
PUBLIC double kept_own(double x, double y) { double r = x * y; count(); return r; }
/* The value is used, and what `next` returns is the result. */
PUBLIC int stored(double x, double *to) { *to = twice(x); return next(2); }
/* Saved over the call, as `scale` needs the register. */
PUBLIC double saved(double x, double *to) { double r = twice(x); scale(to); return r; }
/* No value. */
PUBLIC int counted(void) { count(); return next(1); }
/* The function goes on with the value. */
PUBLIC double used(double x) { double r = twice(x); count(); return r * 3.0; }
PUBLIC double used_own(double x, double y) { double r = x / y; count(); return r * 3.0; }
PUBLIC double used_result(double x) { return add(x) * 3.0; }
