/* Calls of printf whose numbers the caller received and never names: only
   the format string says that they are arguments. Analysed only, never run. */
#define KEEP __attribute__((noinline, noipa))
extern int printf(const char *, ...);
extern double unknown_import(void);

KEEP void one(double x) { printf("%f\n", x); }
KEEP void mixed(int a, double x, int b) { printf("%d %f %d\n", a, x, b); }
KEEP void two(double x, double y) { printf("%g %g\n", x, y); }
KEEP int kept(double x, long *p) { int n = printf("%f\n", x); *p = n; return n; }
/* The format is not a constant. */
KEEP void given(const char *format, double x) { printf(format, x); }
/* The call before may have changed the register; the caller saved it. */
KEEP void later(double x) { unknown_import(); printf("%f\n", x); }
/* It left it there. */
KEEP void left(void) { printf("%f\n", unknown_import()); }
/* No number. */
KEEP void none(int a, double x) { printf("%d\n", a); }
