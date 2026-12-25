/* The callee hands what it got to a function of the C library: `exp` reads no
   integer register, and `ldexp` one. */
#define KEEP __attribute__((noinline, noipa))
double exp(double x);
double pow(double x, double y);
double ldexp(double x, int n);

KEEP double grown(double x) { return exp(x) + 1.0; }
KEEP double raised(double x, double y) { return pow(x, y) + 1.0; }
KEEP double scaled(double x, int n) { return ldexp(x, n) + 1.0; }

KEEP double grown_half(double x) { return grown(x * 0.5) * 2.0; }
KEEP double raised_half(double x, double y) { return raised(x, y * 0.5) * 2.0; }
KEEP double scaled_half(double x, int n) { return scaled(x * 0.5, n) * 2.0; }
