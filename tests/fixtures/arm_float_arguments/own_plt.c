/* Calls through the import stubs (PLT) of the file itself: the symbol of the
   stub is defined here. The list of a call is what the definition takes. */
#define KEEP __attribute__((noinline, noipa))
#define DIRECT KEEP __attribute__((visibility("protected")))

KEEP double draw(const double *state, double a, double b) { return state[0] * a + b; }
KEEP unsigned pick(const double *state, double p, unsigned n) { return state[n] < p ? n : 7; }
KEEP double ratio(double a, double b) { return a / b; }
/* The pointer is only handed on, through a stub and without one. */
KEEP double step(const double *state) { return state[1]; }
KEEP double draw_through(const double *state, double a, double b) { return step(state) * a + step(state) * b; }
DIRECT double step_direct(const double *state) { return state[1]; }
DIRECT double draw_direct(const double *state, double a, double b) { return step_direct(state) * a + step_direct(state) * b; }

/* Only a jump: no instruction names an argument. */
KEEP double draw_again(const double *state, double a, double b) { return draw(state, a, b); }
KEEP unsigned pick_again(const double *state, double p, unsigned n) { return pick(state, p, n); }
KEEP double ratio_again(double a, double b) { return ratio(a, b); }
KEEP double through_again(const double *state, double a, double b) { return draw_through(state, a, b); }
KEEP double direct_again(const double *state, double a, double b) { return draw_direct(state, a, b); }
/* The numbers are set, and the pointer is handed on. */
KEEP double draw_unit(const double *state) { return draw(state, 1.0, 0.5); }
KEEP double draw_twice(const double *state) { return draw(state, 1.0, 0.5) * 2.0; }
/* The pointer is not handed on. */
KEEP double one_over(const double *p) { return ratio(1.0, p[2]); }
