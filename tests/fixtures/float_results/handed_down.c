/* The same questions for the CPUs whose floating-point result register no text
   shows. One file each, static and without position-independent code, so that a
   call names the function it calls. */
#define KEPT __attribute__((noinline))
/* The call stands in front of the return, as without optimization. */
#define CALLS KEPT __attribute__((disable_tail_calls))

volatile long count;
double kept;

KEPT double twice(double value) { return value + value; }
KEPT float twice_float(float value) { return value + value; }
KEPT double loaded(const double *from) { return from[1]; }
KEPT long next(long value) { return value + 1 + count; }
KEPT void store(double value) { kept = value; }
KEPT void tick(void) { count++; }

KEPT double jumps(double value) { return twice(value); }
KEPT long jumps_integer(long value) { return next(value); }

CALLS double calls(double value) { count++; return twice(value); }
CALLS float calls_float(float value) { count++; return twice_float(value); }
CALLS double calls_loaded(const double *from) { count++; return loaded(from); }
CALLS double calls_deeper(double value) { count++; return calls(value); }
CALLS double calls_either(double value, long which) {
    if (which > 3)
        return twice(value);
    count++;
    return calls(value);
}
CALLS long calls_integer(long value) { count++; return next(value); }
CALLS void calls_store(double value) { count++; store(value); }
CALLS void calls_nothing(void) { count++; tick(); }
CALLS long calls_and_counts(double value) { twice(value); return count; }
/* Its own value stands in a register over the call. */
CALLS long counts_and_calls(double value) { long before = count; calls(value); return before; }
/* What it returns is not known, and the text is as it was. */
CALLS double calls_pointer(double (*get)(double), double value) { count++; return get(value); }
void _start(void) { for (;;) ; }
