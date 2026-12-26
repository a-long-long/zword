/* Functions that return what the function they call last returns, for CPUs
   other than x86-64. */
#define KEPT __attribute__((noinline, noclone, noipa, visibility("default")))
#define INNER __attribute__((noinline, noclone, noipa, visibility("hidden")))
/* The call stands in front of the return, as without optimization. */
#ifdef __clang__
#define CALLS KEPT __attribute__((disable_tail_calls))
#else
#define CALLS KEPT __attribute__((optimize("no-optimize-sibling-calls")))
#endif

double sin(double value);
float sinf(float value);
extern long count;
struct pair { double first, second; };

KEPT double twice(double value) { return value + value; }
INNER double twice_inner(double value) { return value + value; }
INNER float twice_float(float value) { return value + value; }
INNER long next(long value) { return value + 1; }
INNER struct pair turned(struct pair value) {
    struct pair result = { value.second * 2, value.first * 3 };
    return result;
}
INNER void tick(void) { count++; }
/* The product is a predicated instruction in ARM32 code. */
INNER double power(double value, unsigned times) {
    double result = 1;
    do {
        if (times & 1)
            result *= value;
        times >>= 1;
        value *= value;
    } while (times);
    return result;
}
/* No declaration says what the import returns. */
double undeclared(double value);
INNER double partly(double value, long which) {
    if (which > 3)
        return value * 2;
    count++;
    return undeclared(value);
}

/* A jump. */
KEPT double jumps_exported(double value) { return twice(value); }
KEPT double jumps_inner(double value) { return twice_inner(value); }
KEPT double jumps_import(double value) { return sin(value); }
KEPT double jumps_power(double value, int times) { return power(value, times < 0 ? -times : times); }
KEPT double jumps_partly(double value, long which) { return partly(value, which); }
KEPT long jumps_integer(long value) { return next(value); }
KEPT void jumps_nothing(void) { tick(); }

/* A call, with the return behind it. */
CALLS double calls_exported(double value) { count++; return twice(value); }
CALLS double calls_inner(double value) { count++; return twice_inner(value); }
CALLS float calls_float(float value) { count++; return twice_float(value); }
CALLS double calls_import(double value) { count++; return sin(value); }
CALLS float calls_import_float(float value) { count++; return sinf(value); }
CALLS double calls_deeper(double value) { count++; return calls_inner(value); }
CALLS double calls_either(double value, long which) {
    if (which > 3)
        return twice_inner(value);
    count++;
    return sin(value);
}
CALLS double calls_itself(double value, long depth) {
    if (depth == 0)
        return value * 0.5;
    count++;
    return calls_itself(value, depth - 1);
}
CALLS struct pair calls_pair(struct pair value) { count++; return turned(value); }
CALLS long calls_integer(long value) { count++; return next(value); }
/* The argument is put back behind the call that decides. */
CALLS double calls_or_argument(double value, long which) {
    if (next(which) > 3)
        return value;
    return twice_inner(value);
}
CALLS float calls_or_argument_float(float value, long which) {
    if (next(which) > 3)
        return value;
    return twice_float(value);
}
KEPT double jumps_or_argument(double value, long which) {
    if (next(which) > 3)
        return value;
    return twice_inner(value);
}
KEPT double calls_and_returns_argument(double value, long which) {
    count = next(which);
    return value;
}
/* The result of the call is not the result. */
CALLS long calls_and_counts(double value) { twice_inner(value); return count; }
CALLS void calls_nothing(void) { tick(); }
CALLS double calls_pointer(double (*get)(double), double value) { count++; return get(value); }

/* The value it stores is its result as well, and stays in the register: the
   code of a function that returns nothing is the same. */
INNER double store(double *to, double value) { return *to = value; }
KEPT double jumps_store(double *to, double value) { return store(to, value); }
