/* Functions that hand floating-point arguments on without touching them, and
   their callers (see README.md). Analysed only, never run. */
#define KEEP __attribute__((noinline, noipa))

/* The first number is read, the second one only stays in its register for the
   call through the pointer. */
struct sink {
    double sum;
    void (*add)(struct sink *, double, double);
    long count;
    double last;
};
extern void done(struct sink *);
KEEP void feed(struct sink *s, double a, double b) {
    s->sum += a;
    if (s->count) s->add(s, a, b);
    done(s);
}
/* The product is an argument, and is stored as well. */
static struct sink here;
KEEP long store_and_feed(double a, double b) {
    double t = a * b;
    here.last = t;
    feed(&here, a, t);
    return here.count + 1;
}

/* A switch that hands its number to one of forty functions. */
#define ONE(n) KEEP double f##n(double x) { return x * (n + 2.5); }
#define TEN(n) ONE(n##0) ONE(n##1) ONE(n##2) ONE(n##3) ONE(n##4) \
               ONE(n##5) ONE(n##6) ONE(n##7) ONE(n##8) ONE(n##9)
TEN(1) TEN(2) TEN(3) TEN(4)
#define CASE(n) case n: return f##n(x);
#define CASES(n) CASE(n##0) CASE(n##1) CASE(n##2) CASE(n##3) CASE(n##4) \
                 CASE(n##5) CASE(n##6) CASE(n##7) CASE(n##8) CASE(n##9)
KEEP double ten(int op, double x) { switch (op) { CASES(1) } return 0; }
KEEP double forty(int op, double x) { switch (op) { CASES(1) CASES(2) CASES(3) CASES(4) } return 0; }
KEEP double use_ten(double a) { return ten(13, a) + 1; }
KEEP double use_forty(double a) { return forty(43, a) + 1; }
