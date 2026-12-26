/* Functions that return a double and leave a value in the integer result
   register that the code itself uses: the address of a counter, or a sum. */
int calls; int total;
#define INNER __attribute__((noinline))
#define KEPT __attribute__((used))
INNER double g(double x) { return x * x + 1.5; }
INNER int h(int x) { calls ^= x; return calls * 3; }
KEPT double keep(double x) { double r = g(x); calls++; return r; }
KEPT double keep2(double x, int n) { double r = g(x); total += h(n); return r; }
