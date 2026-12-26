/* Ordinary code, one function each, built as it is for every kind of file. */
#define N __attribute__((noinline))
typedef struct { int kind; double value; struct node *next; } item;
struct node { struct node *next; int count; float weight; };
volatile int sink; volatile double dsink;
N double add(double a, double b) { return a + b; }
N double pick(double a, double b) { return a < b ? b : a; }
N double from_int(int a) { return a; }
N int to_int(double a) { return (int)a; }
N double widen(float a) { return a; }
N float mix(float a, int n, double b) { return a * n + (float)b; }
N double load(const item *p) { return p->value * 2.0; }
N void store(item *p, double v) { p->value = v; }
N int sum(const int *p, int n) { int s = 0; for (int i = 0; i < n; i++) s += p[i]; return s; }
N double total(const struct node *p) { double t = 0; while (p) { t += p->weight; p = p->next; } return t; }
N __attribute__((noreturn)) void stop(int why) { sink = why; for (;;) sink++; }
N int guarded(int a) { if (a < 0) stop(a); return a * 3; }
N int table(int a) { switch (a) { case 0: return sum(&a, 1); case 1: return 17; case 2: sink = 4; return 3; case 3: return a * sink; case 4: return -9; case 5: sink = 1; return 11; default: return 0; } }
N double calls(const item *p, int n) { double v = add(load(p), from_int(n)); return pick(v, total(p->next)); }
N unsigned long long wide(unsigned long long a, unsigned b) { return a * b + (a >> 7); }
void entry(void) { item i = { 1, 2.5, 0 }; store(&i, calls(&i, sink)); dsink = i.value + mix(1.5f, to_int(dsink), widen(2.f)); sink = guarded(table(sink)) + (int)wide(sink, 3); stop(0); }
