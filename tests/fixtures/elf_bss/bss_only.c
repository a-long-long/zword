long counts[7];
__attribute__((noinline)) long add(long *p) { return p[0] += 1; }
void _start(void) { add(counts); for (;;); }
