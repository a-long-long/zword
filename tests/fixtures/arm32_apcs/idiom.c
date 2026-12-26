/* Calls that only look like the profiling call of -pg: this program has a
   function of its own named mcount. Built without -pg. */
struct list { struct list *next; int value; };
extern int ext_sink(int, int);

int mcount(struct list *l) {
    int n = 0;
    while (l) {
        n += l->value;
        l = l->next;
    }
    return n;
}

int counts(struct list *l, int k) {
    int s = ext_sink(k, 1);
    return s + mcount(l);
}
