/* Calls and pointers to functions of other libraries: what binds a symbol
 * in the dynamic relocations. Built once with a PLT and once without. */
typedef unsigned long size_t;
extern void *allocate(size_t);
extern void release(void *);
extern int report(const char *, int);
extern void abort(void) __attribute__((noreturn));
extern int counter;

static const char *const texts[] = {"first", "second", "third"};
static int local(int value) {
    return value * 7 + 1;
}

struct operations {
    void *(*get)(size_t);
    void (*put)(void *);
    int (*say)(const char *, int);
    int (*own)(int);
    int *count;
};
const struct operations table[3] = {
    {allocate, release, report, local, &counter},
    {allocate, 0, report, local, 0},
    {0, release, 0, local, &counter},
};

int say_text(int index) {
    if (index > 2)
        abort();
    return report(texts[index], index + counter);
}

void *copy_of(const char *from, size_t size) {
    char *to = allocate(size);
    if (!to)
        abort();
    for (size_t at = 0; at < size; at++)
        to[at] = from[at];
    return to;
}

int run_own(int which, int value) {
    void *kept = table[which].get(16);
    int result = table[which].own(value);
    release(kept);
    return result;
}
