/* APCS frame fixture: kernel-style ARM32 code. */
struct node { int key; int value; struct node *next; };
extern int ext_sink(int, int);
int g_counter;

int add3(int a, int b, int c) { return a + b * 2 + c * 3; }

int sum_list(const struct node *n, int limit) {
    int total = 0;
    while (n && limit-- > 0) {
        total += n->value;
        n = n->next;
    }
    return total;
}

int many_args(int a, int b, int c, int d, int e, int f) {
    return ext_sink(a + e, b + f) + c - d;
}

int early_out(int *p, int n) {
    if (!p)
        return -22;
    if (n < 0)
        return -1;
    g_counter += n;
    return ext_sink(*p, n);
}

void fill(char *dst, int n, char c) {
    int i;
    for (i = 0; i < n; i++)
        dst[i] = c;
}

int locals(int a, int b) {
    volatile int buf[4];
    buf[0] = a; buf[1] = b; buf[2] = a ^ b; buf[3] = ext_sink(a, b);
    return buf[0] + buf[1] + buf[2] + buf[3];
}

int classify(int x) {
    switch (x) {
    case 0: return 10;
    case 1: return ext_sink(x, 1);
    case 2: return 30;
    case 3: return ext_sink(x, 3);
    case 4: return 50;
    default: return -1;
    }
}
