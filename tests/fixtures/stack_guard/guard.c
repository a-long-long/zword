/* Functions with a stack protector. Behind the instructions that set the
 * guard, one register holds zero and another the guard's address; neither is
 * an argument of the next call. */
struct result {
    double value, error;
};
extern int one(char *);
extern int three(const void *, long, void *);
extern int none(void);
extern int evaluate(double, struct result *);
extern int report(const char *, const char *, int, int);

int buffer(void) {
    char text[32];
    one(text);
    return text[0];
}

int handed(const char *name, long count) {
    char text[32];
    return three(name, count, text) + text[1];
}

/* The three instructions of the guard once more, with an argument that is
 * zero in the source. */
int copied(const long *from) {
    long copy = *from;
    return three(from, 0, &copy) + (int)copy;
}

double number(double x) {
    struct result r;
    int status = evaluate(x, &r);
    if (status)
        report("evaluate(x, &r)", "guard.c", __LINE__, status);
    return r.value;
}

int first(int wanted) {
    char text[32];
    if (!none())
        return 1;
    text[wanted & 31] = 0;
    return one(text);
}
