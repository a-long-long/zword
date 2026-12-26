/* Calls of imported functions, for the import stub tests. */
typedef unsigned size_t;
extern size_t strlen(const char *);
extern int puts(const char *);
extern int private_import(int, int);
extern void exit(int) __attribute__((noreturn));
extern void abort(void) __attribute__((noreturn));

/* Two calls that do not return; the code of each is followed by more. */
int ends(int a) {
    if (a < 0)
        abort();
    if (a == 3)
        exit(4);
    return a + 1;
}

/* An argument and a result by the library's declaration. */
size_t length(int unused, const char *text) { return strlen(text) + 1; }

/* No declaration known. */
int unknown(int a) { return private_import(a, 7) + 1; }

/* A call that ends the function. */
int last(const char *text) { return puts(text); }
