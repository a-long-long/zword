/* Functions that clear a buffer through a vector register, the one a
   floating-point result is returned in. */
extern int log_print(int, const char *, const char *, ...);
extern long syscall(long, ...);
extern int getpid(void);
extern void other(void *);
struct vec { void *base; unsigned long len; };
/* The path without a call returns with the register as it cleared the buffer. */
void watch(int *flag) {
    struct vec pair[2] = {0};
    while (*flag) { syscall(0x65, pair, 0); if (getpid() == 1) log_print(4, "watch", "one"); }
}
/* The same, where nothing is known of the last call. */
void watch_other(int *flag) {
    struct vec pair[2] = {0};
    while (*flag) { syscall(0x65, pair, 0); other(pair); }
}
/* A floating-point result on every path. */
double keep(int *flag, double x) {
    struct vec pair[2] = {0};
    if (*flag) { syscall(0x65, pair, 0); return x * 2; }
    getpid();
    return x;
}
