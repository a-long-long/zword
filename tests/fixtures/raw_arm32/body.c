/* The program behind start.S. Built three times: as Thumb code, as A32 code,
   and with the functions marked OTHER in A32 state among Thumb ones. */
typedef unsigned u32;
#ifdef BOTH
#define OTHER __attribute__((noinline, noclone, target("arm")))
#else
#define OTHER __attribute__((noinline, noclone))
#endif
#define OWN __attribute__((noinline, noclone))

volatile u32 port[8];

/* Addresses of text, some odd: constants beside the code that name no
   function. */
OWN u32 length(const char *text) {
    u32 count = 0;
    while (*text++) count++;
    return count;
}

/* Called directly. */
OTHER u32 hash(const char *text, u32 seed) {
    while (*text) seed = seed * 31 + *text++;
    port[0] = seed;
    return seed;
}

OWN u32 mix(u32 a, u32 b) {
    u32 c = length("mix");
    port[1] = a;
    if (b & 1) c += hash("odd", a);
    return c ^ (b << 3);
}

/* Reached through the table alone. */
OWN u32 on_read(u32 a) { port[2] = a; return mix(a, 2) + port[3]; }
OWN u32 on_write(u32 a) { port[3] = a; return mix(a, 5) + hash("write", a); }
OTHER u32 on_reset(u32 a) { port[4] = 0; return mix(a, 7) + port[4]; }
OWN u32 on_error(u32 a) {
    for (u32 i = 0; i < a; i++) port[i & 7] = mix(i, a);
    return a;
}
u32 (*const handlers[])(u32) = {on_read, on_write, on_error, on_reset};

/* Reached through a pointer passed on. */
OWN u32 callback(u32 a) { return a * 3 + 1; }
OTHER u32 apply(u32 (*what)(u32), u32 a) { return what(a) + hash("apply", a); }

/* Reached by nothing: its caller is gone. */
__attribute__((used)) OWN u32 leftover(u32 a, u32 b) {
    u32 sum = 0;
    for (u32 i = a; i != b; i++) sum += mix(i, sum);
    port[5] = sum;
    return sum + hash("left", b);
}
__attribute__((used)) OTHER u32 leftover_too(u32 a) {
    u32 sum = hash("too", a);
    while (sum > a) sum -= mix(a, sum);
    return sum;
}

int main(void) {
    u32 state = 1;
    for (;;) {
        state = handlers[state & 3](state);
        state += apply(callback, state);
        port[6] = length("a longer line of text") + state;
    }
}
