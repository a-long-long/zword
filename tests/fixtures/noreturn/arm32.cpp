// Functions of 32-bit ARM code that never return, and what calls them. The
// constants of a caller stand right behind its last call, so a reader that
// follows the call decodes them. `build.sh` compiles the file once as Thumb
// and once as A32 code; `other` is the instruction set that the rest is not in.
extern "C" {
[[noreturn]] void abort();
int puts(const char *);
int work(int);
}

#ifdef __thumb__
#define OTHER __attribute__((target("arm")))
#define THUMB_FUNC ".thumb_func\n"
#define IT "it mi\n"
#else
#define OTHER __attribute__((target("thumb")))
#define THUMB_FUNC
#define IT
#endif
#define KEPT extern "C" __attribute__((noinline, used))
#define OWN KEPT __attribute__((visibility("hidden")))
#define SEEN KEPT __attribute__((visibility("protected")))

OWN [[noreturn]] void dies(const char *why) {
    puts(why);
    abort();
}

OWN [[noreturn]] void dies_deeper(const char *why) {
    work(2);
    dies(why);
}

OWN int calls(int x) {
    if (x < 0)
        dies("calls");
    return work(x) * 3;
}

OWN int calls_deeper(int x) {
    if (x < 0)
        dies_deeper("calls_deeper");
    return work(x) * 5;
}

// The call changes the instruction set.
OWN OTHER [[noreturn]] void other_dies(const char *why) {
    puts(why);
    abort();
}

OWN int calls_other(int x) {
    if (x < 0)
        other_dies("calls_other");
    return work(x) * 7;
}

// Another definition may take its place.
SEEN __attribute__((weak)) [[noreturn]] void weak_dies(const char *why) {
    puts(why);
    abort();
}

OWN int calls_weak(int x) {
    if (x < 0)
        weak_dies("calls_weak");
    return work(x) * 9;
}

// Written by hand. The first calls dies() only where x is negative, the second
// on every path, and has code behind the call.
#define FUNCTION(name, body)                                                                           \
    __asm__(".text\n.syntax unified\n.p2align 2\n.hidden " name "\n.type " name ", %function\n"          \
            THUMB_FUNC name ":\npush {r4, lr}\nmov r4, r0\n" body "pop {r4, pc}\n.size " name            \
                            ", . - " name "\n")
FUNCTION("calls_maybe", "cmp r0, #0\n" IT "blmi dies\nadd r0, r4, #7\n");
FUNCTION("calls_on", "bl dies\nadd r0, r4, #9\n");

// Ends in an instruction that is undefined for good.
OWN [[noreturn]] void stops(const char *why) {
    puts(why);
    __builtin_trap();
}

OWN int calls_stops(int x) {
    if (x < 0)
        stops("calls_stops");
    return work(x) * 11;
}

// Nothing here shows that the function behind the pointer never returns.
OWN [[noreturn]] void leaves(void (*const *through)()) {
    (*through)();
    __builtin_unreachable();
}

OWN int calls_leaves(int x) {
    static void (*volatile leave)() = abort;
    if (x < 0)
        leaves(const_cast<void (**)()>(&leave));
    return work(x) * 13;
}

// Every path that a call does not leave ends in abort(), and work() may raise
// something that is caught here.
OWN void catches() {
    try {
        work(4);
        abort();
    } catch (...) {
        puts("caught");
    }
}

OWN int calls_catcher(int x) {
    if (x < 0)
        catches();
    return work(x) * 15;
}

// The library's own, which returns.
SEEN void exit(int code) {
    work(code);
}

OWN int calls_exit(int x) {
    if (x < 0)
        exit(3);
    return work(x) * 17;
}

// The relocations of these pointers say where the functions of a stripped
// image start, and in which instruction set.
extern "C" int calls_maybe(int), calls_on(int);
extern "C" __attribute__((used, visibility("protected"))) int (*const callers[])(int) = {
    calls,       calls_deeper, calls_other,  calls_weak,    calls_maybe,
    calls_on,    calls_stops,  calls_leaves, calls_catcher, calls_exit,
};
