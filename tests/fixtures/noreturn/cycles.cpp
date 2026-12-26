// Read-only inspection fixture: two pairs of functions that do not return
// and call each other. Every path of the first pair ends in exit; the
// second pair may also throw. Each has a caller that returns through its
// landing pad and one without a landing pad. Never run. The compiler is not
// told that the pairs do not return.
extern "C" {
void exit(int);
int puts(const char *);
extern volatile int depth;
}
#define LOCAL extern "C" __attribute__((noinline, visibility("hidden")))

LOCAL void leave_type(int code);
LOCAL void throw_type(int code);

LOCAL void leave_error(int code) {
    if (depth > 8) leave_type(code + 1);
    puts("leaving");
    exit(code);
}

LOCAL void throw_error(int code) {
    if (depth > 8) throw_type(code + 1);
    if (depth > 4) throw code;
    puts("fatal");
    exit(code);
}

LOCAL void leave_type(int code) {
    puts("bad type");
    leave_error(code);
}

LOCAL void throw_type(int code) {
    puts("bad type");
    throw_error(code);
}

#define CALLERS(name)                          \
    extern "C" int caught_##name(int code) {   \
        try {                                  \
            name##_type(code);                 \
        } catch (int) {                        \
            return -1;                         \
        }                                      \
        return 1;                              \
    }                                          \
    extern "C" int plain_##name(int code) {    \
        if (code) {                            \
            name##_type(code);                 \
            return 7;                          \
        }                                      \
        return 1;                              \
    }

CALLERS(leave)
CALLERS(throw)
