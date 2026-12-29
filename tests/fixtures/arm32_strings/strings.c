/* Functions that use strings. Built only to be read, never run. */
__attribute__((noinline)) int say(const char *format, const char *text) {
    __asm__ volatile("" : : "r"(format), "r"(text));
    return format[0];
}

__attribute__((noinline)) int set_path(const char *text) {
    say("set path:%s\n", text);
    return say("%s/%s", "config.dat");
}

__attribute__((noinline)) int compare(int first, int second) {
    return say("comparison: %s", first > second ? "the first is larger" : "not larger");
}

__attribute__((noinline)) int report(int code, const char *text) {
    switch (code) {
    case 0: return say("nothing to report", text);
    case 1: say("one: %s", text); break;
    case 2: return say("two of %s", text) + 1;
    case 3: say("three", text); return 3;
    case 4: say("four times %s", text); break;
    case 5: return say("five", text) + 5;
    }
    return say("end of the report", text);
}

/* The table has the addresses of these, and the code only that of the table. */
static const char *const names[] = {"name in a table", "second name"};

__attribute__((noinline)) int name(int index) {
    return say("name: %s", names[index & 1]);
}

void start(void) {
    set_path("the root folder");
    compare(set_path("another"), report(name(1), "a text"));
    for (;;);
}
