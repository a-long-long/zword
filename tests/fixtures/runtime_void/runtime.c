// Calls of functions of the Apple, Swift and C++ runtimes, written for these
// tests. Only the names are those of the runtimes.
typedef struct object object;
extern void objc_release(object *);
extern object *objc_retain(object *);
extern object *objc_storeWeak(object **, object *);
extern void swift_release(object *);
extern void __cxa_end_catch(void);
extern void free(void *);
extern unsigned long strlen(const char *);
extern int os_log_type_enabled(object *, unsigned char);
extern void _os_log_error_impl(void *, object *, unsigned char, const char *,
                               unsigned char *, unsigned);
#define ALONE __attribute__((noinline))
// A Linux library calls such a function of its own through its PLT.
#define SHOWN __attribute__((noinline, visibility("default")))

// Each ends in a function that returns nothing.
void releases_field(object **all) { objc_release(all[1]); }
void releases_swift(object **all) { swift_release(all[2]); }
void ends_catch(int *seen) {
    *seen += 1;
    __cxa_end_catch();
}
void logs(object *log, unsigned char *buffer) {
    if (os_log_type_enabled(log, 16))
        _os_log_error_impl(0, log, 16, "failed", buffer, 12);
}
// One level up: by the code of `releases_two`.
ALONE void releases_two(object **all) {
    objc_release(all[0]);
    objc_release(all[1]);
}
void calls_it(object **all, int *seen) {
    *seen = 0;
    releases_two(all);
}

// Each has a result.
object *retains_field(object **all) { return objc_retain(all[1]); }
object *stores_weak(object **all, object *one) {
    return objc_storeWeak(all + 3, one);
}
long number_behind(object **all) {
    objc_release(all[1]);
    return 5;
}
object *retains_behind(object **all) {
    objc_release(all[1]);
    return objc_retain(all[2]);
}
// A function of the file that has the name of one of CoreFoundation, and
// returns a number.
ALONE long CFRelease(long *counts) {
    counts[0] -= 1;
    return counts[0] * counts[1];
}
long calls_own(long *counts) {
    counts[1] = 3;
    return CFRelease(counts);
}

// Functions of the library behind a stub: the first returns nothing, the second
// a number.
SHOWN void marks(long *place) {
    place[0] = 1;
    place[1] = 2;
}
SHOWN long counts(long *place) { return place[0] + 1; }
void marks_second(long **places) { marks(places[1]); }
long counts_second(long **places) { return counts(places[1]); }
__attribute__((disable_tail_calls)) void marks_all(long **places) {
    marks(places[0]);
    marks(places[1]);
}
long marks_and_counts(long **places) {
    marks(places[1]);
    return counts(places[1]);
}
long counts_or_marks(long **places, long which) {
    if (which)
        return counts(places[0]);
    marks(places[1]);
    return 0;
}
// One level up from a function that ends in a jump to the C library: `free`
// returns nothing, `strlen` a number.
ALONE void frees_first(char **all) { free(all[0]); }
void calls_frees(char **all, int *seen) {
    *seen = 2;
    frees_first(all);
}
ALONE unsigned long measures_first(char **all) { return strlen(all[0]); }
unsigned long calls_measures(char **all, int *seen) {
    *seen = 3;
    return measures_first(all);
}
// Two levels up, and by a call that is no jump.
ALONE void passes_on(object **all) {
    all[3] = 0;
    releases_two(all);
}
void calls_passes_on(object **all, int *seen) {
    *seen = 1;
    passes_on(all);
}
__attribute__((disable_tail_calls)) void calls_both(object **all) {
    passes_on(all);
    releases_two(all);
}
// One level up from a function that ends in a call with a result.
ALONE object *retains_one(object **all) {
    objc_release(all[0]);
    return objc_retain(all[1]);
}
object *calls_retains(object **all, int *seen) {
    *seen = 0;
    return retains_one(all);
}
// Nothing on one path, a result on the other.
ALONE object *retains_or_not(object **all, long which) {
    if (which)
        return objc_retain(all[1]);
    objc_release(all[0]);
    return 0;
}
object *calls_or_not(object **all, long *which) {
    long now = *which;
    *which = 0;
    return retains_or_not(all, now);
}
