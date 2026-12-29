/* Values that stay in RAX over a call, because GCC sees at -O2 which registers
   the functions called change (-fipa-ra). */
#define APART __attribute__((noinline, noclone))
#define THEN __asm__ volatile("")

struct pair {
    long first, second;
};

/* None of these changes RAX, however deep they call. */
static APART void store(int *place, int value) { *place = value; }
static APART void leaf(long *place) { *place += 7; }
static APART void second(long *place) { leaf(place); THEN; }
static APART void third(long *place) { second(place); THEN; }
static APART void fourth(long *place) { third(place); THEN; }
static APART void fifth(long *place) { fourth(place); THEN; }
static APART void add(volatile double *sum, double value) { *sum += value; }

long kept_over_one(long *place, long value) {
    leaf(place);
    return value;
}

long kept_over_five(long *place, long value) {
    fifth(place);
    return value;
}

long kept_over_two_calls(long *place, long value) {
    fifth(place);
    leaf(place + 1);
    return value;
}

long kept_in_a_loop(long *place, long value, long count) {
    do
        fifth(place);
    while (--count);
    return value;
}

int kept_narrow(long *place, int value) {
    fifth(place);
    return value;
}

long computed_before(long *place, long value) {
    value = value * 3 + place[1];
    fifth(place);
    return value;
}

/* The argument is a pointer that is read behind each call. */
void swapped(const unsigned *from, int *to) {
    store(to, __builtin_bswap32(from[0]));
    store(to + 1, __builtin_bswap32(from[1]));
    store(to + 2, __builtin_bswap32(from[2]));
    __asm__ volatile("xor %%eax, %%eax" ::: "rax");
}

/* The number is used behind a call that takes it as a floating-point value. */
void counted(volatile double *sum, long value) {
    long low = value % 16384;
    add(sum, (double)(value - low));
    add(sum, (double)low);
}

/* These return nothing. */
void nothing(long *place) {
    fifth(place);
    THEN;
}

void nothing_twice(struct pair *of) {
    leaf(&of->first);
    leaf(&of->second);
    THEN;
}

/* Constructors, each of which calls the one of its base and returns its own
   argument. GCC reads it from the register it came in. */
#define LEVEL(name, base, at)                     \
    static APART long *name(long *place) {        \
        base(place);                              \
        place[at] = at;                           \
        return place;                             \
    }
static APART long *base0(long *place) { *place = 0; return place; }
LEVEL(base1, base0, 1)
LEVEL(base2, base1, 2)
LEVEL(base3, base2, 3)
LEVEL(base4, base3, 4)
LEVEL(base5, base4, 5)

long *constructed(long *place) {
    base5(place);
    place[6] = 6;
    return place;
}

/* Two arguments are read behind the call. */
long both_behind(long *place, long value, long factor) {
    base5(place);
    return value * factor;
}

/* The value goes from RAX into another register, and a second call takes it. */
struct writer { long word[7]; };
static APART void begin(struct writer *writer) {
    writer->word[0] = 0;
    __asm__ volatile("" ::: "memory");
}
static APART long format(struct writer *writer, long *object, long *way, long from, long to) {
    writer->word[1] = *object * from + writer->word[0];
    return *way + to;
}
long formatted(long *object, long *way) {
    struct writer writer;
    if (!(way[1] & 16)) return 0;
    begin(&writer);
    if (format(&writer, object, way, 0, way[2]) == -1) return 0;
    return writer.word[1];
}
