/* Results of two words: a double of either AAPCS32 variant and a long long. */
extern double atof(const char *);
extern double strtod(const char *, char **);
extern long long atoll(const char *);
extern int atoi(const char *);
union words { double value; unsigned word[2]; };
#define HIDDEN __attribute__((visibility("hidden")))
HIDDEN int calls;
HIDDEN double stored;

#define CASES(name, call) \
int name##_int(const char *s, char **end) { return (int)(call); } \
unsigned name##_low(const char *s, char **end) { union words u = {call}; return u.word[0]; } \
unsigned name##_high(const char *s, char **end) { union words u = {call}; return u.word[1]; } \
double name##_plus(const char *s, char **end) { return (call) + 1.0; } \
double name##_kept(const char *s, char **end) { double d = call; calls++; return d; } \
double name##_tail(const char *s, char **end) { return call; } \
int name##_unused(const char *s, char **end) { call; return 5; } \
void name##_store(const char *s, char **end) { stored = call; } \
double name##_both(const char *s, char **end) { return stored = call; } \
double name##_again(const char *s, char **end) { double d = call; stored = d; calls = atoi(s); return d; }

CASES(atof, atof(s))
CASES(strtod, strtod(s, end))

unsigned atoll_high(const char *s) { return atoll(s) >> 32; }
