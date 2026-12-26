/* An argument of 8 bytes behind one of 4 is in R2 and R3 on ARM32, and R1 is
   empty. An earlier call leaves nothing known there. */
#define KEEP __attribute__((noinline, noipa))
typedef struct { int kind; long long value; } Slot;

KEEP int size(const char *text) { int n = 0; while (text[n]) n++; return n; }
KEEP void put(Slot *slot, long long value) { slot->value = value; slot->kind = 3; }
KEEP long long take(const Slot *slot) { return slot->value; }
KEEP int kind(const Slot *slot) { return slot->kind; }
KEEP void put_sum(Slot *slot, long long a, long long b) { slot->value = a + b; }
/* Only hands them on. */
KEEP void put_named(Slot *slot, long long value) { put(slot, value); slot->kind = 4; }
extern void keep_value(Slot *slot, long long value);

KEEP void put_size(Slot *slot, const char *text) { put(slot, size(text)); }
KEEP void copy(Slot *to, const Slot *from) { put(to, take(from)); }
KEEP void name_size(Slot *slot, const char *text) { put_named(slot, size(text)); }
KEEP void sum_size(Slot *slot, const char *text) { put_sum(slot, size(text), 9); }
/* One argument: the sum is made in R2 and R3 and stored. */
KEEP int kind_of(Slot *slot, const char *text) { slot->kind = slot->kind * 3 + size(text); return kind(slot); }
/* Nobody knows what these take. */
KEEP void keep_size(Slot *slot, const char *text) { keep_value(slot, size(text)); }
KEEP void hand_size(Slot *slot, const char *text, void (*take_it)(Slot *, long long)) { take_it(slot, size(text)); }
