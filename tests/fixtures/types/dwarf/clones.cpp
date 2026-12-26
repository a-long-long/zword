// Functions GCC makes a copy of for the calls it has: a parameter whose value
// it knows is listed last, and gets its register or not.
struct vec3 { long long x, y, z; };
struct cell { cell *next; long long value; };
struct Table {
    long long hits;
    __attribute__((noinline)) vec3 stats(long long first, long long second) const {
        return {hits, first, second * hits};
    }
};
static __attribute__((noinline)) long long total(const cell *root, const long long *values, long long count) {
    long long sum = root ? root->value : 0;
    for (long long i = 0; i < count; i++) sum += values[i] * count;
    return sum;
}
static __attribute__((noinline)) long long weigh(const long long *values, long long unused, long long count) {
    long long sum = 1;
    for (long long i = 0; i < count; i++) sum *= values[i] + count;
    return sum;
}
Table table;
extern "C" long long run(const long long *values, long long count) {
    vec3 seen = table.stats(values[0], count);
    return total(nullptr, values, count) + total(nullptr, values + 1, count) + weigh(values, 1, count) + weigh(values, seen.y, seen.z);
}
