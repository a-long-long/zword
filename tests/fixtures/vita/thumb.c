/* Built as Thumb-2. */
typedef unsigned int u32;
extern int sceImportThumb(const char *text, u32 value);
extern int sceImportArm(int handle);
extern int arm_checksum(const unsigned char *data, u32 length);
extern int arm_pick(int which, int value);
extern int imported_counter;
int table_total;
int counter = 7;
const char greeting[] = "hello from a vita module";
static const char *const names[] = {"alpha", "beta", "gamma", "delta"};

static int add_one(int x) { return x + 1; }
static int triple(int x) { return x * 3; }
static int negate(int x) { return -x; }
int (*const operations[])(int) = {add_one, triple, negate, sceImportArm};
int (*writable_op)(int) = triple;
int *imported_far = &imported_counter + 10000;
const char *odd_text = greeting + 1;
char odd_tail = 1;

__attribute__((noinline)) int apply(unsigned index, int value) {
    if (index >= 4) return -1;
    return operations[index](value) + writable_op(value);
}

__attribute__((noinline)) int classify(int value) {
    switch (value) {
    case 0: return arm_pick(1, value);
    case 1: return sceImportThumb(names[value], 10);
    case 2: return counter + 5;
    case 3: return apply(2, value);
    case 4: return 99;
    case 5: return table_total * 3;
    case 6: return arm_pick(2, 6) ^ value;
    case 7: return value << 4;
    default: return 0;
    }
}

__attribute__((noinline)) float blend(float a, float b, float t) {
    return a * (1.0f - t) + b * t;
}

__attribute__((noinline)) void scale(float *restrict out, const float *restrict in, int n, float k) {
    for (int i = 0; i < n; i++) out[i] = in[i] * k;
}

__attribute__((noinline)) unsigned long long wide(unsigned long long a, u32 b) {
    return a * b + (a >> 7);
}

__attribute__((noinline)) int read_imported(void) { return imported_counter + 1; }
__attribute__((noinline)) int read_far(void) { return *imported_far; }

int module_start(u32 size, const void *args) {
    int total = sceImportThumb(greeting, size);
    total += arm_checksum((const unsigned char *)greeting, sizeof greeting);
    for (unsigned i = 0; i < 9; i++) total += classify((int)i) + apply(i, total);
    table_total = total + (int)blend(1.0f, 2.0f, 0.5f) + read_imported() + read_far() + *odd_text;
    counter++;
    return (int)wide(total, size);
}

int module_stop(u32 size, const void *args) { return sceImportArm(counter); }
