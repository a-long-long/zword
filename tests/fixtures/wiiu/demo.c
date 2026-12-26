/* A freestanding program for a PowerPC 750 that uses what a Wii U module
 * uses: imported functions and data, small data, jump tables, function
 * pointers, floats and paired singles. Written for zword's tests. */
typedef unsigned int u32;
typedef unsigned char u8;

extern int OSReport(const char *format, ...);
extern u32 OSGetTick(void);
extern void OSFatal(const char *message) __attribute__((noreturn));
extern int memcpy_s(void *to, const void *from, u32 bytes);
extern void *(*MEMAllocFromDefaultHeap)(u32 bytes) __attribute__((section(".dimport_coreinit")));

struct item { u32 id; const char *name; int (*run)(int); float weight; };

u32 small_counter = 7;
const u32 small_limit = 40;
u32 table[64];
static float weights[8] = { 1.0f, 2.0f, 0.5f, 4.0f };

int item_add(int value) { small_counter += value; return small_counter; }
int item_scale(int value) { return value * 3 + (int)small_limit; }
int item_report(int value) { return OSReport("item %d\n", value); }

const struct item items[] = {
    { 1, "add", item_add, 1.0f },
    { 2, "scale", item_scale, 2.5f },
    { 3, "report", item_report, 4.0f },
    { 4, "imported", (int (*)(int))OSGetTick, 8.0f },
};

int dispatch(int kind, int value) {
    switch (kind) {
    case 0: return item_add(value);
    case 1: return item_scale(value) ^ 5;
    case 2: return item_report(value);
    case 3: return value << 3;
    case 4: return OSGetTick() + value;
    case 5: return value / 7;
    case 6: return table[value & 63];
    default: return -1;
    }
}

u32 checksum(const u8 *bytes, u32 length) {
    u32 sum = 0xffffffff;
    for (u32 i = 0; i < length; i++) {
        sum ^= bytes[i];
        for (int bit = 0; bit < 8; bit++)
            sum = sum & 1 ? sum >> 1 ^ 0xedb88320 : sum >> 1;
    }
    return ~sum;
}

const struct item *find_item(u32 id) {
    for (u32 i = 0; i < sizeof items / sizeof *items; i++)
        if (items[i].id == id) return &items[i];
    return 0;
}

void *allocate(u32 bytes) {
    void *made = MEMAllocFromDefaultHeap(bytes);
    if (!made) OSFatal("out of memory");
    return made;
}

float total_weight(void) {
    float total = 0;
    for (int i = 0; i < 8; i++) total += weights[i];
    return total;
}

double blend(double a, float b) { return (a - b) * 0.25 + b; }

void add_pairs(float *to, const float *a, const float *b) {
    __asm__ volatile(
        ".long 0xe0040000\n\t" /* psq_l  f0,0(r4),0,0 */
        ".long 0xe0250000\n\t" /* psq_l  f1,0(r5),0,0 */
        ".long 0x1000082a\n\t" /* ps_add f0,f0,f1 */
        ".long 0xf0030000"     /* psq_st f0,0(r3),0,0 */
        : : : "fr0", "fr1", "memory");
}

int countdown(int from) {
    int seen = 0;
    __asm__ volatile("mtctr %1\n1:\taddi %0,%0,2\n\tbdnz 1b"
                     : "+r"(seen) : "r"(from) : "ctr");
    return seen;
}

int start(int argc, char **argv) {
    const struct item *item = find_item(argc);
    if (!item) return dispatch(argc, 2);
    OSReport("%s: %s\n", argv[0], item->name);
    memcpy_s(table, items, sizeof items);
    return item->run(checksum((const u8 *)table, sizeof table)) + countdown(argc);
}
