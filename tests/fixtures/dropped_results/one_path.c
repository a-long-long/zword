/* Clang -O2. In the first half one path computes the result and the other one
   leaves it open, so the compiler leaves the register alone there. The functions
   of the second half return nothing: what one path leaves in the register was
   thrown away. */
typedef unsigned long long u64;
typedef unsigned u32;

struct node {
    u64 key;
    struct node *next;
};

__attribute__((noinline)) struct node *loaded(u64 flags, struct node *node) {
    struct node *result;
    if (flags & 1)
        result = node->next;
    return result;
}

/* Their callers take the result, or hand it on. */
u64 uses_loaded(struct node *node) {
    return loaded(node->key, node)->key;
}

struct node *hands_on(u64 flags, struct node *node) {
    return loaded(flags >> 1, node);
}

u64 stored_too(u64 flags, u64 *place) {
    u64 result;
    if (flags & 1) {
        place[0] = flags;
        result = flags * 5 + place[1];
    }
    return result;
}

void copies(u64 flags, u64 *to, const u64 *from) {
    if (flags & 1)
        *to = *from;
}

/* The same instructions as `loaded`. */
void reads_a_device(u64 flags, volatile u64 *device) {
    if (flags & 1)
        (void)device[1];
}

void swaps(u64 flags, u32 *lock) {
    if (flags & 1)
        (void)__atomic_exchange_n(lock, 1, __ATOMIC_SEQ_CST);
}

void compares_and_swaps(u64 flags, u32 *lock) {
    if (flags & 1)
        (void)__sync_val_compare_and_swap(lock, 0, 1);
}

extern u32 outside(u32 *);

void calls(u64 flags, u32 *lock) {
    if (flags & 1) {
        (void)outside(lock);
        __asm__ volatile("");
    }
}
