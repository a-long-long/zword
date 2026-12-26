// Landing pads of architectures other than x86-64. Analysis input only.
extern "C" long risky(long);
extern "C" long backup(long);

struct Lock {
    long *held;
    explicit Lock(long *flag) : held(flag) { *held = 1; }
    ~Lock() { *held = 0; }
};

// A directive compact unwind cannot say leaves a function to its frame
// description. This one states that no argument is on the stack.
#ifdef FRAMED
#define FRAME asm volatile(".cfi_escape 0x2e, 0x00")
#else
#define FRAME
#endif

extern "C" long caught(long n) {
    FRAME;
    try {
        return risky(n);
    } catch (int code) {
        return backup(code) + 1;
    }
}

extern "C" long cleaned(long *flag, long n) {
    FRAME;
    Lock lock(flag);
    return risky(n) + 2;
}

extern "C" long limited(long n) throw(int) {
    FRAME;
    return risky(n) + 3;
}

extern "C" long plain(long n) {
    FRAME;
    return risky(n) + 4;
}
