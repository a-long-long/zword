// Traps in Mach-O functions that never return otherwise, and callers that were
// compiled without knowing it. Compiled twice, as mac-x64.cpp; see README.md.
extern "C" {
int puts(const char *);
[[noreturn]] void abort();
}

volatile extern int sink;

#ifdef CALLEE
volatile int sink;

extern "C" {
void leaves(int x) {
  if (x > 3) puts("left");
}

// The program decides for the trap, as Rust's `Arc` does for a reference count
// that ran over.
void dies_or_traps(int x) {
  puts("dies");
  if (x < 0) __builtin_trap();
  puts("now");
  abort();
}

// The trap is what is left of a switch.
void dies_by_switch(int x) {
  puts("switch");
  switch (x) {
  case 1:
    leaves(x);
    break;
  case 7:
    puts("seven");
    break;
  default:
    __builtin_trap();
  }
  abort();
}

// It makes no call. Nothing can come back from it.
void always_traps(int x) {
  sink = x;
  __builtin_trap();
}

// The trap only fills the place behind a call.
void traps_after_call(int x) {
  if (x > 5) abort();
  leaves(x);
  __builtin_trap();
}

// A debugger goes on behind this trap, and then the function returns.
void breaks(int x) {
  if (x > 5) {
    __builtin_debugtrap();
    return;
  }
  abort();
}

// Whatever a debugger does here, it does not return. That is not looked at.
void breaks_and_dies(int x) {
  if (x > 5) __builtin_debugtrap();
  abort();
}
}
#else
extern "C" {
#define CALLER(callee)                                                         \
  void callee(int x);                                                          \
  int calls_##callee(int x) {                                                  \
    if (x > 5) {                                                               \
      callee(x);                                                               \
      sink = x;                                                                \
    }                                                                          \
    return x + 3;                                                              \
  }
CALLER(dies_or_traps)
CALLER(dies_by_switch)
CALLER(always_traps)
CALLER(traps_after_call)
CALLER(breaks)
CALLER(breaks_and_dies)

int main(int argc, char **) {
  return calls_dies_or_traps(argc) + calls_dies_by_switch(argc) +
         calls_always_traps(argc) + calls_traps_after_call(argc) +
         calls_breaks(argc) + calls_breaks_and_dies(argc);
}
}
#endif
