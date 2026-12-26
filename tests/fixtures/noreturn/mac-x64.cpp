// Calls that never return in x86-64 Mach-O code, in callers that were compiled
// without knowing it, and functions with landing pads that do or do not return.
// Compiled twice, without headers or a standard library; see README.md.
extern "C" {
int puts(const char *);
[[noreturn]] void abort();
}

// `may_throw` can leave through an exception; nothing else here can but the
// functions that say so.
extern "C" void may_throw(int x);
struct Guard {
  ~Guard();
};

#ifdef CALLEE
Guard::~Guard() { puts("left"); }

extern "C" {
void may_throw(int x) {
  if (x > 3) throw x;
}

// Every path ends in `abort`, and nothing covers it.
void dies(const char *text) {
  puts(text);
  abort();
}

// The same, with a directive that compact unwind cannot say: the row leaves the
// function to its frame description.
void dies_framed(const char *text) {
  asm volatile(".cfi_escape 0x2e, 0x00");
  puts(text);
  abort();
}

// What it throws leaves it.
void throws_always(int x) { throw x; }

// The landing pad runs the destructor and unwinds on.
void dies_guarded(int x) {
  Guard guard;
  may_throw(x);
  abort();
}

// The handler ends in `abort` too.
void dies_in_handler(int x) {
  try {
    may_throw(x);
  } catch (...) {
    abort();
  }
  abort();
}

// The handler throws again.
void throws_again(int x) {
  try {
    may_throw(x);
  } catch (int) {
    puts("again");
    throw;
  }
  abort();
}

// An exception ends the process.
void dies_noexcept(int x) noexcept {
  may_throw(x);
  abort();
}

// The code before the handler never returns, and the handler does.
void catches(int x) {
  try {
    may_throw(x);
  } catch (int) {
    return;
  }
  abort();
}

// So does this one, behind the call of a destructor.
void catches_guarded(int x) {
  try {
    Guard guard;
    may_throw(x);
  } catch (...) {
    puts("caught");
    return;
  }
  abort();
}
}
#else
volatile int sink;

extern "C" {
void dies(const char *text);
void dies_framed(const char *text);
void throws_always(int x);
void dies_guarded(int x);
void dies_in_handler(int x);
void throws_again(int x);
void dies_noexcept(int x);
void catches(int x);
void catches_guarded(int x);

// Three calls deep. The code behind each call is never reached.
void dies_two(int x) {
  dies("two");
  sink = x;
}
void dies_three(int x) {
  dies_two(x);
  sink = x;
}
void dies_four(int x) {
  dies_three(x);
  sink = x;
}

// `ring` returns only if `ring_again` does, and that only if `ring` does.
void ring_again(int x);
void ring(int x) {
  try {
    may_throw(x);
  } catch (...) {
    ring_again(x);
    return;
  }
  dies("ring");
}
void ring_again(int x) {
  puts("again");
  ring(x + 1);
  sink = x;
}

// As `ring`, but the other function can return.
void open_ring_again(int x);
void open_ring(int x) {
  try {
    may_throw(x);
  } catch (...) {
    open_ring_again(x);
    return;
  }
  dies("ring");
}
void open_ring_again(int x) {
  if (x > 9) return;
  open_ring(x + 1);
  sink = x;
}

#define CALLER(callee, argument)                                               \
  int calls_##callee(int x) {                                                  \
    if (x > 5) {                                                               \
      callee(argument);                                                        \
      sink = x;                                                                \
    }                                                                          \
    return x + 3;                                                              \
  }
CALLER(dies, "called")
CALLER(dies_framed, "called")
CALLER(throws_always, x)
CALLER(dies_four, x)
CALLER(dies_guarded, x)
CALLER(dies_in_handler, x)
CALLER(throws_again, x)
CALLER(dies_noexcept, x)
CALLER(catches, x)
CALLER(catches_guarded, x)
CALLER(ring, x)
CALLER(open_ring, x)

int main(int argc, char **) {
  return calls_dies(argc) + calls_dies_framed(argc) + calls_throws_always(argc) +
         calls_dies_four(argc) + calls_dies_guarded(argc) + calls_dies_in_handler(argc) +
         calls_throws_again(argc) + calls_dies_noexcept(argc) + calls_catches(argc) +
         calls_catches_guarded(argc) + calls_ring(argc) + calls_open_ring(argc);
}
}
#endif
