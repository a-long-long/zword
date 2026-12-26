// Calls that never return, in a caller that was compiled without knowing it.
// Compiled twice, without headers or a standard library; see README.md.
extern "C" {
int puts(const char *);
[[noreturn]] void abort();
#ifdef CALLEE
// Every path ends in `abort`. Nothing covers it.
void dies(const char *text) {
  puts(text);
  abort();
}
void throws(int x) {
  if (x > 3) throw x;
}
#else
void dies(const char *text);
void throws(int x);
volatile int sink;

int calls(int x) {
  if (x < 0) {
    dies("negative");
    sink = x;
  }
  return x + 1;
}

// Every path ends in `dies`.
void dies_too(int x) {
  dies("again");
  sink = x;
}

int calls_deeper(int x) {
  if (x > 9) {
    dies_too(x);
    sink = x;
  }
  return x + 2;
}

// Every path of the code before the handler ends in `abort`, and the handler
// returns.
void catches(int x) {
  try {
    throws(x);
  } catch (int) {
    return;
  }
  abort();
}

int calls_catcher(int x) {
  if (x > 5) {
    catches(x);
    sink = x;
  }
  return x + 3;
}

int main(int argc, char **) {
  return calls(argc) + calls_deeper(argc) + calls_catcher(argc);
}
#endif
}
