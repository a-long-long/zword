# Calls of runtime functions without a result

`runtime.c` was written for these tests. It is built as a library for macOS and
for Linux, each for ARM64 and x86-64, by Ubuntu clang 18.1.3 and lld 18:

    sh build.sh

The functions of the Apple, Swift and C++ runtimes and of the C library that it
calls are imports.
`runtime.c` says what each function is there for. No test runs the script.
