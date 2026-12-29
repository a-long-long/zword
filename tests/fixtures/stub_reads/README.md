# Calls through the PLT stub of a function of the same library

`stubs.c` was written for these tests. It is built as a Linux library for x86-64
and ARM64 by GCC 13.3.0 of Ubuntu 24.04:

    sh build.sh

The library exports its functions, so it calls each of them through its PLT.
`stubs.c` says what each function is there for. No test runs the script.
