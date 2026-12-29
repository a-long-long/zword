# Calls whose last arguments the caller only received

`lists.c` was written for these tests. It is built as a Linux library for ARM64
by GCC 13.3.0 of Ubuntu 24.04:

    sh build.sh

The functions are protected, so they call each other without a PLT stub. A
function that passes on an argument in the register in which it received it has
no instruction for it: only the code of the called function shows that it is
one. `lists.c` says what each function is there for. No test runs the script.
