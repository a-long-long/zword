# Calls through the stubs of a Mach-O library

`stubs.c` was written for these tests, and `libobjc.tbd` names the functions it
calls and the library they are in. Both libraries are built by Ubuntu clang
18.1.3 and lld 18:

    sh build.sh

Their stubs are `adrp x16; ldr x16; br x16` on ARM64 and `jmp [rip+disp32]` on
x86-64. No test runs the script.
