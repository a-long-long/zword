typedef unsigned long DWORD;
volatile DWORD g_spin_counter;
void __stdcall entry(void) {
    for (;;) {
        g_spin_counter += 1;
    }
}
