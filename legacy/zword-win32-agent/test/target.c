typedef unsigned long DWORD;
__declspec(dllimport) void __stdcall ExitProcess(DWORD);
__declspec(dllimport) DWORD __stdcall GetCurrentProcessId(void);
volatile DWORD g_counter;
DWORD __stdcall helper(DWORD x) { g_counter += x; return g_counter; }
void __stdcall entry(void) {
    DWORD a = helper(1);
    a = helper(a + GetCurrentProcessId() * 0);
    ExitProcess(a);
}
