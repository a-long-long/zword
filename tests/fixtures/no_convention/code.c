/* The R5900 is a MIPS III processor with instructions of its own. This code
   has none of them, and its header says R5900 (build.sh). */
int add3(int a, int b, int c) { return a + b * 4 - c; }
void nothing(void) {}
void _start(void) { for (;;); }
