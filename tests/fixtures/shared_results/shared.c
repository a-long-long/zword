/* Functions whose result shares the return register with the first
 * argument, functions without a result that use the register, and signed
 * narrow loads. V marks a function without a result. See README.md. */
#include <stdint.h>
typedef uintptr_t W;
typedef intptr_t S;
#define F(name) __attribute__((noinline, noclone)) W name(W a, W *m, W b, W c)
#define V(name) __attribute__((noinline, noclone)) void name(W a, W *m, W b, W c)

V(helper) { m[2] += b; }
F(value) { m[3] ^= a; return m[3] + b; }

F(keep_ne) { return a != b ? a : c; }
F(clamp) { return a > b ? b : a; }
F(load_or_zero) { return a ? m[0] : a; }
F(load_or_keep) { if (a < b) return a; m[1] = c; return m[0]; }
F(step) { if (a == 0) return a; return a * 3 + b; }
F(all_ones) { return a == b ? a : (W)-1; }
F(last_nonzero) { for (int i = 0; i < 4; i++) if (m[i]) a = m[i]; return a; }
F(remainder_by) { b |= (W)1 << (sizeof b * 8 - 4); while (a >= b) a -= b; return a; }
F(store_keep) { m[1] = b; return a; }
F(restore) { helper(a, m, b, c); return a; }
F(restore_one_path) { if (b & 1) { helper(a, m, b, c); return a; } return a + c; }
F(call_or_keep) { if (a & 1) return value(a, m, b, c) + 1; return a; }
F(nested) { if (a & 1) return a; if (b & 1) return m[4]; if (c & 1) return b; return a; }

V(put_if) { if (a) m[1] = b; }
V(put_at) { m[a & 7] = b; }
V(put_twice) { a &= 7; if (b & 1) return; m[a] += c; m[a + 1] = b; }
V(fill) { for (a &= 7; a; a--) m[a] = b; }
V(call_twice) { helper(a, m, b, c); helper(a, m, c, b); }

F(signed_byte) { return (W)(S)((int8_t *)m)[a & 31]; }
F(signed_half) { return (W)(S)((int16_t *)m)[a & 15]; }
F(signed_fixed) { return (W)((S)((int8_t *)m)[3] + ((int16_t *)m)[5]); }
F(wide) { uint64_t v = ((uint64_t *)m)[a & 3]; return (W)(v >> 32) ^ (W)v; }
