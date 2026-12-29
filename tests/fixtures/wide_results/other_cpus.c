/* The choice of wide_results.c for other processors. No argument has 32 bits:
   some of their conventions say what the upper half of one holds. */
#include <stdint.h>

/* The two readers behind the join keep it one variable. */
#define USE uint64_t *o = (uint64_t *)p; o[2] = v; return v * 5

/* One arm is signed, the other unsigned with 32 bits. */
uint64_t word_or_loaded(uint64_t c, uint32_t *q, int32_t *p) { int64_t v; if (c) v = *p; else v = *q; USE; }
uint64_t word_or_shifted(uint64_t c, uint32_t *q, int32_t *p) { int64_t v; if (c) v = *p; else v = *q >> 3; USE; }
/* Both arms are signed. */
uint64_t word_or_half(uint64_t c, int16_t *q, int32_t *p) { int64_t v; if (c) v = *p; else v = *q; USE; }
