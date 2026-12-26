/* Exports with the names of zlib functions, whose declarations are known. An
   offset of 8 bytes behind one word is in R2 and R3, and R1 is empty; behind
   two it is there as well. Called through a stub. */
#define KEEP __attribute__((noinline, noipa))
typedef struct { int kind; long long at; } File;

KEEP long long gzseek64(File *file, long long offset, int whence) { file->at = whence ? file->at + offset : offset; return file->at; }
KEEP long long gzseek(File *file, long long offset, int whence) { return gzseek64(file, offset, whence); }
KEEP unsigned long crc32_combine64(unsigned long a, unsigned long b, long long size) { return (a ^ b) + (unsigned long)(size >> 3); }
KEEP unsigned long crc32_combine(unsigned long a, unsigned long b, long long size) { return crc32_combine64(a, b, size); }
/* Each argument has one register. */
KEEP unsigned long adler32(unsigned long sum, const unsigned char *text, unsigned size) { while (size--) sum += *text++; return sum; }
KEEP unsigned long check_text(unsigned long sum, const unsigned char *text, unsigned size) { return adler32(sum, text, size); }
