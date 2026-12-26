/* Stands in for the C library at link time: the fixtures import these names
 * and are never run. */
long note(long value) { return value; }
void free(void *p) {}
char *strchr(const char *s, int c) { return (char *)s; }
unsigned long strlen(const char *s) { return 0; }
