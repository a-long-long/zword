/* Functions of 32-bit ARM code whose result has 8 bytes. A `long long` comes
   back in r0 and r1, and so does a `double` with soft float; with hard float
   a `double` comes back in d0. */
long long wide_join(int high, int low)
{
    return (long long)((unsigned long long)(unsigned)high << 32 | (unsigned)low);
}

long long wide_load(const long long *from, int index)
{
    return from[index];
}

double wide_double(const double *from, int index)
{
    return from[index];
}

int wide_low(const long long *from, int index)
{
    return (int)from[index];
}

void _start(void)
{
    for (;;)
        ;
}
