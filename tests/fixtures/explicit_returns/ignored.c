/* A function whose result no caller in the image reads, for the
 * explicit-returns tests. Built for AArch64 only; never run. */

long counter;

/* Two returns: one sets X0, one leaves X0, the first argument, as it came.
 * `main` calls it twice and reads neither result. */
__attribute__((noinline)) long ignored(long keep, long *p)
{
    if (p)
        return *p * 3;
    counter--;
    return keep;
}

int main(void)
{
    long value = 4;
    ignored(1, &value);
    ignored(2, 0);
    return (int)counter;
}
