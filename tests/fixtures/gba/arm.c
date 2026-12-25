/* A32 code of the "mixed" image: some in ROM, some copied to IWRAM. */
#include "gba.h"

NOINLINE static u32 rotate(u32 value, u32 by) { return (value << by) | (value >> (32 - by)); }

u32 checksum_words(const u32 *words, u32 count)
{
    u32 sum = 0;
    while (count--)
        sum = rotate(sum, 5) ^ *words++;
    return sum;
}

int arm_mix(int a, int b, int c)
{
    long long wide = (long long)a * b;
    return (int)(wide >> 8) + c * 5;
}

int arm_apply(int (*step)(int), int value)
{
    int first = step(value);
    return first + step(first);
}

IWRAM void fill_line(u16 *line, u16 colour, u32 count)
{
    for (u32 i = 0; i < count; i++)
        line[i] = colour;
}

IWRAM int blend(int a, int b, int weight)
{
    int low = (a & 0x1f) * weight + (b & 0x1f) * (16 - weight);
    int high = ((a >> 5) & 0x3ff) * weight + ((b >> 5) & 0x3ff) * (16 - weight);
    return (low >> 4) | ((high >> 4) << 5);
}
