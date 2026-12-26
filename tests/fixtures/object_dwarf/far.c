/* 32-bit ARM keeps the value of a relocation in the section, so unrelocated
 * debug information has offsets where addresses belong. far_second is at
 * offset 0x10000 of .text, and 0x10000 is the address the layout gives
 * near_first at offset 0: read without relocation, near_first gets the name
 * and the prototype of far_second. */
__attribute__((noinline)) int near_first(int nearest)
{
    return nearest + 1;
}

__asm__(".text\n.org 0x10000\n");

__attribute__((noinline)) int *far_second(int *farthest, int step)
{
    return farthest + step;
}
