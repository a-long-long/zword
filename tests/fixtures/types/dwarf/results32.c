/* Functions of 32-bit targets that return a structure. Where the result
   goes: ARM hard float has struct pair in d0 and d1, and the address of any
   other structure of more than 4 bytes in r0; ARM soft float has an address
   in r0 for both; i386 has it as the first word on the stack. */
struct pair { double re, im; };
struct three { int a, b, c; };
struct two { int a, b; };
struct one { int a; };

struct pair pair_turn(struct pair a, double y)
{
    struct pair r = { y, a.re };
    return r;
}

struct pair pair_at(const struct pair *from, int index)
{
    return from[index];
}

struct three three_make(int first, int second)
{
    struct three r = { second, first, first + second };
    return r;
}

struct two two_make(int first, int second)
{
    struct two r = { second, first };
    return r;
}

struct one one_make(int first, int second)
{
    struct one r = { first - second };
    return r;
}

int three_sum(const struct three *of, int more)
{
    return of->a + of->b + of->c + more;
}

void _start(void)
{
    for (;;)
        ;
}
