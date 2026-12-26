/* One of two units of an object with debug information. Each has a structure,
 * globals and functions of its own, so that a name read from the wrong unit
 * or the wrong offset shows. */
struct wheel {
    int teeth;
    struct wheel *next;
    unsigned char kind;
};

int wheel_limit = 12;
static struct wheel spare = {8, 0, 2};
struct wheel *wheel_first = &spare;

__attribute__((noinline)) int wheel_turns(struct wheel *wheel, int times)
{
    return wheel->teeth * times + wheel_limit;
}

__attribute__((noinline)) unsigned wheel_count(const struct wheel *start)
{
    unsigned found = 0;
    for (; start; start = start->next)
        found += start->kind;
    return found;
}
