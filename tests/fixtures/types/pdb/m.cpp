// zword PDB fixture: what stands in the argument registers before the
// declared parameters. Freestanding C++, no headers.
#define OUT __attribute__((noinline))

struct vec3 { long long x, y, z; };
struct plain { long long id; };
struct token {
    long long id;
    token(long long v);
    token(const token &other);
    ~token();
};

struct Box {
    long long side, depth;
    long long area(long long factor) const;
    // Inline, so its unused argument stays in the debug information; the
    // compiler drops the one of `lost`, which only this file calls.
    OUT long long kept(long long factor, long long unused) const { return side + factor; }
    long long lost(long long unused, long long factor) const;
    long long deep() const;
    long long operator+(long long more) const;
    double ratio(double scale, long long count) const;
    static long long twice(long long value, long long bonus);
    static vec3 spread(long long value, long long bonus);
    vec3 scaled(long long factor) const;
    plain small(long long factor) const;
};

struct Left {
    long long a;
    virtual long long first(long long n);
};
struct Right {
    long long b;
    virtual long long second(long long n);
};
struct Both : Left, Right {
    long long c;
    long long first(long long n) override;
    long long second(long long n) override;
};

OUT token::token(long long v) : id(v) {}
OUT token::token(const token &other) : id(other.id + 1) {}
OUT token::~token() { id = 0; }

OUT long long Box::area(long long factor) const { return side * factor; }
OUT long long Box::lost(long long unused, long long factor) const { return side + factor; }
OUT long long Box::deep() const { return depth; }
OUT long long Box::operator+(long long more) const { return depth + more; }
OUT double Box::ratio(double scale, long long count) const { return scale * (double)(depth + count); }
OUT long long Box::twice(long long value, long long bonus) { return value * 2 + bonus; }
OUT vec3 Box::spread(long long value, long long bonus) { return {value, bonus, value + bonus}; }
OUT vec3 Box::scaled(long long factor) const { return {side * factor, side + factor, side}; }
OUT plain Box::small(long long factor) const { return {side * factor}; }

OUT long long Left::first(long long n) { return a + n; }
OUT long long Right::second(long long n) { return b + n; }
OUT long long Both::first(long long n) { return a + c * n; }
OUT long long Both::second(long long n) { return b + c * n; }

namespace ns {
OUT long long scale(long long value, long long bonus) { return value * 3 + bonus; }
}
extern "C" OUT inline vec3 copy_unused(const vec3 *input, long long unused) { return {input->x, input->y, input->z}; }
extern "C" OUT plain make_plain(const long long *source, long long bonus) { return {*source + bonus}; }
OUT token make_token(const long long *source, long long bonus) { return token(*source + bonus); }

Both g_both;
Box g_box = {3, 4};
long long g_source[2] = {5, 6};
volatile long long g_sink;
extern "C" int _fltused = 0;

extern "C" OUT void run(const Box *box, const long long *source, Both *both) {
    g_sink = box->area(source[1]);
    g_sink = box->kept(source[1], source[0]);
    g_sink = box->lost(source[0], source[1]);
    g_sink = box->deep();
    g_sink = *box + source[1];
    g_sink = (long long)box->ratio(2.0, source[1]);
    g_sink = Box::twice(source[1], source[0]);
    g_sink = Box::spread(source[1], source[0]).z;
    g_sink = box->scaled(source[1]).y;
    g_sink = box->small(source[1]).id;
    g_sink = both->Left::first(source[1]);
    g_sink = both->Right::second(source[1]);
    g_sink = both->Both::first(source[1]);
    g_sink = both->Both::second(source[1]);
    g_sink = ns::scale(source[1], source[0]);
    vec3 input = {source[0], source[1], 7};
    g_sink = copy_unused(&input, source[1]).z;
    g_sink = make_plain(source, source[1]).id;
    token made = make_token(source, source[1]);
    token copy(made);
    g_sink = copy.id;
}

extern "C" int main() {
    run(&g_box, g_source, &g_both);
    return 0;
}
