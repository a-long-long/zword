// Where the result goes, and which register each parameter then has.
#define MAKE(TYPE, NAME, ...) \
    extern "C" TYPE NAME(const vec3 *input, long long bonus) { return __VA_ARGS__; }
struct vec3 { long long x, y, z; };
struct span2 { long long from, to; };
struct __attribute__((packed)) tagged { char tag; long long value; };
struct token {
    long long id;
    explicit token(long long from) : id(from) {}
    token(const token &from);
    ~token();
};
struct holder { token inner; };
struct defaulted {
    long long id;
    explicit defaulted(long long from) : id(from) {}
    defaulted(const defaulted &from) = default;
    ~defaulted() = default;
};
struct fixed {
    long long id;
    explicit fixed(long long from) : id(from) {}
    fixed(const fixed &from) = delete;
};
// A copy constructor only if `extra` has a default, which DWARF does not say.
struct loose {
    long long id;
    explicit loose(long long from) : id(from) {}
    loose(const loose &from, int extra) : id(from.id + extra) {}
};
struct shape {
    virtual long long area() const { return 1; }
};
typedef double wide4 __attribute__((vector_size(32)));
struct lanes { wide4 v; };
struct quad { double v[4]; };
struct Box {
    long long side;
    vec3 scaled(long long factor) const;
    token stamped(long long factor) const;
    span2 both(long long factor) const;
    long long area(long long factor) const;
};

token::token(const token &from) : id(from.id + 1) {}
token::~token() { id = 0; }
long long sink;
MAKE(vec3, make_vec3, {input->x + bonus, input->y, input->z})
MAKE(span2, make_span2, {input->x, input->y + bonus})
MAKE(tagged, make_tagged, {1, input->x + bonus})
MAKE(token, make_token, token(input->x + bonus))
MAKE(holder, make_holder, {token(input->x + bonus)})
MAKE(defaulted, make_defaulted, defaulted(input->x + bonus))
MAKE(fixed, make_fixed, fixed(input->x + bonus))
MAKE(loose, make_loose, loose(input->x + bonus))
MAKE(shape, make_shape, (sink = input->x + bonus, shape()))
MAKE(quad, make_quad, {{1, 2, 3, (double)(input->x + bonus)}})
#ifdef __AVX__
MAKE(lanes, make_lanes, lanes{wide4{1, 2, 3, (double)(input->x + bonus)}})
#endif
MAKE(long long, plain_sum, input->x + bonus)
vec3 Box::scaled(long long factor) const { return {side * factor, side + factor, side}; }
token Box::stamped(long long factor) const { return token(side * factor); }
span2 Box::both(long long factor) const { return {side, side * factor}; }
long long Box::area(long long factor) const { return side * factor; }
