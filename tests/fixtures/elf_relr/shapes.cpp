// Classes, vtables, function pointer tables and data pointers whose slots
// need relative relocations. Built by build.sh with and without RELR.
typedef unsigned long size_t;
void operator delete(void *) noexcept {}
void operator delete(void *, size_t) noexcept {}
extern "C" void __cxa_pure_virtual() { for (;;) {} }

struct Shape {
    virtual ~Shape() {}
    virtual int area() const = 0;
    virtual int edges() const { return 0; }
};
struct Named {
    virtual ~Named() {}
    virtual const char *name() const { return "named"; }
};
struct Square : Shape {
    int side;
    explicit Square(int side) : side(side) {}
    int area() const override { return side * side; }
    int edges() const override { return 4; }
};
struct Label : Square, Named {
    explicit Label(int side) : Square(side) {}
    const char *name() const override { return "label"; }
};

extern "C" {
__attribute__((noinline)) int op_add(int a, int b) { return a + b; }
__attribute__((noinline)) int op_sub(int a, int b) { return a - b; }
__attribute__((noinline)) int op_mul(int a, int b) { return a * b; }

extern int (*const op_table[])(int, int);
int (*const op_table[])(int, int) = {op_add, op_sub, op_mul, op_sub, op_add};
extern const char *messages[];
const char *messages[] = {"first message", "second message", "third message"};
// More than the 63 words of one bitmap, then a gap, then one more slot.
#define TEN(x) x, x, x, x, x, x, x, x, x, x
int (*many[130])(int, int) = {
    TEN(op_add), TEN(op_add), TEN(op_add), TEN(op_add), TEN(op_add), TEN(op_add),
    TEN(op_add), TEN(nullptr), TEN(nullptr), TEN(nullptr), op_mul};
int (**table_pointer)(int, int) = &many[100];

int apply(int which, int a, int b) { return op_table[which](a, b); }
int run_table(int a, int b) { return (*table_pointer)(a, b); }
int area_of(const Shape *shape) { return shape->area() + shape->edges(); }
Shape *make_square(void *at, int side);
Shape *make_label(void *at, int side);
}
inline void *operator new(size_t, void *at) { return at; }
Shape *make_square(void *at, int side) { return new (at) Square(side); }
Shape *make_label(void *at, int side) { return new (at) Label(side); }
