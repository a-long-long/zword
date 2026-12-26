// C++ names for the decoded-name tests: an x86-64 ELF shared object whose
// functions call one another through the PLT, as every default-visibility
// function of a shared object does, and which imports a few more.
//
// What the symbol table then holds, by the way a name can be printed:
//   - a plain qualified name with one definition (shop::total),
//   - overloads of a plain qualified name (shop::scale),
//   - function templates and a class template (pick<T>, Bin<T>),
//   - a class whose name is another one's decoded spelling (Bin_int),
//   - a C function named as a template instance is spelled (pick_long),
//   - operators and a const member function,
//   - constructors, whose complete and base forms are two symbols at one
//     address (Stack<int>, shop::Crate), each called through its own stub,
//   - imports with plain and with template names (ext::lookup, ext::Table<T>).
#define NOINLINE __attribute__((noinline))

namespace ext {
int lookup(int key);
int lookup_all(const int *keys, int count);
template <typename T> struct Table {
    static T find(T key);
};
extern template struct Table<int>;
extern template struct Table<long>;
}

namespace shop {

struct Item {
    int price;
    int weight;
};

NOINLINE int total(const Item *item) { return item->price * 7 + item->weight; }

NOINLINE int scale(int value) { return value * 3 + 1; }
NOINLINE long scale(long value) { return value * 5 + 2; }

struct Counter {
    int count;
    NOINLINE Counter &operator+=(int by);
    NOINLINE int get() const;
    NOINLINE int get();
};
Counter &Counter::operator+=(int by) {
    count += by * 2;
    return *this;
}
int Counter::get() const { return count + 11; }
int Counter::get() { return count + 13; }

}

template <typename T> NOINLINE T pick(T a, T b) { return a < b ? b + 1 : a - 1; }
template int pick<int>(int, int);
template long pick<long>(long, long);

template <typename T> struct Bin {
    T held;
    NOINLINE T take(T more);
};
template <typename T> T Bin<T>::take(T more) { return held * 9 + more; }
template struct Bin<int>;
template struct Bin<long>;

template <typename T> struct Stack {
    T top;
    NOINLINE explicit Stack(T first);
};
template <typename T> Stack<T>::Stack(T first) : top(first * 23) {}
template struct Stack<int>;

// The base constructor of Stack<int> is called here, the complete one in
// names_run.
struct Tower : Stack<int> {
    NOINLINE explicit Tower(int height);
};
Tower::Tower(int height) : Stack<int>(height + 1) {}

namespace shop {
struct Crate {
    int size;
    NOINLINE explicit Crate(int size);
};
Crate::Crate(int size) : size(size * 29) {}

struct Pallet : Crate {
    NOINLINE explicit Pallet(int size);
};
Pallet::Pallet(int size) : Crate(size + 2) {}
}

// A class whose qualified name is the spelling of Bin<int>'s.
struct Bin_int {
    int held;
    NOINLINE int take(int more);
};
int Bin_int::take(int more) { return held * 17 + more; }

// A C function named as pick<long> is spelled.
extern "C" NOINLINE long pick_long(long a) { return a * 19; }

NOINLINE bool operator==(const shop::Item &a, const shop::Item &b) {
    return a.price == b.price && a.weight == b.weight + 1;
}

extern "C" long names_run(int seed, const shop::Item *items, shop::Counter *counter) {
    long sum = shop::total(items);
    sum += shop::scale(seed);
    sum += shop::scale(static_cast<long>(seed) << 33);
    *counter += seed;
    sum += counter->get();
    sum += static_cast<const shop::Counter *>(counter)->get();
    sum += pick(seed, 4);
    sum += pick(sum, 5L);
    Bin<int> ints{seed};
    Bin<long> longs{sum};
    Bin_int plain{seed};
    sum += ints.take(3) + longs.take(4) + plain.take(5);
    sum += pick_long(sum);
    sum += items[0] == items[1];
    sum += ext::lookup(seed) + ext::lookup_all(&items->price, 2);
    sum += ext::Table<int>::find(seed) + ext::Table<long>::find(sum);
    Stack<int> stack(seed);
    Tower tower(seed);
    shop::Crate crate(seed);
    shop::Pallet pallet(seed);
    sum += stack.top + tower.top + crate.size + pallet.size;
    return sum;
}
