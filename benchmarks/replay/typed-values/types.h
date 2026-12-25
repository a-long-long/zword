/* Written for this check. */
enum mode { OFF, ON };
struct rec {
    double d;
    int n;
    unsigned u;
    short s;
    char c;
    _Bool b;
    enum mode e;
    int *list;
    struct rec *next;
    long long l;
    float f;
    unsigned short w;
    signed char k;
    double more[2];
    int row[4];
};
typedef unsigned long long u64;
