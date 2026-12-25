/* A number goes from call to call in D0: from a function of the file to an
   import, and from there to a function of the file. */
#define KEPT __attribute__((noinline, noclone, noipa, visibility("default")))

double sin(double value);
double pow(double base, double exponent);
float sinf(float value);
struct state { double *at; double left; float single; };

KEPT double checked(struct state *state, int at) { return state->at[at]; }
KEPT float checked_single(struct state *state, int at) { return (float)state->at[at]; }
KEPT void pushed(struct state *state, double value) { state->left = value; }
KEPT void pushed_single(struct state *state, float value) { state->single = value; }

KEPT int push_sine(struct state *state) {
    pushed(state, sin(checked(state, 1)));
    return 1;
}
KEPT int push_sine_single(struct state *state) {
    pushed_single(state, sinf(checked_single(state, 1)));
    return 1;
}
KEPT int push_power(struct state *state) {
    double base = checked(state, 1);
    pushed(state, pow(base, checked(state, 2)));
    return 1;
}
