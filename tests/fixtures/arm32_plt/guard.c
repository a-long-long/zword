/* A function whose last instruction calls __stack_chk_fail, and the one
   after it. */
extern void fill(int *words);

int guarded(int value) {
    int words[2] = {value, 3};
    fill(words);
    return words[0] + words[1];
}

int after(int *words) {
    return words[1] * words[2] + 7;
}
