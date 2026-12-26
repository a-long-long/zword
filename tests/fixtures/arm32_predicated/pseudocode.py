"""pseudocode.py ZWORD STORE OUT: write what ZWORD prints for forms.elf to
OUT/decompiled.c, each function as z_<name>, and the names to OUT/list.h.
A function whose text is not whole is reported and left out."""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PRELUDE = """#include <stdint.h>
#include <stdbool.h>
uint32_t helper(uint32_t);
typedef struct { uint32_t a, b; } flags_t;
static inline flags_t __flags_arm32_subtract_subtract32(uint32_t a, uint32_t b) { flags_t f = {a, b}; return f; }
static inline bool __arm_cond_vs(flags_t f) { int32_t r; return __builtin_sub_overflow((int32_t)f.a, (int32_t)f.b, &r); }
static inline bool __arm_cond_vc(flags_t f) { return !__arm_cond_vs(f); }
"""
zword, store, out = sys.argv[1:]
with open(os.path.join(HERE, "forms.S")) as source:
    names = re.findall(r"^FN (\w+)", source.read(), re.M)
names.remove("helper")
bodies, rows = [PRELUDE], []
for name in names:
    text = subprocess.run(
        [zword, "decompile", os.path.join(HERE, "forms.elf"), name, "--text", "--store", store],
        capture_output=True, text=True).stdout
    if name + "(" not in text or re.search("__opaque|unknown|__jump", text):
        print("left out:", name)
        continue
    bodies.append(text.replace(name + "(", "z_" + name + "(", 1))
    rows.append("X(%s, %d)\n" % (name, "void " + name + "(" not in text))
with open(os.path.join(out, "decompiled.c"), "w", newline="\n") as file:
    file.write("\n".join(bodies))
with open(os.path.join(out, "list.h"), "w", newline="\n") as file:
    file.writelines(rows)
print(len(rows), "functions to compare")
