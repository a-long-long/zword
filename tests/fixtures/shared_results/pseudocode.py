"""pseudocode.py ZWORD STORE DIR NAME: write what ZWORD prints for DIR/NAME.elf
to DIR/NAME/decompiled.c, each function as z_<name>, and the names to list.h.
It says which functions are not whole, which with a result print `void` and
which without one print a result."""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
zword, store, base, image = sys.argv[1:]
with open(os.path.join(HERE, "shared.c")) as source:
    functions = re.findall(r"^([FV])\((\w+)\) \{", source.read(), re.M)
out = os.path.join(base, image)
os.makedirs(out, exist_ok=True)
bodies, rows = [], []
for kind, name in functions:
    text = subprocess.run(
        [zword, "decompile", os.path.join(base, image + ".elf"), name, "--text", "--store", store],
        capture_output=True, text=True).stdout
    with open(os.path.join(out, name + ".txt"), "w") as file:
        file.write(text)
    void = "void " + name + "(" in text
    if (kind == "F") == void:
        print(image, "result lost:" if void else "result made up:", name)
    if name + "(" not in text or re.search("__opaque|unknown|__jump", text):
        print(image, "not whole:", name)
        continue
    bodies.append(text.replace(name + "(", "z_" + name + "(", 1))
    # A lost result is not compared: what a void body leaves is no evidence.
    rows.append("X(%s, %d)\n" % (name, kind == "F" and not void))
with open(os.path.join(out, "decompiled.c"), "w", newline="\n") as file:
    file.write("#include <stdbool.h>\n#include <stdint.h>\n"
               # What the other arm of a condition leaves, printed by name.
               "uint32_t arm_r12;\nuintptr_t helper(), value();\n" + "\n".join(bodies))
with open(os.path.join(out, "list.h"), "w", newline="\n") as file:
    file.writelines(rows)
