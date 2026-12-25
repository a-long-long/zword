#!/usr/bin/env python3
"""Does the C that Zword prints with declared types compute what the program computes?

Usage: check.py ZWORD [--gcc GCC] [--work DIR] [GCC FLAG...]

Each function of functions.txt is compiled into a library or program,
decompiled there with its declared types, and the printed text is compiled
beside the source, which has the flags of that library. Both are called with the same 144 sets of numbers (negative
ones, the highest bit set, the bits of a NaN). The results and the memory
behind the pointers have to be equal.

On Windows the types and prototypes are declared with `types-define` and
`types-apply`; on Linux they come from the DWARF of the compiled file. Only
our own functions are compiled and run, never the text of another program.
See README.md.
"""

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOWS = sys.platform == "win32"
GLOBAL = "gn"
CALLS = 144

INCLUDES = """#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
typedef unsigned __int128 uint128_t;
"""
RUNTIME = """#include "zr_runtime.h"
struct zr_regs zr_entry;
void zr_stop(const char *why) { __builtin_trap(); }
#include "zword.h"
"""
# The argument of a call for a parameter of this type; `at` counts the calls.
VALUES = {
    "int": "I[{at}]",
    "unsigned": "(unsigned)I[{at}]",
    "u64": "(u64)J[{at}]",
    "long long": "J[{at}]",
    "short": "(short)I[{at}]",
    "char": "(char)I[{at}]",
}
DRIVER = """
static const int I[12] = {0, 1, -1, 3, 0x20, -0x20, (int)0x80000000,
    0x7fffffff, 0xffff, 0x8000, 0xc3, 0x141};
static const long long J[12] = {0, 1, -1, 3, 0x20, -0x20,
    (long long)0x8000000000000000ull, 0x7fffffffffffffffll, 0xffffffffll,
    0x80000000ll, (long long)0xfff8000000000001ull, 0x4037000000000000ll};

static void fill(struct rec *r, int i) {
    for (int k = 0; k < 2; k++, r++, i++) {
        long long v = J[i % 12];
        int n = I[i % 12];
        memset(r, 0, sizeof *r);
        memcpy(&r->d, &v, 8);
        r->n = n; r->u = n; r->s = n; r->c = n; r->b = n & 1;
        memcpy(&r->e, &n, 4);
        r->list = (int *)(u64)(v * 4);
        r->next = (struct rec *)(u64)v;
        r->l = v;
        memcpy(&r->f, &I[(i + 3) % 12], 4);
        r->w = n; r->k = n;
        memcpy(r->more, &J[(i + 1) % 11], 16);
        memcpy(r->row, &I[i % 8], 16);
    }
}

int main(void) {
    static struct rec A[3], B[3];
    int bad = 0;
    for (int i = 0; i < CALLS; i++) {
        int ok = 1;
        fill(A, i); fill(B, i); GLOBAL = I[i % 12];
        { CALL }
        if (!ok || memcmp(A, B, sizeof A)) {
            if (!bad++) printf("differs at %d", i);
        }
    }
    if (bad) printf(", %d of CALLS\\n", bad);
    return bad != 0;
}
"""


def functions():
    for line in (HERE / "functions.txt").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#"):
            yield [part.strip() for part in line.split("|")]


class Check:
    def __init__(self, zword, gcc, flags, work):
        self.zword, self.gcc, self.flags, self.work = zword, gcc, flags, work
        self.head = (HERE / "types.h").read_text(encoding="utf-8")
        self.env = {k: v for k, v in os.environ.items() if k != "ZWORD_STATE_DIR"}
        self.env["PATH"] = os.pathsep.join([str(Path(gcc).parent), os.environ["PATH"]])

    def run(self, *command, timeout=300):
        return subprocess.run(
            [str(part) for part in command],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            cwd=self.work, env=self.env, timeout=timeout,
        )

    def ask(self, *arguments):
        done = self.run(self.zword, *arguments, "--store", self.work / "store")
        try:
            return json.loads(done.stdout)
        except ValueError:
            sys.exit(f"{arguments[0]}: {(done.stderr + done.stdout)[:300]}")

    def build(self, rows):
        export = ",dllexport" if WINDOWS else ""
        source = [self.head, f"int {GLOBAL} = -5;\n"]
        for result, name, params, body in rows:
            source.append(f"__attribute__((noinline,used{export})) {result} {name}({params}) {{ {body} }}\n")
        if not WINDOWS:
            source.append("int main(void) { return 0; }\n")
        (self.work / "functions.c").write_text("".join(source), encoding="utf-8")
        kind = ["-shared"] if WINDOWS else ["-g", "-no-pie"]
        self.binary = "functions.dll" if WINDOWS else "functions.elf"
        self.compiled = [*self.flags, "-fno-inline", "-fno-tree-vectorize"]
        made = self.run(self.gcc, *self.compiled, *kind, "-o", self.binary, "functions.c")
        if made.returncode:
            sys.exit(made.stderr)
        nm = Path(self.gcc).with_name("nm.exe" if WINDOWS else "nm")
        symbols = [line.split() for line in self.run(nm, self.binary).stdout.splitlines()]
        self.at = {s[2]: "0x" + s[0] for s in symbols if len(s) == 3}

    def declare(self, rows):
        """Declare the types of the source. An ELF file has them in its DWARF."""
        if not WINDOWS:
            return
        def done(what, reply):
            # `partial`: no reference index says which functions use the global.
            if reply.get("status") not in ("ok", "complete", "applied", "partial"):
                sys.exit(f"{what}: {json.dumps(reply)[:400]}")
        done("types", self.ask("types-define", self.binary, "--c", self.head))
        done(GLOBAL, self.ask("types-apply", self.binary, "--address", self.at[GLOBAL],
                              "--global", "--type", "int", "--name", GLOBAL))
        for result, name, params, _ in rows:
            prototype = f"{result} {name}({params})".replace("u64", "unsigned long long")
            done(name, self.ask("types-apply", self.binary, "--address", self.at[name],
                                "--signature", prototype))

    def compare(self, row):
        """The status of the answer, the text, and what came of it."""
        result, name, params, body = row
        reply = self.ask("decompile", self.binary, self.at[name])
        shown, status = reply.get("pseudocode") or "", reply.get("status")
        if not shown:
            return status, shown, "no text", ""
        # The printed function is a file of its own, under a name of its own.
        printed = re.sub(rf"\b{name}\b", "z_" + name, shown, count=1)
        header = next(line for line in printed.split("\n")
                      if re.match(rf"[^\s/].*\bz_{name}\(.*\{{\s*$", line))
        arguments = []
        for k, param in enumerate([] if params == "void" else params.split(", ")):
            kind = re.match(r"(.*?[ *])\w+$", param)[1].strip()
            if "*" in kind:
                arguments.append(f"(void *)&@[{k}]")
            else:
                arguments.append(VALUES[kind].format(at=f"(i * {2 * k + 1} + {k}) % 12"))
        def call(function, memory):
            return f"{function}({', '.join(arguments)})".replace("@", memory)
        test = f"{call(name, 'A')}; {call('z_' + name, 'B')};"
        if result != "void":
            test = (f"{result} a = {call(name, 'A')}, b = {call('z_' + name, 'B')}; "
                    "ok = !memcmp(&a, &b, sizeof a);")
        driver = DRIVER.replace("CALLS", str(CALLS)).replace("GLOBAL", GLOBAL).replace("CALL", test)
        (self.work / f"{name}.c").write_text(
            f"{self.head}{INCLUDES}int {GLOBAL} = -5;\n{result} {name}({params});\n"
            f"{header.rstrip()[:-1].rstrip()};\n{driver}", encoding="utf-8")
        # The source is compiled as in the file that Zword read: C leaves open
        # which of two NaNs a sum has, and GCC decides it by the flags.
        (self.work / f"{name}_s.c").write_text(
            f"{self.head}extern int {GLOBAL};\n{result} {name}({params}) {{ {body} }}\n",
            encoding="utf-8")
        made = self.run(self.gcc, *self.compiled, "-c", "-o", f"{name}_s.o", f"{name}_s.c")
        if made.returncode:
            sys.exit(made.stderr)
        needs = RUNTIME if "zw_" in shown else INCLUDES
        # The text of an ELF file names the global by its symbol and leaves its
        # declaration to the reader.
        if re.search(rf"\b{GLOBAL}\b", shown) and not re.search(rf"extern .*\b{GLOBAL};", shown):
            needs += f"extern int {GLOBAL};\n"
        (self.work / f"{name}_z.c").write_text(self.head + needs + printed, encoding="utf-8")
        # A global can also be shown by its address: `g_2d7503020`.
        by_address = f"g_{self.at[GLOBAL][2:].lstrip('0')}"
        alias = [f"-Wl,--defsym,{by_address}={GLOBAL}"] if by_address in shown else []
        made = self.run(
            self.gcc, "-O1", "-w", "-fpermissive", "-fwrapv", "-fno-strict-aliasing",
            "-std=gnu17", "-I", ROOT / "include", "-I",
            ROOT / "benchmarks" / "replay" / "native-replay" / "harness",
            "-o", f"{name}.exe", f"{name}.c", f"{name}_s.o", f"{name}_z.c", *alias)
        if made.returncode:
            error = re.search(r"error: (.*)", made.stderr)
            return status, shown, "not C", error[1] if error else made.stderr[:200]
        ran = self.run(self.work / f"{name}.exe", timeout=20)
        if ran.returncode:
            return status, shown, "another value", ran.stdout.strip() or f"exit {ran.returncode}"
        return status, shown, "same", ""


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("zword", type=Path)
    parser.add_argument("--gcc", default=shutil.which("gcc"))
    parser.add_argument("--work", type=Path, help="a new folder that is kept")
    options, flags = parser.parse_known_args()
    if not options.gcc:
        parser.error("no gcc on the path; name one with --gcc")
    rows = list(functions())
    with tempfile.TemporaryDirectory(prefix="typed-values-", ignore_cleanup_errors=True) as folder:
        work = options.work or Path(folder)
        work.mkdir(parents=True, exist_ok=options.work is None)
        check = Check(options.zword.resolve(), options.gcc, flags or ["-O2"], work.resolve())
        check.build(rows)
        check.declare(rows)
        count = {}
        for row in rows:
            status, shown, outcome, more = check.compare(row)
            count[outcome, status] = count.get((outcome, status), 0) + 1
            print(f"{outcome:13} {row[1]:14} {status:9} {' '.join(shown.split())[:200]}"
                  + (f"   <- {more}" if more else ""))
    print(f"\n{len(rows)} functions, {CALLS} calls each")
    for (outcome, status), number in sorted(count.items(), key=str):
        print(f"  {outcome:13} {status or '?':9} {number}")
    return 0 if all(outcome == "same" for outcome, _ in count) else 1


if __name__ == "__main__":
    sys.exit(main())
