"""Count the floating-point arguments a decompiler text shows at calls.

usage: count_calls.py [--same] TRUTH_DIR ARM_DIR [ARM_DIR...]

TRUTH_DIR holds NAME-CPU-LEVEL.json files `dwarf_params.py` wrote, an ARM_DIR
the `sweep-export` output of the same stripped images as NAME-CPU-LEVEL.tsv.
CPU is a64, a32, t32 (hard-float AAPCS32), s32 (soft-float) or x64.

A call is judged by its callee's DWARF parameters. Counted are arguments, not
whether each value is the right one. Under s32 every argument travels in core
registers: its rows are a control, not a loss.

`misplaced` counts, among all these calls, those whose text itself shows an
argument in the wrong place: its label names another register, or the other
width, than the parameter at that position has. A misplaced value without such
a label is not seen here. `invented` and `extra` are followed by the number of
them in which every surplus argument is marked `/*?*/`.

A text may print a call of the code twice (a shared end of the function copied
into two paths) or once, and that changes with the arguments shown. `--same`
counts only the functions whose judged calls are the same, callee by callee, in
every ARM_DIR.
"""

import base64
import collections
import json
import re
import sys
from pathlib import Path

DOUBLE = (
    "sin cos tan asin acos atan sinh cosh tanh exp exp2 log log2 log10 log1p expm1 sqrt "
    "floor ceil fabs round trunc rint cbrt erf erfc lgamma tgamma"
)
DOUBLES = "pow fmod atan2 hypot fmax fmin copysign"
LIBRARY = {"ldexp": ["d", "i"], "frexp": ["d", "p"], "modf": ["d", "p"], "strtod": ["p", "p"]}
for name in DOUBLE.split():
    LIBRARY.update({name: ["d"], name + "f": ["f"]})
for name in DOUBLES.split():
    LIBRARY.update({name: ["d", "d"], name + "f": ["f", "f"]})

STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"')
# The function's own header: a line that ends with its opening brace and is
# neither a comment nor a type definition printed before it.
HEADER = re.compile(r"^(?!//|struct |typedef |union |enum )[^\s}].*\)[^;()]*\{[ \t]*$", re.M)
CALL = re.compile(r"\b([A-Za-z_]\w*)\(")
FLOAT = re.compile(r"(/\*\?\*/\s*)?/\*(double|float|half|v\d|arm_[ds]\d+|xmm\d)\*/")
LABEL = re.compile(r"(?:/\*\?\*/\s*)?/\*(\w+)\*/\s*(unknown_(?:arm_|xmm|[vsd]\d)\w*)?")
MARK = re.compile(r"/\*\?\*/")
# What the text says instead of a list it does not know.
OPEN = ("unknown arguments", "/* forwarded */", "arguments not shown")
# A list the text says is cut short. The remark holds a comma of its own.
MORE = re.compile(r"/\* ,? ?more arguments unknown \*/")
SYSV_PIECES = {"H1f": 1, "H1d": 1, "H2f": 1, "H2d": 2, "H3f": 2, "H4f": 2}


Call = collections.namedtuple("Call", "name kind want floats integers marked misplaced surplus_marked")


def expected(classes, cpu):
    """(integer arguments, floating-point pieces, variadic), or None for a
    signature with a by-value aggregate this script does not place."""
    integers = floats = 0
    for index, kind in enumerate(classes):
        if kind == "...":
            return integers, floats, True
        if kind in "ilp" or (cpu == "s32" and kind in "fd"):
            integers += 1
        elif kind in "fd":
            floats += 1
        elif kind[0] == "H" and cpu == "x64" and kind in SYSV_PIECES:
            floats += SYSV_PIECES[kind]
        elif kind[0] == "H" and cpu in ("a64", "w64", "a32", "t32"):
            floats += int(kind[1])
        else:
            return None
    return integers, floats, False


def places(classes, cpu):
    """The vector registers of the floating-point parameters: (name, width),
    in the order declared. `None` where one is not in a register."""
    found = []
    taken, full = set(), False
    for kind in classes:
        if kind in ("f", "d") or kind[0] == "H":
            count, width = (1, kind) if kind in ("f", "d") else (int(kind[1]), kind[2])
            if cpu in ("a32", "t32"):
                step = 2 if width == "d" else 1
                slots = range(0, 17 - count * step, step)
                fits = (at for at in slots if not taken & set(range(at, at + count * step)))
                at = None if full else next(fits, None)
                if at is None:
                    full = True
                    found += [None] * count
                    continue
                taken |= set(range(at, at + count * step))
                found += [(f"arm_{width.replace('f', 's')}{(at + step * n) // step}", width) for n in range(count)]
            elif cpu == "x64" and kind[0] == "H" and width == "f":
                # Two floats to an eightbyte, one register.
                for n in range((count + 1) // 2):
                    found.append((f"xmm{len(found)}", None) if len(found) < 8 else None)
            else:
                name = "xmm" if cpu == "x64" else "v"
                for _ in range(count):
                    found.append((f"{name}{len(found)}", width) if len(found) < 8 else None)
    return found


def misplaced(items, classes, cpu):
    """Whether a label contradicts the place of the parameter it stands at.
    A list taken from registers alone is in their order, which back-filling
    makes another than the declared one."""
    declared = places(classes, cpu)

    def first_slot(place):
        name = place[0]
        number = int(re.sub(r"\D", "", name.replace("arm_", "")))
        return number * 2 if name.startswith("arm_d") else number

    orders = [declared]
    if None not in declared:
        orders.append(sorted(declared, key=first_slot))

    def contradicts(item, place):
        label = LABEL.match(item)
        if label is None or place is None:
            return False
        name, width = place
        shown = label[1]
        if shown in ("float", "double"):
            if width and shown[0] != width:
                return True
        elif shown != name and not (name.startswith("arm_s") and shown == f"arm_d{int(name[5:]) // 2}"):
            return True
        unknown = label[2]
        # A label with the right register is what says the place: what the
        # register got there from another one is not known.
        if unknown and shown != name:
            register = unknown[len("unknown_") :].rsplit("_", 1)[0]
            half = name.startswith("arm_s") and register == f"arm_d{int(name[5:]) // 2}"
            return register != name and not half
        return False

    return all(any(contradicts(*pair) for pair in zip(items, order)) for order in orders)


def arguments(text, start):
    """The arguments of the list that opens before `start`, and its end."""
    depth, found, begin, at = 0, [], start, start
    while at < len(text):
        char = text[at]
        if char in "([{":
            depth += 1
        elif char in ")]}":
            if depth == 0:
                found.append(text[begin:at])
                return [item.strip() for item in found if item.strip()], at + 1
            depth -= 1
        elif char == "," and depth == 0:
            found.append(text[begin:at])
            begin = at + 1
        at += 1
    return None, at


def calls(text, truth, cpu, own):
    """Every judged call of one function's text."""
    text = MORE.sub("\0", STRING.sub('""', text))
    header = HEADER.search(text)
    if header is None:
        return
    body = text[header.end() :]
    params = {**LIBRARY, **{name: kinds for name, kinds in truth["params"].items() if kinds or name not in LIBRARY}}
    here = set(truth["functions"].values())
    for match in CALL.finditer(body):
        name = match[1]
        if name not in params:
            continue
        want = expected(params[name], cpu)
        found, end = arguments(body, match.end())
        if found is None:
            continue
        cut = bool(found) and found[-1].endswith("\0")
        found = [item for item in (item.rstrip("\0 ") for item in found) if item]
        shown = [item for item in found if not any(word in item for word in OPEN)]
        vector = [item for item in shown if FLOAT.match(item)]
        floats = len(vector)
        rest = body[end:].split("\n", 1)[0]
        kind = (
            "tail" if "/* tail call" in rest
            else "recursive" if name == own
            else "import" if name not in here
            else "direct"
        )
        marked = cut or len(shown) < len(found) or "arguments inferred" in rest or "arguments not shown" in rest
        surplus = floats - want[1] if want else 0
        yield Call(
            name,
            kind,
            want,
            floats,
            len(shown) - floats,
            marked,
            bool(want and want[1] and not want[2]) and misplaced(vector, params[name], cpu),
            0 < surplus <= sum(bool(MARK.match(item)) for item in vector),
        )


def verdict(want, floats, integers):
    if want is None:
        return "aggregate"
    if want[2]:
        return "variadic"
    if want[1] == 0:
        return "invented" if floats else "no_float"
    if floats == want[1]:
        return "right" if integers == want[0] else "right_integers_off"
    return "extra" if floats > want[1] else "some" if floats else "none"


def integer_verdict(want, integers):
    return "right" if integers == want[0] else "missing" if integers < want[0] else "added"


def functions(path):
    """address -> (status, text) of an export."""
    with open(path, encoding="utf-8") as lines:
        for line in lines:
            fields = line.rstrip("\n").split("\t")
            text = base64.b64decode(fields[2]).decode("utf-8", "replace") if len(fields) > 2 else ""
            yield int(fields[0], 16) & ~1, fields[1], text


def judged(text, truth, cpu, own):
    """The callees of a function's judged calls, for `--same`."""
    return collections.Counter(call.name for call in calls(text, truth, cpu, own))


def same_functions(truth_dir, arms):
    """The functions, by file and address, whose judged calls agree in every
    arm, and how many do not."""
    kept, dropped = set(), 0
    for path in sorted(Path(truth_dir).glob("*.json")):
        exports = [Path(arm) / (path.stem + ".tsv") for arm in arms]
        if not all(export.exists() for export in exports):
            continue
        truth = json.loads(path.read_text())
        cpu = path.stem.split("-")[1]
        tables = [
            {
                address: judged(text, truth, cpu, truth["functions"][str(address)])
                for address, _, text in functions(export)
                if str(address) in truth["functions"]
            }
            for export in exports
        ]
        for address in set().union(*tables):
            if all(table.get(address) == tables[0].get(address) for table in tables):
                kept.add((path.stem, address))
            else:
                dropped += 1
    return kept, dropped


def count(truth_dir, arm, only=None):
    table = collections.defaultdict(collections.Counter)
    kinds = collections.defaultdict(collections.Counter)
    losing = {}
    for path in sorted(Path(truth_dir).glob("*.json")):
        export = Path(arm) / (path.stem + ".tsv")
        if not export.exists():
            continue
        _, cpu, level = path.stem.split("-")
        truth = json.loads(path.read_text())
        row = table[cpu, level]
        for address, status, text in functions(export):
            own = truth["functions"].get(str(address))
            if own is None or only is not None and (path.stem, address) not in only:
                continue
            lost = marked_everywhere = 0
            row["functions"] += 1
            row["complete"] += status == "complete"
            for call in calls(text, truth, cpu, own):
                _, kind, want, floats, integers, marked = call[:6]
                found = verdict(want, floats, integers)
                row[found] += 1
                row["misplaced"] += call.misplaced
                if found in ("invented", "extra"):
                    row[found + "_marked"] += call.surplus_marked
                if found not in ("aggregate", "variadic"):
                    row["integers_" + integer_verdict(want, integers)] += 1
                if found in ("aggregate", "variadic", "no_float", "invented"):
                    continue
                kinds[cpu, level, kind][found] += 1
                row["calls"] += 1
                if found in ("none", "some"):
                    lost += 1
                    row["lost_without_remark"] += not marked
            if lost:
                row["functions_losing"] += 1
                row["complete_losing"] += status == "complete"
                losing[path.stem, address] = status
    return table, kinds, losing


ROW = "functions complete calls right right_integers_off some none extra extra_marked misplaced no_float invented invented_marked integers_right integers_missing integers_added variadic aggregate lost_without_remark functions_losing complete_losing".split()


def main(truth, arms, same=False):
    only = None
    if same:
        only, dropped = same_functions(truth, arms)
        print(f"{dropped} functions left out: their judged calls differ")
    for arm in arms:
        table, kinds, _ = count(truth, arm, only)
        print("==", Path(arm).name)
        print("cpu level", *ROW)
        for key, row in sorted(table.items()):
            print(*key, *(row[name] for name in ROW))
        print("cpu level kind", *ROW[3:8])
        for key, row in sorted(kinds.items()):
            print(*key, *(row[name] for name in ROW[3:8]))


if __name__ == "__main__":
    given = [item for item in sys.argv[1:] if item != "--same"]
    if len(given) < 2:
        sys.exit(__doc__)
    main(given[0], given[1:], "--same" in sys.argv[1:])
