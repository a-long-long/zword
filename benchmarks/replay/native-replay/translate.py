"""Turns one decompiler's text for one function into a C translation unit
for the replay harness.

Each tool's text is compiled against that tool's own shim header
(include/zword.h for zword, shims/borer.h for Borer). The rewrites here are
the mechanical part of each dialect that a header cannot express; every rule
is listed in README.md and applies to every function of that tool alike:

both tools
  * comments and the tools' annotation lines are dropped;
  * a call `name(args)` to anything but a C keyword, a type, a shim
    intrinsic or a local becomes a recorded call to the callee table, with
    the argument count the call site gives;
  * a call through a pointer, `(*e)(args)` or `((T (*)(P))e)(args)`, goes
    through zr_icall, which calls with the image's calling convention;
  * an identifier the text reads that names a register is that register's
    value at entry (the shim declares them).
zword (docs/pseudocode-semantics.md)
  * `reg=value` inside a call's argument list is a register the convention
    does not pass: dropped from the positional arguments;
  * `&reg=var` after a call's arguments is a further result of the call
    (Go's register convention): what the recorded callee left in reg, the
    argument the text passed in reg's position, as Borer's `f__rdx(args)`
    is (call_with_results);
  * effect intrinsics `__name(reg=value, ..., &reg=var)` and `.reg` become
    zw_effect calls on a register state, value intrinsics with a width in
    their name become calls of the width-generic helpers in zword.h; the
    valid-C spelling names the results after the name instead
    (`__name__rax(reg=value, ...)` for `.rax`, and
    `__name__rsi__rdi(reg=value, ..., &v1, &v2)` for `&rsi=v1, &rdi=v2`);
  * `unknown_*` and `undefined_*` values stop the run when read, and so
    does a variable `v = __result_<reg>();` assigns (a call's result in a
    register after its first: the callee table records each call's first
    result only).
Borer
  * the body is wrapped in the function its `// signature:` line declares;
  * `T name; // @ 0xADDR` and undeclared `gN_<hex>` name memory at ADDR;
  * `p->field_0xNN` reads the field at that offset with the type the
    `// layout p:` line gives (64 bits when it gives none);
  * `p->vtable[N](args)` calls slot N of *p with p first;
  * declared locals named after a register, `retaddr`, `arg_N` or `home_N`
    start with that register's or stack slot's entry value;
  * names with `::`, `.`, `/` or `(*T)` (C++, Go, Objective-C) are spelled
    as C identifiers."""
import re

import layout as L
from image import sanitize

C_KEYWORDS = {"if", "while", "for", "switch", "return", "sizeof", "do", "else", "case", "default",
              "break", "continue", "goto", "typeof", "__typeof__", "_Alignof", "alignof", "defined",
              "__attribute__", "asm", "__asm__", "_Static_assert", "_Generic", "__builtin_offsetof"}
TYPE_WORDS = {"void", "char", "short", "int", "long", "float", "double", "signed", "unsigned", "bool",
              "_Bool", "const", "volatile", "struct", "union", "enum", "static", "extern", "inline",
              "register", "restrict", "size_t", "uintptr_t", "intptr_t", "ssize_t", "wchar_t",
              "flags_t", "uint128_t", "int128_t", "u128", "__int128", "__seg_fs", "__seg_gs"}
INT_TYPE = re.compile(r"^u?int(8|16|32|64|128)_t$")
REG_X64 = set(L.X64_REGS) | {"rip", "fs_base", "gs_base", "flags", "rflags"} | {f"xmm{i}" for i in range(16)}
REG_A64 = set(L.A64_REGS) | {"nzcv", "fpcr", "fpsr", "lr", "fp", "xzr", "wzr", "tpidr_el0", "tpidrro_el0"} | \
    {f"v{i}" for i in range(32)} | {f"w{i}" for i in range(31)} | {f"q{i}" for i in range(32)} | \
    {f"d{i}" for i in range(32)} | {f"s{i}" for i in range(32)}
# Processor state zword reads as a live-in by name and the native recorder does not
# capture: PSTATE.DIT (`mrs x0, DIT`, lifted from the DIT sweep profiles on).
A64_UNRECORDED_STATE = {"dit"}
CALL_NAME = re.compile(r"(?<![\w.>])([A-Za-z_]\w*)\s*\(")
STRING = re.compile(r'(L?"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\')')


class TranslationError(Exception):
    pass


# ------------------------------------------------------------- text helpers
def mask_strings(text):
    """Text with string and character literals blanked, same length."""
    return STRING.sub(lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1]
                      if not m.group(0).startswith('L"') else 'L"' + " " * (len(m.group(0)) - 3) + '"', text)


def sub_code(pattern, repl, text):
    """re.sub that leaves string and character literals alone."""
    masked = mask_strings(text)
    out, pos = [], 0
    for m in re.finditer(pattern, masked):
        out.append(text[pos:m.start()])
        original = re.match(pattern, text[m.start():m.end()]) if not callable(repl) else None
        if callable(repl):
            out.append(repl(_Span(text, m)))
        else:
            out.append(original.expand(repl) if original else m.expand(repl))
        pos = m.end()
    out.append(text[pos:])
    return "".join(out)


class _Span:
    """A match on masked text whose groups read the original text."""

    def __init__(self, text, m):
        self.text, self.m = text, m

    def group(self, i=0):
        return self.text[self.m.start(i):self.m.end(i)] if self.m.start(i) >= 0 else None

    def start(self, i=0):
        return self.m.start(i)

    def end(self, i=0):
        return self.m.end(i)


def strip_comments(text):
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c in "\"'":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
        else:
            out.append(c)
            i += 1
    return "".join(out)


def matching(text, open_at):
    """Index of the bracket closing the one at open_at (strings skipped)."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = [pairs[text[open_at]]]
    i = open_at + 1
    while i < len(text):
        c = text[i]
        if c in "\"'":
            j = i + 1
            while j < len(text) and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            i = j + 1
            continue
        if c in pairs:
            stack.append(pairs[c])
        elif stack and c == stack[-1]:
            stack.pop()
            if not stack:
                return i
        i += 1
    raise TranslationError("unbalanced brackets")


def split_args(inner):
    """Top-level comma-separated arguments of an argument list's text."""
    args, depth, start, i = [], 0, 0, 0
    while i < len(inner):
        c = inner[i]
        if c in "\"'":
            j = i + 1
            while j < len(inner) and inner[j] != c:
                j += 2 if inner[j] == "\\" else 1
            i = j + 1
            continue
        if c in "([{":
            depth += 1
        elif c in ")]}":
            depth -= 1
        elif c == "," and depth == 0:
            args.append(inner[start:i])
            start = i + 1
        i += 1
    if inner[start:].strip() or args:
        args.append(inner[start:])
    return args


def left_operand(text, end):
    """Start of the postfix-expression operand that ends just before `end`."""
    i = end
    while True:
        while i > 0 and text[i - 1] == " ":
            i -= 1
        if i > 0 and text[i - 1] in ")]":
            depth, j = 0, i - 1
            while j >= 0:
                if text[j] in ")]":
                    depth += 1
                elif text[j] in "([":
                    depth -= 1
                    if depth == 0:
                        break
                j -= 1
            i = j
            # a call or subscript: keep the callee or array in the operand
            k = i
            while k > 0 and (text[k - 1].isalnum() or text[k - 1] == "_"):
                k -= 1
            if k < i:
                i = k
        else:
            j = i
            while j > 0 and (text[j - 1].isalnum() or text[j - 1] == "_"):
                j -= 1
            if j == i:
                return i
            i = j
        if text[max(0, i - 2):i] == "->":
            i -= 2
            continue
        if i > 0 and text[i - 1] == "." and not (i > 1 and text[i - 2].isdigit()):
            i -= 1
            continue
        return i


def rewrite_calls(text, fn):
    """Rewrites every `name(args)` with fn(name, args, start, end) innermost
    first; fn returns the replacement text or None to keep the call."""
    masked = mask_strings(text)
    out, pos = [], 0
    for m in CALL_NAME.finditer(masked):
        if m.start() < pos:
            continue
        open_at = m.end() - 1
        close = matching(text, open_at)
        inner = rewrite_calls(text[open_at + 1:close], fn)
        args = split_args(inner)
        replacement = fn(m.group(1), args)
        out.append(text[pos:m.start()])
        # A kept call keeps its spelling, including the space in `return (`.
        out.append(replacement if replacement is not None else f"{text[m.start():open_at]}({inner})")
        pos = close + 1
    out.append(text[pos:])
    return "".join(out)


RESULT_ARG = re.compile(r"\s*&(\w+)\s*=\s*(\w+)\s*$")
_RESULT_TEMPS = [0]


GO_AMD64_ARGS = ("rax", "rbx", "rcx", "rdi", "rsi", "r8", "r9", "r10", "r11")


def result_register_index(reg, abi):
    """Position at which a zword text passes register `reg` to a callee whose
    further results it reads: its index in Go's register convention, the
    only one zword prints `&reg=` for (Go internal ABI: arm64 x0..x15, the
    order of AAPCS64's x0..x7 extended; amd64 RAX, RBX, RCX, RDI, RSI,
    R8-R11, not the image's System V or Microsoft order), or None."""
    if abi == L.ABI_A64:
        m = re.fullmatch(r"x(\d+)", reg)
        return int(m.group(1)) if m and int(m.group(1)) < 16 else None
    return GO_AMD64_ARGS.index(reg) if reg in GO_AMD64_ARGS else None


def call_with_results(make_call, args, outs, carried, abi):
    """A call whose further results `outs` [(register, variable)] the text
    reads. A recorded callee leaves every register but the first result
    register as the caller set it, so a further result in register r is the
    value the text passed in r: the positional argument at r's index, or a
    carried `r=value`; with neither the run stops (the same rule as Borer's
    `f__rdx(args)`, zb_rdx_after in shims/borer.h). make_call(arg_texts)
    builds the call itself; arguments are evaluated once, in order."""
    _RESULT_TEMPS[0] += 1
    tag = _RESULT_TEMPS[0]
    temps = [f"zw_a{tag}_{i}" for i in range(len(args))]
    decl = "".join(f" zr_u64 {t} = (zr_u64)({a.strip()});" for t, a in zip(temps, args))
    carried_values = {}
    for a in carried:
        m = re.match(r"\s*(\w+)\s*=(?!=)\s*(.*)$", a, re.S)
        if m:
            carried_values[m.group(1)] = m.group(2).strip()
    assigns = []
    for reg, var in outs:
        index = result_register_index(reg, abi)
        if index is not None and index < len(temps):
            source = temps[index]
        elif reg in carried_values:
            source = f"(zr_u64)({carried_values[reg]})"
        else:
            source = f"(zr_stop(\"result in {reg} of a call without that argument\"), (zr_u64)0)"
        assigns.append(f" {var} = {source};")
    return f"({{{decl} zr_u64 zw_r{tag}_ = {make_call(temps)};{''.join(assigns)} zw_r{tag}_; }})"


def split_results(args):
    """A call's argument texts without its `&reg=var` results, and those."""
    outs = [RESULT_ARG.match(a).groups() for a in args if RESULT_ARG.match(a)]
    return [a for a in args if not RESULT_ARG.match(a)], outs


def rewrite_indirect(text, abi=None):
    """`(*e)(args)` and `((T (*)(P))e)(args)` become zr_icall."""
    for _ in range(200):
        masked = mask_strings(text)
        hit = None
        for m in re.finditer(r"\(\([^()]*\(\*\)\s*\([^()]*\)\)", masked):
            close = matching(text, m.start())
            if close + 1 < len(text) and text[close + 1] == "(":
                hit = (m.start(), close, text[m.end():close])
                break
        if not hit:
            for m in re.finditer(r"\(\*(?!\s*\))", masked):
                close = matching(text, m.start())
                if close + 1 < len(text) and text[close + 1] == "(":
                    hit = (m.start(), close, text[m.start() + 2:close])
                    break
        if not hit:
            return text
        start, close, target = hit
        args_close = matching(text, close + 1)
        args = [a for a in split_args(text[close + 2:args_close]) if a.strip()]
        # `(*e)(?)`: zword states that it does not know the arguments, as for
        # a named call (see `call` in `translate`): none is passed or compared.
        args = [a for a in args if a.strip() not in ("?", "...")]
        args, outs = split_results(args) if abi is not None else (args, [])
        if outs:
            call = call_with_results(
                lambda temps: f"zr_icall((zr_u64)({target}), {len(temps)}, "
                              f"(zr_u64[]){{0{''.join(', ' + t for t in temps)}}})",
                args, outs, [], abi)
        else:
            call = f"zr_icall((zr_u64)({target}), {len(args)}, (zr_u64[]){{0{''.join(', ' + a for a in args)}}})"
        text = text[:start] + call + text[args_close + 1:]
    raise TranslationError("too many indirect calls")


# -------------------------------------------------------------- the output
class Unit:
    """One generated C translation unit and what the comparison needs."""

    def __init__(self, tool, source, function, params, return_bits, callees, notes):
        self.tool = tool
        self.source = source
        self.function = function
        self.params = params  # list of (place, ctype): place is a register name, ("stack", off) or ("arg", i)
        self.return_bits = return_bits
        self.callees = callees  # id -> name as written
        self.notes = notes


def ctype_bits(ctype):
    t = ctype.replace("const", "").strip()
    if "*" in t:
        return 64
    m = INT_TYPE.match(t)
    if m:
        return min(int(m.group(1)), 64)
    return {"bool": 8, "_Bool": 8, "char": 8, "short": 16, "int": 32, "long": 64, "size_t": 64,
            "uintptr_t": 64, "intptr_t": 64, "float": 32, "double": 64, "void": 0}.get(t, 64)


def wrapper(function, params, return_type, abi, unit_prelude=""):
    """zr_invoke: copies the entry registers into the shim's variables and
    calls the function with each parameter taken from its place at entry."""
    regs = L.X64_REGS if abi != L.ABI_A64 else L.A64_REGS
    arg_regs = L.ARGS[abi]
    args = []
    integer_index = 0
    for position, (place, ctype) in enumerate(params):
        floating = ctype.strip() in ("float", "double")
        if isinstance(place, str) and re.match(r"(xmm|v)[0-9]+$", place):
            # A vector register the text names as a parameter (the entry
            # values of a variadic prologue's register save area): the
            # harness zeroes every vector register at entry in both runs,
            # so its value is 0.
            args.append(f"({ctype})0")
            continue
        elif isinstance(place, str):
            index = regs.index(place)
            value = f"zr_entry.gpr[{index}]"
        elif place[0] == "stack":
            value = f"*(zr_u64*)({L.STK_ENTRY:#x}ULL + {place[1]:#x})"
        elif floating:
            # A floating-point parameter arrives in a vector register, which
            # the harness zeroes at entry in both runs (it seeds integer
            # registers only): its value is 0.0.
            args.append(f"({ctype})0")
            continue
        else:
            # Microsoft x64 gives every parameter the slot of its position;
            # SysV AMD64 and AAPCS64 give integer registers to integer
            # parameters only, so a floating-point one does not take one.
            i = place[1] if abi == L.ABI_MS else integer_index
            integer_index += 1
            if i < len(arg_regs):
                value = f"zr_entry.gpr[{regs.index(arg_regs[i])}]"
            else:
                off = L.STACK_ARG0[abi] + 8 * (i - len(arg_regs))
                value = f"*(zr_u64*)({L.STK_ENTRY:#x}ULL + {off:#x})"
        cast = ctype if not floating else "zr_u64"
        args.append(f"({cast})({value})")
    call = f"{function}({', '.join(args)})"
    body = f"zr_u64 zr_invoke(void) {{\n    zr_shim_enter();\n"
    if return_type.strip() == "void":
        body += f"    {call};\n    return 0;\n}}\n"
    elif return_type.strip() in ("float", "double"):
        # A floating-point result is compared bit for bit with the vector
        # return register (xmm0 / d0) of the original run.
        body += (f"    union {{ {return_type.strip()} f; zr_u64 u; }} r = {{0}};\n"
                 f"    r.f = {call};\n    return r.u;\n}}\n")
    else:
        body += f"    return (zr_u64)({call});\n}}\n"
    return unit_prelude + "const int zr_has_text = 1;\n" + body


def return_bits_line(ctype):
    """The width the text declares for its result: what is compared."""
    if ctype.strip() == "void":
        return "const int zr_return_bits = 0;\n"
    if ctype.strip() in ("float", "double"):
        # Negative: the result is floating point, compared with the vector
        # return register of the original run.
        return f"const int zr_return_bits = -8 * (int)sizeof({ctype});\n"
    return f"const int zr_return_bits = 8 * sizeof({ctype});\n"


# The use-types layer declares a slot or a global that holds only functions'
# addresses `code_ptr_t` (zword.h) and stores a function designator to it
# without a cast (`g_1400353a0 = sub_140005460;`).
ZW_CODE_DECL = re.compile(r"^[ \t]*(?:extern )?code_ptr_t ([^;\n]*);[ \t]*$", re.M)


def code_pointer_names(text):
    """The names the text declares `code_ptr_t`."""
    names = set()
    for mo in ZW_CODE_DECL.finditer(text):
        for item in mo.group(1).split(","):
            name = re.match(r"\s*([A-Za-z_]\w*)", item)
            if name:
                names.add(name.group(1))
    return names


def function_values(body, code_names=()):
    """`sub_<hex>` used as a value, not called, is that function's address:
    a code pointer where it is stored to one of `code_names`, the names
    declared `code_ptr_t`, and an integer everywhere else."""
    for name in sorted(code_names):
        body = re.sub(rf"(?m)^([ \t]*{re.escape(name)} = )sub_([0-9a-f]+)\b(?=\s*;)",
                      r"\1((code_ptr_t)0x\2ULL)", body)
    return re.sub(r"\bsub_([0-9a-f]+)\b(?!\s*\()", r"((zr_u64)0x\1ULL)", body)


def callee_macros(callees, exits):
    lines = []
    for ident, name in callees.items():
        fn = "zr_call_exit" if ident in exits else "zr_call"
        lines.append(f"#define {name}(...) {fn}({ident}, ZR_NARGS(__VA_ARGS__), (zr_u64[]){{0, ##__VA_ARGS__}})")
    return "\n".join(lines) + "\n"


def collect_callees(body, exclude, is_intrinsic):
    masked = mask_strings(body)
    names = []
    for m in CALL_NAME.finditer(masked):
        name = m.group(1)
        if name in C_KEYWORDS or name in TYPE_WORDS or INT_TYPE.match(name) or name in exclude:
            continue
        if name.startswith(("zr_", "zw_", "zb_", "ZR_", "ZW_", "ZB_")) or is_intrinsic(name):
            continue
        if name not in names:
            names.append(name)
    return names


def unclaimed_results(body, rtype, notes):
    """`return;` in a function declared to return a value: the text claims
    no result on that path, which the harness then does not compare (both
    tools alike)."""
    if rtype.strip() == "void" or not re.search(r"\breturn\s*;", mask_strings(body)):
        return body
    notes.append("`return;` in a function with a result: that path's result is not compared")
    return sub_code(r"\breturn\s*;", "return ZR_NO_RESULT;", body)


def self_calls(body, function, rtype, notes, has_header=True):
    """A recursive call runs the function itself, as the original's does (its
    own entry is not a recorder). It is made through an unprototyped
    pointer, so a call with fewer arguments than the header compiles; the
    missing ones are what the convention leaves in their places."""
    lines = body.split("\n")
    head = next((i for i, l in enumerate(lines) if re.match(rf"^\S.*\b{re.escape(function)}\s*\(", l)), None) \
        if has_header else None
    changed = False
    for i, l in enumerate(lines):
        if i == head:
            continue
        new = sub_code(rf"\b{re.escape(function)}\s*\(", "ZR_SELF(", l)
        changed |= new != l
        lines[i] = new
    if not changed:
        return body
    notes.append("recursive calls made through an unprototyped pointer")
    return f"#define ZR_SELF (({rtype} (*)()){function})\n" + "\n".join(lines)


def identifiers(text):
    return set(re.findall(r"\b[A-Za-z_]\w*\b", mask_strings(text)))


# -------------------------------------------------------------------- zword
def zw_value(bits, call):
    """`call`, a helper that returns `unsigned __int128`, as the value of the
    width the intrinsic's name gives. The text computes on with C operators,
    which must wrap where that width does: `__multiply_high_64(a, b) - c` is
    a 64-bit difference."""
    return f"((uint{bits}_t){call})" if int(bits) in (8, 16, 32, 64) else call


ZW_FAMILIES = [
    # The variadic prologue's save of xmm0..xmm7 (source-expressions layer).
    (re.compile(r"__x86_save_vector_arguments$"),
     lambda m: "(a, c) zw_save_vector_arguments((zw_u128)(uintptr_t)(a), (c))"),
    (re.compile(r"__(add|subtract|multiply|xor|and|or|shift_left|shift_right|shift_arithmetic_right|rotate_right|"
                r"rotate_left|x86_shift_left|x86_shift_right|x86_shift_arithmetic_right|x86_bit_field_extract|"
                r"x86_zero_high_bits|bit_deposit|bit_extract)(\d+)$"),
     lambda m: "(a, b) " + zw_value(m.group(2), f"zw_bin(ZW_OP_{m.group(1).upper()}, {m.group(2)}, (a), (b))")),
    (re.compile(r"__(eq|ne|ult|ule|ugt|uge|slt|sle|sgt|sge)(\d+)$"),
     lambda m: f"(a, b) zw_cmp(ZW_PRED_{m.group(1).upper()}, {m.group(2)}, (a), (b))"),
    (re.compile(r"__(not|neg)(\d+)$"),
     lambda m: "(a) " + zw_value(m.group(2), f"zw_{m.group(1)}({m.group(2)}, (a))")),
    (re.compile(r"__(sext|zext)(\d+)_(\d+)$"),
     lambda m: "(a) " + zw_value(m.group(3), f"zw_{m.group(1)}({m.group(2)}, {m.group(3)}, (a))")),
    (re.compile(r"__extract(\d+)_(\d+)_at(\d+)$"),
     lambda m: "(a) " + zw_value(m.group(2), f"zw_extract({m.group(1)}, {m.group(2)}, {m.group(3)}, (a))")),
    (re.compile(r"__insert(\d+)_into(\d+)_at(\d+)$"),
     lambda m: "(a, b) " + zw_value(m.group(2),
                                    f"zw_insert({m.group(1)}, {m.group(2)}, {m.group(3)}, (a), (b))")),
    (re.compile(r"__load(\d+)$"), lambda m: "(a) " + zw_value(m.group(1), f"zw_load({m.group(1)}, (a))")),
    (re.compile(r"__store(\d+)$"), lambda m: f"(a, v) zw_store({m.group(1)}, (a), (v))"),
    (re.compile(r"__flags_(\w+?)_(add|subtract|multiply|xor|and|or|shift_left|shift_right|shift_arithmetic_right|"
                r"rotate_right|rotate_left|x86_shift_left|x86_shift_right|x86_shift_arithmetic_right|"
                r"x86_bit_field_extract|x86_zero_high_bits|bit_deposit|bit_extract)(\d+)$"),
     lambda m: f"(...) zw_flags(ZW_RULE_{m.group(1).upper()}, ZW_OP_{m.group(2).upper()}, {m.group(3)}, "
               f"ZR_NARGS(__VA_ARGS__), (zw_u128[]){{0, ##__VA_ARGS__}})"),
    (re.compile(r"__flag_(carry|parity|adjust|zero|sign|overflow|negative)$"),
     lambda m: f"(f) zw_flag(ZW_FLAG_{m.group(1).upper()}, (f))"),
    (re.compile(r"__x86_cond_(o|no|b|ae|e|ne|be|a|s|ns|p|np|l|ge|le|g)$"),
     lambda m: f"(f) zw_x86_cond(ZW_CC_{m.group(1).upper()}, (f))"),
    (re.compile(r"__(a64|arm)_cond_(eq|ne|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le)$"),
     lambda m: f"(f) zw_arm_cond(ZW_ACC_{m.group(2).upper()}, (f))"),
    (re.compile(r"__byte_swap_lane_bits(\d+)_(\d+)$"),
     lambda m: "(a) " + zw_value(m.group(2), f"zw_bswap({m.group(1)}, {m.group(2)}, (a))")),
    (re.compile(r"__count_leading_zeros_(\d+)$"),
     lambda m: "(a) " + zw_value(m.group(1), f"zw_clz({m.group(1)}, (a))")),
    (re.compile(r"__multiply_high(_signed)?_(\d+)$"),
     lambda m: "(a, b) " + zw_value(m.group(2),
                                    f"zw_mulh({1 if m.group(1) else 0}, {m.group(2)}, (a), (b))")),
    (re.compile(r"__repeat_lane_lane_bits(\d+)_(\d+)$"),
     lambda m: "(a) " + zw_value(m.group(2), f"zw_repeat({m.group(1)}, {m.group(2)}, (a))")),
]
ZW_EFFECT = re.compile(r"__((?:x86|aarch64|arm32)_\w+)$")
# AArch64 effects without an architecture prefix (src/aarch64_system_ir.rs).
# Match the emitted register names and barrier options so unrelated symbols
# beginning with __mrs_, __msr_, __dmb_, etc. still name callees.
ZW_A64_REGISTER = (
    r"(?:s[23]_[0-7]_c(?:[0-9]|1[0-5])_c(?:[0-9]|1[0-5])_[0-7]"
    r"|spsel|currentel|pan|uao|allint|daif|ssbs|tco|tindex"
    r"|(?:sp|ctr|dczid|pmcr|pmccntr|pmuserenr|tpidr|tpidrro|tpidr2|cntfrq|cnt[pv]ct(?:ss)?"
    r"|cnt[pv]_(?:tval|ctl|cval))_el0"
    r"|(?:midr|mpidr|revidr|id_aa64(?:pfr[01]|zfr0|smfr0|dfr[01]|afr[01]|isar[012]|mmfr[012])"
    r"|sctlr|actlr|cpacr|rgsr|gcr|ttbr[01]|tcr|ap(?:ia|ib|da|db|ga)key(?:lo|hi)|spsr|elr|sp"
    r"|icc_(?:pmr|iar1|eoir1|ctlr|sre|igrpen1|sgi1r)|afsr[01]|esr|tfsr|tfsre0|far|par|mair|amair"
    r"|vbar|isr|contextidr|tpidr|cntkctl|ccsidr|clidr|gmid|aidr|csselr|mdscr|oslar|oslsr|osdlr)_el1"
    r"|(?:hcr|spsr|elr|esr|far|vbar|tpidr|cntvoff|cnthctl)_el2)")
ZW_A64_X = r"x(?:[12]?[0-9]|30)"
ZW_A64_NO_INPUT = re.compile(
    rf"__(?:mrs_{ZW_A64_REGISTER}(?:__{ZW_A64_X})?"
    r"|msr_(?:(?:uao|pan|ssbs|tco|daifset|daifclr)_(?:[0-9]|1[0-5])|allint_[01])"
    r"|clrex|ssbb|pssbb|isb|sb|dsb_(?:osh|nsh|ish|sy)nxs|dmb_option[04]"
    r"|d[ms]b_(?:[oni]sh(?:ld|st)?|ld|st|sy|option8|option12))")
ZW_A64_MSR = re.compile(rf"__msr_(?!spsel|sp_el0){ZW_A64_REGISTER}")
# The x86 fences, which the text prints as lines of their own.
ZW_X86_FENCES = {"__mfence", "__lfence", "__sfence"}
ZW_STOPS = {"__opaque", "__unknown_continuation", "__jump_indirect", "__jump_unrecovered", "__continue_in_parent", "__trap", "__no_fallthrough",
            "__function_end",
            "__switch", "__unrecovered_call", "__int2c", "__invalid_exit", "__invalid_statement", "__invalid_intrinsic",
            "__invalid_operand", "__invalid_leaf", "__slot_address"}
UNCERTAIN = "ZR_UNCERTAIN_ARGUMENT"
# A System V AMD64 call argument zword passes in an XMM register
# (`/*double*/ v`, `/*float*/ v`, `/*xmm0*/ v` after the integer arguments).
VECTOR = "ZR_VECTOR_ARGUMENT"
VECTOR_ARGUMENT = re.compile(r"([(,]\s*(?:/\*\?\*/\s*)?)/\*(?:float|double|xmm\d+)\*/")
# The return type is any type zword prints: `uint64_t`, `void`, a narrower
# `uintN_t`, a library type from the prototype database (`LRESULT`,
# `size_t`, defined by shims/zword_types.h) or a pointer (`char *name(`).
ZW_HEADER = re.compile(r"^((?:(?:const|struct|union|enum|unsigned|signed)\s+)*[A-Za-z_]\w*"
                       r"(?:\s*\*+\s*|\s+))([A-Za-z_~][\w:~]*)\((.*)\) \{$")
# The name the unit defines a zword function under when its definition
# carries the function's own name from the binary (zword prints a table's
# name there from callee-names-v7 on, `sub_<entry>` otherwise): a C
# identifier that cannot collide with the harness's or a callee's names.
ZW_SELF_NAME = "zw_self_function"
# `store_memory_lanes` is the AArch64 store of several registers' lanes (ST1 to ST4), an
# effect zword prints under no architecture prefix. The runtime does not implement it, so
# the replay stops there like at `load_lanes`. Its operands are never arguments of a call:
# `reg=value` before semantic bit 84 (dropped as registers set for a call, which left a
# call to a function that does not exist), by role from it on (`src1=v1, address=x1`,
# which are no registers and did not compile).
ZW_VALUE_OPS = re.compile(r"__(byte_swap|count_leading_zeros|multiply_high|repeat_lane|packed_shift_left|"
                          r"arm32_add8_ge|arm32_select8|packed_binary|load_lanes|store_memory_lanes)\w*$")


def zword_a64_system_inputs(name, args):
    """The inputs of an AArch64 register or barrier effect, or None for a call."""
    if not args and ZW_A64_NO_INPUT.fullmatch(name):
        return args
    if not ZW_A64_MSR.fullmatch(name):
        return None
    if name == "__msr_tindex":
        # TCHANGE gives a 7-bit immediate (including zero for XZR) or
        # the low 7 bits of an X register.
        if len(args) != 1:
            return None
        value = args[0].strip()
        if re.fullmatch(r"[0-9]|0x(?:[a-f]|[1-7][0-9a-f])", value):
            return ["src=" + value]
        if not value.endswith(" & 0x7f"):
            return None
    # MSR from XZR has no register operand.
    if not args or (len(args) == 1 and re.match(rf"\s*{ZW_A64_X}\s*=(?!=)", args[0])):
        return args
    return None


def zword_is_effect(name):
    return bool(ZW_EFFECT.match(name)) and not re.match(r"__(x86|a64|arm)_cond_", name) and \
        not any(f[0].match(name) for f in ZW_FAMILIES)


def zword_is_intrinsic(name):
    """zword spells every operation without a C operator as `__name`; an
    import or symbol that happens to start with two underscores is a call."""
    return name.startswith("__") and (
        name in ZW_STOPS or name == "__u128" or name.startswith(("__float_", "__result_"))
        or zword_is_effect(name)
        or bool(ZW_VALUE_OPS.match(name)) or any(f[0].match(name) for f in ZW_FAMILIES))


RESULT_LINE = re.compile(r"^([ \t]*)((?:u?int\d+_t|flags_t)[ \t]+)?(v\d+) = __result_(\w+)\(\);[ \t]*$", re.M)
DECLARATION = re.compile(r"^\s*(?:u?int\d+_t|flags_t)\s+v\d+\s*(?:,\s*v\d+\s*)*;\s*$")
CALL_LINE = re.compile(r"(?:^|=)\s*([A-Za-z_][\w]*)\s*\((.*)\);\s*$")
INNER_CALL = re.compile(r"([A-Za-z_]\w*)\s*\(")


def recorded_register(lines, index, reg, abi):
    """What a recorder leaves in `reg` after the call on the line before the
    result lines at `index`: the argument register as the caller set it,
    when the call passes it and its value is a plain expression (no call of
    its own); otherwise None."""
    j = index - 1
    while j >= 0 and RESULT_LINE.match(lines[j]):
        j -= 1
    if j < 0:
        return None
    m = CALL_LINE.search(lines[j])
    if not m or m.group(1) in C_KEYWORDS:
        return None
    order = L.ARGS.get(abi, [])
    if reg not in order:
        return None
    args = [a.replace(UNCERTAIN, "").strip() for a in split_args(m.group(2))]
    args = [a for a in args if not re.match(r"\w+\s*=(?!=)", a)]
    position = order.index(reg)
    if position >= len(args):
        return None
    value = args[position]
    if any(n.group(1) not in TYPE_WORDS and not INT_TYPE.match(n.group(1))
           for n in INNER_CALL.finditer(value)):
        return None
    return value


def lazy_results(body, abi=None):
    """`v = __result_<reg>();` is a call's result in a register after its
    first. Callees are recorders, which leave the argument registers as the
    caller set them (the same rule as Borer's `f__rdx`): where the call
    passes that register, the result is that argument's value. Otherwise,
    like an `unknown_*` value, it stops the run where it is read, not where
    the call is: the assignment is dropped and each read of the variable
    becomes a stop."""
    lines = body.split("\n")
    lazy = {}
    for i, line in enumerate(lines):
        m = RESULT_LINE.match(line)
        if not m:
            continue
        value = recorded_register(lines, i, m.group(4), abi)
        if value is not None:
            lines[i] = f"{m.group(1)}{m.group(2) or ''}{m.group(3)} = (zr_u64)({value});"
        else:
            lazy[m.group(3)] = (i, m.group(4))
    body = "\n".join(lines)
    # Only a variable that line alone assigns stands for the result.
    lazy = {v: r for v, r in lazy.items()
            if len(re.findall(rf"\b{v}\s*=(?!=)", body)) == 1}
    lines = body.split("\n")
    for var, (i, _) in lazy.items():
        m = RESULT_LINE.match(lines[i])
        lines[i] = f"{m.group(1)}{m.group(2)}{var};" if m.group(2) else ""
    if not lazy:
        return "\n".join(lines)
    out = []
    for line in lines:
        if not DECLARATION.match(line):
            for var, (_, reg) in lazy.items():
                line = re.sub(rf"\b{var}\b(?!\s*=(?!=))",
                              f"(zr_stop(\"unknown value result_{reg}\"), {var})", line)
        out.append(line)
    return "\n".join(out)


ZW_IDENTIFIED = re.compile(r"\bidentified from (?:its|their) code: ([^;]*)")
ZW_ALIAS = re.compile(r"([A-Za-z_~][\w:~]*) = (sub_[0-9a-f]+)")
ZW_VIA = re.compile(r"\s*/\* via (sub_[0-9a-f]+) \*/")


def zword_aliases(lines):
    """The addresses zword's text gives the callees it names from their code
    (`// assumes: ...; callee identified from its code: atexit = sub_140001c64`,
    from callee-names-v7 on): the name as printed, and the function it stands
    for. A call is replayed against the function the text says it calls."""
    out = {}
    for line in lines:
        if not line.lstrip().startswith("//"):
            continue
        for m in ZW_IDENTIFIED.finditer(line):
            for name, sub in ZW_ALIAS.findall(m.group(1)):
                out[name] = sub
    return out


def zword_unalias(text, aliases):
    """`text` with every call to a name in `aliases` made to the function it
    stands for, and every call zword prints under the name of what it
    reaches through a thunk at an address (`f(x) /* via sub_<hex> */`) made
    to that address, as the original makes it."""
    for name, sub in aliases.items():
        text = re.sub(rf"(?<![\w:~]){re.escape(name)}(?=\s*\()", sub, text)
    out, at = [], 0
    for m in ZW_VIA.finditer(text):
        # The call the comment follows: the identifier before the balanced
        # argument list that ends just before the comment.
        close = m.start() - 1
        while close >= 0 and text[close] in " \t":
            close -= 1
        if close < 0 or text[close] != ")":
            continue
        depth, open_ = 0, close
        while open_ >= 0:
            depth += {")": 1, "(": -1}.get(text[open_], 0)
            if depth == 0:
                break
            open_ -= 1
        callee = re.search(r"([A-Za-z_~][\w:~]*)\s*$", text[at:open_])
        if open_ < 0 or not callee:
            continue
        start = at + callee.start(1)
        out.append(text[at:start] + m.group(1) + text[open_:close + 1])
        at = m.end()
    out.append(text[at:])
    return "".join(out)


ZW_LITERAL = r'L?"(?:[^"\\]|\\.)*"'
# zword's constant literals (semantic profiles with constant literals,
# docs/pseudocode-semantics.md "Constant addresses"): the address the comment
# after each keeps is what the code computes. A string passed straight to a
# call stays a literal (compared as a string); every other form is replayed
# as its address, which the image mapping holds.
ZW_CONSTANTS = [
    (re.compile(rf'\(uint(32|64)_t\)(?:{ZW_LITERAL}|&[A-Za-z_]\w*) /\* (0x[0-9a-f]+)'
                r'(?:, truncated, \d+ bytes)? \*/'),
     lambda m: f"((uint{m.group(1)}_t){m.group(2)}ULL)"),
    (re.compile(r'\(\(uint(32|64)_t\)&[A-Za-z_]\w* \+ 0x[0-9a-f]+\) /\* (0x[0-9a-f]+) \*/'),
     lambda m: f"((uint{m.group(1)}_t){m.group(2)}ULL)"),
    (re.compile(rf'{ZW_LITERAL} /\* (0x[0-9a-f]+), truncated, \d+ bytes \*/'),
     lambda m: f"((zr_u64){m.group(1)}ULL)"),
    (re.compile(r'(?<!&)&[A-Za-z_]\w* /\* (0x[0-9a-f]+) \*/'),
     lambda m: f"((zr_u64){m.group(1)}ULL)"),
    # The use-types layer: a load of a Mach-O `__got` entry bound to an
    # import prints as the import's address with the entry's address after
    # it (`&kCFAllocatorDefault /* 0x3e3e38, import pointer */`). The import
    # has no address in the image: the replay reads the entry, as the load
    # the name stands for did.
    (re.compile(r'\(uint64_t\)&[A-Za-z_]\w* /\* (0x[0-9a-f]+), import pointer \*/'),
     lambda m: f"((uint64_t)*(zr_u64*){m.group(1)}ULL)"),
    (re.compile(r'(?<!&)&[A-Za-z_]\w* /\* (0x[0-9a-f]+), import pointer \*/'),
     lambda m: f"(*(zr_u64*){m.group(1)}ULL)"),
    # The names layer (docs/pseudocode-semantics.md "Names for addresses"):
    # an import thunk by its import's name, a Mach-O constant CFString, and
    # a mapped data address `&g_<hex>` are their addresses.
    (re.compile(r'\(uint(32|64)_t\)[A-Za-z_]\w* /\* (0x[0-9a-f]+), import thunk \*/'),
     lambda m: f"((uint{m.group(1)}_t){m.group(2)}ULL)"),
    (re.compile(r'(?<![\w)])[A-Za-z_]\w* /\* (0x[0-9a-f]+), import thunk \*/'),
     lambda m: f"((zr_u64){m.group(1)}ULL)"),
    (re.compile(rf'\(uint(32|64)_t\)CFSTR\({ZW_LITERAL}\) /\* (0x[0-9a-f]+) \*/'),
     lambda m: f"((uint{m.group(1)}_t){m.group(2)}ULL)"),
    (re.compile(rf'CFSTR\({ZW_LITERAL}\) /\* (0x[0-9a-f]+) \*/'),
     lambda m: f"((zr_u64){m.group(1)}ULL)"),
    (re.compile(r'\(uint(32|64)_t\)&g_([0-9a-f]+)\b(?!\s*[\[.])'),
     lambda m: f"((uint{m.group(1)}_t)0x{m.group(2)}ULL)"),
    (re.compile(r'(?<!&)&g_([0-9a-f]+)\b(?!\s*[\[.])'),
     lambda m: f"((zr_u64)0x{m.group(1)}ULL)"),
]


# The use-types layer names a global or an array by the data symbol at its
# address, which the comment after each declared name keeps
# (`extern uint64_t PyExc_TypeError /* 0xa37200 */;`,
# `extern uint8_t _Py_ctype_table[] /* 0x78c240 */;`).
# A line may also declare globals named by their addresses after them
# (`extern uint64_t PyExc_OverflowError /* 0xa31a60 */, g_73d028;`).
ZW_SYMBOL_ITEM = r"(?:[A-Za-z_]\w*(?:\[\])? /\* 0x[0-9a-f]+ \*/|g_[0-9a-f]+)"
ZW_SYMBOL_DECL = re.compile(
    r"^[ 	]*extern ((?:const |unsigned |signed |struct |union |enum )*[A-Za-z_]\w*(?: \*+|\s))\s*"
    rf"((?:{ZW_SYMBOL_ITEM}, )*[A-Za-z_]\w*(?:\[\])? /\* 0x[0-9a-f]+ \*/(?:, {ZW_SYMBOL_ITEM})*);[ 	]*$", re.M)
ZW_SYMBOL_NAME = re.compile(r"([A-Za-z_]\w*)(\[\])? /\* (0x[0-9a-f]+) \*/|\bg_([0-9a-f]+)\b")


def zword_symbol_globals(text):
    """Text without the declarations of globals and arrays named by data
    symbols, and the macros that make each name the object at its address."""
    defines = []

    def declared(mo):
        ty = mo.group(1).strip()
        for name, array, address, hex_ in ZW_SYMBOL_NAME.findall(mo.group(2)):
            if hex_:
                defines.append(f"#define g_{hex_} (*({ty}*)0x{hex_}ULL)")
            elif array:
                defines.append(f"#define {name} (({ty}*){address}ULL)")
            else:
                defines.append(f"#define {name} (*({ty}*){address}ULL)")
        return ""

    return ZW_SYMBOL_DECL.sub(declared, text), defines


def zword_constants(text):
    """Text with zword's constant literals and data names as their addresses."""
    count = 0
    for pattern, address in ZW_CONSTANTS:
        text, n = pattern.subn(address, text)
        count += n
    return text, count


def zword_types_include(abi):
    """The include of shims/zword_types.h (generated by
    src/decompile/library_types/type_shim.rs): the library type names zword
    prints (DWORD, HWND, size_t, EFI_GUID, ...) at the widths of the image's
    data model, LLP64 for PE text and LP64 otherwise."""
    return ("#define ZW_LLP64 1\n" if abi == L.ABI_MS else "") + "#include \"zword_types.h\"\n"


# `unsigned long` / `signed long` (optionally `int`) that are not `long long`
# or `long double`; LONG_ALONE covers a bare `long`.
UNSIGNED_LONG = r"\bunsigned\s+long\b(?!\s+long\b)(?!\s+double\b)(?:\s+int\b)?"
SIGNED_LONG = r"\bsigned\s+long\b(?!\s+long\b)(?!\s+double\b)(?:\s+int\b)?"


def zword_llp64_longs(text):
    """PE text with C `long` spelled at its LLP64 width (32 bits)."""
    text = sub_code(UNSIGNED_LONG, "uint32_t", text)
    text = sub_code(SIGNED_LONG, "int32_t", text)
    return sub_code(LONG_ALONE, "int32_t", text)


ZW_STRUCT = re.compile(r"^struct (s_[0-9a-f]+_\d+) \{\n(.*?)^\};", re.M | re.S)
ZW_FIELD = re.compile(r"^\s*(?:uint(?:8|16|32|64|128)_t |struct s_[0-9a-f]+_\d+ \*)field_([0-9a-f]+)"
                      r"(?: __attribute__\(\(packed\)\))?;", re.M)
ZW_TAIL_PAD = re.compile(r"^\s*uint8_t pad_([0-9a-f]+)\[(0x[0-9a-f]+|\d+)\];\s*\Z", re.M)


def zword_struct_asserts(body):
    """The structures zword's struct-types layer defines above the function
    (`struct s_<entry>_<n> { uint8_t pad_0[0x10]; uint32_t field_10; };`),
    each followed by static assertions that every field sits at the byte
    offset its name states: the offset the instructions access. A field may
    be declared `__attribute__((packed))` (a frame object whose fields are
    not at multiples of their width, such as an `os_log` argument buffer).
    A definition that ends with padding is a frame object's (`struct
    s_<entry>_<n> local_48;`): its size is asserted too, the bytes of the
    object whose address the text gives to callees."""
    def asserts(mo):
        name = mo.group(1)
        out = mo.group(0) + "".join(
            f"\n_Static_assert(__builtin_offsetof(struct {name}, field_{offset}) == 0x{offset}, "
            f"\"{name}.field_{offset}\");"
            for offset in ZW_FIELD.findall(mo.group(2)))
        tail = ZW_TAIL_PAD.search(mo.group(2))
        if tail:
            size = int(tail.group(1), 16) + int(tail.group(2), 0)
            out += f"\n_Static_assert(sizeof(struct {name}) == {size:#x}, \"{name} size\");"
        return out
    return ZW_STRUCT.sub(asserts, body)


ZW_LIBRARY_TYPE = re.compile(r"^(    )?(?:typedef )?((?:struct|union) (?!s_[0-9a-f]+_\d+ )(\w+)) \{\n"
                             r"(.*?)^(?(1)    )\}(?: (\w+)(?:\[1\])?)?;", re.M | re.S)
ZW_PAD = re.compile(r"^ +uint8_t pad_([0-9a-f]+)\[(0x[0-9a-f]+|\d+)\];$", re.M)


def zword_library_types(body):
    """The library types zword's named-objects layer defines (`struct stat64
    {` ... `};`, `typedef struct __sigset_t {` ... `} sigset_t;`), each
    followed by static assertions: each padding array sits at the offset its
    name states, and padding at the end gives the size. The definitions at
    the start of the function's body have its scope, so they are the ones
    compiled, whatever zword_types.h says of the same names. One the header
    needs stands above the function: it gets a name of the unit's own
    (`zt_tm`)."""
    above = [mo for mo in ZW_LIBRARY_TYPE.finditer(body) if not mo.group(1)]

    def asserts(mo):
        indent, name, tag = mo.group(1) or "", mo.group(2), mo.group(3)
        pads = ZW_PAD.findall(mo.group(4))
        out = mo.group(0) + "".join(
            f"\n{indent}_Static_assert(__builtin_offsetof({name}, pad_{at}) == 0x{at}, \"{tag} pad_{at}\");"
            for at, _ in pads)
        if pads and mo.group(4).rstrip().endswith(f"pad_{pads[-1][0]}[{pads[-1][1]}];"):
            size = int(pads[-1][0], 16) + int(pads[-1][1], 0)
            out += f"\n{indent}_Static_assert(sizeof({name}) == {size:#x}, \"{tag} size\");"
        return out

    body, found = ZW_LIBRARY_TYPE.subn(asserts, body)
    for mo in above:
        body = sub_code(rf"\b(struct|union) {mo.group(3)}\b", rf"\1 zt_{mo.group(3)}", body)
        if mo.group(5):
            body = sub_code(rf"\b{mo.group(5)}\b", f"zt_{mo.group(5)}", body)
    return body, found


def zword_unit(lines, abi, resolve, exits, jumps_via_rax=lambda name: False, keeps_rax=lambda name: False):
    """lines: zword's text; resolve(name) -> canonical callee; exits:
    canonical callees that do not return; jumps_via_rax(name): the callee is
    only `jmp rax`, so a call to it with `rax=` carried calls that value."""
    notes = []
    aliases = zword_aliases(lines)
    text = "\n".join(l for l in lines if not l.lstrip().startswith("//"))
    code_names = code_pointer_names(text)
    text, symbol_globals = zword_symbol_globals(text)
    text, constants = zword_constants(text)
    if constants:
        notes.append("constants printed as strings or data names replayed as their addresses")
    if aliases or ZW_VIA.search(text):
        text = zword_unalias(text, aliases)
        notes.append("callees the text names by a library rule or through a thunk called by address")
    head = next((l for l in text.splitlines() if ZW_HEADER.match(l)), None)
    if not head:
        raise TranslationError("no function header")
    # In the header `/*?*/` marks a register the function may not take. It
    # is a parameter like the others: the recorder has every register.
    if "/*?*/" in head:
        text, head = text.replace(head, head.replace("/*?*/ ", ""), 1), head.replace("/*?*/ ", "")
    # `/*?*/` marks an argument zword is not sure the callee takes; it is
    # kept as a marker through comment removal.
    # A System V AMD64 call's XMM arguments (the floats-and-saves layer)
    # follow its integer ones, by value class: the recorder sees the integer
    # argument registers only, so they are marked and not passed. (A
    # Microsoft x64 XMM argument takes its position's place and is passed as
    # before.)
    if abi == L.ABI_SYSV:
        text = VECTOR_ARGUMENT.sub(lambda m: f"{m.group(1)} {VECTOR} ", text)
    text = text.replace("/*?*/", f" {UNCERTAIN} ")
    rtype, function, plist = ZW_HEADER.match(head).groups()
    printed_function = function
    rtype = rtype.strip()
    if not re.fullmatch(r"sub_[0-9a-f]+", function):
        # A named definition. Only the definition is renamed: a call the
        # body makes under the same name is a call of the image's function
        # by its name, recorded as it was when the definition was printed
        # `sub_<entry>` (zword spelled the function's own name at its
        # recursive calls before callee-names v7 too).
        # `char *name(` has no space before the name.
        renamed = re.sub(rf"(?<![\w:~]){re.escape(function)}\(", f"{ZW_SELF_NAME}(", head, count=1)
        text = text.replace(head, renamed, 1)
        head, function = renamed, ZW_SELF_NAME
    params = []
    regs = REG_X64 if abi != L.ABI_A64 else REG_A64
    for p in [p.strip() for p in plist.split(",") if p.strip()]:
        # A pointer parameter (`uint32_t *rdi`) is still the register.
        name = p.split()[-1].lstrip("*")
        m = re.match(r"stack_([0-9a-f]+)$", name)
        if m:
            params.append((("stack", int(m.group(1), 16)), "zr_u64"))
        elif name in regs:
            params.append((name, "zr_u64"))
        else:
            raise TranslationError(f"parameter {name} is neither a register nor a stack slot")
    body = lazy_results(strip_comments(text), abi)
    if ZW_STRUCT.search(body):
        body = zword_struct_asserts(body)
        notes.append("structures the text defines checked field by field with static assertions")
    body, library = zword_library_types(body)
    if library:
        notes.append("library types the text defines compiled from its own definitions")
    if abi == L.ABI_MS:
        # Windows is LLP64: a C `long` zword prints from a prototype is 32
        # bits there; the harness compiles for x86-64 Linux, where it is 64.
        lp = zword_llp64_longs(body)
        if lp != body:
            notes.append("PE: `long` is 32 bits (LLP64)")
        body = lp
    # A global the text names by its address (`extern uint32_t g_6b094;`, zword's
    # inferred-types layer) is the object at that address.
    globals_ = list(symbol_globals)

    # The array-types layer declares an array at a fixed address
    # (`extern uint64_t g_744c80[];`): its name is a pointer to the address.
    def array_global(mo):
        globals_.append(f"#define g_{mo.group(2)} (({mo.group(1).strip()}*)0x{mo.group(2)}ULL)")
        return ""

    body = re.sub(r"^[ 	]*extern ((?:const |unsigned |signed |struct |union |enum )*[A-Za-z_]\w*(?: \*+|\s))\s*g_([0-9a-f]+)\[\];[ 	]*$",
                  array_global, body, flags=re.M)

    # The propagated-types layer declares one a library type or
    # `const char *` holds (`extern HWND g_1400361b8;`, `extern void *g_x;`).
    def named_global(mo):
        ty = mo.group(1).strip()
        for name in re.findall(r"g_([0-9a-f]+)", mo.group(2)):
            globals_.append(f"#define g_{name} (*({ty}*)0x{name}ULL)")
        return ""

    body = re.sub(r"^[ 	]*extern ((?:const |unsigned |signed |struct |union |enum )*[A-Za-z_]\w*(?: \*+|\s))\s*(g_[0-9a-f]+(?:, g_[0-9a-f]+)*);[ 	]*$",
                  named_global, body, flags=re.M)
    # Import and symbol names zword prints as found (MSVC decorations, Go
    # and Objective-C punctuation) spelled as C identifiers.
    spelled = {}

    def spell(mo):
        ident = sanitize(mo.group(1))
        spelled[ident] = mo.group(1)
        return ident + "("

    # `~` belongs to the name of a C++ destructor (`ACFUFile::~ACFUFile(x0)`); without it
    # the qualifier was left in the unit as an undeclared identifier.
    body = re.sub(r"(?<![\w\"])((?:\?|[A-Za-z_])[\w?@$.:/<>~]*[?@$.:/<>][\w?@$.:/<>~]*)\(", spell, body)
    registers = REG_X64 if abi != L.ABI_A64 else REG_A64

    def call(name, args):
        if name in C_KEYWORDS or name in TYPE_WORDS:
            return None  # `return (*p)(...)`, `sizeof (x)`: not a call
        # An image symbol can have the same spelling as a barrier, e.g. __isb().
        if name.startswith("__") and name != printed_function and name not in spelled:
            if abi == L.ABI_A64:
                inputs = zword_a64_system_inputs(name, args)
            else:
                inputs = [] if name in ZW_X86_FENCES and not args else None
            if inputs is not None:
                target = resolve(name)
                if isinstance(target, str) and target.startswith("unresolved:"):
                    return effect(name, inputs)
        if zword_is_effect(name):
            return effect(name, args)
        if zword_is_intrinsic(name):
            return None
        args, outs = split_results(args)
        # `f(?)` and `f(x, ...)`: zword states that it does not know the
        # (further) arguments. The text passes none there, so none is
        # compared, like a call printed with fewer arguments than it has.
        if any(a.strip() in ("?", "...") for a in args):
            notes.append("arguments the text marks unknown (? or ...) are not passed")
            args = [a for a in args if a.strip() not in ("?", "...")]
        kept = [a for a in args if not re.match(r"\s*(\w+)\s*=(?!=)", a) or
                re.match(r"\s*(\w+)", a).group(1) not in registers]
        carried = [a for a in args if a not in kept]
        # Arguments the text marks as uncertain (zword's `/*?*/`) are passed
        # and compared like any other: Borer has no such mark, so dropping
        # them would leave a wrong extra argument unscored for zword alone.
        if any(a.strip().startswith(UNCERTAIN) for a in kept):
            notes.append("arguments marked uncertain (/*?*/) passed and compared")
        kept = [a.replace(UNCERTAIN, "") for a in kept]
        if any(a.strip().startswith(VECTOR) for a in kept):
            notes.append("System V XMM arguments (/*double*/, /*float*/, /*xmmN*/) not passed: "
                         "the recorder sees the integer argument registers only")
            kept = [a for a in kept if not a.strip().startswith(VECTOR)]
        rax = next((re.sub(r"^\s*rax\s*=", "", a) for a in carried if re.match(r"\s*rax\s*=", a)), None)
        if rax is not None and jumps_via_rax(name):
            notes.append("call to a jmp-rax trampoline with rax carried: a call to rax")
            return (f"zr_icall((zr_u64)({rax.strip()}), {len(kept)}, "
                    f"(zr_u64[]){{0{''.join(', ' + a.strip() for a in kept)}}})")
        if rax is not None and keeps_rax(name):
            notes.append("stack-cookie check with rax carried: its value is rax")
            return f"({{ {name}({', '.join(a.strip() for a in kept)}); (zr_u64)({rax.strip()}); }})"
        if carried:
            notes.append("register arguments the convention does not pass dropped")
        if outs:
            notes.append("further call results (&reg=var) are what the recorded callee left in reg")
            return call_with_results(lambda temps: f"{name}({', '.join(temps)})", kept, outs, carried, abi)
        return f"{name}({', '.join(a.strip() for a in kept)})"

    def effect(name, args):
        reads, outs = [], []
        # The valid-C spelling: the results the name lists after `__`, each
        # written through a `&var` argument after the inputs, or the one
        # result selected without a member access.
        base, *named = name[2:].split("__")
        name = "__" + base
        pointers = [a for a in args if re.match(r"\s*&\s*[A-Za-z_]\w*\s*$", a)]
        if named and len(named) == len(pointers) and pointers == args[len(args) - len(pointers):]:
            args = args[:len(args) - len(pointers)] + [
                f"&{r}={a.strip()[1:].strip()}" for r, a in zip(named, pointers)]
            named = []
        keyed = [re.match(r"\s*(&?)(\w+)\s*=(?!=)\s*(.*)$", a, re.S) for a in args]
        if named and len(named) > 1:
            raise TranslationError(f"effect results without their variables: {name}")
        if args and not any(keyed):
            # A value operation spelled with positional operands under an architecture
            # prefix (`__aarch64_aesmc(__aarch64_aese(a, b))`, the AES rounds zword lifts
            # from the AES sweep profiles on): no machine-state record names its operands
            # and the runtime does not implement it, so the replay stops there, as it
            # does at every other value operation outside zword.h.
            return f"(zr_stop(\"intrinsic {name[2:]}\"), (zw_u128)0)"
        for a, m in zip(args, keyed):
            if not m:
                raise TranslationError(f"effect argument without a register: {a.strip()[:40]}")
            (outs if m.group(1) else reads).append((m.group(2), m.group(3).strip()))
        # A vector register's field holds all 128 bits, as does an ARM
        # effect's operand by role (`src1=v1`), which may be one.
        fields = ", ".join(f".{r} = ({'zw_u128' if re.match(r'((xmm|v)[0-9]+|src[1-4])$', r) else 'zr_u64'})({v})"
                           for r, v in reads)
        mask = " | ".join(f"ZW_HAS({r})" for r, _ in reads) or "0"
        state = f"zw_effect(\"{name[2:]}\", (zw_state){{{fields}{', ' if fields else ''}.set = {mask}}})"
        if outs:
            assigns = "".join(f" {v} = zw_o_.{r};" for r, v in outs)
            return f"({{ zw_state zw_o_ = {state};{assigns} zw_o_; }})"
        if named:
            return f"({state}).{named[0]}"
        return state

    body = rewrite_calls(body, call)
    body = body.replace(UNCERTAIN, "").replace(VECTOR, "")
    body = unclaimed_results(body, rtype, notes)
    body = rewrite_indirect(body, abi)
    body = function_values(body, code_names)
    body = self_calls(body, function, rtype, notes)
    ids = identifiers(body)
    prelude = []
    for ident in sorted(ids):
        if zword_is_intrinsic(ident):
            fam = next((f for f in ZW_FAMILIES if f[0].match(ident)), None)
            if fam:
                prelude.append(f"#define {ident}{fam[1](fam[0].match(ident))}")
            elif ident == "__u128":
                pass
            elif ident in ZW_STOPS:
                prelude.append(f"#define {ident}(...) zr_stop(\"{ident[2:]}\")")
            elif ident.startswith("__float_"):
                prelude.append(f"#define {ident}(...) (zr_stop(\"{ident[2:]}\"), 0)")
            elif zword_is_effect(ident) or ident.startswith(("__x86_", "__a64_", "__arm_")):
                pass  # rewritten to zw_effect, or a condition family
            else:
                prelude.append(f"#define {ident}(...) (zr_stop(\"intrinsic {ident[2:]}\"), (zw_u128)0)")
        elif re.match(r"(unknown|undefined)_\w+$", ident):
            prelude.append(f"#define {ident} (zw_unknown(\"{ident}\"))")
        elif abi == L.ABI_A64 and ident in A64_UNRECORDED_STATE and \
                not re.search(r"\b%s\s*\(|\b(?:u?int\d+_t|flags_t)\s+%s\b" % (ident, ident), body):
            # Entry state the recorder does not capture: reading it stops the replay.
            prelude.append(f"#define {ident} (zw_unknown(\"{ident}\"))")
    prelude += globals_
    # A detached cleanup is a second definition, not a call. Give just
    # the definition a private name so a real callee with the same
    # spelling still has a recorder. Compile the whole cleanup body.
    if "landing_pad_" in body:
        lines = body.split("\n")
        for index, line in enumerate(lines):
            header = ZW_HEADER.match(line)
            if header and header.group(2) != function and re.fullmatch(r"landing_pad_[0-9a-f]+", header.group(2)):
                at = header.start(2)
                lines[index] = line[:at] + "zw_" + line[at:]
        body = "\n".join(lines)
    names = collect_callees(body, {function}, zword_is_intrinsic)
    callees = {i: n for i, n in enumerate(names)}
    exit_ids = {i for i, n in callees.items() if resolve(spelled.get(n, n)) in exits}
    source = ("#include \"zr_runtime.h\"\n#include \"zword.h\"\n" + zword_types_include(abi) +
              "\n".join(prelude) + "\n" +
              callee_macros(callees, exit_ids) + body + "\n" +
              return_bits_line(rtype) + wrapper(function, params, rtype, abi))
    return Unit("zword", source, function, params, 64 if rtype != "void" else 0,
                {i: spelled.get(n, n) for i, n in callees.items()}, sorted(set(notes)))


# -------------------------------------------------------------------- Borer
BORER_SIG = re.compile(r"^// signature: (.*?)\s*$")
BORER_LAYOUT = re.compile(r"^// layout (\w+): (.*)$")
LAYOUT_TYPES = {"u8": "uint8_t", "u16": "uint16_t", "u32": "uint32_t", "u64": "uint64_t",
                "i8": "int8_t", "i16": "int16_t", "i32": "int32_t", "i64": "int64_t",
                "f32": "float", "f64": "double", "ptr": "uint64_t"}
KNOWN_SCALARS = {"void", "char", "bool", "_Bool", "float", "double", "int", "long", "short", "unsigned",
                 "signed", "size_t", "uintptr_t", "intptr_t", "ssize_t", "wchar_t", "uint128_t", "int128_t"}
# `long` (or `long int`) that is not part of `long long` or `long double`.
LONG_ALONE = r"(?<!long )\blong\b(?! long\b)(?! double\b)(?:\s+int\b)?"
QUALIFIED = re.compile(r"(?<![\w\".>])((?:[A-Za-z_][\w]*)(?:(?:::|/|\.)(?:\(\*?[A-Za-z_]\w*\)|[A-Za-z_*]\w*|\d+))+)")


def borer_c_type(t, known_types):
    t = re.sub(r"\bconst\b", "", t).strip()
    stars = t.count("*")
    base = t.replace("*", "").strip()
    words = base.split()
    if all(w in KNOWN_SCALARS or INT_TYPE.match(w) or w in known_types for w in words) and words:
        return base + " " + "*" * stars if stars else base
    return "void *" if stars else "uint64_t"


def shim_names(path):
    """Type names and function-like macros a shim header defines."""
    text = open(path).read()
    types = set(re.findall(r"\}\s*([A-Za-z_]\w*)\s*[,;]", text))
    for m in re.finditer(r"typedef\s+[^;{]*?([^;{]*);", text):
        for part in m.group(1).split(","):
            name = re.findall(r"[A-Za-z_]\w*", part)
            if name:
                types.add(name[-1])
    types |= set(re.findall(r"\*\s*([A-Z_][A-Z0-9_]*)\s*[,;]", text))
    macros = set(re.findall(r"#define\s+(\w+)\(", text))
    defined = set(re.findall(r"#define\s+(\w+)", text)) | types
    for m in re.finditer(r"static\s+[\w\s]+?\b(\w+(?:\s*,\s*\w+)*)\s*;", text):
        defined |= {n.strip() for n in m.group(1).split(",")}
    return types, macros, defined


def borer_unit(lines, abi, resolve, exits, shim, address_of, header="borer.h", tool="borer"):
    """lines: Borer's text; shim: shim_names(borer.h); address_of(name) ->
    address of a function or symbol the text names as a value (None when
    unknown). `header` and `tool` let generic_unit reuse these rules for
    any other tool's C-like text (shims/generic.h includes borer.h)."""
    known_types, shim_macros, shim_defined = shim
    notes = []
    if abi == L.ABI_MS:
        # Windows is LLP64: C `long` is 32 bits there, as Borer means it.
        # The harness compiles for x86-64 Linux, where it is 64.
        rewritten = [sub_code(LONG_ALONE, "int", line) for line in lines]
        if rewritten != list(lines):
            notes.append("PE: `long` is 32 bits (LLP64)")
        lines = rewritten
    sig = next((BORER_SIG.match(l).group(1) for l in lines if BORER_SIG.match(l)), None)
    if not sig:
        raise TranslationError("no signature line")
    layouts = {}
    for l in lines:
        m = BORER_LAYOUT.match(l)
        if m:
            fields = {}
            for part in m.group(2).split(","):
                bits = part.split()
                if len(bits) >= 2:
                    try:
                        off = int(bits[0], 16)
                    except ValueError:
                        continue
                    fields[off] = LAYOUT_TYPES.get(bits[1], "uint64_t")
            layouts[m.group(1)] = fields
    if not sig.endswith(")"):
        raise TranslationError("signature not understood")
    depth, open_at = 0, None
    for i in range(len(sig) - 1, -1, -1):
        depth += sig[i] == ")"
        depth -= sig[i] == "("
        if depth == 0:
            open_at = i
            break
    if open_at is None:
        raise TranslationError("signature not understood")
    plist = sig[open_at + 1:-1]
    hm = re.match(r"^((?:const\s+)?(?:unsigned\s+|signed\s+|struct\s+)?[A-Za-z_]\w*(?:\s*\*+)?)\s*(\S.*)$",
                  sig[:open_at].strip())
    if not hm:
        raise TranslationError("signature not understood")
    rtype, fname = hm.group(1).strip(), hm.group(2).strip()
    function = sanitize(fname)
    params, decl = [], []
    for i, p in enumerate(a.strip() for a in split_args(plist)):
        if not p or p == "void":
            continue
        if p == "...":
            notes.append("variadic signature: the variadic part is not passed")
            continue
        fp = re.match(r"^.*\(\s*\*\s*(\w+)\s*\)\s*\(.*\)$", p)
        if fp:  # a function-pointer parameter
            params.append((("arg", len(params)), "zb_fnptr"))
            decl.append(f"zb_fnptr {fp.group(1)}")
            continue
        pm = re.match(r"^(.*?)(\w+)$", p)
        if not pm:
            raise TranslationError(f"parameter not understood: {p}")
        ctype = borer_c_type(pm.group(1), known_types)
        params.append((("arg", len(params)), ctype))
        decl.append(f"{ctype} {pm.group(2)}")
    ret_c = borer_c_type(rtype, known_types)
    body_lines = [l for l in lines if l.strip() and not l.startswith(("//", "#"))]
    defines, kept, globals_ = [], [], {}
    helpers, helper_names = [], set()
    skip_depth = 0
    keep_helper = False
    for l in body_lines:
        if not skip_depth and l.startswith("static inline "):
            hm = re.match(r"static inline [\w\s\*]+?\b(\w+)\s*\(", l)
            # A definition of a name that is no function or import of the
            # image is one of Borer's own helpers (`umax`, `align_up`, ...):
            # it is compiled, as zword's helpers are in zword.h.
            keep_helper = bool(hm) and str(resolve(hm.group(1))).startswith("unresolved:")
            if keep_helper:
                helper_names.add(hm.group(1))
                notes.append("helpers Borer defines (static inline, no image function of that name) compiled")
        if skip_depth or l.startswith("static inline "):
            skip_depth += mask_strings(l).count("{") - mask_strings(l).count("}")
            if keep_helper:
                helpers.append(l)
            else:
                # A callee's body Borer prints beside the caller: the call
                # stays a call (the original's callee is replaced by a
                # recorder too).
                notes.append("callee bodies printed inline are not used: the call is recorded")
            continue
        g = re.match(r"^\s*([\w\s\*]+?)\s*\b(\w+);\s*// @ (0x[0-9a-f]+)\s*$", l)
        if g:
            ctype = borer_c_type(g.group(1), known_types)
            globals_[g.group(2)] = (ctype, g.group(3))
            continue
        if re.match(r"^\s*static\s+const\s+[\w\s\*]+\bg(8|16|32|64)_[0-9a-f]+\s*=.*;\s*(//.*)?$", l):
            continue  # the memory's own value: the gN_<hex> name reads it
        if l.startswith("extern "):
            continue
        kept.append(l)
    body = strip_comments("\n".join(kept))
    # Borer's unknowns stop the run when read, as zword's do.
    body = sub_code(r"\bFLAGS_UNKNOWN\b", "zb_unknown(\"FLAGS_UNKNOWN\")", body)
    # `goto *e;` (a jump Borer could not resolve) stops when reached.
    body = sub_code(r"\bgoto\s*\*[^;]*;", "zr_stop(\"borer indirect goto\");", body)
    # `f__rdx(args)`: the value f leaves in rdx, not a second call. A
    # recorded callee leaves rdx as the caller set it: the second argument.
    body = sub_code(r"\b(\w+)__(rdx|edx)\s*\(", r"zb_second_result(", body)
    for name, (ctype, addr) in globals_.items():
        defines.append(f"#define {name} (*({ctype}*){addr}ULL)")
    # Qualified names (C++, Go, Objective-C) as identifiers.
    qualified = {}

    def qual(mo):
        text = mo.group(1)
        if re.fullmatch(r"\d+(\.\d+)?", text):
            return text
        if "::" not in text and "/" not in text and "(" not in text and "." in text:
            head = text.split(".")[0]
            if head in ("this",) or re.match(r"(var|local|arg|a|home|x|r[a-z]+)\d*$", head):
                return text
        ident = sanitize(text)
        qualified[ident] = text
        return ident

    body = sub_code(QUALIFIED, qual, body)
    body = re.sub(r"\bclass_([0-9a-f]+)__vftable\b", r"(*(uint64_t*)0x\1ULL)", body)
    # Fields through a pointer.
    for _ in range(2000):
        mo = re.search(r"->field_(neg)?0x([0-9a-f]+)", mask_strings(body))
        if not mo:
            break
        start = left_operand(body, mo.start())
        base = body[start:mo.start()].strip()
        off = int(mo.group(2), 16) * (-1 if mo.group(1) else 1)
        ctype = layouts.get(base, {}).get(off, "uint64_t")
        body = body[:start] + f"(*({ctype}*)((char*)(uintptr_t)({base}) + ({off})))" + body[mo.end():]
    for _ in range(2000):
        mo = re.search(r"->vtable\[(\d+)\]\s*\(", mask_strings(body))
        if not mo:
            break
        start = left_operand(body, mo.start())
        base = body[start:mo.start()].strip()
        open_at = mo.end() - 1
        close = matching(body, open_at)
        args = [a for a in split_args(body[open_at + 1:close]) if a.strip()]
        call = (f"zr_icall((*(zr_u64**)(uintptr_t)({base}))[{mo.group(1)}], {len(args) + 1}, "
                f"(zr_u64[]){{0, (zr_u64)({base}){''.join(', ' + a for a in args)}}})")
        body = body[:start] + call + body[close + 1:]
    for _ in range(2000):
        mo = re.search(r"->([A-Za-z_]\w*)\s*\(", mask_strings(body))
        if not mo:
            break
        start = left_operand(body, mo.start())
        close = matching(body, mo.end() - 1)
        body = body[:start] + f"(zr_stop(\"borer method call ->{mo.group(1)}\"), (zr_u64)0)" + body[close + 1:]
        notes.append("method call through ->name(): no slot, stops when reached")
    body = rewrite_indirect(body)
    body = function_values(body)
    body = unclaimed_results(body, ret_c, notes)
    # Register-named locals, retaddr, arg_N and home_N start at their entry values.
    registers = REG_X64 if abi != L.ABI_A64 else REG_A64
    inits = []
    declared = set()
    out_lines = []
    for l in body.splitlines():
        dm = re.match(r"^\s*([A-Za-z_][\w\s\*]*?)\s+(\**\w+(?:\s*,\s*\**\w+)*)\s*;\s*$", l)
        if dm and not re.match(r"^\s*(return|goto|break|continue)\b", l) and \
                (dm.group(1).split()[-1] in KNOWN_SCALARS or INT_TYPE.match(dm.group(1).split()[-1]) or
                 dm.group(1).split()[-1] in known_types):
            for name in [n.strip().lstrip("*") for n in dm.group(2).split(",")]:
                declared.add(name)
                if name in registers:
                    inits.append(f"{name} = (__typeof__({name}))zb_entry_reg(\"{name}\");")
                elif name == "retaddr":
                    inits.append(f"{name} = (__typeof__({name}))*(zr_u64*){L.STK_ENTRY:#x}ULL;")
                else:
                    sm = re.match(r"(?:arg|home)_([0-9a-f]+)$", name)
                    if sm:
                        inits.append(f"{name} = (__typeof__({name}))*(zr_u64*)({L.STK_ENTRY:#x}ULL + {int(sm.group(1), 16):#x});")
            out_lines.append(l)
        else:
            out_lines.append(l)
    # Declarations come first in Borer's body; the entry values follow them.
    first_stmt = next((i for i, l in enumerate(out_lines) if l.strip() and not l.lstrip().startswith("typedef ")
                       and not re.match(r"^\s*([A-Za-z_][\w\s\*]*?)\s+(\**\w+(?:\s*,\s*\**\w+)*)\s*;\s*$", l)),
                      len(out_lines))
    out_lines[first_stmt:first_stmt] = ["    " + i for i in inits]
    body = "\n".join(out_lines)
    body = self_calls(body, function, ret_c, notes, has_header=False)
    # Undeclared memory names and function addresses taken as values.
    ids = identifiers(body)
    for ident in sorted(ids):
        gm = re.match(r"g(8|16|32|64)_([0-9a-f]+)$", ident)
        if gm and ident not in globals_ and ident not in declared:
            defines.append(f"#define {ident} (*(uint{gm.group(1)}_t*)0x{gm.group(2)}ULL)")
    calls = collect_callees(body, {function} | declared | helper_names |
                            {p.split()[-1].lstrip('*') for p in decl},
                            lambda n: n.startswith("__builtin_") or n in shim_macros)
    # A name the text reads but nothing declares: an image function, export
    # or import used as a value is its address (an import's: its slot's).
    param_names = {p.split()[-1].lstrip("*") for p in decl}
    undeclared = {i for i in ids if i not in declared and i not in param_names and i not in helper_names
                  and i not in shim_defined and i not in globals_ and i != function
                  and i not in C_KEYWORDS and i not in TYPE_WORDS and not INT_TYPE.match(i)
                  and not re.match(r"(g\d+|var|local)_\w*$", i)}
    for ident in sorted(undeclared):
        sm = re.match(r"(?:arg|home)_([0-9a-f]+)$", ident)
        if sm:
            # A stack slot the text reads without declaring: the caller's
            # frame at entry.
            defines.append(f"#define {ident} (*(uint64_t*)({L.STK_ENTRY:#x}ULL + {int(sm.group(1), 16):#x}))")
            continue
        found = address_of(qualified.get(ident, ident))
        if found is None:
            continue
        addr, is_code = found
        # A function (or import) as a value is its address; data names its
        # memory, so `&name` is the address and `name` the value.
        lvalue = f"(*(zb_code*){addr:#x}ULL)" if is_code else f"(*(uint64_t*){addr:#x}ULL)"
        if ident in calls:
            body = sub_code(rf"\b{re.escape(ident)}\b(?!\s*\()", lvalue, body)
        else:
            defines.append(f"#define {ident} {lvalue}")
    callees = {i: n for i, n in enumerate(calls)}
    exit_ids = {i for i, n in callees.items() if resolve(qualified.get(n, n)) in exits}
    rbits = ctype_bits(ret_c)
    source = (f"#include \"zr_runtime.h\"\n#include \"{header}\"\n" + "\n".join(defines) + "\n" +
              "\n".join(helpers) + "\n" + callee_macros(callees, exit_ids) +
              f"{ret_c} {function}({', '.join(decl)}) {{\n{body}\n}}\n" +
              return_bits_line(ret_c) + wrapper(function, params, ret_c, abi))
    unit = Unit(tool, source, function, params, rbits, {i: qualified.get(n, n) for i, n in callees.items()},
                sorted(set(notes)))
    return unit


# ------------------------------------------------------------------- Ghidra
# Ghidra 12.2's C (DecompInterface, default options). The text is compiled against
# shims/ghidra.h; the sidecar is what the same decompilation says about its names
# (ZwBench.java, sidecar()): parameter and return storage, the memory each global name
# stands for, each call name's target, the user-defined p-code operations it prints as
# calls, and C definitions of the data types it uses.
GH_HELPER = re.compile(r"^(?:CONCAT\d+|SUB\d+|ZEXT\d+|SEXT\d+|CARRY\d+|SCARRY\d+|SBORROW\d+|POPCOUNT|LZCOUNT|NAN|ABS|"
                       r"SQRT|CEIL|FLOOR|ROUND|TRUNC|halt_baddata|halt_unimplemented|LOCK|UNLOCK|DataMemoryBarrier|"
                       r"DataSynchronizationBarrier|InstructionSynchronizationBarrier|SpeculationBarrier|"
                       r"ClearExclusiveLocal|HintPreloadData|HintPreloadDataForWrite|ExclusiveMonitorPass|"
                       r"ExclusiveMonitorsStatus)$")
GH_SHIM_OPS = {"LOCK", "UNLOCK", "DataMemoryBarrier", "DataSynchronizationBarrier", "InstructionSynchronizationBarrier",
               "SpeculationBarrier", "ClearExclusiveLocal", "HintPreloadData", "HintPreloadDataForWrite",
               "ExclusiveMonitorPass", "ExclusiveMonitorsStatus", "cpuid", "cpuid_basic_info", "cpuid_Version_info",
               "cpuid_cache_tlb_info", "cpuid_serial_info", "cpuid_Deterministic_Cache_Parameters_info",
               "cpuid_MONITOR_MWAIT_Features_info", "cpuid_Thermal_Power_Management_info",
               "cpuid_Extended_Feature_Enumeration_info", "cpuid_Direct_Cache_Access_info",
               "cpuid_Architectural_Performance_Monitoring_info", "cpuid_Extended_Topology_info",
               "cpuid_Processor_Extended_States_info", "cpuid_Quality_of_Service_info", "cpuid_brand_part1_info",
               "cpuid_brand_part2_info", "cpuid_brand_part3_info", "AuthIA", "AuthIB", "AuthDA", "AuthDB",
               "pacia", "pacib", "pacda", "pacdb", "paciza", "pacizb", "pacdza", "pacdzb", "pacga", "xpac"}
GH_X64 = {}
for _i, (_q, _d, _w, _b) in enumerate(zip(
        ["RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15"],
        ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI", "R8D", "R9D", "R10D", "R11D", "R12D", "R13D", "R14D", "R15D"],
        ["AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI", "R8W", "R9W", "R10W", "R11W", "R12W", "R13W", "R14W", "R15W"],
        ["AL", "CL", "DL", "BL", "SPL", "BPL", "SIL", "DIL", "R8B", "R9B", "R10B", "R11B", "R12B", "R13B", "R14B", "R15B"])):
    for _n in (_q, _d, _w, _b):
        GH_X64[_n] = L.X64_REGS[_i]
GH_FLAGS = {"ZF", "CF", "SF", "OF", "PF", "AF", "DF", "TF", "IF", "NG", "ZR", "CY", "OV", "Q", "C", "Z", "N", "V"}
GH_DECL = re.compile(r"^\s*((?:const\s+|unsigned\s+|signed\s+|struct\s+|union\s+|enum\s+)*[A-Za-z_]\w*(?:\s*\*+)?)\s*"
                     r"(\**)\s*([A-Za-z_]\w*)\s*((?:\[\s*\d+\s*\])*)\s*;\s*$")
GH_LABEL_ADDR = re.compile(r"^(?:thunk_FUN|FUN|LAB|_?DAT|UNK|PTR_\w+|s_\w*|u_\w*|switchdataD|BYTE|WORD|DWORD|QWORD|"
                           r"caseD|switchD|code_r0x)_([0-9a-fA-F]{6,16})$")


_GHIDRA_SHIM = []


def ghidra_shim_names():
    """Every name shims/ghidra.h defines (types, macros, functions)."""
    if not _GHIDRA_SHIM:
        import os
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "shims", "ghidra.h")) as f:
            text = f.read()
        _GHIDRA_SHIM.append(identifiers(strip_comments(text)))
    return _GHIDRA_SHIM[0]


def ghidra_register(name, abi):
    """The harness register a Ghidra register name lives in (None: not a general register)."""
    if abi != L.ABI_A64:
        return GH_X64.get(name.upper())
    m = re.fullmatch(r"[xw](\d+)", name)
    if m and int(m.group(1)) < 31:
        return f"x{m.group(1)}"
    return "sp" if name == "sp" else None


def _replace_names(body, mapping):
    """Replaces whole names (keys) outside string literals, longest first."""
    for key in sorted(mapping, key=len, reverse=True):
        if key == mapping[key]:
            continue
        body = sub_code(rf"(?<![\w.:$]){re.escape(key)}(?![\w$])", lambda m, k=key: mapping[k], body)
    return body


def ghidra_unit(text, sidecar, abi, resolve, exits, address_of, pe):
    """text: Ghidra's C for one function; sidecar: ZwBench.java's record for it; resolve:
    canonical callee of a name; exits: canonical callees that do not return; address_of:
    (address, is_code) a name stands for as a value; pe: the image is a PE (LLP64)."""
    notes = []
    if not sidecar:
        raise TranslationError("no sidecar")
    org = sidecar.get("data_organization") or {}
    delta = sidecar.get("delta") or 0
    if sidecar.get("c_resolved"):
        # The same text with program types that print like a built-in (Go's 8-byte
        # `int`) spelled zgt_<name>, by the type each token carries.
        text = sidecar["c_resolved"]
        notes.append("program types named like a built-in spelled zgt_<name>")
    lines = strip_comments(text).split("\n")
    try:
        open_i = next(i for i, l in enumerate(lines) if l.strip() == "{")
        close_i = max(i for i, l in enumerate(lines) if l.strip() == "}")
    except (StopIteration, ValueError):
        raise TranslationError("no function body")
    header = " ".join(l.strip() for l in lines[:open_i] if l.strip())
    body = "\n".join(lines[open_i + 1:close_i])
    types_text = sidecar.get("types") or ""

    # Names Ghidra prints with characters C identifiers cannot hold (Go `runtime.mallocgc`,
    # C++ `Foo::bar`, template type names), spelled as identifiers.
    originals = {}
    special = {}
    for table in ("calls", "globals", "values", "symbols"):
        for key in sidecar.get(table) or {}:
            if re.search(r"[^\w]", key):
                special[key] = sanitize(key)
    for display, cname in (sidecar.get("type_names") or {}).items():
        special[display] = cname
    own = sidecar.get("function_name")
    if own and re.search(r"[^\w]", own):
        special[own] = sanitize(own)
    # Address-derived labels holding characters C names cannot (`PTR_u_ms-windows-store:_1400295a0`,
    # a pointer to a string): Ghidra prints them without spaces, ending in the address.
    # (Review fix: these did not compile.)
    for label in set(re.findall(r"(?<![\w$])((?:PTR|s|u|DAT|LAB)_[^\s,;()\[\]{}*&]*?[-:.!?@'][^\s,;()\[\]{}*&]*?_[0-9a-fA-F]{6,16})(?![\w])",
                                mask_strings(header + "\n" + body))):
        special.setdefault(label, sanitize(label))
    # Names with `$` (Objective-C `_OBJC_CLASS_$_NSArray`) as plain identifiers.
    for dollar in set(re.findall(r"(?<![\w$])[A-Za-z_][\w$]*\$[\w$]*", mask_strings(header + "\n" + body))):
        special.setdefault(dollar, sanitize(dollar))
    # Go result parameters: Ghidra names them `~r0`, `~r1` (not C identifiers).
    if re.search(r"(?:[A-Za-z_]\w*|\*)\s*~r\d+\w*\s*[;,)\[]", header + "\n" + body):  # declared as a name
        header = re.sub(r"~(r\d+\w*)", r"zg_tilde_\1", header)
        body = sub_code(r"~(r\d+\w*)", r"zg_tilde_\1", body)
        notes.append("Go result parameter names ~rN spelled zg_tilde_rN")
    for key, ident in special.items():
        originals.setdefault(ident, key)
    header = _replace_names(header, special)
    body = _replace_names(body, special)
    # Labels and remaining qualified names (switchD_x::caseD_y).
    def qualified(mo):
        ident = mo.group(0).replace("::", "__").replace("~", "_")
        originals.setdefault(ident, mo.group(0))
        return ident
    body = sub_code(r"\b\w+(?:::~?\w+)+", qualified, body)
    header = sub_code(r"\b\w+(?:::~?\w+)+", qualified, header)

    int_size = org.get("int", 4)

    def dialect(t):
        if pe:
            t = sub_code(LONG_ALONE, "int", t)
        if int_size != 4:
            # Ghidra's `int` is its data organization's integer (8 bytes for Go).
            t = sub_code(r"(?<!signed )(?<!unsigned )\bint\b", "zg_int_t", t)
        if org.get("char_signed") is not None and org["char_signed"] != (abi != L.ABI_A64):
            t = sub_code(r"(?<!signed )(?<!unsigned )\bchar\b", "zg_char_t", t)
        return t

    if pe:
        notes.append("PE: `long` is 32 bits (LLP64)")
    header, body, types_text = dialect(header), dialect(body), dialect(types_text)

    # Register-sized values Ghidra types as byte arrays (`undefined1 auVar1 [16]`, a
    # function returning `undefined1 [16]`): N-byte integers, as its p-code treats them.
    # Sizes above 16 bytes are _BitInt on x86-64 and byte structs on AArch64 (ghidra.h),
    # where clang's _BitInt stops at 128 bits.
    def wide(m):
        return f"zg_u{8 * int(m.group(1))}"
    sizes = r"(1|2|3|4|5|6|7|8|16|24|32|40|48|56|64)"
    if re.search(r"\bundefined1\s*(?:\(\s*\*\s*\)\s*)?\[\s*\d+\s*\]", header + body):
        body = sub_code(rf"\bundefined1\s*\(\s*\*\s*\)\s*\[\s*{sizes}\s*\]", lambda m: wide(m) + " *", body)
        body = sub_code(rf"\(\s*undefined1\s*\[\s*{sizes}\s*\]\s*\)", lambda m: f"({wide(m)})", body)
        header = sub_code(rf"\bundefined1\s*\[\s*{sizes}\s*\](?=(?:\s+__\w+)*\s+\w+\s*\()", wide, header)
        # A pointer to such a value (`undefined1 (*p) [16]`): `*p` read or written as a
        # whole is the N-byte value there; `*p + 8` (the array decaying to bytes) stays.
        # (Review fix: `*p = (undefined1 [16])0` did not compile.)
        for pname, n in set(re.findall(rf"\bundefined1\s*\(\s*\*\s*(\w+)\s*\)\s*\[\s*{sizes}\s*\]", header + "\n" + body)):
            body = sub_code(rf"(?<![\w)\]])(?<!undefined1 \()\*\s*{re.escape(pname)}\b(?=\s*(?:;|,|\)|=(?!=)))",
                            f"(*(zg_u{8 * int(n)} *)({pname}))", body)
            notes.append("undefined1 (*p) [N]: *p as a whole is the N-byte value at p")
        # `**(undefined1 (**) [16])x = v;`: a store of the whole value.
        body = sub_code(rf"(?m)^(\s*)\*\*\s*\(\s*undefined1\s*\(\s*\*\*\s*\)\s*\[\s*{sizes}\s*\]\s*\)",
                        lambda m: f"{m.group(1)}**(zg_u{8 * int(m.group(2))} **)", body)
    # `goto <EXTERNAL>_name;`: a jump out of the function to an import, which C cannot
    # say; it stops when reached.
    if "<EXTERNAL>" in body:
        body = sub_code(r"\bgoto\s+<EXTERNAL>(?:::)?[\w:]*\s*;", "zr_stop(\"ghidra goto <EXTERNAL>\");", body)
        body = sub_code(r"(?m)^\s*<EXTERNAL>(?:::)?[\w:]*\s*:(?!:)", ";", body)
        notes.append("goto <EXTERNAL>_name stops when reached")

    # Header: RET [calling convention] NAME(PARAMS)
    if not header.endswith(")"):
        raise TranslationError("header not understood")
    depth, open_at = 0, None
    for i in range(len(header) - 1, -1, -1):
        depth += header[i] == ")"
        depth -= header[i] == "("
        if depth == 0:
            open_at = i
            break
    if open_at is None:
        raise TranslationError("header not understood")
    before = header[:open_at].rstrip()
    # The function's name: a C++ name Ghidra prints qualified, with templates and line
    # breaks (`std::\n__shared_ptr<A*,B>\n::f`), runs back over `::`, `<...>` and the
    # spaces around them; it is spelled as one identifier.
    i, depth = len(before), 0
    while i > 0:
        ch = before[i - 1]
        if ch == ">":
            depth += 1
        elif ch == "<":
            depth -= 1
        elif ch.isspace() and depth == 0:
            j = i - 1
            while j > 0 and before[j - 1].isspace():
                j -= 1
            if before[i:i + 2] == "::" or before[max(0, j - 2):j] == "::":
                i = j
                continue
            break
        elif depth == 0 and not (ch.isalnum() or ch in "_:~$"):
            break
        i -= 1
    qualified_name = before[i:]
    if not re.search(r"[A-Za-z_]", qualified_name):
        raise TranslationError("header not understood")
    function = sanitize(re.sub(r"\s+", "", qualified_name))
    if function != qualified_name:
        notes.append("qualified function name spelled as an identifier")
    rtype = " ".join(w for w in before[:i].split() if not w.startswith("__")).strip() or "void"
    rtype = re.sub(r"\s*\*", " *", rtype).replace("* *", "**").strip()
    plist = header[open_at + 1:-1]
    decl, params, pnames = [], [], []
    side_params = sidecar.get("params") or []
    for i, p in enumerate(a.strip() for a in split_args(plist)):
        if not p or p == "void":
            continue
        if p == "...":
            notes.append("variadic prototype: the variadic part is not passed")
            continue
        am = re.match(r"^(.*?)\(\s*\*\s*(\w+)\s*\)\s*(\[[^\]]*\])$", p)  # T (*name) [N]
        pm = re.match(r"^(.*?)(\w+)\s*$", p)
        if am:
            ctype = f"{am.group(1).strip()} (*){am.group(3)}"
            decl.append(p)
            pm = re.match(r"^(.*?)(\w+)$", f"{ctype} {am.group(2)}")
            pnames.append(am.group(2))
        elif not pm:
            raise TranslationError(f"parameter not understood: {p}")
        else:
            ctype = pm.group(1).strip()
            decl.append(f"{ctype} {pm.group(2)}")
            pnames.append(pm.group(2))
        storage = (side_params[len(params)] if len(params) < len(side_params) else {}).get("storage")
        if not storage or len(storage) != 1:
            raise TranslationError(f"parameter {pm.group(2)} storage {storage}")
        st = storage[0]
        if "stack" in st:
            params.append((("stack", st["stack"]), ctype))
        elif "register" in st:
            reg = ghidra_register(st["register"], abi)
            if reg:
                params.append((reg, ctype))
            elif re.match(r"(?:[XYZ]MM\d|[qdshbv]\d)", st["register"]):
                # A vector register: zero at entry in both runs (the harness seeds
                # integer registers only), so the parameter is 0 whatever its type.
                params.append((("arg", len(params)), "double"))
            else:
                raise TranslationError(f"parameter {pm.group(2)} in {st['register']}")
        else:
            raise TranslationError(f"parameter {pm.group(2)} storage {st}")

    # Locals: entry values, caller-frame slots, values calls leave behind.
    defines, inits = [], []
    declared = {}
    kept_lines = []
    arg_regs = L.ARGS[abi]
    ret_regs = {"RAX", "EAX", "AX", "AL", "x0", "w0"}
    typedef_n = [0]

    def typedef_for(ctype, stars, dims):
        typedef_n[0] += 1
        name = f"zg_lt{typedef_n[0]}"
        defines.append(f"typedef {ctype} {stars}{name}{dims};")
        return name

    in_decls = True
    byte_views = set()
    decl_lines = {}
    for l in body.split("\n"):
        dm = GH_DECL.match(l) if in_decls else None
        if dm and dm.group(1).strip() in ("goto", "return"):
            dm = None
        # The declarations end at Ghidra's blank line after them; a declaration the
        # pattern does not read (a function pointer) is kept as written. (Review fix:
        # such a line ended the declarations early, leaving `undefined1 auVar [16]`
        # after it an array.)
        if in_decls and not l.strip() and declared:
            in_decls = False
        elif in_decls and l.strip() and not dm and not (declared and "(*" in l and "=" not in l and
                                                         re.match(r"^\s+[A-Za-z_][\w\s*()\[\],]*;\s*$", l)):
            in_decls = False
        if not dm:
            kept_lines.append(l)
            continue
        ctype, stars, name, dims = dm.group(1).strip(), dm.group(2), dm.group(3), dm.group(4).replace(" ", "")
        if ctype == "undefined1" and not stars and \
                re.fullmatch(r"\[(?:[2-9]|1[0-6]|24|32|40|48|56|64)\]", dims) and \
                (re.fullmatch(r"auVar\d+|(?:in|unaff|extraout)_\w+", name) or
                 re.search(rf"(?<![\w.>]){name}\s*=(?!=)", mask_strings(body))):
            ctype, dims = f"zg_u{8 * int(dims[1:-1])}", ""
            l = f"  {ctype} {name};"
            notes.append("undefined1 auVarN [16]: a 16-byte value")
            # Its bytes by index (`auVar1[8] = x`), little-endian, as the array's were.
            # (Review fix: a value both assigned whole and indexed stayed an array.)
            if re.search(rf"(?<![\w.>]){name}\s*\[", mask_strings(body)):
                byte_views.add(name)
                notes.append("auVarN[k] of an N-byte value: its byte k")
        declared[name] = ctype + stars
        em = re.fullmatch(r"(in|unaff)_(\w+)", name)
        xm = re.fullmatch(r"extraout_(\w+?)(?:_\d+)?", name)
        sm = re.fullmatch(r"in_stack_([0-9a-f]+)", name)
        rm = re.fullmatch(r"local_res([0-9a-f]+)", name)
        if sm:
            off = int(sm.group(1), 16)
            if off >= 1 << (4 * len(sm.group(1)) - 1):
                off -= 1 << (4 * len(sm.group(1)))
            t = typedef_for(ctype, stars, dims)
            defines.append(f"#define {name} (*({t} *)(ZR_STK_ENTRY + ({off})))")
            notes.append("in_stack_<offset>: the caller's frame at entry")
            continue
        if xm:
            reg = xm.group(1)
            if reg == "var":
                # The rest of the return register above the value the callee returns.
                defines.append(f"#define {name} (({ctype}{stars})(zg_after_call(0) >> "
                               f"(8 * (8 - sizeof({ctype}{stars})))))")
            elif reg in ret_regs:
                defines.append(f"#define {name} (({ctype}{stars})zg_after_call(0))")
            elif ghidra_register(reg, abi) in arg_regs:
                defines.append(f"#define {name} (({ctype}{stars})zg_after_call({arg_regs.index(ghidra_register(reg, abi)) + 1}))")
            else:
                defines.append(f"#define {name} (({ctype}{stars})zg_unknown(\"{name}\"))")
            notes.append("extraout_<register>: what the last call left in the register")
            continue
        rg = re.fullmatch(r"(?:in|unaff)_register_([0-9a-f]+)", name)
        if rg and not dims:
            # A register named by its offset in Ghidra's register space (part of a
            # general register: AArch64 x0 at 0x4000, x86-64 rax at 0 and r8 at 0x80).
            off = int(rg.group(1), 16)
            if abi == L.ABI_A64:
                index, shift = ((off - 0x4000) // 8, (off - 0x4000) % 8) if 0x4000 <= off < 0x4000 + 31 * 8 else (None, 0)
                regname = f"x{index}" if index is not None else None
            else:
                base = off if off < 0x40 else off - 0x80 + 0x40 if 0x80 <= off < 0xc0 else None
                index, shift = (base // 8, base % 8) if base is not None else (None, 0)
                regname = L.X64_REGS[index].upper() if index is not None else None
            kept_lines.append(l)
            if regname:
                inits.append(f"{name} = ({ctype}{stars})(zg_reg(\"{regname}\") >> {8 * shift});")
            else:
                kept_lines.pop()
                defines.append(f"#define {name} (({ctype}{stars})zg_unknown(\"{name}\"))")
            notes.append("in_register_<offset>: that part of a general register at entry")
            continue
        if em and not dims:
            reg = em.group(2)
            if reg == "retaddr" and abi != L.ABI_A64:
                kept_lines.append(l)
                inits.append(f"{name} = ({ctype}{stars})*(zr_u64 *)ZR_STK_ENTRY;")
            elif reg in ("FS_OFFSET", "GS_OFFSET") or ghidra_register(reg, abi) or \
                    re.fullmatch(r"(?:[XYZ]MM\d+\w*|[qdshbv]\d+\w*)", reg):
                kept_lines.append(l)
                inits.append(f"{name} = ({ctype}{stars})zg_reg(\"{reg}\");")
            else:
                defines.append(f"#define {name} (({ctype}{stars})zg_unknown(\"{name}\"))")
            notes.append("in_/unaff_<register>: the register's value at entry")
            continue
        if rm and not dims:
            kept_lines.append(l)
            inits.append(f"{name} = *({ctype}{stars} *)(ZR_STK_ENTRY + {int(rm.group(1), 16):#x});")
            notes.append("local_res<offset>: starts with the caller's frame slot at entry")
            decl_lines[name] = l
            continue
        if not dims:
            decl_lines[name] = l
        kept_lines.append(l)
    first_stmt = 0
    for i, l in enumerate(kept_lines):
        if l.strip() and not GH_DECL.match(l) and not ("(*" in l and "=" not in l and
                                                       re.match(r"^\s+[A-Za-z_][\w\s*()\[\],]*;\s*$", l)):
            first_stmt = i
            break
    else:
        first_stmt = len(kept_lines)
    kept_lines[first_stmt:first_stmt] = ["  " + i for i in inits]
    body = "\n".join(kept_lines)
    for name in sorted(byte_views):
        body = sub_code(rf"(?<![\w.>]){re.escape(name)}\s*\[", f"((zg_u8 *)&{name})[", body)
    # `_name`: Ghidra's mark for an access wider than the variable `name` at its storage
    # (`_local_res8 = CONCAT44(...)`): the 8 bytes there. The variable gets 16 bytes of
    # storage so the wider access stays inside it. (Review fix: did not compile.)
    masked_body = mask_strings(body)
    for name in sorted(set(re.findall(r"(?<![\w.>$])_(\w+)\b", masked_body))):
        if f"_{name}" in declared or name not in declared or name in byte_views:
            continue
        line = decl_lines.get(name)
        if line is not None and line in body:
            body = body.replace(line, f"  union {{ {declared[name]} v; zg_u64 w[2]; }} zg_w_{name};", 1)
            defines.append(f"#define {name} (zg_w_{name}.v)")
            defines.append(f"#define _{name} (*(zg_u64 *)zg_w_{name}.w)")
        elif any(d.startswith(f"#define {name} ") for d in defines):
            defines.append(f"#define _{name} (*(zg_u64 *)&({name}))")
        else:
            continue
        notes.append("_name: the 8 bytes at name's storage")

    # Piece accesses `v._4_4_`: bytes 4..7 of v.
    for _ in range(5000):
        mo = re.search(r"\._(\d+)_(\d+)_(?!\w)", mask_strings(body))
        if not mo:
            break
        start = left_operand(body, mo.start())
        base = body[start:mo.start()].strip()
        size = int(mo.group(2))
        body = body[:start] + f"(*(zg_u{8 * size} *)((char *)&({base}) + {int(mo.group(1))}))" + body[mo.end():]
        notes.append("piece access v._O_S_: S bytes of v at offset O")

    # Globals, labels and other names the text reads.
    ids = identifiers(body)
    globals_ = dict(sidecar.get("globals") or {})
    code_values = {}  # function names used as values: ident -> address
    for raw, v in (sidecar.get("values") or {}).items():
        # A name Ghidra prints for a constant pointer: the symbol at that address.
        if isinstance(v, dict) and v.get("address") and raw not in globals_ and special.get(raw, raw) != function:
            if v.get("function"):
                ident = special.get(raw, raw)
                if ident in ids and ident not in declared:
                    code_values[ident] = int(v["address"], 16)
                continue
            globals_[raw] = v
    for raw, g in globals_.items():
        ident = special.get(raw, raw)
        if ident not in ids or ident in declared or not g.get("address") or not g.get("decl"):
            continue
        typedef_n[0] += 1
        tname = f"zg_gt{typedef_n[0]}"
        gdecl = dialect(_replace_names(g["decl"], special)).replace("ZG_NAME", tname)
        defines.append(f"typedef {gdecl};")
        where = f"{int(g['address'], 16):#x}ULL"
        if re.search(r"(?i)tdb|teb", g.get("block") or ""):
            # Ghidra's TEB analyzer names thread-block fields in a block of their own
            # (ProcessEnvironmentBlock, ClientId): the same offset in the gs block.
            where = f"(ZR_TEB_BASE + {int(g.get('block_offset') or 0):#x}ULL)"
            notes.append("Ghidra's TEB block fields read the thread block at gs")
        defines.append(f"#define {ident} (*({tname} *){where})")
    userops = set(sidecar.get("userops") or [])
    calls = sidecar.get("calls") or {}
    symbols = sidecar.get("symbols") or {}
    param_names = set(pnames)
    defined = {d.split()[1] for d in defines if d.startswith("#define")}
    masked = mask_strings(body)
    labels = set(re.findall(r"^\s*([A-Za-z_]\w*)\s*:(?!:)", masked, re.M)) | set(re.findall(r"\bgoto\s+(\w+)", masked))
    members = set(re.findall(r"(?:\.|->)\s*([A-Za-z_]\w*)", masked))
    type_names = set(re.findall(r"\b(?:struct|union)\s+(\w+)", types_text))
    for tl in types_text.splitlines():
        if tl.startswith("typedef "):
            tm = re.search(r"(\w+)\s*(?:\[[^\]]*\])*\s*(?:\(\))?\s*;\s*$", tl)
            if tm:
                type_names.add(tm.group(1))
    not_values = labels | members | type_names | ghidra_shim_names()

    def is_intrinsic(n):
        return bool(GH_HELPER.match(n)) or n in userops or n in GH_SHIM_OPS or n.startswith(("zg_", "zr_", "__builtin_"))

    body = rewrite_indirect(body)
    body = body.replace("zr_icall(", "zg_icall(")
    body = unclaimed_results(body, rtype, notes)
    body = self_calls(body, function, rtype, notes, has_header=False)
    names = collect_callees(body, {function} | set(declared) | param_names | defined | type_names |
                            ghidra_shim_names(), is_intrinsic)
    ids = identifiers(body)
    for ident in sorted(ids):
        if ident in declared or ident in param_names or ident in defined or ident == function or \
                ident in C_KEYWORDS or ident in TYPE_WORDS or ident in not_values or ident in code_values:
            continue
        raw = originals.get(ident, ident)
        if re.fullmatch(r"stack0x([0-9a-f]+)", ident):
            off = int(ident[7:], 16)
            if off >= 1 << 63:
                off -= 1 << 64
            defines.append(f"#define {ident} (*(zg_u8 *)(ZR_STK_ENTRY + ({off})))")
            continue
        if re.fullmatch(r"register0x[0-9a-f]+", ident):
            # Ghidra's name for a register by its offset in the register space, which it
            # prints for the stack pointer it cannot express as a stack location (Go's
            # stack-bound check): a variable starting with the register's entry value.
            # Other registers named this way stop when used.
            reg = {(True, 0x20): "RSP", (False, 0x8): "sp"}.get((abi != L.ABI_A64, int(ident[10:], 16)))
            if reg:
                defines.append(f"static BADSPACEBASE *{ident};")
                body = f"  {ident} = (BADSPACEBASE *)zg_reg(\"{reg}\");\n" + body
                notes.append("register0x<offset> naming the stack pointer: a variable starting at its entry value")
            else:
                defines.append(f"#define {ident} (*(zg_u64 *)zg_unknown_lvalue(\"{ident}\"))")
            continue
        found = None
        lm = GH_LABEL_ADDR.match(ident)
        hit = symbols.get(raw)
        if lm and ident not in globals_:
            addr = int(lm.group(1), 16) - delta  # Ghidra's address, in the file's space
            found = (addr, ident.startswith(("FUN_", "thunk_FUN_", "LAB_", "code_r0x", "caseD_", "switchD_")), "zg_u8")
        elif hit and hit[0].get("address") and not hit[0].get("external"):
            found = (int(hit[0]["address"], 16), hit[0].get("type") == "Function", "zg_u8")
        elif ident not in names:
            av = address_of(raw)
            if av:
                found = (av[0], av[1], "zg_u64")
        if not found:
            continue
        addr, is_code, data_type = found
        if is_code:
            code_values[ident] = addr
        elif ident not in names:
            defines.append(f"#define {ident} (*({data_type} *){addr:#x}ULL)")
    for ident, addr in code_values.items():
        # A function as a value is its address; a name also called stays a callee.
        expr = f"(*(zg_code *){addr:#x}ULL)"
        if ident in names:
            body = sub_code(rf"(?<![\w.>]){re.escape(ident)}\b(?!\s*\()", expr, body)
        else:
            defines.append(f"#define {ident} {expr}")
    for op in sorted(userops):
        if op not in GH_SHIM_OPS:
            defines.append(f"#define {op}(...) (zr_stop(\"ghidra user operation {op}\"), (zg_u64)0)")
            notes.append("user-defined p-code operations without C semantics stop when reached")

    # Callee identities: Ghidra's own target for each call name.
    table = {}
    for i, n in enumerate(names):
        raw = originals.get(n, n)
        call = calls.get(raw) or calls.get(raw.split("::")[-1]) or {}
        hits = symbols.get(raw) or symbols.get(raw.split("::")[-1]) or [{}]
        hit = next((h for h in hits if h.get("external")), hits[0])
        if call.get("name") and call.get("address"):
            table[i] = f"sub_{int(call['address'], 16):x}"
        elif hit.get("external") and re.fullmatch(r"Ordinal_(\d+)", hit.get("label") or hit.get("name") or ""):
            lib = (hit.get("library") or "").split(".")[0]
            table[i] = f"{lib}_ordinal_{re.fullmatch(r'Ordinal_(\d+)', hit.get('label') or hit.get('name')).group(1)}"
        elif hit.get("external") and hit.get("original"):
            table[i] = hit["original"]
        else:
            table[i] = raw
    callees = {i: n for i, n in enumerate(names)}
    exit_ids = {i for i in callees if resolve(table[i]) in exits}
    # Calls by name are recorded like the other tools' (zr_call), with each argument
    # marshalled by its own type (ghidra.h zg_callm: structs passed by value become their
    # 64-bit words).
    macros = "".join(f"#define {n}(...) zg_callm({i}, ZR_NARGS(__VA_ARGS__), (zg_arg[]){{{{{{0}}}}, "
                     f"ZG_MAP(__VA_ARGS__)}}, {1 if i in exit_ids else 0})\n" for i, n in callees.items())
    pre = (f"#define ZG_LONG {org.get('long', 8)}\n#define ZG_WCHAR {org.get('wchar', 2)}\n"
           f"#define ZG_INT {int_size}\n")
    source = ("#include \"zr_runtime.h\"\n" + pre + "#include \"ghidra.h\"\n" +
              ("typedef signed char zg_char_t;\n" if org.get("char_signed") and abi == L.ABI_A64 else
               "typedef unsigned char zg_char_t;\n") +
              types_text + "\n" + "\n".join(defines) + "\n" + macros +
              f"{rtype} {function}({', '.join(decl)}) {{\n{body}\n}}\n" +
              return_bits_line(rtype) + ghidra_wrapper(function, params, rtype, abi))
    return Unit("ghidra", source, function, params, 64 if rtype != "void" else 0, table, sorted(set(notes)))


def ghidra_wrapper(function, params, rtype, abi):
    """zr_invoke for Ghidra's prototype: the shared wrapper, except that a stack parameter
    is read as its own type at its storage (a struct passed on the stack, as Go's result
    slots are) and a result is the low 64 bits of whatever type the prototype returns
    (Go returns structs and 16-byte values); the comparison masks it to the declared width."""
    text = wrapper(function, params, rtype, abi)
    for place, ctype in params:
        if isinstance(place, tuple) and place[0] == "stack":
            old = f"({ctype})(*(zr_u64*)({L.STK_ENTRY:#x}ULL + {place[1]:#x}))"
            text = text.replace(old, f"(*({ctype} *)({L.STK_ENTRY:#x}ULL + {place[1]:#x}))", 1)
    if rtype.strip() not in ("void", "float", "double"):
        m = re.search(r"    return \(zr_u64\)\((.*)\);\n\}\n$", text, re.S)
        if m:
            text = text[:m.start()] + (f"    __auto_type zg_r = {m.group(1)};\n    zr_u64 zg_w = 0;\n"
                                       f"    __builtin_memcpy(&zg_w, &zg_r, sizeof zg_r < 8 ? sizeof zg_r : 8);\n"
                                       f"    return zg_w;\n}}\n")
    return text


# ------------------------------------------------------------------ generic
# Any other tool's C-like text (the peer comparison). One rule set for every
# such tool: the first definition-shaped line is the function header (it
# becomes the `// signature:` line Borer's rules read), the body is what its
# braces enclose, Ghidra-style register inputs (`in_RAX`, `unaff_RBX`) are
# that register's entry value, and everything else is Borer's rule set above
# compiled against shims/generic.h (Borer's shim plus Ghidra-style types and
# CONCAT/SUB/ZEXT/SEXT/CARRY helpers).
# Two rules read what a text's comments state, for every tool alike:
#   * a text with no definition-shaped line whose comments state its prototype in
#     a `// signature: <prototype>` line has that prototype as its header and the
#     whole remaining text (declarations and statements) as its body;
#   * a declaration annotated `T name; // @ 0x<hex>` names the memory at that
#     address (the annotation survives comment stripping), wherever it stands in
#     the text: one outside a definition's braces is declared before the body;
#   * a `// layout <name>: <hex offset> <type>, ...` comment gives the width of
#     each `<name>->field_0x<offset>` access (u8 ... u64, i8 ... i64, f32, f64, ptr).
# A text with neither a definition header nor a stated prototype is a
# translate_error, the same for every tool.
GENERIC_HEADER = re.compile(
    r"^\s*(?:static\s+|extern\s+|inline\s+|__\w+\s+)*"
    r"((?:(?:const|unsigned|signed|struct|enum)\s+)*[A-Za-z_][\w]*(?:\s*\*+\s*|\s+))"
    r"([A-Za-z_$][\w$]*(?:(?:::|\.|@)[\w$~]+)*)\s*\(([^;{}]*)\)\s*(\{)?\s*$")
GENERIC_REG_INPUT = re.compile(r"\b(?:in|unaff)_([A-Za-z][A-Za-z0-9]*)\b")
GENERIC_SIGNATURE = re.compile(r"^\s*//\s*signature:\s*(\S.*?)\s*$")
GENERIC_AT = re.compile(r"^(?!\s*(?:return|goto|break|continue|case|else|do)\b)"
                        r"(\s*[A-Za-z_][\w\s\*]*?\b\w+\s*;)\s*//\s*@\s*(0x[0-9a-fA-F]+)\b.*$")
GENERIC_AT_MARK = re.compile(r"\s*\bzr_generic_at_(0x[0-9a-f]+)\s*$")


def generic_unit(lines, abi, resolve, exits, shim, address_of):
    raw = "\n".join(lines).split("\n")
    stated = next((s.group(1) for s in map(GENERIC_SIGNATURE.match, raw) if s), None)
    layouts = [l.strip() for l in raw if BORER_LAYOUT.match(l.strip())]
    # `T name; // @ 0x<hex>`: the annotation is kept through comment stripping as a
    # marker, then written back in the form borer_unit reads.
    raw = [f"{a.group(1)} zr_generic_at_{a.group(2).lower()}" if (a := GENERIC_AT.match(l)) else l for l in raw]
    text = strip_comments("\n".join(raw))
    rows = [GENERIC_AT_MARK.sub(r" // @ \1", l.rstrip()) for l in text.split("\n")]
    annotated = [i for i, l in enumerate(rows) if re.search(r";\s*// @ 0x[0-9a-f]+$", l)]
    head = None
    for i, l in enumerate(rows):
        m = GENERIC_HEADER.match(l)
        if m and m.group(2) not in C_KEYWORDS and m.group(1).strip() not in ("return", "else", "goto", "case"):
            head = (i, m)
            break
    outside = []
    if head is not None:
        i, m = head
        start = i + 1
        if not m.group(4):
            while start < len(rows) and not rows[start].strip():
                start += 1
            if start >= len(rows) or rows[start].strip() != "{":
                raise TranslationError("function header without a body")
            start += 1
        end = len(rows) - 1
        while end >= start and not rows[end].strip():
            end -= 1
        if end < start or rows[end].strip() != "}":
            raise TranslationError("function body not closed")
        body = rows[start:end]
        outside = [rows[k].strip() for k in annotated if not start <= k < end]
        params = m.group(3).strip()
        rtype = m.group(1).strip() or "uint64_t"
        sig = f"{rtype} {m.group(2)}({params})"
    elif stated:
        body = rows
        sig = stated
    else:
        raise TranslationError("no function definition header")
    registers = REG_X64 if abi != L.ABI_A64 else REG_A64
    joined = "\n".join(body)
    used = set(re.findall(r"\b\w+\b", joined))
    renames, declare = {}, []
    for mo in GENERIC_REG_INPUT.finditer(joined):
        reg = mo.group(1).lower()
        if reg in registers and reg not in used:
            renames[mo.group(0)] = reg
    for old, new in renames.items():
        joined = re.sub(rf"\b{re.escape(old)}\b", new, joined)
    for new in sorted(set(renames.values())):
        if not re.search(rf"^\s*[\w\s\*]+\b{new}\s*;", joined, re.M):
            declare.append(f"    uint64_t {new};")
    # Address-named data (`DAT_<hex>`, `PTR_<hex>`, `BYTE_<hex>` ...) is the memory at
    # that address, read as 64 bits unless the prefix gives a width; `&DAT_x` is the
    # address. An annotated `T name; // @ 0xADDR` declaration (kept above) already
    # names its memory, in the body or outside it.
    widths = {"BYTE": "uint8_t", "WORD": "uint16_t", "DWORD": "uint32_t", "QWORD": "uint64_t"}
    data_names = sorted(set(re.findall(r"\b((DAT|PTR|BYTE|WORD|DWORD|QWORD|UNK|PTR_DAT|data|dat)_([0-9a-fA-F]{4,}))\b",
                                       joined)))
    declared = "\n".join(outside + [joined])
    for full, prefix, hexa in data_names:
        if not re.search(rf"^\s*[\w\s\*]+\b{full}\s*[;=\[]", declared, re.M):
            declare.insert(0, f"{widths.get(prefix, 'uint64_t')} {full}; // @ 0x{hexa.lower()}")
    out = [f"// signature: {sig}"] + layouts + outside + declare + joined.split("\n")
    unit = borer_unit(out, abi, resolve, exits, shim, address_of, header="generic.h", tool="generic")
    if renames:
        unit.notes = sorted(set(unit.notes) | {"Ghidra-style register inputs (in_/unaff_) read as entry registers"})
    return unit
