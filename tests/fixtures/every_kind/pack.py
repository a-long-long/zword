#!/usr/bin/env python3
"""pack.py KIND IN OUT: put the code of a linked program into a container no
linker here writes. psx: a PS-X EXE; xbe: an Xbox executable with the entry
encoding of retail programs; ppu: the marks of a PlayStation 3 program; chained: the
format Apple's linker gives the pointers of a Mac program for macOS 12. ne, spu
and xtensa take no input: their few instructions are written here."""
import struct
import sys

kind, source, target = sys.argv[1:4]


def segments(data, order):
    entry, table = struct.unpack_from(order + "II", data, 24)
    count = struct.unpack_from(order + "H", data, 44)[0]
    rows = [struct.unpack_from(order + "8I", data, table + 32 * i) for i in range(count)]
    return entry, sorted((row for row in rows if row[0] == 1 and row[5]), key=lambda row: row[2])


def psx(data):
    entry, loads = segments(data, "<")
    base = loads[0][2]
    code = bytearray()
    for _, offset, address, _, size, *_ in loads:
        code = code.ljust(address - base, b"\0") + data[offset:offset + size]
    code += b"\0" * (-len(code) % 2048)
    header = bytearray(2048)
    header[:8] = b"PS-X EXE"
    struct.pack_into("<II", header, 16, entry, 0)
    struct.pack_into("<II", header, 24, base, len(code))
    struct.pack_into("<I", header, 48, 0x801FFFF0)
    return header + code


def xbe(data):
    entry, loads = segments(data, "<")
    base, table, names, size = 0x10000, 0x178, 0x300, 0x400
    header, body = bytearray(size), b""
    header[:4] = b"XBEH"

    def put(offset, value):
        struct.pack_into("<I", header, offset, value)

    end = max(row[2] + row[5] for row in loads)
    for index, (_, offset, address, _, length, memory, flags, _) in enumerate(loads):
        code = flags & 1
        name = names + 16 * index
        header[name:name + 6] = b".text\0" if code else b".data\0"
        row = [6 if code else 3, address, memory, size + len(body), length, base + name]
        for field, value in enumerate(row):
            put(table + 56 * index + 4 * field, value)
        body += data[offset:offset + length]
        body += b"\0" * (-len(body) % 0x200)
    for offset, value in [
        (0x104, base), (0x108, size), (0x10C, end - base + 0x1000), (0x110, table),
        (0x11C, len(loads)), (0x120, base + table), (0x128, entry ^ 0xA8FC57AB),
        (0x158, loads[-1][2] ^ 0x5B6D40B6),
    ]:
        put(offset, value)
    return header + body


def ppu(data):
    data = bytearray(data)
    data[7] = 0x66
    struct.pack_into(">I", data, 48, 0)
    return data


def chained(data):
    # ld64.lld writes addresses (DYLD_CHAINED_PTR_64), Apple's linker offsets
    # (DYLD_CHAINED_PTR_64_OFFSET). A bound pointer is the same in both, and
    # this program has no other.
    data = bytearray(data)
    command, commands = 32, struct.unpack_from("<I", data, 16)[0]
    for _ in range(commands):
        kind, size, at = struct.unpack_from("<III", data, command)
        if kind == 0x80000034:
            starts = at + struct.unpack_from("<I", data, at + 4)[0]
            segments = struct.unpack_from("<I", data, starts)[0]
            for offset in struct.unpack_from("<%dI" % segments, data, starts + 4):
                if offset:
                    assert struct.unpack_from("<H", data, starts + offset + 6)[0] == 2
                    struct.pack_into("<H", data, starts + offset + 6, 6)
        command += size
    return data


def ne():
    # call each function; ret
    functions = [
        "b80500 c3",                    # mov ax, 5; ret
        "55 8bec 8b4604 034606 5d c3",  # ax = the two words behind the return address
        "dd060001 dc060801 c3",         # fld qword [0x100]; fadd qword [0x108]; ret
        "b8004c cd21 c3",               # mov ax, 0x4c00; int 0x21; ret
    ]
    code, calls = bytearray(16), b""
    for index, text in enumerate(functions):
        calls += b"\xe8" + struct.pack("<h", len(code) - (3 * index + 3))
        code += bytes.fromhex(text)
        code += b"\0" * (-len(code) % 16)
    code[:len(calls) + 1] = calls + b"\xc3"
    start = 0x40
    file = bytearray(0x90)
    file[:2], file[start:start + 3] = b"MZ", b"NE\x05"
    struct.pack_into("<I", file, 0x3C, start)
    for field, value in [
        (4, 73), (6, 2), (0x16, 1), (0x1C, 1), (0x22, 0x40), (0x28, 72), (0x2A, 72), (0x32, 4),
    ]:
        struct.pack_into("<H", file, start + field, value)
    file[start + 0x36] = 2
    struct.pack_into("<4H", file, start + 0x40, len(file) >> 4, len(code), 0, 0)
    return file + code


def program(machine, order, flags, functions):
    """An ELF32 program with one code section and a symbol for each function."""
    base, code, strings = 0x1000, b"", b"\0"
    symbols = bytes(16)
    for name, words in functions:
        symbols += struct.pack(
            order + "IIIBBH", len(strings), base + len(code), len(words), 0x12, 0, 1)
        strings += name + b"\0"
        code += words + b"\0" * (-len(words) % 16)
    entry = base + len(code) - 16
    names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0"
    file = bytearray(0x80) + code
    at = {}
    for key, part in [("symbols", symbols), ("strings", strings), ("names", names)]:
        at[key] = len(file)
        file += part
    file += b"\0" * (-len(file) % 4)
    table = len(file)
    for row in [
        (0,) * 10,
        (1, 1, 6, base, 0x80, len(code), 0, 0, 4, 0),
        (7, 2, 0, 0, at["symbols"], len(symbols), 3, 1, 4, 16),
        (15, 3, 0, 0, at["strings"], len(strings), 0, 0, 1, 0),
        (23, 3, 0, 0, at["names"], len(names), 0, 0, 1, 0),
    ]:
        file += struct.pack(order + "10I", *row)
    file[:7] = b"\x7fELF\x01" + (b"\x01" if order == "<" else b"\x02") + b"\x01"
    struct.pack_into(order + "HHIIIIIHHHHHH", file, 16,
                     2, machine, 1, entry, 52, table, flags, 52, 32, 1, 40, 5, 4)
    struct.pack_into(order + "8I", file, 52, 1, 0x80, base, base, len(code), len(code), 5, 16)
    return file


def spu():
    back = 0x35000000  # bi $lr
    words = lambda *parts: struct.pack(">%dI" % len(parts), *parts)
    pair = lambda op: op << 21 | 4 << 14 | 3 << 7 | 3
    return program(23, ">", 0, [
        (b"dfa", words(pair(0x2CC), back)), (b"fa", words(pair(0x2C4), back)),
        (b"a", words(pair(0x0C0), back)), (b"fcgt", words(pair(0x2C2), back)),
        (b"_start", words(0x40800003, back)),
    ])


def xtensa():
    # add.n a2, a2, a3; ret.n, and entry a1, 32; add.n; retw.n
    return program(94, "<", 0, [
        (b"add", bytes.fromhex("3a22 0df0")), (b"_start", bytes.fromhex("364100 3a22 1df0")),
    ])


made = {"ne": ne, "spu": spu, "xtensa": xtensa}
if kind in made:
    result = made[kind]()
else:
    with open(source, "rb") as file:
        result = {"psx": psx, "xbe": xbe, "ppu": ppu, "chained": chained}[kind](file.read())
with open(target, "wb") as file:
    file.write(result)
