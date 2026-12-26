"""Writes x86_64.elf and x86_64.exe (README.md says what is in them).

python generate.py FOLDER

No compiler or linker is involved: every byte is given here.
"""

import struct
import sys
from pathlib import Path

pack = struct.pack


def pad(data, size, fill=b"\0"):
    data.extend(fill * (-len(data) % size))


# lea rcx, [rdi + 16]; mov [rdi], rcx; test esi, esi; je +3; mov [rdi + 8], esi
ELF_PLAIN = bytes.fromhex("488d4f10 48890f 85f6 7403 897708")
# call $+5; pop rax; the same with [rax + 16]
ELF_SELF = bytes.fromhex("e800000000 58 488d4810 48890f 85f6 7403 897708")
# lea rcx, [rdx + 16]; mov [rdx], rcx; test r8d, r8d; je +4;
# mov [rdx + 8], r8d
PE_PLAIN = bytes.fromhex("488d4a10 48890a 4585c0 7404 44894208")
PE_SELF = bytes.fromhex("e800000000 58 488d4810 48890a 4585c0 7404 44894208")


def elf():
    base, text_at, stub_at, data_at, slot_at = 0x400000, 0x1000, 0x1800, 0x2000, 0x2F00
    stub, slot = base + stub_at, base + slot_at
    text, functions = bytearray(), []

    def function(name, code, aborts=False):
        pad(text, 16, b"\xcc")
        start = base + text_at + len(text)
        text.extend(code)
        if aborts:
            text.extend(b"\xe8" + pack("<i", stub - (base + text_at + len(text) + 5)))
        functions.append((name, start, base + text_at + len(text) - start))

    function("self_abort", ELF_SELF, aborts=True)
    function("plain_abort", ELF_PLAIN, aborts=True)
    function("self_returns", ELF_SELF + b"\xc3")
    entry = base + text_at + len(text) + -len(text) % 16
    # sub rsp, 8; xor esi, esi; call self_returns; add rsp, 8; ret
    call = b"\xe8" + pack("<i", functions[2][1] - (entry + 11))
    function("_start", bytes.fromhex("4883ec08 31f6") + call + bytes.fromhex("4883c408 c3"))

    file = bytearray(0x3000)
    file[text_at : text_at + len(text)] = text
    # jmp [rip + slot]
    file[stub_at : stub_at + 6] = b"\xff\x25" + pack("<i", slot - (stub + 6))
    dynstr = b"\0abort\0libc.so.6\0"
    tables = {
        "hash": pack("<5I", 1, 2, 1, 0, 0),
        "dynsym": bytes(24) + pack("<IBBHQQ", 1, 0x12, 0, 0, 0, 0),
        "dynstr": dynstr,
        # R_X86_64_JUMP_SLOT of symbol 1
        "rela": pack("<QQq", slot, 1 << 32 | 7, 0),
    }
    at, place = data_at, {}
    for name, table in tables.items():
        at += -at % 8
        place[name] = at
        file[at : at + len(table)] = table
        at += len(table)
    at += -at % 16
    dynamic = b"".join(
        pack("<QQ", tag, value)
        for tag, value in (
            (1, dynstr.index(b"libc")),
            (4, base + place["hash"]),
            (5, base + place["dynstr"]),
            (6, base + place["dynsym"]),
            (10, len(dynstr)),
            (11, 24),
            (3, slot - 24),
            (2, 24),
            (20, 7),
            (23, base + place["rela"]),
            (0, 0),
        )
    )
    file[at : at + len(dynamic)] = dynamic

    strtab, symtab = bytearray(b"\0"), bytearray(24)
    for name, start, size in functions:
        symtab += pack("<IBBHQQ", len(strtab), 0x12, 0, 1, start, size)
        strtab += name.encode() + b"\0"
    names = (
        b"\0.text\0.plt\0.dynsym\0.dynstr\0.rela.plt\0.dynamic\0.symtab\0.strtab\0.shstrtab\0"
    )
    symtab_at = len(file)
    file += symtab
    strtab_at = len(file)
    file += strtab
    names_at = len(file)
    file += names
    pad(file, 8)
    sections_at = len(file)

    def section(name, kind, flags, offset, size, link=0, info=0, align=8, entry_size=0):
        address = base + offset if flags else 0
        name = names.index(b"\0" + name + b"\0") + 1
        return pack(
            "<IIQQQQIIQQ", name, kind, flags, address, offset, size, link, info, align, entry_size
        )

    file += bytes(64)
    file += section(b".text", 1, 6, text_at, len(text), align=16)
    file += section(b".plt", 1, 6, stub_at, 16, align=16, entry_size=16)
    file += section(b".dynsym", 11, 2, place["dynsym"], 48, 4, 1, 8, 24)
    file += section(b".dynstr", 3, 2, place["dynstr"], len(dynstr), align=1)
    file += section(b".rela.plt", 4, 2, place["rela"], 24, 3, 0, 8, 24)
    file += section(b".dynamic", 6, 3, at, len(dynamic), 4, 0, 8, 16)
    file += section(b".symtab", 2, 0, symtab_at, len(symtab), 8, 1, 8, 24)
    file += section(b".strtab", 3, 0, strtab_at, len(strtab), align=1)
    file += section(b".shstrtab", 3, 0, names_at, len(names), align=1)

    file[:16] = b"\x7fELF\2\1\1" + bytes(9)
    file[16:64] = pack(
        "<HHIQQQIHHHHHH", 2, 62, 1, entry, 64, sections_at, 0, 64, 56, 3, 64, 10, 9
    )

    def segment(kind, flags, offset, size, align):
        address = base + offset
        return pack("<IIQQQQQQ", kind, flags, offset, address, address, size, size, align)

    file[64:232] = (
        segment(1, 5, 0, 0x2000, 0x1000)
        + segment(1, 6, data_at, 0x1000, 0x1000)
        + segment(2, 6, at, len(dynamic), 8)
    )
    return file


def pe():
    base, text_rva, data_rva = 0x140000000, 0x1000, 0x2000
    slot, lookup, name, library = 0x2080, 0x2060, 0x20A0, 0x2050
    unwind, functions_rva = 0x20C0, 0x2100
    text, functions = bytearray(), []

    def function(code, exits=False):
        pad(text, 16, b"\xcc")
        start = text_rva + len(text)
        # sub rsp, 40
        text.extend(bytes.fromhex("4883ec28") + code)
        if exits:
            # xor ecx, ecx; call [rip + slot]; int3
            text.extend(bytes.fromhex("31c9 ff15"))
            text.extend(pack("<i", slot - (text_rva + len(text) + 4)) + b"\xcc")
        else:
            # add rsp, 40; ret
            text.extend(bytes.fromhex("4883c428 c3"))
        functions.append((start, text_rva + len(text)))
        return start

    self_exit = function(PE_SELF, exits=True)
    function(PE_PLAIN, exits=True)
    self_returns = function(PE_SELF)
    entry = text_rva + len(text) + -len(text) % 16
    function(
        b"\xe8"
        + pack("<i", self_returns - (entry + 9))
        + b"\xe8"
        + pack("<i", self_exit - (entry + 14))
    )

    data = bytearray(0x400)

    def put(rva, content):
        data[rva - data_rva : rva - data_rva + len(content)] = content

    put(data_rva, pack("<5I", lookup, 0, 0, library, slot))
    put(library, b"KERNEL32.dll\0")
    put(lookup, pack("<QQ", name, 0))
    put(slot, pack("<QQ", name, 0))
    put(name, b"\0\0ExitProcess\0")
    # UNWIND_INFO: UWOP_ALLOC_SMALL of 40 bytes, 4 bytes into the function
    put(unwind, bytes([1, 4, 1, 0, 4, 0x42, 0, 0]))
    put(functions_rva, b"".join(pack("<3I", *row, unwind) for row in functions))

    directories = [(0, 0)] * 16
    directories[1] = (data_rva, 40)
    directories[3] = (functions_rva, 12 * len(functions))
    directories[12] = (slot, 16)
    header = b"MZ" + bytes(58) + pack("<I", 0x40) + b"PE\0\0"
    header += pack("<HHIIIHH", 0x8664, 2, 0, 0, 0, 240, 0x22)
    header += pack("<HBBIIIII", 0x20B, 14, 0, 0x200, 0x400, 0, entry, text_rva)
    header += pack("<QIIHHHHHH", base, 0x1000, 0x200, 6, 0, 0, 0, 6, 0)
    header += pack("<IIIIHH", 0, 0x3000, 0x400, 0, 3, 0x8160)
    header += pack("<QQQQII", 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    header += b"".join(pack("<II", *directory) for directory in directories)
    for section in (
        (b".text", len(text), text_rva, 0x200, 0x400, 0x60000020),
        (b".rdata", len(data), data_rva, 0x400, 0x600, 0x40000040),
    ):
        title, size, rva, raw_size, raw_at, flags = section
        header += pack("<8sIIIIIIHHI", title, size, rva, raw_size, raw_at, 0, 0, 0, 0, flags)
    file = bytearray(0xA00)
    file[: len(header)] = header
    file[0x400 : 0x400 + len(text)] = text
    file[0x600:] = data
    return file


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    (folder / "x86_64.elf").write_bytes(elf())
    (folder / "x86_64.exe").write_bytes(pe())
