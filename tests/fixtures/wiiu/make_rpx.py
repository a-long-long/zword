#!/usr/bin/env python3
"""Turn a PowerPC ELF linked with --emit-relocs into a Wii U RPX or RPL.

Written for zword's tests from public descriptions of the format (see
docs/wiiu.md); it shares no code with zword. No file made by the console's own
tools has been compared with its output.

Every field that a relocation covers is overwritten with a pattern, so that
only a loader that applies the relocations gets the linked words back.

usage: make_rpx.py in.elf out.rpx [--rpl] [--hide NAME]... [--extra TYPE@SYM]
  --hide   leave a symbol without its name, so that only the export names it
  --extra  put a relocation of this type number on the first word at SYM
"""
import argparse
import struct
import zlib

SHF_ALLOC, SHF_EXEC, SHF_ZLIB = 2, 4, 0x08000000
FIELDS = {1: 0xFFFFFFFF, 2: 0x03FFFFFC, 10: 0x03FFFFFC, 11: 0xFFFC, 7: 0xFFFC,
          23: 0x03FFFFFC, 26: 0xFFFFFFFF, 109: 0xFFFF}
HALVES = {3, 4, 5, 6}


def cstr(table, at):
    return table[at:table.index(b"\0", at)].decode()


def main():
    args = argparse.ArgumentParser()
    args.add_argument("source")
    args.add_argument("target")
    args.add_argument("--rpl", action="store_true")
    args.add_argument("--hide", action="append", default=[])
    args.add_argument("--extra", action="append", default=[])
    args = args.parse_args()
    data = open(args.source, "rb").read()
    entry, _, shoff = struct.unpack_from(">3I", data, 24)
    shnum, shstr = struct.unpack_from(">2H", data, 48)
    heads = [list(struct.unpack_from(">10I", data, shoff + 40 * i)) for i in range(shnum)]
    body = [bytearray(b"" if h[1] == 8 else data[h[4]:h[4] + h[5]]) for h in heads]
    names = [cstr(body[shstr], h[0]) for h in heads]

    # Sections in file order: memory, then relocations, then tables.
    keep = [i for i in range(1, shnum) if heads[i][2] & SHF_ALLOC and heads[i][5]]
    symtab = next(i for i in range(shnum) if heads[i][1] == 2)
    strtab = heads[symtab][6]
    relas = [i for i in range(shnum) if heads[i][1] == 4 and heads[i][7] in keep]
    order = keep + relas + [symtab, strtab]
    number = {old: new for new, old in enumerate(order, 1)}

    # The console's tools put function imports far from the code.
    moved = {i: 0xC0000000 - 0x02000000 for i in keep if names[i].startswith(".fimport_")}
    symbols = body[symtab]
    exports = {"code": [], "data": []}
    by_name = {}
    for at in range(0, len(symbols), 16):
        name, value, size, info, other, shndx = struct.unpack_from(">3I2BH", symbols, at)
        text = cstr(body[strtab], name)
        if shndx and shndx < 0xFF00:
            if shndx not in number:  # a symbol of a dropped section
                struct.pack_into(">3I2BH", symbols, at, 0, 0, 0, 0, 0, 0)
                continue
            value += moved.get(shndx, 0)
            by_name[text] = value
            struct.pack_into(">I", symbols, at + 4, value)
            struct.pack_into(">H", symbols, at + 14, number[shndx])
            home = names[shndx]
            if info >> 4 == 1 and "import" not in home:
                exports["code" if heads[shndx][2] & SHF_EXEC else "data"].append((text, value))
            if text in args.hide:
                struct.pack_into(">I", symbols, at, 0)

    covered = set()
    for i in relas:
        home = heads[i][7]
        for at in range(0, len(body[i]), 12):
            offset, info = struct.unpack_from(">2I", body[i], at)
            kind, spot = info & 255, offset - heads[home][3]
            covered.add(offset)
            if kind in HALVES:
                struct.pack_into(">H", body[home], spot, 0xA5A5)
            elif kind in FIELDS:
                old, = struct.unpack_from(">I", body[home], spot)
                new = old & ~FIELDS[kind] | 0xA5A5A5A4 & FIELDS[kind]
                struct.pack_into(">I", body[home], spot, new)
            elif kind:
                raise SystemExit(f"relocation type {kind} is not handled")
    for extra in args.extra:
        kind, name = extra.split("@")
        home = next(i for i in keep
                    if heads[i][3] <= by_name[name] < heads[i][3] + heads[i][5])
        table = next(i for i in relas if heads[i][7] == home)
        assert by_name[name] not in covered
        body[table] += struct.pack(">2Ii", by_name[name], int(kind, 0), 0)

    out = []  # name, header fields from type on, contents, compress
    for i in order:
        _, kind, flags, address, _, size, link, info, align, entry_size = heads[i]
        if names[i].startswith((".fimport_", ".dimport_")):
            kind = 0x80000002
        if i in relas:
            link, info = number[symtab], number[info]
        elif i == symtab:
            link = number[strtab]
        else:
            link = 0
        address += moved.get(i, 0)
        packed = kind != 0x80000002 and kind != 8
        out.append([names[i], kind, flags, address, size, link, info, align, entry_size,
                    bytes(body[i]), packed])
    for kind, rows in exports.items():
        rows.sort()
        blob, at = b"", 8 + 8 * len(rows) + 8
        table = struct.pack(">2I", len(rows), 0)
        for text, value in rows:
            table += struct.pack(">2I", value, at + len(blob))
            blob += text.encode() + b"\0"
        out.append([".fexports" if kind == "code" else ".dexports", 0x80000001,
                    SHF_ALLOC | (SHF_EXEC if kind == "code" else 0), 0xD0000000 + len(out) * 0x10000,
                    0, 0, 0, 4, 0, table + bytes(8) + blob, True])
    out.append([".shstrtab", 3, 0, 0, 0, 0, 0, 1, 0, None, True])
    string_index = len(out)
    out.append([".rplcrcs", 0x80000003, 0, 0, 0, 0, 0, 4, 4, None, False])
    info = bytearray(0x60)
    struct.pack_into(">I", info, 0, 0xCAFE0402)
    sizes = [sum(heads[i][5] for i in keep if bool(heads[i][2] & SHF_EXEC) == code)
             for code in (True, False)]
    struct.pack_into(">6I", info, 4, sizes[0], 32, sizes[1], 256, 0x1000, 4)
    struct.pack_into(">3I", info, 36, by_name.get("_SDA_BASE_", 0),
                     by_name.get("_SDA2_BASE_", 0), 0x10000)
    struct.pack_into(">2I", info, 52, 0 if args.rpl else 2, 0x8000)
    struct.pack_into(">I", info, 80, 21204)
    out.append([".rplfileinfo", 0x80000004, 0, 0, 0, 0, 0, 4, 0, bytes(info), False])

    strings, name_at = b"\0", []
    for row in out:
        name_at.append(len(strings))
        strings += row[0].encode() + b"\0"
    out[string_index - 1][9] = strings
    crcs = [0] + [zlib.crc32(row[9]) if row[9] else 0 for row in out]
    crcs[string_index + 1] = 0
    out[string_index][9] = struct.pack(f">{len(crcs)}I", *crcs)

    image = bytearray(64 + 40 * (len(out) + 1))
    table = bytearray(40)
    for row, name in zip(out, name_at):
        _, kind, flags, address, size, link, info_field, align, entry_size, contents, packed = row
        offset = 0
        if kind != 8:
            if packed:
                contents = struct.pack(">I", len(contents)) + zlib.compress(contents, 6)
                flags |= SHF_ZLIB
            image += bytes(-len(image) % 64)
            offset, size = len(image), len(contents)
            image += contents
        table += struct.pack(">10I", name, kind, flags, address, offset, size, link, info_field,
                             align, entry_size)
    image[64:64 + len(table)] = table
    header = b"\x7fELF\x01\x02\x01\xca\xfe" + bytes(7)
    header += struct.pack(">2H5I6H", 0xFE01, 20, 1, entry, 0, 64, 0, 52, 0, 0, 40,
                          len(out) + 1, string_index)
    image[:len(header)] = header
    open(args.target, "wb").write(image)


main()
