#!/usr/bin/env python3
"""Turn a linked ARM ELF that kept its relocations (ld -q) into PlayStation
Vita modules, for zword's tests. Written from the PS Vita Open SDK
Specification 1.21 and, for what it leaves out, the conventions of the
VitaSDK toolchain (vita-elf-create, vita-make-fself), read and not copied:
the addend of a branch is the place plus the displacement the instruction
holds, that of a PREL31 the place plus the 31-bit field without its sign, and
an imported variable has a list of the sites that use it.

usage: mkvita.py <linked.elf> <out-dir> [PLAIN | TOOL | ROWS24]

PLAIN writes linked.bin (the two segments as the linker left them, without
the uses of the imported variable: what a loader must reproduce) and, with
every relocation site blanked:
  module.velf       ET_SCE_RELEXEC at the linked addresses, both entry forms
  zero.velf         the same with every p_vaddr 0
  exec.velf         ET_SCE_EXEC, sites as linked
  module.self       SELF, segment 0 and the relocations deflated, 1 stored
  encrypted.self    the same with the segments marked encrypted
TOOL writes tool.velf and tool.self as the toolchain would: long entries
only, sites as linked, a symbol table. ROWS24 writes rows24.velf (tables.S
has 0x24-byte import rows in it), otherwise as module.velf.
"""
import struct, sys, zlib

ABS32, REL32, THM_CALL, CALL, JUMP24 = 2, 3, 10, 28, 29
TARGET1, V4BX, PREL31, MOVW, MOVT, TMOVW, TMOVT = 38, 40, 42, 43, 44, 47, 48
THM_JUMP24 = 30     # a B.W: written as THM_CALL
VARIABLE = "imported_counter"

def u32(b, o): return struct.unpack_from("<I", b, o)[0]
def sext(v, bits): return v - (1 << bits) if v >> (bits - 1) & 1 else v

class Elf:
    def __init__(self, data):
        self.data = data
        (self.entry, phoff, shoff, self.flags) = struct.unpack_from("<4I", data, 24)
        phnum, shentsize, shnum = struct.unpack_from("<3H", data, 44)
        self.ph = [struct.unpack_from("<8I", data, phoff + 32 * i) for i in range(phnum)]
        self.sh = [struct.unpack_from("<10I", data, shoff + 40 * i) for i in range(shnum)]
    def symbols(self):
        table = next(s for s in self.sh if s[1] == 2)
        strings = self.sh[table[6]]
        out = []
        for at in range(table[4], table[4] + table[5], 16):
            name, value, size, info, _, shndx = struct.unpack_from("<IIIBBH", self.data, at)
            start = strings[4] + name
            text = self.data[start:self.data.index(b"\0", start)].decode()
            out.append((text, value, size, info & 15, shndx))
        return out

def branch_target(kind, field, place):
    """The address a linked branch goes to."""
    if kind == THM_CALL:
        a, b = struct.unpack("<HH", field)
        s = a >> 10 & 1
        i1, i2 = 1 ^ (b >> 13 & 1) ^ s, 1 ^ (b >> 11 & 1) ^ s
        v = sext(s << 24 | i1 << 23 | i2 << 22 | (a & 0x3FF) << 12 | (b & 0x7FF) << 1, 25)
        blx = not b >> 12 & 1
        return ((place & ~3 if blx else place) + 4 + v) & 0xFFFFFFFF, (not blx)
    w = u32(field, 0)
    v = sext(w & 0xFFFFFF, 24) * 4
    blx = w >> 28 == 15
    if blx: v += (w >> 24 & 1) * 2
    return (place + 8 + v) & 0xFFFFFFFF, blx

def imm16(kind, field):
    if kind in (MOVW, MOVT):
        w = u32(field, 0)
        return w >> 4 & 0xF000 | w & 0xFFF
    a, b = struct.unpack("<HH", field)
    return (a & 15) << 12 | (a >> 10 & 1) << 11 | (b >> 12 & 7) << 8 | b & 255

def blank(kind, field):
    """The site as a compiler leaves it, without a linked value."""
    if kind in (ABS32, TARGET1, REL32): return b"\0" * 4
    if kind == PREL31: return struct.pack("<I", u32(field, 0) & 0x80000000)
    if kind in (MOVW, MOVT): return struct.pack("<I", u32(field, 0) & ~0xF0FFF)
    if kind in (TMOVW, TMOVT):
        a, b = struct.unpack("<HH", field)
        return struct.pack("<HH", a & ~0x40F, b & ~0x70FF)
    if kind == THM_CALL:
        _, b = struct.unpack("<HH", field)
        return struct.pack("<HH", 0xF7FF, b & 0xD000 | 0x2FFE)
    w = u32(field, 0)
    return struct.pack("<I", w & 0xFF000000 & ~(0x01000000 if w >> 28 == 15 else 0) | 0xFFFFFE)

def short(kind, symseg, datseg, offset, addend):
    return struct.pack("<II", 1 | symseg << 4 | kind << 8 | datseg << 16 | (offset & 0xFFF) << 20,
                       offset >> 12 | addend << 20)

def long(kind, symseg, datseg, offset, addend, kind2=0, dist=0):
    return struct.pack("<III", symseg << 4 | kind << 8 | datseg << 16 | kind2 << 20 | dist << 28,
                       addend & 0xFFFFFFFF, offset)

def variable_list(sites):
    """The list a loader finds the uses of an imported variable in."""
    out = b""
    for kind, d, off, addend in sites:
        if -32768 <= addend < 32768:
            out += struct.pack("<II", 1 | d << 4 | kind << 8 | (addend & 0xFFFF) << 16, off)
        else:
            out += struct.pack("<III", 2 | d << 4 | kind << 8, off, addend)
    return struct.pack("<I", len(out) + 4 << 4) + out

def convert(elf, loads, tool):
    def segment(address, why=None):
        for i, (_, _, vaddr, _, _, memsz, _, _) in enumerate(loads):
            if vaddr <= address <= vaddr + memsz: return i
        raise SystemExit(f"0x{address:x} is in no segment {why}")
    images = [bytearray(elf.data[p[1]:p[1] + p[4]]) for p in loads]
    symbols = elf.symbols()
    entries, seen, count, variable = [], set(), {}, []
    linked = images
    for sec in elf.sh:
        if sec[1] != 9: continue
        if not elf.sh[sec[7]][2] & 2: continue      # not of loaded bytes
        for at in range(sec[4], sec[4] + sec[5], 8):
            place, info = struct.unpack_from("<II", elf.data, at)
            kind, sym = info & 255, symbols[info >> 8]
            if sym[4] in (0, 0xFFF1) or kind == 0: continue   # absolute, or weak and 0
            target = elf.sh[sec[7]]
            # ld adds an .ARM.exidx terminator and lists it off the section.
            if not target[3] <= place < target[3] + target[5]: continue
            d = segment(place); off = place - loads[d][2]
            if (d, off) in seen: continue
            field = bytes(linked[d][off:off + 4])
            if sym[0] == VARIABLE:
                addend = u32(field, 0) if kind == ABS32 else 0
                assert kind in (ABS32, TMOVW, TMOVT)
                seen.add((d, off)); variable.append((kind, d, off, addend))
                images[d][off:off + 4] = blank(kind, field)
                continue
            if kind == V4BX: entries.append((kind, d, off, d, 0, field)); continue
            if kind in (ABS32, TARGET1): value = u32(field, 0)
            elif kind == REL32: value = u32(field, 0) + place & 0xFFFFFFFF
            elif kind == PREL31:
                value = (u32(field, 0) & 0x7FFFFFFF) + place & 0xFFFFFFFF
                home = segment(sext(u32(field, 0) & 0x7FFFFFFF, 31) + place & 0xFFFFFFFF)
            elif kind in (CALL, JUMP24, THM_CALL, THM_JUMP24):
                if kind == THM_JUMP24:
                    if struct.unpack_from("<H", field, 2)[0] & 0xD000 != 0x9000: continue
                    kind = THM_CALL
                target, _ = branch_target(kind, field, place)
                home = segment(target)
                # The displacement in a T32 BLX counts from the place
                # rounded down to 4; the addend is the place plus it.
                blx = kind == THM_CALL and field[3] >> 4 & 1 == 0
                value = target - (4 if kind == THM_CALL else 8) + (place & 2 if blx else 0)
            elif kind in (MOVW, MOVT, TMOVW, TMOVT): value = None
            else: continue      # not in the specification's list: same segment
            if kind not in (PREL31, CALL, JUMP24, THM_CALL): home = None
            seen.add((d, off)); entries.append((kind, d, off, home, value, field))
    block = next(s[1] for s in symbols if s[0] == "var_block") - loads[0][2]
    data = variable_list(sorted(variable))
    assert len(data) == 4 + 2 * 8 + 12, len(data)
    images[0][block:block + len(data)] = data
    linked = [bytes(i) for i in images]
    # MOVW and MOVT each hold half of the value; pair them by register.
    out, table = [], bytearray()
    entries.sort(key=lambda e: (e[1], e[2]))
    reg = lambda k, f: f[1] >> 4 if k in (MOVW, MOVT) else f[3] & 15
    used = set()
    pairs = 0
    for i, (kind, d, off, s, value, field) in enumerate(entries):
        images[d][off:off + 4] = blank(kind, field) if kind != V4BX else field
        if i in used: continue
        count[kind] = count.get(kind, 0) + 1
        if kind in (MOVW, TMOVW):
            j = next(j for j in range(i + 1, len(entries)) if entries[j][0] in (MOVT, TMOVT)
                     and j not in used and reg(entries[j][0], entries[j][5]) == reg(kind, field))
            k2, _, off2, _, _, field2 = entries[j]
            used.add(j); count[k2] = count.get(k2, 0) + 1
            value = imm16(k2, field2) << 16 | imm16(kind, field)
            s = segment(value, (kind, d, hex(off), off2)); addend = value - loads[s][2]
            dist = (off2 - off) // 2
            if dist < 16 and pairs % 2 == 0 and not tool: table += long(kind, s, d, off, addend, k2, dist)
            else: table += long(kind, s, d, off, addend) + long(k2, s, d, off2, addend)
            pairs += 1
            continue
        if kind in (MOVT, TMOVT): raise SystemExit("MOVT before its MOVW")
        if s is None: s = segment(value & 0xFFFFFFFF, (kind, d, hex(off)))
        addend = value - loads[s][2] if kind != V4BX else 0
        table += short(kind, s, d, off, addend) if 0 <= addend < 4096 and not tool else long(kind, s, d, off, addend)
    return linked if tool else images, linked, bytes(table), count

def header(elf, e_type, entry, phoff, phnum):
    return elf.data[:16] + struct.pack("<HHIIIIIHHHHHH", e_type, 40, 1, entry, phoff, 0,
                                       elf.flags, 52, 32, phnum, 40, 0, 0)

def velf(elf, e_type, entry, loads, images, table, zero=False, paddr=0):
    phnum = 2 + bool(table)
    body, ph = bytearray(b"\0" * 0x1000), b""
    for p, image in zip(loads, images):
        body += b"\0" * (-len(body) % 0x1000)
        ph += struct.pack("<8I", 1, len(body), 0 if zero else p[2], 0 if zero else p[2],
                          len(image), p[5], p[6], 0x1000)
        body += image
    if paddr: ph = ph[:12] + struct.pack("<I", 0x1000 + paddr) + ph[16:]
    if table:
        body += b"\0" * (-len(body) % 16)
        ph += struct.pack("<8I", 0x60000000, len(body), 0, 0, len(table), 0, 0, 16)
        body += table
    body[:52] = header(elf, e_type, entry, 52, phnum)
    body[52:52 + len(ph)] = ph
    return bytes(body)

def with_symbols(elf, module, loads):
    """Append the symbol table of the linked program, and the sections its
    symbols are in: what vita-elf-create leaves in place."""
    out = bytearray(module)
    names, rows, table, strings = bytearray(b"\0"), [(0,) * 10], [b"\0" * 16], bytearray(b"\0")
    at = {}
    for i, sec in enumerate(elf.sh):
        load = next((k for k, p in enumerate(loads) if sec[2] & 2 and p[2] <= sec[3] < p[2] + p[5]), None)
        if load is None: continue
        offset = u32(module, 52 + 32 * load + 4) + sec[3] - loads[load][2]
        at[i] = len(rows); rows.append((0, sec[1] if sec[1] == 8 else 1, sec[2], sec[3], offset, sec[5], 0, 0, 4, 0))
    source = next(s for s in elf.sh if s[1] == 2)
    for local in (True, False):
        for pos in range(source[4] + 16, source[4] + source[5], 16):
            _, value, size, info, other, shndx = struct.unpack_from("<IIIBBH", elf.data, pos)
            if (info >> 4 == 0) != local or shndx not in at or info & 15 == 3: continue
            text = elf.symbols()[(pos - source[4]) // 16][0]
            table.append(struct.pack("<IIIBBH", len(strings), value, size, info, other, at[shndx]))
            strings += text.encode() + b"\0"
        if local: locals_ = len(table)
    for data, kind, link, info, entry in ((b"".join(table), 2, len(rows) + 1, locals_, 16), (bytes(strings), 3, 0, 0, 0)):
        out += b"\0" * (-len(out) % 4)
        rows.append((0, kind, 0, 0, len(out), len(data), link, info, 4, entry)); out += data
    out += b"\0" * (-len(out) % 4)
    struct.pack_into("<I", out, 32, len(out)); struct.pack_into("<HH", out, 46, 40, len(rows))
    return bytes(out) + b"".join(struct.pack("<10I", *row) for row in rows)

def self_file(elf_file, encryption=2):
    phnum = struct.unpack_from("<H", elf_file, 44)[0]
    phs = [struct.unpack_from("<8I", elf_file, 52 + 32 * i) for i in range(phnum)]
    head = bytearray(b"\0" * 0x1000)
    info = b""
    for i, p in enumerate(phs):
        data = elf_file[p[1]:p[1] + p[4]]
        compression = 1 if i == 1 else 2
        if compression == 2: data = zlib.compress(data)
        # vita-make-fself counts the padding in the stored length.
        data += b"\0" * (-len(data) % 4)
        head += b"\0" * (-len(head) % 0x10)
        info += struct.pack("<4Q", len(head), len(data), compression, encryption)
        head += data
    head[0:0x20] = struct.pack("<4sIHHIQQ", b"SCE\0", 3, 0xC0, 1, 0x600, 0x1000, len(elf_file))
    head[0x20:0x60] = struct.pack("<8Q", len(head), 0, 4, 0x80, 0xA0, 0xE0, 0, 0x200)
    head[0xA0:0xA0 + 52] = elf_file[:52]
    # vita-make-fself writes its own ELF flags: no float convention.
    head[0xA0 + 36:0xA0 + 40] = struct.pack("<I", 0x05000000)
    head[0xE0:0xE0 + 32 * phnum] = elf_file[52:52 + 32 * phnum]
    head[0x200:0x200 + len(info)] = info
    return bytes(head)

def main():
    elf = Elf(open(sys.argv[1], "rb").read()); out = sys.argv[2]
    loads = [p for p in elf.ph if p[0] == 1]
    form = sys.argv[3] if len(sys.argv) > 3 else "PLAIN"
    images, linked, table, count = convert(elf, loads, form == "TOOL")
    info = next(s[1] for s in elf.symbols() if s[0] == "module_info") - loads[0][2]
    save = lambda name, data: open(f"{out}/{name}", "wb").write(data)
    module = velf(elf, 0xFE04, info, loads, images, table)
    if form == "ROWS24": save("rows24.velf", module); return
    if form == "TOOL":
        module = with_symbols(elf, module, loads)
        save("tool.velf", module); save("tool.self", self_file(module)); return
    save("linked.bin", b"".join(linked)); save("module.velf", module)
    save("zero.velf", velf(elf, 0xFE04, info, loads, images, table, zero=True))
    save("exec.velf", velf(elf, 0xFE00, 0, loads, linked, b"", paddr=info))
    save("module.self", self_file(module)); save("encrypted.self", self_file(module, 1))
    print("relocations by type:", dict(sorted(count.items())), "table bytes:", len(table))
    for name, value, size, kind, shndx in elf.symbols():
        if kind == 2: print(f"F {value & ~1:08x} {'T' if value & 1 else 'A'} {size} {name}")

main()
