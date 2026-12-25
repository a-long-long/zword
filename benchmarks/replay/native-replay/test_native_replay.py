"""Regression tests for the native replay harness (Python 3 standard library).

    python3 -m unittest benchmarks/replay/native-replay/test_native_replay.py

Expected values come from the ABI documents, the DWARF/LSB .eh_frame format,
Go's runtime/symtab.go pcHeader layout and C conversion rules, worked by hand
below; never from the harness's own output. The end-to-end tests at the end
need clang, ld.lld and gcc (Linux x86-64) and are skipped without them."""
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "borer-compare"))

import image as I  # noqa: E402
import layout as L  # noqa: E402
import replay as R  # noqa: E402
import translate as T  # noqa: E402
import translate_kuna as TK  # noqa: E402


class FakeNames:
    """Canonical callee names: fn:<hex> for an address, the name itself for a
    text callee."""

    def of_address(self, addr):
        return f"fn:{addr:#x}"

    def of_name(self, name):
        return name


def run(events, ret=(0, 0), status="ok"):
    return {"status": status, "events": events, "ret": ret, "diffs": [], "summary": (0, "0x0")}


class SameArgument(unittest.TestCase):
    def test_sign_extended_int_agrees_with_its_32_bit_register(self):
        # `f(-1)` with an int parameter: the C call widens -1 to 64 bits by
        # sign extension (0xffff_ffff_ffff_ffff); the original's `or ecx, -1`
        # leaves 0x0000_0000_ffff_ffff (a 32-bit write zero-extends).
        native = ("0xffffffff", 0xFFFFFFFF)
        text = ("0xffffffffffffffff", 0xFFFFFFFFFFFFFFFF)
        self.assertTrue(R.same_arg(native, text))

    def test_sign_extended_negative_int_with_garbage_above(self):
        # The two representations share a negative signed 32-bit argument.
        self.assertTrue(R.same_arg(("0x11223344f123abc6", 0x11223344F123ABC6),
                                   ("0xfffffffff123abc6", 0xFFFFFFFFF123ABC6)))

    def test_different_low_bits_still_disagree(self):
        self.assertFalse(R.same_arg(("0xfffffffe", 0xFFFFFFFE), ("0xffffffffffffffff", 0xFFFFFFFFFFFFFFFF)))

    def test_null_does_not_agree_with_an_image_base(self):
        # The synthetic image address has zero low 16 bits.
        native = ("0x160000000@b59140a22ccf670d050b1c3d012f009a", 0x160000000)
        self.assertFalse(R.same_arg(native, ("0x0", 0)))

    def test_truncated_buffer_pointer_agrees_at_32_bits(self):
        # A 32-bit parameter passed through untouched: the register holds the
        # whole entry pointer, the text the low 32 bits of it.
        ptr = L.buffer_address(1)
        self.assertTrue(R.same_arg(("b1+0x3000", ptr), (hex(ptr & 0xFFFFFFFF), ptr & 0xFFFFFFFF)))

    def test_small_value_in_a_dirty_register_still_agrees_at_16_bits(self):
        # The documented 16-bit rule for non-pointer values is kept.
        self.assertTrue(R.same_arg(("0x700000005", 0x700000005), ("0x5", 5)))


class CookieCheckIsTransparent(unittest.TestCase):
    COOKIE = 0x4310
    CALLEE = 0x5820

    def test_omitted_cookie_check_agrees(self):
        native = run([(hex(self.CALLEE), 8, [("0x1", 1)]), (hex(self.COOKIE), 8, [("0x5", 5)])])
        text = run([("@0", 1, [("0x1", 1)])])
        names = FakeNames()
        callees = {0: f"fn:{self.CALLEE:#x}"}
        kind, _ = R.compare(native, text, names, callees, 0, frozenset({f"fn:{self.COOKIE:#x}"}))
        self.assertIsNone(kind)
        # Without the rule the omission is a call-sequence difference.
        kind, _ = R.compare(native, text, names, callees, 0)
        self.assertEqual(kind, "mismatch_calls")

    def test_printed_cookie_check_agrees_too(self):
        native = run([(hex(self.COOKIE), 8, [("0x5", 5)])])
        text = run([("@0", 1, [("0x5", 5)])])
        kind, _ = R.compare(native, text, FakeNames(), {0: f"fn:{self.COOKIE:#x}"}, 0,
                            frozenset({f"fn:{self.COOKIE:#x}"}))
        self.assertIsNone(kind)

    def test_other_calls_still_compared(self):
        native = run([(hex(self.CALLEE), 8, [("0x1", 1)])])
        text = run([])
        kind, _ = R.compare(native, text, FakeNames(), {}, 0, frozenset({f"fn:{self.COOKIE:#x}"}))
        self.assertEqual(kind, "mismatch_calls")


class StackProbeKeepsRax(unittest.TestCase):
    """The Microsoft x64 stack probe (chkstk.asm, written out below from the
    assembler listing; the reading form is ntdll.dll's) hands rax back, so the
    original run must not replace rax at its trap: `sub rsp, rax` follows."""
    HEAD = ("4883ec10" "4c891424" "4c895c2408" "4d33db" "4c8d542418" "4c2bd0" "4d0f42d3"
            "654c8b1c2510000000" "4d3bd3")
    TAIL = "4c8b1424" "4c8b5c2408" "4883c410" "c3"
    STORING = HEAD + "7316" "664181e200f0" "4d8d9b00f0ffff" "41c60300" "4d3bd3" "75f0" + TAIL
    READING = HEAD + "7315" "664181e200f0" "4d8d9b00f0ffff" "45841b" "4d3bd3" "72f1" + TAIL

    class Code:
        arch = "x86_64"
        stack_probe = I.Image.stack_probe
        preserves_result = I.Image.preserves_result
        MSVC_X64_CHKSTK = I.Image.MSVC_X64_CHKSTK

        def __init__(self, code, arch="x86_64"):
            self.code, self.arch = bytes.fromhex(code), arch

        def read(self, addr, size):
            return self.code[addr:addr + size]

    def test_both_forms_keep_rax(self):
        for code in (self.STORING, self.READING):
            image = self.Code(code + "cc" * 8)
            self.assertTrue(image.stack_probe(0))
            self.assertTrue(image.preserves_result(0))

    def test_a_routine_that_differs_does_not(self):
        # `mov rax, [rsp]` where r10 is restored: rax comes back changed.
        changed = self.STORING.replace("75f0" "4c8b1424", "75f0" "488b0424")
        self.assertNotEqual(changed, self.STORING)
        # Only the first forty bytes, then a return.
        short = self.STORING[:80] + "c3" + "cc" * 40
        for code in (changed, short, self.STORING[:-2]):
            image = self.Code(code)
            self.assertFalse(image.stack_probe(0))
            self.assertFalse(image.preserves_result(0))
        other = self.Code(self.STORING, arch="aarch64")
        self.assertFalse(other.preserves_result(0))

    def test_the_cookie_check_still_keeps_rax(self):
        image = self.Code("483b0d09a20300" "7510" "48c1c110")
        self.assertTrue(image.preserves_result(0))


class FloatingPointResult(unittest.TestCase):
    ONE_AND_HALF = struct.unpack("<Q", struct.pack("<d", 1.5))[0]  # 0x3ff8000000000000

    def test_double_result_compares_with_xmm0(self):
        native = run([], ret=(0xDEAD, self.ONE_AND_HALF))
        text = run([], ret=(self.ONE_AND_HALF, (1 << 64) - 64))  # zr_return_bits = -64
        self.assertEqual(R.compare(native, text, FakeNames(), {}, 64)[0], None)

    def test_double_result_mismatch(self):
        native = run([], ret=(self.ONE_AND_HALF, 0))
        text = run([], ret=(self.ONE_AND_HALF, (1 << 64) - 64))
        self.assertEqual(R.compare(native, text, FakeNames(), {}, 64)[0], "mismatch_return")

    def test_float_result_compares_low_32_bits(self):
        bits = struct.unpack("<I", struct.pack("<f", 2.0))[0]  # 0x40000000
        native = run([], ret=(0, 0xFFFFFFFF00000000 | bits))  # upper lanes kept by addss
        text = run([], ret=(bits, (1 << 64) - 32))
        self.assertEqual(R.compare(native, text, FakeNames(), {}, 32)[0], None)

    def test_integer_result_unchanged(self):
        native = run([], ret=(0x8007000E, 0))
        text = run([], ret=(0xFFFFFFFF8007000E, 32))
        self.assertEqual(R.compare(native, text, FakeNames(), {}, 32)[0], None)
        text = run([], ret=(0xFFFFFFFF8007000E, 64))
        self.assertEqual(R.compare(native, text, FakeNames(), {}, 64)[0], "mismatch_return")

    def test_return_bits_line(self):
        self.assertIn("-8 * (int)sizeof(double)", T.return_bits_line("double"))
        self.assertIn("8 * sizeof(int32_t)", T.return_bits_line("int32_t"))

    def test_vector_register_parameter_is_its_zeroed_entry_value(self):
        params = [("rdi", "zr_u64"), ("xmm0", "zr_u64"), ("xmm7", "zr_u64")]
        text = T.wrapper("f", params, "uint64_t", L.ABI_SYSV)
        rdi = L.X64_REGS.index("rdi")
        self.assertIn(f"f((zr_u64)(zr_entry.gpr[{rdi}]), (zr_u64)0, (zr_u64)0)", text)


class FurtherCallResults(unittest.TestCase):
    """A result in a register after a call's first stops the run where it
    is read, as an unknown value does, not where the call is."""

    def test_reads_stop_and_the_assignment_does_not(self):
        body = "\n".join([
            "    uint64_t v2 = f(x0);",
            "    uint64_t v3 = __result_x1();",
            "    if (x0) return v2;",
            "    return v3 + v30;",
        ])
        out = T.lazy_results(body)
        self.assertNotIn("__result_", out)
        self.assertIn("uint64_t v3;", out)
        self.assertIn("if (x0) return v2;", out)
        self.assertIn('return (zr_stop("unknown value result_x1"), v3) + v30;', out)

    def test_a_variable_assigned_again_is_left_alone(self):
        body = "    v3 = __result_rdx();\n    v3 = 1;\n    return v3;"
        self.assertEqual(T.lazy_results(body), body)


class Parameters(unittest.TestCase):
    def call_args(self, source):
        line = next(l for l in source.splitlines() if "f(" in l and "zr_invoke" not in l)
        return line[line.index("f(") + 2:line.rindex(")")]

    def test_sysv_float_parameter_takes_no_integer_register(self):
        # SysV AMD64 psABI 3.2.3: `int f(double a, long b)`: a in xmm0, b in rdi.
        src = T.wrapper("f", [(("arg", 0), "double"), (("arg", 1), "int64_t")], "int32_t", L.ABI_SYSV)
        rdi = L.X64_REGS.index("rdi")
        self.assertIn("(double)0", src)
        self.assertIn(f"(int64_t)(zr_entry.gpr[{rdi}])", src)
        self.assertNotIn(f"zr_entry.gpr[{L.X64_REGS.index('rsi')}]", src)

    def test_aapcs64_float_parameter_takes_no_integer_register(self):
        # AAPCS64 6.8.2: `f(float a, uint64_t b)`: a in v0, b in x0.
        src = T.wrapper("f", [(("arg", 0), "float"), (("arg", 1), "uint64_t")], "void", L.ABI_A64)
        self.assertIn("(uint64_t)(zr_entry.gpr[0])", src)
        self.assertNotIn("zr_entry.gpr[1]", src)

    def test_microsoft_x64_keeps_positional_slots(self):
        # Microsoft x64: `f(double a, int64_t b)`: a in xmm0, b in rdx (slot 2).
        src = T.wrapper("f", [(("arg", 0), "double"), (("arg", 1), "int64_t")], "int32_t", L.ABI_MS)
        self.assertIn(f"(int64_t)(zr_entry.gpr[{L.X64_REGS.index('rdx')}])", src)
        self.assertNotIn(f"zr_entry.gpr[{L.X64_REGS.index('rcx')}]", src)

    def test_sysv_seventh_integer_parameter_on_the_stack(self):
        # psABI 3.2.3: after six integer registers, the next integer
        # parameter is the first stack argument, at [rsp + 8] at entry; the
        # leading double takes none of the six.
        params = [(("arg", 0), "double")] + [(("arg", i + 1), "uint64_t") for i in range(7)]
        src = T.wrapper("f", params, "void", L.ABI_SYSV)
        self.assertIn(f"(uint64_t)(*(zr_u64*)({L.STK_ENTRY:#x}ULL + 0x8))", src)
        self.assertNotIn("ULL + 0x10", src)

    def test_double_return_is_returned_bitwise(self):
        src = T.wrapper("f", [], "double", L.ABI_SYSV)
        self.assertIn("union", src)
        self.assertIn("r.f = f()", src)


def uleb(v):
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        out.append(b | (0x80 if v else 0))
        if not v:
            return bytes(out)


class EhFrame(unittest.TestCase):
    def test_fdes_with_pcrel_sdata4(self):
        # One CIE (version 1, "zR", FDE encoding 0x1b = pcrel | sdata4) at
        # offset 0, then two FDEs; the section is loaded at 0x2000.
        vaddr = 0x2000
        cie_body = (struct.pack("<I", 0) + bytes([1]) + b"zR\0" + uleb(1) + bytes([0x78]) + bytes([16])
                    + uleb(1) + bytes([0x1B]))
        cie_body += bytes((-len(cie_body) - 4) % 8)
        blob = struct.pack("<I", len(cie_body)) + cie_body

        def fde(begin, size):
            nonlocal blob
            start = len(blob)
            pointer_field = start + 4  # offset of the CIE pointer
            pc_field = pointer_field + 4
            body = struct.pack("<I", pointer_field - 0)  # CIE at offset 0
            body += struct.pack("<i", begin - (vaddr + pc_field)) + struct.pack("<i", size) + uleb(0)
            body += bytes((-len(body) - 4) % 8)
            blob += struct.pack("<I", len(body)) + body

        fde(0x401000, 0x40)
        fde(0x401040, 0x123)
        blob += struct.pack("<I", 0)
        self.assertEqual(I.eh_frame_fdes(blob, vaddr), [(0x401000, 0x401040), (0x401040, 0x401163)])

    def test_truncated_table_is_not_an_error(self):
        self.assertEqual(I.eh_frame_fdes(b"\x10\0\0\0\0\0", 0), [])


class GoFunctab(unittest.TestCase):
    def test_pclntab_1_20(self):
        # pcHeader: magic 0xfffffff1, pad, pad, minLC 4, ptrSize 8, nfunc 2,
        # nfiles 0, textStart 0x11000, then five offsets; pclnOffset = 72.
        header = struct.pack("<IBBBB", 0xFFFFFFF1, 0, 0, 4, 8) + struct.pack("<QQQ", 2, 0, 0x11000)
        header += struct.pack("<QQQQQ", 0, 0, 0, 0, 72)
        functab = struct.pack("<6I", 0x0, 0x100, 0x80, 0x200, 0x1C0, 0)
        self.assertEqual(I.go_functab(header + functab), [(0x11000, 0x11080), (0x11080, 0x111C0)])

    def test_other_magic_ignored(self):
        self.assertEqual(I.go_functab(bytes(128)), [])


class Extent(unittest.TestCase):
    class Img:
        def __init__(self, extents, starts):
            self.extents = extents
            self.starts = set(starts)

        def next_start(self, addr):
            later = sorted(a for a in self.starts | set(self.extents) if a > addr)
            return later[0] if later else None

    def test_format_extent_wins(self):
        img = self.Img({0x1000: 0x1200}, [0x1000, 0x1200])
        self.assertEqual(R.function_extent(img, 0x1000, [0x1000, 0x1100, 0x1200]), 0x1200)

    def test_leaf_function_ends_at_next_common_entry_or_format_start(self):
        img = self.Img({0x2000: 0x2100}, [0x2000])
        # 0x1800 is a leaf (no table entry): the next entry both tools list
        # (0x1900) comes before the next format start (0x2000).
        self.assertEqual(R.function_extent(img, 0x1800, [0x1800, 0x1900, 0x2000]), 0x1900)
        self.assertEqual(R.function_extent(img, 0x1800, [0x1800]), 0x2000)

    def test_nothing_known(self):
        self.assertEqual(R.function_extent(self.Img({}, []), 0x10, []), 0x11)


class Identities(unittest.TestCase):
    """Canonical callee identities are the same for the original's recorded
    targets and for both tools' names."""

    class Img:
        """x86-64 bytes at fixed addresses, no import slots unless given."""
        arch = "x86_64"
        kind = "pe"

        def __init__(self, code, traps=None, forwards=None):
            self.code, self.traps, self.forwards = code, traps or {}, forwards or {}

        def read_any(self, addr, n):
            for base, data in self.code.items():
                if base <= addr < base + len(data):
                    return data[addr - base:addr - base + n]
            return None

        def forwards_to(self, addr):
            return self.forwards.get(addr)

        jump_thunk = I.Image.jump_thunk

    def names(self, img):
        names = R.Names.__new__(R.Names)
        names.image = img
        names.imports, names.by_name, names.all_by_name = {}, {}, {}
        return names

    def test_jump_thunk_targets(self):
        # e9 rel32 at 0x1000: 0x1000 + 5 + 0x10 = 0x1015; eb rel8 -2 at 0x2000
        # jumps to 0x2000 + 2 - 2; an endbr64 prefix moves the jmp by 4.
        img = self.Img({0x1000: b"\xe9\x10\x00\x00\x00", 0x2000: b"\xeb\xfe",
                        0x3000: b"\xf3\x0f\x1e\xfa\xe9\x00\x01\x00\x00", 0x4000: b"\x48\x83\xec\x28"})
        self.assertEqual(img.jump_thunk(0x1000), 0x1015)
        self.assertEqual(img.jump_thunk(0x2000), 0x2000)
        self.assertEqual(img.jump_thunk(0x3000), 0x3004 + 5 + 0x100)
        self.assertIsNone(img.jump_thunk(0x4000))

    def test_aarch64_branch_thunk(self):
        img = self.Img({})
        img.arch = "aarch64"
        # b #-8 is 0x17fffffe (imm26 = -2 words); b #+0x40 is 0x14000010.
        img.read = lambda addr, n: {0x8000: struct.pack("<I", 0x17FFFFFE),
                                    0x9000: struct.pack("<I", 0x14000010)}.get(addr)
        self.assertEqual(I.Image.jump_thunk(img, 0x8000), 0x7FF8)
        self.assertEqual(I.Image.jump_thunk(img, 0x9000), 0x9040)

    def test_call_to_a_jump_thunk_is_a_call_to_its_destination(self):
        # 0x1000: jmp 0x1015 (a thunk); 0x1015 is a function; 0x2000: jmp to
        # an import stub at 0x3000 that jumps through slot of `Sleep`.
        img = self.Img({0x1000: b"\xe9\x10\x00\x00\x00", 0x1015: b"\x48\x83\xec\x28",
                        0x2000: b"\xe9\xfb\x0f\x00\x00", 0x3000: b"\xff\x25\x00\x00\x00\x00"},
                       forwards={0x3000: "Sleep"})
        names = self.names(img)
        self.assertEqual(names.of_address(0x1000), "fn:0x1015")
        self.assertEqual(names.of_address(0x1015), "fn:0x1015")
        self.assertEqual(names.of_address(0x2000), "import:Sleep")

    def test_vtable_slot_names_of_both_tools_are_the_slot_pointer(self):
        # Slot 2 of a table at 0x5000 is the qword at 0x5010, which holds
        # 0x1015 (little-endian); both tools' spellings name that function.
        img = self.Img({0x1015: b"\x48\x83\xec\x28", 0x5000: bytes(16) + struct.pack("<Q", 0x1015)})
        img.u64 = lambda addr: (lambda b: struct.unpack("<Q", b)[0] if b and len(b) == 8 else None)(
            img.read_any(addr, 8))
        names = self.names(img)
        for spelling in ("vtable_5000::vfunc_2", "class_5000::vfunc_2",
                         "vtable_5000__vfunc_2", "class_5000__vfunc_2"):
            self.assertEqual(names.of_name(spelling), "fn:0x1015", spelling)
        # A slot that holds no pointer resolves to nothing.
        self.assertTrue(names.of_name("class_5000::vfunc_9").startswith("unresolved:"))

    def test_ordinal_imports_agree_across_spellings(self):
        names = self.names(self.Img({}))
        # The native side reads `api-ms-win-shlwapi-ie-l1-1-0.dll#165` from
        # the import table; a text spells it as an identifier.
        self.assertEqual("import:" + names._bare("api-ms-win-shlwapi-ie-l1-1-0.dll#165"),
                         names.of_name("api_ms_win_shlwapi_ie_l1_1_0_ordinal_165"))

    def test_msvc_decorated_import_is_its_qualified_name(self):
        # ?GetValue@Element@DirectUI@@QEAAPEAVValue@2@PEBUPropertyInfo@2@HPEAUUpdateCache@2@@Z
        # is DirectUI::Element::GetValue (scopes after the name, innermost first).
        raw = "?GetValue@Element@DirectUI@@QEAAPEAVValue@2@PEBUPropertyInfo@2@HPEAUUpdateCache@2@@Z"
        self.assertEqual(R.msvc_qualified(raw), "DirectUI::Element::GetValue")
        self.assertIsNone(R.msvc_qualified("??4Element@DirectUI@@QEAAAEAV01@AEBV01@@Z"))  # operator=
        self.assertIsNone(R.msvc_qualified("GetValue"))
        names = self.names(self.Img({}))
        names.imports = {"DirectUI__Element__GetValue": raw}
        self.assertEqual(names.of_name("DirectUI__Element__GetValue"), "import:DirectUI__Element__GetValue")
        self.assertEqual("import:" + names._bare(raw), "import:DirectUI__Element__GetValue")

    def test_msvc_constructor_and_destructor_imports_are_their_qualified_names(self):
        # shell32 imports ??0CritSecLock@DirectUI@@QEAA@PEAU_RTL_CRITICAL_SECTION@@@Z and
        # ??1CritSecLock@DirectUI@@QEAA@XZ; a text prints DirectUI::CritSecLock::CritSecLock
        # and DirectUI::CritSecLock::~CritSecLock, spelled as identifiers.
        ctor = "??0CritSecLock@DirectUI@@QEAA@PEAU_RTL_CRITICAL_SECTION@@@Z"
        dtor = "??1CritSecLock@DirectUI@@QEAA@XZ"
        self.assertEqual(R.msvc_qualified(ctor), "DirectUI::CritSecLock::CritSecLock")
        self.assertEqual(R.msvc_qualified(dtor), "DirectUI::CritSecLock::~CritSecLock")
        self.assertIsNone(R.msvc_qualified("??_GElement@DirectUI@@UEAAPEAXI@Z"))  # a deleting destructor
        names = self.names(self.Img({}))
        for raw in (ctor, dtor):
            names.imports[I.sanitize(R.msvc_qualified(raw))] = raw
        self.assertEqual(names.of_name(I.sanitize("DirectUI::CritSecLock::CritSecLock")), "import:" + names._bare(ctor))
        self.assertEqual(names.of_name(I.sanitize("DirectUI::CritSecLock::~CritSecLock")), "import:" + names._bare(dtor))
        self.assertNotEqual(names._bare(ctor), names._bare(dtor))

    def test_ordinal_import_of_a_dotted_library_keeps_its_whole_name(self):
        # `Windows.Storage.dll#866` in the delay-import table; a text prints
        # Windows_Storage_ordinal_866. Before, the native side kept only `windows`.
        names = self.names(self.Img({}))
        self.assertEqual("import:" + names._bare("windows.storage.dll#866"), "import:windows_storage#866")
        self.assertEqual(names.of_name("Windows_Storage_ordinal_866"), "import:windows_storage#866")
        self.assertNotEqual(names.of_name("Windows_ordinal_866"), "import:windows_storage#866")

    def test_ordinal_name_of_the_images_own_export_is_that_function(self):
        # shell32 jumps to its own export 876, which has no name: SHELL32_ordinal_876
        # is the function at the export's address, not an import.
        img = self.Img({0x1015: b"\x48\x83\xec\x28"})
        img.export_module, img.export_ordinals = "shell32", {876: 0x1015}
        names = self.names(img)
        self.assertEqual(names.of_name("SHELL32_ordinal_876"), "fn:0x1015")
        self.assertEqual(names.of_name("SHELL32_ordinal_877"), "import:shell32#877")
        self.assertEqual(names.of_name("SHLWAPI_ordinal_876"), "import:shlwapi#876")

    class Symbols:
        """An image that is only its symbol table."""
        arch, kind = "aarch64", "macho"
        data_symbols, trap_of_name, traps = {}, {}, {}

        def __init__(self, names_at):
            self.names_at = names_at
            self.symbols = {a: n[0] for a, n in names_at.items()}

        def forwards_to(self, addr):
            return None

        def jump_thunk(self, addr):
            return None

    def real_names(self, names_at):
        return R.Names(self.Symbols(names_at), {"borer": [], "zword": {}})

    def test_every_name_of_a_folded_address_is_that_address(self):
        # The linker folds identical code: BootabilityBrain's 0x135b54 is
        # _OUTLINED_FUNCTION_0, _1, _2 and _4. A text may print any of them; a name
        # other functions share stands for any of them, and for no other function.
        names = self.real_names({0x135b54: ["_OUTLINED_FUNCTION_0", "_OUTLINED_FUNCTION_4"],
                                 0x108118: ["_OUTLINED_FUNCTION_0"], 0x4e18: ["_OUTLINED_FUNCTION_3"]})
        self.assertEqual(names.of_name("OUTLINED_FUNCTION_4"), "fn:0x135b54")
        self.assertEqual(names.of_name("OUTLINED_FUNCTION_0"), frozenset({"fn:0x135b54", "fn:0x108118"}))
        self.assertEqual(names.of_name("OUTLINED_FUNCTION_3"), "fn:0x4e18")

    def test_a_name_whose_runs_of_other_characters_are_one_underscore_each(self):
        # zword prints `_objc_msgSend$isKindOfClass:` as objc_msgSend_isKindOfClass and
        # `+[UARPMetaDataTLVBackDeploy metaDataTable].cold.1` as
        # _UARPMetaDataTLVBackDeploy_metaDataTable_cold_1; the character-by-character
        # spelling stays valid too.
        self.assertEqual(I.merged("objc_msgSend$isKindOfClass:"), "objc_msgSend_isKindOfClass")
        self.assertEqual(I.merged("+[UARPMetaDataTLVBackDeploy metaDataTable].cold.1"),
                         "_UARPMetaDataTLVBackDeploy_metaDataTable_cold_1")
        self.assertEqual(I.merged("DirectUI::CritSecLock::~CritSecLock"), "DirectUI__CritSecLock___CritSecLock")
        self.assertEqual(I.merged("ends_with_one_"), "ends_with_one_")
        names = self.real_names({0x3b8f20: ["_objc_msgSend$isKindOfClass:"],
                                 0x29ac8c: ["+[UARPMetaDataTLVBackDeploy metaDataTable].cold.1"]})
        self.assertEqual(names.of_name("objc_msgSend_isKindOfClass"), "fn:0x3b8f20")
        self.assertEqual(names.of_name("objc_msgSend_isKindOfClass_"), "fn:0x3b8f20")
        self.assertEqual(names.of_name("_UARPMetaDataTLVBackDeploy_metaDataTable_cold_1"), "fn:0x29ac8c")
        self.assertTrue(names.of_name("objc_msgSend_isKindOf").startswith("unresolved:"))

    def test_a_long_name_cut_short_is_any_function_whose_name_begins_with_it(self):
        stem = "_ZNSt3__16__treeINS_12__value_typeINS_12basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEEE" + "N" * 40
        names = self.real_names({0x18d964: ["_" + stem + "12__find_equal"], 0x18da84: ["_" + stem + "16__insert_node_at"],
                                 0x18e220: ["__ZN5Other4nameEv"]})
        self.assertGreaterEqual(len(stem), R.MIN_CUT_NAME)
        self.assertEqual(names.of_name(stem), frozenset({"fn:0x18d964", "fn:0x18da84"}))
        self.assertEqual(names.of_name(stem + "12__find_equal"), "fn:0x18d964")
        # A short prefix is not a name cut short, and neither is one that begins nothing.
        self.assertTrue(names.of_name("_ZNSt3__16__tree").startswith("unresolved:"))
        self.assertTrue(names.of_name(stem + "X").startswith("unresolved:"))


class DialectFairness(unittest.TestCase):
    def test_pe_long_is_32_bits_for_borer(self):
        lines = ["// signature: long sub_1000(long a1, unsigned long a2, long long a3)",
                 "return (long)a1 + (unsigned long)a2 + (long long)a3;"]
        unit = T.borer_unit(lines, L.ABI_MS, lambda n: "unresolved:" + n, set(), (set(), set(), set()),
                            lambda n: None)
        self.assertIn("int sub_1000(int a1, unsigned int a2, long long a3)", unit.source)
        self.assertIn("(int)a1 + (unsigned int)a2 + (long long)a3", unit.source)
        self.assertEqual(unit.return_bits, 32)
        # SysV keeps the LP64 `long`.
        unit = T.borer_unit(lines, L.ABI_SYSV, lambda n: "unresolved:" + n, set(), (set(), set(), set()),
                            lambda n: None)
        self.assertEqual(unit.return_bits, 64)

    def test_pe_long_int_is_one_int(self):
        # C11 6.7.2: `long int` names the type `long`; on LLP64 it is `int`
        # (not `int int`, which does not compile).
        for spelled, expected in (("long int a", "int a"), ("unsigned long int b", "unsigned int b"),
                                  ("long long int c", "long long int c"), ("long double d", "long double d"),
                                  ("long_name e", "long_name e")):
            self.assertEqual(T.sub_code(T.LONG_ALONE, "int", spelled), expected)

    def test_c_keywords_are_never_calls_for_either_tool(self):
        # `return (*v)(args)` is a return of an indirect call, not a call to
        # `return`; the same holds for `sizeof (x)`, `while (c)`, `if (c)`.
        # The rule is applied to both tools' texts by the same test.
        zword = ["uint64_t sub_1000(uint64_t rdi, uint64_t rsi) {",
                 "    uint64_t v1 = *(uint64_t*)(rdi + 8);",
                 "    while (rsi != 0) rsi = rsi - sizeof (uint64_t);",
                 "    if (rdi == 0) return 0;",
                 "    return (*v1)(rdi, 2); /* tail call */",
                 "}"]
        unit = T.zword_unit(zword, L.ABI_SYSV, lambda n: "unresolved:" + n, set())
        spaced = " ".join(unit.source.split())
        self.assertIn("return zr_icall((zr_u64)(v1), 2, (zr_u64[]){0, rdi, 2});", spaced)
        self.assertNotIn("returnzr_icall", unit.source)
        self.assertEqual(unit.callees, {})
        borer = ["// signature: uint64_t sub_1000(uint64_t a1, uint64_t a2)",
                 "uint64_t (*v)(uint64_t, uint64_t) = *(void **)(a1 + 8);",
                 "while (a2 != 0) a2 = a2 - sizeof (uint64_t);",
                 "if (a1 == 0) return 0;",
                 "return (*v)(a1, 2);"]
        unit = T.borer_unit(borer, L.ABI_SYSV, lambda n: "unresolved:" + n, set(), (set(), set(), set()),
                            lambda n: None)
        spaced = " ".join(unit.source.split())
        self.assertIn("return zr_icall((zr_u64)(v), 2, (zr_u64[]){0, a1, 2});", spaced)
        self.assertNotIn("returnzr_icall", unit.source)
        self.assertEqual(unit.callees, {})

    def test_borer_helper_definitions_are_compiled_and_callee_bodies_are_not(self):
        lines = ["// signature: uint64_t sub_1000(uint64_t a1)",
                 "static inline uint64_t umax(uint64_t a, uint64_t b) { return a >= b ? a : b; }",
                 "static inline void sub_2000(uint64_t a1) {",
                 "  sub_3000(a1);",
                 "}",
                 "sub_2000(a1);",
                 "return umax(a1, 8);"]
        resolve = lambda n: "fn:0x2000" if n == "sub_2000" else "unresolved:" + n  # noqa: E731
        unit = T.borer_unit(lines, L.ABI_SYSV, resolve, set(), (set(), set(), set()), lambda n: None)
        self.assertIn("static inline uint64_t umax(uint64_t a, uint64_t b)", unit.source)
        self.assertNotIn("sub_3000", unit.source)
        self.assertEqual(sorted(unit.callees.values()), ["sub_2000"])

    def test_return_without_a_value_claims_no_result(self):
        lines = ["uint64_t sub_1000(uint64_t rcx) {",
                 "    if (rcx == 0) return;",
                 "    return rcx + 1;",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_MS, lambda n: "unresolved:" + n, set())
        self.assertIn("if (rcx == 0) return ZR_NO_RESULT;", unit.source)
        self.assertIn("return rcx + 1;", unit.source)
        # A void function's `return;` stays.
        lines[0] = "void sub_1000(uint64_t rcx) {"
        lines[2] = "    return;"
        unit = T.zword_unit(lines, L.ABI_MS, lambda n: "unresolved:" + n, set())
        self.assertNotIn("ZR_NO_RESULT", unit.source)

    def test_recovered_structures_are_defined_and_checked_field_by_field(self):
        lines = ["struct s_1000_1 {",
                 "    uint8_t pad_0[8];",
                 "    uint64_t field_8;",
                 "    uint32_t field_10;",
                 "};",
                 "// assumes: sysv_amd64 at 1 call with inferred arguments",
                 "uint64_t sub_1000(struct s_1000_1 *rdi) {",
                 "    rdi->field_10 = 1;",
                 "    return rdi->field_8;",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_SYSV, lambda n: "unresolved:" + n, set())
        self.assertIn("struct s_1000_1 {\n    uint8_t pad_0[8];\n    uint64_t field_8;", unit.source)
        self.assertIn("_Static_assert(__builtin_offsetof(struct s_1000_1, field_8) == 0x8,", unit.source)
        self.assertIn("_Static_assert(__builtin_offsetof(struct s_1000_1, field_10) == 0x10,", unit.source)
        self.assertEqual(unit.params, [("rdi", "zr_u64")])
        self.assertIn("return rdi->field_8;", unit.source)

    def test_a_frame_object_is_a_local_structure_of_its_size(self):
        # The use-types layer: a frame object whose address the function
        # gives away is one local of a structure padded to the object's
        # bytes. The definition is checked field by field and by size, the
        # local keeps its name, and `&local_28` is the address of those
        # bytes (a stack address, as the original's is).
        lines = ["struct s_1000_1 {",
                 "    uint32_t field_0;",
                 "    uint8_t pad_4[4];",
                 "    uint64_t field_8;",
                 "    uint8_t pad_10[0x18];",
                 "};",
                 "// assumes: sysv_amd64 at 1 call with inferred arguments; a callee given a frame address "
                 "touches only the object there",
                 "uint64_t sub_1000(uint64_t rsi) {",
                 "    struct s_1000_1 local_28;",
                 "    local_28.field_0 = 1;",
                 "    local_28.field_8 = rsi;",
                 "    sub_9000((uint64_t)&local_28) /* arguments inferred */;",
                 "    return (uint64_t)local_28.field_0 + local_28.field_8;",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_SYSV, lambda n: "unresolved:" + n, set())
        self.assertIn("_Static_assert(__builtin_offsetof(struct s_1000_1, field_8) == 0x8,", unit.source)
        self.assertIn('_Static_assert(sizeof(struct s_1000_1) == 0x28, "s_1000_1 size");', unit.source)
        self.assertIn("    struct s_1000_1 local_28;", unit.source)
        self.assertIn("local_28.field_8 = rsi;", unit.source)
        self.assertIn("(uint64_t)&local_28", unit.source)
        self.assertIn("return (uint64_t)local_28.field_0 + local_28.field_8;", unit.source)

    def test_a_packed_frame_object_keeps_its_fields_at_their_offsets(self):
        # An `os_log` argument buffer: 64-bit fields at offsets 4 and 0xe.
        # Each field is declared packed; the assertions state the layout
        # the callee reads as contiguous bytes.
        lines = ["struct s_1000_1 {",
                 "    uint32_t field_0 __attribute__((packed));",
                 "    uint64_t field_4 __attribute__((packed));",
                 "    uint16_t field_c __attribute__((packed));",
                 "    uint64_t field_e __attribute__((packed));",
                 "    uint8_t pad_16[0x12];",
                 "};",
                 "uint64_t sub_1000(uint64_t x1) {",
                 "    struct s_1000_1 local_28;",
                 "    local_28.field_4 = x1;",
                 "    return sub_9000((uint64_t)&local_28) /* arguments inferred */;",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_A64, lambda n: "unresolved:" + n, set())
        for offset in ("0", "4", "c", "e"):
            self.assertIn(f"_Static_assert(__builtin_offsetof(struct s_1000_1, field_{offset}) == 0x{offset},",
                          unit.source)
        self.assertIn('_Static_assert(sizeof(struct s_1000_1) == 0x28, "s_1000_1 size");', unit.source)
        self.assertIn("uint64_t field_4 __attribute__((packed));", unit.source)

    def test_frame_object_definitions_compile_with_their_assertions(self):
        # The assertions hold under the compiler the replay uses: C's own
        # layout for aligned fields, one byte of alignment for packed ones,
        # 128-bit fields included.
        cc = shutil.which("clang") or shutil.which("gcc")
        if not cc:
            self.skipTest("no C compiler")
        body = "\n".join([
            "struct s_1000_1 {", "    uint32_t field_0;", "    uint8_t pad_4[4];", "    uint64_t field_8;",
            "    uint8_t pad_10[0x18];", "};",
            "struct s_1000_2 {", "    uint32_t field_0 __attribute__((packed));",
            "    uint64_t field_4 __attribute__((packed));", "    uint16_t field_c __attribute__((packed));",
            "    uint64_t field_e __attribute__((packed));", "    uint8_t pad_16[0x12];", "};",
            "struct s_1000_3 {", "    uint8_t pad_0[8];", "    uint128_t field_8 __attribute__((packed));",
            "    uint64_t field_18 __attribute__((packed));", "    uint8_t pad_20[4];", "};",
            "struct s_1000_4 {", "    uint128_t field_0;", "    uint8_t pad_10[0x10];", "};"])
        checked = T.zword_struct_asserts(body)
        self.assertEqual(checked.count("_Static_assert(sizeof("), 4)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "unit.c")
            with open(path, "w") as f:
                f.write("#include <stdint.h>\ntypedef unsigned __int128 uint128_t;\n" + checked + "\n")
            done = subprocess.run([cc, "-std=gnu11", "-fsyntax-only", path], capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)

    def test_library_types_are_compiled_from_the_definition_in_the_text(self):
        # The named-objects layer: the text defines each library type it
        # declares a local of, in the function's scope, so the shim's
        # definition of the same type, complete or not, is another.
        types = ["    typedef struct __sigset_t {",
                 "        uint8_t pad_0[0x80];",
                 "    } sigset_t;",
                 "    struct timespec {",
                 "        int64_t tv_sec;",
                 "        int64_t tv_nsec;",
                 "    };",
                 "    struct termios {",
                 "        uint32_t c_iflag;",
                 "        uint8_t pad_4[0xd];",
                 "        uint8_t c_cc[0x20];",
                 "        uint8_t pad_31[0xb];",
                 "    };",
                 "    typedef struct __jmp_buf_tag {",
                 "        uint8_t pad_0[0xc8];",
                 "    } jmp_buf[1];",
                 "    typedef __builtin_va_list va_list;"]
        lines = ["uint64_t sub_1000(struct timespec *rdi) {",
                 *types,
                 "    sigset_t local_a8;",
                 "    struct timespec local_28;",
                 "    struct termios local_68;",
                 "    local_28.tv_sec = rdi->tv_sec;",
                 "    sub_2000(&local_a8, \"sigset_t\");",
                 "    return local_68.c_cc[2];",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_SYSV, lambda n: "unresolved:" + n, set())
        for line in types:
            self.assertIn(line + "\n", unit.source)
        for check in ["sizeof(struct __sigset_t) == 0x80", "sizeof(struct __jmp_buf_tag) == 0xc8",
                      "__builtin_offsetof(struct termios, pad_31) == 0x31", "sizeof(struct termios) == 0x3c"]:
            self.assertIn(f"    _Static_assert({check},", unit.source)
        cc = shutil.which("clang") or shutil.which("gcc")
        if not cc:
            self.skipTest("no C compiler")
        text, found = T.zword_library_types("\n".join(lines[:-4]))
        self.assertEqual(found, 4)
        # A type the header names stands above the function, under a name of
        # the unit's own.
        above = ["struct tm {",
                 "    int32_t tm_sec;",
                 "    uint8_t pad_4[0x34];",
                 "};",
                 "typedef struct _RECT {",
                 "    int32_t left;",
                 "} RECT;",
                 "struct tm *sub_2000(const RECT *rdi) {",
                 "    static struct tm local_48;",
                 "    local_48.tm_sec = rdi->left;",
                 "    return &local_48;",
                 "}"]
        other, found = T.zword_library_types("\n".join(above))
        self.assertEqual(found, 2)
        self.assertIn("\n_Static_assert(sizeof(struct zt_tm) == 0x38,", other)
        self.assertIn("\nstruct zt_tm *sub_2000(const zt_RECT *rdi) {\n    static struct zt_tm local_48;", other)
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "unit.c")
            with open(path, "w") as f:
                f.write("#include <stdint.h>\nstruct timespec { int64_t tv_sec; int64_t tv_nsec; };\n"
                        "typedef struct { int other; } sigset_t;\nstruct tm { int x; };\ntypedef int RECT;\n" +
                        text + "\n    return rdi->tv_sec;\n}\n" + other + "\n")
            done = subprocess.run([cc, "-std=gnu11", "-Werror=incompatible-pointer-types", "-fsyntax-only", path],
                                  capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)

    def test_destructor_callee_is_spelled_as_one_identifier(self):
        # A nested destructor name stays one callee during C lowering.
        lines = ["uint64_t SampleStore::ViewError::~ViewError(uint64_t x0) {",
                 "    return release_fixture(SampleStore::DecodeError::~DecodeError(x0)); /* tail call */",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_A64, lambda n: "unresolved:" + n, set())
        self.assertIn("SampleStore__DecodeError___DecodeError(x0)", unit.source)
        self.assertNotIn("::", unit.source.split("zw_self_function", 1)[1])
        self.assertIn("SampleStore::DecodeError::~DecodeError", unit.callees.values())

    def test_value_operation_under_an_architecture_prefix_stops_instead_of_failing(self):
        # elf-a64-gofmt 0x18890 (runtime memHashAES): positional operands, no register names.
        lines = ["uint64_t sub_18890(uint64_t x0, uint64_t x1) {",
                 "    uint128_t v2 = __aarch64_aesmc(__aarch64_aese(__load_lanes_lane_bits8_128(0x2da2c0), x1));",
                 "    return (uint64_t)v2;",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_A64, lambda n: "unresolved:" + n, set())
        self.assertIn('(zr_stop("intrinsic aarch64_aesmc"), (zw_u128)0)', unit.source)
        self.assertNotIn("zw_effect", unit.source)
        # A machine effect keeps its register-keyed form, and a mix is still an error.
        lines[1] = "    uint64_t v2 = __aarch64_pointer_auth_ia_authenticate(x9=x1).x9;"
        unit = T.zword_unit(lines, L.ABI_A64, lambda n: "unresolved:" + n, set())
        self.assertIn('zw_effect("aarch64_pointer_auth_ia_authenticate"', unit.source)
        lines[1] = "    uint64_t v2 = __aarch64_pointer_auth_ia_authenticate(x9=x1, x0).x9;"
        with self.assertRaises(T.TranslationError):
            T.zword_unit(lines, L.ABI_A64, lambda n: "unresolved:" + n, set())

    def test_arm_effect_operands_by_role_are_fields_of_the_state(self):
        # Semantic bit 84: the operands of an ARM effect in instruction order
        # (`fdiv d0, d2, d1`), each a whole register that may be a vector, and
        # the value and address of an exclusive store. zword.h has the fields.
        lines = ["uint64_t sub_1000(uint128_t v1, uint128_t v2) {",
                 "    return (uint64_t)__aarch64_float_bits64_divide__v0(src1=v2, src2=v1, fpcr=fpcr);",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_A64, lambda n: "unresolved:" + n, set())
        self.assertIn('zw_effect("aarch64_float_bits64_divide", (zw_state){.src1 = (zw_u128)(v2), '
                      '.src2 = (zw_u128)(v1), .fpcr = (zr_u64)(fpcr), '
                      '.set = ZW_HAS(src1) | ZW_HAS(src2) | ZW_HAS(fpcr)})', unit.source)
        lines = ["uint64_t sub_1000(uint64_t x0, uint64_t x1) {",
                 "    return (uint32_t)__aarch64_store_exclusive_bits64__x2(value=x0, address=x1);",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_A64, lambda n: "unresolved:" + n, set())
        self.assertIn('zw_effect("aarch64_store_exclusive_bits64", (zw_state){.value = (zr_u64)(x0), '
                      '.address = (zr_u64)(x1), .set = ZW_HAS(value) | ZW_HAS(address)})', unit.source)
        header = (Path(__file__).resolve().parents[3] / "include" / "zword.h").read_text()
        for field in ("src1", "src2", "src3", "src4", "value", "address"):
            self.assertRegex(header, r"\bZW_%s\b" % field)
        self.assertIn("zw_u128 src1, src2, src3, src4;", header)
        self.assertIn("uint64_t value, address;", header)

    def test_arm_division_helpers_are_the_header_s(self):
        # Semantic bits 79 and 84: a quotient whose divisor may be zero is a call of a
        # function zword.h defines. It is compiled as it stands, never recorded as a callee.
        lines = ["uint64_t sub_1000(uint64_t x0, uint64_t x1) {",
                 "    return zw_arm_udiv64(x0, zw_arm_sdiv32(x1, 0)) + x0 / 0xa;",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_A64, lambda n: "unresolved:" + n, set())
        self.assertIn("    return zw_arm_udiv64(x0, zw_arm_sdiv32(x1, 0)) + x0 / 0xa;", unit.source)
        self.assertEqual(unit.callees, {})
        self.assertNotIn("#define zw_arm", unit.source)
        header = (Path(__file__).resolve().parents[3] / "include" / "zword.h").read_text()
        for name in ("udiv32", "sdiv32", "udiv64", "sdiv64"):
            self.assertRegex(header, rf"static inline uint{name[-2:]}_t zw_arm_{name}\(")

    def test_lane_store_stops_under_either_operand_spelling(self):
        # macho-arm64-BootabilityBrain 0x11a380 (ST4 after LD4): the effect has no
        # architecture prefix. By role its operands are no registers; the unit must
        # still compile, and the replay stops at the store when it reaches it.
        name = "__store_memory_lanes_lane_bits32_register_bits128"
        for operands in ("src1=v1, src2=v2, src3=v3, src4=v4, address=x1",
                         "v22=v1, v23=v2, v24=v3, v25=v4, x1=x1"):
            lines = ["void sub_1000(uint64_t x0, uint64_t x1) {",
                     "    uint128_t v1 = 0, v2 = 0, v3 = 0, v4 = 0;",
                     f"    {name}({operands});",
                     "}"]
            unit = T.zword_unit(lines, L.ABI_A64, lambda n: "unresolved:" + n, set())
            self.assertIn(f'#define {name}(...) (zr_stop("intrinsic {name[2:]}"), (zw_u128)0)',
                          unit.source)
            self.assertIn(f"    {name}({operands});", unit.source)
            self.assertNotIn(name, unit.callees.values())

    def test_valid_c_effect_spelling_is_the_member_and_result_spelling(self):
        # The valid-C layer names an effect's results after its name instead
        # of `.reg` and `&reg=var`; both translate to the same state reads.
        lines = ["uint64_t sub_1000(uint64_t rdi, uint64_t rsi) {",
                 "    uint64_t v1 = __x86_divide_bits64__rax(rax=rdi, rdx=0, rsi=rsi);",
                 "    return v1;",
                 "}"]
        single = T.zword_unit(lines, L.ABI_SYSV, lambda n: "unresolved:" + n, set()).source
        lines[1] = "    uint64_t v1 = __x86_divide_bits64(rax=rdi, rdx=0, rsi=rsi).rax;"
        member = T.zword_unit(lines, L.ABI_SYSV, lambda n: "unresolved:" + n, set()).source
        self.assertIn('(zw_effect("x86_divide_bits64"', single)
        self.assertIn(").rax", single)
        self.assertEqual(single.replace("(zw_effect", "zw_effect").replace(")).rax", ").rax"),
                         member.replace("(zw_effect", "zw_effect").replace(")).rax", ").rax"))
        lines = ["uint64_t sub_1000(uint64_t rdi, uint64_t rsi) {",
                 "    uint64_t v1, v2;",
                 "    __x86_divide_bits64__rax__rdx(rax=rdi, rdx=0, rsi=rsi, &v1, &v2);",
                 "    return v1 + v2;",
                 "}"]
        pointers = T.zword_unit(lines, L.ABI_SYSV, lambda n: "unresolved:" + n, set()).source
        lines[2] = "    __x86_divide_bits64(rax=rdi, rdx=0, rsi=rsi, &rax=v1, &rdx=v2);"
        assigned = T.zword_unit(lines, L.ABI_SYSV, lambda n: "unresolved:" + n, set()).source
        self.assertIn("v1 = zw_o_.rax; v2 = zw_o_.rdx;", pointers)
        self.assertEqual(pointers, assigned)

    def test_unrecorded_aarch64_state_is_an_unknown_input(self):
        # macho-arm64-gofmt 0x1000025f0 (internal/runtime/sys.DITEnabled): `mrs x0, DIT`.
        lines = ["uint64_t sub_1000025f0() {",
                 "    *(uint8_t*)(sp + 8) = (uint8_t)(((dit & 0x1000000) >> 0x18) & 1);",
                 "    return dit & 0x1000000;",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_A64, lambda n: "unresolved:" + n, set())
        self.assertIn('#define dit (zw_unknown("dit"))', unit.source)
        unit = T.zword_unit([l.replace("dit", "x1") for l in lines], L.ABI_A64, lambda n: "unresolved:" + n, set())
        self.assertNotIn("zw_unknown", unit.source)

    def test_tail_call_through_a_pointer_keeps_return(self):
        lines = ["uint64_t sub_1000() {",
                 "    return (**(uint64_t*)0x1801e8208)(/* forwarded */); /* tail call */",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_MS, lambda n: "unresolved:" + n, set())
        self.assertIn("return zr_icall((zr_u64)(*(uint64_t*)0x1801e8208), 0, (zr_u64[]){0})", unit.source)
        self.assertEqual(unit.callees, {})

    def test_tail_call_through_a_pointer_with_unknown_arguments_passes_none(self):
        # The resolver-thunk tail call `return ((*v1)(?));`: like `f(?)`, the
        # text knows no argument, so none is passed (before, `?` reached the
        # compiler: `expected expression`).
        lines = ["uint64_t sub_1000() {",
                 "    uint64_t v1 = sub_2000();",
                 "    return ((*v1)(?)); /* tail call */",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_MS, lambda n: "fn:0x2000", set())
        self.assertIn("return (zr_icall((zr_u64)(v1), 0, (zr_u64[]){0}));", unit.source)
        self.assertNotIn("(?)", unit.source)

    def test_an_import_pointer_name_is_the_pointer_its_slot_holds(self):
        # The use-types layer prints a load of a Mach-O `__got` entry bound to
        # an import as the import's address, with the entry's address after
        # it. The replay reads the entry, as the load did.
        lines = ["uint64_t sub_19174(uint64_t x0) {",
                 "    uint64_t v2 = *(uint64_t*)&NSPOSIXErrorDomain /* 0x3e3d98, import pointer */;",
                 "    if (x0 == (uint64_t)&_os_log_default /* 0x3e3de8, import pointer */) return v2;",
                 "    return sub_2000(&kCFAllocatorDefault /* 0x3e3e38, import pointer */);",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_A64, lambda n: "unresolved:" + n, set())
        self.assertIn("uint64_t v2 = *(uint64_t*)(*(zr_u64*)0x3e3d98ULL);", unit.source)
        self.assertIn("x0 == ((uint64_t)*(zr_u64*)0x3e3de8ULL)", unit.source)
        self.assertIn("(*(zr_u64*)0x3e3e38ULL)", unit.source)
        for name in ("NSPOSIXErrorDomain", "_os_log_default", "kCFAllocatorDefault"):
            self.assertNotIn(name, unit.source)
        self.assertIn("constants printed as strings or data names replayed as their addresses", unit.notes)

    def test_a_function_stored_to_a_code_pointer_global_is_a_code_pointer(self):
        # The use-types layer: `extern code_ptr_t g;` and `g = sub_X;`. The
        # global is the code pointer at its address and the designator the
        # function's address as one; a function used as any other value is
        # still its address as an integer.
        lines = ["uint64_t sub_1000() {",
                 "    extern code_ptr_t g_1400353a0, g_140035398;",
                 "    extern uint64_t g_140035370;",
                 "    g_1400353a0 = sub_140005460;",
                 "    g_140035398 = 0;",
                 "    g_140035370 = (uint64_t)sub_140007d20;",
                 "    return (uint64_t)sub_140007d20;",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_MS, lambda n: "unresolved:" + n, set())
        self.assertIn("#define g_1400353a0 (*(code_ptr_t*)0x1400353a0ULL)", unit.source)
        self.assertIn("#define g_140035398 (*(code_ptr_t*)0x140035398ULL)", unit.source)
        self.assertIn("g_1400353a0 = ((code_ptr_t)0x140005460ULL);", unit.source)
        self.assertIn("g_140035370 = (uint64_t)((zr_u64)0x140007d20ULL);", unit.source)
        self.assertIn("return (uint64_t)((zr_u64)0x140007d20ULL);", unit.source)
        self.assertNotIn("sub_140005460", unit.source)
        self.assertEqual(unit.callees, {})

    def test_recursive_call_with_fewer_arguments_compiles_as_a_call_to_itself(self):
        lines = ["uint64_t sub_1000(uint64_t rdi, uint64_t rsi) {",
                 "    if (rdi == 0) return rsi;",
                 "    return sub_1000(rdi - 1);",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_SYSV, lambda n: "fn:0x1000", set())
        self.assertIn("#define ZR_SELF ((uint64_t (*)())sub_1000)", unit.source)
        self.assertIn("return ZR_SELF(rdi - 1);", unit.source)
        self.assertIn("uint64_t sub_1000(uint64_t rdi, uint64_t rsi) {", unit.source)
        self.assertEqual(unit.callees, {})

    def test_arguments_zword_marks_unknown_are_not_passed(self):
        # `f(?)`: no argument is known; `f(x, ... /* argument count unknown */)`:
        # none after x. The text passes none there. Before, neither compiled
        # (`expected expression`), so 17 to 21 of 100 sampled functions of
        # shell32 and BootabilityBrain were not replayed at all.
        marked = ["uint64_t sub_1000(uint64_t rcx) {",
                  "    uint64_t v1 = sub_2000(?);",
                  "    return sub_2000(v1 /* inferred receiver */ /* NSNumber */, ... /* argument count unknown */)"
                  " /* arguments inferred */;",
                  "}"]
        plain = ["uint64_t sub_1000(uint64_t rcx) {",
                 "    uint64_t v1 = sub_2000();",
                 "    return sub_2000(v1);",
                 "}"]
        unit = T.zword_unit(marked, L.ABI_MS, lambda n: "fn:0x2000", set())
        bare = T.zword_unit(plain, L.ABI_MS, lambda n: "fn:0x2000", set())
        flat = lambda source: "".join(source.split())  # noqa: E731  (a removed comment leaves a space)
        self.assertEqual(flat(unit.source), flat(bare.source))
        self.assertIn("arguments the text marks unknown (? or ...) are not passed", unit.notes)
        # A conditional expression keeps its `?`.
        cond = ["uint64_t sub_1000(uint64_t rcx) {", "    return sub_2000(rcx != 0 ? 1 : 2);", "}"]
        self.assertIn("sub_2000(rcx != 0 ? 1 : 2)", T.zword_unit(cond, L.ABI_MS, lambda n: "fn:0x2000", set()).source)

    def test_uncertain_zword_arguments_are_passed_like_unmarked_ones(self):
        # Borer marks no argument uncertain, so dropping zword's marked ones
        # would leave a wrong extra argument unscored for zword alone. A
        # marked argument is translated exactly as the same argument unmarked.
        marked = ["uint64_t sub_1000(uint64_t rcx) {",
                  "    return sub_2000(rcx, 1, /*?*/ rsp - 0x18, /*?*/ rcx);",
                  "}"]
        plain = list(marked)
        plain[1] = "    return sub_2000(rcx, 1, rsp - 0x18, rcx);"
        unit = T.zword_unit(marked, L.ABI_MS, lambda n: "fn:0x2000", set())
        bare = T.zword_unit(plain, L.ABI_MS, lambda n: "fn:0x2000", set())
        self.assertIn("sub_2000(rcx, 1, rsp - 0x18, rcx)", unit.source)
        self.assertEqual(unit.source, bare.source)
        # A parameter with the same mark in the header is one like the others.
        marked[0] = "uint64_t sub_1000(uint64_t rcx, /*?*/ uint64_t rdx, /*?*/ uint64_t r8) {"
        plain[0] = "uint64_t sub_1000(uint64_t rcx, uint64_t rdx, uint64_t r8) {"
        unit = T.zword_unit(marked, L.ABI_MS, lambda n: "fn:0x2000", set())
        bare = T.zword_unit(plain, L.ABI_MS, lambda n: "fn:0x2000", set())
        self.assertIn("uint64_t r8", unit.source)
        self.assertEqual(unit.source, bare.source)
        # An uncertain argument followed by a certain one stays in place.
        marked[1] = "    return sub_2000(rcx, /*?*/ rsp - 0x18, 7);"
        unit = T.zword_unit(marked, L.ABI_MS, lambda n: "fn:0x2000", set())
        self.assertIn("sub_2000(rcx, rsp - 0x18, 7)", unit.source)

    def test_system_v_xmm_arguments_are_not_passed_to_the_recorder(self):
        # zword shows a System V call's XMM arguments after its integer ones
        # (`/*double*/ v`, `/*xmm0*/ v`, uncertain or not). The recorder sees
        # the integer argument registers only, so they are not passed: the
        # call compares its integer arguments, as it did before they were
        # shown. A return's `/*double*/` and a Microsoft x64 XMM argument,
        # which takes its position's place, are left as they were.
        text = ["uint64_t sub_1000(uint64_t rdi, uint128_t xmm0) {",
                "    sub_2000(rdi, /*double*/ *(uint64_t*)0x2c8, /*?*/ /*xmm0*/ xmm0);",
                "    return /*double*/ (uint64_t)rdi;",
                "}"]
        unit = T.zword_unit(text, L.ABI_SYSV, lambda n: "fn:0x2000", set())
        self.assertIn("sub_2000(rdi)", unit.source)
        self.assertNotIn(T.VECTOR, unit.source)
        self.assertNotIn("0x2c8", unit.source)
        self.assertTrue(any("XMM arguments" in note for note in unit.notes))
        ms = ["uint64_t sub_1000(uint64_t rcx) {",
              "    sub_2000(rcx, /*xmm1*/ rcx);",
              "}"]
        unit = T.zword_unit(ms, L.ABI_MS, lambda n: "fn:0x2000", set())
        self.assertIn("sub_2000(rcx, rcx)", unit.source)

    def test_a_further_call_result_is_what_the_recorder_left_for_either_tool(self):
        # A recorded callee sets only the first result register; every other
        # register keeps what the caller put there. zword's `&x1=v4` (Go's
        # second result, AArch64) is then the argument the text passed in
        # x1, as Borer's `f__rdx(args)` is the argument it passed in rdx;
        # a register the text passed nothing in stops the run for both.
        zword = ["uint64_t sub_1000(uint64_t x0, uint64_t x1) {",
                 "    uint64_t v4, v5;",
                 "    uint64_t v3 = sub_2000(x0 + 1, x1, &x1=v4, &x3=v5);",
                 "    return v3 + v4 + v5;",
                 "}"]
        unit = T.zword_unit(zword, L.ABI_A64, lambda n: "fn:0x2000", set())
        spaced = " ".join(unit.source.split())
        tag = spaced.split("zr_u64 zw_a", 1)[1].split("_", 1)[0]
        self.assertIn(f"zr_u64 zw_a{tag}_0 = (zr_u64)(x0 + 1); zr_u64 zw_a{tag}_1 = (zr_u64)(x1);", spaced)
        self.assertIn(f"zr_u64 zw_r{tag}_ = sub_2000(zw_a{tag}_0, zw_a{tag}_1);", spaced)
        self.assertIn(f"v4 = zw_a{tag}_1;", spaced)
        self.assertIn("v5 = (zr_stop(\"result in x3 of a call without that argument\"), (zr_u64)0);", spaced)
        self.assertEqual(sorted(unit.callees.values()), ["sub_2000"])
        # Through a pointer the same rule holds.
        zword[2] = "    uint64_t v3 = (*x0)(x1, 7, &x1=v4, &x3=v5);"
        unit = T.zword_unit(zword, L.ABI_A64, lambda n: "fn:0x2000", set())
        spaced = " ".join(unit.source.split())
        self.assertRegex(spaced, r"zw_r(\d+)_ = zr_icall\(\(zr_u64\)\(x0\), 2, \(zr_u64\[\]\)\{0, zw_a\1_0, zw_a\1_1\}\);"
                                 r" v4 = zw_a\1_1;")
        # Borer's rule, for comparison: the argument in rdx's position of
        # the image convention (Microsoft x64 RCX, RDX: 2nd; System V RDI,
        # RSI, RDX: 3rd; the shim's array has a leading 0).
        borer = (HERE / "shims" / "borer.h").read_text()
        self.assertIn("zr_u64 index = zr_abi == ZR_ABI_MS ? 2 : 3;", borer)
        # zword prints `&reg=` only under Go's register convention, so on
        # x86-64 a register's position is Go amd64's (RAX, RBX, RCX, RDI,
        # RSI, R8-R11), whatever the image convention: `&rdi=` is the 4th
        # argument, not System V's first, and RDX, Go's closure context,
        # is no result position.
        for abi in (L.ABI_MS, L.ABI_SYSV):
            self.assertEqual(T.result_register_index("rbx", abi), 1)
            self.assertEqual(T.result_register_index("rdi", abi), 3)
            self.assertEqual(T.result_register_index("r11", abi), 8)
            self.assertIsNone(T.result_register_index("rdx", abi))
        self.assertEqual(T.result_register_index("x15", L.ABI_A64), 15)
        self.assertIsNone(T.result_register_index("x16", L.ABI_A64))

    def test_a_wrong_extra_argument_is_a_mismatch_for_either_tool(self):
        # The original passes one argument; a text that passes a wrong
        # second one disagrees, whichever tool printed it (and, by the test
        # above, whether or not zword marked it uncertain).
        native = run([("0x2000", 1, [("0x5", 5), ("0x9", 9)])])
        text = run([("0x2000", 2, [("0x5", 5), ("0x7", 7)])])
        kind, _ = R.compare(native, text, FakeNames(), [], 0)
        self.assertEqual(kind, "mismatch_args")


TOOLS = all(shutil.which(t) for t in ("clang", "ld.lld", "gcc")) and sys.platform.startswith("linux") \
    and os.uname().machine == "x86_64"


@unittest.skipUnless(TOOLS, "needs clang, ld.lld and gcc on Linux x86-64")
class HarnessEndToEnd(unittest.TestCase):
    """Builds a small SysV ELF at a fixed address, runs one of its functions
    in the native harness and checks what the harness reports."""

    SOURCE = r"""
double half(double x) { return x + 0.5; }
long add(long a, long b) { return a + b; }
__attribute__((noinline)) void sink(const void *a, const void *b, const void *c) { __asm__ volatile("" :: "r"(a), "r"(b), "r"(c) : "memory"); }
static const char format[] = "O%s\n";
static const unsigned short crlf[] = {'\r', '\n', 'x', 0};
static const char plain[] = "ab";
long pass_strings(void) { sink(format, crlf, plain); return 0; }
void _start(void) {}
"""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="native-replay-test-"))
        src = cls.tmp / "t.c"
        src.write_text(cls.SOURCE)
        cls.elf = cls.tmp / "t.elf"
        subprocess.run(["clang", "--target=x86_64-linux-gnu", "-O1", "-fno-pic", "-nostdlib", "-static",
                        "-fuse-ld=lld", "-Wl,--image-base=0x400000", str(src), "-o", str(cls.elf)], check=True)
        cls.img = I.Image(str(cls.elf))
        cls.image_file = cls.tmp / "image.bin"
        cls.img.write_image(cls.image_file)
        cls.tc = R.Toolchain(cls.tmp, os.environ.get("BENCH_CPU", "0"))
        cls.tc.harness("x86_64")
        cls.addr = {n: a for a, n in cls.img.symbols.items()}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def native(self, name, args):
        vector = {"args": args + [0] * (8 - len(args)), "buffers": bytes(L.BUF_COUNT * L.BUF_SIZE),
                  "call_return": 0, "kind": 3}
        run_file = self.tmp / f"{name}.run"
        # A call to `sink` traps and is recorded with its arguments.
        R.write_run(run_file, L.ABI_SYSV, self.addr[name], False, vector, [self.addr["sink"]], [], [])
        return self.tc.execute("x86_64", self.tc.native["x86_64"], self.image_file, run_file)

    def test_integer_result_in_rax(self):
        out = self.native("add", [40, 2])
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["ret"][0], 42)

    def test_floating_point_result_and_zeroed_parameter(self):
        # xmm0 is zeroed at entry, so half() sees x = 0.0 and returns 0.5,
        # reported as the bits of xmm0: 0x3fe0000000000000.
        out = self.native("half", [])
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["ret"][1], struct.unpack("<Q", struct.pack("<d", 0.5))[0])

    def test_strings_with_line_breaks_are_compared_as_strings(self):
        # A call argument pointing at a zero-terminated string is compared by
        # its characters, in either tool's run alike; a tab, line feed or
        # carriage return is a string character. Expected forms, worked by
        # hand: "O%s\n" is 4f 25 73 0a; L"\r\nx" has the low bytes 0d 0a 78.
        out = self.native("pass_strings", [])
        self.assertEqual(out["status"], "ok")
        calls = [args for target, _, args in out["events"] if int(target, 16) == self.addr["sink"]]
        self.assertEqual(len(calls), 1)
        self.assertEqual([c for c, _ in calls[0][:3]], ["s:4f25730a", "w:0d0a78", "s:6162"])

    def test_eh_frame_gives_extents_of_a_stripped_binary(self):
        # The same program without its symbol table: .eh_frame alone must
        # give each function the extent its symbol size gave (from the
        # unstripped build, an independent source).
        stripped = self.tmp / "t.stripped"
        subprocess.run(["clang", "--target=x86_64-linux-gnu", "-O1", "-fno-pic", "-nostdlib", "-static",
                        "-fuse-ld=lld", "-Wl,--image-base=0x400000", "-Wl,--strip-all",
                        str(self.tmp / "t.c"), "-o", str(stripped)], check=True)
        img = I.Image(str(stripped))
        self.assertFalse(img.symbols)
        for name in ("half", "add"):
            start = self.addr[name]
            self.assertEqual(img.extents.get(start), self.img.extents[start], name)


@unittest.skipUnless(TOOLS, "needs clang on Linux x86-64")
class ZwordHeaderEffects(unittest.TestCase):
    """include/zword.h's effect helpers run as a small hosted program; the
    expected values are worked by hand from the Arm ARM (RBIT). The x86 bit
    counts must stop: a 32-bit BSR of 0xffffffff00000001 is 0 and a 64-bit
    one 63, and `popcnt eax, [rcx]` prints only rcx, so the text does not
    determine them (Intel SDM BSF/BSR/POPCNT/TZCNT/LZCNT)."""

    PROGRAM = r"""
#include "zr_runtime.h"
#include "zword.h"
int printf(const char *, ...);
int strcmp(const char *, const char *);
void exit(int);
struct zr_regs zr_entry;
void zr_stop(const char *reason) { printf("stop %s\n", reason); exit(3); }
#define X86(name, v) zw_effect(name, (zw_state){.rcx = (zr_u64)(v), .set = ZW_HAS(rcx)})
#define A64(name, v) zw_effect(name, (zw_state){.x9 = (zr_u64)(v), .set = ZW_HAS(x9)})
int main(int argc, char **argv) {
    if (argc > 1) {
        printf("%llx\n", X86(argv[1], 0xffffffff00000001ULL).rax);
        return 0;
    }
    printf("%llx %llx %llx %llx\n",
           A64("aarch64_reverse_bits_bits64", 1).x1, A64("aarch64_reverse_bits_bits32", 1).x0,
           A64("aarch64_reverse_bits_bits64", 0xf).x3,
           A64("aarch64_reverse_bits_bits32", 0xffffffff00000001ULL).x2);
    return 0;
}
"""

    def test_reverse_bits_and_bit_counts_that_stop(self):
        tmp = Path(tempfile.mkdtemp(prefix="zword-header-test-"))
        try:
            (tmp / "t.c").write_text(self.PROGRAM)
            repo = HERE.parents[2]
            subprocess.run(["clang", "-O0", "-w", "-std=gnu11", "-I", str(repo / "include"), "-I", str(HERE / "harness"),
                            str(tmp / "t.c"), "-o", str(tmp / "t")], check=True)
            out = subprocess.run([str(tmp / "t")], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            # rbit64(1) = bit 63, rbit32(1) = bit 31, rbit64(0xf) = top
            # nibble; a 32-bit RBIT reads only the low half of its source
            # and clears the upper half of the destination.
            self.assertEqual(out.stdout.split(), ["8000000000000000", "80000000", "f000000000000000", "80000000"])
            for name in ("x86_bit_count_trailing_zeros", "x86_bit_count_forward_scan", "x86_bit_count_reverse_scan",
                         "x86_bit_count_population", "x86_bit_count_leading_zeros"):
                out = subprocess.run([str(tmp / "t"), name], capture_output=True, text=True)
                self.assertEqual(out.returncode, 3, name + out.stdout)
                self.assertIn("stop x86 bit count", out.stdout, name)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


@unittest.skipUnless(TOOLS, "needs clang on Linux x86-64")
class ZwordHeaderDivision(unittest.TestCase):
    """The ARM quotients of include/zword.h, compiled with the undefined-behaviour
    checks: the expected values are worked by hand from the Arm ARM (UDIV, SDIV;
    a zero divisor gives 0, SDIV truncates toward zero and keeps the low bits)."""

    PROGRAM = r"""
#include "zr_runtime.h"
#include "zword.h"
int printf(const char *, ...);
void exit(int);
struct zr_regs zr_entry;
void zr_stop(const char *reason) { printf("stop %s\n", reason); exit(3); }
#define P(v) printf("%llx\n", (unsigned long long)(v))
int main(void) {
    volatile uint32_t min = 0x80000000u, ones = 0xffffffffu, zero = 0;
    volatile uint64_t wide = 0x8000000000000000ull, all = 0xffffffffffffffffull, none = 0;
    P(zw_arm_udiv32(100, 7)); P(zw_arm_udiv32(min, ones)); P(zw_arm_udiv32(5, zero));
    P(zw_arm_udiv32(all, 0x100000002ull));
    P(zw_arm_sdiv32(-100, 7)); P(zw_arm_sdiv32(100, -7)); P(zw_arm_sdiv32(-100, -7));
    P(zw_arm_sdiv32(min, ones)); P(zw_arm_sdiv32(7, ones)); P(zw_arm_sdiv32(min, zero));
    P(zw_arm_sdiv32(min, 1)); P((uint64_t)zw_arm_sdiv32(-1, 1));
    P(zw_arm_udiv64(wide, all)); P(zw_arm_udiv64(all, 16)); P(zw_arm_udiv64(all, none));
    P(zw_arm_sdiv64(-100, 7)); P(zw_arm_sdiv64(wide, all)); P(zw_arm_sdiv64(7, all));
    P(zw_arm_sdiv64(wide, none)); P(zw_arm_sdiv64(wide, 2));
    return 0;
}
"""
    EXPECTED = ["e", "0", "0",
                # Only the low 32 bits of each operand are read: 0xffffffff / 2.
                "7fffffff",
                "fffffff2", "fffffff2", "e",
                "80000000", "fffffff9", "0",
                "80000000", "ffffffff",
                "0", "fffffffffffffff", "0",
                "fffffffffffffff2", "8000000000000000", "fffffffffffffff9",
                "0", "c000000000000000"]

    def test_quotients_of_the_boundary_operands(self):
        tmp = Path(tempfile.mkdtemp(prefix="zword-header-test-"))
        try:
            (tmp / "t.c").write_text(self.PROGRAM)
            repo = HERE.parents[2]
            for flags in (["-O0", "-fsanitize=undefined", "-fno-sanitize-recover=all"], ["-O2"]):
                subprocess.run(["clang", *flags, "-w", "-std=gnu11", "-I", str(repo / "include"), "-I",
                                str(HERE / "harness"), str(tmp / "t.c"), "-o", str(tmp / "t")], check=True)
                out = subprocess.run([str(tmp / "t")], capture_output=True, text=True)
                self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
                self.assertEqual(out.stdout.split(), self.EXPECTED, flags)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


@unittest.skipUnless(TOOLS, "needs clang on Linux x86-64")
class ZwordHeaderFloat(unittest.TestCase):
    """The x86 SSE scalar floating-point effects as zword prints them:
    `__x86_float_bits<N>[_integer_bits<M>]_<op>(xmmK=<prior>, mxcsr=<control>,
    src=<source>)`. Expected values are worked by hand from IEEE 754 binary64
    and the Intel SDM (ADDSD, DIVSD, UCOMISD, CVTSI2SD, CVTSD2SI, CVTTSD2SI;
    MXCSR: PE is bit 5, RC bits 13-14)."""

    PROGRAM = r"""
#include "zr_runtime.h"
#include "zword.h"
int printf(const char *, ...);
void exit(int);
struct zr_regs zr_entry;
void zr_stop(const char *reason) { printf("stop %s\n", reason); exit(3); }
#define UPPER ((zw_u128)0x1111222233334444ULL << 64)
#define F(name, prior, source, control) zw_effect(name, (zw_state){.xmm3 = (prior), .src = (zr_u64)(source), \
    .mxcsr = (control), .set = ZW_HAS(xmm3) | ZW_HAS(src) | ZW_HAS(mxcsr)})
#define I(name, source, control) zw_effect(name, (zw_state){.src = (zr_u64)(source), .mxcsr = (control), \
    .set = ZW_HAS(src) | ZW_HAS(mxcsr)})
static void x(zw_state o) {
    printf("%llx:%llx/%llx ", (unsigned long long)(o.xmm0 >> 64), (unsigned long long)o.xmm0,
           (unsigned long long)o.mxcsr_status);
}
int main(int argc, char **argv) {
    if (argc > 1) {
        x(F("x86_float_bits64_add", UPPER | 0x3ff8000000000000ULL, 0x4002000000000000ULL, 0x1f00));
        return 0;
    }
    x(F("x86_float_bits64_add", UPPER | 0x3ff8000000000000ULL, 0x4002000000000000ULL, 0x1f80));
    x(F("x86_float_bits64_divide", UPPER | 0x3ff0000000000000ULL, 0x4008000000000000ULL, 0x1f80));
    x(F("x86_float_bits64_integer_bits32_from_signed", UPPER, 0xffffffffULL, 0x1f80));
    printf("%llx %llx %llx ",
           (unsigned long long)F("x86_float_bits64_compare_unordered", 0x3ff0000000000000ULL, 0x4000000000000000ULL, 0x1f80).flags,
           (unsigned long long)F("x86_float_bits64_compare_unordered", 0x4000000000000000ULL, 0x4000000000000000ULL, 0x1f80).flags,
           (unsigned long long)F("x86_float_bits64_compare_unordered", 0x7ff8000000000000ULL, 0x4000000000000000ULL, 0x1f80).flags);
    printf("%llx %llx %llx %llx %llx\n",
           (unsigned long long)I("x86_float_bits64_integer_bits64_to_signed_truncate", 0xc006000000000000ULL, 0x1f80).r9,
           (unsigned long long)I("x86_float_bits64_integer_bits32_to_signed_truncate", 0xc006000000000000ULL, 0x1f80).rax,
           (unsigned long long)I("x86_float_bits64_integer_bits64_to_signed", 0x4004000000000000ULL, 0x1f80).rax,
           (unsigned long long)I("x86_float_bits64_integer_bits64_to_signed", 0x4004000000000000ULL, 0x5f80).rax,
           (unsigned long long)I("x86_float_bits64_integer_bits64_to_signed", 0x4004000000000000ULL, 0x3f80).rax);
    return 0;
}
"""

    def test_scalar_float_effects(self):
        tmp = Path(tempfile.mkdtemp(prefix="zword-header-test-"))
        try:
            (tmp / "t.c").write_text(self.PROGRAM)
            repo = HERE.parents[2]
            subprocess.run(["clang", "-O0", "-w", "-std=gnu11", "-I", str(repo / "include"), "-I", str(HERE / "harness"),
                            str(tmp / "t.c"), "-o", str(tmp / "t")], check=True)
            out = subprocess.run([str(tmp / "t")], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            self.assertEqual(out.stdout.split(), [
                # 1.5 + 2.25 = 3.75, exact; the upper lane is kept.
                "1111222233334444:400e000000000000/0",
                # 1 / 3 is inexact (PE).
                "1111222233334444:3fd5555555555555/20",
                # (int32)-1 -> -1.0.
                "1111222233334444:bff0000000000000/0",
                # 1 < 2: CF; 2 == 2: ZF; NaN: ZF, PF and CF.
                "1", "40", "45",
                # trunc(-2.75) = -2 at 64 and 32 bits (the upper half cleared);
                # 2.5 rounds to even (2), up (3) and down (2).
                "fffffffffffffffe", "fffffffe", "2", "3", "2"])
            out = subprocess.run([str(tmp / "t"), "unmasked"], capture_output=True, text=True)
            self.assertEqual(out.returncode, 3, out.stdout)
            self.assertIn("stop x86 float with unmasked MXCSR exceptions", out.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_scalar_sse_lane_wrappers(self):
        """Bit 118 keeps the low IEEE 754 bits under the supplied MXCSR."""
        program = r"""
#include "zr_runtime.h"
#include "zword.h"
int printf(const char *, ...);
void exit(int);
struct zr_regs zr_entry;
void zr_stop(const char *reason) { printf("stop %s\n", reason); exit(3); }
#define CHECK(test) do { if (!(test)) { printf("failed at %d\n", __LINE__); return 1; } } while (0)
#define QNAN64 0x7ff800000000deadULL
#define QNAN32 0x7fc0deadU
int main(int argc, char **argv) {
    if (argc > 1) {
        (void)zw_divss(0x1d80, 1.0f, 0.0f);
        return 1;
    }
    CHECK(zw_bits32(zw_as_float(QNAN32)) == QNAN32);
    CHECK(zw_bits64(zw_as_double(QNAN64)) == QNAN64);
    CHECK(zw_bits32(zw_addss(0x1f80, 1.0f, 2.0f)) == 0x40400000);
    CHECK(zw_bits64(zw_addsd(0x1f80, 1.0, 2.0)) == 0x4008000000000000ULL);
    CHECK(zw_bits32(zw_subss(0x1f80, 1.0f, 2.0f)) == 0xbf800000);
    CHECK(zw_bits64(zw_subsd(0x1f80, 1.0, 2.0)) == 0xbff0000000000000ULL);
    CHECK(zw_bits32(zw_mulss(0x1f80, -0.0f, 2.0f)) == 0x80000000);
    CHECK(zw_bits64(zw_mulsd(0x1f80, -0.0, 2.0)) == 0x8000000000000000ULL);
    /* One third rounds up in binary32 and down in binary64 at nearest.
     * Change MXCSR.RC to round down and up respectively. */
    CHECK(zw_bits32(zw_divss(0x1f80, 1.0f, 3.0f)) == 0x3eaaaaab);
    CHECK(zw_bits32(zw_divss(0x3f80, 1.0f, 3.0f)) == 0x3eaaaaaa);
    CHECK(zw_bits64(zw_divsd(0x1f80, 1.0, 3.0)) == 0x3fd5555555555555ULL);
    CHECK(zw_bits64(zw_divsd(0x5f80, 1.0, 3.0)) == 0x3fd5555555555556ULL);
    CHECK(zw_bits32(zw_addss(0x1f80, zw_as_float(QNAN32), 0.0f)) == QNAN32);
    CHECK(zw_bits64(zw_mulsd(0x1f80, zw_as_double(QNAN64), 0.0)) == QNAN64);
    /* DAZ treats a subnormal input as zero. FTZ flushes a tiny result. */
    CHECK(zw_bits32(zw_addss(0x1fc0, zw_as_float(1), 0.0f)) == 0);
    CHECK(zw_bits64(zw_divsd(0x9f80, zw_as_double(1ULL << 52), 2.0)) == 0);
    return 0;
}
"""
        with tempfile.TemporaryDirectory(prefix="zword-scalar-sse-") as tmp:
            src, exe = Path(tmp) / "t.c", Path(tmp) / "t"
            src.write_text(program)
            for opt in ("-O0", "-O2"):
                with self.subTest(optimization=opt):
                    subprocess.run(["clang", opt, "-std=gnu11", "-I", str(HERE.parents[2] / "include"),
                                    "-I", str(HERE / "harness"), str(src), "-o", str(exe)], check=True)
                    out = subprocess.run([str(exe)], capture_output=True, text=True)
                    self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
                    out = subprocess.run([str(exe), "unmasked"], capture_output=True, text=True)
                    self.assertEqual(out.returncode, 3, out.stdout + out.stderr)
                    self.assertIn("stop x86 float with unmasked MXCSR exceptions", out.stdout)


@unittest.skipUnless(TOOLS, "needs clang on Linux x86-64")
class ZwordHeaderBitCounts(unittest.TestCase):
    """The x86 bit scans and counts as zword prints them now:
    `__x86_bit_count_<op>_bits<N>(src=<value read>[, <root>=<prior>])`.
    Every expected value is worked by hand from the Intel SDM (BSF, BSR,
    POPCNT, LZCNT, TZCNT: Operation and Flags Affected), with EFLAGS CF at
    bit 0 and ZF at bit 6 and undefined flags 0."""

    PROGRAM = r"""
#include "zr_runtime.h"
#include "zword.h"
int printf(const char *, ...);
void exit(int);
struct zr_regs zr_entry;
void zr_stop(const char *reason) { printf("stop %s\n", reason); exit(3); }
#define SRC(name, v) zw_effect(name, (zw_state){.src = (zr_u64)(v), .set = ZW_HAS(src)})
#define SRC16(name, v, prior) zw_effect(name, (zw_state){.src = (zr_u64)(v), .r8 = (zr_u64)(prior), \
                                                         .set = ZW_HAS(src) | ZW_HAS(r8)})
static void show(zw_state o) { printf("%llx/%llx ", (unsigned long long)o.rax, (unsigned long long)o.flags); }
int main(int argc, char **argv) {
    if (argc > 1) {
        show(argc > 2 ? zw_effect(argv[1], (zw_state){.rcx = 1, .set = ZW_HAS(rcx)}) : SRC(argv[1], 0));
        return 0;
    }
    /* A memory source: the text reads it at the operand width. */
    uint16_t words[2] = {0x0f00, 0xffff};
    uint32_t dword = 0x80000000u;
    show(SRC("x86_bit_count_population_bits32", 0xffffffff00000001ULL));
    show(SRC("x86_bit_count_population_bits64", 0xffffffff00000001ULL));
    show(SRC("x86_bit_count_reverse_scan_bits32", 0xffffffff00000001ULL));
    show(SRC("x86_bit_count_reverse_scan_bits64", 0xffffffff00000001ULL));
    show(SRC("x86_bit_count_forward_scan_bits64", 0x8000000000000000ULL));
    show(SRC16("x86_bit_count_leading_zeros_bits16", 0x00f0, 0x1111222233334444ULL));
    show(SRC("x86_bit_count_trailing_zeros_bits32", 0));
    show(SRC("x86_bit_count_leading_zeros_bits64", 0x8000000000000000ULL));
    show(SRC16("x86_bit_count_population_bits16", 0, 0xabcd0000ffffULL));
    show(SRC16("x86_bit_count_trailing_zeros_bits16", *(uint16_t *)words, 0xffffffffffffffffULL));
    show(SRC("x86_bit_count_forward_scan_bits32", *(uint32_t *)&dword));
    printf("\n");
    return 0;
}
"""

    def test_bit_counts_at_each_width_with_register_and_memory_sources(self):
        tmp = Path(tempfile.mkdtemp(prefix="zword-bitcount-test-"))
        try:
            (tmp / "t.c").write_text(self.PROGRAM)
            repo = HERE.parents[2]
            subprocess.run(["clang", "-O0", "-w", "-std=gnu11", "-I", str(repo / "include"), "-I", str(HERE / "harness"),
                            str(tmp / "t.c"), "-o", str(tmp / "t")], check=True)
            out = subprocess.run([str(tmp / "t")], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            self.assertEqual(out.stdout.split(), [
                "1/0",                    # popcnt32 sees only 0x00000001; ZF 0
                "21/0",                   # popcnt64: 32 + 1 = 33
                "0/0",                    # bsr32 of 1: bit 0; the upper half is not read
                "3f/0",                   # bsr64: bit 63
                "3f/0",                   # bsf64 of bit 63 alone
                "1111222233330008/0",     # lzcnt16 of 0x00f0 is 8; bits 16-63 kept
                "20/1",                   # tzcnt32 of 0: 32 and CF
                "0/40",                   # lzcnt64 of bit 63: 0 and ZF
                "abcd00000000/40",        # popcnt16 of 0: 0 and ZF, bits 16-63 kept
                "ffffffffffff0008/0",     # tzcnt16 of the word 0x0f00 read from memory: 8
                "1f/0",                   # bsf32 of the dword 0x80000000 from memory: 31
            ])
            # A scan of zero leaves its destination undefined, and a name
            # without a width or without `src` has no input in the text.
            for args, reason in ((["x86_bit_count_forward_scan_bits32"], "stop x86 bit scan of zero"),
                                 (["x86_bit_count_reverse_scan_bits64"], "stop x86 bit scan of zero"),
                                 (["x86_bit_count_population", "old"], "stop x86 bit count"),
                                 (["x86_bit_count_population_bits32", "old"], "stop x86 bit count")):
                out = subprocess.run([str(tmp / "t"), *args], capture_output=True, text=True)
                self.assertEqual(out.returncode, 3, args + [out.stdout])
                self.assertIn(reason, out.stdout, args)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


@unittest.skipUnless(TOOLS, "needs clang on Linux x86-64")
class ZwordHeaderWideOperands(unittest.TestCase):
    """The x86 one-operand multiplies and divides (MUL, IMUL, DIV, IDIV) as
    zword prints them from the explicit-operands layer (issue #15):
    `__x86_wide_multiply_bits<N>[_signed](rax=<value>, src=<operand>)` and
    `__x86_divide_bits<N>[_signed](rax=<value>, rdx=<value>, src=<operand>)`.
    The operand is `src` even where it is RAX or RDX itself, which the text
    before named only as one of the registers the instruction reads. Every
    expected value is worked by hand from the Intel SDM (MUL, IMUL, DIV,
    IDIV: Operation)."""

    PROGRAM = r"""
#include "zr_runtime.h"
#include "zword.h"
int printf(const char *, ...);
void exit(int);
struct zr_regs zr_entry;
void zr_stop(const char *reason) { printf("stop %s\n", reason); exit(3); }
#define MUL(name, a, m) zw_effect(name, (zw_state){.rax = (zr_u64)(a), .src = (zr_u64)(m), \
                                                  .set = ZW_HAS(rax) | ZW_HAS(src)})
#define DIV(name, a, d, v) zw_effect(name, (zw_state){.rax = (zr_u64)(a), .rdx = (zr_u64)(d), \
                                                     .src = (zr_u64)(v), \
                                                     .set = ZW_HAS(rax) | ZW_HAS(rdx) | ZW_HAS(src)})
static void show(zw_state o) { printf("%llx/%llx ", (unsigned long long)o.rax, (unsigned long long)o.rdx); }
int main(int argc, char **argv) {
    if (argc > 1) {
        /* The text before the layer: every register the instruction reads. */
        if (argv[1][0] == 'r')   /* mul rdx, or mul qword ptr [rdx]: the same text */
            show(zw_effect("x86_wide_multiply_bits64", (zw_state){.rax = 0, .rdx = 0x204081022000000ULL,
                                                                  .set = ZW_HAS(rax) | ZW_HAS(rdx)}));
        else if (argv[1][0] == 'c')   /* mul rcx */
            show(zw_effect("x86_wide_multiply_bits64", (zw_state){.rax = 3, .rcx = 5,
                                                                  .set = ZW_HAS(rax) | ZW_HAS(rcx)}));
        else   /* a divide without its dividend's high half */
            show(zw_effect("x86_divide_bits64", (zw_state){.rax = 10, .src = 2,
                                                           .set = ZW_HAS(rax) | ZW_HAS(src)}));
        printf("\n");
        return 0;
    }
    /* mov eax, edx; mov rdx, 0x204081022000000; mul rdx (the report's case, y = 0 and y = 0x100) */
    show(MUL("x86_wide_multiply_bits64", 0, 0x204081022000000ULL));
    show(MUL("x86_wide_multiply_bits64", 0x100, 0x204081022000000ULL));
    /* mul rax: RAX squared */
    show(MUL("x86_wide_multiply_bits64", 0xffffffffffffffffULL, 0xffffffffffffffffULL));
    /* imul rdx with RAX = -3 and RDX = 5 */
    show(MUL("x86_wide_multiply_bits64_signed", -3LL, 5));
    /* mul edx: 32-bit halves, EAX = 0xffffffff, EDX = 2 */
    show(MUL("x86_wide_multiply_bits32", 0xffffffffULL, 2));
    /* div rax with RDX = 0: RAX / RAX */
    show(DIV("x86_divide_bits64", 10, 0, 10));
    /* idiv rdx with RDX = -1 and RAX = -16: RDX:RAX = -16, divided by -1 */
    show(DIV("x86_divide_bits64_signed", -16LL, -1LL, -1LL));
    /* div ecx: EDX:EAX = 0x1_00000005 by 3 */
    show(DIV("x86_divide_bits32", 5, 1, 3));
    printf("\n");
    return 0;
}
"""

    def test_the_operand_is_src_whatever_register_it_is(self):
        tmp = Path(tempfile.mkdtemp(prefix="zword-wide-operand-test-"))
        try:
            (tmp / "t.c").write_text(self.PROGRAM)
            repo = HERE.parents[2]
            subprocess.run(["clang", "-O0", "-w", "-std=gnu11", "-I", str(repo / "include"), "-I", str(HERE / "harness"),
                            str(tmp / "t.c"), "-o", str(tmp / "t")], check=True)
            out = subprocess.run([str(tmp / "t")], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            self.assertEqual(out.stdout.split(), [
                "0/0",                                    # 0 * m: the report's high half, 0
                "408102200000000/2",                      # 0x100 * 0x204081022000000 = 0x2_0408102200000000
                "1/fffffffffffffffe",                     # (2^64 - 1)^2 = 2^128 - 2^65 + 1
                "fffffffffffffff1/ffffffffffffffff",      # -3 * 5 = -15
                "fffffffe/1",                             # 0xffffffff * 2 = 0x1_fffffffe
                "1/0",                                    # 10 / 10
                "10/0",                                   # -16 / -1 = 16, remainder 0
                "55555557/0",                             # 0x100000005 / 3 = 0x55555557, remainder 0
            ])
            # The text before the layer is read as it was: the one register
            # besides RAX and RDX (`mul rcx`); `rax=..., rdx=...` is `mul rdx`
            # or `mul qword ptr [rdx]`, which it does not tell apart, and
            # stops. A divide needs RDX, the high half of its dividend.
            for arg, expected in (("c", ["f/0"]), ):
                out = subprocess.run([str(tmp / "t"), arg], capture_output=True, text=True)
                self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
                self.assertEqual(out.stdout.split(), expected)
            for arg, reason in (("r", "stop effect operand is not one register"),
                                ("d", "stop effect input is not in the text")):
                out = subprocess.run([str(tmp / "t"), arg], capture_output=True, text=True)
                self.assertEqual(out.returncode, 3, arg + out.stdout)
                self.assertIn(reason, out.stdout, arg)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


@unittest.skipUnless(TOOLS, "needs clang on Linux x86-64")
class ZwordHeaderWideFlags(unittest.TestCase):
    """The results and the flags of the one-operand multiplies and divides at
    every width, against the processor's own instructions."""

    PROGRAM = r"""
#include "zr_runtime.h"
#include "zword.h"
int printf(const char *, ...);
void exit(int);
struct zr_regs zr_entry;
void zr_stop(const char *reason) { printf("stop %s\n", reason); exit(3); }
static zw_state run(const char *name, uint64_t a, uint64_t d, uint64_t m) {
    return zw_effect(name, (zw_state){.rax = a, .rdx = d, .src = m,
                                      .set = ZW_HAS(rax) | ZW_HAS(rdx) | ZW_HAS(src)});
}
static void show(zw_state o) {
    printf("%llx/%llx/%d%d ", o.rax, o.rdx, zw_flag(ZW_FLAG_CARRY, o.flags), zw_x86_cond(ZW_CC_O, o.flags));
}
static int failed;
#define CHECK(op, name, type, a0, d0, m0, multiply) do {                                          \
        uint64_t a_ = (a0), d_ = (d0), m_ = (m0);                                                 \
        unsigned char c_, o_;                                                                     \
        zw_state s_ = run(name, a_, d_, m_);                                                      \
        __asm__ volatile(op " %4" : "+a"(a_), "+d"(d_), "=@ccc"(c_), "=@cco"(o_) : "r"((type)m_)); \
        if (s_.rax != a_ || s_.rdx != d_                                                          \
            || (multiply && (zw_flag(ZW_FLAG_CARRY, s_.flags) != c_                               \
                             || zw_x86_cond(ZW_CC_O, s_.flags) != o_)))                           \
            failed++;                                                                             \
    } while (0)
#define WIDTH(bits, suffix, type, signed_type) do {                                               \
        type low = (type)m | 1;                                                                   \
        /* Dividends whose quotient fits: the high half is below the divisor, or the             \
         * dividend is the sign extension of its low half. */                                     \
        uint64_t high = (d & ~(uint64_t)zw_mask(bits)) | (type)d % low;                           \
        type sign = (signed_type)(type)a < 0 ? (type)-1 : 0;                                      \
        uint64_t filled = (d & ~(uint64_t)zw_mask(bits)) | sign;                                  \
        uint64_t unsigned8 = (a & ~0xff00ULL) | ((d & 0xff) % (low & 0xff)) << 8;                 \
        uint64_t signed8 = (a & ~0xff00ULL) | (a & 0x80 ? 0xff00 : 0);                            \
        CHECK("mul" suffix, "x86_wide_multiply_bits" #bits, type, a, d, m, 1);                    \
        CHECK("imul" suffix, "x86_wide_multiply_bits" #bits "_signed", type, a, d, m, 1);         \
        CHECK("div" suffix, "x86_divide_bits" #bits, type, bits == 8 ? unsigned8 : a, high, low, 0); \
        if (low != (type)-1)                                                                      \
            CHECK("idiv" suffix, "x86_divide_bits" #bits "_signed", type, bits == 8 ? signed8 : a, \
                  filled, low, 0);                                                                \
    } while (0)
int main(int argc, char **argv) {
    if (argc > 1) {
        zw_state s;
        switch (argv[1][0]) {
        case 'z': s = run("x86_wide_multiply_bits64", 2, 0, 3); return zw_x86_cond(ZW_CC_E, s.flags);
        case 'l': s = run("x86_wide_multiply_bits32_signed", 2, 0, 3); return zw_x86_cond(ZW_CC_L, s.flags);
        case 'c': s = run("x86_divide_bits64", 7, 0, 2); return zw_flag(ZW_FLAG_CARRY, s.flags);
        case 'q': run("x86_divide_bits8", 0x1000, 0, 1); return 0;
        default:  /* imul r64, r64: only CF and OF are defined */
            return zw_flag(ZW_FLAG_SIGN, zw_flags(ZW_RULE_X86_SIGNED_MULTIPLY, ZW_OP_MULTIPLY, 64, 2,
                                                  (zw_u128[]){0, 2, 3}));
        }
    }
    show(run("x86_wide_multiply_bits64", 0x100000000ULL, 9, 0xffffffffULL));
    show(run("x86_wide_multiply_bits64", 0x100000000ULL, 9, 0x100000000ULL));
    show(run("x86_wide_multiply_bits64_signed", 0x4000000000000000ULL, 9, 2));
    show(run("x86_wide_multiply_bits64_signed", -3ULL, 9, 5));
    show(run("x86_wide_multiply_bits16", 0x1111222233334000ULL, 0xaaaabbbbccccddddULL, 8));
    show(run("x86_wide_multiply_bits8", 0x1122334455667710ULL, 9, 0x10));
    show(run("x86_wide_multiply_bits8_signed", 0xff, 9, 0x7f));
    printf("\n");
    uint64_t state = 0x9e3779b97f4a7c15ULL, v[3];
    for (int round = 0; round < 20000; round++) {
        for (int i = 0; i < 3; i++) {
            state ^= state << 13, state ^= state >> 7, state ^= state << 17;
            /* Every other value is short, so that products fit too. */
            v[i] = round & (1 << i) ? state >> (state & 63) : state;
        }
        uint64_t a = v[0], d = v[1], m = v[2];
        WIDTH(8, "b", uint8_t, int8_t);
        WIDTH(16, "w", uint16_t, int16_t);
        WIDTH(32, "l", uint32_t, int32_t);
        WIDTH(64, "q", uint64_t, int64_t);
    }
    printf("%d\n", failed);
    return 0;
}
"""

    def test_results_and_flags_are_the_processors(self):
        tmp = Path(tempfile.mkdtemp(prefix="zword-wide-flags-test-"))
        try:
            (tmp / "t.c").write_text(self.PROGRAM)
            repo = HERE.parents[2]
            subprocess.run(["clang", "-O0", "-w", "-std=gnu11", "-I", str(repo / "include"), "-I", str(HERE / "harness"),
                            str(tmp / "t.c"), "-o", str(tmp / "t")], check=True)
            out = subprocess.run([str(tmp / "t")], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            # Worked by hand from the Intel SDM; the last word counts the
            # differences from the processor.
            self.assertEqual(out.stdout.split(), [
                "ffffffff00000000/0/00",                  # 2^32 * (2^32 - 1) fits
                "0/1/11",                                 # 2^32 * 2^32 = 2^64
                "8000000000000000/0/11",                  # 2^62 * 2 = 2^63 is no int64_t
                "fffffffffffffff1/ffffffffffffffff/00",   # -3 * 5 = -15
                "1111222233330000/aaaabbbbcccc0002/11",   # 0x4000 * 8 = 0x2_0000: DX 2, AX 0
                "1122334455660100/9/11",                  # 0x10 * 0x10 = 0x100: AX, and RDX is kept
                "ff81/9/00",                              # -1 * 127 = -127
                "0",
            ])
            undefined = "stop read of a flag a multiply or divide leaves undefined"
            for arg, reason in (("z", undefined), ("l", undefined), ("c", undefined), ("i", undefined),
                                ("q", "stop divide overflow")):
                out = subprocess.run([str(tmp / "t"), arg], capture_output=True, text=True)
                self.assertEqual(out.returncode, 3, arg + out.stdout)
                self.assertIn(reason, out.stdout, arg)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class ZwordIntrinsicWidths(unittest.TestCase):
    """An intrinsic has the width its name gives, and what the text computes
    with it wraps there."""

    LINES = [
        "uint64_t sub_1000(uint64_t rdi, uint64_t rsi, uint64_t rdx) {",
        "    uint64_t v1 = (__multiply_high_64(rdi, rsi) - rdx) / 2;",
        "    uint64_t v2 = (__rotate_left32((uint32_t)rdi, 4) + 0xffffffff) / 2;",
        "    uint64_t v3 = (__zext24_64((uint32_t)rdi) - rdx) / 2;",
        "    uint128_t v4 = __add128((uint128_t)rdi << 64, rsi);",
        "    return v1 ^ v2 ^ v3 ^ (uint64_t)(v4 >> 64);",
        "}"]

    def test_the_helper_result_has_the_width_of_the_name(self):
        source = T.zword_unit(self.LINES, L.ABI_SYSV, lambda n: "unresolved:" + n, set()).source
        for line in ("#define __multiply_high_64(a, b) ((uint64_t)zw_mulh(0, 64, (a), (b)))",
                     "#define __rotate_left32(a, b) ((uint32_t)zw_bin(ZW_OP_ROTATE_LEFT, 32, (a), (b)))",
                     "#define __zext24_64(a) ((uint64_t)zw_zext(24, 64, (a)))",
                     "#define __add128(a, b) zw_bin(ZW_OP_ADD, 128, (a), (b))"):
            self.assertIn(line, source)

    @unittest.skipUnless(TOOLS, "needs clang on Linux x86-64")
    def test_arithmetic_on_a_result_wraps_at_its_width(self):
        source = T.zword_unit(self.LINES, L.ABI_SYSV, lambda n: "unresolved:" + n, set()).source
        defines = "\n".join(line for line in source.splitlines() if line.startswith("#define __"))
        program = """
#include "zr_runtime.h"
#include "zword.h"
int printf(const char *, ...);
void exit(int);
struct zr_regs zr_entry;
void zr_stop(const char *reason) { printf("stop %s\\n", reason); exit(3); }
""" + defines + """
int main(void) {
    uint64_t a = 0x8000000000000000ULL, b = 4, c = 5;
    printf("%llx ", (unsigned long long)((__multiply_high_64(a, b) - c) / 2));
    printf("%llx ", (unsigned long long)((__rotate_left32((uint32_t)0x10, 4) + 0xffffffff) / 2));
    printf("%llx\\n", (unsigned long long)((__zext24_64((uint32_t)3) - c) / 2));
    return 0;
}
"""
        tmp = Path(tempfile.mkdtemp(prefix="zword-width-test-"))
        try:
            (tmp / "t.c").write_text(program)
            repo = HERE.parents[2]
            subprocess.run(["clang", "-O0", "-w", "-std=gnu11", "-I", str(repo / "include"), "-I", str(HERE / "harness"),
                            str(tmp / "t.c"), "-o", str(tmp / "t")], check=True)
            out = subprocess.run([str(tmp / "t")], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            # The high half is 2: 2 - 5 = 2^64 - 3; 0x100 - 1 = 0xff at 32
            # bits; 3 - 5 = 2^64 - 2. Each is halved.
            self.assertEqual(out.stdout.split(), ["7ffffffffffffffe", "7f", "7fffffffffffffff"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class ZwordAarch64SystemTranslation(unittest.TestCase):
    # IR schema 47 and PAC-LR. Only translate and type-check these fixtures.
    LINES = [
        "uint64_t sub_1000(uint64_t x0) {",
        "    uint64_t v1 = __mrs_tpidr_el1__x30();",
        "    uint64_t v2 = __mrs_s3_5_c15_c1_2().x8;",
        "    __msr_daif(x8=v2);",
        "    __msr_ttbr0_el1();",
        "    __msr_daifset_15();",
        "    __msr_tindex(0x7f);",
        "    __msr_tindex(x1=x0 & 0x7f);",
        "    __dmb_ishst(); __dsb_sy(); __dsb_oshnxs(); __isb(); __clrex();",
        "    __aarch64_pointer_auth_ia_authenticate(sp=sp, x30=v1, pc_modifier=0x0);",
        "    return __aarch64_pointer_auth_ib_sign__x30(sp=sp, x30=v1, pc_modifier=0xfffffe000700c000);",
        "}"]

    def test_system_operations_use_the_effect_state(self):
        unit = T.zword_unit(self.LINES, L.ABI_A64, lambda n: "unresolved:" + n, set())
        self.assertEqual(unit.callees, {})
        self.assertIn('(zw_effect("mrs_tpidr_el1", (zw_state){.set = 0})).x30', unit.source)
        self.assertIn('zw_effect("mrs_s3_5_c15_c1_2", (zw_state){.set = 0}).x8', unit.source)
        self.assertIn('zw_effect("msr_daif", (zw_state){.x8 = (zr_u64)(v2), .set = ZW_HAS(x8)})', unit.source)
        for field, value in (("src", "0x7f"), ("x1", "x0 & 0x7f")):
            self.assertIn(f'zw_effect("msr_tindex", (zw_state){{.{field} = (zr_u64)({value}), '
                          f'.set = ZW_HAS({field})}})', unit.source)
        for name in ("msr_ttbr0_el1", "msr_daifset_15", "dmb_ishst", "dsb_sy", "dsb_oshnxs", "isb", "clrex"):
            self.assertIn(f'zw_effect("{name}", (zw_state){{.set = 0}})', unit.source)
        for pc in ("0x0", "0xfffffe000700c000"):
            self.assertIn(f".pc_modifier = (zr_u64)({pc}), .set = ZW_HAS(sp) | ZW_HAS(x30) | ZW_HAS(pc_modifier)",
                          unit.source)
        header = (HERE.parents[2] / "include" / "zword.h").read_text()
        self.assertIn("if (s.set & ZW_HAS(pc_modifier)) zr_stop(", header)

    def test_x86_fences_use_the_effect_state(self):
        lines = ["void sub_1000() {", "    __mfence();", "    __sfence();", "    __lfence();", "    __mfence(1);", "}"]
        for abi in (L.ABI_SYSV, L.ABI_MS):
            unit = T.zword_unit(lines, abi, lambda n: "unresolved:" + n, set())
            self.assertEqual(list(unit.callees.values()), ["__mfence"])
            for name in ("mfence", "sfence", "lfence"):
                self.assertIn(f'zw_effect("{name}", (zw_state){{.set = 0}})', unit.source)
        unit = T.zword_unit(lines[:2] + ["}"], L.ABI_SYSV, lambda n: "import:" + n, set())
        self.assertEqual(list(unit.callees.values()), ["__mfence"])

    def test_other_names_and_call_shapes_still_record_callees(self):
        for abi, calls in ((L.ABI_A64, ["__mrs_custom_el1()", "__msr_daif(1)", "__dmb_ish(1)", "__isb_helper()",
                                       "__msr_tindex()", "__msr_tindex(x1=x1)", "__msr_tindex(0x80)"]),
                           (L.ABI_SYSV, ["__mrs_tpidr_el1__x0()", "__isb()"])):
            for call in calls:
                with self.subTest(abi=abi, call=call):
                    lines = ["void sub_1000() {", "    " + call + ";", "}"]
                    unit = T.zword_unit(lines, abi, lambda n: "unresolved:" + n, set())
                    self.assertEqual(unit.callees, {0: call.split("(")[0]})
                    self.assertNotIn("zw_effect", unit.source)

    def test_image_symbols_with_matching_names_are_calls(self):
        lines = ["uint64_t __sb() {", "    __sb();", "    __dmb_ish@PLT();", "    __msr_tindex(2);",
                 "    __mrs_tpidr_el1__x0();", "    return __isb();", "}"]
        known = {"__msr_tindex": "fn:0x2000", "__mrs_tpidr_el1__x0": frozenset({"fn:0x3000", "fn:0x4000"}),
                 "__isb": "import:isb"}
        unit = T.zword_unit(lines, L.ABI_A64, lambda n: known.get(n, "unresolved:" + n), set())
        self.assertEqual(list(unit.callees.values()), ["__sb", "__dmb_ish@PLT", *known])
        self.assertNotIn("zw_effect", unit.source)

    @unittest.skipUnless(shutil.which("clang"), "needs clang")
    def test_syntax_on_aarch64_and_x86_64(self):
        unit = T.zword_unit(self.LINES, L.ABI_A64, lambda n: "unresolved:" + n, set())
        source = unit.source + '\n_Static_assert(ZW_pc_modifier < 128, "pc_modifier fits the effect mask");\n'
        source += '_Static_assert(sizeof(((zw_state *)0)->pc_modifier) == 8, "64-bit PAC modifier");\n'
        for target in ("aarch64-linux-gnu", "x86_64-linux-gnu"):
            result = subprocess.run(["clang", "--target=" + target, "-std=gnu11", "-ffreestanding", "-Werror",
                                     "-I", str(HERE / "harness"), "-I", str(HERE.parents[2] / "include"),
                                     "-I", str(HERE / "shims"), "-fsyntax-only", "-x", "c", "-"],
                                    input=source, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, f"{target}: {result.stderr[:2000]}")


class ZwordWideOperandTranslation(unittest.TestCase):
    """The operand of a wide multiply or divide reaches the helper as `src`,
    a memory operand as the memory read the text prints (issue #15)."""

    def test_src_is_passed_as_the_state_field(self):
        lines = ["uint64_t sub_1000(uint64_t rcx, uint64_t rdx) {",
                 "    uint64_t v1, v2;",
                 "    __x86_wide_multiply_bits64__rax__rdx(rax=(uint64_t)rdx, src=0x204081022000000, &v1, &v2);",
                 "    uint64_t v3 = __x86_divide_bits64(rax=rcx, rdx=0, src=*(uint64_t*)(rdx + 8)).rax;",
                 "    return v1 + v2 + v3;",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_MS, lambda n: "unresolved:" + n, set())
        spaced = " ".join(unit.source.split())
        self.assertIn('zw_effect("x86_wide_multiply_bits64", (zw_state){.rax = (zr_u64)((uint64_t)rdx),'
                      ' .src = (zr_u64)(0x204081022000000), .set = ZW_HAS(rax) | ZW_HAS(src)})', spaced)
        self.assertIn("v1 = zw_o_.rax; v2 = zw_o_.rdx;", spaced)
        self.assertIn('zw_effect("x86_divide_bits64", (zw_state){.rax = (zr_u64)(rcx), .rdx = (zr_u64)(0),'
                      ' .src = (zr_u64)(*(uint64_t*)(rdx + 8)), .set = ZW_HAS(rax) | ZW_HAS(rdx) | ZW_HAS(src)})',
                      spaced)
        self.assertEqual(unit.callees, {})


class ZwordBitCountTranslation(unittest.TestCase):
    """The source of a bit count reaches the helper as `src`, a memory
    source as the memory read the text prints."""

    def test_src_is_passed_as_the_state_field(self):
        lines = ["uint64_t sub_1000(uint64_t rcx, uint64_t rdx) {",
                 "    uint64_t v1 = __x86_bit_count_population_bits32(src=*(uint32_t*)(rcx + 8)).rax;",
                 "    uint64_t v2 = __x86_bit_count_trailing_zeros_bits16(src=(uint16_t)rdx, rdx=rdx).rdx;",
                 "    return v1 + v2;",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_MS, lambda n: "unresolved:" + n, set())
        spaced = " ".join(unit.source.split())
        self.assertIn('zw_effect("x86_bit_count_population_bits32", (zw_state){.src = (zr_u64)(*(uint32_t*)(rcx + 8)),'
                      ' .set = ZW_HAS(src)}).rax', spaced)
        self.assertIn('zw_effect("x86_bit_count_trailing_zeros_bits16", (zw_state){.src = (zr_u64)((uint16_t)rdx),'
                      ' .rdx = (zr_u64)(rdx), .set = ZW_HAS(src) | ZW_HAS(rdx)}).rdx', spaced)
        self.assertEqual(unit.callees, {})


class ZwordVectorSaveTranslation(unittest.TestCase):
    """The System V x86-64 variadic prologue's save of xmm0..xmm7 under its
    `al` test, one statement from the source-expressions layer on, reaches
    the header's helper with its area and condition; it calls nothing."""

    def test_the_save_is_the_header_helper(self):
        lines = ["void sub_1000(uint64_t rdi) {",
                 "    uint8_t buf_b8[0xb0];",
                 "    __x86_save_vector_arguments(buf_b8 + 0x30, (uint8_t)rax != 0);",
                 "    *(uint64_t*)0x2000 = rdi;",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_SYSV, lambda n: "unresolved:" + n, set())
        self.assertIn("#define __x86_save_vector_arguments(a, c) "
                      "zw_save_vector_arguments((zw_u128)(uintptr_t)(a), (c))", unit.source)
        self.assertIn("__x86_save_vector_arguments(buf_b8 + 0x30, (uint8_t)rax != 0);", unit.source)
        self.assertEqual(unit.callees, {})


@unittest.skipUnless(TOOLS, "needs clang on Linux x86-64")
class ZwordHeaderVectorSave(unittest.TestCase):
    """zw_save_vector_arguments stores xmm0..xmm7 as they were at entry, 16
    bytes each and in order, exactly when its condition holds."""

    PROGRAM = r"""
#include "zr_runtime.h"
#include "zword.h"
int printf(const char *, ...);
void exit(int);
struct zr_regs zr_entry;
void zr_stop(const char *reason) { printf("stop %s\n", reason); exit(3); }
int main(void) {
    unsigned char area[0x90];
    uint128_t *xmm[8] = {&xmm0, &xmm1, &xmm2, &xmm3, &xmm4, &xmm5, &xmm6, &xmm7};
    for (int i = 0; i < 8; i++) *xmm[i] = ((uint128_t)(0x1111111111111111ULL * (i + 1)) << 64) | (unsigned)i;
    for (int i = 0; i < 0x90; i++) area[i] = 0xee;
    zw_save_vector_arguments((zw_u128)(uintptr_t)(area + 8), 0);
    int untouched = 1;
    for (int i = 0; i < 0x90; i++) untouched &= area[i] == 0xee;
    zw_save_vector_arguments((zw_u128)(uintptr_t)(area + 8), 1);
    int saved = area[7] == 0xee && area[0x88] == 0xee;
    for (int i = 0; i < 8; i++) {
        uint128_t v;
        __builtin_memcpy(&v, area + 8 + 16 * i, 16);
        saved &= v == *xmm[i];
    }
    printf("%d %d\n", untouched, saved);
    return 0;
}
"""

    def test_the_registers_are_stored_only_when_the_condition_holds(self):
        tmp = Path(tempfile.mkdtemp(prefix="zword-vector-save-test-"))
        try:
            (tmp / "t.c").write_text(self.PROGRAM)
            repo = HERE.parents[2]
            subprocess.run(["clang", "-O0", "-w", "-std=gnu11", "-I", str(repo / "include"), "-I", str(HERE / "harness"),
                            str(tmp / "t.c"), "-o", str(tmp / "t")], check=True)
            out = subprocess.run([str(tmp / "t")], capture_output=True, text=True)
            self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
            self.assertEqual(out.stdout.split(), ["1", "1"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class GhidraDialect(unittest.TestCase):
    """Ghidra's C (translate.ghidra_unit): the sidecar decides storage and identities."""

    SIDE = {"params": [{"name": "param_1", "storage": [{"register": "RCX", "size": 8}]},
                       {"name": "param_2", "storage": [{"stack": 0x28, "size": 4}]}],
            "calls": {"FUN_140001000": {"address": "0x140001000", "name": "FUN_140001000"},
                      "GetLastError": {"address": "0x140009000"}},
            "globals": {"DAT_140003000": {"address": "0x140003000", "decl": "uint ZG_NAME"}},
            "values": {}, "symbols": {}, "userops": [], "types": "", "type_names": {},
            "data_organization": {"long": 4, "int": 4, "wchar": 2, "char_signed": True}}
    TEXT = """
/* WARNING: comment */

ulonglong FUN_140002000(longlong param_1,uint param_2)

{
  undefined8 in_RAX;
  undefined4 extraout_var;
  uint uVar1;
  ulonglong local_10;

  uVar1 = FUN_140001000(param_1,DAT_140003000);
  local_10._0_4_ = uVar1;
  local_10._4_4_ = extraout_var;
  GetLastError();
  return CONCAT44(param_2,(int)in_RAX) + local_10 + SUB84(local_10,4);
}
"""

    def unit(self):
        return T.ghidra_unit(self.TEXT, self.SIDE, L.ABI_MS, lambda n: n, set(),
                             lambda n: None, True)

    def test_parameters_take_the_sidecar_storage(self):
        u = self.unit()
        self.assertEqual([p for p, _ in u.params], ["rcx", ("stack", 0x28)])
        self.assertIn(f"(*(uint *)({L.STK_ENTRY:#x}ULL + 0x28))", u.source)

    def test_call_names_resolve_by_ghidra_target(self):
        u = self.unit()
        self.assertEqual(sorted(u.callees.values()), ["GetLastError", "sub_140001000"])

    def test_registers_pieces_and_globals(self):
        src = self.unit().source
        self.assertIn('in_RAX = (undefined8)zg_reg("RAX");', src)
        self.assertIn("#define extraout_var ((undefined4)(zg_after_call(0) >> (8 * (8 - sizeof(undefined4)))))", src)
        self.assertIn("(*(zg_u32 *)((char *)&(local_10) + 4)) = extraout_var;", src)
        self.assertRegex(src, r"#define DAT_140003000 \(\*\(zg_gt\d+ \*\)0x140003000ULL\)")

    def test_pieces_have_exact_semantics(self):
        # CONCAT44(0x11, 0x22) = 0x0000001100000022; SUB84(v, 4) = high half; SEXT48(-1) = -1.
        if not shutil.which("clang"):
            self.skipTest("clang not installed")
        tmp = Path(tempfile.mkdtemp())
        try:
            (tmp / "t.c").write_text('#include "zr_runtime.h"\n#include "ghidra.h"\n'
                                     "_Static_assert(CONCAT44(0x11, 0x22) == 0x1100000022ULL, \"concat\");\n"
                                     "_Static_assert(SUB84(0x1122334455667788ULL, 4) == 0x11223344, \"sub\");\n"
                                     "_Static_assert(SEXT48(0xffffffffU) == 0xffffffffffffffffULL, \"sext\");\n"
                                     "_Static_assert(ZEXT48(0xffffffffU) == 0xffffffffULL, \"zext\");\n"
                                     "_Static_assert(CARRY4(0xffffffffU, 1) == 1 && CARRY4(1, 1) == 0, \"carry\");\n")
            r = subprocess.run(["clang", "--target=x86_64-linux-gnu", "-ffreestanding", "-std=gnu11", "-c",
                                "-I", str(HERE / "harness"), "-I", str(HERE / "shims"), str(tmp / "t.c"),
                                "-o", str(tmp / "t.o")], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        finally:
            shutil.rmtree(tmp)

    WIDE = """
undefined1  [24] FUN_140005000(undefined1 (*param_1) [16],uint param_2)

{
  undefined1 auVar1 [16];
  int local_res8;

  _local_res8 = CONCAT44(param_2,0xffffffff);
  auVar1 = *param_1;
  auVar1[3] = 7;
  *param_1 = (undefined1  [16])0x0;
  *(undefined8 *)(*param_1 + 8) = 1;
  return ZEXT1624(auVar1);
}
"""

    def test_wide_values_and_wider_accesses(self):
        # Review fixes: whole stores through `undefined1 (*p) [16]`, an auVar both assigned
        # and indexed, a 24-byte result, and `_name` (8 bytes at name's storage).
        side = dict(self.SIDE, params=[{"name": "param_1", "storage": [{"register": "RCX", "size": 8}]},
                                       {"name": "param_2", "storage": [{"register": "RDX", "size": 4}]}])
        src = T.ghidra_unit(self.WIDE, side, L.ABI_MS, lambda n: n, set(), lambda n: None, True).source
        self.assertIn("zg_u192 FUN_140005000(", src)
        self.assertIn("auVar1 = (*(zg_u128 *)(param_1));", src)
        self.assertIn("((zg_u8 *)&auVar1)[3] = 7;", src)
        self.assertIn("(*(zg_u128 *)(param_1)) = (zg_u128)0x0;", src)
        self.assertIn("*(undefined8 *)(*param_1 + 8) = 1;", src)  # the array decays: unchanged
        self.assertIn("union { int v; zg_u64 w[2]; } zg_w_local_res8;", src)
        self.assertIn("#define _local_res8 (*(zg_u64 *)zg_w_local_res8.w)", src)
        if not shutil.which("clang"):
            self.skipTest("clang not installed")
        tmp = Path(tempfile.mkdtemp())
        try:
            (tmp / "t.c").write_text('#include "zr_runtime.h"\n#include "ghidra.h"\n'
                                     "int g(int v) { return POPCOUNT(v); }\n"
                                     "int f(zg_u64 a) { zg_u192 z = SEXT824(a); return SUB248(z, 16) == (a >> 63 ? ~0ULL : 0)"
                                     " && SUB2416(CONCAT816(a, (zg_u128)a), 8) == CONCAT88(a, a); }\n")
            for target in ("--target=x86_64-linux-gnu", "--target=aarch64-linux-gnu"):
                r = subprocess.run(["clang", target, "-ffreestanding", "-std=gnu11", "-c",
                                    "-I", str(HERE / "harness"), "-I", str(HERE / "shims"), str(tmp / "t.c"),
                                    "-o", str(tmp / "t.o")], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr[-2000:])
        finally:
            shutil.rmtree(tmp)


class GenericRules(unittest.TestCase):
    """translate.generic_unit: one rule set for every tool's C-like text."""
    SHIM = T.shim_names(str(HERE / "shims" / "generic.h"))

    def unit(self, lines, abi=L.ABI_SYSV):
        return T.generic_unit(lines, abi, lambda n: "unresolved:" + n, set(), self.SHIM, lambda n: None)

    def test_stated_signature_is_the_header_when_no_line_defines_the_function(self):
        # Authored reply exercising the signature-only route and named memory.
        lines = ["// sub_2140 @ 0x2140: 6 instructions, 2 blocks",
                 "// signature: void sub_2140(uint32_t a1)",
                 "// effects: reads g64_7320; writes g32_7360",
                 "extern uint64_t sub_4180(void);",
                 "uint64_t g64_7320; // @ 0x7320",
                 "uint32_t g32_7360; // @ 0x7360",
                 "",
                 "if (a1 > 3) {",
                 "  g32_7360 = a1 ^ (uint32_t)(g64_7320 - sub_4180());",
                 "}"]
        unit = self.unit(lines)
        self.assertEqual(unit.function, "sub_2140")
        self.assertEqual(unit.return_bits, 0)
        self.assertEqual([p[1] for p in unit.params], ["uint32_t"])
        self.assertIn('#include "generic.h"', unit.source)
        self.assertIn("#define g64_7320 (*(uint64_t*)0x7320ULL)", unit.source)
        self.assertIn("#define g32_7360 (*(uint32_t*)0x7360ULL)", unit.source)
        self.assertEqual(sorted(unit.callees.values()), ["sub_4180"])

    def test_text_with_neither_header_nor_stated_signature_is_a_translate_error(self):
        with self.assertRaises(T.TranslationError):
            self.unit(["// a comment", "x = 1;", "return x;"])

    def test_definition_header_wins_over_a_stated_signature(self):
        lines = ["// signature: void other(void)",
                 "uint64_t f(uint64_t a) {",
                 "  return a + 1;",
                 "}"]
        unit = self.unit(lines)
        self.assertEqual(unit.function, "f")
        self.assertEqual(unit.return_bits, 64)

    def test_annotated_declaration_names_memory_for_any_tool(self):
        # Outside the braces (declared before the body) and inside them, any indent,
        # any hex case; a statement with such a comment stays a statement.
        lines = ["uint16_t counter; // @ 0x4010",
                 "int32_t g(int32_t x) {",
                 "    uint8_t flag; // @ 0x4020A",
                 "    flag = 1;",
                 "    return counter + x; // @ 0x4030",
                 "}"]
        src = self.unit(lines).source
        self.assertIn("#define counter (*(uint16_t*)0x4010ULL)", src)
        self.assertIn("#define flag (*(uint8_t*)0x4020aULL)", src)
        self.assertIn("return counter + x;", src)
        self.assertNotIn("0x4030", src)

    def test_stated_layout_gives_field_widths_with_or_without_a_header(self):
        for lines in (["// signature: void f(void *a1)", "// layout a1: 0x8 u8, 0x10 u32",
                       "a1->field_0x8 = 1;", "a1->field_0x10 = 2;", "a1->field_0x18 = 3;"],
                      ["// layout a1: 0x8 u8, 0x10 u32", "void f(void *a1) {",
                       "    a1->field_0x8 = 1;", "    a1->field_0x10 = 2;", "    a1->field_0x18 = 3;", "}"]):
            src = self.unit(lines).source
            self.assertIn("(*(uint8_t*)((char*)(uintptr_t)(a1) + (8))) = 1;", src)
            self.assertIn("(*(uint32_t*)((char*)(uintptr_t)(a1) + (16))) = 2;", src)
            self.assertIn("(*(uint64_t*)((char*)(uintptr_t)(a1) + (24))) = 3;", src)

    def test_unannotated_comments_are_still_stripped(self):
        lines = ["uint64_t h(uint64_t a) { // header comment",
                 "    /* block */ return a; // trailing",
                 "}"]
        src = self.unit(lines).source
        self.assertNotIn("block", src)
        self.assertNotIn("trailing", src)


class ReproducibleOriginalRuns(unittest.TestCase):
    """Authored records for the original-run comparison in the replay guide."""

    CALL_A = run([("0x4100", 8, [("0x2a", 42), ("0x19000000005120", 0x19000000005120)])])
    CALL_B = run([("0x4100", 8, [("0x2a", 42), ("0x2d000000005120", 0x2D000000005120)])])

    def test_two_executions_that_observe_the_same_establish_the_run(self):
        self.assertIsNone(R.irreproducible(self.CALL_A, dict(self.CALL_A)))
        # The status detail and the fault line name the faulting instruction for the reader;
        # compare() does not read them, so they do not make an input irreproducible.
        first = dict(run([], status="fault"), detail="segv 0x3200", fault=("0x3200", "0x18"))
        second = dict(run([], status="fault"), detail="segv 0x3200", fault=("0x3200", "0x50010018"))
        self.assertIsNone(R.irreproducible(first, second))

    def test_an_argument_that_differs_sets_the_input_aside(self):
        kind, detail = R.irreproducible(self.CALL_A, self.CALL_B)
        self.assertEqual(kind, "arguments")
        self.assertIn("call 0 to 0x4100, argument 1", detail)
        self.assertIn("0x19000000005120 / 0x2d000000005120", detail)

    def test_a_memory_effect_that_differs_sets_the_input_aside(self):
        # Different footprint digests and one different written byte.
        first = dict(run([]), summary=(12, "0x1111222233334444"), diffs=[(0x3E00004120, 0x39)])
        second = dict(run([]), summary=(12, "0xaaaabbbbccccdddd"), diffs=[(0x3E00004120, 0x72)])
        kind, detail = R.irreproducible(first, second)
        self.assertEqual(kind, "memory")
        self.assertIn("0x1111222233334444 / 0xaaaabbbbccccdddd", detail)
        self.assertIn("0x3e00004120", detail)

    def test_completing_once_and_faulting_once_sets_the_input_aside(self):
        kind, detail = R.irreproducible(run([], status="fault"), run([]))
        self.assertEqual((kind, detail), ("status", "fault in the first execution, ok in the second"))

    def test_other_calls_and_another_result_set_the_input_aside(self):
        self.assertEqual(R.irreproducible(run([("0x10", 8, [])]), run([("0x20", 8, [])]))[0], "calls")
        self.assertEqual(R.irreproducible(run([("0x10", 8, [])]), run([]))[0], "calls")
        self.assertEqual(R.irreproducible(run([], ret=(1, 0)), run([], ret=(2, 0)))[0], "return")

    def test_the_instruction_budget_is_a_reproducible_timeout_and_a_load_dependent_limit_is_not(self):
        budget = dict(run([], status="timeout"), detail="instructions 0x0")
        self.assertEqual(R.time_limit(budget), "instructions")
        self.assertIsNone(R.irreproducible(budget, dict(budget)))
        for limit in ("cpu-time 0x0", "wall"):
            loaded = dict(run([], status="timeout"), detail=limit)
            self.assertEqual(R.irreproducible(loaded, dict(loaded))[0], "time_limit", limit)
            self.assertEqual(R.irreproducible(budget, loaded)[0], "time_limit", limit)
        self.assertIsNone(R.time_limit(run([])))


class ScriptedToolchain:
    """Stands in for Toolchain.execute: results by run file, first and second execution."""

    native = {"x86_64": "harness"}

    def __init__(self, script):
        self.script = script
        self.calls = []

    def execute(self, arch, exe, image, run_file, aslr=False):
        self.calls.append((run_file, aslr))
        return self.script[run_file][1 if aslr else 0]


class SetAside(unittest.TestCase):
    OK = run([("0x10", 8, [("0x1", 1)])])
    OTHER = run([("0x10", 8, [("0x2", 2)])])
    FAULT = run([], status="fault")

    def original(self, script, system_call=False):
        tc = ScriptedToolchain(script)
        return tc, R.original_run(tc, "x86_64", "image", sorted(script), system_call)

    def test_every_input_runs_twice_and_the_second_time_under_randomization(self):
        tc, (native, defined, set_aside, _) = self.original({"v0": (self.OK, self.OK), "v1": (self.FAULT, self.FAULT)})
        self.assertEqual(tc.calls, [("v0", False), ("v0", True), ("v1", False), ("v1", True)])
        self.assertEqual((defined, set_aside), ([0], {}))
        self.assertEqual([r["status"] for r in native], ["ok", "fault"])

    def test_an_irreproducible_input_is_not_defined_for_any_tool(self):
        # Input 1 completes in both executions with different arguments; input 2 completes
        # only in the second execution. Neither is compared; input 0 still is.
        _, (native, defined, set_aside, _) = self.original(
            {"v0": (self.OK, self.OK), "v1": (self.OK, self.OTHER), "v2": (self.FAULT, self.OK)})
        self.assertEqual(defined, [0])
        self.assertEqual({k: (v["reason"], v["completed"]) for k, v in set_aside.items()},
                         {1: ("arguments", True), 2: ("status", True)})
        record = R.original_record(native, defined, set_aside)
        self.assertEqual(record["native_defined_vectors"], [0])
        self.assertEqual([(v["vector"], v["reason"]) for v in record["native_set_aside"]], [(1, "arguments"), (2, "status")])
        # The statuses of the first executions stay as observed: nothing is hidden.
        self.assertEqual(dict(record["native"]), {"ok": 2, "fault": 1})

    def test_a_function_left_without_an_input_passes_for_no_tool_and_says_why(self):
        _, (native, defined, set_aside, _) = self.original({"v0": (self.OK, self.OTHER), "v1": (self.FAULT, self.FAULT)})
        self.assertEqual(defined, [])
        self.assertEqual(R.unreplayable(set_aside), "original_not_reproducible")
        # A function whose original code never completes is not replayable, as before; so is
        # one whose only irreproducible input never completed either.
        self.assertEqual(R.unreplayable({}), "not_replayable")
        _, (_, defined, set_aside, _) = self.original(
            {"v0": (self.FAULT, dict(self.FAULT, events=[("0x10", 8, [])]))})
        self.assertEqual((defined, set_aside[0]["completed"]), ([], False))
        self.assertEqual(R.unreplayable(set_aside), "not_replayable")

    def test_a_system_call_function_is_not_run_at_all(self):
        tc, (native, defined, set_aside, _) = self.original({"v0": (self.OK, self.OK)}, system_call=True)
        self.assertEqual((tc.calls, [r["status"] for r in native], defined, set_aside), ([], ["skipped"], [], {}))

    def function(self, address, script, passed):
        _, (native, defined, set_aside, _) = self.original(script)
        failure = None if passed else (R.unreplayable(set_aside) if not defined else "mismatch_args")
        tool = {"output": True, "structured": True, "compiled": True, "ran": bool(defined), "passed": passed}
        if failure:
            tool["failure"] = failure
        return {"address": address, **R.original_record(native, defined, set_aside), "tools": {"zword": tool, "borer": dict(tool)}}

    def test_the_summary_counts_what_was_set_aside_per_binary(self):
        functions = [
            self.function("0x1000", {"v0": (self.OK, self.OK), "v1": (self.OK, self.OK)}, True),
            self.function("0x2000", {"v0": (self.OK, self.OK), "v1": (self.OK, self.OTHER)}, True),
            self.function("0x3000", {"v0": (self.OK, self.OTHER), "v1": (self.FAULT, self.OK)}, False),
        ]
        out = R.original_summary(functions, R.run_conditions(True), 1.25)
        aside = out["set_aside"]
        self.assertEqual((aside["functions"], aside["vectors"], aside["completed_vectors"],
                          aside["functions_without_a_reproducible_vector"]), (2, 3, 3, 1))
        self.assertEqual(aside["reasons"], {"arguments": 2, "status": 1})
        self.assertEqual([(e["address"], e["vector"]) for e in aside["examples"]],
                         [("0x2000", 1), ("0x3000", 0), ("0x3000", 1)])
        self.assertEqual(out["original_runs"]["budget"], "instructions")
        self.assertEqual(out["original_runs"]["second_execution_seconds"], 1.2)

        class Img:
            abi, notes = L.ABI_SYSV, []
        summary = R.summarize_binary("t", Img(), {}, functions, 1.0, "x86_64")
        # 0x3000 passes for neither tool, as its own category, and is no failure example:
        # it says nothing about either text.
        self.assertEqual(summary["replayable"], 2)
        for tool in ("zword", "borer"):
            self.assertEqual(summary["tools"][tool]["passed"], 2)
            self.assertEqual(summary["tools"][tool]["failures"], {"original_not_reproducible": 1})
            self.assertEqual(summary["tools"][tool]["failure_examples"], {})

    def test_without_an_instruction_counter_the_result_says_so(self):
        counted, timed = R.run_conditions(True), R.run_conditions(False, "launch: no instruction counter (errno 2)")
        self.assertEqual((counted["budget"], counted["instructions"]), ("instructions", R.INSTRUCTION_BUDGET))
        self.assertNotIn("budget_note", counted)
        self.assertEqual((timed["budget"], timed["instructions"], timed["cpu_ms"]), ("cpu-time", None, R.CPU_LIMIT_MS))
        self.assertIn("errno 2", timed["budget_note"])


@unittest.skipUnless(TOOLS, "needs clang, ld.lld and gcc on Linux x86-64")
class RunConditionsEndToEnd(unittest.TestCase):
    """The conditions of a run in the real harness: the same result under either
    address-space layout, a time-stamp counter that is an input, and a budget that ends a
    loop. Expected values are the constants of harness.c and zr_runtime.h, by hand."""

    SOURCE = r"""
long add(long a, long b) { return a + b; }
long tsc(void) { unsigned a, d; __asm__ volatile("rdtsc" : "=a"(a), "=d"(d)); return ((long)d << 32) | a; }
long tsc_step(void) { long first = tsc(); return tsc() - first; }
long spin(void) { for (volatile long i = 0;; i++) {} }
void _start(void) {}
"""
    TEXT = r"""
#include "zr_runtime.h"
const int zr_has_text = 1;
const int zr_return_bits = 64;
zr_u64 zr_invoke(void) { volatile int local = 0; return (zr_u64)&local; }
"""
    UNSET = r"""
#include "zr_runtime.h"
const int zr_has_text = 1;
const int zr_return_bits = 64;
zr_u64 zr_invoke(void) {
    volatile zr_u64 unset[64];
    zr_u64 seen = 0;
    for (int i = 0; i < 64; i++) seen |= unset[i];
    return seen;
}
"""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="native-replay-conditions-"))
        src = cls.tmp / "t.c"
        src.write_text(cls.SOURCE)
        cls.elf = cls.tmp / "t.elf"
        subprocess.run(["clang", "--target=x86_64-linux-gnu", "-O1", "-fno-pic", "-fno-inline", "-nostdlib", "-static",
                        "-fuse-ld=lld", "-Wl,--image-base=0x400000", str(src), "-o", str(cls.elf)], check=True)
        cls.img = I.Image(str(cls.elf))
        cls.image_file = cls.tmp / "image.bin"
        cls.img.write_image(cls.image_file)
        cls.tc = R.Toolchain(cls.tmp, os.environ.get("BENCH_CPU", "0"))
        cls.tc.harness("x86_64")
        cls.conditions = cls.tc.launch()
        cls.addr = {n: a for a, n in cls.img.symbols.items()}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def run_file(self, name, where=None):
        vector = {"args": [40, 2] + [0] * 6, "buffers": bytes(L.BUF_COUNT * L.BUF_SIZE), "call_return": 0, "kind": 3}
        path = (where or self.tmp) / f"{name}.run"
        R.write_run(path, L.ABI_SYSV, self.addr[name], False, vector, [], [], [], self.conditions["cpu_ms"])
        return path

    def native(self, name, aslr=False, where=None):
        return self.tc.execute("x86_64", self.tc.native["x86_64"], self.image_file, self.run_file(name, where), aslr=aslr)

    def test_the_time_stamp_counter_is_a_fixed_sequence(self):
        # ZR_TSC_FIRST and ZR_TSC_STEP of harness.c: the first RDTSC of a run reads
        # 0x12345678000, each later one 0x10000 more, in every run.
        for aslr in (False, True):
            self.assertEqual(self.native("tsc", aslr)["ret"][0], 0x12345678000)
            self.assertEqual(self.native("tsc_step", aslr)["ret"][0], 0x10000)

    def test_a_run_observes_the_same_under_either_layout_and_from_any_directory(self):
        # Everything the harness reports, the status detail and the instruction count
        # aside: under randomization, and with longer arguments (a deeper work directory
        # moves the host stack the harness no longer runs on).
        deep = self.tmp / ("d" * 120)
        deep.mkdir(exist_ok=True)
        for name in ("add", "tsc"):
            first = self.native(name)
            self.assertEqual(first["status"], "ok")
            for other in (self.native(name, aslr=True), self.native(name, where=deep)):
                self.assertEqual(R.observed(other), R.observed(first), name)
                self.assertIsNone(R.irreproducible(first, other))
        native, defined, set_aside, _ = R.original_run(self.tc, "x86_64", self.image_file,
                                                       [self.run_file("add"), self.run_file("tsc_step")], False)
        self.assertEqual((defined, set_aside), ([0, 1], {}))

    def text(self, name, source):
        """The value a C text returns, without and with randomization."""
        src = self.tmp / f"{name}.c"
        src.write_text(source)
        exe = self.tmp / f"{name}.exe"
        self.assertIsNone(self.tc.compile_link("x86_64", src, exe))
        data = bytearray(self.run_file("add").read_bytes())
        data[24:32] = struct.pack("<Q", 1)
        run_file = self.tmp / f"{name}-text.run"
        run_file.write_bytes(bytes(data))
        out = [self.tc.execute("x86_64", exe, self.image_file, run_file, aslr=aslr) for aslr in (False, True)]
        self.assertEqual([o["status"] for o in out], ["ok", "ok"])
        return [o["ret"][0] for o in out]

    def test_a_text_runs_on_a_stack_of_its_own_at_a_fixed_address(self):
        # The address of a local of the C text: inside the text stack of zr_runtime.h
        # (0x3e70000000, 8 MiB) and the same under randomization.
        seen = self.text("local", self.TEXT)
        self.assertEqual(seen[0], seen[1])
        self.assertTrue(L.HSTK_BASE <= seen[0] < L.HSTK_BASE + L.HSTK_SIZE, hex(seen[0]))
        self.assertEqual((L.HSTK_BASE, L.HSTK_SIZE), (0x3E70000000, 0x800000))

    def test_a_local_the_text_never_sets_reads_as_zero(self):
        # Until batch 9 a text ran on the stack of the harness, below the frames the loader
        # had used: an unset local held an address or a size of one of the image's regions,
        # and a text passed or failed by what the harness had left there (Borer on python
        # 0x684050 and tar 0x337c0). The text stack is fresh in every run: 512 unset bytes
        # are all zero.
        self.assertEqual(self.text("unset", self.UNSET), [0, 0])

    def test_the_budget_ends_a_loop_and_says_which_limit_did(self):
        out = self.native("spin")
        self.assertEqual(out["status"], "timeout")
        # With a counter the loop ends at the instruction budget, reproducibly; without one
        # at the CPU-time limit, which sets the input aside.
        self.assertEqual(R.time_limit(out), self.conditions["budget"])
        if self.conditions["budget"] == "instructions":
            self.assertIsNone(R.irreproducible(out, self.native("spin", aslr=True)))
            self.assertGreaterEqual(out["instructions"], R.INSTRUCTION_BUDGET)
            # A completed run reports how much of the budget it used: far below it.
            self.assertLess(self.native("add")["instructions"], R.INSTRUCTION_BUDGET // 100)
        else:
            self.assertEqual(R.irreproducible(out, out)[0], "time_limit")

    def test_without_a_counter_a_loop_ends_at_the_cpu_time_limit_and_is_set_aside(self):
        # The same harness on a host that cannot count instructions: no budget is armed, the
        # run file carries the 2 s CPU-time limit, and an input that ends there is set aside
        # (never defined), with the limit as its reason.
        tc = R.Toolchain(self.tmp, self.tc.cpu)
        tc.native, tc.launcher = self.tc.native, self.tc.launcher
        tc.budget = R.run_conditions(False, "no counter (test)")
        vector = {"args": [0] * 8, "buffers": bytes(L.BUF_COUNT * L.BUF_SIZE), "call_return": 0, "kind": 3}
        files = []
        for name in ("spin", "add"):
            files.append(self.tmp / f"{name}-cpu.run")
            R.write_run(files[-1], L.ABI_SYSV, self.addr[name], False, vector, [], [], [], tc.budget["cpu_ms"])
        native, defined, set_aside, _ = R.original_run(tc, "x86_64", self.image_file, files, False)
        self.assertEqual([(r["status"], R.time_limit(r)) for r in native], [("timeout", "cpu-time"), ("ok", None)])
        self.assertIsNone(native[1]["instructions"])
        self.assertEqual(defined, [1])
        self.assertEqual((set_aside[0]["reason"], set_aside[0]["completed"]), ("time_limit", False))
        self.assertEqual(R.unreplayable({0: set_aside[0]}), "not_replayable")


# ------------------------------------------------- harness limits: widths, tail jumps
import evidence as EV  # noqa: E402


def insns(*rows):
    """A listing from (address, size, "mnemonic op, op") rows."""
    out = []
    for addr, size, asm in rows:
        words = asm.split(None, 1)
        out.append(EV.Insn(addr, size, words[0], EV.split_operands(words[1]) if len(words) > 1 else []))
    return out


class ArgumentWidthEvidence(unittest.TestCase):
    """Instruction evidence for comparing an argument at 8 or 16 bits (evidence.py).
    The instruction forms are shell32's (triage of 2026-12-02): `mov dl, dil` before
    `call 0x180290f60`, whose first use of rdx is `movzx edi, dl` at 0x180290f8c."""

    CALL = insns((0x1000, 3, "mov rcx, rbx"), (0x1003, 3, "mov dl, dil"), (0x1006, 5, "call 0x2000"))
    SITE = 0x100b

    def test_objdump_lines_parse_into_instructions(self):
        text = ("   180290f8c:\t0f b6 fa             \tmovzx  edi,dl\n"
                "   180290f8f:\t48 89 54 24 10       \tmov    QWORD PTR [rsp+0x10],rdx\n"
                "   180290f94:\tf2 e8 00 00 00 00    \tbnd call 0x180290f99\n"
                "   180290f9a:\t48 b8 00 00 00 00 00 \tmovabs rax,0x0\n"
                "   180290fa1:\t00 00 00 \n")
        got = EV.parse_objdump(text)
        self.assertEqual([(i.addr, i.size, i.mnem, i.ops) for i in got], [
            (0x180290f8c, 3, "movzx", ["edi", "dl"]),
            (0x180290f8f, 5, "mov", ["QWORD PTR [rsp+0x10]", "rdx"]),
            (0x180290f94, 6, "call", ["0x180290f99"]),
            (0x180290f9a, 10, "movabs", ["rax", "0x0"])])

    def test_an_import_call_through_rex_w_is_a_call(self):
        # shell32 0x180012298 before InitProcessPriv: `mov r8b, r9b` is the last write of r8.
        text = ("   1800122d4:\t45 8a c1             \tmov    r8b,r9b\n"
                "   1800122d7:\tb9 0e 00 00 00       \tmov    ecx,0xe\n"
                "   1800122dc:\t40 88 7c 24 20       \tmov    BYTE PTR [rsp+0x20],dil\n"
                "   1800122e1:\t48 ff 15 38 a4 76 00 \trex.W call QWORD PTR [rip+0x76a438]        # 0x18077c720\n")
        listing = EV.parse_objdump(text)
        self.assertEqual((listing[-1].mnem, listing[-1].ops), ("call", ["QWORD PTR [rip+0x76a438]"]))
        self.assertEqual(EV.caller_write(listing, 0x1800122e8, "r8"), (8, 0x1800122d4))

    def test_a_byte_write_before_the_call_is_evidence(self):
        self.assertEqual(EV.caller_write(self.CALL, self.SITE, "rdx"), (8, 0x1003))
        self.assertEqual(EV.caller_write(insns((0x10, 4, "mov r8b, r9b"), (0x14, 5, "call 0x2000")), 0x19, "r8"),
                         (8, 0x10))
        # Through reads, a conditional branch and a narrow read-modify-write.
        listing = insns((0x10, 2, "mov dl, 1"), (0x12, 2, "test dl, dl"), (0x14, 2, "jne 0x40"),
                        (0x16, 3, "and dl, 1"), (0x19, 5, "call 0x2000"))
        self.assertEqual(EV.caller_write(listing, 0x1e, "rdx"), (8, 0x10))

    def test_no_evidence_from_a_wide_write_a_join_or_another_call(self):
        wide = insns((0x10, 2, "mov edx, eax"), (0x12, 5, "call 0x2000"))
        self.assertIsNone(EV.caller_write(wide, 0x17, "rdx"))
        # A branch target between the write and the call: another path reaches the call.
        join = insns((0x10, 2, "mov dl, 1"), (0x12, 2, "nop"), (0x14, 5, "call 0x2000"), (0x19, 2, "jmp 0x12"))
        self.assertIsNone(EV.caller_write(join, 0x19, "rdx"))
        clobbered = insns((0x10, 2, "mov dl, 1"), (0x12, 5, "call 0x3000"), (0x17, 5, "call 0x2000"))
        self.assertIsNone(EV.caller_write(clobbered, 0x1c, "rdx"))
        high = insns((0x10, 2, "mov dh, 1"), (0x12, 5, "call 0x2000"))
        self.assertIsNone(EV.caller_write(high, 0x17, "rdx"))
        self.assertIsNone(EV.caller_write(insns((0x10, 3, "mov dl, dil"), (0x13, 2, "jmp rax")), 0x15, "rdx"))

    def test_the_callees_first_use_decides(self):
        self.assertEqual(EV.callee_first_use(insns((0x2000, 3, "movzx edi, dl")), "rdx"), ("narrow", 8, 0x2000))
        self.assertEqual(EV.callee_first_use(insns((0x2000, 1, "push rbx"), (0x2001, 2, "test dl, dl")), "rdx"),
                         ("narrow", 8, 0x2001))
        self.assertEqual(EV.callee_first_use(insns((0x2000, 3, "cmp dl, 0x1")), "rdx"), ("narrow", 8, 0x2000))
        # The home-space spill of the whole register, a full copy, an address: wide.
        for asm in ("mov QWORD PTR [rsp+0x10], rdx", "mov rax, rdx", "mov eax, DWORD PTR [rdx+0x8]", "cqo"):
            self.assertEqual(EV.callee_first_use(insns((0x2000, 4, asm)), "rdx")[0], "wide", asm)
        # Straight code ends before any use: no evidence either way.
        self.assertIsNone(EV.callee_first_use(insns((0x2000, 2, "je 0x2010"), (0x2002, 3, "movzx edi, dl")), "rdx"))

    def test_evidence_combines_and_a_wide_callee_vetoes(self):
        caller = (8, 0x1003)
        self.assertEqual(EV.evidence(caller, ("narrow", 8, 0x2000), "rdx"),
                         {"bits": 8, "register": "rdx", "caller_write": "0x1003", "callee_read": "0x2000"})
        self.assertEqual(EV.evidence(caller, None, "rdx")["bits"], 8)
        self.assertEqual(EV.evidence(None, ("narrow", 16, 0x2000), "rdx")["bits"], 16)
        self.assertIsNone(EV.evidence(caller, ("wide", None, 0x2000), "rdx"))
        self.assertIsNone(EV.evidence(None, None, "rdx"))


class WidthAgreementInCompare(unittest.TestCase):
    TARGET = 0x2000
    SITE = 0x100B
    # The original's rdx holds a stack address with the byte written into its low bits.
    STACK_WITH_BYTE = (L.STK_ENTRY - 0x40) & ~0xFF

    def native(self, value, canon="stk"):
        return dict(run([(hex(self.TARGET), 8, [("0x5", 5), (canon, value)])]), sites={0: (self.SITE, False)})

    def text(self, value):
        return run([("@0", 2, [("0x5", 5), (hex(value), value)])])

    def compare(self, native, text, widths):
        agreed = []
        kind, detail = R.compare(native, text, FakeNames(), {0: f"fn:{self.TARGET:#x}"}, 0, frozenset(), widths,
                                 agreed)
        return kind, detail, agreed

    def test_a_byte_argument_agrees_at_its_width_with_evidence_and_is_reported(self):
        ev = {"bits": 8, "register": "rdx", "caller_write": "0x1003", "callee_read": "0x2000"}

        def widths(target, site, j):
            return ev if (target, site, j) == (self.TARGET, self.SITE, 1) else None
        kind, _, agreed = self.compare(self.native(self.STACK_WITH_BYTE), self.text(0), widths)
        self.assertIsNone(kind)
        self.assertEqual(agreed, [dict(ev, call=0, callee=f"fn:{self.TARGET:#x}", arg=1, site=hex(self.SITE))])
        # Without evidence the full register is compared: the same text disagrees.
        kind, _, agreed = self.compare(self.native(self.STACK_WITH_BYTE), self.text(0), None)
        self.assertEqual(kind, "mismatch_args")
        self.assertEqual(agreed, [])

    def test_high_bits_the_callee_reads_still_mismatch(self):
        # The callee reads all of rdx (evidence.ArgWidths gives None): a value that agrees
        # with the text only in its low byte still disagrees.
        value = 0x1122334455660201
        kind, _, agreed = self.compare(self.native(value, hex(value)), self.text(1), lambda *a: None)
        self.assertEqual(kind, "mismatch_args")
        self.assertEqual(agreed, [])

    def test_a_different_low_byte_or_a_wide_text_value_still_mismatches(self):
        ev = {"bits": 8, "register": "rdx", "caller_write": "0x1003", "callee_read": None}

        def widths(*_):
            return ev
        self.assertEqual(self.compare(self.native(self.STACK_WITH_BYTE | 1), self.text(0), widths)[0],
                         "mismatch_args")
        # The text claims a value wider than the byte: not agreement at 8 bits.
        self.assertEqual(self.compare(self.native(self.STACK_WITH_BYTE), self.text(0x100), widths)[0],
                         "mismatch_args")


class TailJumpFollowing(unittest.TestCase):
    """Which tail jumps of the original a text's comparison follows (replay.tails_to_follow)."""

    KNOWN = 0x1801F12FC   # shell32: 0x1805dcca0 adds 0x50 to rdx and jumps here
    INSIDE = 0x1801F1300  # an address that is no known entry

    def run_with(self, target, tail=True):
        native = dict(run([(hex(target), 8, [("0x0", 0)])]), sites={0: (L.TRAP_BASE, tail)})
        return {"native": [native], "defined": [0], "patches": [self.KNOWN, self.INSIDE]}

    def test_parse_output_reads_the_call_site_lines(self):
        out = R.parse_output("S ok\nE 0 0x1801f12fc 8 0x0/0\nC 0 3e60000000 1\nR 0 0\nH 0 0\n", 0, "")
        self.assertEqual(out["sites"], {0: (0x3E60000000, True)})

    def test_a_tail_jump_into_a_known_entry_the_text_does_not_name_is_followed(self):
        named = R.text_mentions(["return sub_180016908(rdx + 0x120); /* tail call */"], FakeNames())
        follow = R.tails_to_follow(self.run_with(self.KNOWN), {self.KNOWN}, set(), set(), named, FakeNames())
        self.assertEqual(follow, {self.KNOWN})

    def test_a_tail_jump_to_an_address_that_is_not_a_known_entry_is_not_followed(self):
        self.assertEqual(R.tails_to_follow(self.run_with(self.INSIDE), {self.KNOWN}, set(), set(), set(),
                                           FakeNames()), set())

    def test_a_text_that_names_the_entry_and_a_real_call_are_not_followed(self):
        named = R.text_mentions([f"return sub_{self.KNOWN:x}(rcx, rdx + 0x50);"], FakeNames())
        self.assertEqual(R.tails_to_follow(self.run_with(self.KNOWN), {self.KNOWN}, set(), set(), named,
                                           FakeNames()), set())
        self.assertEqual(R.tails_to_follow(self.run_with(self.KNOWN, tail=False), {self.KNOWN}, set(), set(),
                                           set(), FakeNames()), set())
        # Nor an entry known not to return.
        self.assertEqual(R.tails_to_follow(self.run_with(self.KNOWN), {self.KNOWN}, {self.KNOWN}, set(), set(),
                                           FakeNames()), set())


OBJDUMP = shutil.which("objdump")


@unittest.skipUnless(TOOLS and OBJDUMP, "needs clang, ld.lld, gcc and objdump on Linux x86-64")
class HarnessLimitsEndToEnd(unittest.TestCase):
    """The harness's call-site lines and the width evidence on real code (SysV: the
    second argument is rsi)."""

    SOURCE = r"""
__asm__(".text\n"
        ".globl takes_byte\n.type takes_byte,@function\ntakes_byte:\n movzbl %sil, %eax\n ret\n"
        ".size takes_byte, .-takes_byte\n"
        ".globl takes_full\n.type takes_full,@function\ntakes_full:\n mov %rsi, %rax\n ret\n"
        ".size takes_full, .-takes_full\n"
        ".globl to_byte\n.type to_byte,@function\nto_byte:\n push %rbx\n mov $1, %sil\n call takes_byte\n"
        " pop %rbx\n ret\n.size to_byte, .-to_byte\n"
        ".globl to_full\n.type to_full,@function\nto_full:\n push %rbx\n mov $1, %sil\n call takes_full\n"
        " pop %rbx\n ret\n.size to_full, .-to_full\n"
        ".globl tail_known\n.type tail_known,@function\ntail_known:\n add $0x10, %rsi\n jmp inner\n"
        ".size tail_known, .-tail_known\n"
        ".globl inner\n.type inner,@function\ninner:\n add $0x20, %rsi\n push %rbx\n call takes_byte\n"
        " pop %rbx\n ret\n.size inner, .-inner\n");
void _start(void) {}
"""
    RSI = 0x1122334455667700

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="native-replay-limits-"))
        src = cls.tmp / "t.c"
        src.write_text(cls.SOURCE)
        elf = cls.tmp / "t.elf"
        subprocess.run(["clang", "--target=x86_64-linux-gnu", "-O1", "-fno-pic", "-nostdlib", "-static",
                        "-fuse-ld=lld", "-Wl,--image-base=0x400000", str(src), "-o", str(elf)], check=True)
        cls.img = I.Image(str(elf))
        cls.image_file = cls.tmp / "image.bin"
        cls.img.write_image(cls.image_file)
        cls.tc = R.Toolchain(cls.tmp, os.environ.get("BENCH_CPU", "0"))
        cls.tc.harness("x86_64")
        cls.addr = {n: a for a, n in cls.img.symbols.items()}
        cls.widths = EV.ArgWidths(EV.Disassembler(cls.img), sorted(cls.img.starts), L.ARGS[L.ABI_SYSV])

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def native(self, name, patches):
        vector = {"args": [0, self.RSI] + [0] * 6, "buffers": bytes(L.BUF_COUNT * L.BUF_SIZE),
                  "call_return": 0, "kind": 3}
        run_file = self.tmp / f"{name}.run"
        R.write_run(run_file, L.ABI_SYSV, self.addr[name], False, vector, sorted(self.addr[p] for p in patches),
                    [], [])
        return self.tc.execute("x86_64", self.tc.native["x86_64"], self.image_file, run_file)

    def compare(self, native, callee):
        agreed = []
        # The text's own effects are the original's (only the call is under test here).
        text = dict(run([("@0", 2, [("0x0", 0), ("0x1", 1)])], ret=native["ret"]),
                    summary=native["summary"], diffs=native["diffs"])
        kind, _ = R.compare(native, text, FakeNames(), {0: f"fn:{self.addr[callee]:#x}"}, 0, frozenset(),
                            self.widths, agreed)
        return kind, agreed

    def test_a_byte_argument_to_a_byte_reading_callee_agrees_at_8_bits(self):
        out = self.native("to_byte", ["takes_byte"])
        self.assertEqual(out["status"], "ok")
        self.assertEqual(out["events"][0][2][1][1], self.RSI | 1)  # rsi's upper bits as the caller left them
        self.assertFalse(out["sites"][0][1])
        kind, agreed = self.compare(out, "takes_byte")
        self.assertIsNone(kind)
        self.assertEqual([(a["bits"], a["register"]) for a in agreed], [(8, "rsi")])
        self.assertEqual(agreed[0]["caller_write"], hex(self.addr["to_byte"] + 1))  # after push rbx
        self.assertEqual(agreed[0]["callee_read"], hex(self.addr["takes_byte"]))

    def test_a_callee_that_reads_the_whole_register_still_mismatches(self):
        out = self.native("to_full", ["takes_full"])
        kind, agreed = self.compare(out, "takes_full")
        self.assertEqual(kind, "mismatch_args")
        self.assertEqual(agreed, [])

    def test_a_tail_jump_is_marked_and_following_it_runs_the_entrys_body(self):
        trapped = self.native("tail_known", ["inner", "takes_byte"])
        self.assertEqual(trapped["status"], "ok")
        self.assertEqual([int(t, 16) for t, _, _ in trapped["events"]], [self.addr["inner"]])
        self.assertTrue(trapped["sites"][0][1])
        followed = self.native("tail_known", ["takes_byte"])
        self.assertEqual([int(t, 16) for t, _, _ in followed["events"]], [self.addr["takes_byte"]])
        self.assertFalse(followed["sites"][0][1])
        self.assertEqual(followed["events"][0][2][1][1], self.RSI + 0x30)


class ZwordTypeShim(unittest.TestCase):
    """shims/zword_types.h (generated by src/decompile/library_types/
    type_shim.rs) defines the library type names zword prints at the widths
    of the image's data model, under the harness's x86-64 Linux target. The
    expected sizes and signedness below are written by hand from the Windows
    data types reference (LLP64) and the LP64 System V / glibc types, not
    taken from the generator."""

    # name: (bytes, signed); None for a pointer.
    LLP64 = {"DWORD": (4, False), "LONG": (4, True), "ULONG": (4, False), "LRESULT": (8, True),
             "LONG_PTR": (8, True), "INT_PTR": (8, True), "WPARAM": (8, False), "LPARAM": (8, True),
             "UINT_PTR": (8, False), "ULONG_PTR": (8, False), "SIZE_T": (8, False), "BOOL": (4, True),
             "BOOLEAN": (1, False), "BYTE": (1, False), "WORD": (2, False), "UINT": (4, False),
             "HRESULT": (4, True), "NTSTATUS": (4, True), "WCHAR": (2, False), "wchar_t": (2, False),
             "HANDLE": (8, None), "HWND": (8, None), "HINSTANCE": (8, None), "HMODULE": (8, None),
             "LPVOID": (8, None), "LPCWSTR": (8, None), "LPWSTR": (8, None), "LPCSTR": (8, None)}
    LP64 = {"size_t": (8, False), "ssize_t": (8, True), "off_t": (8, True), "pid_t": (4, True),
            "wchar_t": (4, True), "FILE *": (8, None)}
    FLAGS = ["--target=x86_64-linux-gnu", "-fshort-wchar", "-ffreestanding", "-std=gnu11", "-fsyntax-only"]

    def includes(self):
        repo = HERE.parents[2]
        return ["-I", str(HERE / "harness"), "-I", str(repo / "include"), "-I", str(HERE / "shims")]

    def compile(self, source, *flags):
        if not shutil.which("clang"):
            self.skipTest("clang not installed")
        tmp = Path(tempfile.mkdtemp(prefix="zword-types-test-"))
        try:
            (tmp / "t.c").write_text(source)
            return subprocess.run(["clang", *self.FLAGS, *flags, *self.includes(), str(tmp / "t.c")],
                                  capture_output=True, text=True)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_header_compiles_with_its_own_checks_in_both_models(self):
        source = '#include "zr_runtime.h"\n#include "zword.h"\n#include "zword_types.h"\n'
        for model in (["-DZW_LLP64"], []):
            r = self.compile(source, "-DZW_TYPES_CHECK", *model)
            self.assertEqual(r.returncode, 0, f"{model}: {r.stderr[:2000]}")

    def test_key_names_have_the_documented_widths(self):
        for llp64, table in ((True, self.LLP64), (False, self.LP64)):
            lines = ['#include "zr_runtime.h"', '#include "zword.h"']
            if llp64:
                lines.append("#define ZW_LLP64 1")
            lines.append('#include "zword_types.h"')
            for i, (name, (size, signed)) in enumerate(table.items()):
                lines.append(f'_Static_assert(sizeof({name}) == {size}, "{name} size");')
                if signed is not None:
                    lines.append(f'_Static_assert((({name})-1 < ({name})0) == {int(signed)}, "{name} sign");')
            r = self.compile("\n".join(lines) + "\n")
            self.assertEqual(r.returncode, 0, f"llp64={llp64}: {r.stderr[:2000]}")

    def test_unit_with_library_types_translates_and_compiles(self):
        pe = ["uint64_t sub_1000(uint64_t rcx, uint64_t rdx) {",
              "    DWORD v1 = (DWORD)rcx;",
              "    HWND v2 = (HWND)rdx;",
              "    LRESULT v3 = (LRESULT)v1;",
              "    size_t v4 = (size_t)v3;",
              "    long v5 = (long)v1;",
              "    unsigned long v6 = (unsigned long)v1;",
              "    return v4 + (uint64_t)v2 + v5 + v6;",
              "}"]
        elf = ["uint64_t sub_1000(uint64_t rdi, uint64_t rsi) {",
               "    pid_t v1 = (pid_t)rdi;",
               "    FILE *v2 = (FILE *)rsi;",
               "    ssize_t v3 = (ssize_t)v1;",
               "    size_t v4 = (size_t)v3;",
               "    long v5 = (long)v1;",
               "    unsigned long v6 = (unsigned long)v1;",
               "    return v4 + (uint64_t)v2 + v5 + v6;",
               "}"]
        for abi, lines in ((L.ABI_MS, pe), (L.ABI_SYSV, elf)):
            unit = T.zword_unit(lines, abi, lambda n: "unresolved:" + n, set())
            self.assertIn('#include "zword_types.h"', unit.source)
            self.assertEqual("#define ZW_LLP64 1" in unit.source, abi == L.ABI_MS)
            if abi == L.ABI_MS:
                # LLP64: `long` is 32 bits; `long long` is left alone.
                self.assertIn("int32_t v5 = (int32_t)v1;", unit.source)
                self.assertIn("uint32_t v6 = (uint32_t)v1;", unit.source)
                self.assertIn("PE: `long` is 32 bits (LLP64)", unit.notes)
            else:
                self.assertIn("long v5 = (long)v1;", unit.source)
            r = self.compile(unit.source, "-w")
            self.assertEqual(r.returncode, 0, f"abi={abi}: {r.stderr[:2000]}\n{unit.source}")

    def test_headers_with_library_and_pointer_return_types_translate(self):
        # Zword's header returns any type it prints: a signed library type
        # (named-types layer), a narrower width, a pointer with no space
        # before a named definition.
        cases = ((L.ABI_MS, ["LRESULT sub_1000(HWND rcx, DWORD rdx) {", "    return (LRESULT)rdx;", "}"],
                  "LRESULT"),
                 (L.ABI_MS, ["uint32_t sub_1000(uint32_t rcx) {", "    return rcx;", "}"], "uint32_t"),
                 (L.ABI_SYSV, ["char *strchrnul_like(const char *rdi) {", "    return rdi;", "}"], "char *"),
                 (L.ABI_SYSV, ["size_t sub_1000(const char *rdi) {", "    return (size_t)rdi;", "}"],
                  "size_t"))
        for abi, lines, rtype in cases:
            unit = T.zword_unit(lines, abi, lambda n: "unresolved:" + n, set())
            self.assertIn(f"sizeof({rtype})", unit.source)
            # As replay.py compiles text (TEXT_FLAGS): an entry register is
            # converted to a pointer parameter.
            r = self.compile(unit.source, "-w", "-Wno-error=int-conversion")
            self.assertEqual(r.returncode, 0, f"{lines[0]}: {r.stderr[:2000]}\n{unit.source}")

    def test_landing_pad_definitions_compile_alongside_the_sampled_body(self):
        # The recorder still sees every call, including an identically named
        # external function. Only the sampled entry gets an invocation.
        body = ["uint64_t sub_1000(uint64_t x0) {",
                "    uint64_t v1 = landing_pad_1040(x0);",
                "    return v1;",
                "}"]
        pads = ["// landing pad 0x1040: cleanup code",
                "void landing_pad_1040(uint64_t x0) {",
                "    *(uint64_t*)x19 = 0;",
                "    Store::~Store(x21, x20);",
                "    _Unwind_Resume(x0);",
                "    __trap();",
                "}",
                "// landing pad 0x105c: cleanup code",
                "void landing_pad_105c(uint64_t x0) {",
                "    uint64_t v1 = x0;",
                "    _Unwind_Resume(v1);",
                "}"]
        unit = T.zword_unit(body + pads, L.ABI_A64, lambda n: n, {"_Unwind_Resume"})
        result = self.compile(unit.source)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(unit.callees, {0: "landing_pad_1040", 1: "Store::~Store", 2: "_Unwind_Resume"})
        self.assertIn("#define _Unwind_Resume(...) zr_call_exit(2,", unit.source)
        self.assertIn("\n".join(body), unit.source)
        cleanup = "\n".join(line for line in pads if not line.startswith("//"))
        self.assertIn(cleanup.replace("Store::~Store", "Store___Store").replace(
            "void landing_pad_", "void zw_landing_pad_"), unit.source)
        self.assertTrue(unit.source.endswith(T.return_bits_line("uint64_t") +
                                             T.wrapper("sub_1000", [("x0", "zr_u64")], "uint64_t", L.ABI_A64)))

    def test_llp64_long_rewrite_keeps_long_long_and_strings(self):
        text = 'long a; unsigned long b; long long c; unsigned long long d; long double e; f("long");'
        self.assertEqual(T.zword_llp64_longs(text),
                         'int32_t a; uint32_t b; long long c; unsigned long long d; long double e; f("long");')

    def test_target_layouts_are_complete_at_the_documented_offsets(self):
        # glibc's LP64 `struct passwd` and `struct group`, and Windows x64
        # `OBJECT_ATTRIBUTES` (0x30 bytes), written from their documentation.
        cases = ((False, ["sizeof(struct passwd) == 48", "__builtin_offsetof(struct passwd, pw_dir) == 32",
                          "__builtin_offsetof(struct passwd, pw_uid) == 16",
                          "sizeof(struct group) == 32", "__builtin_offsetof(struct group, gr_mem) == 24",
                          "sizeof(struct tm) == 56", "__builtin_offsetof(struct tm, tm_zone) == 48"]),
                 (True, ["sizeof(struct _OBJECT_ATTRIBUTES) == 0x30",
                         "__builtin_offsetof(struct _OBJECT_ATTRIBUTES, ObjectName) == 0x10",
                         "__builtin_offsetof(struct _RTL_CRITICAL_SECTION, SpinCount) == 0x20"]))
        for llp64, checks in cases:
            lines = ['#include "zr_runtime.h"', '#include "zword.h"']
            if llp64:
                lines.append("#define ZW_LLP64 1")
            lines.append('#include "zword_types.h"')
            lines += [f'_Static_assert({check}, "{i}");' for i, check in enumerate(checks)]
            r = self.compile("\n".join(lines) + "\n")
            self.assertEqual(r.returncode, 0, f"llp64={llp64}: {r.stderr[:2000]}")

    def test_an_array_at_a_fixed_address_is_a_pointer_to_it(self):
        lines = ["uint64_t sub_1000(uint64_t rdi) {",
                 "    extern uint64_t g_3000[];",
                 "    return g_3000[rdi];",
                 "}"]
        unit = T.zword_unit(lines, L.ABI_SYSV, lambda n: "unresolved:" + n, set())
        self.assertIn("#define g_3000 ((uint64_t*)0x3000ULL)", unit.source)
        self.assertNotIn("extern uint64_t g_3000[]", unit.source)
        r = self.compile(unit.source, "-w", "-Wno-error=int-conversion")
        self.assertEqual(r.returncode, 0, f"{r.stderr[:2000]}\n{unit.source}")


class KunaRules(unittest.TestCase):
    """translate_kuna.kuna_unit: generic_unit after Kuna's spelling rules and facts from its .h.
    The texts are written in the shape Kuna's decompile-project prints (tar, v1.1017)."""

    @staticmethod
    def shim():
        parts = [T.shim_names(str(HERE / "shims" / h)) for h in ("borer.h", "generic.h", "kuna.h")]
        return tuple(a | b | c for a, b, c in zip(*parts))

    def unit(self, lines, header, abi=L.ABI_SYSV):
        return TK.kuna_unit(lines, header, abi, lambda n: "unresolved:" + n, set(), self.shim(), lambda n: None)

    def test_header_facts_type_globals_and_narrow_call_results(self):
        header = {"types": "/* user-defined types */\ntypedef struct struct_3 struct_3;\n\nstruct struct_3 {\n"
                           "    long field_0x0;\n    char field_0x8;\n};\n",
                  "globals": {"dat_6b9e0": "char dat_6b9e0", "s_5c2e0": "char s_5c2e0[17]"},
                  "prototypes": {"sub_3a070": "bool", "sub_4b220": "void *", "sub_26760": "void"},
                  "multi_typed": {"dat_6b508": ["unsigned long", "unsigned long *"]}}
        lines = ["unsigned long sub_2d810(struct_3 *a0) // early-return",
                 "{",
                 "  long v1; // rax",
                 "  ",
                 "  if (dat_6b9e0) { // branch-flip",
                 "    dat_6b9e0 = '\\0';",
                 "    *dat_6b508 = 1;",
                 "  }",
                 "  if (!sub_3a070(0,s_5c2e0))",
                 "    v1 = (long)sub_4b220(a0->field_0x0) + a0->field_0x8;",
                 "  sub_26760(1);",
                 "  return v1;",
                 "}"]
        unit = self.unit(lines, header)
        src = unit.source
        self.assertIn('#include "generic.h"\n#include "kuna.h"\n', src)
        self.assertIn("struct struct_3 {", src)                       # the type block, because the text names struct_3
        self.assertIn("#define dat_6b9e0 (*(char*)0x6b9e0ULL)", src)   # the .h's declared type, at its address
        self.assertIn("#define dat_6b508 (*(unsigned long **)0x6b508ULL)", src)  # dereferenced: first pointer type listed
        self.assertIn("(dat_6b9e0) = '\\0';", src)                     # a use, not a declaration
        self.assertIn("(bool)(uint8_t)sub_3a070(0, ((char *)&DAT_5c2e0))", src)  # bool: the low byte; array: its address
        # a0->field_0x<offset> at the member types of Kuna's struct_3 (layout), not 64 bits each
        self.assertIn("((void *)sub_4b220((*(int64_t*)((char*)(uintptr_t)(a0) + (0)))))", src)
        self.assertIn("(*(int8_t*)((char*)(uintptr_t)(a0) + (8)))", src)
        self.assertNotIn("(void)sub_26760", src)                       # a void prototype is left alone
        self.assertEqual(unit.return_bits, 64)

    def test_function_pointer_and_array_pointer_types_are_respelled(self):
        lines = ["void sub_1a800(char (*a0)[16],void (*a1)(int,char *))",
                 "{",
                 "  void (*v6)(unsigned long,char *); // rdi",
                 "  ",
                 "  v6 = *(void (**)(unsigned long,char *))(a0[1] + 0x10);",
                 "  (*v6)(1,(char *)a0);",
                 "  return;",
                 "}"]
        unit = self.unit(lines, {})
        spaced = " ".join(unit.source.split())
        self.assertIn("typedef char kuna_arr16_char[16];", unit.source)
        self.assertIn("void sub_1a800(kuna_arr16_char * a0, code * a1)", spaced)
        self.assertIn("code *v6;", spaced)
        self.assertIn("*(code **)(a0[1] + 0x10)", spaced)

    def test_go_names_are_spelled_as_native_replay_sanitizes_symbols(self):
        lines = ["void go/build/constraint.appendSplitAnd(void *a0,unsigned long *a1)",
                 "{",
                 "  if (a0 == go:itab.*go/build/constraint.AndExpr,go/build/constraint.Expr)",
                 "    sync.(*Once).Do((int4 *)(a1 + 8),a0);",
                 "  return;",
                 "}"]
        unit = self.unit(lines, {}, abi=L.ABI_A64)
        self.assertEqual(unit.function, "go_build_constraint_appendSplitAnd")
        self.assertIn("go_itab__go_build_constraint_AndExpr_go_build_constraint_Expr", unit.source)
        self.assertIn("sync___Once__Do", unit.source)
        self.assertIn("(int4 *)(a1 + 8)", unit.source)

    def test_only_needed_definitions_register_like_names_and_keyword_members(self):
        header = {"types": "/* user-defined types */\ntypedef struct struct_1 struct_1;\ntypedef struct struct_2 struct_2;\n"
                           "\nstruct struct_1 {\n    struct_2 *kfield;\n    bool signed;\n};\n"
                           "\nstruct struct_2 {\n    long x;\n};\n"
                           "\nstruct struct_9 {\n    undefined_nonexistent y;\n};\n"}
        lines = ["unsigned long sub_43a70(struct_1 *a0)",
                 "{",
                 "  long v6; // x0",
                 "  ",
                 "  v6 = a0->signed;",
                 "  return v6 + a0->kfield->x;",
                 "}"]
        unit = self.unit(lines, header, abi=L.ABI_A64)
        src = unit.source
        self.assertIn("struct struct_1 {", src)
        self.assertIn("struct struct_2 {", src)              # named by struct_1's definition
        self.assertNotIn("struct_9", src)                    # named by nothing the text needs
        self.assertIn("bool signed_;", src)
        self.assertIn("kv_v6 = a0->signed_;", src)           # v6 is an AArch64 register name
        self.assertNotIn("zb_entry_reg(\"v6\")", src)

    def test_opaque_libc_types_get_layouts_only_in_the_generous_variant(self):
        header = {"types": "/* user-defined types */\ntypedef struct stat stat; /* opaque */\n"}
        lines = ["int sub_2a000(char *a0)", "{", "  stat v1;", "  ", "  return sub_8000(a0,&v1);", "}"]
        old = os.environ.pop("KUNA_LIBC_LAYOUTS", None)
        try:
            strict = self.unit(lines, header).source
            self.assertNotIn("struct stat {", strict)
            os.environ["KUNA_LIBC_LAYOUTS"] = "1"
            generous = self.unit(lines, header).source
            self.assertIn("struct stat {", generous)
            self.assertLess(generous.index("struct timespec {"), generous.index("struct stat {"))
            # Only ELF x86-64 gets glibc's layouts; CFStringRef is the same pointer everywhere.
            arm = self.unit(lines, header, abi=L.ABI_A64).source
            self.assertNotIn("struct stat {", arm)
            cf = self.unit(["void sub_1000(CFStringRef a0)", "{", "  sub_2000(a0);", "}"], {}, abi=L.ABI_A64)
            self.assertIn("typedef const struct __CFString *CFStringRef;", cf.source)
        finally:
            os.environ.pop("KUNA_LIBC_LAYOUTS", None)
            if old is not None:
                os.environ["KUNA_LIBC_LAYOUTS"] = old

    def test_pe_long_stays_borers_32_bit_rule_and_long_long_is_64(self):
        lines = ["long long sub_180001000(long a0,unsigned long long a1)", "{", "  return a0 + a1;", "}"]
        unit = self.unit(lines, {}, abi=L.ABI_MS)
        self.assertIn("int64_t sub_180001000(int a0, uint64_t a1)", " ".join(unit.source.split()))
        self.assertEqual(unit.return_bits, 64)


if __name__ == "__main__":
    unittest.main()
