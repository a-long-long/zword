import json
from pathlib import Path
from struct import pack_into
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import UUID

import dyld_receipt as d


BASE = 0x180000000
SIZE = 0x4000


def cache(flags=0):
    buf = bytearray(2 * SIZE)
    buf[:16] = d.MAGIC
    buf[88:104] = bytes(range(16))
    pack_into("<II", buf, 16, 568, 2)
    pack_into("<Q", buf, 104, 2)
    pack_into("<QQ", buf, 224, BASE, 4 * SIZE)
    pack_into("<II", buf, 312, 640, 2)
    pack_into("<II", buf, 448, 1024, 2)
    pack_into("<II", buf, 512, 1280, 1)
    pack_into("<II", buf, 552, *d.CPU)
    pack_into("<QQ", buf, 1280, BASE + SIZE, SIZE)
    for i in range(2):
        row = (BASE + i * SIZE, SIZE, i * SIZE)
        pack_into("<3Q2I", buf, 568 + i * 32, *row, 3, 1)
        pack_into("<6Q2I", buf, 640 + i * 56, *row, 0, 0, 0x44 if i else flags, 3, 1)
        pack_into("<Q16xI", buf, 1024 + 32 * i, BASE + 4096 + 32 * i, 2048)
        pack_into("<3I", buf, 4096 + 32 * i, 0xFEEDFACF, *d.CPU)
    buf[2048:2056] = b"/secret\0"
    return buf


class TestReceipt(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.main = Path(folder.name).resolve() / "private"
        self.main.write_bytes(cache())
        self.tool = self.main.with_name("cli")
        self.tool.write_bytes(b"mock only")
        self.sha = d.digest(self.tool)["sha256"]
        self.info = dict(status="complete", architecture="arm64e.x1", base_address=hex(BASE),
                         issues=[], image_count=2, local_symbols={"status": "absent"},
                         files=[dict(source_index=0, role="main", size=2*SIZE, path=str(self.main),
                                     uuid=str(UUID(bytes=bytes(range(16)))))],
                         select_copies_into_store=dict(files=1, bytes=2*SIZE),
                         mappings=[dict(address=hex(BASE + i*SIZE), size=SIZE, file_offset=i*SIZE,
                                        source_index=0, initial_protection=1, slide_info=None)
                                   for i in range(2)],
                         tpro_mappings=dict(status="complete", count=1, table_file_offset=1280,
                             regions=[dict(unslid_address=BASE+SIZE, size=SIZE,
                                           backing=dict(source_index=0, file_offset=SIZE, flags=68))]))
        self.pages = [
            dict(status="complete", image_count=2, next_offset=1 if i == 0 else None,
                 images=[] if i == 2 else [dict(index=i, address=hex(BASE + 4096 + i*32),
                                                install_name="/secret")])
            for i in range(3)
        ]

    def invoke(self, args):
        self.assertEqual(args[0], self.tool)
        if args[1] == "--version":
            return 0, b"zword 0.0.0 (commit unknown, test)"
        self.assertEqual(args[1:3], ["dyld-cache", self.main])
        self.assertEqual(args[4], "--store")
        if args[3] == "info":
            return 0, json.dumps(self.info).encode()
        self.assertEqual(args[3], "images")
        self.assertEqual(args[8:], ["--limit", "1"])
        return 0, json.dumps(self.pages[int(args[7])]).encode()

    def collect(self):
        with patch.object(d, "PAGE", 1), patch.object(d, "invoke", self.invoke):
            return d.collect(self.tool, self.sha, self.main)

    def test_complete_and_no_paths(self):
        result = self.collect()
        self.assertEqual(result["structure"]["inventory"], dict(status="complete", declared=2,
            rows=2, pages=2, cpu_pairs_checked=2, terminal_checked=True))
        self.assertEqual(result["structure"]["tpro"]["backed_bytes"], SIZE)
        for term in ("private", "secret", str(self.main.parent), self.info["files"][0]["uuid"]):
            self.assertNotIn(term, json.dumps(result))

    def test_bad_pages(self):
        for i, change in [(0, dict(next_offset=True)), (0, dict(next_offset=None)),
                          (0, dict(images=[])), (1, dict(images=self.pages[0]["images"])),
                          (1, dict(image_count=3)), (2, dict(next_offset=3))]:
            with patch.dict(self.pages[i], change), self.assertRaises(d.Invalid):
                self.collect()
        for change in (dict(address="0x0"), dict(install_name="/wrong"), dict(index=False)):
            with patch.dict(self.pages[0]["images"][0], change), self.assertRaises(d.Invalid):
                self.collect()
        with patch.object(d, "MAX_INVENTORY_PATH_BYTES", 13), self.assertRaisesRegex(
                d.Invalid, "inventory path limit exceeded"):
            self.collect()

    def test_identity(self):
        for change in (dict(source_index=False), dict(path="other"), dict(uuid="wrong"),
                       dict(role="symbols"), dict(size=1)):
            with patch.dict(self.info["files"][0], change), self.assertRaises(d.Invalid):
                self.collect()
        for change in (dict(architecture="arm64e"), dict(image_count=1), dict(mappings=[])):
            with patch.dict(self.info, change), self.assertRaises(d.Invalid):
                self.collect()
        with patch.object(d, "invoke") as call:
            with self.assertRaises(d.Invalid):
                d.collect(self.tool, "0" * 64, self.main)
            call.assert_not_called()

    def test_exact_x1_signature(self):
        self.assertEqual(d.MAGIC, b"dyld_v1arm64ex1\0")
        for signature in (b"dyld_v1arm64e.x1", b"dyld_v1arm64ex1X"):
            buf = cache()
            buf[:16] = signature
            self.main.write_bytes(buf)
            with patch.object(d, "invoke") as call:
                with self.assertRaisesRegex(d.Invalid, "expected an arm64e"):
                    d.collect(self.tool, self.sha, self.main)
                call.assert_not_called()

    def test_bad_path_is_a_fixed_diagnostic(self):
        args = ["receipt", "--zword", str(self.tool), "--zword-sha256", self.sha, str(self.main)]
        for path in (None, 42, [], {"private": "file"}):
            with patch.dict(self.info["files"][0], path=path), patch.object(sys, "argv", args):
                with patch.object(d, "invoke", self.invoke), self.assertRaises(SystemExit) as error:
                    d.main()
            self.assertEqual(str(error.exception), "invalid source path")

    def test_changed_bytes_fail_check(self):
        reference = self.main.with_name("receipt.json")
        reference.write_text(json.dumps(self.collect()))
        buf = cache()
        buf[-1] = 1
        self.main.write_bytes(buf)
        args = ["receipt", "--zword", str(self.tool), "--zword-sha256", self.sha,
                "--check", str(reference), str(self.main)]
        with patch.object(d, "PAGE", 1), patch.object(d, "invoke", self.invoke), \
                patch.object(sys, "argv", args), self.assertRaisesRegex(SystemExit, "receipt mismatch"):
            d.main()

    def test_failed_info_and_interrupted_page(self):
        error = dict(status="failed", message="/private")
        replies = [(0, b"zword 0.0.0 (commit unknown, test)"), (1, json.dumps(error).encode())]
        with patch.object(d, "invoke", side_effect=replies):
            report = d.collect(self.tool, self.sha, self.main)
        self.assertIsNone(report["structure"])
        self.assertEqual(report["info_status"], "failed")
        self.assertNotIn("/private", json.dumps(report))
        for failed_at in range(3):
            def interrupted(args):
                if args[1] == "dyld-cache" and args[3] == "images" and int(args[7]) == failed_at:
                    return 1, json.dumps(error).encode()
                return self.invoke(args)

            with patch.object(d, "PAGE", 1), patch.object(d, "invoke", interrupted):
                result = d.collect(self.tool, self.sha, self.main)
            page = result["structure"]["inventory"]
            self.assertEqual(page["rows"], failed_at)
            self.assertEqual(page["status"], "failed")
            self.assertFalse(page["terminal_checked"])
            self.assertNotIn("/private", json.dumps(result))

    def test_partial_inventory(self):
        for count, issue in ((0, "no image inventory in this cache file"),
                             (1_000_001, "image count exceeds the inventory limit")):
            buf = cache()
            pack_into("<II", buf, 448, len(buf), count)
            self.main.write_bytes(buf)
            self.info.update(status="partial", issues=[issue], image_count=count)
            self.pages[0] = dict(status="partial", issues=[issue], image_count=count,
                                 images=[], next_offset=None)
            if count:
                with self.assertRaisesRegex(d.Invalid, "invalid image table extent"):
                    self.collect()
                length = len(buf) + 32 * count
                with self.main.open("r+b") as stream:
                    stream.truncate(length)
                self.info["files"][0]["size"] = length
                self.info["select_copies_into_store"]["bytes"] = length
            result = self.collect()["structure"]["inventory"]
            self.assertEqual(result, dict(status="partial", declared=count, pages=0,
                                          rows=0, cpu_pairs_checked=0, terminal_checked=False))
            for change in (dict(status="complete"), dict(next_offset=1), dict(images=[{}])):
                with patch.dict(self.pages[0], change), self.assertRaises(d.Invalid):
                    self.collect()
            with patch.dict(self.info, issues=["other"]), self.assertRaises(d.Invalid):
                self.collect()

    def test_partial_and_unrecognized_flags(self):
        self.main.write_bytes(cache(0x80))
        with self.assertRaises(d.Invalid):
            self.collect()
        self.info.update(status="partial", issues=[d.UNKNOWN_FLAGS])
        data = self.collect()["structure"]
        self.assertEqual(data["inventory"]["status"], "complete")
        self.assertEqual(data["mappings_with_unknown_flags"], 1)
        table = self.info["tpro_mappings"]
        row = table["regions"][0]
        row["backing"]["file_offset"] = 0
        with self.assertRaises(d.Invalid):
            self.collect()
        row["backing"] = None
        with self.assertRaises(d.Invalid):
            self.collect()
        table["status"] = "partial"
        self.info["issues"].append("TPRO range lacks an exact file-backed TPRO mapping in the supplied files")
        self.assertEqual(self.collect()["structure"]["tpro"]["backed"], 0)

    def test_missing_companions(self):
        buf = cache()
        pack_into("<II", buf, 392, 1500, 1)
        pack_into("<16sQ32s", buf, 1500, b"1"*16, 2*SIZE, b".01")
        buf[400:416] = b"2"*16
        self.main.write_bytes(buf)
        with self.assertRaises(d.Invalid):
            self.collect()
        self.info.update(status="partial", issues=[
            "subcache .01 is not present beside the main cache",
            "the .symbols file named by symbolFileUUID is not available: cache-local symbols are unavailable"])
        sources = self.collect()["sources"]
        self.assertEqual([s["source_index"] for s in sources], [0, 1, d.SYMBOLS])
        self.assertTrue(all(not s["admitted"] and s["sha256"] is None for s in sources[1:]))
        self.info["issues"][0] = "subcache .010 is not present beside the main cache"
        with self.assertRaisesRegex(d.Invalid, "missing companion diagnostic"):
            self.collect()
        self.main.with_suffix(".01").write_bytes(cache())
        self.info["issues"][0] = "subcache .010 was not used: wrong UUID"
        with self.assertRaisesRegex(d.Invalid, "missing companion diagnostic"):
            self.collect()
        self.info["issues"][0] = "subcache .01 was not used: wrong UUID"
        rejected = self.collect()["sources"][1]
        self.assertFalse(rejected["admitted"])
        self.assertIsNotNone(rejected["sha256"])
        pack_into("<32s", buf, 1524, b"./../other")
        self.main.write_bytes(buf)
        with self.assertRaises(d.Invalid):
            self.collect()

    def test_bad_references_do_not_open_adjacent_files(self):
        child = self.main.with_suffix(".01")
        child.write_bytes(cache())
        for offset, uid, delta in ((320, b"1"*16, SIZE), (1500, bytes(16), SIZE),
                                   (1500, b"1"*16, 0), (1500, b"1"*16, 4*SIZE)):
            buf = cache()
            pack_into("<II", buf, 392, offset, 1)
            pack_into("<16sQ32s", buf, offset, uid, delta, b".01")
            self.main.write_bytes(buf)
            with patch.object(d, "stamp", wraps=d.stamp) as inspected:
                with self.assertRaisesRegex(d.Invalid, "invalid subcache"):
                    self.collect()
                self.assertFalse(any(call.args[0] == child for call in inspected.call_args_list))

    def test_only_missing_data_can_explain_unmapped_images(self):
        buf = cache()
        buf[400:416] = b"2" * 16
        pack_into("<Q", buf, 1024, BASE + 2 * SIZE)
        self.pages[0]["images"][0]["address"] = hex(BASE + 2 * SIZE)
        self.main.write_bytes(buf)
        self.info.update(status="partial", issues=[
            "the .symbols file named by symbolFileUUID is not available: cache-local symbols are unavailable"])
        with self.assertRaisesRegex(d.Invalid, "unmapped images"):
            self.collect()
        self.main.with_suffix(".symbols").write_bytes(cache())
        self.info["issues"] = ["symbols file was not used: wrong UUID"]
        with self.assertRaisesRegex(d.Invalid, "unmapped images"):
            self.collect()
        pack_into("<II", buf, 392, 1500, 1)
        pack_into("<16sQ32s", buf, 1500, b"1" * 16, 2 * SIZE, b".01")
        self.main.write_bytes(buf)
        self.info["issues"].append("subcache .01 is not present beside the main cache")
        inventory = self.collect()["structure"]["inventory"]
        self.assertEqual((inventory["rows"], inventory["cpu_pairs_checked"]), (2, 1))

    def test_local_symbol_keys_and_bounds(self):
        buf = cache()
        pack_into("<QQ", buf, 72, 8192, 72)
        pack_into("<6I", buf, 8192, 0, 0, 0, 0, 24, 3)
        for i, key in enumerate((4096, 4096, (1 << 32) + 4096)):
            pack_into("<QII", buf, 8192 + 24 + 16*i, key, i, 0)
        self.main.write_bytes(buf)
        self.info["local_symbols"] = dict(status="available", file="main", images=2, entry_width=16)
        self.assertEqual(self.collect()["structure"]["local_symbols"]["images"], 2)
        with patch.dict(self.info["local_symbols"], images=3), self.assertRaises(d.Invalid):
            self.collect()
        with patch.object(d, "MAX_LOCAL_ENTRIES", 2), self.assertRaises(d.Invalid):
            self.collect()
        for offset, value in ((80, len(buf)), (8196, 5), (8204, 73), (8208, 25)):
            bad = bytearray(buf)
            pack_into("<I", bad, offset, value)
            self.main.write_bytes(bad)
            with self.assertRaisesRegex(d.Invalid, "invalid local symbols"):
                self.collect()

    def test_symbol_source_and_identity(self):
        buf = cache()
        buf[400:416] = b"2" * 16
        self.main.write_bytes(buf)
        sym = self.main.with_suffix(".symbols")
        buf[88:104] = b"2" * 16
        pack_into("<II", buf, 512, 0, 0)
        pack_into("<QQ", buf, 72, 8192, 48)
        pack_into("<6I", buf, 8192, 0, 0, 0, 0, 24, 1)
        sym.write_bytes(buf)
        self.info["files"].append(dict(source_index=d.SYMBOLS, role="symbols", size=len(buf),
                                       path=str(sym), uuid=str(UUID(bytes=b"2" * 16))))
        self.info["select_copies_into_store"].update(files=2, bytes=2 * len(buf))
        self.info["local_symbols"] = dict(status="available", file="symbols", images=1, entry_width=16)
        self.assertEqual(self.collect()["sources"][-1]["sha256"], d.digest(sym)["sha256"])
        with patch.dict(self.info["local_symbols"], file="main"), self.assertRaises(d.Invalid):
            self.collect()
        pack_into("<II", buf, 512, 1280, 1)
        sym.write_bytes(buf)
        with self.assertRaisesRegex(d.Invalid, "inconsistent companion TPRO status"):
            self.collect()
        with patch.dict(self.info, status="partial", issues=[d.EXTRA_TPRO]):
            self.assertEqual(self.collect()["info_status"], "partial")
        pack_into("<II", buf, 512, 0, 0)
        buf[88] = 0
        sym.write_bytes(buf)
        with self.assertRaises(d.Invalid):
            self.collect()

    def test_malformed_or_failed(self):
        for raw in (b'{"status":"ok","status":"error"}', b'NaN', b'[] trailing'):
            with self.assertRaises(ValueError):
                d.parse(raw)
        with patch.object(d, "MAX_REPLY", 8), self.assertRaises(d.Invalid):
            d.parse(b" " * 8 + b"0")
        with patch.object(d, "MAX_REPLY", 8), self.assertRaises(d.Invalid):
            d.invoke([sys.executable, "-c", "print('x' * 100000)"])
        for status in d.FAILURES:
            raw = json.dumps(dict(status=status, message="/private")).encode()
            self.assertEqual(d.response(1, raw)["status"], status)
            with self.assertRaises(d.Invalid):
                d.response(0, raw)


if __name__ == "__main__":
    unittest.main()
