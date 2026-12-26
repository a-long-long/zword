#!/usr/bin/env python3
"""Synthetic CLI replies and files. These tests never start an executable."""

from contextlib import redirect_stdout
from copy import deepcopy
from io import BytesIO, StringIO
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import kernel_receipt as k


def example(total=k.PAGE + 1, layout="fileset"):
    fields = dict(layout=layout, architecture="arm64e", status="partial")
    sha = "a" * 64
    path = str(Path.cwd() / "private" / "objects" / sha[:2] / sha / "input.bin")
    raw = dict(sha256=sha, size=512, path=path, decoded={"expanded_length": 512})
    common = dict(fields, raw_path=path, img4={"decoded": raw})
    table = dict(kind="chained", pointer_formats=["64_kernel_cache", "unknown"],
                 unsupported_formats=[99], slot_count=3, auth_count=2, external_count=0,
                 chains_cut=1, warnings=["private warning"])
    cache = dict(fields, file_size=512, image_count=total, kext_count=max(0, total - 1),
                 fixups=table)
    result = dict(kernelcache=cache, parts=[dict(status="unsupported", detail="private")])
    summary = dict(common, view="summary", result=result, analysis_status="partial",
                   analysis_reused=False)
    pages = {}
    for start in range(0, max(1, total), k.PAGE):
        end = min(start + k.PAGE, total)
        rows = []
        for i in range(start, end):
            fileset = layout == "fileset"
            evidence = "load_command" if fileset else (
                "convention", "merged_prelink", "header_scan", "prelink_info")[i]
            rows.append(dict(index=i, fileset_ordinal=i if fileset else None, kernel=i == 0,
                             bundle_id="com.apple.kernel" if i == 0 else "private",
                             evidence=evidence, status="complete"))
        page = dict(total=total, offset=start, returned=len(rows), rows=rows,
                    next_offset=end if end < total else None)
        pages[start] = deepcopy(dict(common, view="kexts", result=page))
    return summary, pages


class Receipts(unittest.TestCase):
    def test_private_fields_hidden_and_outcomes_distinct(self):
        summary, pages = example()
        pages[k.PAGE]["result"]["rows"][0]["status"] = "failed"
        report = k.structure(summary, pages.get, {})
        self.assertEqual(report["members"]["by_status"], {"complete": k.PAGE, "failed": 1})
        self.assertEqual(report["analysis_parts_by_status"], {"unsupported": 1})
        self.assertEqual(report["fixups"]["unsupported_formats"], [99])
        self.assertEqual(report["fixups"]["external_count"], 0)
        self.assertNotIn("member_tables", report["fixups"])
        self.assertNotIn("private", k.canonical(report))

    def test_invalid_pagination(self):
        for offset, key, value in [
            (0, "total", 1), (0, "offset", False), (0, "returned", 0), (0, "rows", []),
            (0, "next_offset", None), (0, "next_offset", 0), (0, "next_offset", k.PAGE + 1),
            (k.PAGE, "total", k.PAGE), (k.PAGE, "offset", 0), (k.PAGE, "returned", True),
            (k.PAGE, "rows", []), (k.PAGE, "next_offset", k.PAGE + 1),
        ]:
            with self.subTest(offset=offset, key=key, value=value):
                summary, pages = example()
                pages[offset]["result"][key] = value
                with self.assertRaises(k.Invalid):
                    k.structure(summary, pages.get, {})

    def test_member_order_identity_and_status(self):
        for field, value in [
            ("index", 0), ("fileset_ordinal", 0), ("kernel", True), ("kernel", 0),
            ("status", "private"), ("evidence", "header_scan"),
        ]:
            with self.subTest(field=field):
                summary, pages = example()
                pages[k.PAGE]["result"]["rows"][0][field] = value
                with self.assertRaises(k.Invalid):
                    k.structure(summary, pages.get, {})
        summary, pages = example()
        pages[k.PAGE]["img4"]["decoded"]["sha256"] = "b" * 64
        with self.assertRaises(k.Invalid):
            k.structure(summary, pages.get, {})

    def test_kernel_identity_even_when_the_count_matches(self):
        summary, pages = example(2)
        rows = pages[0]["result"]["rows"]
        rows[0]["kernel"], rows[1]["kernel"] = False, True
        with self.assertRaises(k.Invalid):
            k.structure(summary, pages.get, {})
        rows[0]["bundle_id"], rows[1]["bundle_id"] = "private", "com.apple.kernel"
        k.structure(summary, pages.get, {})
        rows[1]["bundle_id"] = "COM.APPLE.KERNEL"
        with self.assertRaises(k.Invalid):
            k.structure(summary, pages.get, {})
        rows[1]["kernel"] = False
        summary["result"]["kernelcache"]["kext_count"] = 2
        k.structure(summary, pages.get, {})
        summary, pages = example(2, "prelinked")
        rows = pages[0]["result"]["rows"]
        rows[1]["bundle_id"] = "com.apple.kernel"
        k.structure(summary, pages.get, {})
        rows[0]["bundle_id"] = "private"
        with self.assertRaises(k.Invalid):
            k.structure(summary, pages.get, {})

    def test_im4p_metadata_is_consistent_with_the_requested_store(self):
        summary, _ = example(1)
        store = Path.cwd() / "private"
        raw = summary["img4"]["decoded"]
        k.identity(summary, store)
        with self.assertRaises(k.Invalid):
            k.identity(summary, store / "different")
        for path in (store / "input.bin",
                     store / "objects" / "ab" / raw["sha256"] / "input.bin",
                     store / "objects" / "aa" / ("a" * 63 + "b") / "input.bin"):
            changed = deepcopy(summary)
            changed["raw_path"] = changed["img4"]["decoded"]["path"] = str(path)
            with self.assertRaises(k.Invalid):
                k.identity(changed, store)
        raw["decoded"]["expanded_length"] += 1
        with self.assertRaises(k.Invalid):
            k.identity(summary, store)
        raw["size"] = raw["decoded"]["expanded_length"] = k.MAX_IM4P_OUTPUT + 1
        with self.assertRaises(k.Invalid):
            k.identity(summary, store)
        del summary["img4"]
        summary["result"]["kernelcache"]["file_size"] = raw["size"]
        _, pages = example(1)
        del pages[0]["img4"]
        k.structure(summary, pages.get, raw)

    def test_analysis_status_accounts_for_every_part(self):
        summary, pages = example(1)
        summary["status"] = pages[0]["status"] = "complete"
        cache = summary["result"]["kernelcache"]
        cache.update(status="complete", fixups={"kind": "none"})
        k.structure(summary, pages.get, {})
        summary["result"]["parts"][0]["status"] = "complete"
        with self.assertRaises(k.Invalid):
            k.structure(summary, pages.get, {})
        summary["analysis_status"] = "complete"
        k.structure(summary, pages.get, {})
        summary["result"]["parts"][0]["status"] = "failed"
        with self.assertRaises(k.Invalid):
            k.structure(summary, pages.get, {})

    def test_prelinked_evidence_and_missing_tables(self):
        summary, pages = example(4, "prelinked")
        for kind in ("none", "unreadable"):
            summary["result"]["kernelcache"]["fixups"] = {"kind": kind}
            report = k.structure(summary, pages.get, {})
            self.assertEqual(report["fixups"], {"kind": kind})
            self.assertEqual(report["members"]["by_evidence"],
                             dict(merged_prelink=1, header_scan=1, prelink_info=1, convention=1))
            for field in ("auth_count", "chains_cut", "external_count", "slot_count"):
                with self.assertRaises(k.Invalid):
                    k.fixups(dict(status="partial", fixups={"kind": kind, field: 0}))

    def test_explicit_zero_and_invalid_counts(self):
        summary, pages = example(0)
        self.assertEqual(k.structure(summary, pages.get, {})["members"]["image_count"], 0)
        summary, pages = example(1, "standalone")
        del summary["img4"], pages[0]["img4"]
        table = dict(kind="threaded", chain_count=0, stride=4, slot_count=0, auth_count=0,
                     chains_cut=0)
        cache = summary["result"]["kernelcache"]
        cache["fixups"] = table
        report = k.structure(summary, pages.get, {"size": 512})
        self.assertIsNone(report["img4_decoded"])
        self.assertEqual(report["fixups"], table)
        with self.assertRaises(k.Invalid):
            k.structure(summary, pages.get, {"size": 513})
        for change in (dict(stride=0), dict(auth_count=1), dict(chain_count=False),
                       dict(chains_cut=-1), dict(slot_count=None), dict(slot_count=1),
                       dict(warnings=["warning"]), dict(chain_count=1, warnings=[]),
                       dict(chain_count=(4 << 20) + 1, slot_count=1),
                       dict(chain_count=1, slot_count=(16 << 20) + 1)):
            cache["fixups"] = dict(table, **change)
            with self.assertRaises(k.Invalid):
                k.fixups(cache)
        for change in (dict(chain_count=1, warnings=["overlap"]),
                       dict(chain_count=1, chains_cut=1),
                       dict(chain_count=4 << 20, slot_count=16 << 20)):
            k.fixups(dict(cache, fixups=dict(table, **change)))

    def test_duplicate_threaded_start_without_a_cut(self):
        summary, pages = example(1, "prelinked")
        cache = summary["result"]["kernelcache"]
        table = dict(kind="threaded", stride=4, chain_count=2, chains_cut=0,
                     slot_count=1, auth_count=1, warnings=["private duplicate start"])
        cache["fixups"] = table
        report = k.structure(summary, pages.get, {})
        self.assertEqual(report["fixups"]["warning_count"], 1)
        self.assertEqual(report["fixups"]["chains_cut"], 0)
        self.assertNotIn("private", k.canonical(report))
        self.assertNotIn("warnings", report["fixups"])
        for status in ("complete", "unsupported", "failed"):
            with self.assertRaises(k.Invalid):
                k.fixups(dict(cache, status=status))
        for warnings in (None, "private", [None]):
            table["warnings"] = warnings
            with self.assertRaises(k.Invalid):
                k.fixups(cache)
        table["warnings"] = []
        self.assertEqual(k.fixups(cache)["warning_count"], 0)
        del table["warnings"]
        self.assertNotIn("warning_count", k.fixups(cache))
        table["chains_cut"] = table["chain_count"] + 1
        with self.assertRaises(k.Invalid):
            k.fixups(cache)

    def test_reject_a_false_complete_summary_and_untrusted_format(self):
        summary, pages = example()
        cache = summary["result"]["kernelcache"]
        summary["status"] = cache["status"] = "complete"
        for reply in pages.values():
            reply["status"] = "complete"
        cache["fixups"]["chains_cut"] = 0
        with self.assertRaises(k.Invalid):
            k.structure(summary, pages.get, {})
        cache["fixups"].update(pointer_formats=["private"], unsupported_formats=[])
        with self.assertRaises(k.Invalid):
            k.structure(summary, pages.get, {})

    def test_chained_formats_limits_and_intel_metadata(self):
        summary, _ = example(1)
        cache = summary["result"]["kernelcache"]
        table = cache["fixups"]
        for change in (dict(slot_count=(64 << 20) + 1), dict(unsupported_formats=[]),
                       dict(unsupported_formats=[7, 99]), dict(unsupported_formats=[8]),
                       dict(unsupported_formats=[11]), dict(unsupported_formats=[12]),
                       dict(member_tables=1), dict(inferred_local_level=0)):
            with self.assertRaises(k.Invalid):
                k.fixups(dict(cache, fixups=dict(table, **change)))
        cache["architecture"] = "x86_64"
        table.update(pointer_formats=["x86_64_kernel_cache"], unsupported_formats=[],
                     slot_count=64 << 20, member_tables=1, inferred_local_level=1)
        k.fixups(cache)
        for change in (dict(member_tables=0), dict(inferred_local_level=2)):
            with self.assertRaises(k.Invalid):
                k.fixups(dict(cache, fixups=dict(table, **change)))

    def test_reopening_requires_the_same_result_and_reuse(self):
        first, _ = example()
        with self.assertRaises(k.Invalid):
            k.check_reopen(first, first)
        second = deepcopy(first)
        second["analysis_reused"] = True
        k.check_reopen(first, second)
        second["result"]["kernelcache"]["kext_count"] -= 1
        with self.assertRaises(k.Invalid):
            k.check_reopen(first, second)

    def test_invalid_json_and_cli_failure(self):
        self.assertEqual(k.canonical([[[True, 1]]]), "[[[true,1]]]")
        for invalid in [b'{"a": 2, "a": 3}', b'{"total": NaN}']:
            with self.assertRaises(k.Invalid):
                k.parse(invalid)
        for view in ("summary", "kexts"):
            with self.assertRaises(k.Invalid):
                k.response(1, b'{"status":"partial","message":"private"}', view, None)

    def test_bounded_cli_pipe_and_timeout(self):
        with patch.object(k, "MAX_REPLY", 8), patch.object(k.subprocess, "Popen") as start:
            child = start.return_value.__enter__.return_value
            child.poll.return_value = child.wait.return_value = 0
            child.stdout = BytesIO(bytes(8))
            self.assertEqual(k.invoke(["tool"]), (0, bytes(8)))
            child.kill.assert_not_called()
            child.stdout = BytesIO(bytes(32))
            with self.assertRaises(k.Invalid):
                k.invoke(["tool"])
            self.assertEqual(child.stdout.tell(), 9)
            child.kill.assert_called_once()
            child.kill.reset_mock()
            child.stdout = BytesIO()
            child.poll.return_value = None
            child.wait.side_effect = k.subprocess.TimeoutExpired("tool", 300)
            with self.assertRaises(k.subprocess.TimeoutExpired):
                k.invoke(["tool"])
            child.kill.assert_called_once()

    def test_collect_and_check(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            cli, file, receipt = base / "tool", base / "cache", base / "expected"
            cli.write_bytes(b"tool")
            file.write_bytes(b"input")
            version = (0, b"zword 1.2.3 (commit 0123456789ab, sample-target)")
            for status in ("unsupported", "failed", "error"):
                reply = k.canonical(dict(status=status, message="private")).encode()
                with patch.object(k, "invoke", side_effect=[version, (1, reply)]):
                    report = k.collect(cli, file)
                self.assertEqual(report["summary_status"], status)
                self.assertIsNone(report["structure"])
                self.assertNotIn("private", k.canonical(report))
            first, pages = example()
            replies = [first, pages[0], pages[k.PAGE], dict(first, analysis_reused=True)]
            queue = iter(replies * 3)

            def invoke(command):
                if command[1] == "--version":
                    return version
                reply = next(queue)
                raw = reply["img4"]["decoded"]
                sha = raw["sha256"]
                path = command[4] / "objects" / sha[:2] / sha / "input.bin"
                reply["raw_path"] = raw["path"] = str(path)
                return 0, k.canonical(reply).encode()

            argv = ["receipt", "--zword", str(cli), str(file)]
            out = StringIO()
            with patch.object(k, "invoke", side_effect=invoke) as calls, \
                    patch.object(sys, "argv", argv), redirect_stdout(out):
                k.main()
            self.assertEqual(calls.call_args_list[3].args[0][-4:],
                             ["--offset", str(k.PAGE), "--limit", str(k.PAGE)])
            self.assertEqual(k.parse(out.getvalue())["input"], k.digest(file))
            self.assertNotIn(str(base), out.getvalue())
            receipt.write_text(out.getvalue(), encoding="ascii")
            with patch.object(k, "invoke", side_effect=invoke), \
                    patch.object(sys, "argv", argv + ["--check", str(receipt)]), \
                    redirect_stdout(StringIO()):
                k.main()
                file.write_bytes(b"other")
                with self.assertRaisesRegex(SystemExit, "receipt mismatch"):
                    k.main()


if __name__ == "__main__":
    unittest.main()
