"""Synthetic CLI replies. No executables or binary fixtures required."""

from copy import deepcopy
from hashlib import sha256
from contextlib import redirect_stdout
import io
from pathlib import Path
import random
import tempfile
import unittest
from unittest.mock import MagicMock, patch

import kernel_receipt as kernel
import kernel_sweep_receipt as sweep
from kernel_sweep_pages import MAX_ROWS


class Replies:
    def __init__(self, images=2, count=3, fileset=True):
        self.source = dict(size=images * 8192, sha256="a" * 64)
        layout = "fileset" if fileset else "prelinked"
        base = 1 << 63
        self.segment = dict(vmaddr=base, vmsize=self.source["size"], file_size=self.source["size"],
                            file_offset=0, initial_protection=5)
        cache = dict(status="complete", layout=layout, architecture="arm64",
                     image_count=images, kext_count=images if fileset else images - 1,
                     file_size=self.source["size"], top_segments=[self.segment], fixups=dict(kind="none"))
        self.summary = dict(status="complete", view="summary", layout=layout, architecture="arm64",
                            raw_path="private-input", analysis_reused=False, analysis_status="complete",
                            result=dict(parts=[dict(status="complete")], kernelcache=cache))
        self.members = []
        self.cold = dict(status="partial", collection_binary_id=self.source["sha256"],
                         images=images if fileset else 1, images_complete=0, kexts=[],
                         complete=0, partial=0, candidates=0, failed=0, pending=0)
        self.tables = {}
        self.commands = []
        for i in range(images):
            address = base + 8192 * i
            name = "private-member" + str(i)
            if not fileset and i == 0:
                name = "com.apple.kernel"
            self.members.append(dict(
                index=i, bundle_id=name, fileset_ordinal=i if fileset else None,
                kernel=not fileset and i == 0, status="complete", evidence=(
                    "load_command" if fileset else "merged_prelink" if i else "convention"),
                segments=[dict(start=hex(address), size=4096, executable=True)]))
            if not fileset and i:
                continue
            raw = self.source["sha256"]
            identity = sha256(b"ZWFSV001" + raw.encode() + i.to_bytes(8, "little")).hexdigest()
            ids = dict(binary_id=identity if fileset else raw, sweep_id="b"*64)
            totals = dict(complete=count-1, pending=0, partial=1, failed=0)
            self.cold["kexts"].append(dict(ids, bundle_id=name, status="partial",
                                           candidates=count, **totals))
            self.cold["candidates"] += count
            for key, value in totals.items():
                self.cold[key] += value
            state = dict(ids, status="partial", discovery_status="partial",
                         discovery_warnings=["private warning"],
                         candidate_count=count, unsupported=0, complete_zero_assumptions=1,
                         complete_under_assumptions=count-2, unexplored_range_count=1,
                         unexplored_bytes=4, decoded_bytes=4092, decoded_instructions=1023,
                         scanned_bytes=32, discovery_limits=dict(max_candidates=MAX_ROWS,
                             max_instructions=1 << 27, max_scan_bytes=1 << 29),
                         function_limits=dict(max_instructions=8192, max_blocks=2048), **totals)
            entries = []
            checks = []
            for j in range(count):
                location = address + j*4
                status = "partial" if j == 0 else "complete"
                candidate = dict(address=location, name="private-name",
                                 evidence=[dict(kind="macho_function_starts")])
                result = dict(address=location, status=status, graph_status="partial",
                              graph_artifact_id="c"*64, decompilation_status=status,
                              decompilation_artifact_id="d"*64, assumptions=int(j > 1))
                entries.append(dict(candidate=candidate, result=result))
                checks.append(dict(index=j, recorded_status=status, integrity="verified"))
            self.tables[ids["binary_id"]] = {
                "sweep-progress": state, "sweep-page": entries, "sweep-integrity": checks,
                "sweep-ranges": [dict(start=address, end=address+4)], "sweep-inline-data": [],
            }
        self.first = next(iter(self.tables.values()))

    def headers(self, outer, *subtypes):
        cache = self.summary["result"]["kernelcache"]
        cache.update(cpu_type=0x0100000c, cpu_subtype=outer, file_type=12)
        if outer & 0xff == 2:
            cache["architecture"] = self.summary["architecture"] = "arm64e"
        self.inspections = []
        for index, subtype in enumerate(subtypes):
            offset = (index + 1) * 4096
            entry = dict(ordinal=index, id=self.members[index]["bundle_id"], file_offset=offset)
            header = dict(cpu_type=0x0100000c, cpu_subtype=subtype, file_type=2,
                          file_offset=offset, header_and_commands_size=104,
                          little_endian=True, is_64_bit=True)
            self.inspections.append(dict(status="complete", entry=entry, header=header))

    def use_v2(self, index):
        row = self.cold["kexts"][index]
        table = self.tables.pop(row["binary_id"])
        raw = self.source["sha256"].encode("ascii")
        identity = sha256(b"ZWFSV002" + raw + index.to_bytes(8, "little")).hexdigest()
        row["binary_id"] = table["sweep-progress"]["binary_id"] = identity
        if row["sweep_id"] is not None:
            row["sweep_id"] = table["sweep-progress"]["sweep_id"] = "f" * 64  # v198
        self.tables[identity] = table

    def query(self, command, *args):
        self.commands.append((command, args))
        if command == "kernel-sweep":
            return dict(deepcopy(self.cold), elapsed_ms=len(self.commands))
        if command == "fileset-image":
            return deepcopy(self.inspections[int(args[1])])
        summary = deepcopy(self.summary)
        if command == "kernel" and args[1] == "summary":
            summary["analysis_reused"] = self.commands.count((command, args)) > 1
            return summary
        if command == "sweep-progress":
            return deepcopy(self.tables[args[0]][command])
        page = self.members if command == "kernel" else self.tables[args[0]][command]
        offset = int(args[-1])
        stop = offset + kernel.PAGE
        rows = deepcopy(page[offset:stop])
        result = dict(offset=offset, next_offset=stop if stop < len(page) else None)
        if command == "kernel":
            summary["view"] = "kexts"
            summary["result"] = dict(result, rows=rows, total=len(page), returned=len(rows))
            return summary
        result.update(binary_id=args[0], sweep_id=args[1])
        if command == "sweep-integrity":
            result["total"] = len(page)
        result["ranges" if command == "sweep-ranges" else "entries"] = rows
        return result

    def validate(self):
        return sweep.validate(self.query, self.source)


class TestReceipt(unittest.TestCase):
    def test_shared_profiles_and_multipage(self):
        data = Replies(2, 129)
        receipt = data.validate()
        totals = receipt["sweep"]["totals"]
        self.assertEqual((totals["complete"], totals["partial"]), (256, 2))
        self.assertEqual((totals["complete_zero_assumptions"], totals["complete_under_assumptions"]),
                         (2, 254))
        self.assertEqual(totals["complete_with_partial_graph"], 256)
        self.assertEqual(totals["gap_partial"], 2)
        self.assertEqual(totals["gap_function_starts"], 2)
        self.assertEqual(receipt["sweep"]["coverage"]["undecoded_executable_bytes"], 8200)
        self.assertEqual(receipt["sweep"]["coverage"]["unassigned_executable_bytes"], 16384)
        self.assertNotIn("private", kernel.canonical(receipt))
        self.assertEqual(len([c for c, _ in data.commands if c == "sweep-integrity"]), 4)
        self.assertEqual(Replies(129).validate()["sweep"]["images"], 129)

    def test_prelinked_single_identity(self):
        result = Replies(2, fileset=False).validate()
        self.assertEqual(result["structure"]["members"]["image_count"], 2)
        self.assertEqual(result["sweep"]["images"], 1)

    def test_mixed_fileset_versions(self):
        data = Replies(4)
        data.headers(0xc000000c, 0xc000000c, 0xc0000002, 0x102, 2)
        data.use_v2(1)
        data.use_v2(3)
        receipt = data.validate()
        self.assertEqual(receipt["reopened_sweeps"], 4)
        self.assertNotIn("private", kernel.canonical(receipt))
        self.assertEqual([args for cmd, args in data.commands if cmd == "fileset-image"],
                         [(data.source["sha256"], str(i)) for i in range(4)])
        # Even internally consistent progress and pages cannot change the descriptor version.
        for index, subtype in ((0, 2), (1, 12), (2, 0x80000002), (3, 0x102)):
            header = data.inspections[index]["header"]
            old = header["cpu_subtype"]
            header["cpu_subtype"] = subtype
            with self.subTest(index=index), self.assertRaisesRegex(kernel.Invalid, "wrong binary ID"):
                data.validate()
            header["cpu_subtype"] = old

    def test_sweep_id_cannot_mix_descriptor_versions(self):
        for index in (0, 1):
            data = Replies(2)
            data.headers(12, 12, 2)
            data.use_v2(1)
            rows = data.cold["kexts"]
            row = rows[index]
            progress = data.tables[row["binary_id"]]["sweep-progress"]
            row["sweep_id"] = progress["sweep_id"] = rows[1-index]["sweep_id"]
            with self.subTest(index=index), self.assertRaisesRegex(
                    kernel.Invalid, "sweep ID reused across descriptor versions"):
                data.validate()

    def test_selected_header_span(self):
        data = Replies(1)
        data.headers(12, 2)
        data.use_v2(0)
        image = data.inspections[0]
        header = image["header"]
        size = data.source["size"]
        end = size - header["header_and_commands_size"]
        image["entry"]["file_offset"] = header["file_offset"] = end
        self.assertEqual(data.validate()["reopened_sweeps"], 1)
        for offset, span in ((0, 104), (size + 1, 104), (end + 1, 104), (end, 112),
                             (32, 0), (32, 96), (32, True), (32, 105), (32, 1 << 64)):
            image["entry"]["file_offset"] = header["file_offset"] = offset
            header["header_and_commands_size"] = span
            with self.subTest(offset=offset, span=span), self.assertRaises(kernel.Invalid):
                data.validate()

    def test_legacy_and_unaffected_fileset_ids(self):
        legacy = Replies().validate()
        for outer in (None, 0, 2, 0x80000002, 0xc000010c, 12):
            data = Replies()
            if outer is not None:
                data.headers(outer, 2, 0xc000000c)
            if outer == 12:  # Intel with the same numeric subtype as ARM64 x1.
                data.summary["architecture"] = "x86_64"
                data.summary["result"]["kernelcache"].update(cpu_type=0x01000007, architecture="x86_64")
            expected = deepcopy(legacy)
            expected["structure"]["architecture"] = data.summary["architecture"]
            self.assertEqual(data.validate(), expected)
            data.use_v2(1)
            with self.subTest(outer=outer), self.assertRaisesRegex(kernel.Invalid, "wrong binary ID"):
                data.validate()
            self.assertFalse(any(cmd == "fileset-image" for cmd, _ in data.commands))

    def test_invalid_fileset_cpu_evidence(self):
        for key, value in (("cpu_type", None), ("cpu_subtype", None), ("cpu_subtype", True),
                           ("cpu_subtype", 1 << 32), ("file_type", 2), ("cpu_type", 0x01000007)):
            data = Replies(1)
            data.headers(12, 12)
            cache = data.summary["result"]["kernelcache"]
            if value is None:
                del cache[key]
            else:
                cache[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(kernel.Invalid):
                data.validate()
        for part, changes in (
            (None, dict(status="partial")), (None, dict(header=None)),
            ("entry", dict(ordinal=False)), ("entry", dict(id="other")),
            ("header", dict(cpu_type=0x01000007)), ("header", dict(cpu_subtype=-1)),
            ("header", dict(cpu_subtype=1 << 32)), ("header", dict(cpu_subtype=True)),
            ("header", dict(file_offset=32)), ("header", dict(file_type=12)),
            ("header", dict(is_64_bit=1)), ("header", dict(little_endian=False)),
        ):
            data = Replies(1)
            data.headers(12, 2)
            data.use_v2(0)
            image = data.inspections[0]
            (image[part] if part else image).update(changes)
            with self.subTest(part=part, changes=changes), self.assertRaises(kernel.Invalid):
                data.validate()

    def test_fileset_version_checked_even_when_sweep_fails(self):
        data = Replies(1)
        data.headers(12, 2)
        row = data.cold["kexts"][0]
        row.update(sweep_id=None, status="failed", error="private")
        for r in (row, data.cold):
            r.update(candidates=0, complete=0, partial=0)
        with self.assertRaisesRegex(kernel.Invalid, "wrong binary ID"):
            data.validate()
        data.use_v2(0)
        self.assertEqual(data.validate()["sweep"]["images_without_sweep"], {"sweep_failed": 1})
        row["binary_id"] = None
        data.inspections.clear()
        self.assertEqual(data.validate()["sweep"]["images_without_sweep"], {"selection_failed": 1})

    def test_terminal(self):
        for status in ("failed", "unsupported", "error"):
            reply = dict(status=status, message="private-path")
            receipt = sweep.validate(lambda *args: reply, {})
            self.assertEqual(receipt["sweep_status"], status)
            self.assertTrue(receipt["repeated_response_matched"])
            self.assertEqual(receipt["reopened_sweeps"], 0)
            self.assertIsNone(receipt["sweep"])
            self.assertNotIn("private", kernel.canonical(receipt))

    def test_selection_failure(self):
        data = Replies(1)
        row = data.cold["kexts"][0]
        row.update(binary_id=None, sweep_id=None, status="failed", error="private")
        for r in (row, data.cold):
            r.update(candidates=0, complete=0, partial=0)
        receipt = data.validate()
        self.assertEqual(receipt["reopened_sweeps"], 0)
        result = receipt["sweep"]
        self.assertEqual(result["images_without_sweep"], {"selection_failed": 1})
        self.assertIsNone(result["coverage"])
        self.assertIsNone(result["totals"])

    def test_failed_and_unsupported(self):
        data = Replies(1)
        for row in (data.cold, data.cold["kexts"][0]):
            row.update(complete=0, failed=2)
        data.first["sweep-progress"].update(complete=0, failed=1, unsupported=1,
            complete_zero_assumptions=0, complete_under_assumptions=0)
        for i, status in enumerate(("failed", "unsupported"), 1):
            data.first["sweep-page"][i]["result"].update(status=status, error="private",
                decompilation_status=None, decompilation_artifact_id=None)
            data.first["sweep-integrity"][i]["recorded_status"] = status
        result = data.validate()["sweep"]["totals"]
        self.assertEqual((result["failed"], result["unsupported"]), (1, 1))

    def test_pending_integrity(self):
        data = Replies(1)
        for r in (data.cold, data.cold["kexts"][0], data.first["sweep-progress"]):
            r.update(status="in_progress", pending=1, partial=0)
        data.first["sweep-page"][0]["result"] = None
        data.first["sweep-integrity"][0].update(integrity="pending", recorded_status=None)
        self.assertEqual(data.validate()["sweep"]["totals"]["gap_pending"], 1)

    def test_inline_data(self):
        data = Replies(1)
        address = data.first["sweep-ranges"][0]["start"]
        data.first["sweep-progress"]["inferred_macho_data_count"] = 1
        item = dict(address=hex(address+32), data_address=hex(address+32), data_bytes=8,
                    witness_address=hex(address+64), witness_bytes="1"*64,
                    entry_source_index=0, witness_source_index=0, entry_file_offset=32,
                    witness_file_offset=64,
                    entry_bytes=[1, 0, 0, 0], kind="signed_relative_dispatch_slot")
        data.first["sweep-inline-data"].append(item)
        self.assertEqual(data.validate()["sweep"]["totals"]["inline_records"], 1)
        for fields in (dict(witness_file_offset=(1 << 64)-32), dict(entry_file_offset=(1 << 64)-4),
                       dict(address=hex(address+33)), dict(witness_address=hex(address+65)),
                       dict(witness_bytes="1"*104,kind="fixed_size_literal_read")):
            data.first["sweep-inline-data"] = [dict(item, **fields)]
            with self.subTest(fields=fields), self.assertRaises(kernel.Invalid):
                data.validate()
        data.first["sweep-inline-data"] = [item]
        item.update(address=hex(address), data_address=hex(address))
        with self.assertRaises(kernel.Invalid):
            data.validate()

    def test_reject_corruption(self):
        with self.assertRaises(kernel.Invalid):
            sweep.validate(lambda *args: ["private-path"], {})
        for command, changes in (
            ("kernel-sweep", dict(collection_binary_id="0"*64)),
            ("kernel-sweep", dict(images_complete=2)), ("kernel-sweep", dict(candidates=True)),
            ("sweep-progress", dict(binary_id="1"*64)), ("sweep-progress", dict(status="complete")),
            ("sweep-progress", dict(candidate_count=MAX_ROWS+1)),
            ("sweep-progress", dict(decoded_instructions=0)),
            ("sweep-progress", dict(discovery_scope="invalid")),
            ("sweep-progress", dict(scanned_bytes=(1 << 29)+1)),
            ("sweep-progress", dict(function_limits=dict(max_instructions=250001, max_blocks=5))),
            ("sweep-progress", dict(unexplored_bytes=2)), ("sweep-progress", dict(decoded_bytes=4096)),
            ("sweep-progress", dict(complete_zero_assumptions=False)),
            ("sweep-progress", dict(complete_under_assumptions=0)),
            ("sweep-page", dict(offset=False)), ("sweep-page", dict(next_offset=0)),
            ("sweep-page", dict(entries=[])), ("sweep-page", dict(sweep_id="f"*64)),
            ("sweep-integrity", dict(total=4)), ("sweep-integrity", dict(entries=[])),
            ("sweep-ranges", dict(ranges=[dict(start=4,end=8)])),
        ):
            data = Replies(1)

            def query(cmd, *args):
                result = data.query(cmd, *args)
                if cmd == command:
                    result.update(changes)
                return result

            with self.subTest(command=command, fields=list(changes)), self.assertRaises(kernel.Invalid):
                sweep.validate(query, data.source)

    def test_bad_row_or_gap(self):
        for mutation in (
            lambda d: d.cold["kexts"][0].update(binary_id="0"*64),
            lambda d: d.cold["kexts"][0].update(bundle_id="wrong member"),
            lambda d: d.first["sweep-integrity"][1].update(recorded_status="partial"),
            lambda d: d.first["sweep-integrity"][1].update(integrity="legacy"),
            lambda d: d.first["sweep-integrity"][1].update(index=0),
            lambda d: d.first["sweep-page"][1]["candidate"].update(address=0),
            lambda d: d.first["sweep-page"][1]["result"].update(address=0),
            lambda d: d.first["sweep-page"][1]["result"].update(assumptions=False),
            lambda d: d.first["sweep-page"][1]["result"].update(assumptions=-1),
            lambda d: d.first["sweep-page"][1]["result"].update(graph_artifact_id="not an ID"),
            lambda d: d.first["sweep-ranges"][0].update(end=1),
            lambda d: d.segment.update(file_offset=1),
        ):
            data = Replies()
            mutation(data)
            with self.subTest(mutation=mutation), self.assertRaises(kernel.Invalid):
                data.validate()

    def test_reopen_and_page_order(self):
        data = Replies()
        def query(cmd, *args):
            reply = data.query(cmd, *args)
            if len(data.commands) == 2:
                reply["kexts"][0]["partial"] += 1
            return reply
        with self.assertRaises(kernel.Invalid):
            sweep.validate(query, data.source)
        data = Replies(1, 129)
        data.first["sweep-page"][128] = data.first["sweep-page"][127]
        with self.assertRaises(kernel.Invalid):
            data.validate()
        data = Replies(1)
        data.first["sweep-progress"].update(unexplored_range_count=2, unexplored_bytes=8,
                                            decoded_bytes=4088)
        data.first["sweep-ranges"] *= 2
        with self.assertRaises(kernel.Invalid):
            data.validate()

    def test_cli_and_no_reply_path_access(self):
        data = Replies(1)
        data.headers(0, 2)
        with tempfile.TemporaryDirectory() as temp:
            cli, file = Path(temp)/"program", Path(temp)/"input"
            cli.write_text("placeholder")
            file.write_text("private")
            raw = data.source
            version = "1.2.3"

            def invoke(argv):
                self.assertEqual(argv[0], cli.resolve())
                if argv[1] == "--version":
                    return 0, f"zword {version} (commit unknown, example)".encode()
                self.assertEqual(argv[-2], "--store")
                cmd = argv[1]
                if cmd.startswith("kernel"):
                    self.assertEqual(argv[2], file.resolve())
                args = argv[3:-2] if cmd.startswith("kernel") else argv[2:-2]
                if cmd == "kernel-sweep":
                    self.assertEqual(args, ["--workers", "1"])
                path = str(argv[-1]/"objects"/"aa"/raw["sha256"]/"input.bin")
                data.summary.update(raw_path=path, img4=dict(decoded=dict(raw, path=path)))
                return 0, kernel.canonical(data.query(cmd, *args)).encode()

            with patch.object(kernel, "invoke", invoke), patch.object(sweep, "run_sweep", invoke):
                report = sweep.collect(cli, file)
                self.assertEqual(report["input"], kernel.digest(file))
                self.assertNotIn("private", kernel.canonical(report))
                with self.assertRaises(kernel.Invalid):
                    sweep.collect(file, file)
                data = Replies(1)
                for version in ("0.2.4", "0.2.10", "1.0.0"):
                    with self.subTest(version=version), self.assertRaisesRegex(
                            kernel.Invalid, "missing fileset CPU"):
                        sweep.collect(cli, file)
                version = "0.2.3"
                self.assertEqual(sweep.collect(cli, file)["sweep"], report["sweep"])
                data.headers(0x8000000c, 2)
                with self.assertRaisesRegex(kernel.Invalid, "wrong binary ID"):
                    sweep.collect(cli, file)
                data.use_v2(0)
                self.assertEqual(sweep.collect(cli, file)["reopened_sweeps"], 1)
                version = "0.2.4"
                self.assertEqual(sweep.collect(cli, file)["reopened_sweeps"], 1)

    def test_limited_sweep_output(self):
        process = MagicMock(stdout=io.BytesIO(b"x"*33))
        process.poll.return_value = None
        stub = MagicMock()
        stub.__enter__.return_value = process
        with patch.object(sweep, "MAX_REPLY", 32), patch.object(sweep.subprocess, "Popen", return_value=stub):
            with self.assertRaises(kernel.Invalid):
                sweep.run_sweep(["synthetic"])
        process.kill.assert_called_once_with()

    def test_receipt_comparison_ignores_only_metrics(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)/"sample.json"
            report = Replies(1).validate()
            path.write_text(kernel.canonical(dict(report, cold_metrics={"example": 1})))
            argv = ["receipt", "--zword", "unused", "--check", str(path), "unused-input"]
            with patch.object(sweep.sys, "argv", argv), redirect_stdout(io.StringIO()), \
                    patch.object(sweep, "collect", return_value=report) as collect:
                sweep.main()
                self.assertIs(collect.call_args.args[-1], False)
                path.write_text(kernel.canonical(dict(report, reopened_sweeps=0)))
                with self.assertRaisesRegex(SystemExit, "receipt mismatch"):
                    sweep.main()

    def test_budget_and_overlap_checks(self):
        data = Replies(2)
        second = list(data.tables.values())[1]
        second["sweep-progress"]["function_limits"]["max_blocks"] -= 1
        with self.assertRaises(kernel.Invalid):
            data.validate()
        data = Replies(2)
        data.members[0]["segments"][0]["size"] = 8196
        with self.assertRaisesRegex(kernel.Invalid, "overlapping"):
            data.validate()

    def test_comparable_digests(self):
        before = Replies(1).validate()["sweep"]["sha256"]
        data = Replies(1)
        data.cold["kexts"][0]["sweep_id"] = "e"*64
        data.first["sweep-progress"]["sweep_id"] = "e"*64
        after = data.validate()["sweep"]["sha256"]
        self.assertNotEqual(before["members"], after["members"])
        for field in ("addresses", "outcomes", "ranges"):
            self.assertEqual(before[field], after[field])
        data = Replies(1)
        result = data.first["sweep-page"][1]["result"]
        result["graph_artifact_id"] = "e"*64
        changed = data.validate()["sweep"]["sha256"]
        self.assertNotEqual(before["results"], changed["results"])
        self.assertEqual(before["outcomes"], changed["outcomes"])

    def test_zero_counts_are_checked(self):
        for command in ("sweep-page", "sweep-integrity", "sweep-ranges", "sweep-inline-data"):
            data = Replies(1)
            for row in (data.cold, data.cold["kexts"][0]):
                row.update(candidates=0, complete=0, partial=0)
            data.first["sweep-progress"].update(candidate_count=0, complete=0, partial=0,
                complete_zero_assumptions=0, complete_under_assumptions=0,
                unexplored_bytes=0, unexplored_range_count=0)
            for key in data.first:
                if key != "sweep-progress":
                    data.first[key] = []
            self.assertEqual(data.validate()["reopened_sweeps"], 1)
            data.first[command] = [{}]
            with self.subTest(command=command), self.assertRaises(kernel.Invalid):
                data.validate()

    def test_extent_union_and_gaps(self):
        rng = random.Random(39)
        for _ in range(100):
            data = Replies(1, 12)
            rows = data.first["sweep-page"]
            base = rows[0]["candidate"]["address"]
            points = set()
            missing = 0
            for row in rows:
                start = row["candidate"]["address"]
                if rng.randrange(5) == 0:
                    missing += 1
                    continue
                end = start + 4 * rng.randrange(1, 11)
                row["candidate"]["extent"] = dict(end=end)
                points.update(range(start, end))
            positions = sorted(rng.sample(range(25), rng.randrange(25)))
            gaps = [dict(start=base+4*i, end=base+4*i+4) for i in positions]
            gap_points = {v for gap in gaps for v in range(gap["start"], gap["end"])}
            data.first["sweep-ranges"] = gaps
            data.first["sweep-progress"].update(unexplored_range_count=len(gaps),
                unexplored_bytes=len(gap_points), decoded_bytes=4096-len(gap_points),
                decoded_instructions=1024-len(gaps))
            result = data.validate()["sweep"]
            self.assertEqual(result["totals"]["candidates_without_extent"], missing)
            self.assertEqual(result["totals"]["extent_bytes"], len(points))
            self.assertEqual(result["totals"]["extent_gap_bytes"], len(points & gap_points))
            self.assertEqual(result["coverage"]["unassigned_executable_bytes"], 8192-len(points))
            self.assertEqual(result["coverage"]["decoded_outside_extent_bytes"],
                             4096-len(points | gap_points))


if __name__ == "__main__":
    unittest.main()
