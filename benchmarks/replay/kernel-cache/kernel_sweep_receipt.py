#!/usr/bin/env python3
"""Record or check an unfiltered Apple kernelcache sweep using a trusted Zword CLI."""

import argparse
from collections import Counter
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

import kernel_receipt as kernel
from kernel_receipt import MAX_IMAGES, MAX_REPLY, PAGE, canonical, number, parse, require
from kernel_sweep_pages import (
    MAX_SEGMENTS, MAX_TOTAL, OUTCOMES, append, contains, hashes, hexadecimal, identifier,
    length, recount, union,
)


CPU_TYPE_ARM64 = 0x0100000c
CPU_TYPE_X86_64 = 0x01000007
MH_FILESET = 0xc
U32_MAX = (1 << 32) - 1


def x1_fileset(cache, require_cpu):
    # Released CLIs before 0.2.4 omitted both fields and always used V1.
    # Development builds can report both before the package version changes.
    if "cpu_type" not in cache and "cpu_subtype" not in cache:
        require(not require_cpu or cache["layout"] != "fileset", "missing fileset CPU")
        return False
    cpu = number(cache.get("cpu_type"), U32_MAX)
    subtype = number(cache.get("cpu_subtype"), U32_MAX)
    require(cache["layout"] == "fileset" and number(cache.get("file_type"), U32_MAX) == MH_FILESET,
            "unexpected fileset CPU")
    # The summary architecture label uses only the low byte of the ARM subtype.
    arm = "arm64e" if subtype & 0xff == 2 else "arm64"
    require((cpu == CPU_TYPE_ARM64 and cache["architecture"] == arm)
            or (cpu == CPU_TYPE_X86_64 and cache["architecture"] == "x86_64"),
            "inconsistent fileset CPU")
    return cpu == CPU_TYPE_ARM64 and subtype & 0xffffff == 12


def arm64e_member(query, parent, size, index, bundle):
    # Inspect the collection by its validated ID, independently of the swept view.
    image = query("fileset-image", parent, str(index))
    require(type(image) is dict and image.get("status") == "complete", "incomplete fileset image")
    entry, header = image.get("entry"), image.get("header")
    require(type(entry) is dict and number(entry.get("ordinal")) == index
            and entry.get("id") == bundle, "wrong fileset entry")
    require(type(header) is dict and header.get("little_endian") is True
            and header.get("is_64_bit") is True
            and number(header.get("file_offset")) == number(entry.get("file_offset"))
            and number(header.get("file_type"), U32_MAX) != MH_FILESET
            and number(header.get("cpu_type"), U32_MAX) == CPU_TYPE_ARM64,
            "inconsistent fileset image header")
    offset = header["file_offset"]
    span = number(header.get("header_and_commands_size"), 32 + (16 << 20))
    # A complete image has a 64-bit header and at least one LC_SEGMENT_64.
    require(offset >= 32 and 32 + 72 <= span <= size - offset and span % 8 == 0,
            "invalid fileset image header span")
    return number(header.get("cpu_subtype"), U32_MAX) & 0xffffff == 2


def outer_ranges(cache):
    spans = []
    segments = cache["top_segments"]
    require(type(segments) is list and len(segments) <= MAX_SEGMENTS, "invalid segment table")
    for segment in segments:
        if number(segment["initial_protection"], (1 << 32) - 1) & 4:
            size = min(number(segment["vmsize"]), number(segment["file_size"]))
            if size:
                start = number(segment["vmaddr"])
                require(number(segment["file_offset"]) + size <= cache["file_size"],
                        "executable bytes beyond file")
                spans.append((start, start + size))
    return union(spans)


def metadata(query, source, cold, digests, require_cpu):
    summary = query("kernel", "--view", "summary")
    cache = summary["result"]["kernelcache"]
    fileset = cache["layout"] == "fileset"
    rows = cold["kexts"]
    require(type(rows) is list and len(rows) == number(cold["images"], MAX_IMAGES)
            and len(rows) == (number(cache["image_count"]) if fileset else 1),
            "wrong sweep image count")
    if not fileset:
        require(rows[0]["bundle_id"] == "com.apple.kernel", "wrong collection row")
    segments = []
    segment_count = 0

    def fetch(offset):
        nonlocal segment_count
        page = query("kernel", "--view", "kexts", "--limit", str(PAGE), "--offset", str(offset))
        batch = page["result"]["rows"]
        require(type(batch) is list and len(batch) <= PAGE, "invalid metadata batch")
        for i, member in enumerate(batch, offset):
            append(digests["members"], member)
            if fileset:
                require(i < len(rows) and rows[i]["bundle_id"] == member["bundle_id"],
                        "member order mismatch")
                table = member["segments"]
                require(type(table) is list, "invalid member segments")
                segment_count += len(table)
                require(segment_count <= MAX_SEGMENTS, "too many member segments")
                spans = []
                for item in table:
                    require(type(item["executable"]) is bool, "invalid executable flag")
                    if item["executable"] and number(item["size"]):
                        base = hexadecimal(item["start"])
                        spans.append((base, base + item["size"]))
                segments.append(union(spans))
        return page

    structure = kernel.structure(summary, fetch, source)
    kernel.check_reopen(summary, query("kernel", "--view", "summary"))
    structure["summary_status"] = summary["status"]
    structure["summary_reopened"] = True
    child = structure["img4_decoded"] or source
    require(identifier(cold["collection_binary_id"]) == child["sha256"], "wrong collection")
    outer = outer_ranges(cache)
    return structure, outer, segments if fileset else [outer], x1_fileset(cache, require_cpu)


def check_counts(row, counts):
    for key in ("complete", "partial", "pending"):
        require(number(row[key]) == counts[key], "inconsistent outcome")
    # kernel-sweep combines unsupported and failed; sweep-progress separates them.
    require(number(row["failed"]) == counts["failed"] + counts["unsupported"]
            and number(row["candidates"]) == counts["candidate_count"], "inconsistent totals")


def aggregate(query, source, cold, require_cpu):
    number(cold["candidates"], MAX_TOTAL)
    digests = hashes()
    structure, outer, segments, x1 = metadata(query, source, cold, digests, require_cpu)
    parent = cold["collection_binary_id"]
    size = (structure["img4_decoded"] or source)["size"]
    policies = {}
    totals = Counter(dict.fromkeys(OUTCOMES + ("candidate_count", "starts_in_gaps"), 0))
    images, discoveries, scopes, missing = Counter(), Counter(), Counter(), Counter()
    used = []
    default_limits = None
    for index, row in enumerate(cold["kexts"]):
        binary, sweep, status = row["binary_id"], row["sweep_id"], row["status"]
        expected = parent
        magic = b"ZWFSV001"
        if structure["layout"] == "fileset" and binary is not None:
            if x1 and arm64e_member(query, parent, size, index, row["bundle_id"]):
                magic = b"ZWFSV002"
            view = magic + parent.encode("ascii") + index.to_bytes(8, "little")
            expected = sha256(view).hexdigest()
        require(binary == expected or (structure["layout"] == "fileset"
                and binary is None and sweep is None), "wrong binary ID")
        images[status] += 1
        if sweep is None:
            require(status == "failed" and isinstance(row["error"], str)
                    and row["error"], "missing sweep")
            check_counts(row, Counter())
            missing["selection_failed" if binary is None else "sweep_failed"] += 1
            append(digests["members"], [index, binary, None, status])
            continue
        spans = segments[index]
        require(all(contains(outer, a, b) for a, b in spans), "member outside executable ranges")
        used.extend(spans)
        # Profiles can recur across binaries, but the v198 discovery marker is V2-only.
        if x1:
            require(policies.setdefault(identifier(sweep), magic) == magic,
                    "sweep ID reused across descriptor versions")
        for field, h in digests.items():
            # Separate comparable address and outcome sequences from profile identity.
            append(h, [index, binary, sweep] if field == "members" else [index, binary])
        counts, discovery, limits, scope = recount(
            query, row, spans, totals, digests, structure["architecture"])
        check_counts(row, counts)
        discoveries[discovery] += 1
        scopes[scope] += 1
        append(digests["members"], [status, discovery, scope, spans, counts, limits])
        if default_limits is None:
            default_limits = limits
        require(limits == default_limits, "different budgets within collection")
    check_counts(cold, totals)
    require(number(cold["images_complete"]) == images["complete"], "completion count mismatch")
    expected = "partial"
    if images["complete"] == cold["images"]:
        expected = "complete"
    elif images["pending"] or images["in_progress"]:
        expected = "in_progress"
    require(cold["status"] == expected, "inconsistent collection status")
    require(length(used) == length(union(used)), "overlapping member executable ranges")
    coverage = None
    if discoveries:
        reported = totals["decoded_bytes"] + totals["unexplored_bytes"]
        covered = totals["extent_bytes"] - totals["extent_gap_bytes"]
        coverage = dict(outer_executable_bytes=length(outer), reported_scope_bytes=reported,
                        outside_reported_scope_bytes=length(outer) - reported,
                        undecoded_executable_bytes=length(outer) - totals["decoded_bytes"],
                        unassigned_executable_bytes=length(outer) - totals["extent_bytes"],
                        decoded_outside_extent_bytes=totals["decoded_bytes"] - covered)
    return structure, dict(images=cold["images"], images_by_status=images,
                           images_without_sweep=missing, discovery_by_status=discoveries,
                           discovery_by_scope=scopes,
                           budgets=default_limits, totals=totals if discoveries else None,
                           coverage=coverage, sha256={k: h.hexdigest() for k, h in digests.items()})


def validate(query, source, *, require_cpu=False):
    first = query("kernel-sweep", "--workers", "1")
    second = query("kernel-sweep", "--workers", "1")

    def normalized(reply):
        require(type(reply) is dict, "expected a sweep object")
        if "elapsed_ms" in reply:
            number(reply["elapsed_ms"])
        return canonical({k: v for k, v in reply.items() if k != "elapsed_ms"})

    require(normalized(first) == normalized(second), "sweep changed after reopen")
    structure = sweep = None
    if "kexts" in first:
        structure, sweep = aggregate(query, source, first, require_cpu)
    else:
        require("result" not in first and first["status"] in ("unsupported", "failed", "error")
                and isinstance(first["message"], str), "unexpected terminal sweep status")
    reopened = sum(sweep["discovery_by_status"].values()) if sweep else 0
    return dict(sweep_status=first["status"], repeated_response_matched=True,
                reopened_sweeps=reopened, structure=structure, sweep=sweep)


def run_sweep(command, metrics=None):
    # Whole-cache calls can run for hours. Do not impose the short metadata timeout.
    if metrics is not None:
        affinity = sorted(os.sched_getaffinity(0))
        start = time.perf_counter()
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        try:
            data = process.stdout.read(MAX_REPLY + 1)
            require(len(data) <= MAX_REPLY, "oversized sweep reply")
            if metrics is None:
                return process.wait(), data
            _, status, usage = os.wait4(process.pid, 0)
            wall = time.perf_counter() - start
            process.returncode = os.WEXITSTATUS(status) if os.WIFEXITED(status) else -1
            metrics.update(wall_s=wall, user_s=usage.ru_utime, sys_s=usage.ru_stime,
                           peak_rss_kib=usage.ru_maxrss, cpu_affinity=affinity)
            return process.returncode, data
        finally:
            if process.poll() is None:
                process.kill()


def collect(cli, cache, idle=False):
    require(not idle or sys.platform == "linux", "idle measurement requires Linux")
    cli, cache = cli.resolve(strict=True), cache.resolve(strict=True)
    require(cli.is_file() and cache.is_file() and not cli.samefile(cache), "invalid file selection")
    tool, source = kernel.digest(cli), kernel.digest(cache)
    code, version = kernel.invoke([cli, "--version"])
    version = version.decode("ascii").strip()
    release = re.fullmatch(
        r"zword ([0-9]+)\.([0-9]+)\.([0-9]+) \(commit (?:[a-f0-9]{7,12}|unknown), [\w.-]{1,64}\)",
        version)
    require(code == 0 and release, "unexpected CLI version")
    require_cpu = tuple(map(int, release.groups())) >= (0, 2, 4)
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder).resolve(strict=True)
        store = root / "store"
        store.mkdir()
        metrics = {}
        if idle:
            # Keep the copy in the fresh-install cache state until the first sweep exits.
            fresh = root / "zword"
            shutil.copyfile(cli, fresh)
            fresh.chmod(0o500)
            os.sync()

        def query(command, *args):
            argv = [cli, command]
            if command in ("kernel", "kernel-sweep"):
                argv.append(cache)
            argv.extend([*args, "--store", store])
            if command == "kernel-sweep":
                if idle and not metrics:
                    code, raw = run_sweep([fresh, *argv[1:]], metrics)
                    require(tool == kernel.digest(fresh), "measured executable changed")
                else:
                    code, raw = run_sweep(argv)
                reply = parse(raw)
                require((code == 0 and "kexts" in reply) or
                        (code == 1 and "kexts" not in reply), "unexpected sweep exit")
                return reply
            code, raw = kernel.invoke(argv)
            require(code == 0, "failed page query")
            if command == "kernel":
                return kernel.response(code, raw, args[1], cache, store)
            return parse(raw)

        report = validate(query, source, require_cpu=require_cpu)
        if idle:
            report["cold_metrics"] = metrics
    require(tool == kernel.digest(cli) and source == kernel.digest(cache), "CLI or cache changed")
    return dict(schema="zword-kernel-sweep-v1", cli=dict(tool, version=version),
                input=source, workers=1, **report)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zword", required=True, type=Path, help="trusted Zword executable")
    parser.add_argument("--check", type=Path, help="compare all fields except cold metrics")
    parser.add_argument("--idle", action="store_true",
                        help="measure the first kernel-sweep on idle Linux")
    parser.add_argument("cache", type=Path)
    args = parser.parse_args()
    try:
        report = collect(args.zword, args.cache, args.idle)
        if args.check:
            with args.check.open("rb") as f:
                previous = parse(f.read(MAX_REPLY + 1))
            require(type(previous) is dict, "invalid receipt")
            previous.pop("cold_metrics", None)
            stable = {k: v for k, v in report.items() if k != "cold_metrics"}
            require(canonical(previous) == canonical(stable), "receipt mismatch")
    except kernel.Invalid as error:
        sys.exit(str(error))
    except (KeyError, IndexError, TypeError, ValueError, OSError, RuntimeError,
            OverflowError, subprocess.TimeoutExpired):
        sys.exit("invalid or unavailable CLI, cache, reply or receipt")
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
