#!/usr/bin/env python3
"""Record or check one structural Apple kernelcache receipt with a trusted Zword CLI."""

import argparse
import hashlib
import json
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import subprocess
import sys
import tempfile


PAGE = 128
MAX_IMAGES = 16_385  # Up to 16,384 prelink records plus the kernel.
MAX_REPLY = 16 << 20
MAX_IM4P_OUTPUT = 1 << 30
MAX_THREAD_STARTS = 4 << 20
MAX_THREADED_SLOTS = 16 << 20
MAX_CHAINED_SLOTS = 64 << 20
STATUSES = ("complete", "partial", "unsupported", "failed")
# Numeric IDs from kernel_fixups::format_name and stride.
FORMATS = (
    "unknown", "arm64e", "64", "32", "32_cache", "32_firmware", "64_offset", "arm64e_kernel",
    "64_kernel_cache", "arm64e_userland", "arm64e_firmware", "x86_64_kernel_cache",
    "arm64e_userland24", "arm64e_shared_cache", "arm64e_segmented",
)
SUPPORTED = {FORMATS[i] for i in (7, 8, 11)}


class Invalid(ValueError):
    """Only fixed diagnostics may be printed. CLI replies can contain private paths."""


def require(condition, message):
    if not condition:
        raise Invalid(message)


def number(value, maximum=(1 << 64) - 1):
    require(type(value) is int and 0 <= value <= maximum, "invalid unsigned count")
    return value


def unique_keys(items):
    result = dict(items)
    require(len(result) == len(items), "duplicate JSON key")
    return result


def parse(data):
    def invalid_constant(_):
        raise Invalid("invalid JSON constant")

    require(len(data) <= MAX_REPLY, "oversized JSON reply")
    return json.loads(data, object_pairs_hook=unique_keys, parse_constant=invalid_constant)


def canonical(value):
    # Avoid multiplying the size of deeply nested input by its indentation.
    return json.dumps(value, sort_keys=True, allow_nan=False, separators=(",", ":"))


def digest(file):
    h = hashlib.sha256()
    with file.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
        return {"sha256": h.hexdigest(), "size": stream.tell()}


def lexical_path(path):
    require(type(path) is str and path, "missing raw identity")
    # Windows canonicalizes the freshly published snapshot with a verbatim prefix.
    if sys.platform == "win32" and path.startswith("\\\\?\\"):
        return "\\\\" + path[8:] if path.startswith("\\\\?\\UNC\\") else path[4:]
    return path


def identity(reply, store=None):
    """Fields present on every successful view. Never follow a path from a reply."""
    path = lexical_path(reply["raw_path"])
    decoded = None
    if "img4" in reply:
        raw = reply["img4"]["decoded"]
        sha = raw["sha256"]
        require(re.fullmatch("[0-9a-f]{64}", sha), "invalid decoded SHA-256")
        child = Path(path)
        require(lexical_path(raw["path"]) == path and child.is_absolute()
                and child.parts[-4:-1] == ("objects", sha[:2], sha)
                and re.fullmatch(r"input(?:-child-[1-7])?\.bin", child.name)
                and (store is None or child.parents[3] == store), "wrong decoded image path")
        size = number(raw["size"], MAX_IM4P_OUTPUT)
        metadata = raw.get("decoded", {})
        require(type(metadata) is dict and ("expanded_length" not in metadata
                or number(metadata["expanded_length"]) == size), "wrong expanded length")
        decoded = {"sha256": sha, "size": size}
    return reply["status"], reply["layout"], reply["architecture"], path, decoded


def members(summary, cache, fetch):
    fileset = cache["layout"] == "fileset"
    total = number(cache["image_count"], MAX_IMAGES - 1 if fileset else MAX_IMAGES)
    kexts = number(cache["kext_count"], total)
    rows = []
    while True:
        offset = len(rows)
        reply = fetch(offset)
        require(reply["view"] == "kexts" and identity(reply) == identity(summary),
                "wrong view or inconsistent cache identity")
        page = reply["result"]
        batch = page["rows"]
        require(number(page["total"]) == total and number(page["offset"]) == offset
                and type(batch) is list and number(page["returned"]) == len(batch)
                and len(batch) == min(PAGE, total - offset), "inconsistent member page")
        for row in batch:
            index = number(row["index"])
            status, evidence, kernel = row["status"], row["evidence"], row["kernel"]
            require(index == len(rows) and status in STATUSES and type(kernel) is bool
                    and isinstance(row["bundle_id"], str), "invalid member or row order")
            if fileset:
                require(evidence == "load_command" and number(row["fileset_ordinal"]) == index
                        and kernel == (row["bundle_id"] == "com.apple.kernel"),
                        "invalid fileset evidence, ordinal or kernel flag")
            else:
                sources = ("convention",) if index == 0 else (
                    "prelink_info", "merged_prelink", "header_scan")
                require(row["fileset_ordinal"] is None and kernel == (index == 0)
                        and (not kernel or row["bundle_id"] == "com.apple.kernel")
                        and evidence in sources, "invalid non-fileset evidence")
            rows.append((status, evidence, kernel))
        if len(rows) == total:
            require(page["next_offset"] is None, "unexpected continuation")
            break
        require(number(page["next_offset"]) == len(rows), "invalid continuation")
    require(sum(not kernel for _, _, kernel in rows) == kexts, "wrong kext count")
    require(fileset or (total >= 1 and (cache["layout"] != "standalone" or total == 1)),
            "invalid kernel count")
    statuses = Counter(status for status, _, _ in rows)
    require(cache["status"] != "complete" or statuses["complete"] == total,
            "incomplete members in a complete summary")
    return {"image_count": total, "kext_count": kexts, "by_status": statuses,
            "by_evidence": Counter(source for _, source, _ in rows)}


def fixups(cache):
    table = cache["fixups"]
    kind = table["kind"]
    partial = cache["status"] == "partial"
    require(kind in ("none", "unreadable", "chained", "threaded"), "unknown fixup kind")
    result = {"kind": kind}
    if kind in ("none", "unreadable"):
        require((kind != "unreadable" or partial) and table == result,
                "contradictory fixup metadata")
        return result
    if "member_tables" in table or "inferred_local_level" in table:
        require(kind == "chained" and cache["layout"] == "fileset"
                and cache["architecture"] == "x86_64", "unexpected Intel fixup fields")
    bound = MAX_THREADED_SLOTS if kind == "threaded" else MAX_CHAINED_SLOTS
    slots = result["slot_count"] = number(table["slot_count"], bound)
    result["auth_count"] = number(table["auth_count"], slots)
    cuts = result["chains_cut"] = number(table["chains_cut"], bound)
    require(partial or not cuts, "cut chains require partial status")
    if kind == "threaded":
        starts = result["chain_count"] = number(table["chain_count"], MAX_THREAD_STARTS)
        require(cuts <= starts, "too many cut chains")
        result["stride"] = number(table["stride"])
        require(result["stride"] in (4, 8), "invalid thread stride")
        # Duplicate starts can leave a warning even when no chain was cut.
        if "warnings" in table:
            warnings = table["warnings"]
            require(type(warnings) is list and all(isinstance(w, str) for w in warnings),
                    "invalid threaded warning list")
            require(not warnings or partial, "threaded warnings require partial status")
            result["warning_count"] = len(warnings)
        require(bool(starts) == bool(slots or cuts or result.get("warning_count")),
                "thread starts disagree with the reported walk")
    else:
        result["external_count"] = number(table["external_count"], slots)
        if "member_tables" in table:
            result["member_tables"] = number(table["member_tables"], cache["image_count"])
            require(result["member_tables"] > 0, "empty member table count")
        if "inferred_local_level" in table:
            result["inferred_local_level"] = number(table["inferred_local_level"], 1)
        formats, unsupported = table["pointer_formats"], table["unsupported_formats"]
        require(type(formats) is list and len(formats) <= len(FORMATS)
                and all(item in FORMATS for item in formats) and len(formats) == len(set(formats))
                and type(unsupported) is list and len(unsupported) <= 1024
                and (partial or not unsupported),
                "invalid pointer format list")
        result["pointer_formats"] = formats
        result["unsupported_formats"] = [number(item, 65535) for item in unsupported]
        require(len(unsupported) == len(set(unsupported)), "duplicate unsupported format")
        names = {FORMATS[n] if n < len(FORMATS) else "unknown" for n in unsupported}
        require(set(formats) - SUPPORTED == names
                and (not (slots or cuts) or set(formats) & SUPPORTED),
                "pointer formats disagree with the reported walk")
    return result


def structure(summary, fetch, source):
    status, layout, arch, _, decoded = identity(summary)
    result = summary["result"]
    cache = result["kernelcache"]
    require(summary["view"] == "summary" and status in ("complete", "partial")
            and layout in ("fileset", "prelinked", "standalone")
            and arch in ("arm64", "arm64e", "x86_64")
            and (status, layout, arch) == (cache["status"], cache["layout"], cache["architecture"]),
            "inconsistent summary metadata")
    require(32 <= number(cache["file_size"]) == (decoded or source)["size"], "wrong image size")
    parts = result["parts"]
    analysis = summary["analysis_status"]
    require(type(parts) is list and parts
            and all(part["status"] in STATUSES for part in parts), "invalid analysis status")
    complete = status == "complete" and all(part["status"] == "complete" for part in parts)
    require(analysis == ("complete" if complete else "partial"), "inconsistent analysis status")
    return {
        "architecture": arch, "layout": layout, "img4_decoded": decoded,
        "analysis_status": analysis,
        "analysis_parts_by_status": Counter(part["status"] for part in parts),
        "members": members(summary, cache, fetch), "fixups": fixups(cache),
    }


def check_reopen(first, second):
    require(second["view"] == "summary" and second["analysis_reused"] is True
            and identity(first) == identity(second)
            and first["analysis_status"] == second["analysis_status"]
            and canonical(first["result"]) == canonical(second["result"]),
            "summary changed or analysis was not reused")


def invoke(command):
    # Drain the pipe while waiting so both the byte limit and timeout apply
    # during the call, including on Windows.
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        def read():
            data = process.stdout.read(MAX_REPLY + 1)
            if len(data) > MAX_REPLY:
                process.kill()
                raise Invalid("oversized CLI reply")
            return data

        with ThreadPoolExecutor(max_workers=1) as reader:
            output = reader.submit(read)
            try:
                code = process.wait(timeout=300)
            finally:
                if process.poll() is None:
                    process.kill()
            return code, output.result()


def response(code, data, view, file, store=None):
    reply = parse(data)
    if code == 1 and view == "summary" and "result" not in reply:
        require(reply["status"] in ("unsupported", "failed", "error")
                and isinstance(reply["message"], str), "unexpected CLI failure")
    else:
        require(code == 0 and reply["view"] == view and "result" in reply, "failed CLI query")
        if "img4" in reply:
            identity(reply, store)
        else:
            require(reply["raw_path"] == str(file), "wrong raw input")
    return reply


def collect(cli, file):
    cli, file = cli.resolve(strict=True), file.resolve(strict=True)
    require(cli.is_file() and file.is_file() and not cli.samefile(file), "invalid file selection")
    tool, source = digest(cli), digest(file)
    code, output = invoke([cli, "--version"])
    version = output.decode("ascii").strip()
    require(code == 0 and re.fullmatch(
        r"zword [0-9]+\.[0-9]+\.[0-9]+ \(commit (?:[a-f0-9]{7,12}|unknown), [\w.-]{1,64}\)",
        version), "unexpected CLI version")
    with tempfile.TemporaryDirectory() as directory:
        store = Path(directory).resolve(strict=True)

        def query(view, *flags):
            code, data = invoke([cli, "kernel", file, "--store", store, "--view", view, *flags])
            return response(code, data, view, file, store)

        first = query("summary")
        data = None
        if "result" in first:
            require(first["analysis_reused"] is False, "unexpected preexisting analysis")

            def fetch(offset):
                return query("kexts", "--offset", str(offset), "--limit", str(PAGE))

            data = structure(first, fetch, source)
            check_reopen(first, query("summary"))
            data["summary_reopened"] = True
    require(tool == digest(cli) and source == digest(file), "CLI or input changed")
    return {"schema": "zword-kernel-structure-v1", "cli": dict(tool, version=version),
            "input": source, "summary_status": first["status"], "structure": data}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zword", type=Path, required=True, help="trusted Zword executable")
    parser.add_argument("--check", type=Path, help="require equality with this receipt")
    parser.add_argument("cache", type=Path)
    args = parser.parse_args()
    try:
        report = collect(args.zword, args.cache)
        if args.check:
            with args.check.open("rb") as expected:
                recorded = parse(expected.read(MAX_REPLY + 1))
            require(canonical(recorded) == canonical(report), "receipt mismatch")
    except Invalid as error:
        sys.exit(str(error))
    except (KeyError, TypeError, ValueError, OSError, RuntimeError, subprocess.TimeoutExpired):
        sys.exit("invalid or unavailable CLI, input, reply or receipt")
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
