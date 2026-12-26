#!/usr/bin/env python3
"""Record or check arm64e.x1 dyld-cache metadata and the unfiltered inventory."""

import argparse
from bisect import bisect_right
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from struct import iter_unpack, unpack_from, error as StructError
import subprocess
import sys
import tempfile
from typing import NamedTuple
from uuid import UUID


MAGIC = b"dyld_v1arm64ex1\0"
CPU = (0x0100000C, 0x8000000C)
SYMBOLS = 0xFFFFFFFF
PAGE = 512
MAX_IMAGES = 1_000_000
MAX_INVENTORY_PATH_BYTES = 64 << 20
MAX_LOCAL_ENTRIES = 1 << 21
MAX_REPLY = 16 << 20
UNKNOWN_FLAGS = "unrecognized mapping-with-slide flags"
EXTRA_TPRO = "TPRO tables outside the main cache are unsupported"
FAILURES = ("error", "unsupported", "failed")


class Invalid(ValueError):
    """Fixed diagnostics only. CLI replies can contain private paths."""


def require(ok, message):
    if not ok:
        raise Invalid(message)


def parse(data):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate JSON key")
        return obj

    def reject(_):
        raise Invalid("unexpected JSON number")

    require(len(data) <= MAX_REPLY, "oversized JSON")
    return json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                      parse_float=reject, parse_constant=reject)


def same(actual, expected, message):
    # In particular, true does not stand for 1.
    require(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True), message)


def invoke(command):
    with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as child:
        def read():
            data = child.stdout.read(MAX_REPLY + 1)
            if len(data) > MAX_REPLY:
                child.kill()
                raise Invalid("oversized CLI output")
            return data

        with ThreadPoolExecutor(max_workers=1) as reader:
            output = reader.submit(read)
            try:
                code = child.wait(timeout=300)
            finally:
                if child.poll() is None:
                    child.kill()
            return code, output.result()


def response(code, data):
    reply = parse(data)
    status = reply["status"]
    if code == 1:
        require(status in FAILURES and set(reply) == {"status", "message"}
                and type(reply["message"]) is str and reply["message"], "unexpected CLI failure")
    else:
        require(code == 0 and status in ("complete", "partial"), "unexpected CLI status")
    return reply


def stamp(path):
    try:
        s = path.lstat()
    except FileNotFoundError:
        return None
    require(stat.S_ISREG(s.st_mode) and not getattr(s, "st_file_attributes", 0) & 0x400,
            "expected a regular file without links or reparse points")
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
        return {"sha256": h.hexdigest(), "size": stream.tell()}


def at(stream, offset, size):
    stream.seek(offset)
    data = stream.read(size)
    require(len(data) == size, "truncated source")
    return data


class Source(NamedTuple):
    index: int
    role: str
    path: Path
    uuid: bytes
    base: int


def supported_header(h):
    if len(h) < 568 or h[:16] != MAGIC:
        return False
    start, count = unpack_from("<II", h, 16)
    return (start == 568 and 0 < count <= 64 and unpack_from("<I", h, 316)[0] == count
            and unpack_from("<Q", h, 104)[0] == 2 and unpack_from("<2I", h, 552) == CPU)


def family(main):
    # Derive only adjacent file names from the local header, never a CLI reply.
    with main.open("rb") as stream:
        h = stream.read(568)
        require(h[:16] == MAGIC, "expected an arm64e.x1 cache")
        if not supported_header(h):
            return [Source(0, "main", main, b"", 0)]
        base, region_size = unpack_from("<QQ", h, 224)
        files = [Source(0, "main", main, h[88:104], base)]
        offset, count = unpack_from("<II", h, 392)
        require(count < 128, "too many subcaches")
        require(not count or 568 <= offset <= os.fstat(stream.fileno()).st_size - count * 56,
                "invalid subcache table")
        for i in range(count):
            uid, delta, suffix = unpack_from("<16sQ32s", at(stream, offset + i * 56, 56))
            require(any(uid) and delta and base + delta < 1 << 64
                    and (not region_size or delta < region_size), "invalid subcache reference")
            name, nul, _ = suffix.partition(b"\0")
            require(nul and re.fullmatch(rb"\.[A-Za-z0-9_.-]+", name)
                    and not name.endswith(b"."), "invalid companion suffix")
            path = main.with_name(main.name + name.decode("ascii"))
            files.append(Source(i + 1, "subcache", path, uid, base + delta))
        if any(h[400:416]):
            path = main.with_name(main.name + ".symbols")
            files.append(Source(SYMBOLS, "symbols", path, h[400:416], 0))
        require(len({f.path for f in files}) == len({f.uuid for f in files}) == len(files),
                "duplicate file or UUID")
        return files


class Mapping(NamedTuple):
    address: int
    size: int
    offset: int
    maximum: int
    initial: int
    flags: int
    slide_size: int
    source: int

    def expected(self):
        slide = {"version": 5, "size": self.slide_size} if self.slide_size else None
        return dict(address=hex(self.address), size=self.size, file_offset=self.offset,
                    source_index=self.source, initial_protection=self.initial, slide_info=slide)


def mappings(stream, header, source, length):
    start, count = unpack_from("<II", header, 16)
    slides, n = unpack_from("<II", header, 312)
    require(0 < count == n <= 64, "invalid mapping counts")
    for i in range(count):
        addr, size, off, mx, init = unpack_from("<3Q2I", at(stream, start + i * 32, 32))
        row = unpack_from("<6Q2I", at(stream, slides + i * 56, 56))
        pos, slide_size, flags = row[3:6]
        require((addr, size, off, mx, init) == row[:3] + row[6:] and 0 < size <= length - off
                and addr + size < 1 << 64 and (i != 0 or (addr == source.base and off == 0)),
                "inconsistent mapping tables or base")
        if slide_size:
            version, page, starts = unpack_from("<3I", at(stream, pos, 12))
            require(version == 5 and page == 16384 and page * starts == size
                    and 24 + starts * 2 <= slide_size <= length - pos, "wrong x1 slide layout")
        yield Mapping(addr, size, off, mx, init, flags, slide_size, source.index)


def tpro(info, main, maps):
    pos, count = unpack_from("<II", at(main, 512, 8))
    flagged = {(m.address, m.size): m for m in maps if m.flags & 0x40}
    if not count:
        require("tpro_mappings" not in info and
                (not flagged or "TPRO mapping without a main TPRO table" in info["issues"]),
                "unexpected TPRO status")
        return {"status": "undeclared"}
    table = info["tpro_mappings"]
    rows = table["regions"]
    same([table["table_file_offset"], table["count"]], [pos, count], "wrong TPRO table")
    require(type(rows) is list and len(rows) in (0, count) and len(rows) <= 64,
            "wrong TPRO region count")
    backed = total = 0
    for i, row in enumerate(rows):
        addr, size = unpack_from("<QQ", at(main, pos + 16 * i, 16))
        same([row["unslid_address"], row["size"]], [addr, size], "wrong TPRO range")
        if row["backing"] is not None:
            m = flagged.pop((addr, size), None)
            require(m and m.flags == 0x44 and m.initial == 1 and m.maximum == 3 and m.offset
                    and (addr | size | m.offset) % 16384 == 0, "invalid TPRO mapping")
            same(row["backing"], dict(source_index=m.source, file_offset=m.offset, flags=m.flags),
                 "wrong TPRO backing")
            backed += 1
            total += size
    status = "complete" if backed == count and not flagged else "partial"
    require(table["status"] == status and (status == "complete" or
            (info["status"] == "partial" and any("TPRO" in issue for issue in info["issues"]))),
            "inconsistent TPRO status")
    return dict(status=status, declared=count, reported=len(rows), backed=backed, backed_bytes=total)


def inventory_issue(count):
    if count == 0:
        return "no image inventory in this cache file"
    if count > MAX_IMAGES:
        return "image count exceeds the inventory limit"
    return None


def inventory(main, streams, maps, fetch):
    pos, count = unpack_from("<II", at(main, 448, 8))
    require(not count or 568 <= pos <= os.fstat(main.fileno()).st_size - 32 * count,
            "invalid image table extent")
    issue = inventory_issue(count)
    starts = [m.address for m in maps]
    path_bytes = 0
    result = dict(declared=count, pages=0, rows=0, cpu_pairs_checked=0, terminal_checked=False)
    while True:
        offset = result["rows"]
        page = fetch(offset)
        result["status"] = page["status"]
        if page["status"] in FAILURES:
            return result
        if issue:
            require(page["status"] == "partial" and page["issues"] == [issue],
                    "expected partial inventory")
            same([page["image_count"], page["images"], page["next_offset"]], [count, [], None],
                 "invalid partial inventory")
            return result
        end = min(offset + PAGE, count)
        rows = page["images"]
        require(page["status"] == "complete" and not page.get("issues")
                and type(rows) is list and len(rows) == end - offset,
                "short or incomplete image page")
        same([page["image_count"], page["next_offset"]], [count, end if end < count else None],
             "wrong image count or cursor")
        if offset == count:
            result["terminal_checked"] = True
            return result
        for index, row in enumerate(rows, offset):
            address, name_off = unpack_from("<Q16xI", at(main, pos + 32 * index, 32))
            main.seek(name_off)
            name, nul, _ = main.read(4096).partition(b"\0")
            require(name_off and nul and name, "missing install name")
            path_bytes += len(name)
            require(path_bytes <= MAX_INVENTORY_PATH_BYTES, "inventory path limit exceeded")
            same(row, dict(index=index, address=hex(address), install_name=name.decode("utf-8")),
                 "image row differs from main table")
            slot = bisect_right(starts, address) - 1
            if slot >= 0 and address + 12 <= maps[slot].address + maps[slot].size:
                m = maps[slot]
                raw = at(streams[m.source], m.offset + address - m.address, 12)
                require(unpack_from("<3I", raw) == (0xFEEDFACF, *CPU), "wrong Mach-O CPU pair")
                result["cpu_pairs_checked"] += 1
        result["pages"] += 1
        result["rows"] = end


def local_symbols(local, files, streams):
    source = files[-1] if files[-1].index == SYMBOLS else files[0]
    stream = streams.get(source.index)
    pos, length = unpack_from("<QQ", at(stream, 72, 16)) if stream else (0, 0)
    if not pos or not length:
        same(local, dict(status="absent"), "expected absent symbols")
    elif local["status"] == "failed":
        require(type(local["error"]) is str and local["error"], "missing local symbols error")
        return {"status": "failed"}
    else:
        require(24 <= length <= os.fstat(stream.fileno()).st_size - pos,
                "invalid local symbols region")
        nlist, n, strings, size, entries, count = unpack_from("<6I", at(stream, pos, 24))
        require(nlist + 16 * n <= length and strings + size <= length
                and count <= MAX_LOCAL_ENTRIES and entries + 16 * count <= length,
                "invalid local symbols table")
        # The reader indexes entries by 64-bit VM offset. Repeated keys share one image.
        rows = at(stream, pos + entries, count * 16)
        keys = {key for key, in iter_unpack("<Q8x", rows)}
        same(local, dict(status="available", file=source.role, entry_width=16, images=len(keys)),
             "wrong symbol source or count")
    return local


def structure(info, files, sources, fetch, stack):
    issues = info["issues"]
    require(info["architecture"] == "arm64e.x1" and info["base_address"] == hex(files[0].base)
            and type(issues) is list and all(type(s) is str and s for s in issues)
            and info["status"] == ("partial" if issues else "complete"), "wrong architecture or status")
    streams, maps, listed = {}, [], []
    extra_tpro = False
    rows = info["files"]
    require(type(rows) is list and rows, "missing file list")
    for file, record in zip(files, sources):
        index = file.index
        admitted = len(listed) < len(rows) and rows[len(listed)]["source_index"] == index
        record["admitted"] = admitted
        if not admitted:
            require(index and info["status"] == "partial", "unreported source omission")
            missing = record["size"] is None
            if index == SYMBOLS:
                problem = ("the .symbols file named by symbolFileUUID is not available:"
                           if missing else "symbols file was not used:")
            else:
                suffix = file.path.name[len(files[0].path.name):]
                problem = f"subcache {suffix} " + ("is not present beside the main cache"
                                                   if missing else "was not used: ")
            require(any(issue.startswith(problem) for issue in issues), "missing companion diagnostic")
            continue
        stream = streams[index] = stack.enter_context(file.path.open("rb"))
        h = at(stream, 0, 568)
        require(supported_header(h) and file.uuid == h[88:104], "wrong x1 header or UUID")
        if index and unpack_from("<I", h, 516)[0]:
            extra_tpro = True
        if index != SYMBOLS:
            maps.extend(mappings(stream, h, file, record["size"]))
        path = rows[len(listed)]["path"]
        require(type(path) is str and path, "invalid source path")
        # Rust canonicalizes Windows paths with a verbatim prefix.
        if os.name == "nt" and path.startswith("\\\\?\\"):
            path = "\\\\" + path[8:] if path.startswith("\\\\?\\UNC\\") else path[4:]
        require(Path(path) == file.path, "wrong source path")
        listed.append(dict(path=rows[len(listed)]["path"], source_index=index, role=file.role,
                           size=record["size"], uuid=str(UUID(bytes=file.uuid))))
    same(rows, listed, "wrong file role, UUID, index or size")
    require(issues.count(EXTRA_TPRO) == int(extra_tpro), "inconsistent companion TPRO status")
    size = sum(row["size"] for row in listed)
    same(info["select_copies_into_store"], dict(files=len(listed), bytes=size), "wrong family size")
    maps.sort(key=lambda m: m.address)
    require(all(a.address + a.size <= b.address for a, b in zip(maps, maps[1:])),
            "overlapping VM mappings")
    same(info["mappings"], [m.expected() for m in maps], "wrong mapping inventory")
    unknown = sum(bool(m.flags & ~0x7F) for m in maps)
    require(issues.count(UNKNOWN_FLAGS) == int(bool(unknown)), "inconsistent unknown flags")
    local = local_symbols(info["local_symbols"], files, streams)
    ranges = tpro(info, streams[0], maps)
    images = inventory(streams[0], streams, maps, fetch)
    same(info["image_count"], images["declared"], "wrong summary image count")
    issue = inventory_issue(images["declared"])
    require(not issue or issue in issues, "missing inventory diagnostic in summary")
    missing_data = any(s["role"] == "subcache" and not s["admitted"] for s in sources)
    require(missing_data or images["cpu_pairs_checked"] == images["rows"],
            "unmapped images with all data sources admitted")
    return dict(architecture="arm64e.x1", admitted_files=len(listed), admitted_bytes=size,
                issue_count=len(issues), mappings=len(maps), slide_v5=sum(bool(m.slide_size) for m in maps),
                mappings_with_unknown_flags=unknown, local_symbols=local,
                tpro=ranges, inventory=images)


def collect(cli, sha256, main):
    cli, main = [p.parent.resolve(strict=True) / p.name for p in (cli, main)]
    before, first = stamp(cli), stamp(main)
    require(before and first and not cli.samefile(main), "invalid CLI or main input")
    tool = digest(cli)
    require(tool["sha256"] == sha256, "CLI digest mismatch")
    files = family(main)
    stamps = [first] + [stamp(f.path) for f in files[1:]]
    ids = [s[:2] for s in stamps if s]
    require(before[:2] not in ids and len(set(ids)) == len(ids), "aliased input or CLI")
    records = [dict(source_index=f.index, role=f.role, admitted=None,
                    **(digest(f.path) if s else {"size": None, "sha256": None}))
               for f, s in zip(files, stamps)]

    def run(*args):
        require(stamp(cli) == before, "CLI changed")
        return invoke([cli, *args])

    code, raw = run("--version")
    version = raw.decode("ascii").strip()
    require(code == 0 and re.fullmatch(
        r"zword \d+\.\d+\.\d+ \(commit (?:[a-f0-9]{7,12}|unknown), [\w.-]{1,64}\)", version),
        "unexpected CLI version")
    with tempfile.TemporaryDirectory() as store, ExitStack() as stack:
        def query(action, *flags):
            return response(*run("dyld-cache", main, action, "--store", store, *flags))

        def fetch(offset):
            return query("images", "--offset", str(offset), "--limit", str(PAGE))

        info = query("info")
        data = None if info["status"] in FAILURES else structure(info, files, records, fetch, stack)
    require(stamp(cli) == before and digest(cli) == tool
            and stamps == [stamp(f.path) for f in files], "CLI or family changed")
    return dict(schema="zword-dyld-x1-v1", cli=dict(tool, version=version), sources=records,
                info_status=info["status"], structure=data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zword", type=Path, required=True, help="trusted Zword executable")
    parser.add_argument("--zword-sha256", required=True, help="trusted lowercase CLI SHA-256")
    parser.add_argument("--check", type=Path, help="require equality with this receipt")
    parser.add_argument("cache", type=Path, help="main x1 file with adjacent companions")
    args = parser.parse_args()
    try:
        report = collect(args.zword, args.zword_sha256, args.cache)
        if args.check:
            with args.check.open("rb") as expected:
                same(report, parse(expected.read(MAX_REPLY + 1)), "receipt mismatch")
    except Invalid as error:
        sys.exit(str(error))
    except (KeyError, IndexError, TypeError, ValueError, OSError, OverflowError, StructError,
            RuntimeError, subprocess.TimeoutExpired):
        sys.exit("invalid or unavailable CLI, input, reply or receipt")
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
