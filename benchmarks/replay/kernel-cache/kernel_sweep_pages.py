"""Validate native sweep pages without reading store files or retaining candidate lists."""

from bisect import bisect_right
from collections import Counter
from hashlib import sha256
import re

from kernel_receipt import PAGE, STATUSES, canonical, number, require


OUTCOMES = STATUSES + ("pending",)
ASSUMPTIONS = ("complete_zero_assumptions", "complete_under_assumptions")
GAP_OUTCOMES = tuple("gap_" + key for key in OUTCOMES)
MAX_ROWS = 1 << 20
MAX_TOTAL = 1 << 22
MAX_SEGMENTS = 1 << 18


def identifier(value):
    require(type(value) is str and re.fullmatch("[0-9a-f]{64}", value), "invalid identifier")
    return value


def hexadecimal(value):
    require(type(value) is str and re.fullmatch("0x[0-9a-f]{1,16}", value), "invalid address")
    return int(value, 16)


def append(h, value):
    h.update(canonical(value).encode("ascii") + b"\n")


def union(spans):
    result = []
    for start, end in sorted(spans):
        require(0 <= start < end <= 1 << 64, "invalid executable interval")
        if result and result[-1][1] >= start:
            result[-1] = (result[-1][0], max(end, result[-1][1]))
        else:
            result.append((start, end))
    return result


def length(spans):
    return sum(end - start for start, end in spans)


def contains(spans, start, end):
    i = bisect_right(spans, (start, 1 << 64)) - 1
    return i >= 0 and start < end <= spans[i][1]


def pages(query, command, ids, count):
    field = "ranges" if command == "sweep-ranges" else "entries"
    # A reported zero still needs an empty first page with no continuation.
    for offset in range(0, max(count, 1), PAGE):
        page = query(command, *ids, "--limit", str(PAGE), "--offset", str(offset))
        end = min(count, offset + PAGE)
        require((page["binary_id"], page["sweep_id"]) == ids
                and number(page["offset"]) == offset and type(page[field]) is list
                and len(page[field]) == end - offset, "invalid page identity or size")
        continuation = page["next_offset"]
        require((continuation is None if end == count else number(continuation) == end),
                "invalid page continuation")
        if command == "sweep-integrity":
            require(number(page["total"]) == count, "invalid integrity total")
        yield page[field]


def ranges(query, ids, count, spans, digest):
    last = 0
    for page in pages(query, "sweep-ranges", ids, count):
        for row in page:
            start, end = number(row["start"]), number(row["end"])
            require(start >= last and contains(spans, start, end), "invalid discovery gap")
            append(digest, [start, end])
            last = end
            yield start, end


def inline_data(query, ids, count, spans, digest):
    last = -1
    for page in pages(query, "sweep-inline-data", ids, count):
        for item in page:
            address = hexadecimal(item["address"])
            data = hexadecimal(item["data_address"])
            size = number(item["data_bytes"], 1024)
            pc = hexadecimal(item["witness_address"])
            witness = item["witness_bytes"]
            require(re.fullmatch("(?:[0-9a-f]{8}){1,12}", witness)
                    and not (address % 4 or pc % 4) and data + size < 1 << 64
                    and contains(spans, pc, pc + len(witness) // 2)
                    and contains(spans, data, data + size) and data <= address
                    and address + 4 <= data + size and address > last, "invalid inline range")
            for field, width in (("entry", 4), ("witness", len(witness) // 2)):
                number(item[field + "_source_index"], (1 << 32) - 1)
                number(item[field + "_file_offset"], (1 << 64) - 1 - width)
            require(type(item["entry_bytes"]) is list and len(item["entry_bytes"]) == 4
                    and all(number(v, 255) <= 255 for v in item["entry_bytes"]), "invalid entry")
            kind = item["kind"]
            require((kind == "signed_relative_dispatch_slot" and len(witness) == 64 and size % 4 == 0)
                    or (kind == "fixed_size_literal_read" and size <= 64 and size % 8 == 0),
                    "invalid inline evidence")
            last = address
            append(digest, item)
            yield address


def outcome(entry, proof, index, address):
    result = entry["result"]
    recorded = None if result is None else result["status"]
    require(number(proof["index"]) == index and proof["recorded_status"] == recorded
            and proof["integrity"] == ("pending" if result is None else "verified"),
            "unverified or misordered result")
    if result is None:
        return "pending", None
    require(recorded in STATUSES and number(result["address"]) == address,
            "wrong candidate result")
    for field in ("graph", "decompilation"):
        status = result[field + "_status"]
        artifact = result[field + "_artifact_id"]
        require(status is None or status in (STATUSES[:2] if field == "graph" else STATUSES),
                "invalid analysis status")
        if artifact is not None:
            identifier(artifact)
        if field == "decompilation":
            require((artifact is None) == (status is None)
                    and (status is None or status == recorded), "inconsistent decompilation")
        if recorded in ("complete", "partial"):
            # Native decompilation can account for gaps of a partial graph.
            require(artifact is not None and status in STATUSES[:2]
                    and (field == "graph" or status == recorded), "inconsistent saved artifact")
    assumptions = result.get("assumptions")
    if recorded == "complete" or assumptions is not None:
        number(assumptions, (1 << 32) - 1)
    return recorded, assumptions


def sweep_status(discovery, counts):
    n = counts["candidate_count"]
    if discovery in ("unsupported", "failed"):
        return discovery
    if counts["pending"]:
        return "pending" if counts["pending"] == n else "in_progress"
    for status in ("failed", "unsupported"):
        if n and counts[status] == n:
            return status
    if discovery == "complete" and counts["complete"] == n and not counts["unexplored_range_count"]:
        return "complete"
    return "partial"


def budgets(progress):
    result = {}
    graph = dict(max_instructions=250_000, max_blocks=20_000)
    discovery = dict(max_candidates=4_000_000, max_instructions=1 << 30, max_scan_bytes=1 << 30)
    for name, caps in (("discovery_limits", discovery), ("function_limits", graph),
                       ("large_pe_x64_function_limits", graph)):
        if name == "large_pe_x64_function_limits" and name not in progress:
            continue
        limits = progress[name]
        require(type(limits) is dict and set(limits) == set(caps), "unexpected budget fields")
        result[name] = {k: number(limits[k], caps[k]) for k in caps}
        require(all(v or k == "max_scan_bytes" for k, v in limits.items()), "empty budget")
    return result


def recount(query, row, spans, totals, digests, architecture):
    ids = row["binary_id"], identifier(row["sweep_id"])
    progress = query("sweep-progress", *ids)
    require((progress["binary_id"], progress["sweep_id"]) == ids, "progress identity mismatch")
    discovery = progress["discovery_status"]
    require(discovery in STATUSES, "unknown discovery status")
    scope = progress.get("discovery_scope", "unspecified")
    require(scope in ("unspecified", "macho_instruction_sections", "macho_segments_excluding_header"),
            "invalid discovery scope")
    warnings = progress["discovery_warnings"]
    require(type(warnings) is list and all(type(w) is str for w in warnings),
            "invalid discovery warnings")
    limits = budgets(progress)
    budget = limits["discovery_limits"]
    n = number(progress["candidate_count"], min(MAX_ROWS, budget["max_candidates"]))
    gap_count = number(progress["unexplored_range_count"], MAX_ROWS)
    inline_count = number(progress.get("inferred_macho_data_count", 0), 512)
    require(discovery != "complete" or not (warnings or gap_count),
            "incomplete discovery marked complete")
    require(totals["candidate_count"] + n <= MAX_TOTAL
            and totals["unexplored_range_count"] + gap_count <= MAX_TOTAL
            and totals["inline_records"] + inline_count <= MAX_ROWS, "collection too large")
    counts = Counter(dict.fromkeys(OUTCOMES + ASSUMPTIONS + GAP_OUTCOMES, 0))
    instructions = number(progress["decoded_instructions"], budget["max_instructions"])
    decoded = number(progress["decoded_bytes"])
    require((instructions <= decoded <= instructions * 15 if architecture == "x86_64"
             else decoded == instructions * 4), "inconsistent decoded instruction count")
    counts.update(candidate_count=n, unexplored_range_count=gap_count, inline_records=inline_count,
                  decoded_bytes=decoded, unexplored_bytes=0, decoded_instructions=instructions,
                  gap_partial_graph=0, gap_function_starts=0, complete_with_partial_graph=0,
                  candidates_without_extent=0, extent_bytes=0, extent_gap_bytes=0,
                  discovery_warning_count=len(warnings), scanned_bytes=number(
                      progress["scanned_bytes"], budget["max_scan_bytes"]))
    gaps = ranges(query, ids, gap_count, spans, digests["ranges"])
    inline = inline_data(query, ids, inline_count, spans, digests["inline"])
    gap, withheld = next(gaps, None), next(inline, None)
    index, last, extent_end = 0, -1, 0

    def overlap(end):
        # Between consecutive starts the union covers up to the furthest prior end.
        return max(0, min(end, extent_end, gap[1]) - max(last, gap[0]))

    candidates = pages(query, "sweep-page", ids, n)
    proofs = pages(query, "sweep-integrity", ids, n)
    for batch, checks in zip(candidates, proofs):
        for entry, proof in zip(batch, checks):
            candidate = entry["candidate"]
            address = number(candidate["address"])
            require(address > last and contains(spans, address, address + 1), "invalid start")
            while gap and gap[1] <= address:
                counts["extent_gap_bytes"] += overlap(address)
                counts["unexplored_bytes"] += gap[1] - gap[0]
                gap = next(gaps, None)
            if gap:
                counts["extent_gap_bytes"] += overlap(address)
            extent = candidate.get("extent")
            if extent is None:
                counts["candidates_without_extent"] += 1
            else:
                end = number(extent["end"])
                require(contains(spans, address, end), "invalid candidate extent")
                counts["extent_bytes"] += max(0, end - max(extent_end, address))
                extent_end = max(extent_end, end)
            last = address
            while withheld is not None and withheld < address:
                withheld = next(inline, None)
            require(address != withheld, "withheld start still present")
            status, assumptions = outcome(entry, proof, index, address)
            counts[status] += 1
            if status == "complete":
                counts[ASSUMPTIONS[assumptions > 0]] += 1
                if entry["result"]["graph_status"] == "partial":
                    counts["complete_with_partial_graph"] += 1
            if gap and gap[0] <= address:
                counts["starts_in_gaps"] += 1
                counts["gap_" + status] += 1
                evidence = candidate["evidence"]
                require(type(evidence) is list, "missing evidence")
                if any(item["kind"] == "macho_function_starts" for item in evidence):
                    counts["gap_function_starts"] += 1
                if (entry["result"] or {}).get("graph_status") == "partial":
                    counts["gap_partial_graph"] += 1
            append(digests["addresses"], address)
            append(digests["candidates"], candidate)
            append(digests["outcomes"], [address, status, assumptions])
            result = entry["result"]
            # Failure text can include paths. Its presence is part of the result.
            append(digests["results"], None if result is None else
                   dict(result, error=result.get("error") is not None))
            index += 1
    for _ in inline:
        pass
    while gap:
        counts["extent_gap_bytes"] += overlap(gap[1])
        counts["unexplored_bytes"] += gap[1] - gap[0]
        gap = next(gaps, None)
    require(index == n and decoded + counts["unexplored_bytes"] <= length(spans)
            and counts["extent_bytes"] - counts["extent_gap_bytes"] <= decoded,
            "invalid discovery byte accounting")
    for key in OUTCOMES + ASSUMPTIONS + ("unexplored_bytes",):
        require(counts[key] == number(progress[key]), "pages disagree with progress")
    require(sum(counts[k] for k in ASSUMPTIONS) == counts["complete"]
            and sweep_status(discovery, counts) == progress["status"] == row["status"],
            "inconsistent progress status")
    totals.update(counts)
    return counts, discovery, limits, scope


def hashes():
    return {k: sha256() for k in
            ("members", "addresses", "candidates", "outcomes", "results", "ranges", "inline")}
