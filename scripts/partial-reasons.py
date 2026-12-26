#!/usr/bin/env python3
"""Count the partial reasons of the partial rows of a zword sweep-export TSV.

A `partial` answer is not one condition, so a total count cannot direct the
next fix. This reads a sweep-export TSV and counts, for every partial row, the
reason the pseudocode carries:

- the per-function reasons, which the pseudocode states either as an inline
  opaque or bounded effect (`/* opaque memory: <reason> */`, legacy flat
  listing) or as the first string argument of `__opaque("<reason>", ...)`
  (native C-like emitter). They are already in the TSV, so counting them needs
  no further call. The `// assumes: <text>` header line is counted separately
  as the analysis assumptions the pseudocode rests on.
- the index-level reasons, which the function index states for the module
  (`unreached_executable_bytes` and the metadata warnings). `zword function-at`
  reports them; with `--index-reasons` this asks for them once per module.

`zword decompile --detail full` does not report a `partial_reasons` field: the
reasons live in the pseudocode and in the function index, so this script does
not read them from there.
"""

import argparse
import base64
from collections import Counter
import hashlib
import json
import re
from pathlib import Path
import subprocess
import sys
import tempfile

# The legacy flat listing states an opaque or bounded effect's reason after
# the first colon, for example `/* opaque memory: 16-bit call stack and ABI
# effects are not modeled */` or `/* opaque flags: int 0x21 enters a handler;
# ... */`.
EFFECT = re.compile(r"/\*\s*(?:opaque|bounded opaque)[^*]*?:([^*/]*)\*/")
# The native C-like emitter states it in the first argument of `__opaque`,
# for example `__opaque("in al, dx reads an I/O port; ...", memory);`.
OPAQUE = re.compile(r'__opaque\("((?:[^"\\]|\\.)*)"')
# A header line states the ABI or analysis assumption the body rests on.
ASSUMES = re.compile(r"^\s*// assumes:\s*(.+?)\s*$", re.MULTILINE)


def decode(body):
    """Decode the base64 pseudocode of one sweep-export row."""
    return base64.b64decode(body).decode("utf-8", "replace")


def function_reasons(body):
    """The opaque-effect reasons the pseudocode of one function states."""
    counts = Counter()
    text = decode(body)
    for match in EFFECT.finditer(text):
        reason = match.group(1).strip()
        if reason:
            counts[reason] += 1
    for match in OPAQUE.finditer(text):
        reason = match.group(1).strip()
        if reason:
            counts[reason] += 1
    return counts


def function_assumptions(body):
    """The `// assumes:` header lines the pseudocode of one function states."""
    counts = Counter()
    for match in ASSUMES.finditer(decode(body)):
        assumption = match.group(1).strip()
        if assumption:
            counts[assumption] += 1
    return counts


def index_reasons(zword, target, store):
    """The reasons the function index states for the module."""
    command = [zword, "function-at", target, "0x0", "--store", str(store)]
    proc = subprocess.run(command, text=True, capture_output=True, encoding="utf-8",
                          errors="replace")
    if proc.returncode != 0:
        return {}
    try:
        answer = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {}
    counts = Counter()
    for group in (answer.get("partial_reasons") or {}).values():
        if not isinstance(group, dict):
            continue
        for item in group.get("reasons", []):
            if isinstance(item, dict) and isinstance(item.get("reason"), str):
                counts[item["reason"]] += 1
    return dict(counts)


def partial_rows(tsv):
    rows = []
    for line_no, line in enumerate(tsv.read_text(encoding="utf-8").splitlines(), 1):
        if not line:
            continue
        fields = line.split("\t")
        if len(fields) != 4:
            raise ValueError(
                f"{tsv}:{line_no}: expected 4 tab-separated fields, got {len(fields)}"
            )
        address, status, body, details = fields
        if status != "partial":
            continue
        rows.append((address, body, json.loads(details)))
    return rows


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def self_test():
    body = base64.b64encode(
        b"// assumes: x86_16_cdecl_far at 1 call with inferred arguments\n"
        b"void f() {\n"
        b"    g(); /* opaque memory: 16-bit call stack and ABI effects are not modeled */\n"
        b"    h(); /* opaque memory: 16-bit call stack and ABI effects are not modeled */\n"
        b"    i(); /* opaque flags: int 0x21 enters a handler */\n"
        b"    __opaque(\"in al, dx reads an I/O port; the port value is not modeled\", memory);\n"
        b"    __opaque(\"unmodeled instruction\");\n"
        b"}\n"
    ).decode("ascii")
    counts = function_reasons(body)
    assert counts["16-bit call stack and ABI effects are not modeled"] == 2, counts
    assert counts["int 0x21 enters a handler"] == 1, counts
    assert counts["in al, dx reads an I/O port; the port value is not modeled"] == 1, counts
    assert counts["unmodeled instruction"] == 1, counts
    assumptions = function_assumptions(body)
    assert assumptions == {"x86_16_cdecl_far at 1 call with inferred arguments": 1}, assumptions

    with tempfile.TemporaryDirectory() as directory:
        tsv = Path(directory) / "export.tsv"
        partial = json.dumps({"sweep_status": "partial", "decompilation_artifact_id": "p1"})
        complete = json.dumps({"sweep_status": "complete", "decompilation_artifact_id": "p2"})
        tsv.write_text(
            f"0x1000\tpartial\t{body}\t{partial}\n"
            f"0x1010\tcomplete\t{body}\t{complete}\n",
            encoding="utf-8",
        )
        rows = partial_rows(tsv)
        assert [address for address, _, _ in rows] == ["0x1000"]
        assert rows[0][2]["decompilation_artifact_id"] == "p1"
    print("self-test ok")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tsv", type=Path, nargs="?", help="sweep-export TSV")
    parser.add_argument(
        "target", nargs="?", help="file or binary-id passed to zword function-at"
    )
    parser.add_argument("--zword", default="zword", help="zword executable")
    parser.add_argument("--store", type=Path, help="store directory passed to zword")
    parser.add_argument("--output", type=Path, help="write a JSON report here")
    parser.add_argument("--max-rows", type=int, help="stop after this many partial rows")
    parser.add_argument(
        "--index-reasons",
        action="store_true",
        help="also count the function-index reasons of the module",
    )
    parser.add_argument(
        "--self-test", action="store_true", help="run the internal check and exit"
    )
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0
    if args.tsv is None:
        parser.error("tsv is required unless --self-test is given")

    rows = partial_rows(args.tsv)
    if args.max_rows is not None:
        rows = rows[: args.max_rows]
    totals = Counter()
    assumption_totals = Counter()
    per_row = []
    for address, body, details in rows:
        counts = function_reasons(body)
        assumptions = function_assumptions(body)
        totals.update(counts)
        assumption_totals.update(assumptions)
        per_row.append(
            {
                "address": address,
                "decompilation_artifact_id": details.get("decompilation_artifact_id"),
                "reasons": dict(counts),
                "assumptions": dict(assumptions),
            }
        )

    report = {
        "tsv": str(args.tsv),
        "tsv_sha256": sha256(args.tsv),
        "target": args.target,
        "partial_rows": len(rows),
        "rows_with_reasons": sum(
            1 for row in per_row if row["reasons"] or row["assumptions"]
        ),
        "totals": dict(totals.most_common()),
        "assumptions": dict(assumption_totals.most_common()),
        "rows": per_row,
    }
    if args.index_reasons:
        if args.target is None:
            parser.error("--index-reasons needs a target")
        report["index_reasons"] = index_reasons(
            args.zword, args.target, args.store or ".zword"
        )
    for reason, count in totals.most_common():
        print(f"{count:8d}  {reason}")
    for assumption, count in assumption_totals.most_common():
        print(f"{count:8d}  assumes: {assumption}")
    if args.output is not None:
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"report: {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
