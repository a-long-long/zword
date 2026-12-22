#!/usr/bin/env python3
"""Count partial_reasons for partial rows of a zword sweep-export TSV."""

import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def reason_tokens(answer):
    counts = Counter()
    reasons = answer.get("partial_reasons")
    if not isinstance(reasons, dict):
        return counts
    for group in reasons.values():
        if not isinstance(group, dict):
            continue
        for item in group.get("reasons", []):
            if isinstance(item, dict) and isinstance(item.get("reason"), str):
                counts[item["reason"]] += 1
    return counts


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
        address, status, _body, details = fields
        if status != "partial":
            continue
        rows.append((address, json.loads(details)))
    return rows


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def self_test():
    answer = {
        "partial_reasons": {
            "decompilation": {
                "state": "incomplete",
                "reasons": [
                    {"reason": "unwind_part"},
                    {"reason": "x87_result"},
                    {"reason": "unwind_part"},
                ],
            },
            "string_index": {
                "state": "bounded",
                "reasons": [{"reason": "data_runs_missing"}],
            },
        }
    }
    expected = Counter(
        {"unwind_part": 2, "x87_result": 1, "data_runs_missing": 1}
    )
    assert reason_tokens(answer) == expected

    with tempfile.TemporaryDirectory() as directory:
        tsv = Path(directory) / "export.tsv"
        partial = json.dumps(
            {"sweep_status": "partial", "decompilation_artifact_id": "p1"}
        )
        complete = json.dumps(
            {"sweep_status": "complete", "decompilation_artifact_id": "p2"}
        )
        tsv.write_text(
            f"0x1000\tpartial\tYm9keQ==\t{partial}\n"
            f"0x1010\tcomplete\tYm9keQ==\t{complete}\n",
            encoding="utf-8",
        )
        rows = partial_rows(tsv)
        assert [address for address, _ in rows] == ["0x1000"]
        assert rows[0][1]["decompilation_artifact_id"] == "p1"
    print("self-test ok")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tsv", type=Path, nargs="?", help="sweep-export TSV")
    parser.add_argument(
        "target", nargs="?", help="file or binary-id passed to zword decompile"
    )
    parser.add_argument("--zword", default="zword", help="zword executable")
    parser.add_argument("--store", type=Path, help="store directory passed to zword")
    parser.add_argument("--output", type=Path, help="write a JSON report here")
    parser.add_argument("--max-rows", type=int, help="stop after this many partial rows")
    parser.add_argument(
        "--self-test", action="store_true", help="run the internal check and exit"
    )
    args = parser.parse_args()

    if args.self_test:
        self_test()
        return 0
    if args.tsv is None or args.target is None:
        parser.error("tsv and target are required unless --self-test is given")

    rows = partial_rows(args.tsv)
    if args.max_rows is not None:
        rows = rows[: args.max_rows]
    totals = Counter()
    per_row = []
    for address, details in rows:
        cmd = [args.zword, "decompile", args.target, address, "--detail", "full"]
        if args.store is not None:
            cmd.extend(["--store", str(args.store)])
        proc = subprocess.run(cmd, text=True, capture_output=True)
        if proc.returncode != 0:
            print(
                f"{address}: zword exited {proc.returncode}: {proc.stderr.strip()}",
                file=sys.stderr,
            )
            continue
        counts = reason_tokens(json.loads(proc.stdout))
        totals.update(counts)
        per_row.append(
            {
                "address": address,
                "decompilation_artifact_id": details.get(
                    "decompilation_artifact_id"
                ),
                "reasons": dict(counts),
            }
        )

    report = {
        "tsv": str(args.tsv),
        "tsv_sha256": sha256(args.tsv),
        "target": args.target,
        "partial_rows": len(rows),
        "answered_rows": len(per_row),
        "totals": dict(totals.most_common()),
        "rows": per_row,
    }
    for reason, count in totals.most_common():
        print(f"{count:8d}  {reason}")
    if args.output is not None:
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"report: {args.output}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
