"""Compare the functions Zword lists in the ROMs of build.sh with their symbols.

usage: python measure.py ZWORD ROM_FOLDER [RESULT.tsv]

Every ROM gets a fresh store. Code that the start-up code copies to IWRAM is
mapped where it runs, as docs/gba.md tells. An address with a function symbol
counts once, however many names it has. Exits with 1 when a sweep fails.
"""

import concurrent.futures
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

COLUMNS = [
    "rom", "sha256", "functions", "listed", "found", "recall", "precision",
    "found_complete", "other", "other_complete",
]


def run(engine, state, *arguments):
    done = subprocess.run(
        [engine, *map(str, arguments)], capture_output=True, text=True, encoding="utf-8",
        env={**os.environ, "ZWORD_STATE_DIR": str(state)},
    )
    if done.returncode:
        raise RuntimeError(f"{arguments}: {(done.stdout + done.stderr)[-500:]}")
    return done.stdout


def functions(symbols):
    found = set()
    for line in symbols.read_text().splitlines():
        field = line.split()
        if len(field) >= 8 and field[3] == "FUNC" and field[6] != "UND":
            found.add(int(field[1], 16) & ~1)
    return found


def measure(engine, rom):
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        folder = Path(folder)
        store, state, export = folder / "store", folder / "state", folder / "export.tsv"
        target = rom
        copied = re.search(
            r"\.iwram\s+(\w+)\s+(\w+)\s+(\w+)", rom.with_suffix(".map").read_text()
        )
        if copied and int(copied[1], 16):
            size = int(copied[1], 16) + 3 & ~3
            view = run(
                engine, state, "firmware", "select", rom, "--store", store,
                "--map", f"0x{copied[3]}:0x{copied[2]}:{size:#x}",
            )
            target = json.loads(view)["binary_id"]
        run(engine, state, "sweep-export", target, "--store", store, "--output", export)
        listed = {}
        for line in export.read_text(encoding="utf-8").splitlines():
            address, status = line.split("\t")[:2]
            listed[int(address, 16)] = status
        # Stored inputs are read-only, which stops their removal on Windows.
        for path in store.rglob("*"):
            if path.is_file():
                path.chmod(stat.S_IWRITE | stat.S_IREAD)
    expected = functions(rom.with_suffix(".sym"))
    found = expected & listed.keys()
    other = listed.keys() - expected
    return [
        rom.stem, hashlib.sha256(rom.read_bytes()).hexdigest(), len(expected), len(listed),
        len(found), f"{len(found) / len(expected):.3f}", f"{len(found) / max(1, len(listed)):.3f}",
        sum(listed[address] == "complete" for address in found), len(other),
        sum(listed[address] == "complete" for address in other),
    ]


def main():
    engine = str(Path(sys.argv[1]).resolve())
    roms = sorted(Path(sys.argv[2]).resolve().glob("*.gba"))
    failed = False
    rows = []
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for rom, job in [(rom, pool.submit(measure, engine, rom)) for rom in roms]:
            try:
                rows.append(job.result())
            except RuntimeError as error:
                failed = True
                print(f"{rom.stem}: {error}", file=sys.stderr)
    text = "".join("\t".join(map(str, row)) + "\n" for row in [COLUMNS, *rows])
    if len(sys.argv) > 3:
        Path(sys.argv[3]).write_text(text, newline="\n")
    if rows:
        print(f"{len(rows)} ROMs")
        for name in ["functions", "recall", "precision", "other", "other_complete"]:
            values = [float(row[COLUMNS.index(name)]) for row in rows]
            print(f"{name}: {min(values):g} to {max(values):g}, sum {sum(values):g}")
    sys.exit(failed or not rows)


if __name__ == "__main__":
    main()
