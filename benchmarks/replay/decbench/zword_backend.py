"""DecBench backend for Zword (out-of-tree plugin).

Importing this module registers the decompiler id ``zword`` with DecBench's
registry, following the plugin contract in DecBench's ``docs/decompilers.md``
(Part I). The backend drives the Zword CLI: one ``zword decompile`` process per
target address against a per-binary store, so the index is built once and reused.

What the backend does and does not do:

* It is handed the stripped copy the run driver makes, plus the DWARF ``low_pc``
  target addresses (``function_names``), like every other backend. It never sees
  symbols or debug info; ``--no-debug-info`` is passed as a second guard.
* Each target is decompiled through Zword's own function index (the normal
  ``decompile <binary> <address>`` route). Zword resolves an address to the
  function that contains it, so the reply's ``function.address`` is checked
  against the target. When Zword's index puts the target inside a different
  function (or has no function there), the target is retried with
  ``--assume-entry``, which tells Zword the address is a function start; the
  eval kit gives external submitters the same information. The route taken is
  recorded per function in ``metadata["zword_route"]``.
* The pseudocode is stored exactly as Zword prints it (all pages joined). No
  rewriting, no per-function fixes. DecBench applies its own sanitizer and
  compilability fixup to every backend's text at evaluation time.
* ``VariableInfo`` is reported for the parameters and locals Zword's text
  declares, with the types Zword printed (``zword_variables``): the
  declarations are read with DecBench's own C declaration parser (the one its
  code-only fallback uses), arguments keep their position in Zword's printed
  signature (Zword prints integer arguments in ABI register order), and a frame
  variable carries its stack offset from Zword's frame naming (``local_<hex>``,
  ``local_<hex>_<bits>`` and ``buf_<hex>`` are that many bytes below the stack
  pointer at entry; ``var_<hex>`` is below the saved x86-64 frame pointer,
  eight bytes below entry RSP; ``stack_<hex>`` and ``local_res<hex>`` that many above), in
  Zword's own offset space. Nothing comes from the source, debug info or the
  dataset.
* ``line_mappings`` (and each variable's ``line_numbers`` and ``addresses``) come
  from the evidence Zword saves with every decompilation: ``decompile
  --evidence`` gives the printed lines with their tokens, and the saved
  provenance document (``read-semantic-document ... ssa``) the instructions
  each token was made from (``line_addresses``). With them type_match pairs
  variables by argument position, stack offset and instruction address, as it
  does for the decompilers that report the same evidence; a function without
  them keeps DecBench's legacy correspondence (``fallback_only``). They are an
  experiment and off unless ``ZWORD_LINE_MAPS=1``: most of the type_match gain
  stays when the addresses are wrong (README, "Line maps").

Environment:
    ZWORD_BIN             path to the zword executable (default: ``zword`` on PATH)
    ZWORD_WORK_DIR        parent directory for per-binary stores (default: tmp)
    ZWORD_FN_TIMEOUT      per-function wall-clock budget, seconds (default 600,
                          DecBench's shared per-function budget)
    ZWORD_BINARY_TIMEOUT  per-binary wall-clock budget, seconds (default 3600,
                          DecBench's shared per-binary budget)
    ZWORD_VERSION         version string to report (default: ``zword --version``)
    ZWORD_LINE_MAPS       1 also reports line maps (experimental, default 0)
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

from decbench.decompilers.base import Decompiler
from decbench.decompilers.raw import common
from decbench.decompilers.registry import register_decompiler
from decbench.models.decompilation import (
    DecompilationResult,
    DecompilerMetadata,
    FunctionDecompilation,
    LineMapping,
    VariableInfo,
)

_l = logging.getLogger(__name__)

_MAX_PAGE_BYTES = 1048576  # zword's largest accepted page
_MAX_PAGES = 256
_DOCUMENT_PAGE = 65536  # zword's largest page of a saved document

# Zword's frame names (src/decompile/inferred_types/frame.rs, readable_text.rs,
# summary.rs): the offset in hex from the stack pointer at entry.
_FRAME_BELOW = re.compile(r"^(?:local|buf)_([0-9a-f]+)(?:_(?:8|16|32|64|128))?$")
_FRAME_RBP = re.compile(r"^var_([0-9a-f]+)(?:_(?:8|16|32|64|128))?$")
_FRAME_ABOVE = re.compile(r"^(?:stack|local_res)_?([0-9a-f]+)(?:_(?:8|16|32|64|128))?$")
_TYPE_BYTES = {
    "bool": 1, "_Bool": 1, "char": 1, "int8_t": 1, "uint8_t": 1,
    "int16_t": 2, "uint16_t": 2, "short": 2,
    "int32_t": 4, "uint32_t": 4, "int": 4, "float": 4,
    "int64_t": 8, "uint64_t": 8, "double": 8,
    "int128_t": 16, "uint128_t": 16,
}  # fmt: skip


def frame_offset(name: str) -> int | None:
    """Stack offset of a Zword frame variable from its name, in Zword's space."""
    m = _FRAME_BELOW.match(name)
    if m:
        return -int(m.group(1), 16)
    m = _FRAME_RBP.match(name)
    if m:
        return -8 - int(m.group(1), 16)
    m = _FRAME_ABOVE.match(name)
    if m:
        return int(m.group(1), 16)
    return None


def zword_variables(code: str, function_name: str) -> list[VariableInfo]:
    """The parameters and locals Zword's text declares, as ``VariableInfo``.

    Declarations, types and argument positions are what DecBench's own C
    parser reads from the text (``discover_variables``, the code-only
    fallback's parser); this adds the stack offset of each frame variable
    from Zword's frame naming and the byte size of a fixed-width type. The
    result is a function of the printed text alone.
    """
    from decbench.metrics.variable_features import discover_variables

    out: list[VariableInfo] = []
    for var in discover_variables(code, function_name):
        spelling = " ".join(var.type.replace("const ", "").split())
        size = _TYPE_BYTES.get(spelling)
        out.append(
            VariableInfo(
                name=var.name,
                type=var.type,
                stack_offset=frame_offset(var.name),
                size=size,
                kind=var.kind,
                arg_index=var.arg_index,
            )
        )
    return out


# ------------------------------------------------------------ line evidence
# A token of a printed line is [start, len, kind, origin, basis, flags, ...]
# (src/decompile/tokens.rs): `origin` is a set of instructions in the saved
# provenance document, and an entity of kind 1 names an SSA variable.
_TOKEN_TYPE = 9
_FLAG_ENTITY, _ENTITY_VARIABLE = 2, 1
_ASSIGNED = re.compile(r"\s*=(?!=)")


def _is_variable(token: list[int]) -> bool:
    return len(token) > 6 and bool(token[5] & _FLAG_ENTITY) and token[6] == _ENTITY_VARIABLE


def _is_write(text: str, tokens: list[list[int]], index: int) -> bool:
    """Whether the variable at ``tokens[index]`` is assigned there (``v1 = ...``)."""
    start, size = tokens[index][0], tokens[index][1]
    if not _ASSIGNED.match(text, start + size):
        return False
    before = text[:start].rstrip()
    if not before or before[-1] not in "*&!~-+/%|^<>.":
        return True
    # `struct s *v1 = ...`: the star belongs to the declaration's type.
    for token in reversed(tokens[:index]):
        if token[1]:
            spelled = text[token[0] : token[0] + token[1]]
            return token[2] == _TOKEN_TYPE and "(" not in spelled and token[0] + token[1] == start
    return False


def line_addresses(
    lines: list[dict[str, Any]], instructions: list[list[int]], origins: list[list[int]]
) -> dict[int, set[int]]:
    """The instructions of each printed line (1-based), from Zword's saved evidence.

    A line's instructions are those its tokens were made from, except:

    * the read of a variable cites the instruction that computed the value,
      which is the assignment's, on the assignment's line;
    * an empty token cites address arithmetic the text does not show (the
      prologue's stack pointer, for a frame variable);
    * an expression several statements compute has one value and one set of
      instructions. An instruction that a token of another line cites alone
      is that line's, and one of the arithmetic above is no line's.

    Nothing is estimated: an instruction no token cites is on no line.
    """
    rows: dict[int, list[list[int]]] = {}
    alone: dict[int, set[int]] = {}
    implicit: set[int] = set()
    for number, line in enumerate(lines, 1):
        text, tokens = line.get("text", ""), line.get("tokens") or []
        # Token positions are bytes; the text Zword prints can hold others.
        data = text.encode("utf-8")
        if len(data) != len(text):
            text = data.decode("latin-1")
        read = {
            token[3]
            for index, token in enumerate(tokens)
            if _is_variable(token) and not _is_write(text, tokens, index)
        }
        kept = []
        for index, token in enumerate(tokens):
            members = origins[token[3]]
            if not members:
                continue
            if not token[1]:
                implicit.update(members)
                continue
            if _is_variable(token) and not _is_write(text, tokens, index):
                continue
            if token[3] in read and (_is_variable(token) or token[2] == _TOKEN_TYPE):
                # `v3 = v1;`: the value assigned is the one `v1` holds.
                continue
            kept.append(members)
            if len(members) == 1:
                alone.setdefault(members[0], set()).add(number)
        if kept:
            rows[number] = kept
    out: dict[int, set[int]] = {}
    for number, kept in rows.items():
        found: set[int] = set()
        for members in kept:
            if len(members) == 1:
                found.add(members[0])
                continue
            for member in members:
                owners = alone.get(member)
                if (number in owners) if owners else (member not in implicit):
                    found.add(member)
        if found:
            out[number] = {int(instructions[member][0]) for member in found}
    return out


def add_line_evidence(
    code: str, variables: list[VariableInfo], addresses: dict[int, set[int]]
) -> list[LineMapping]:
    """Line maps, and the lines and instructions of each variable, in place.

    As DecBench's own backends do it: a variable's instructions are those of
    the lines that mention it.
    """
    names: dict[str, VariableInfo] = {}
    repeated = set()
    for variable in variables:
        if variable.name in names:
            repeated.add(variable.name)
        names[variable.name] = variable
    mentioned: dict[str, set[int]] = {}
    inside_comment = False
    for number, text in enumerate(code.split("\n"), 1):
        shown, inside_comment = _without_comments(text, inside_comment)
        for match in _NAME.finditer(shown):
            name = match.group()
            if name in names and name not in repeated and not _FIELD.search(shown, 0, match.start()):
                mentioned.setdefault(name, set()).add(number)
    for name, numbers in mentioned.items():
        variable = names[name]
        variable.line_numbers = sorted(numbers)
        variable.addresses = sorted(
            {address for number in numbers for address in addresses.get(number, ())}
        )
    return common.merge_line_addresses(addresses)


_NAME = re.compile(r"(?<![\w$])[A-Za-z_]\w*")
_FIELD = re.compile(r"(?:\.|->)\s*$")
_LITERAL = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|/\*.*?\*/|//.*")


def _without_comments(text: str, inside: bool) -> tuple[str, bool]:
    if inside:
        end = text.find("*/")
        if end < 0:
            return "", True
        text = " " * (end + 2) + text[end + 2 :]
    text = _LITERAL.sub(lambda match: " " * len(match.group()), text)
    start = text.find("/*")
    return (text[:start], True) if start >= 0 else (text, False)


def _zword_bin() -> str | None:
    configured = os.environ.get("ZWORD_BIN")
    if configured:
        return configured if os.access(configured, os.X_OK) else None
    return shutil.which("zword")


def _definition_name(code: str, addr: int) -> str:
    """The identifier of the top-level function definition Zword printed.

    Zword prints local struct definitions before the function, so the first
    ``{`` is not necessarily the function. DecBench's own splitter finds the
    definitions; prefer Zword's address-derived name when several appear.
    """
    from decbench.decompilers.dockerized import split_c_functions

    names = list(split_c_functions(code))
    if not names:
        m = re.search(r"\b(sub_[0-9a-fA-F]+)\s*\(", code)
        return m.group(1) if m else f"sub_{addr:x}"
    preferred = f"sub_{addr:x}"
    if preferred in names:
        return preferred
    for name in names:
        if name.startswith("sub_"):
            return name
    return names[-1]


def variables_path(c_path: Path) -> Path:
    """The sidecar of an artifact's variables and line maps: ``<dec>_<stem>.vars.json``.

    DecBench's stored artifacts (``.c`` + ``.toml``) carry neither; its
    in-process pipeline evaluates the backend's result in memory, where both
    are present. The sidecar keeps them for the evaluation of a stored tree
    (``evaluate_tree.py``).
    """
    return c_path.with_name(c_path.name[: -len(".c")] + ".vars.json")


def write_variables(res: DecompilationResult, c_path: Path) -> None:
    rows = {
        f"0x{fd.address:x}": {
            "variables": [v.model_dump() for v in fd.variables],
            "line_mappings": [[m.line_number, m.addresses] for m in fd.line_mappings],
        }
        for fd in res.functions.values()
    }
    dst = variables_path(c_path)
    tmp = dst.with_name(dst.name + ".tmp")
    tmp.write_text(json.dumps(rows, sort_keys=True))
    os.replace(tmp, dst)


def attach_variables(res: DecompilationResult, c_path: Path, line_maps: bool = True) -> int:
    """Put the sidecar's evidence back on a loaded artifact; returns functions done.

    ``line_maps=False`` attaches the variables without their lines and
    instructions, which keeps type_match on its legacy correspondence.
    """
    path = variables_path(c_path)
    if not path.is_file():
        return 0
    rows = json.loads(path.read_text())
    done = 0
    for fd in res.functions.values():
        row = rows.get(f"0x{fd.address:x}")
        if row is None:
            continue
        if isinstance(row, list):  # a sidecar without line maps
            row = {"variables": row, "line_mappings": []}
        fd.variables = [VariableInfo(**v) for v in row["variables"]]
        if line_maps:
            fd.line_mappings = [
                LineMapping(line_number=line, addresses=found)
                for line, found in row["line_mappings"]
            ]
        else:
            for variable in fd.variables:
                variable.line_numbers, variable.addresses = [], []
        done += 1
    return done


@register_decompiler("zword")
class ZwordDecompiler(Decompiler):
    """Zword through its CLI, one decompile per target address."""

    name = "zword"
    display_name = "Zword"

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._version: str | None = None

    def is_available(self) -> bool:
        return _zword_bin() is not None

    def get_version(self) -> str | None:
        if self._version is None:
            configured = os.environ.get("ZWORD_VERSION")
            if configured:
                self._version = configured
            else:
                exe = _zword_bin()
                out = ""
                if exe:
                    try:
                        out = subprocess.run(
                            [exe, "--version"], capture_output=True, text=True, timeout=30
                        ).stdout.strip()
                    except Exception:  # noqa: BLE001
                        out = ""
                m = re.search(r"(\d+\.\d+\.\d+\S*)", out)
                self._version = m.group(1) if m else (out or "unknown")
        return self._version

    # ------------------------------------------------------------------ CLI
    def _run(self, argv: list[str], timeout: float) -> dict[str, Any]:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        out = proc.stdout.strip()
        if not out:
            raise RuntimeError(f"zword exit {proc.returncode}: {proc.stderr.strip()[:300]}")
        try:
            return json.loads(out)
        except ValueError as e:
            raise RuntimeError(f"zword printed non-JSON (exit {proc.returncode}): {out[:300]}") from e

    def _decompile_pages(
        self,
        exe: str,
        target: str,
        addr: int,
        store: Path,
        deadline: float,
        assume_entry: bool,
        lines: list[dict[str, Any]] | None = None,
    ) -> tuple[str | None, dict[str, Any]]:
        """All pages of one decompile; returns (pseudocode, first reply).

        With ``lines``, the saved decompilation is read again as lines with
        their tokens (``--evidence``), which are added to it; the text is
        theirs.
        """
        fn_timeout = float(os.environ.get("ZWORD_FN_TIMEOUT") or 600)
        parts: list[str] = []
        first: dict[str, Any] = {}
        offset = 0
        for _ in range(_MAX_PAGES):
            left = min(fn_timeout, deadline - time.time())
            if left <= 1:
                raise subprocess.TimeoutExpired("zword decompile", left)
            argv = [
                exe, "decompile", target, f"0x{addr:x}",
                "--store", str(store),
                "--budget-ms", str(int(fn_timeout * 1000)),
                "--no-debug-info",
                "--detail", "full",
                "--max-bytes", str(_MAX_PAGE_BYTES),
                "--offset", str(offset),
            ]  # fmt: skip
            if assume_entry:
                argv.append("--assume-entry")
            if lines is not None:
                argv.append("--evidence")
            reply = self._run(argv, timeout=left)
            if not first:
                first = reply
            text = reply.get("pseudocode")
            if lines is not None and isinstance(reply.get("lines"), list):
                lines.extend(reply["lines"])
                text = "".join(line["text"] + "\n" for line in reply["lines"])
            if not isinstance(text, str):
                return None, first
            parts.append(text if text.endswith("\n") or not text else text + "\n")
            nxt = reply.get("next_offset")
            if reply.get("complete_text") or nxt is None:
                return "".join(parts), first
            offset = int(nxt)
        return None, first

    def _line_addresses(
        self,
        exe: str,
        target: str,
        addr: int,
        store: Path,
        deadline: float,
        assume_entry: bool,
        code: str,
        reply: dict[str, Any],
    ) -> dict[int, set[int]]:
        """The instructions of each line of ``code``; empty when Zword saved none."""
        lines: list[dict[str, Any]] = []
        text, again = self._decompile_pages(
            exe, target, addr, store, deadline, assume_entry, lines
        )
        pin = (reply.get("decompilation") or {}).get("artifact_id")
        if any("\n" in line["text"] for line in lines):
            raise RuntimeError("a line of the text holds a line break")
        if text != code or pin is None or (again.get("decompilation") or {}).get(
            "artifact_id"
        ) != pin:
            raise RuntimeError("the evidence is of another text than the pseudocode")
        data = b""
        offset: int | None = 0
        # An assumed entry has no row in the function index.
        entry = str((reply.get("function") or {}).get("address") or reply["address"])
        while offset is not None:
            page = self._run(
                [exe, "read-semantic-document", str(reply["binary_id"]), entry, pin, "ssa",
                 "--store", str(store), "--limit", str(_DOCUMENT_PAGE), "--offset", str(offset)],
                timeout=max(1.0, deadline - time.time()),
            )  # fmt: skip
            if "data_base64" not in page:
                raise RuntimeError(f"no provenance document: {page.get('message')}")
            data += base64.b64decode(page["data_base64"])
            offset = page.get("next_offset")
        document = json.loads(data)
        if "origins" not in document:
            return {}
        return line_addresses(lines, document["instructions"], document["origins"])

    @staticmethod
    def _entry_of(reply: dict[str, Any]) -> int | None:
        fn = reply.get("function") or {}
        value = fn.get("address")
        try:
            return int(value, 16) if isinstance(value, str) else None
        except ValueError:
            return None

    @staticmethod
    def _same_entry(a: int | None, b: int) -> bool:
        return a is not None and (a == b or (a & ~1) == (b & ~1))

    def decompile_binary(
        self,
        binary_path: Path,
        functions: list[tuple[str, int]] | None = None,
        output_dir: Path | None = None,
        function_names: set[int] | None = None,
        progress_path: Path | None = None,
    ) -> DecompilationResult:
        exe = _zword_bin()
        if exe is None:
            raise RuntimeError("zword is not available (set ZWORD_BIN)")
        binary_path = Path(binary_path)
        start = time.time()
        deadline = start + float(os.environ.get("ZWORD_BINARY_TIMEOUT") or 3600)

        targets: list[int] = sorted(common.addr_targets_of(function_names) or set())
        if not targets and functions:
            targets = sorted({int(a) for _n, a in functions})

        work_root = os.environ.get("ZWORD_WORK_DIR")
        if work_root:
            Path(work_root).mkdir(parents=True, exist_ok=True)
        store_parent = Path(tempfile.mkdtemp(prefix=f"zword-{binary_path.name}-", dir=work_root))
        store = store_parent / "store"

        funcs: dict[str, FunctionDecompilation] = {}
        failed: list[str] = []
        failures: dict[str, str] = {}
        routes: dict[str, int] = {}
        timed_out = False
        target = str(binary_path)
        line_maps = os.environ.get("ZWORD_LINE_MAPS", "0") == "1"
        no_line_maps: dict[str, str] = {}

        def result() -> DecompilationResult:
            return DecompilationResult(
                binary_path=binary_path,
                binary_name=binary_path.stem,
                decompiler=DecompilerMetadata(
                    decompiler_name=self.id,
                    decompiler_version=self.get_version(),
                    total_time_seconds=time.time() - start,
                    timeout_occurred=timed_out,
                    failed_functions=list(failed),
                    extra={
                        "routes": dict(routes),
                        "failures": dict(failures),
                        "no_line_maps": dict(no_line_maps),
                    },
                ),
                functions=dict(funcs),
                output_dir=output_dir,
            )

        try:
            for addr in targets:
                label = f"sub_{addr:x}"
                if time.time() >= deadline:
                    timed_out = True
                    failed.append(label)
                    failures[label] = "binary_timeout"
                    continue
                route = "index"
                try:
                    code, reply = self._decompile_pages(exe, target, addr, store, deadline, False)
                    if target == str(binary_path) and isinstance(reply.get("binary_id"), str):
                        target = reply["binary_id"]
                    entry = self._entry_of(reply)
                    if code is None or not self._same_entry(entry, addr):
                        route = "assume_entry"
                        code2, reply2 = self._decompile_pages(
                            exe, target, addr, store, deadline, True
                        )
                        if code2 is not None:
                            code, reply = code2, reply2
                        else:
                            code = None
                            reply = reply2 or reply
                except subprocess.TimeoutExpired:
                    failed.append(label)
                    failures[label] = "function_timeout"
                    continue
                except Exception as e:  # noqa: BLE001
                    failed.append(label)
                    failures[label] = f"error: {str(e)[:200]}"
                    continue
                if not code or not code.strip():
                    failed.append(label)
                    failures[label] = f"no_pseudocode: status={reply.get('status')}"
                    continue
                name = _definition_name(code, addr)
                dec = reply.get("decompilation") or {}
                routes[route] = routes.get(route, 0) + 1
                variables = zword_variables(code, name)
                mappings: list[LineMapping] = []
                if line_maps:
                    try:
                        mappings = add_line_evidence(
                            code,
                            variables,
                            self._line_addresses(
                                exe, target, addr, store, deadline, route != "index", code, reply
                            ),
                        )
                    except Exception as e:  # noqa: BLE001 - the text stands without them
                        no_line_maps[label] = str(e)[:200]
                # Two starts can print the same name: an ELF exports one
                # name at several symbol versions (libbsd's strnunvis@@LIBBSD_0.2
                # and strnunvis@LIBBSD_0.9.1). Keep both; the scorer relabels
                # each by its address.
                key = name if name not in funcs else f"{name}@0x{addr:x}"
                funcs[key] = FunctionDecompilation(
                    name=name,
                    address=addr,
                    decompiled_code=code,
                    line_count=code.count("\n") + 1,
                    line_mappings=mappings,
                    variables=variables,
                    metadata={
                        **common.extract_metrics(code),
                        "zword_route": route,
                        "zword_status": reply.get("status"),
                        "zword_decompilation_status": dec.get("status"),
                        "zword_entry": (reply.get("function") or {}).get("address"),
                        "zword_address_match": reply.get("address_match"),
                    },
                )
                if progress_path:
                    common.dump_progress(progress_path, result())
        finally:
            shutil.rmtree(store_parent, ignore_errors=True)

        res = result()
        if output_dir:
            output_dir.mkdir(parents=True, exist_ok=True)
            res.to_c_file(output_dir / f"{self.name}_{binary_path.stem}.c")
            res.to_toml(output_dir / f"{self.name}_{binary_path.stem}.toml")
        return res
