"""Parameter classes of every function in `readelf --debug-dump=info -W` output.

usage: dwarf_params.py INFO.txt OUT.json

Classes: i (integer up to 4 bytes, enum), l (8-byte integer), p (pointer),
f, d (float, double), q (other floating point), H<n>f / H<n>d (a structure of
one to four equal floating-point members, or a complex number), s<size> (any
other aggregate), "..." (variable part), "?" (functions of one name whose
parameters differ). OUT.json: `params` maps a function's
name to its classes, `functions` its address (without a Thumb bit) to its name.
"""

import json
import re
import sys

ENTRY = re.compile(r"\s*<(\w+)><(\w+)>: Abbrev Number: (\d+)(?: \((\w+)\))?")
ATTRIBUTE = re.compile(r"\s*<\w+>\s+(DW_AT_\w+)\s*:\s*(.*)")
# Newer readelf prints the form before a value: "(data1) 8".
FORM = re.compile(r"^\((?:implicit_const|[a-z]+\d*|flag_present|GNU_\w+)\)\s*")
WRAPPERS = {f"DW_TAG_{kind}_type" for kind in ("const", "volatile", "restrict")} | {"DW_TAG_typedef"}


class Info:
    def __init__(self, lines):
        self.entries = {}
        path, entry = [], None
        for line in lines:
            if found := ENTRY.match(line):
                if found[3] == "0":
                    entry = None
                    continue
                entry = self.entries[int(found[2], 16)] = {"tag": found[4], "children": []}
                del path[int(found[1], 16) :]
                if path:
                    path[-1]["children"].append(entry)
                path.append(entry)
            elif entry is not None and (found := ATTRIBUTE.match(line)):
                entry[found[1]] = FORM.sub("", found[2].strip())

    def at(self, reference):
        return self.entries[int(re.search(r"<0x(\w+)>", reference)[1], 16)]

    def attribute(self, entry, name):
        """An attribute of the entry or of the declaration it stands for."""
        for _ in range(4):
            if name in entry:
                return entry[name]
            link = entry.get("DW_AT_abstract_origin") or entry.get("DW_AT_specification")
            if link is None:
                return None
            entry = self.at(link)
        return None

    def type(self, reference):
        while reference:
            entry = self.at(reference)
            if entry["tag"] not in WRAPPERS:
                return entry
            reference = entry.get("DW_AT_type")
        return None

    def members(self, entry, depth=0):
        """The floating-point leaves of a type, None if it has any other."""
        if entry is None or depth > 6:
            return None
        if entry["tag"] == "DW_TAG_base_type":
            encoding = entry.get("DW_AT_encoding", "")
            if "float" not in encoding or "complex" in encoding:
                return None
            return [{4: "f", 8: "d"}.get(size(entry), "q")]
        if entry["tag"] == "DW_TAG_array_type":
            inner = self.members(self.type(entry.get("DW_AT_type")), depth + 1)
            count = 1
            for child in entry["children"]:
                if child["tag"] == "DW_TAG_subrange_type":
                    if "DW_AT_upper_bound" not in child:
                        return None
                    count *= int(child["DW_AT_upper_bound"].split()[0], 0) + 1
            return inner * count if inner and count <= 8 else None
        if entry["tag"] == "DW_TAG_structure_type":
            found = []
            for child in entry["children"]:
                if child["tag"] == "DW_TAG_member":
                    inner = self.members(self.type(child.get("DW_AT_type")), depth + 1)
                    if inner is None:
                        return None
                    found += inner
            return found or None
        return None

    def parameter(self, reference):
        entry = self.type(reference)
        if entry is None:
            return "?"
        if entry["tag"] == "DW_TAG_base_type":
            encoding = entry.get("DW_AT_encoding", "")
            if "complex" in encoding:
                return "H2f" if size(entry) == 8 else "H2d"
            if "float" in encoding:
                return {4: "f", 8: "d"}.get(size(entry), "q")
            return "l" if size(entry) == 8 else "i"
        if entry["tag"] in ("DW_TAG_pointer_type", "DW_TAG_reference_type"):
            return "p"
        if entry["tag"] == "DW_TAG_enumeration_type":
            return "i"
        found = self.members(entry)
        if found and len(set(found)) == 1 and len(found) <= 4 and found[0] != "q":
            return f"H{len(found)}{found[0]}"
        return f"s{size(entry)}"


def size(entry):
    try:
        return int(entry.get("DW_AT_byte_size", "0"), 0)
    except ValueError:
        return 0


def functions(info):
    params, addresses, bodies = {}, {}, {}
    for entry in info.entries.values():
        if entry["tag"] != "DW_TAG_subprogram":
            continue
        name = info.attribute(entry, "DW_AT_linkage_name") or info.attribute(entry, "DW_AT_name")
        if not name:
            continue
        name = name.split()[-1]
        defined = "DW_AT_low_pc" in entry
        if defined:
            addresses[int(entry["DW_AT_low_pc"].split()[-1], 16) & ~1] = name
        classes = [
            info.parameter(info.attribute(child, "DW_AT_type"))
            for child in entry["children"]
            if child["tag"] == "DW_TAG_formal_parameter"
        ]
        if any(child["tag"] == "DW_TAG_unspecified_parameters" for child in entry["children"]):
            classes.append("...")
        if not defined and not classes and info.attribute(entry, "DW_AT_prototyped") is None:
            continue
        if defined and name in bodies and bodies[name] != classes:
            # Two static functions of one name: a call does not say which.
            classes = ["?"]
        if defined:
            bodies[name] = classes
        if defined or name not in params:
            params[name] = classes
    return {"params": params, "functions": addresses}


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    with open(sys.argv[1], errors="replace") as lines:
        found = functions(Info(lines))
    with open(sys.argv[2], "w") as out:
        json.dump(found, out)
