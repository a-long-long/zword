# Whole answers of `decompile`

Two functions of bzip2 1.0.8, built with GCC at `-O2` with debug information
from the unchanged sources (BSD-style licence, see <https://sourceware.org/bzip2/>).
Each file is the answer of `decompile` with its default arguments and a
`max_reply_bytes` large enough for all of it, packed with gzip.

- `bzip2-aarch64-O2-50c0.json.gz`: 0x50c0 for AArch64, 290 lines. 55 uses of a
  struct pointer have no member; their list alone takes 14 KB.
- `bzip2-x86_64-O2-de40.json.gz`: 0xde40 for x86-64, 279 lines.

`src/bin/zword_mcp/decompile_budget.rs` cuts them to the default size of a
reply. The text of both fits when the lists get what it leaves.
