# 16-bit NE modules

Zword opens 16-bit NE (New Executable) modules, the format of Windows 3.x
and OS/2 1.x programs and libraries, as an image. It follows their code
from the entry point, lifts it to IR and prints pseudocode through the same
pipeline as the other native formats. LE and LX stay unsupported.

## How NE code is addressed

NE is segmented: code lives in segments of up to 64 KiB, and the header's
entry point is a `CS:IP` pair whose high word is a segment number (from 1).
Zword gives each segment its own 64 KiB window:

> offset `o` in segment number `n` is the address `(n << 16) | o`

The image reports format `ne` and architecture `x86_16`. The entry is
`CS:IP` linearized the same way. A library without an initialization
routine (`CS:IP` 0), or a header that names a segment the table does not
have, has no entry.

A 16-bit near branch is relative to its segment, so the analysis, the IR
lift and the reference index wrap it back into the instruction's window. A
near branch with a 32-bit operand (`0x66`) that would leave the window has
no target, and a fall-through that leaves a window ends the block.

## What is read from the file

- The 64-byte header, the segment table (sector, length, flags, minimum
  allocation), the entry table, the module reference table and the imported
  names table. A segment's file offset is `sector << alignment_shift` (0
  means 9). A segment is never mapped smaller than the bytes the file stores
  for it. The image opens only when the segment table and every segment fit
  in the file; otherwise `inspect` reports it unsupported and `sweep`
  refuses it with the reason. A module that declares zero segments (a
  Windows `.fon` font, for one) has no segment table to read, opens with an
  empty segment list and no entry, and is reported as resource-only: its
  header and resource table are still inspected, while `discovery` and
  `sweep-prepare` report `unsupported` and `decompile --entry` returns the
  resource-only message instead of code.
- The entry table gives every ordinal its segment and offset, and the
  resident and non-resident name tables give the ordinals their names. An
  ordinal whose entry is a constant has no address. The entry point of an
  exported ordinal is an executable address, so it seeds a function start
  in discovery with the confidence of a symbol table (`ne_export` evidence)
  and the name its name table gives it; an ordinal with no name is still an
  exported entry point.
- The relocation records that follow each code **or data** segment. Every
  source type is named as a bounded fixup: `Offset8` (0), `Selector16` (2),
  `Pointer32` (3, a 16:16 far pointer), `Offset16` (5), `Pointer48` (11),
  `Offset32` (13), and 80x87 operating-system fixups. `inspect` reports how
  many patched places of each kind were read (`fixup_counts`). A record
  resolves to an internal place (a fixed segment and offset, a segment
  selector, or a movable segment's entry through the entry table), to an
  import (a module name and the function's name or ordinal, or a module
  selector), or to an OS-fixup reference. A non-additive record's chain of
  patched places is followed until `0xFFFF`, a link outside the segment, or a
  place patched already; `Offset8` and OS fixups do not chain. Internal
  targets outside every declared segment are dropped. A far pointer patched
  into a **code** segment seeds an inferred function start in discovery
  (`ne_far_call` evidence; the v208 through v220 sweep plans carry the v208
  export discovery marker).
  A far pointer patched into a **data** segment is ordinarily a data address
  reported by `xrefs`, but when executable code loads its address into a
  register and performs an indirect far transfer (`FF /3` CALL m16:16 or
  `FF /5` JMP m16:16) through it, its internal target also seeds a function
  and creates a call/jump edge. A contiguous 4-byte-stride table of far
  pointers referenced that way is recognized as a Win16 callback /
  procedure-instance table (`ne_callback` evidence, `ne_callback_S_O`
  inferred names).   Import slots — from far-pointer, selector, offset and
  low-byte records — are named in the function index (`import_at`), using the
  imported name or `ordinal#N` with the library as detail. Under profile 89 an
  indirect far transfer whose pointer slot resolves to a relocation is
  rendered with its named target: an internal target becomes a concrete
  `call(0x...)` / `jump_unrecovered(0x...)` `ControlTarget::Direct`, and an
  import becomes `call(ne_import("KERNEL.91"))` / `jump_indirect(ne_import(...))`
  with the resolved far-pointer record as a comment. Earlier profiles keep the
  computed `CS:IP` pointer expression. In the native C-like emitter (profile 91
  and later) a resolved import far call is named `KERNEL_ordinal_91(...)`, while
  the legacy flat listing prints `call(ne_import("KERNEL.91"))`.
- The entry table, the resident name table and the non-resident name table.
  Ordinals with an entry become function names (`ordinal -> address`) in the
  function index, so `find_function`, `function_at` and `decompile` accept an
  exported name. An entry-table ordinal with no resident or non-resident name
  still seeds a function with the inferred name `ne_ordinal_N`. The
  non-resident table overrides a shorter resident name.
  A bounded summary of the resource table (offset, alignment shift, group
  and resource counts) is shown by `inspect`. The table is a word of
  alignment shift followed by resource type blocks: an 8-byte TYPEINFO
  (type id, resource count, reserved) and `count` 12-byte NAMEINFO rows
  (offset, length, flags, id, handle, usage), ending at a zero type id. The
  read stops at 1 MiB or 4,096 groups; a block that does not fit in the file
  reports `partial` with a truncation warning and the groups read so far.
- Bounds: the metadata and relocation passes read at most 64 MiB of the file
  and refuse a module with more than 2^20 records or 2^22 patched places,
  and an entry table numbers at most 65,535 ordinals. A refused pass names
  no far calls; they stay unsupported in the IR. `inspect` pages at most 64
  export and 64 import rows; the full export rows are used by the index.

Relocations, entry-table ordinals and name-table rows are observed metadata.
That an exported entry or an internal far-pointer target is a liftable
function start is inferred, as with a PE export. `inspect` reports the source of each name (`resident_name_table`,
`nonresident_name_table` or `relocation`) and the resource table's read
status.

## Lifting

The 16-bit lift (`src/x86_16_ir.rs`) covers register and memory moves with
8-bit halves (`al`/`ah` are bits 0 and 8 of `ax`), arithmetic and logic with
flags, shifts, `rol`/`ror` (with rotate CF/OF flags) and `rcl`/`rcr`
(through CF), flag control (`clc`/`stc`/`cmc`/`cld`/`std`, `lahf`/`sahf`
with an explicit `ax` AH slice), `lock` prefixes (an atomic marker over the
underlying operation), two/three-operand `imul`, one-operand `mul`/`imul`/
`div`/`idiv` with `al`/`ah` or `ax`/`dx` accumulators, `push`/`pop` against a
16-bit `sp`, `leave`, `enter` with nesting level 0 (`push bp; mov bp, sp;
sub sp, imm16`), `setcc`, `cmovcc`, `cbw`/`cwd`, `movsx`/`movzx`, `lea`,
segment-register moves (`mov ds,ax`, `push es`) and far-pointer loads
(`les`/`lds`, offset to the register and segment word to `es`/`ds`), near calls, jumps,
conditional branches, `jcxz`/`loop`/`loope`/`loopne` with the `cx` decrement
and ZF qualifier, and `ret`/`ret N`. From profile 89 the lift also covers the
memory form of `xchg` (implicitly locked), `shld`/`shrd`, `pusha`/`popa`,
`xlat`, and the BCD adjustments `daa`/`das`/`aaa`/`aas`/`aam`/`aad`. String
instructions (`movs`, `stos`,
`lods`, `cmps`, `scas`, byte and word, with or without `rep`/`repne` on
compare/scan) are lifted with explicit 16-bit `si`/`di`/`cx`/`ax` index,
counter and accumulator roots. String operands read `ds_base` and `es_base`,
and segment-register writes define the matching `ds_base`, `es_base` or
`ss_base`. `int`/`into`, `in`, `out`, `cli`/`sti`, `pushf`/`popf` and `iret`
are lifted as explicit **bounded** boundaries (partial, with a named reason
and the register/flag/memory effects they may have) instead of opaque
instructions; `pushf`/`popf` adjust `sp` exactly, and `iret` defines
`cs_base` from the stack. New NE decompilations use IR schema 73 and
semantic profile 97, adding callee write summaries (below) on top of the
profile-96 semantics (NE call argument recovery), which sit on the profile-95
semantics: wider 32-bit operand/address forms, 386 bit
tests, `fs`/`gs` and far-pointer loads, and named x87 and protected-mode
boundaries, which sit on the profile-94 semantics: zero-filled segment-tail
instruction recovery, single-write register-form `XCHG` between same-root
byte aliases, and the profile-92 semantics: recovered stack arguments on NE calls, 32-bit
operand-size forms (32-bit register slices, dword `push`/`pop`, 32-bit string
operations, `0x66` near branches and calls, `wait`), unrelocated immediate
far transfers, and bounded `ins`/`outs` port boundaries (below), on top of
the inferred `__pascal` argument bytes on relocated import calls and the
interned segment-base pseudo-registers of profile 91. NE functions analyzed
before this support need a fresh sweep to replace cached decompilations.

A sweep of an NE module plans the v221 profile, which pins the row-97 and
IR-schema-73 semantics of v220, so a fresh plan writes the text of profile 97
under it. The NE sweep profiles are named `+ne-sweep-v207` through
`+ne-sweep-v221`, apart from
the numeric `+image-sweep-vNNN` namespace of the other formats. The
decompilations stored under the v70 baseline keep their own files: they are
no longer selected, because the semantic profile and the IR schema in their
name no longer match the ones a function command reads. The plan carries the
export discovery marker of v208, so the exported entry points and the
relocated far-call targets are candidates of the sweep.

A segment override is kept on the memory operand (`es:[bx]`), and so is a
`ds:` override through `bp`, whose default segment is `ss`. From profile 86 onward,
an operand without an override also names its default base: `ds` for `bx`,
`si` and `di`, and `ss` for `bp` and `sp`. The base is symbolic SSA state,
not a value read from the image; earlier profiles keep the offset-only text.

A far call or far jump whose inline pointer a relocation record patches is
lifted with the record's target. An internal target is a direct transfer to
its linearized address. An import is a transfer through the patched far
pointer, the way a PE call goes through its IAT slot. An indirect far transfer
through a static `[disp16]` operand or a constant-loaded register that
resolves to a relocated import slot gets the same import annotation. The
pseudocode names it like a PE import
(`KERNEL_ordinal_91`, or the function's name) with the provenance comment
`/* NE import "KERNEL.91" via relocated far pointer ... */`.

`src/x86_16_diff_tests.rs` runs the same lifted 16-bit instructions through
the reference interpreter (`ir::x86_eval`), the decompiler evaluator
(`decompile::eval`) and the emulator executor (`emulate::eval`), comparing
16-bit registers, mapped memory bytes and arithmetic flags from a shared
concrete state. This guards the scalar semantics shared by the NE decompiler
and the emulator.

A far return (`retf`, `retf imm16`) is exact from profile 86 onward: the control
transfer and the caller-cleanup bytes are modeled, and the popped far-pointer
segment word defines `cs_base` from the stack. The full pipeline prints
`return_to_caller(n)` with `cs_base` as live state; earlier profiles still
report the CS-pop reason as an explicit bounded boundary. From profile 86 onward
`iret` is a partial return that likewise defines `cs_base` from the popped
segment word and reports the FLAGS pop as a bounded boundary (earlier
profiles keep it opaque).

`enter` with a nonzero nesting level is exact from profile 86 onward: a single
`Effect::X86Enter` encapsulates the ordered display-chain stack writes so the
SSA state has no conflicting writes; older profiles keep the bounded partial
boundary. `jmp far m16:16` and `call far m16:16` are likewise modeled from
profile 86 onward for every addressing form, including register-indexed `[bx]`,
`[si]`, `[di]` and `[bp+disp]`: the pointer's segment word defines `cs_base`,
and the target is the 32-bit linear `cs_base + offset` computed from the two
pointer words. A far call stays partial because its effect on the callee's
registers and memory is not known; its return-address width is modeled in the
calling convention below.

### Calling convention (profiles 87 and 88)

Under profile 87 / IR schema 63, every 16-bit call — near, far, direct and
indirect — is summarized as `Effect::AbiCall` with the assumed
`CallConvention::X86_16Cdecl` instead of an opaque call-stack boundary. The
assumption is that arguments are on the stack in 2-byte slots, caller cleanup
is used, the integer result is in `AX` (`DX:AX` for 32 bits),
`BX`/`SI`/`DI`/`BP`/`SP` and the `DS`/`ES`/`SS` segment bases are callee-saved,
and `AX`/`CX`/`DX`/`CS` and the flags are volatile. SSA clobber and decompiler
call recovery follow that convention, so callee-saved registers and frame
values survive calls, and the call's `AX` result is named. The lift still
marks the call `Partial` because the IR alone cannot say what the callee does;
the confidence summary counts it as an assumed ABI. Earlier profiles keep the
`Effect::Call` + `Effect::Opaque` pair.

Profile 88 / IR schema 64 refines that single assumption into an inferred
per-call and per-function convention (`CallConvention::X86_16`):

- A near call pushes a 2-byte `IP` return address and a far call pushes a
  4-byte `CS:IP` return address. As on 32-bit x86, the return address is
  implicit in the parameter offset rather than an explicit `SP` write:
  a far function's first stack parameter sits 4 bytes above its entry `SP`
  (`incoming_stack_base = 4`), a near function's 2 bytes (`incoming_stack_base
  = 2`). The interface is read from the function's own `retf` / `ret` returns.
- Where every return of a direct internal callee agrees on its immediate pop
  bytes (`ret N` or `retf N`, the Win16 `__pascal` convention), the caller's
  graph records an `ne callee stack:` evidence warning and the call becomes
  `Effect::AbiCall` with that `callee_pops` followed by an explicit
  `sp = sp + N` write. A caller that instead removes the bytes itself with
  `add sp, N` or `lea sp, [sp+N]` keeps the caller-cleanup assumption, so the
  same bytes are never counted twice. Calls with no cleaner evidence and
  unresolved indirect calls keep the assumed caller-cleanup convention. From
  profile 90, relocated import calls also infer their callee-pop bytes (see
  below).
- A modeled call is still `Partial` at the ABI boundary and is disclosed on
  the `// assumes:` line and the `/* inferred x86_16_<...> ABI */` call
  comment (`x86_16_cdecl`, `x86_16_cdecl_far`, `x86_16_pascal`,
  `x86_16_pascal_far`).

### Extended scalar lift (profile 89)

Profile 89 / IR schema 65 adds the remaining common Win16 scalar forms:

- `xchg [mem], r16` (and its 8-bit form) remembers that the memory form is
  implicitly locked, and uses the pre-instruction register and memory values
  for both writes.
- `shld` / `shrd` on 16-bit operands use `Effect::X86DoubleShift` with the
  documented modulo-32 count and undefined-above-width behavior.
- `pusha` / `popa` are single `Effect::X86StackAll` effects whose ordered
  `ss_base`-relative stack writes share one `Memory` state in SSA; `POPA`
  discards the saved `SP` word.
- `xlat` is `Effect::X86Xlat` (`AL = DS:[BX + AL]`, honoring a segment override).
- `daa`/`das`/`aaa`/`aas`/`aam`/`aad` share one `x86_bcd_adjust` semantic
  function through `Effect::X86BcdAdjust`, including their defined and
  undefined flag updates.

`src/x86_16_diff_tests.rs` evaluates all of these through the reference
interpreter, the decompiler evaluator and the emulator executor from a shared
state, comparing registers, memory and flags. Earlier profiles keep them
unsupported.

### Import stack balance (profile 90)

Profile 90 / IR schema 66 infers the Win16 `__pascal` callee-pop byte count of
a relocated NE import call (an import name or `LIB.ordinal`, rendered as
`call(ne_import("..."))`). NE import metadata carries no argument count and
there is no callee body to summarize, so the evidence comes from the call
site: consecutive 16-bit `push` instructions immediately before the call give
the pushed argument bytes (two bytes each), and the absence of a following
`add sp, N` or `lea sp, [sp+N]` caller cleanup means the callee removes them
with `retf N`. The call becomes `CallConvention::X86_16` with
`X86_16Basis::ImportPascal` and that `callee_pops`, followed by an explicit
`sp = sp + N` write, rendered as the `x86_16_pascal_far` ABI. A caller that
cleans up the bytes itself (or a call with no preceding word pushes) keeps
the earlier `x86_16_cdecl_far` / `CallerCleanup` / `Assumed` treatment, so the
same bytes are never counted twice. Earlier profiles keep imports under the
assumed caller-cleanup convention.

### NE stack arguments and 32-bit operand-size forms (profile 92)

Profile 92 / IR schema 68 recovers the stack arguments of a 16-bit NE call.
Every argument is one 2-byte slot the caller stored below its `sp` before the
call; the walk of outgoing stores gives the contiguous prefix, so the call
prints `KERNEL_ordinal_91(/*?*/ (uint16_t)ax, /*?*/ (uint16_t)bx)` instead of
`/* unknown arguments */` (or `(?)`). A `callee_pops` count from an inferred
`__pascal` import bounds the list, and calls without stored slots keep the
previous unknown list. The stack-offset recognizer follows 16-bit
`ss_base + (uint16_t)(sp ± d)` addresses through `Extract`/`Insert` nodes, and
the frame's escape analysis no longer treats the intermediate parts of such an
address as escaped locals.

Schema 68 also lifts the remaining 16-bit operand-size forms: 32-bit registers
are the low 32 bits of the same root as their 16-bit names (`eax`..`edi` alias
`ax`..`di`), so 32-bit `mov`/`xor`/`push`/`pop` and 32-bit string operations
(`movsd`, `stosd`, `lodsd`, `cmpsd`, `scasd`) read and write through that
root; `0x66`-prefixed near branches and calls decode as 32-bit targets and are
modeled when the target stays in the instruction's 64 KiB window (a target
outside it faults on a 16-bit CPU and remains unsupported); `wait` is a no-op.
`ins`/`outs` (with or without `rep`) are bounded boundaries over their index
register, repeat counter and memory side, like port `in`/`out`. An immediate
`9a`/`ea` far transfer whose pointer has no relocation record now names the
literal pointer target `(selector << 4) + offset` and defines `cs_base`, the
same way an indirect `call far m16:16` does.

### Same-root byte `XCHG` (profile 93)

Profile 93 / IR schema 69 fixes the register form of `XCHG` between two byte
aliases of the same root (`xchg al, ah`, `xchg bl, bh`, `xchg cl, ch`). From
schema 65, `lift_extended` took every `XCHG` through the memory-form lowering,
which published two writes to the same 16-bit root variable; the SSA builder
downgraded those instructions with `conflicting writes`. Profile 93 takes only
the implicitly locked memory form there and lets register-form `XCHG` fall
through to `exchange_registers`, which publishes one 16-bit `ByteSwap` write.
Earlier profiles keep their saved text.

### Zero-filled segment tail (profile 94)

The NE loader zero-fills each segment from its file length to its memory
size, while code reads stop at the file-backed bytes. An instruction that
straddles that edge — typically `retf imm16` / `retn imm16` (`ca iw` / `c2 iw`)
or `jmp far ptr16:16` (`ea`) — loses its trailing immediate or pointer bytes
and the analysis records it as `invalid`. Profile 94 / IR schema 70 completes
such a truncated record with the loader's zero bytes when one valid 16-bit
instruction consumes them, so `ca 06` at a segment's end lifts as an exact
`retf 6` instead of an opaque `source bytes do not decode` boundary. Genuinely
invalid byte sequences (such as `f0 f1`, `fe df`, `fe ff` and `ff ff`, which
stay invalid with zero bytes appended) remain opaque. Earlier profiles keep
their saved text.

### Wider operand forms and named 386 boundaries (profile 95)

Profile 95 / IR schema 71 removes the generic `instruction or operand form is
not modeled` boundary for most 16-bit NE code:

- **32-bit operand and address sizes.** `0x66` operand-size and `0x67`
  address-size prefixes now lift through the same `mov`, `lea`, `push`/`pop`,
  binary/rotate/shift/double-shift and multiply/divide paths as their 16-bit
  forms, with 32-bit low register slices sharing the `ax`..`di` roots and
  32-bit effective addresses. `call dword ptr` / `jmp dword ptr` and
  `jcxz`/`jecxz` control flow lift exactly, `repne` on non-compare string
  instructions repeats on `cx` like `rep`, and `f3 f4` (`pause`) is a no-op.
- **386 bit tests.** `bt`, `bts`, `btr` and `btc` lift to `X86BitTest` with
  the carry flag and optional bit update.
- **Segment and far-pointer loads.** `fs`/`gs` join `ds`/`es`/`ss` in the
  register slice and segment-base model, `les`/`lds`/`lgs`/`lfs` lift their
  16- and 32-bit far pointers, and `pushad`/`popad`/`pushfd`/`popfd` adjust
  `sp` exactly with a bounded register/flags boundary.
- **Named boundaries.** x87 floating-point instructions, protected-mode
  descriptor/privilege instructions (`lar`, `lsl`, `verr`, `verw`, `bound`,
  `arpl`), SSE vector instructions, `hlt`, `salc`, `sysexit` and memory shifts
  by `CL` become `BoundedOpaque` boundaries with a specific reason and exact
  register/flag/memory clobber sets instead of whole-state opaque instructions.

Earlier profiles keep their saved text.

### NE call argument recovery (profile 96)

Profile 96 / IR schema 72 refines the stack argument list of every 16-bit
NE call:

- **Empty argument lists.** When the outgoing store walk runs to a boundary
  — function entry memory or the memory result of an earlier call — and no
  store could have written an outgoing slot, the call shows `()`, not
  `/* unknown arguments */` (or `(?)`). A store whose address could not be
  proved non-stack (one not built from `sp`/`bp` or a non-stack segment)
  keeps the list unknown.
- **Slots across memory joins.** A call whose memory state and stack pointer
  are joins of paths (`Op::Phi`) keeps a slot when every incoming path
  stored the same value at the same offset; a missing path, differing value,
  wide or unaligned write, unknown write, cycle or budget cut truncates the
  slot list at that point. A stack pointer join whose paths sit at one
  offset is recognized along with the store walk.
- **Internal callee bounds.** `x86_16_abi::annotate` also summarizes the
  body of each direct internal callee: the width of the far/near return
  (`far`/`near`) and the 2-byte argument slots its loads reach above the
  return address (`argsN`), recorded in the `ne callee arguments:` graph
  warning. A callee that takes the address of its argument area (`lea` at
  or above the return address), publishes its frame address (`mov reg, sp`),
  writes the argument area, or whose body cannot be bounded (`call` with
  unresolved stack pointer, dynamic indexing, unrecognized control flow)
  gets no summary and keeps the caller's own slots. `model_calls` copies
  the matching slot count into `X86_16Call::stack_slots`, and call recovery
  uses it to take that many slots and mark the list incomplete when fewer
  are stored; `args0` proves an empty list.

Earlier profiles keep their saved text.

A fresh sweep of the Windows 3.1 and 3.11 corpus (243 and 245 modules, 0 failed) with the
profile 95 / IR schema 71 plans, compared with the v213 sweep: partial functions 24,940 → 24,246; `/* unknown arguments */` occurrences in partial rows 178,535 → 133,448 (functions 22,069 → 15,124); `unmodeled instruction` 2,523 → 0; generic `instruction or operand form is not modeled for 16-bit x86` 18,062 → 0, leaving 75 specific memory-shift-by-`CL` boundaries; and `far call or jump target is not modeled for 16-bit x86` 11,725 → 0.

### Relocated far call and jump targets (sweep v219)

The analysis graph (analyzer `+reachable-disassembly-v51`) resolves the
targets that NE relocation records patch on direct far transfers:

- A relocated `9a` far call to an internal address is a call edge: the target
  is in the graph's `call_targets`, and no `unrepresentable direct call
  target` gap is recorded.
- A relocated `9a` far call to an import stays a call through the patched far
  pointer, recorded as `unresolved indirect call` instead of
  `unrepresentable direct call target`; the import annotation still names it.
- A relocated `ea` far jump to an internal address keeps its target as the
  block successor (the target block is decoded in the graph, and the SSA
  continuation is resolved). A relocated `ea` to an import is an
  `unresolved indirect branch`.
- Discovery follows the same direct far targets during traversal (a relocated
  internal `9a` is a `DirectCall` candidate edge) and no longer records the
  unrepresentable-target warnings for them.
- `x86_16_abi::annotate` takes the internal target of a relocated `9a` far
  call and of an indirect far call (`FF /3`) through a relocated internal
  far pointer from the transfer, so the callee stack and argument summaries
  also apply to them.

Sweep plan v219 keeps the v208 discovery marker, the row-96 semantic profile
and IR schema 72, and changes only the graph analyzer name.

A census of the v218 sweep over the corpus (488 modules, 122 zero-segment
`.fon` resource-only modules reported as expected; 32,224 candidates) found
7,978 complete and 24,246 partial functions, 0 failed. A sample of 240
partial functions from `decompile --detail full` most often reported
`unrepresentable direct call target` (190, 65 of them alone) and
`N unknown values are read` (151), which motivated the v219 far-call target
resolution: after it, a relocated call no longer leaves an unaccounted graph
gap and the partial reason counts for those functions drop accordingly.

### Callee write summaries (sweep v220)

The analysis graph (analyzer `+reachable-disassembly-v52`) summarizes the
caller-visible state each direct internal callee may write, so a call no
longer has to clobber registers the callee never touches:

- `x86_16_abi::annotate` walks the callee's instructions from its target
  within the same 64 KiB segment and records the registers and flags it may
  write (`cx`, `dx`, `cs`, `cs_base`, `flags`, `df`) in the
  `ne callee writes: 0x<target> <words...>` graph warning (`none` when the
  callee writes none of them).
- The walk is conservative: a nested `call` to a resolvable direct internal
  callee contributes that callee's writes (a far call also clobbers `cs` and
  `cs_base`), while an import, an indirect call or a callee with no summary
  clobbers `flags`/`df`/`cx`/`dx` (and `cs`/`cs_base` for a far call). Any
  `rep`-prefixed instruction or `loop`/`loope`/`loopne` clobbers `cx`, and any
  non-`ret`-terminated instruction clobbers the tracked registers its decoded
  operand info writes and the flags it modifies. Unrecognized control flow
  (indirect branches, interrupts), an instruction outside the supported small
  set or the 4,096-step bound yields no summary for the callee whose body is
  being scanned. The scan reads the callee's whole 64 KiB segment window from
  its base, so callees at nonzero segment offsets are summarized correctly.
- `X86_16Call::preserves` carries the six preserved-state bits: the caller's
  `cx`/`dx`/`cs`/`cs_base` and flags/direction flag survive a call whose
  callee never writes them, and segment selectors stay preserved at any call.
  An import or an unresolved indirect call has `preserves: Some(0)` (only the
  `DS`/`ES`/`SS` selectors are kept); earlier schema-73-unaware lifts keep
  `None` and the old clobber set. `CallConvention::preserves_register`,
  `preserves_segment_base`, `preserves_flags` and `preserves_direction_flag`
  drive the SSA call mask and the evaluator's call recovery, and the
  `ne callee writes:` warning is accounted for in the graph warnings.
- Sweep plan v220 keeps the v208 export discovery marker and pins semantic
  profile 97 and IR schema 73.

A census of the v219 sweep over the corpus (488 modules, 122 zero-segment
`.fon` resource-only modules reported as expected; 32,224 candidates, 0 failed)
found 13,809 complete and 18,415 partial functions. The v220 census over the
same corpus found 16,793 complete and 15,431 partial (both corpora, 0 failed):
`ss` unknown variables in partial rows fell from 32,163 to 62, `ds` from
26,683 to 320, `es` from 1,293 to 210; partial rows that name any unknown
variable fell from 15,407 to 11,729 and their occurrences from 120,106 to
60,355. In a sample of 240 partial functions of the v220 sweep, `N unknown values
are read` remained the leading reason (182 functions, down from 200 of a 240
sample of v219), followed by `instruction is not modeled` (42) and
`block continuation is unresolved` (35); the remaining reasons are dominated
by modeled boundaries such as port I/O, DOS interrupts, flag-control/`pushf`,
protected-mode descriptor and x87 instructions, and the unrelocated literal
`9a` far calls.

### Literal far-call fixups and transitive callee writes (sweep v221)

The analysis graph (analyzer `+reachable-disassembly-v53`) makes two further
NE improvements while keeping semantic profile 97 and IR schema 73:

- **Literal far transfers through selector/offset fixups.** A direct `9a` far
  call or `ea` far jump at a nonzero segment offset often stores a plain offset
  in its inline pointer and patches only the selector word through an old-style
  `Selector16` relocation chain (or patches the offset through `Offset16`).
  `ne_far_refs::far_pointer_slots` now resolves those inline pointers too:
  a `Selector16` place that lands three bytes into a decoded `9a`/`ea`
  instruction names its `Segment` (with the instruction's offset) or
  `ModuleSelector` (an import), and an `Offset16` internal place names the
  target directly. The resolved slot is keyed by the pointer's low word, so the
  analysis graph, discovery, the decompiler's relocation annotation, the
  persistent xref index and the ABI summaries all see the same internal call
  edge or unresolved import. A selector whose segment is not executable or
  whose offset lies outside the segment stays unresolved.
- **Transitive callee write summaries.** `summarize_callee_writes` now follows
  a nested direct `call` (near `E8` or a literal/relocated `9a` far call) to
  its internal target and adds that callee's write summary to the caller's,
  with memoization, a recursion stack and a depth bound. A far call still
  clobbers `cs` and `cs_base`; an import, an indirect call or a target whose
  summary is refused falls back to the convention's caller-saved state. The
  callee stack, argument and write summaries now read the whole 64 KiB segment
  window from its base, so callees at nonzero segment offsets are no longer
  skipped or decoded at the wrong offset.

Sweep plan v221 keeps the v208 export discovery marker and pins semantic
profile 97 with IR schema 73.

A census of the v220 sweep over the corpus (488 modules, 122 zero-segment
`.fon` resource-only modules reported as expected; 32,224 candidates, 0 failed)
found 16,793 complete and 15,431 partial functions. The v221 census over the
same corpus found 36,992 candidates, 20,474 complete and 16,518 partial
functions, 0 failed (4,768 more candidates and 3,681 more complete functions):
resolving the literal far targets adds call edges to functions discovery did
not reach before. Discovery warnings naming an unrepresentable direct call
target fell from 140 in 127 modules to 16 in 16 modules (keyboard and language
DLLs whose call targets lie outside the executable mappings, and one
unrepresentable direct branch target). Partial rows carry 13,170 rows and
66,387 occurrences of unknown variables (`dx` 31,040, `cs` 13,936, `df` 9,247,
`cx` 7,233, `flags` 3,663, `ax` 812, `es` 4, `ss`/`ds` 0) against the v220
11,729 rows and 60,355 occurrences, with the additional partial functions of
the larger candidate set; the leading partial reasons stay the modeled
boundaries `int 0x21`, `out`/`in` port I/O, `pushf`/`popf`/`cli`/`sti` and
`int 0x2f`/`int 0x31`.

### Segment-base SSA variables (profile 91)

Profile 91 / IR schema 67 interns `cs_base`, `ds_base`, `es_base`, `ss_base`,
`fs_base` and `gs_base` in the native SSA builder's `Variable::SegmentBase`
table as well as by their `*_base` root name. Earlier profiles interned only the
root name, so a rename that looked up a segment base failed the native build and
fell back to the legacy flat listing (`d0 = live_in(...)`) for every NE function
that wrote a segment base, including `retf` and string instructions. With
profile 91 those functions stay in the native C-like emitter; profiles up to 90
keep their saved text.

A far pointer stored in a data table is either one 32-bit relocated field or
an adjacent pair of `Offset16` + `Selector16` records; both forms are
reconstructed into relocated far-pointer slots. For an indirect far transfer
through a register, executable code is decoded on exact instruction boundaries
and 16-bit register constants are propagated along straight-line runs (from
`mov r16, imm16`, `lea r16, [disp16]`, register copies, and `xor`/`sub` self
clears); any instruction with unknown side effects or a control-flow boundary
clears the state. No target is guessed from arbitrary register values or from
immediate bytes, and candidate slots are ordered data segments first, then by
ascending linear address, so overlapping 16-bit offsets resolve deterministically.

From profile 95 these remaining forms are no longer generic opaque
instructions: `repne` on non-compare string operations, 32-bit addressing
forms, `bt`/`bts`/`btr`/`btc` and 32-bit indirect calls are lifted exactly,
and `pushad`/`popad`/`pushfd`/`popfd` adjust `sp` exactly with a bounded
register/flags boundary; x87, protected-mode descriptor/privilege
instructions (`lar`/`lsl`/`verr`/`verw`/`bound`/`arpl`), SSE, `hlt`, `salc`,
`sysexit` and memory-destination shifts by `CL` become named `BoundedOpaque`
boundaries with their clobber sets. Port I/O (`in`/`out`/`ins`/`outs`),
DOS interrupts (`int N`/`int3`/`into`), flag control
(`pushf`/`popf`/`cli`/`sti`), `iret`'s flags pop and x87/descriptor state
remain partial boundaries because the device, handler, interrupt-flag or
descriptor state they touch is outside the IR model. An immediate far
transfer whose inline pointer has no relocation record is modeled through
its literal pointer from profile 92 onward; earlier profiles keep it
unsupported.

## References

The quick reference index (`zword xrefs`) records near calls and jumps in
their windows and, for each internal far pointer a relocation record
patches — whether the patched place is in a code or a data segment — a
`data_address` reference from the patched place to the target, attributed
to no function, including selector, offset and low-byte fixups whose target
is internal. It also records `call`/`jump` edges from direct far transfers
(`9a`/`ea`) and from indirect far transfers (`FF /3`, `FF /5`) through a
relocated slot or a constant-loaded register, plus
`indirect_call_slot`/`indirect_jump_slot` references from an indirect
transfer to the slot it reads. An unreferenced data-segment far pointer
therefore appears only as a data reference and never as a function start.
Other 16-bit memory displacements and immediates are segment offsets and are
not matched to addresses. The persisted reference index (`xref-build`) also
records NE direct far transfers and resolved indirect far transfers, with
`import_call`/`import_jump` rows for import slots and `call`/`jump` rows for
internal targets.

## Usage

```bash
zword inspect APP.EXE                          # NE layout, entries, imports and resources
zword find-function LIB.DLL ExportName         # exported ordinals are searchable names
zword decompile --entry APP.EXE                # the entry point
zword decompile LIB.DLL ExportName             # an exported entry point
zword decompile LIB.DLL 0x20000 --assume-entry # segment 2, offset 0
zword xrefs APP.EXE 0x20000
zword sweep-export APP.EXE --output app.tsv    # includes relocated far-call targets
zword sweep-prepare <binary-id> --store DIR   # a new plan (v220), over the v70 one
zword sweep-run <binary-id> <sweep-id>        # writes the profile-97 text
cargo run --example decode_ne -- APP.EXE       # header dump and entry disassembly
cargo run --example ne_relocs -- APP.EXE       # resolved far-pointer relocations
```

## Win16 import name and ABI catalog

Win95/98-era NE programs (including MFC 2.0 applications) often import by
ordinal only, so an ordinal-only import normally prints as `KERNEL_ordinal_15`
and carries no callee-side ABI facts. Set `ZWORD_WIN16_API` to enable an
optional catalog that resolves ordinal names and supplies Win16 `__pascal`
argument bytes:

```bash
ZWORD_WIN16_API=core zword decompile --entry APP.EXE      # built-in KERNEL/USER/GDI table
$env:ZWORD_WIN16_API = 'C:\work\win16-catalog.json'; zword decompile --entry APP.EXE
```

With the catalog active, `KERNEL.15` prints as `GlobalAlloc`, and its 6
argument bytes bound outgoing argument recovery to 3 two-byte slots. The
original NE relocation stays visible as `ne_import("KERNEL.15")` in the
pseudocode provenance. Known Win16 Pascal calls also preserve `CS`, `CS_BASE`,
`FLAGS` and `DF` instead of being treated as clobbering all tracked state.

The built-in `core` table is a self-contained factual list of public Win16
`KERNEL`, `USER` and `GDI` ordinal names and argument bytes; no external source
code is bundled. A JSON catalog extends it by default (`"extends_core": false`
replaces it) and can describe private modules such as `MFC200.dll` once their
ordinal assignments are known:

```json
{
  "extends_core": true,
  "modules": {
    "MFC200.DLL": {
      "12": { "name": "CWnd::Create", "param_bytes": 12 },
      "13": {
        "name": "CString::GetLength",
        "param_bytes": 2,
        "preserves": ["cs", "cs_base", "flags", "df", "cx"]
      },
      "LoadPrivate": { "param_bytes": 8 }
    }
  }
}
```

Module names are matched case-insensitively with `.dll`/`.exe`/`.drv` stripped
(`KRNL386` maps to `KERNEL`). Keys under a module are decimal ordinals or
exported symbol names. `param_bytes` must be even and at most 255; when omitted,
only the name is resolved and no ABI facts are asserted. `preserves` lists
tracked caller state the callee preserves (`cx`, `dx`, `cs`, `cs_base`,
`flags`, `df`); when omitted alongside `param_bytes`, the Win16 Pascal default
above applies. Call-site stack evidence always wins: observed pushes or
`add sp, N` cleanup are never overridden by a conflicting prototype, and the
catalog is inactive when `ZWORD_WIN16_API` is unset. Decompilation results are
cached by binary ID and profile, so enabling or editing the catalog for an
already-analysed binary requires regenerating its stored result.

### Neighboring NE modules

While the catalog is active (or a sidecar trace was loaded, see below),
ordinal-only imports are also resolved from the
export tables of NE modules beside the analyzed image: an `MFC200.7` call
takes the name of export 7 from `MFC200.DLL` (or `.EXE`/`.DRV`) in the same
directory, without a hand-written JSON entry. Extra search directories can be
listed with `ZWORD_WIN16_MODULES` (semicolon-separated):

```powershell
$env:ZWORD_WIN16_API = 'core'
$env:ZWORD_WIN16_MODULES = 'C:\oldapp\DLL;C:\win16\sys'
zword decompile --entry C:\oldapp\APP.EXE
```

An explicit JSON entry takes precedence over a neighboring module's export
facts. Only files with a valid NE header and export table are used.

Each export entry's code is also summarized statically. When every reachable
return of a far export pops the same even byte count (`retf N`), that count is
the module's `param_bytes`; the callee-write scan over the same body gives
the tracked caller state the export preserves (`preserves`). Both facts are
recorded per ordinal, including ordinal-only exports with no name, and apply
only when the body is fully understood; otherwise the export keeps just its
name. Call-site evidence (pushes and `add sp, N` cleanup) still takes
precedence over the catalog, and a JSON entry overrides the neighboring
module's facts.

### Trace feedback

Runtime traces collected outside zword (for example with DOSBox-X and a
Windows 98 guest) can be translated offline into the two artifacts above. The
translator never connects to a debugger, never writes a store, and never
overrides static facts; conflicts are reported and static evidence wins. See
`docs/ne-trace-feedback.md` for the `zword-ne-trace` v1 contract.

```powershell
zword ne-trace-translate trace.json --binary APP.EXE `
    --emit-catalog win16-catalog.json --emit-annotations annotations.json
$env:ZWORD_WIN16_API = 'win16-catalog.json'
zword decompile --entry APP.EXE
```

`--binary` checks the trace's `binary_id` against the file's SHA-256 and
checks every event address against the NE segment table. `--emit-catalog`
writes the trace-derived `ZWORD_WIN16_API` JSON (ordinal entries may carry
`param_bytes` and `evidence` without inventing a name), and
`--emit-annotations` writes a `zword-annotations` document ready for
`import_annotations` with `by: agent` and a `trace-ingest:<collector>`
author. Only Phase 1 (offline translation) exists today; the ingest command
and MCP tools are planned in `docs/ne-trace-feedback.md`.

### Automatic sidecar traces

A trace does not need a manual translate/apply pass when it is stored beside
the analyzed image as `*.ne-trace.json` (for example
`APP.EXE.ne-trace.json`). Opening or importing an NE image scans its own
directory for up to 8 files with that suffix; a file is applied only when its
`binary_id` equals the image's SHA-256 and every event address lies in the
NE segment table. Malformed, oversized or mismatched traces are ignored
silently.

Applied traces are merged into the same two layers the manual workflow uses,
always below static evidence:

1. static call-site evidence and configured `ZWORD_WIN16_API` JSON,
2. neighboring NE module export facts,
3. automatic trace facts (a read-only catalog layer per ordinal; configured
   fields win field by field),
4. automatic trace annotations (a read-only overlay on the annotation view;
   entries already stored in a store keep precedence, and the overlay never
   writes the store or changes its revision).

With no matching sidecar file, behavior is exactly the static analysis:
imports stay `Assumed` and no annotations are added.

## Known limitations

- A sweep of an NE module seeds the exported entry points as candidates
  since the v208 plan: the entry table gives every ordinal its address, so
  an exported function that no other path reaches is decompiled by a sweep
  too. The function index reads the entry table and the name tables, so
  `find-function`, `function-at` and `decompile` accept an exported name and
  `function-at` reports its extent. The discovery pass still seeds only the
  entry-reachable code, the exported entry points, the relocated far-call
  targets and the callback tables.
- Internal 16:16 far-pointer relocations patched into a code segment seed
  discovery, as do data-segment slots reached by an indirect far transfer
  through a static displacement or a constant-loaded register, and internal
  targets of callback / procedure-instance pointer tables. Other
  data-segment far pointers are read and reported only as data references,
  never as function starts. Imports keep their relocation names and do not
  create local function starts; an import call through a patched pointer is
  still `partial` at the call boundary. An indirect far transfer through a
  register whose value is not a nearby constant is not resolved statically.
- A function ending in `retf` is exact from profile 86 onward: the return and its
  cleanup are modeled, and the popped segment word defines `cs_base`. Earlier
  profiles keep the `partial` return with its explicit CS-pop boundary.
- MCP `inspect_artifact` reports `complete` for an NE module whose image and
  bounded metadata inspection both read cleanly. A truncated or unreadable
  entry, name, import or resource table is reported `partial` with warnings;
  no image is `unsupported`.
- A zero-segment NE module (such as a `.fon` font) declares no segments and
  no entry point, so it has no code to analyse; it is reported as
  resource-only rather than decompiled or swept. Its resource table is
  summarized by counts and offset, not decoded into individual font
  resources.
- A 16-bit NE program cannot be debugged live by `zword debug`: the Win32
  Debug API used by the native Windows backend and the Windows 98/XP agent
  does not see WIN16 tasks (NTVDM on XP, the 16-bit scheduler on Windows 98).
  NE analysis stays static, with runtime observations supplied as trace
  feedback (below); see [win32-debugging.md](win32-debugging.md).
