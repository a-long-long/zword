//! Path ends that a no-return proof of Mach-O arm64 code also accepts,
//! from sweep v154 (`AnalysisProfile::Current`, `PreSystemSummaries`,
//! `PreCalleeKeeps`, `PreClosureLimits` and `PreTindexChanges`;
//! `PreMachoNoreturn` keeps sweeps v152 and v153 without them):
//!
//! - `brk #0xc470` to `brk #0xc473`: the trap Clang emits when a pointer
//!   authentication check fails, one immediate per key (IA, IB, DA, DB;
//!   LLVM `AArch64AsmPrinter::emitPtrauthCheckAuthenticatedValue` and
//!   `AArch64ExpandPseudo`, `0xc470 | key`). Nothing follows it in the
//!   code it guards.
//! - `brk #0x5500` to `brk #0x55ff`: `llvm.ubsantrap`, which AArch64
//!   lowers to `BRK 0x5500 | kind` (`AArch64InstrInfo.td`), the trap of
//!   an undefined-behaviour or bounds check. Like `brk #1`
//!   (`__builtin_trap`), it is a terminator: the compiler places no code
//!   after it on that path.
//! - a Darwin `exit` system call, which the traversal already ends with
//!   the warning `DARWIN_EXIT_WARNING_PREFIX` (see `darwin_syscalls`).
//! - a direct branch to the import stub of a function whose name says it
//!   does not return (`b _errx` from a cold fragment): the stub's
//!   indirect branch then leaves for that function, exactly as a call to
//!   the stub does.
//!
//! Under the kernel each `brk` raises `EXC_BREAKPOINT`; a debugger could
//! resume after one, as after `brk #1`, which the proof accepts for the
//! same reason: the program itself never continues there.

use std::collections::BTreeSet;

use super::{
    Block, DARWIN_EXIT_WARNING_PREFIX, FunctionGraph, InstructionRecord, InstructionSet,
    direct_record_target, import_stub, record_bytes,
};
use crate::image::Image;

/// Whether `word` is one of the fatal `brk` immediates above.
pub(super) fn fatal_brk(word: u32) -> bool {
    let immediate = (word >> 5) & 0xffff;
    word & 0xffe0_001f == 0xd420_0000
        && ((0xc470..=0xc473).contains(&immediate) || immediate >> 8 == 0x55)
}

/// Whether the trap `record` of Mach-O code is one that nothing goes on behind:
///
/// - `UD2` on x86-64.
/// - `BRK #1` (`__builtin_trap`) and `UDF`.
/// - `BRK #0xc470` to `#0xc473`, a pointer that failed its authentication.
/// - `BRK #0x5500` to `#0x5519`, a check that failed. Clang numbers 25 of them
///   from 0 (`LIST_SANITIZER_CHECKS`, `clang/lib/CodeGen/CodeGenFunction.h` of
///   LLVM 18.1.3). The next number is the check of bounds that Apple's Clang
///   makes for `-fbounds-safety`: XNU's `osfmk/kern/trap_telemetry.h` has
///   `CLANG_ARM_TRAP_BOUND_CHK = 0x5519, /* bound check fatal trap */`.
///
/// Any other number may be one the program goes on behind. `INT3` and
/// `BRK #0xf000` are what `__builtin_debugtrap` makes, and a debugger goes on
/// there. XNU goes on behind `BRK #0xff00` to `#0xfffe` by itself, which it
/// uses for reports (`XNU_SOFT_TRAP_START`; `handle_kernel_breakpoint` in
/// `osfmk/arm64/sleh.c`), one of them for the same check of bounds. On x86-64
/// it writes these as `UD1`.
pub(super) fn ends_the_program(isa: InstructionSet, record: &InstructionRecord) -> bool {
    let mut buffer = [0; 15];
    let Some(bytes) = record_bytes(record, &mut buffer) else {
        return false;
    };
    match isa {
        InstructionSet::X86 => bytes == [0x0f, 0x0b],
        InstructionSet::Aarch64 => <[u8; 4]>::try_from(bytes).is_ok_and(|bytes| {
            let word = u32::from_le_bytes(bytes);
            let fatal = matches!((word >> 5) & 0xffff, 1 | 0x5500..=0x5519 | 0xc470..=0xc473);
            word >> 16 == 0 || word & 0xffe0_001f == 0xd420_0000 && fatal
        }),
        _ => false,
    }
}

/// The Darwin path ends of one proof graph.
pub(super) struct Ends {
    /// Starts of blocks that are the import stub of a function that does
    /// not return, entered by a direct branch of the graph.
    stubs: BTreeSet<u64>,
    /// Addresses of `exit` system calls the traversal ended.
    exits: BTreeSet<u64>,
}

impl Ends {
    pub(super) fn of(image: &Image, isa: InstructionSet, graph: &FunctionGraph) -> Self {
        let mut ends = Self {
            stubs: BTreeSet::new(),
            exits: BTreeSet::new(),
        };
        if image.info.format != "macho" || isa != InstructionSet::Aarch64 {
            return ends;
        }
        ends.stubs = graph
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .filter(|record| record.flow == "branch")
            .filter_map(|record| direct_record_target(isa, record))
            .filter(|&target| import_stub(image, target, isa).is_some())
            .collect();
        ends.exits = graph
            .warnings
            .iter()
            .filter_map(|warning| {
                let rest = warning.strip_prefix(DARWIN_EXIT_WARNING_PREFIX)?;
                let hex = rest.strip_prefix("0x")?;
                let end = hex.find(|c: char| !c.is_ascii_hexdigit())?;
                u64::from_str_radix(&hex[..end], 16).ok()
            })
            .collect();
        ends
    }

    /// Whether one of `blocks` that is a stub holds `address`.
    fn in_stub(&self, blocks: &[Block], address: u64) -> bool {
        blocks.iter().any(|block| {
            self.stubs.contains(&block.start)
                && block
                    .instructions
                    .iter()
                    .any(|record| record.address == address)
        })
    }

    /// Whether `warning` is the unresolved branch of one of the stubs.
    pub(super) fn explains(&self, blocks: &[Block], warning: &str) -> bool {
        warning
            .strip_prefix("unresolved indirect branch at 0x")
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            .is_some_and(|address| self.in_stub(blocks, address))
    }

    /// Whether `record`, in `block`, ends its path for good.
    pub(super) fn ends_path(&self, block: &Block, record: &InstructionRecord) -> bool {
        match record.flow.as_str() {
            "indirect_branch" => self.stubs.contains(&block.start),
            "trap" => {
                if self.exits.contains(&record.address) {
                    return true;
                }
                let mut buffer = [0; 15];
                record_bytes(record, &mut buffer)
                    .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                    .is_some_and(|bytes| fatal_brk(u32::from_le_bytes(bytes)))
            }
            _ => false,
        }
    }

    /// Whether the direct branch `record` enters one of the stubs: the
    /// path ends there, as at a call that does not return.
    pub(super) fn enters_stub(&self, isa: InstructionSet, record: &InstructionRecord) -> bool {
        record.flow == "branch"
            && direct_record_target(isa, record).is_some_and(|target| self.stubs.contains(&target))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::RecordBytes;

    fn record(address: u64, word: u32, flow: &'static str) -> InstructionRecord {
        let hex: String = word
            .to_le_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        InstructionRecord {
            address,
            size: 4,
            bytes: RecordBytes::from_hex(&hex).unwrap(),
            text: String::new(),
            flow: flow.into(),
            successors: smallvec::SmallVec::new(),
            thumb_it: None,
            jump_table: None,
            go_call: None,
            pe_import: None,
            xbe_kernel_import: None,
        }
    }

    /// A trap ends a path when it is a fatal `brk` or an `exit` call the
    /// traversal ended; an indirect branch only inside a no-return stub.
    #[test]
    fn traps_exits_and_stub_branches_end_paths() {
        let ends = Ends {
            stubs: [0x2000].into_iter().collect(),
            exits: [0x1008].into_iter().collect(),
        };
        let block = |start: u64, records: Vec<InstructionRecord>| Block {
            start,
            instructions: records,
            successors: smallvec::SmallVec::new(),
        };
        let traps = block(
            0x1000,
            vec![
                record(0x1000, 0xd438_8e20, "trap"), // brk #0xc471
                record(0x1004, 0xd42a_a000, "trap"), // brk #0x5500
                record(0x1008, 0xd400_1001, "trap"), // svc #0x80, exit
                record(0x100c, 0xd400_1001, "trap"), // svc #0x80, not exit
                record(0x1010, 0xd43e_0000, "trap"), // brk #0xf000
            ],
        );
        let ended: Vec<bool> = traps
            .instructions
            .iter()
            .map(|record| ends.ends_path(&traps, record))
            .collect();
        assert_eq!(ended, [true, true, true, false, false]);
        let stub = block(0x2000, vec![record(0x200c, 0xd71f_0a30, "indirect_branch")]);
        assert!(ends.ends_path(&stub, &stub.instructions[0]));
        let other = block(0x3000, vec![record(0x300c, 0xd71f_0a30, "indirect_branch")]);
        assert!(!ends.ends_path(&other, &other.instructions[0]));
        let blocks = [stub, other];
        assert!(ends.explains(&blocks, "unresolved indirect branch at 0x200c"));
        assert!(!ends.explains(&blocks, "unresolved indirect branch at 0x300c"));
    }

    /// What a compiler goes on behind ends no program, whatever leads to it.
    #[test]
    fn a_debugger_trap_ends_no_program() {
        for (word, ends) in [
            (0xd420_0020_u32, true), // brk #1
            (0x0000_0000, true),     // udf #0
            (0x0000_c471, true),     // udf #0xc471
            (0xd438_8e20, true),     // brk #0xc471
            (0xd42a_a000, true),     // brk #0x5500
            (0xd42a_a320, true),     // brk #0x5519
            (0xd42a_a340, false),    // brk #0x551a
            (0xd42a_bfe0, false),    // brk #0x55ff
            (0xd43e_0000, false),    // brk #0xf000
            (0xd43f_e320, false),    // brk #0xff19
            (0xd420_0000, false),    // brk #0
            (0xd420_0040, false),    // brk #2
            (0xd440_0000, false),    // hlt #0
            (0xd400_1001, false),    // svc #0x80
        ] {
            let record = record(0x1000, word, "trap");
            assert_eq!(
                ends_the_program(InstructionSet::Aarch64, &record),
                ends,
                "{word:08x}"
            );
        }
        for (bytes, ends) in [("0f0b", true), ("cc", false), ("cd29", false)] {
            let record = InstructionRecord {
                size: u32::try_from(bytes.len() / 2).unwrap(),
                bytes: RecordBytes::from_hex(bytes).unwrap(),
                ..record(0x1000, 0, "trap")
            };
            assert_eq!(ends_the_program(InstructionSet::X86, &record), ends);
        }
    }

    #[test]
    fn only_the_authentication_and_check_traps_are_fatal() {
        // brk #0xc470..#0xc473 and brk #0x5500..#0x55ff.
        for immediate in [0xc470_u32, 0xc471, 0xc472, 0xc473, 0x5500, 0x5519, 0x55ff] {
            assert!(fatal_brk(0xd420_0000 | immediate << 5), "{immediate:#x}");
        }
        // brk #1 is accepted on its own; brk #0xf000 (a debugger trap),
        // #0xc474 and #0x5600 are not fatal here, and neither is hlt.
        for word in [
            0xd420_0020_u32,
            0xd43e_0000,
            0xd438_8e80,
            0xd42a_c000,
            0xd440_0000 | 0xc470 << 5,
        ] {
            assert!(!fatal_brk(word), "{word:#x}");
        }
    }
}
