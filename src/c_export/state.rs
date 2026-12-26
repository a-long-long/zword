//! Machine names the native renderer can leave free in one function.
//! Values come from outside the translation unit. In particular, `memory`
//! in `__opaque(..., memory)` marks an unknown effect and has no C type.

use std::fmt::Write;

use anyhow::{Result, bail};

// The widths follow ir::register_root_bits, decompile::ssa_build::var_type
// and include/zword.h. Use the underlying types in externs so they never
// introduce a second name (e.g. flags_t) that could shadow a symbol.
type Registers = &'static [(&'static str, &'static str)];

const X86_64: Registers = &[
    (
        "uint64_t",
        "rax rcx rdx rbx rsp rbp rsi rdi r8 r9 r10 r11 r12 r13 r14 r15
         rip fs_base gs_base rflags flags mxcsr mxcsr_status",
    ),
    ("bool", "df"),
    (
        "unsigned __int128",
        "xmm0 xmm1 xmm2 xmm3 xmm4 xmm5 xmm6 xmm7
         xmm8 xmm9 xmm10 xmm11 xmm12 xmm13 xmm14 xmm15",
    ),
];

// Segment bases stay 64 bits. Address calculations wrap at the linear
// address width. The i386 lifter does not model XMM registers.
const I386: Registers = &[
    ("uint32_t", "eax ecx edx ebx esp ebp esi edi"),
    ("uint64_t", "fs_base gs_base flags"),
    ("bool", "df"),
];

// Both ARM and Thumb graphs use the arm architecture key. An S register
// is a slice of a D register. Reads of PC are instruction-relative.
const ARM: Registers = &[
    (
        "uint32_t",
        "arm_r0 arm_r1 arm_r2 arm_r3 arm_r4 arm_r5 arm_r6 arm_r7
         arm_r8 arm_r9 arm_r10 arm_r11 arm_r12 arm_r13 arm_r14
         arm_ge arm_fpscr arm_fpscr_nzcv arm_fpscr_status",
    ),
    (
        "uint64_t",
        "nzcv
         arm_d0 arm_d1 arm_d2 arm_d3 arm_d4 arm_d5 arm_d6 arm_d7
         arm_d8 arm_d9 arm_d10 arm_d11 arm_d12 arm_d13 arm_d14 arm_d15
         arm_d16 arm_d17 arm_d18 arm_d19 arm_d20 arm_d21 arm_d22 arm_d23
         arm_d24 arm_d25 arm_d26 arm_d27 arm_d28 arm_d29 arm_d30 arm_d31",
    ),
];

const AARCH64: Registers = &[
    (
        "uint64_t",
        "x0 x1 x2 x3 x4 x5 x6 x7 x8 x9 x10 x11 x12 x13 x14 x15
         x16 x17 x18 x19 x20 x21 x22 x23 x24 x25 x26 x27 x28 x29 x30
         sp pc nzcv tpidr_el0 tpidrro_el0 fpcr fpsr dit",
    ),
    (
        "unsigned __int128",
        "v0 v1 v2 v3 v4 v5 v6 v7 v8 v9 v10 v11 v12 v13 v14 v15
         v16 v17 v18 v19 v20 v21 v22 v23 v24 v25 v26 v27 v28 v29 v30 v31",
    ),
];

const TYPES: &[(&str, &str)] = &[
    ("flags_t", "typedef uint64_t flags_t;"),
    ("uint128_t", "typedef unsigned __int128 uint128_t;"),
    ("int128_t", "typedef __int128 int128_t;"),
    ("code_ptr_t", "typedef uint64_t (*code_ptr_t)();"),
];

pub(super) fn is_type(name: &str) -> bool {
    TYPES.iter().any(|&(ty, _)| ty == name)
}

/// The scanner supplies free references only. Walk this fixed vocabulary
/// in declaration order so no input spelling is ever copied into the header.
pub(super) fn declarations(
    architecture: &str,
    referenced: impl Fn(&str) -> bool,
) -> Result<String> {
    let registers = match architecture {
        "x86_64" => X86_64,
        "i386" => I386,
        "arm" => ARM,
        "aarch64" | "aarch64_ilp32" => AARCH64,
        _ => bail!(
            "unsupported architecture for --emit-c (expected x86_64, i386, arm, aarch64 or aarch64_ilp32)"
        ),
    };
    let mut text = String::new();
    for &(name, declaration) in TYPES {
        let supported = match name {
            // propagated_types gives a 64-bit slot a pointer to a function
            // returning uint64_t with unspecified parameters (pre-C23).
            "code_ptr_t" => matches!(architecture, "x86_64" | "aarch64"),
            "uint128_t" | "int128_t" => !matches!(architecture, "i386" | "arm"),
            _ => true,
        };
        if supported && referenced(name) {
            writeln!(text, "{declaration}")?;
        }
    }
    for &(ty, names) in registers {
        for name in names.split_ascii_whitespace() {
            if referenced(name) {
                writeln!(text, "extern {ty} {name};")?;
            }
        }
    }
    Ok(text)
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;
