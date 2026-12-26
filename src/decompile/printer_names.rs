//! The names the printer writes of its own accord.
//!
//! Pseudocode names what no table names: a function `sub_401000`, a global
//! `g_601040`, an import slot `import_601018`, a frame slot `local_28`, a
//! label `L_401020`, a variable `v12`, a register `rdi`. It also gives the
//! C words and its type names (`return`, `uint32_t`) a meaning. A reader,
//! and every layer that reads a name back from the text, takes a token of
//! one of these shapes for what the printer means by it.
//!
//! [`printer_name`] says whether a text has such a shape. Semantic bit 98
//! asks it of every decoded C++ spelling (`itanium_names`): `g<401000>()`
//! would be spelled `g_401000`, the name of the global at that address, so
//! the name keeps its mangled spelling instead. The released profiles ask
//! `literals::generated_name`, which knows fewer shapes and is left as it
//! is: their text does not change.
//!
//! The shapes are kept beside the tests that hold them to the generators:
//! one reads every `format!` of the decompiler's sources that starts a
//! text with a word, and one every register an ABI model names.

/// What follows the first word of a family of generated names.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Tail {
    /// A hexadecimal number, then the end of the name, a `_` or a scope:
    /// `g_601040`, `local_28_4`, `vtable_4a0::vfunc_2`.
    Number,
    /// Anything, in a name without a scope: `L_leave_3_401000`,
    /// `__load32`.
    Any,
}

/// The families of generated names: the text each starts with and what
/// follows it.
const FAMILIES: &[(&str, Tail)] = &[
    // Functions, globals, import slots and what the frame holds.
    ("sub_", Tail::Number),
    ("g_", Tail::Number),
    ("import_", Tail::Number),
    ("stack_", Tail::Number),
    ("local_", Tail::Number),
    ("local_res", Tail::Number),
    ("var_", Tail::Number),
    ("buf_", Tail::Number),
    ("field_", Tail::Number),
    ("s_", Tail::Number),
    // Exception handling and virtual calls.
    ("landing_pad_", Tail::Number),
    ("exception_continuation_", Tail::Number),
    ("vtable_", Tail::Number),
    ("invalid_", Tail::Number),
    // Labels, values without a definition, helpers of the text.
    ("L_", Tail::Any),
    ("unknown_", Tail::Any),
    ("undefined_", Tail::Any),
    ("__", Tail::Any),
    ("zw_", Tail::Any),
    ("in_", Tail::Any),
    ("cond_", Tail::Any),
    // Operations the listing writes as calls.
    ("flag_", Tail::Any),
    ("flags_", Tail::Any),
    ("float_", Tail::Any),
    ("intrinsic_", Tail::Any),
    ("x86_", Tail::Any),
    ("aarch64_", Tail::Any),
    ("arm32_", Tail::Any),
    ("repeat_lane", Tail::Any),
    ("store_lanes", Tail::Any),
    ("store_pair", Tail::Any),
    ("swap_bytes", Tail::Any),
];

impl Tail {
    fn follows(self, rest: &str, scoped: bool) -> bool {
        match self {
            Self::Any => !scoped,
            Self::Number => {
                let digits = rest
                    .bytes()
                    .take_while(|byte| byte.is_ascii_hexdigit())
                    .count();
                digits != 0 && matches!(rest.as_bytes().get(digits), None | Some(b'_' | b':'))
            }
        }
    }
}

/// Whether `text` has the shape of a name the printer generates, of a
/// register or of a word or type name the text gives a meaning.
pub(crate) fn printer_name(text: &str) -> bool {
    if super::literals::generated_name(text) {
        return true;
    }
    // Read byte by byte: a census asks this of every name it may print.
    let bytes = text.as_bytes();
    let scoped = bytes.windows(2).any(|pair| pair == b"::");
    if FAMILIES.iter().any(|&(start, tail)| {
        start.as_bytes().first() == bytes.first()
            && text
                .strip_prefix(start)
                .is_some_and(|rest| tail.follows(rest, scoped))
    }) {
        return true;
    }
    !scoped
        && (super::literals::reserved_word(text)
            || super::emit_text::is_loop_counter_name(text)
            || sized_type(text)
            || numbered(text)
            || prefixed_register(text)
            || named_register(text))
}

/// `uint32_t`, `int8_t`: an integer type of any width, and its limits
/// (`INT32_MIN`, `UINT64_MAX`).
fn sized_type(text: &str) -> bool {
    let width = |rest: &str, start: &str, ends: &[&str]| {
        rest.strip_prefix(start)
            .and_then(|rest| ends.iter().find_map(|end| rest.strip_suffix(end)))
            .is_some_and(|bits| !bits.is_empty() && bits.bytes().all(|byte| byte.is_ascii_digit()))
    };
    width(text.strip_prefix('u').unwrap_or(text), "int", &["_t"])
        || width(
            text.strip_prefix('U').unwrap_or(text),
            "INT",
            &["_MIN", "_MAX"],
        )
}

/// Lowercase letters, a decimal number and at most two more letters: a
/// variable (`v12`, `var3`), a numbered register and its parts (`x0`,
/// `xmm15`, `r8d`) and the listing's sized operations (`load64`).
fn numbered(text: &str) -> bool {
    let letters = text
        .bytes()
        .take_while(|byte| byte.is_ascii_lowercase())
        .count();
    let rest = &text[letters..];
    let digits = rest
        .bytes()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let part = &rest[digits..];
    letters != 0
        && digits != 0
        && part.len() <= 2
        && part.bytes().all(|byte| byte.is_ascii_lowercase())
}

/// A register named with its architecture: `arm_r0`, `mips_r4`,
/// `ppc32_r31`, `sparc_o0`, `arm_ge`. The word before the `_` is a
/// lowercase word of at most eight letters and digits, and what follows is
/// a numbered name or at most four letters.
fn prefixed_register(text: &str) -> bool {
    let Some((architecture, register)) = text.split_once('_') else {
        return false;
    };
    let lower = |text: &str| {
        text.bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    };
    (2..=8).contains(&architecture.len())
        && architecture.starts_with(|first: char| first.is_ascii_lowercase())
        && lower(architecture)
        && (numbered(register) && register.len() <= 6
            || ARCHITECTURES.contains(&architecture) && register.len() <= 12 && lower(register))
}

/// The words the lifters put before the registers of an architecture.
const ARCHITECTURES: &[&str] = &[
    "arm", "mips", "ppc", "ppc32", "sparc", "sparc32", "r5900", "spu", "avr", "m68k", "riscv",
];

/// A register an ABI model names, the flags, and the parts of the x86
/// registers that have no number.
fn named_register(text: &str) -> bool {
    const X86: &[&str] = &[
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "eax", "ebx", "ecx", "edx",
        "esi", "edi", "ebp", "esp", "eip", "ax", "bx", "cx", "dx", "si", "di", "bp", "sp", "ip",
        "al", "bl", "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl", "flags",
        "eflags", "rflags", "cs", "ds", "es", "fs", "gs", "ss", "pc", "lr", "fp",
    ];
    if text.len() > 16 {
        return false;
    }
    // The registers of the models that neither [`numbered`] nor
    // [`prefixed_register`] has the shape of: the global and thread
    // pointers and the SPARC register window's save slots
    // (`sparc_wsave_i0`). A test holds every register a model names to
    // [`printer_name`], so nothing is read from the models when a census
    // asks this of every name it may print.
    const UNNUMBERED: &[&str] = &["gp", "tp"];
    let window_save = |text: &str| {
        ["sparc_wsave_", "sparc32_wsave_"].iter().any(|start| {
            text.strip_prefix(start)
                .is_some_and(|rest| matches!(rest.as_bytes(), [b'i' | b'l', b'0'..=b'7']))
        })
    };
    X86.contains(&text) || UNNUMBERED.contains(&text) || window_save(text)
}

#[cfg(test)]
#[path = "printer_names_tests.rs"]
mod tests;
