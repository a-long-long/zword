//! Bounded C++ name demanglers for class recovery.
//!
//! Three decoders, all pure functions over `&str`:
//!
//! * [`itanium_type`] decodes an Itanium `<type>` as it appears in a typeinfo
//!   name string (the bytes after `_ZTS`), spelled the way `c++filt -t` spells it.
//! * [`itanium_symbol`] decodes a whole Itanium symbol (`_Z...`) into c++filt's
//!   text plus the structured parts class recovery needs (qualified name, scope,
//!   parameter types, const-ness, constructor/destructor kind, special-name kind).
//! * [`msvc_type_descriptor`] decodes an MSVC RTTI type descriptor name
//!   (`.?AVCircle@@`) the way `llvm-undname` spells the type.
//!
//! The Itanium decoder follows the parser and the printer of GNU libiberty
//! (`cp-demangle.c`), which is what c++filt runs, so that substitution numbering,
//! template-parameter resolution and the inside-out printing of pointers to
//! functions and arrays give the same text. The MSVC decoder follows LLVM's
//! `MicrosoftDemangle`.
//!
//! Bounds: input longer than [`MAX_INPUT_BYTES`], parser recursion deeper than
//! [`MAX_DEPTH`], and output longer than [`MAX_OUTPUT_BYTES`] are refused. The
//! printer additionally caps its own recursion and total work, so hostile input
//! (self-referencing substitutions, huge counts, deep nesting) cannot panic, hang
//! or allocate without bound. Non-ASCII input is refused.
//!
//! The Itanium decoder reads expressions in template arguments and array
//! bounds, `decltype`, vendor qualifiers, vector types, literal operators,
//! generic lambdas and requires-clauses as libiberty does. It does not decode
//! fold expressions, designated initializers, vendor extended expressions,
//! module names, friend and explicit-object-parameter marks, or computed
//! `noexcept` and dynamic exception specifications.
//!
//! `None` always means "not decoded": the input was malformed, used a construct
//! this module does not decode (those above, MSVC function types, ...), or
//! exceeded a bound. Callers then show the raw name.
//! A decoded result is never a guess: every byte of the input was consumed.
//! [`itanium_symbol_checked`] and [`itanium_type_checked`] say which of the two
//! it was ([`NotDemangled::Budget`] when a bound stopped the decoder), so a
//! caller can report "not demangled: budget" next to the raw name.

use std::cell::Cell;
use std::rc::Rc;

/// Longest input decoded (bytes); longer input returns None.
pub const MAX_INPUT_BYTES: usize = 4096;
/// Recursion depth of the parser; deeper input returns None.
pub const MAX_DEPTH: usize = 64;
/// Longest output; a longer result returns None.
pub const MAX_OUTPUT_BYTES: usize = 4096;

/// Deepest node tree the parser builds (substitutions can deepen a tree
/// faster than parser recursion does).
const MAX_NODE_DEPTH: u32 = 2 * MAX_DEPTH as u32;
/// Most nodes one parse may create.
const MAX_NODES: usize = 8 * MAX_INPUT_BYTES;
/// Printer recursion limit (frames of `comp`).
const MAX_PRINT_RECURSION: usize = 4 * MAX_DEPTH;
/// Printer work limit for one printed string: nodes printed by `comp` plus
/// nodes visited by `find_pack`. A name of [`MAX_INPUT_BYTES`] has at most
/// [`MAX_NODES`] (32,768) nodes and prints at most [`MAX_OUTPUT_BYTES`], so
/// names compilers emit stay two orders of magnitude below this.
const MAX_PRINT_STEPS: usize = 100_000;
/// Printer work limit for one public call, across every string it prints
/// (the full text, the qualified name, the scope and each parameter). Without
/// it each parameter of a symbol had a fresh [`MAX_PRINT_STEPS`].
const MAX_SYMBOL_STEPS: usize = 4 * MAX_PRINT_STEPS;

thread_local! {
    /// Printer steps spent by the public call running on this thread.
    static SYMBOL_STEPS: Cell<usize> = const { Cell::new(0) };
    /// Parser units spent by the parsers the public call running on this
    /// thread has finished: one a node made, in every attempt of the
    /// parser (a reading it gave up counts like one it kept), and one for
    /// every [`NAME_BYTES_A_UNIT`] bytes of a source name read. A parser
    /// counts its own units and adds them here when it ends
    /// ([`Parser::account`]).
    static SYMBOL_NODES: Cell<u64> = const { Cell::new(0) };
    /// Parser units and printer steps the public call running on this
    /// thread may spend together: what its caller's [`Work`] has left, or
    /// no bound of this kind (the bounds every name has still hold).
    static UNIT_LIMIT: Cell<u64> = const { Cell::new(u64::MAX) };
    /// The printer steps the call may reach: [`MAX_SYMBOL_STEPS`], or
    /// fewer when [`UNIT_LIMIT`] leaves fewer after the parser's units.
    /// Set when the call starts and when a parser ends, so a step is
    /// compared with one number.
    static STEP_LIMIT: Cell<usize> = const { Cell::new(MAX_SYMBOL_STEPS) };
    /// Whether [`UNIT_LIMIT`] stopped the public call running on this
    /// thread.
    static WORK_STOPPED: Cell<bool> = const { Cell::new(false) };
    /// Whether a bound (rather than malformed or undecoded input) stopped
    /// the public call running on this thread.
    static BOUND_HIT: Cell<bool> = const { Cell::new(false) };
}

/// Start the accounting of one public call.
fn begin_call() {
    SYMBOL_STEPS.with(|steps| steps.set(0));
    UNIT_LIMIT.with(|limit| limit.set(u64::MAX));
    STEP_LIMIT.with(|limit| limit.set(MAX_SYMBOL_STEPS));
    WORK_STOPPED.with(|stopped| stopped.set(false));
    SYMBOL_NODES.with(|nodes| nodes.set(0));
    BOUND_HIT.with(|hit| hit.set(false));
}

/// Bytes of a source name read for one unit of work.
const NAME_BYTES_A_UNIT: usize = 32;

/// The parser units and printer steps the call has left of its caller's
/// work, after the parsers that ended and the steps printed.
fn units_left() -> u64 {
    let spent = SYMBOL_NODES
        .with(Cell::get)
        .saturating_add(SYMBOL_STEPS.with(Cell::get) as u64);
    UNIT_LIMIT.with(Cell::get).saturating_sub(spent)
}

/// Set the printer's step limit from what the caller's work leaves after
/// the parser units counted so far: steps and units are spent together.
fn limit_steps() {
    let steps = UNIT_LIMIT
        .with(Cell::get)
        .saturating_sub(SYMBOL_NODES.with(Cell::get))
        .min(MAX_SYMBOL_STEPS as u64);
    STEP_LIMIT.with(|limit| limit.set(steps as usize));
}

/// Record that the caller's work stopped the call.
#[cold]
fn work_stopped() {
    bound_hit();
    WORK_STOPPED.with(|stopped| stopped.set(true));
}

/// Record that a bound stopped the decoder.
fn bound_hit() {
    BOUND_HIT.with(|hit| hit.set(true));
}

/// Why a name was not demangled. The caller shows the raw mangled name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotDemangled {
    /// Malformed, or a construct this module does not decode.
    Undecoded,
    /// A length, depth, node or work bound of this module stopped the
    /// decoder. The name may be well formed.
    Budget,
}

impl NotDemangled {
    /// A fixed text for reports.
    pub fn reason(self) -> &'static str {
        match self {
            Self::Undecoded => "not demangled: malformed or unsupported",
            Self::Budget => "not demangled: budget",
        }
    }

    fn of_this_call() -> Self {
        if BOUND_HIT.with(Cell::get) {
            Self::Budget
        } else {
            Self::Undecoded
        }
    }
}

/// Decoder work a caller allows a group of names in all, so that a table
/// of many costly names costs no more than the caller chose. One unit is
/// one byte of the name, one parser node made (in every attempt of the
/// parser, and a share of the bytes of each source name it reads) or one
/// printer step.
///
/// The bound is hard: the parser and the printer of a name stop at the
/// unit that spends what is left, so a group never costs more than its
/// work, whatever its names are. A name asked for with less left than its
/// own bytes is not parsed ([`NotDemangled::Budget`]); one that needs more
/// than what is left is stopped there and takes what was left. Either way
/// [`Work::cut_short`] is set, so the caller can say that its names were
/// not all decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Work {
    left: u64,
    cuts: u32,
}

impl Work {
    /// What a call that reads one name's bytes costs before any node.
    const CALL: u64 = 16;

    pub fn new(units: u64) -> Self {
        Self {
            left: units,
            cuts: 0,
        }
    }

    /// Allow `units` more.
    pub fn grant(&mut self, units: u64) {
        self.left = self.left.saturating_add(units);
    }

    pub fn left(&self) -> u64 {
        self.left
    }

    /// The names refused or stopped because this ran out, and not by the
    /// bounds every name has.
    pub fn cuts(&self) -> u32 {
        self.cuts
    }

    /// Whether there was such a name.
    pub fn cut_short(&self) -> bool {
        self.cuts != 0
    }

    /// Count a name the caller did not ask for because of earlier cuts.
    pub fn cut(&mut self) {
        self.cuts = self.cuts.saturating_add(1);
    }
}

/// The name of an Itanium symbol as a listing shows it
/// ([`itanium_shown_name`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShownName {
    /// The qualified name of a function or object, without its parameter
    /// list ([`ItaniumSymbol::qualified`]); for a special name the whole
    /// text (`vtable for Foo`, `non-virtual thunk to Foo::bar()`).
    pub text: String,
    /// Whether the symbol is a special name.
    pub special: bool,
    /// Whether the name is a member function's with a `const` object
    /// parameter ([`ItaniumSymbol::is_const`]): `text` does not say so.
    pub is_const: bool,
    /// The compiler's clone suffixes after the mangled name, in order, as
    /// the symbol spells them (`.isra.0`, `.cold`). They are parsed, not
    /// searched for in the text.
    pub clones: Vec<String>,
}

#[cfg(test)]
thread_local! {
    /// Nodes `find_pack` visited on this thread (tests only).
    static FIND_PACK_VISITS: Cell<u64> = const { Cell::new(0) };
    /// Parser units and printer steps this thread did in all, whoever
    /// asked and whatever was charged for them (tests only): the measure a
    /// test of a bound reads beside the accounting.
    static UNITS_DONE: Cell<u64> = const { Cell::new(0) };
    /// Read ahead at every visit of a position, as before the note of
    /// `Parser::not_template_template` (tests only: the two must agree).
    static READ_AHEAD_EVERY_VISIT: Cell<bool> = const { Cell::new(false) };
}

/// [`UNITS_DONE`] of this thread.
/// Template arguments whose printed text doubles with each level, in a
/// name of a few bytes a level: `B<A>`, then `C<B<A>, B<A>>`, then
/// `D<C<..>, C<..>>`, each written as two substitutions of the one before.
/// `first` is the substitution index `A` gets: 1 after an unscoped
/// function template's name, 2 after `Class::name`. `c++filt` reads the
/// names this builds (checked for three levels).
#[cfg(test)]
pub(crate) fn doubling_arguments(first: usize, levels: usize) -> String {
    let seq = |index: usize| {
        let mut digits = Vec::new();
        let mut rest = index - 1;
        loop {
            digits.push(
                char::from_digit((rest % 36) as u32, 36)
                    .unwrap()
                    .to_ascii_uppercase(),
            );
            rest /= 36;
            if rest == 0 {
                break;
            }
        }
        format!("S{}_", digits.iter().rev().collect::<String>())
    };
    let mut out = "1BI1AE".to_owned();
    for level in 1..=levels {
        let letter = char::from(b'C' + (level - 1) as u8);
        let earlier = seq(first + 2 * level);
        out.push_str(&format!("1{letter}I{earlier}{earlier}E"));
    }
    out
}

#[cfg(test)]
pub(crate) fn units_done() -> u64 {
    UNITS_DONE.with(Cell::get)
}

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// Constructor or destructor variant of an Itanium symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Structor {
    /// 1..5 from `C1`..`C5`; inheriting constructors `CI1`/`CI2` give 1/2.
    Constructor(u8),
    /// 0, 1, 2, 4, 5 from `D0`..`D5`.
    Destructor(u8),
}

/// Kind of an Itanium special name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Special {
    Vtable,
    Typeinfo,
    TypeinfoName,
    Vtt,
    ConstructionVtable,
    Thunk,
    Guard,
    /// Any other special name, carrying c++filt's prefix without the trailing
    /// " for"/" to" (e.g. "TLS init function", "typeinfo fn", "transaction clone").
    Other(String),
}

/// A decoded Itanium symbol.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ItaniumSymbol {
    /// c++filt's full text for the symbol, e.g. "Dog::speak() const", "vtable for Widget",
    /// "use_animal(Animal const*)", "Circle::Circle(int)".
    pub text: String,
    /// The qualified entity name without parameters: "Dog::speak", "use_animal", "Circle::Circle".
    /// For special names (vtable for X ...) this is the type's name ("Widget").
    /// For a construction vtable ("construction vtable for B-in-D") it is "B";
    /// for a thunk it is the target function's qualified name. A local entity
    /// keeps its enclosing function as c++filt prints it ("main::x", "f()::B::g").
    pub qualified: String,
    /// The enclosing scope of a function (all components but the last) when the name is nested:
    /// "Dog" for Dog::speak, "ns::Outer" for ns::Outer::f; None for a plain function
    /// and for the type-based special names.
    pub scope: Option<String>,
    /// The parameter types as c++filt prints them ("Animal const*", "int"); empty for "(void)"/"()"
    /// and for special names and data.
    pub params: Vec<String>,
    /// Member function cv-qualifier const.
    pub is_const: bool,
    pub structor: Option<Structor>,
    pub special: Option<Special>,
    /// The compiler's clone suffixes after the mangled name, in order, as
    /// the symbol spells them (`.isra.0`, `.cold`); `text` shows each as
    /// ` [clone .cold]`.
    pub clones: Vec<String>,
}

// ---------------------------------------------------------------------------
// Itanium: component tree
// ---------------------------------------------------------------------------

type N = Rc<Node>;

struct Node {
    kind: Kind,
    depth: u32,
    /// libiberty's `d_printing`: re-entrancy counter used to stop self-reference.
    printing: Cell<u8>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cv {
    Restrict,
    Volatile,
    Const,
}

/// Qualifiers that apply to a function (`this` qualifiers and friends).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FnQ {
    Restrict,
    Volatile,
    Const,
    Ref,
    RRef,
    Noexcept,
    TxSafe,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LitPrint {
    Default,
    Int,
    Unsigned,
    Long,
    ULong,
    LongLong,
    ULongLong,
    Bool,
    Float,
    Void,
}

struct Builtin {
    name: &'static str,
    print: LitPrint,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SpecialKind {
    Vtable,
    Vtt,
    Typeinfo,
    TypeinfoName,
    TypeinfoFn,
    Thunk,
    VirtualThunk,
    CovariantThunk,
    Guard,
    TlsInit,
    TlsWrapper,
    HiddenAlias,
    TxClone,
    NonTxClone,
    TparmObj,
}

impl SpecialKind {
    fn prefix(self) -> &'static str {
        match self {
            SpecialKind::Vtable => "vtable for ",
            SpecialKind::Vtt => "VTT for ",
            SpecialKind::Typeinfo => "typeinfo for ",
            SpecialKind::TypeinfoName => "typeinfo name for ",
            SpecialKind::TypeinfoFn => "typeinfo fn for ",
            SpecialKind::Thunk => "non-virtual thunk to ",
            SpecialKind::VirtualThunk => "virtual thunk to ",
            SpecialKind::CovariantThunk => "covariant return thunk to ",
            SpecialKind::Guard => "guard variable for ",
            SpecialKind::TlsInit => "TLS init function for ",
            SpecialKind::TlsWrapper => "TLS wrapper function for ",
            SpecialKind::HiddenAlias => "hidden alias for ",
            SpecialKind::TxClone => "transaction clone for ",
            SpecialKind::NonTxClone => "non-transaction clone for ",
            SpecialKind::TparmObj => "template parameter object for ",
        }
    }
}

struct OpInfo {
    code: &'static str,
    name: &'static str,
    /// Operands the operator takes in an expression.
    args: u8,
}

enum Kind {
    /// Identifier, or a name made up by the demangler.
    Name(String),
    /// A standard substitution (`Ss`, `Sa`, ...): prints like a name but is
    /// never itself a new substitution candidate.
    StdSub(String),
    Tagged(N, N),
    QualName(N, N),
    LocalName(N, N),
    DefaultArg(u32, N),
    TypedName(N, N),
    Template(N, N),
    TemplateParam(usize),
    FnQual(FnQ, N),
    Cv(Cv, N),
    Pointer(N),
    Ref(N),
    RRef(N),
    Complex(N),
    Imaginary(N),
    Builtin(&'static Builtin),
    Vendor(N),
    Function {
        ret: Option<N>,
        params: Vec<N>,
    },
    Array {
        dim: Option<N>,
        elem: N,
    },
    PtrMem(N, N),
    ArgList(Vec<N>),
    Literal {
        ty: N,
        neg: bool,
        value: String,
    },
    Operator(&'static OpInfo),
    Conversion(N),
    Ctor(u8, N),
    Dtor(u8, N),
    Lambda(N, u32),
    Unnamed(u32),
    PackExpansion(N),
    Special(SpecialKind, N),
    /// construction vtable: (base printed first, derived printed after "-in-").
    CtorVtable(N, N),
    Clone(N, String),
    /// An expression with one operand. The operator is an `Operator` or a
    /// `Cast`; `suffix` marks `x++` and `x--`.
    Unary {
        op: N,
        operand: N,
        suffix: bool,
    },
    /// (operator, left, right)
    Binary(N, N, N),
    /// (operator, first, second, third): `?:`.
    Trinary(N, N, N, N),
    Nullary(N),
    /// `cv <type>` inside an expression.
    Cast(N),
    /// `fp`: 0 is `this`, k is parameter k.
    FunctionParam(u32),
    /// `il` and `tl`: (type, expressions).
    InitList(Option<N>, N),
    Decltype(N),
    /// (dimension, element type)
    Vector(N, N),
    /// `U <name> <type>`: (type, qualifier).
    VendorQual(N, N),
    /// A new-expression: (placement, type, initializer).
    New(N, N, Option<N>),
    /// A requires-clause (`Q <expression>`) on template arguments or on a
    /// function type: (constrained, expression).
    Constraints(N, N),
}

impl Kind {
    fn for_each_child(&self, f: &mut dyn FnMut(&N)) {
        match self {
            Kind::Name(_)
            | Kind::StdSub(_)
            | Kind::TemplateParam(_)
            | Kind::Builtin(_)
            | Kind::Operator(_)
            | Kind::FunctionParam(_)
            | Kind::Unnamed(_) => {}
            Kind::Unary { op, operand, .. } => {
                f(op);
                f(operand);
            }
            Kind::Binary(a, b, c) => {
                f(a);
                f(b);
                f(c);
            }
            Kind::Trinary(a, b, c, d) => {
                f(a);
                f(b);
                f(c);
                f(d);
            }
            Kind::InitList(ty, list) => {
                if let Some(ty) = ty {
                    f(ty);
                }
                f(list);
            }
            Kind::Vector(a, b) | Kind::VendorQual(a, b) | Kind::Constraints(a, b) => {
                f(a);
                f(b);
            }
            Kind::New(placement, ty, init) => {
                f(placement);
                f(ty);
                if let Some(init) = init {
                    f(init);
                }
            }
            Kind::Tagged(a, b)
            | Kind::QualName(a, b)
            | Kind::LocalName(a, b)
            | Kind::TypedName(a, b)
            | Kind::Template(a, b)
            | Kind::PtrMem(a, b)
            | Kind::CtorVtable(a, b) => {
                f(a);
                f(b);
            }
            Kind::DefaultArg(_, a)
            | Kind::FnQual(_, a)
            | Kind::Cv(_, a)
            | Kind::Pointer(a)
            | Kind::Ref(a)
            | Kind::RRef(a)
            | Kind::Complex(a)
            | Kind::Imaginary(a)
            | Kind::Vendor(a)
            | Kind::Conversion(a)
            | Kind::Ctor(_, a)
            | Kind::Dtor(_, a)
            | Kind::Lambda(a, _)
            | Kind::PackExpansion(a)
            | Kind::Special(_, a)
            | Kind::Nullary(a)
            | Kind::Cast(a)
            | Kind::Decltype(a)
            | Kind::Clone(a, _) => f(a),
            Kind::Array { dim, elem } => {
                if let Some(dim) = dim {
                    f(dim);
                }
                f(elem);
            }
            Kind::Literal { ty, .. } => f(ty),
            Kind::Function { ret, params } => {
                if let Some(r) = ret {
                    f(r);
                }
                for p in params {
                    f(p);
                }
            }
            Kind::ArgList(v) => {
                for p in v {
                    f(p);
                }
            }
        }
    }
}

static BUILTIN_LETTERS: [Option<Builtin>; 26] = [
    Some(Builtin {
        name: "signed char",
        print: LitPrint::Default,
    }), // a
    Some(Builtin {
        name: "bool",
        print: LitPrint::Bool,
    }), // b
    Some(Builtin {
        name: "char",
        print: LitPrint::Default,
    }), // c
    Some(Builtin {
        name: "double",
        print: LitPrint::Float,
    }), // d
    Some(Builtin {
        name: "long double",
        print: LitPrint::Float,
    }), // e
    Some(Builtin {
        name: "float",
        print: LitPrint::Float,
    }), // f
    Some(Builtin {
        name: "__float128",
        print: LitPrint::Float,
    }), // g
    Some(Builtin {
        name: "unsigned char",
        print: LitPrint::Default,
    }), // h
    Some(Builtin {
        name: "int",
        print: LitPrint::Int,
    }), // i
    Some(Builtin {
        name: "unsigned int",
        print: LitPrint::Unsigned,
    }), // j
    None, // k
    Some(Builtin {
        name: "long",
        print: LitPrint::Long,
    }), // l
    Some(Builtin {
        name: "unsigned long",
        print: LitPrint::ULong,
    }), // m
    Some(Builtin {
        name: "__int128",
        print: LitPrint::Default,
    }), // n
    Some(Builtin {
        name: "unsigned __int128",
        print: LitPrint::Default,
    }), // o
    None, // p
    None, // q
    None, // r
    Some(Builtin {
        name: "short",
        print: LitPrint::Default,
    }), // s
    Some(Builtin {
        name: "unsigned short",
        print: LitPrint::Default,
    }), // t
    None, // u
    Some(Builtin {
        name: "void",
        print: LitPrint::Void,
    }), // v
    Some(Builtin {
        name: "wchar_t",
        print: LitPrint::Default,
    }), // w
    Some(Builtin {
        name: "long long",
        print: LitPrint::LongLong,
    }), // x
    Some(Builtin {
        name: "unsigned long long",
        print: LitPrint::ULongLong,
    }), // y
    Some(Builtin {
        name: "...",
        print: LitPrint::Default,
    }), // z
];

static B_DECIMAL32: Builtin = Builtin {
    name: "decimal32",
    print: LitPrint::Default,
};
static B_DECIMAL64: Builtin = Builtin {
    name: "decimal64",
    print: LitPrint::Default,
};
static B_DECIMAL128: Builtin = Builtin {
    name: "decimal128",
    print: LitPrint::Default,
};
static B_HALF: Builtin = Builtin {
    name: "half",
    print: LitPrint::Float,
};
static B_CHAR8: Builtin = Builtin {
    name: "char8_t",
    print: LitPrint::Default,
};
static B_CHAR16: Builtin = Builtin {
    name: "char16_t",
    print: LitPrint::Default,
};
static B_CHAR32: Builtin = Builtin {
    name: "char32_t",
    print: LitPrint::Default,
};
static B_NULLPTR: Builtin = Builtin {
    name: "decltype(nullptr)",
    print: LitPrint::Default,
};
static B_AUTO: Builtin = Builtin {
    name: "auto",
    print: LitPrint::Default,
};
static B_DECLTYPE_AUTO: Builtin = Builtin {
    name: "decltype(auto)",
    print: LitPrint::Default,
};
static B_BFLOAT16: Builtin = Builtin {
    name: "std::bfloat16_t",
    print: LitPrint::Float,
};

static OPERATORS: &[OpInfo] = &[
    OpInfo {
        code: "aN",
        name: "&=",
        args: 2,
    },
    OpInfo {
        code: "aS",
        name: "=",
        args: 2,
    },
    OpInfo {
        code: "aa",
        name: "&&",
        args: 2,
    },
    OpInfo {
        code: "ad",
        name: "&",
        args: 1,
    },
    OpInfo {
        code: "an",
        name: "&",
        args: 2,
    },
    OpInfo {
        code: "at",
        name: "alignof ",
        args: 1,
    },
    OpInfo {
        code: "aw",
        name: "co_await ",
        args: 1,
    },
    OpInfo {
        code: "az",
        name: "alignof ",
        args: 1,
    },
    OpInfo {
        code: "cc",
        name: "const_cast",
        args: 2,
    },
    OpInfo {
        code: "cl",
        name: "()",
        args: 2,
    },
    OpInfo {
        code: "cm",
        name: ",",
        args: 2,
    },
    OpInfo {
        code: "co",
        name: "~",
        args: 1,
    },
    OpInfo {
        code: "dV",
        name: "/=",
        args: 2,
    },
    OpInfo {
        code: "dX",
        name: "[...]=",
        args: 3,
    },
    OpInfo {
        code: "da",
        name: "delete[] ",
        args: 1,
    },
    OpInfo {
        code: "dc",
        name: "dynamic_cast",
        args: 2,
    },
    OpInfo {
        code: "de",
        name: "*",
        args: 1,
    },
    OpInfo {
        code: "di",
        name: "=",
        args: 2,
    },
    OpInfo {
        code: "dl",
        name: "delete ",
        args: 1,
    },
    OpInfo {
        code: "ds",
        name: ".*",
        args: 2,
    },
    OpInfo {
        code: "dt",
        name: ".",
        args: 2,
    },
    OpInfo {
        code: "dv",
        name: "/",
        args: 2,
    },
    OpInfo {
        code: "dx",
        name: "]=",
        args: 2,
    },
    OpInfo {
        code: "eO",
        name: "^=",
        args: 2,
    },
    OpInfo {
        code: "eo",
        name: "^",
        args: 2,
    },
    OpInfo {
        code: "eq",
        name: "==",
        args: 2,
    },
    OpInfo {
        code: "fL",
        name: "...",
        args: 3,
    },
    OpInfo {
        code: "fR",
        name: "...",
        args: 3,
    },
    OpInfo {
        code: "fl",
        name: "...",
        args: 2,
    },
    OpInfo {
        code: "fr",
        name: "...",
        args: 2,
    },
    OpInfo {
        code: "ge",
        name: ">=",
        args: 2,
    },
    OpInfo {
        code: "gs",
        name: "::",
        args: 1,
    },
    OpInfo {
        code: "gt",
        name: ">",
        args: 2,
    },
    OpInfo {
        code: "ix",
        name: "[]",
        args: 2,
    },
    OpInfo {
        code: "lS",
        name: "<<=",
        args: 2,
    },
    OpInfo {
        code: "le",
        name: "<=",
        args: 2,
    },
    OpInfo {
        code: "li",
        name: "operator\"\" ",
        args: 1,
    },
    OpInfo {
        code: "ls",
        name: "<<",
        args: 2,
    },
    OpInfo {
        code: "lt",
        name: "<",
        args: 2,
    },
    OpInfo {
        code: "mI",
        name: "-=",
        args: 2,
    },
    OpInfo {
        code: "mL",
        name: "*=",
        args: 2,
    },
    OpInfo {
        code: "mi",
        name: "-",
        args: 2,
    },
    OpInfo {
        code: "ml",
        name: "*",
        args: 2,
    },
    OpInfo {
        code: "mm",
        name: "--",
        args: 1,
    },
    OpInfo {
        code: "na",
        name: "new[]",
        args: 3,
    },
    OpInfo {
        code: "ne",
        name: "!=",
        args: 2,
    },
    OpInfo {
        code: "ng",
        name: "-",
        args: 1,
    },
    OpInfo {
        code: "nt",
        name: "!",
        args: 1,
    },
    OpInfo {
        code: "nw",
        name: "new",
        args: 3,
    },
    OpInfo {
        code: "nx",
        name: "noexcept",
        args: 1,
    },
    OpInfo {
        code: "oR",
        name: "|=",
        args: 2,
    },
    OpInfo {
        code: "oo",
        name: "||",
        args: 2,
    },
    OpInfo {
        code: "or",
        name: "|",
        args: 2,
    },
    OpInfo {
        code: "pL",
        name: "+=",
        args: 2,
    },
    OpInfo {
        code: "pl",
        name: "+",
        args: 2,
    },
    OpInfo {
        code: "pm",
        name: "->*",
        args: 2,
    },
    OpInfo {
        code: "pp",
        name: "++",
        args: 1,
    },
    OpInfo {
        code: "ps",
        name: "+",
        args: 1,
    },
    OpInfo {
        code: "pt",
        name: "->",
        args: 2,
    },
    OpInfo {
        code: "qu",
        name: "?",
        args: 3,
    },
    OpInfo {
        code: "rM",
        name: "%=",
        args: 2,
    },
    OpInfo {
        code: "rS",
        name: ">>=",
        args: 2,
    },
    OpInfo {
        code: "rc",
        name: "reinterpret_cast",
        args: 2,
    },
    OpInfo {
        code: "rm",
        name: "%",
        args: 2,
    },
    OpInfo {
        code: "rs",
        name: ">>",
        args: 2,
    },
    OpInfo {
        code: "sP",
        name: "sizeof...",
        args: 1,
    },
    OpInfo {
        code: "sZ",
        name: "sizeof...",
        args: 1,
    },
    OpInfo {
        code: "sc",
        name: "static_cast",
        args: 2,
    },
    OpInfo {
        code: "ss",
        name: "<=>",
        args: 2,
    },
    OpInfo {
        code: "st",
        name: "sizeof ",
        args: 1,
    },
    OpInfo {
        code: "sz",
        name: "sizeof ",
        args: 1,
    },
    OpInfo {
        code: "tr",
        name: "throw",
        args: 0,
    },
    OpInfo {
        code: "tw",
        name: "throw ",
        args: 1,
    },
];

/// (code, simple expansion, full expansion used before a ctor/dtor, last name)
static STD_SUBS: &[(u8, &str, &str, Option<&str>)] = &[
    (b't', "std", "std", None),
    (b'a', "std::allocator", "std::allocator", Some("allocator")),
    (
        b'b',
        "std::basic_string",
        "std::basic_string",
        Some("basic_string"),
    ),
    (
        b's',
        "std::string",
        "std::basic_string<char, std::char_traits<char>, std::allocator<char> >",
        Some("basic_string"),
    ),
    (
        b'i',
        "std::istream",
        "std::basic_istream<char, std::char_traits<char> >",
        Some("basic_istream"),
    ),
    (
        b'o',
        "std::ostream",
        "std::basic_ostream<char, std::char_traits<char> >",
        Some("basic_ostream"),
    ),
    (
        b'd',
        "std::iostream",
        "std::basic_iostream<char, std::char_traits<char> >",
        Some("basic_iostream"),
    ),
];

// ---------------------------------------------------------------------------
// Itanium: parser (mirrors libiberty's d_* functions)
// ---------------------------------------------------------------------------

struct Parser<'a> {
    /// The nodes this parser may make: [`MAX_NODES`], or fewer when the
    /// caller's work leaves fewer units ([`Parser::allowance`]).
    node_limit: usize,
    /// The units the caller's work left when this parser started.
    allowance: u64,
    /// Units spent on source names ([`NAME_BYTES_A_UNIT`]).
    name_units: u64,
    s: &'a [u8],
    pos: usize,
    subs: Vec<N>,
    last_name: Option<N>,
    depth: usize,
    nodes: usize,
    is_conversion: bool,
    is_expression: bool,
    /// Where the type of a conversion operator was read ahead for the
    /// arguments of a template template parameter and they were not
    /// (`ty_inner`): a bit a byte of the input, made when first needed.
    not_template_template: Vec<u64>,
    /// libiberty's `unresolved_name_state`: 1 reads `sr` names by the
    /// current grammar first, -1 records that it did, 0 reads them by the
    /// old one (`sr <type> <name>`). A parse that fails at -1 is repeated
    /// at 0.
    unresolved_state: i8,
}

impl<'a> Parser<'a> {
    fn new(s: &'a [u8]) -> Self {
        let allowance = units_left();
        Parser {
            node_limit: MAX_NODES.min(usize::try_from(allowance).unwrap_or(usize::MAX)),
            allowance,
            name_units: 0,
            s,
            pos: 0,
            // Room for the substitutions of an ordinary name: a table that
            // grows from nothing is moved four times on the way.
            subs: Vec::with_capacity(16),
            last_name: None,
            depth: 0,
            nodes: 0,
            is_conversion: false,
            is_expression: false,
            not_template_template: Vec::new(),
            unresolved_state: 1,
        }
    }

    fn peek(&self) -> u8 {
        self.s.get(self.pos).copied().unwrap_or(0)
    }

    fn peek_at(&self, k: usize) -> u8 {
        if self.peek() == 0 {
            return 0;
        }
        self.s.get(self.pos + k).copied().unwrap_or(0)
    }

    fn next(&mut self) -> u8 {
        let c = self.peek();
        if c != 0 {
            self.pos += 1;
        }
        c
    }

    fn check(&mut self, c: u8) -> bool {
        if self.peek() == c && c != 0 {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn at_end(&self) -> bool {
        self.pos >= self.s.len()
    }

    /// Enter one level of recursion. Leaving is skipped on failure paths:
    /// any failure aborts the whole parse.
    fn enter(&mut self) -> Option<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            bound_hit();
            None
        } else {
            Some(())
        }
    }

    fn leave(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    /// Add this parser's units to the call's, and leave the printer the
    /// steps that remain. Called once, when the parser ends.
    fn account(&self) {
        let units = (self.nodes as u64).saturating_add(self.name_units);
        SYMBOL_NODES.with(|nodes| nodes.set(nodes.get().saturating_add(units)));
        limit_steps();
    }

    /// The node or name unit that passes a limit: the caller's work when
    /// that is what ran out, and the bound every name has otherwise.
    #[cold]
    fn refuse_unit(&self) {
        if (self.nodes as u64).saturating_add(self.name_units) > self.allowance {
            work_stopped();
        } else {
            bound_hit();
        }
    }

    /// Count `units` for the bytes of a source name. False when the
    /// caller's work is spent.
    fn spend_name_units(&mut self, units: u64) -> bool {
        if units == 0 {
            return true;
        }
        self.name_units = self.name_units.saturating_add(units);
        let nodes = self.allowance.saturating_sub(self.name_units);
        self.node_limit = MAX_NODES.min(usize::try_from(nodes).unwrap_or(usize::MAX));
        if (self.nodes as u64).saturating_add(self.name_units) > self.allowance {
            work_stopped();
            return false;
        }
        #[cfg(test)]
        UNITS_DONE.with(|done| done.set(done.get() + units));
        true
    }

    fn mk(&mut self, kind: Kind) -> Option<N> {
        self.nodes += 1;
        if self.nodes > self.node_limit {
            self.refuse_unit();
            return None;
        }
        // A node that is refused is not made, and is not work done.
        #[cfg(test)]
        UNITS_DONE.with(|done| done.set(done.get() + 1));
        let mut d = 0u32;
        kind.for_each_child(&mut |c| d = d.max(c.depth));
        let depth = d + 1;
        if depth > MAX_NODE_DEPTH {
            bound_hit();
            return None;
        }
        Some(Rc::new(Node {
            kind,
            depth,
            printing: Cell::new(0),
        }))
    }

    /// Whether the read-ahead of a conversion operator's type at `pos`
    /// found no arguments of a template template parameter.
    fn read_ahead_failed(&self, pos: usize) -> bool {
        #[cfg(test)]
        if READ_AHEAD_EVERY_VISIT.with(Cell::get) {
            return false;
        }
        self.not_template_template
            .get(pos / 64)
            .is_some_and(|word| word & (1 << (pos % 64)) != 0)
    }

    fn note_read_ahead_failed(&mut self, pos: usize) {
        if self.not_template_template.is_empty() {
            self.not_template_template = vec![0; self.s.len() / 64 + 1];
        }
        if let Some(word) = self.not_template_template.get_mut(pos / 64) {
            *word |= 1 << (pos % 64);
        }
    }

    fn add_sub(&mut self, n: &N) -> Option<()> {
        if self.subs.len() >= self.s.len() {
            return None;
        }
        self.subs.push(n.clone());
        Some(())
    }

    /// `<number>`: optional `n`, decimal digits; None on int overflow.
    fn number(&mut self) -> Option<i64> {
        let neg = self.check(b'n');
        let mut v: i64 = 0;
        while self.peek().is_ascii_digit() {
            let d = i64::from(self.peek() - b'0');
            if v > (i64::from(i32::MAX) - d) / 10 {
                return None;
            }
            v = v * 10 + d;
            self.pos += 1;
        }
        Some(if neg { -v } else { v })
    }

    /// `_` -> 0, `<number> _` -> number + 1.
    fn compact_number(&mut self) -> Option<u32> {
        let num = if self.peek() == b'_' {
            0
        } else if self.peek() == b'n' {
            return None;
        } else {
            self.number()? + 1
        };
        if num < 0 || !self.check(b'_') {
            return None;
        }
        u32::try_from(num).ok()
    }

    fn discriminator(&mut self) -> Option<()> {
        if self.peek() != b'_' {
            return Some(());
        }
        self.pos += 1;
        let mut underscores = 1;
        if self.peek() == b'_' {
            underscores += 1;
            self.pos += 1;
        }
        let d = self.number()?;
        if d < 0 {
            return None;
        }
        if underscores > 1 && d >= 10 && !self.check(b'_') {
            return None;
        }
        Some(())
    }

    fn encoding(&mut self, top_level: bool) -> Option<N> {
        self.enter()?;
        let r = self.encoding_inner(top_level)?;
        self.leave();
        Some(r)
    }

    fn encoding_inner(&mut self, top_level: bool) -> Option<N> {
        let p = self.peek();
        if p == b'G' || p == b'T' {
            return self.special_name();
        }
        let name = self.name()?;
        let p = self.peek();
        if p == 0 || p == b'E' {
            return Some(name);
        }
        let mut ft = self.bare_function_type(has_return_type(&name))?;
        if !top_level && matches!(name.kind, Kind::LocalName(..)) {
            ft = self.drop_return(&ft)?;
        }
        if self.check(b'Q') {
            // A trailing requires-clause.
            let e = self.expression()?;
            ft = self.mk(Kind::Constraints(ft, e))?;
        }
        self.mk(Kind::TypedName(name, ft))
    }

    fn drop_return(&mut self, ft: &N) -> Option<N> {
        if let Kind::Constraints(inner, e) = &ft.kind {
            let (inner, e) = (inner.clone(), e.clone());
            let inner = self.drop_return(&inner)?;
            return self.mk(Kind::Constraints(inner, e));
        }
        if let Kind::Function {
            ret: Some(_),
            params,
        } = &ft.kind
        {
            let params = params.clone();
            return self.mk(Kind::Function { ret: None, params });
        }
        Some(ft.clone())
    }

    fn special_name(&mut self) -> Option<N> {
        if self.check(b'T') {
            let (kind, child) = match self.next() {
                b'V' => (SpecialKind::Vtable, self.ty()?),
                b'T' => (SpecialKind::Vtt, self.ty()?),
                b'I' => (SpecialKind::Typeinfo, self.ty()?),
                b'S' => (SpecialKind::TypeinfoName, self.ty()?),
                b'F' => (SpecialKind::TypeinfoFn, self.ty()?),
                b'h' => {
                    self.call_offset(b'h')?;
                    (SpecialKind::Thunk, self.encoding(false)?)
                }
                b'v' => {
                    self.call_offset(b'v')?;
                    (SpecialKind::VirtualThunk, self.encoding(false)?)
                }
                b'c' => {
                    self.call_offset(0)?;
                    self.call_offset(0)?;
                    (SpecialKind::CovariantThunk, self.encoding(false)?)
                }
                b'C' => {
                    let derived = self.ty()?;
                    let off = self.number()?;
                    if off < 0 || !self.check(b'_') {
                        return None;
                    }
                    let base = self.ty()?;
                    return self.mk(Kind::CtorVtable(base, derived));
                }
                b'H' => (SpecialKind::TlsInit, self.name()?),
                b'W' => (SpecialKind::TlsWrapper, self.name()?),
                b'A' => (SpecialKind::TparmObj, self.template_arg()?),
                _ => return None,
            };
            self.mk(Kind::Special(kind, child))
        } else if self.check(b'G') {
            let (kind, child) = match self.next() {
                b'V' => (SpecialKind::Guard, self.name()?),
                b'A' => (SpecialKind::HiddenAlias, self.encoding(false)?),
                b'T' => {
                    let k = if self.next() == b'n' {
                        SpecialKind::NonTxClone
                    } else {
                        SpecialKind::TxClone
                    };
                    (k, self.encoding(false)?)
                }
                _ => return None,
            };
            self.mk(Kind::Special(kind, child))
        } else {
            None
        }
    }

    fn call_offset(&mut self, c: u8) -> Option<()> {
        let c = if c == 0 { self.next() } else { c };
        match c {
            b'h' => {
                self.number()?;
            }
            b'v' => {
                self.number()?;
                if !self.check(b'_') {
                    return None;
                }
                self.number()?;
            }
            _ => return None,
        }
        if self.check(b'_') { Some(()) } else { None }
    }

    fn name(&mut self) -> Option<N> {
        self.enter()?;
        let r = self.name_inner()?;
        self.leave();
        Some(r)
    }

    fn name_inner(&mut self) -> Option<N> {
        match self.peek() {
            b'N' => self.nested_name(),
            b'Z' => self.local_name(),
            b'U' => self.unqualified_name(),
            b'S' => {
                let (mut dc, subst) = if self.peek_at(1) != b't' {
                    (self.substitution()?, true)
                } else {
                    self.pos += 2;
                    let std = self.mk(Kind::Name("std".into()))?;
                    let u = self.unqualified_name()?;
                    (self.mk(Kind::QualName(std, u))?, false)
                };
                if self.peek() == b'I' {
                    if !subst {
                        self.add_sub(&dc)?;
                    }
                    let a = self.template_args()?;
                    dc = self.mk(Kind::Template(dc, a))?;
                }
                Some(dc)
            }
            _ => {
                let mut dc = self.unqualified_name()?;
                if self.peek() == b'I' {
                    self.add_sub(&dc)?;
                    let a = self.template_args()?;
                    dc = self.mk(Kind::Template(dc, a))?;
                }
                Some(dc)
            }
        }
    }

    fn next_is_type_qual(&self) -> bool {
        match self.peek() {
            b'r' | b'V' | b'K' => true,
            b'D' => matches!(self.peek_at(1), b'x' | b'o' | b'O' | b'w'),
            _ => false,
        }
    }

    /// CV-qualifiers in mangled order (the first is the outermost).
    fn cv_quals(&mut self) -> Option<Vec<FnQ>> {
        let mut v = Vec::new();
        while self.next_is_type_qual() {
            let q = match self.next() {
                b'r' => FnQ::Restrict,
                b'V' => FnQ::Volatile,
                b'K' => FnQ::Const,
                b'D' => match self.next() {
                    b'x' => FnQ::TxSafe,
                    b'o' => FnQ::Noexcept,
                    // DO <expr> E and Dw <types> E need expressions.
                    _ => return None,
                },
                _ => return None,
            };
            v.push(q);
        }
        Some(v)
    }

    fn nested_name(&mut self) -> Option<N> {
        if !self.check(b'N') {
            return None;
        }
        let quals = self.cv_quals()?;
        let rq = match self.peek() {
            b'R' => {
                self.pos += 1;
                Some(FnQ::Ref)
            }
            b'O' => {
                self.pos += 1;
                Some(FnQ::RRef)
            }
            _ => None,
        };
        let mut ret = self.prefix(true)?;
        for q in quals.iter().rev() {
            ret = self.mk(Kind::FnQual(*q, ret))?;
        }
        if let Some(q) = rq {
            ret = self.mk(Kind::FnQual(q, ret))?;
        }
        if !self.check(b'E') {
            return None;
        }
        Some(ret)
    }

    /// `substable` is false for the scope of an unresolved name (`sr`),
    /// whose parts are no substitution candidates.
    fn prefix(&mut self, substable: bool) -> Option<N> {
        let mut ret: Option<N> = None;
        // Whether the last thing read was a substitution or an `M`: a
        // name follows either, so the prefix cannot end there.
        let mut open = false;
        loop {
            let peek = self.peek();
            if peek == 0 {
                return None;
            }
            if peek == b'E' && open {
                return None;
            }
            open = peek == b'S' || peek == b'M';
            let mut is_template = false;
            let dc = if peek == b'D' {
                let p2 = self.peek_at(1);
                if p2 == b'T' || p2 == b't' {
                    // A decltype only starts a prefix.
                    if ret.is_some() {
                        return None;
                    }
                    self.ty()?
                } else {
                    self.unqualified_name()?
                }
            } else if peek.is_ascii_digit()
                || peek.is_ascii_lowercase()
                || peek == b'C'
                || peek == b'U'
                || peek == b'L'
            {
                self.unqualified_name()?
            } else if peek == b'S' {
                // A substitution or a template parameter only starts a
                // prefix.
                if ret.is_some() {
                    return None;
                }
                self.substitution()?
            } else if peek == b'I' {
                ret.as_ref()?;
                is_template = true;
                self.template_args()?
            } else if peek == b'T' {
                if ret.is_some() {
                    return None;
                }
                self.template_param()?
            } else if peek == b'E' {
                return ret;
            } else if peek == b'M' {
                self.pos += 1;
                continue;
            } else {
                return None;
            };
            let combined = match ret.take() {
                None => dc,
                Some(r) => {
                    if is_template {
                        self.mk(Kind::Template(r, dc))?
                    } else {
                        self.mk(Kind::QualName(r, dc))?
                    }
                }
            };
            if substable && peek != b'S' && self.peek() != b'E' {
                self.add_sub(&combined)?;
            }
            ret = Some(combined);
        }
    }

    fn unqualified_name(&mut self) -> Option<N> {
        self.unqualified_name_in(None)
    }

    /// An unqualified name, qualified by `scope` when one is given (the
    /// scope of an unresolved name).
    fn unqualified_name_in(&mut self, scope: Option<N>) -> Option<N> {
        self.enter()?;
        let peek = self.peek();
        let mut ret = if peek.is_ascii_digit() {
            self.source_name()?
        } else if peek.is_ascii_lowercase() {
            let was_expression = self.is_expression;
            if peek == b'o' && self.peek_at(1) == b'n' {
                self.pos += 2;
                // `on` names an operator function: `cv` is a conversion.
                self.is_expression = false;
            }
            let op = self.operator_name();
            self.is_expression = was_expression;
            let op = op?;
            if matches!(&op.kind, Kind::Operator(info) if info.code == "li") {
                // A literal operator: `operator"" <suffix>`.
                let operand = self.source_name()?;
                self.mk(Kind::Unary {
                    op,
                    operand,
                    suffix: false,
                })?
            } else {
                op
            }
        } else if peek == b'D' && self.peek_at(1) == b'C' {
            return None; // structured binding
        } else if peek == b'C' || peek == b'D' {
            self.ctor_dtor_name()?
        } else if peek == b'L' {
            self.pos += 1;
            let r = self.source_name()?;
            self.discriminator()?;
            r
        } else if peek == b'U' {
            match self.peek_at(1) {
                b'l' => self.lambda()?,
                b't' => self.unnamed_type()?,
                _ => return None,
            }
        } else {
            return None;
        };
        if self.peek() == b'B' {
            ret = self.abi_tags(ret)?;
        }
        if let Some(scope) = scope {
            ret = self.mk(Kind::QualName(scope, ret))?;
        }
        self.leave();
        Some(ret)
    }

    fn abi_tags(&mut self, mut dc: N) -> Option<N> {
        let hold = self.last_name.clone();
        while self.peek() == b'B' {
            self.pos += 1;
            let tag = self.source_name()?;
            dc = self.mk(Kind::Tagged(dc, tag))?;
        }
        self.last_name = hold;
        Some(dc)
    }

    fn source_name(&mut self) -> Option<N> {
        let len = self.number()?;
        if len <= 0 {
            return None;
        }
        let len = usize::try_from(len).ok()?;
        if self.s.len() - self.pos < len {
            return None;
        }
        let raw = &self.s[self.pos..self.pos + len];
        self.pos += len;
        // The bytes are read and copied: a long name is not one unit.
        if !self.spend_name_units((len / NAME_BYTES_A_UNIT) as u64) {
            return None;
        }
        let text = std::str::from_utf8(raw).ok()?;
        let anon = len >= 10
            && text.starts_with("_GLOBAL_")
            && matches!(raw[8], b'.' | b'_' | b'$')
            && raw[9] == b'N';
        let n = if anon {
            self.mk(Kind::Name("(anonymous namespace)".into()))?
        } else {
            self.mk(Kind::Name(text.to_string()))?
        };
        self.last_name = Some(n.clone());
        Some(n)
    }

    fn operator_name(&mut self) -> Option<N> {
        let c1 = self.next();
        let c2 = self.next();
        if c1 == b'v' && c2.is_ascii_digit() {
            return None; // vendor extended operator
        }
        if c1 == b'c' && c2 == b'v' {
            // A conversion operator where a name is read, a cast inside
            // an expression.
            let was = self.is_conversion;
            let conversion = !self.is_expression;
            self.is_conversion = conversion;
            let t = self.ty();
            self.is_conversion = was;
            let t = t?;
            return self.mk(if conversion {
                Kind::Conversion(t)
            } else {
                Kind::Cast(t)
            });
        }
        let code = [c1, c2];
        let op = OPERATORS.iter().find(|o| o.code.as_bytes() == code)?;
        self.mk(Kind::Operator(op))
    }

    fn ctor_dtor_name(&mut self) -> Option<N> {
        match self.peek() {
            b'C' => {
                let inheriting = self.peek_at(1) == b'I';
                if inheriting {
                    self.pos += 1;
                }
                let kind = match self.peek_at(1) {
                    c @ b'1'..=b'5' => c - b'0',
                    _ => return None,
                };
                self.pos += 2;
                if inheriting {
                    self.ty()?;
                }
                let name = self.last_name.clone()?;
                self.mk(Kind::Ctor(kind, name))
            }
            b'D' => {
                let kind = match self.peek_at(1) {
                    c @ (b'0' | b'1' | b'2' | b'4' | b'5') => c - b'0',
                    _ => return None,
                };
                self.pos += 2;
                let name = self.last_name.clone()?;
                self.mk(Kind::Dtor(kind, name))
            }
            _ => None,
        }
    }

    fn lambda(&mut self) -> Option<N> {
        self.pos += 2; // Ul
        if self.peek() == b'T' && matches!(self.peek_at(1), b'y' | b'n' | b't' | b'p' | b'k') {
            return None; // explicit template parameter list (not decoded)
        }
        let params = self.parmlist()?;
        if !self.check(b'E') {
            return None;
        }
        let num = self.compact_number()?;
        let al = self.mk(Kind::ArgList(params))?;
        // Unlike an unnamed type, a lambda is not a substitution candidate on its
        // own in current libiberty (only the enclosing prefix/type is).
        self.mk(Kind::Lambda(al, num))
    }

    fn unnamed_type(&mut self) -> Option<N> {
        self.pos += 2; // Ut
        let num = self.compact_number()?;
        let r = self.mk(Kind::Unnamed(num))?;
        self.add_sub(&r)?;
        Some(r)
    }

    fn local_name(&mut self) -> Option<N> {
        if !self.check(b'Z') {
            return None;
        }
        let function = self.encoding(false)?;
        if !self.check(b'E') {
            return None;
        }
        let name = if self.peek() == b's' {
            self.pos += 1;
            self.discriminator()?;
            self.mk(Kind::Name("string literal".into()))?
        } else {
            let mut num = None;
            if self.peek() == b'd' {
                self.pos += 1;
                num = Some(self.compact_number()?);
            }
            let n = self.name()?;
            if !matches!(n.kind, Kind::Lambda(..) | Kind::Unnamed(_)) {
                self.discriminator()?;
            }
            match num {
                Some(k) => self.mk(Kind::DefaultArg(k, n))?,
                None => n,
            }
        };
        let function = if let Kind::TypedName(nm, ft) = &function.kind {
            let (nm, ft) = (nm.clone(), ft.clone());
            let ft = self.drop_return(&ft)?;
            self.mk(Kind::TypedName(nm, ft))?
        } else {
            function
        };
        self.mk(Kind::LocalName(function, name))
    }

    fn substitution(&mut self) -> Option<N> {
        if !self.check(b'S') {
            return None;
        }
        let c = self.next();
        if c == b'_' || c.is_ascii_digit() || c.is_ascii_uppercase() {
            let mut id: u32 = 0;
            if c != b'_' {
                let mut c = c;
                loop {
                    let v = if c.is_ascii_digit() {
                        u32::from(c - b'0')
                    } else if c.is_ascii_uppercase() {
                        u32::from(c - b'A') + 10
                    } else {
                        return None;
                    };
                    id = id.checked_mul(36)?.checked_add(v)?;
                    c = self.next();
                    if c == b'_' {
                        break;
                    }
                }
                id = id.checked_add(1)?;
            }
            return self.subs.get(usize::try_from(id).ok()?).cloned();
        }
        // c++filt demangles with DMGL_VERBOSE, so the full expansion is always
        // printed ("std::basic_string<char, ...>", not "std::string"). The short
        // spelling is kept in the table for reference only.
        let &(_, _simple, full, last) = STD_SUBS.iter().find(|s| s.0 == c)?;
        if let Some(ln) = last {
            self.last_name = Some(self.mk(Kind::Name(ln.to_string()))?);
        }
        let text = full;
        let dc = self.mk(Kind::StdSub(text.to_string()))?;
        if self.peek() == b'B' {
            let dc = self.abi_tags(dc)?;
            self.add_sub(&dc)?;
            return Some(dc);
        }
        Some(dc)
    }

    fn template_param(&mut self) -> Option<N> {
        if !self.check(b'T') {
            return None;
        }
        let n = self.compact_number()?;
        self.mk(Kind::TemplateParam(n as usize))
    }

    fn template_args(&mut self) -> Option<N> {
        let c = self.peek();
        if c != b'I' && c != b'J' {
            return None;
        }
        self.pos += 1;
        self.template_args_1()
    }

    /// The arguments after the `I` or `J`.
    fn template_args_1(&mut self) -> Option<N> {
        self.enter()?;
        let hold = self.last_name.clone();
        let mut v = Vec::new();
        let mut constraint = None;
        if !self.check(b'E') {
            while !matches!(self.peek(), b'E' | b'Q') || v.is_empty() {
                if self.peek() == 0 {
                    return None;
                }
                v.push(self.template_arg()?);
            }
            if self.check(b'Q') {
                constraint = Some(self.expression()?);
            }
            if !self.check(b'E') {
                return None;
            }
        }
        self.last_name = hold;
        self.leave();
        let args = self.mk(Kind::ArgList(v))?;
        match constraint {
            Some(e) => self.mk(Kind::Constraints(args, e)),
            None => Some(args),
        }
    }

    fn template_arg(&mut self) -> Option<N> {
        match self.peek() {
            b'X' => {
                self.pos += 1;
                let e = self.expression()?;
                self.check(b'E').then_some(e)
            }
            b'L' => self.expr_primary(),
            b'I' | b'J' => self.template_args(),
            _ => self.ty(),
        }
    }

    fn expr_primary(&mut self) -> Option<N> {
        if !self.check(b'L') {
            return None;
        }
        let ret = if self.peek() == b'_' || self.peek() == b'Z' {
            self.check(b'_');
            if !self.check(b'Z') {
                return None;
            }
            self.encoding(false)?
        } else {
            let ty = self.ty()?;
            if let Kind::Builtin(b) = &ty.kind
                && std::ptr::eq(*b, &B_NULLPTR)
                && self.peek() == b'E'
            {
                self.pos += 1;
                return Some(ty);
            }
            let neg = self.check(b'n');
            let start = self.pos;
            while self.peek() != b'E' {
                if self.peek() == 0 {
                    return None;
                }
                self.pos += 1;
            }
            let value = std::str::from_utf8(&self.s[start..self.pos])
                .ok()?
                .to_string();
            if value.is_empty() {
                return None;
            }
            self.mk(Kind::Literal { ty, neg, value })?
        };
        if !self.check(b'E') {
            return None;
        }
        Some(ret)
    }

    fn expression(&mut self) -> Option<N> {
        let was = self.is_expression;
        self.is_expression = true;
        let r = self.expression_1();
        self.is_expression = was;
        r
    }

    fn expression_1(&mut self) -> Option<N> {
        self.enter()?;
        let r = self.expression_inner()?;
        self.leave();
        Some(r)
    }

    /// Expressions up to a terminator, which is consumed.
    fn exprlist(&mut self, terminator: u8) -> Option<N> {
        let mut v = Vec::new();
        while !self.check(terminator) {
            if self.peek() == 0 {
                return None;
            }
            v.push(self.expression()?);
        }
        self.mk(Kind::ArgList(v))
    }

    /// An unqualified name and the template arguments after it.
    fn unqualified_with_args(&mut self, scope: Option<N>) -> Option<N> {
        let name = self.unqualified_name_in(scope)?;
        if self.peek() == b'I' {
            let a = self.template_args()?;
            return self.mk(Kind::Template(name, a));
        }
        Some(name)
    }

    /// `sr`: a name in a scope the template does not resolve.
    fn unresolved_name(&mut self) -> Option<N> {
        self.pos += 2;
        let peek = self.peek();
        let scope = if self.unresolved_state != 0
            && (peek.is_ascii_digit()
                || peek.is_ascii_lowercase()
                || matches!(peek, b'C' | b'U' | b'L'))
        {
            // `sr <level>+ E <name>` is ambiguous with the older
            // `sr <type> <name>`. The current form is read first and the
            // whole symbol again by the older one if that fails.
            self.unresolved_state = -1;
            let depth = self.depth;
            let scope = self.prefix(false);
            self.depth = depth;
            self.check(b'E');
            scope
        } else {
            Some(self.ty()?)
        };
        self.unqualified_with_args(scope)
    }

    fn expression_inner(&mut self) -> Option<N> {
        let peek = self.peek();
        let next = self.peek_at(1);
        if peek == b'L' {
            return self.expr_primary();
        }
        if peek == b'T' {
            return self.template_param();
        }
        if peek == b's' && next == b'r' {
            return self.unresolved_name();
        }
        if peek == b's' && next == b'p' {
            self.pos += 2;
            let e = self.expression_1()?;
            return self.mk(Kind::PackExpansion(e));
        }
        if peek == b'f' && next == b'p' {
            // A function parameter in a late-specified return type.
            self.pos += 2;
            let index = if self.check(b'T') {
                0
            } else {
                self.compact_number()?.checked_add(1)?
            };
            return self.mk(Kind::FunctionParam(index));
        }
        if peek.is_ascii_digit() || (peek == b'o' && next == b'n') {
            // The name of a dependent call, `f(t)` or `operator+(t)`.
            if peek == b'o' {
                self.pos += 2;
            }
            return self.unqualified_with_args(None);
        }
        if (peek == b'i' || peek == b't') && next == b'l' {
            // A braced initializer list, typed (`tl`) or not.
            self.pos += 2;
            let ty = if peek == b't' { Some(self.ty()?) } else { None };
            if self.peek() == 0 || self.peek_at(1) == 0 {
                return None;
            }
            let list = self.exprlist(b'E')?;
            return self.mk(Kind::InitList(ty, list));
        }
        if peek == b'u' {
            return None; // vendor extended expression
        }
        let op = self.operator_name()?;
        let (code, args) = match &op.kind {
            Kind::Operator(info) => (info.code, info.args),
            Kind::Cast(_) => ("", 1),
            _ => return None,
        };
        if code == "st" {
            let operand = self.ty()?;
            return self.mk(Kind::Unary {
                op,
                operand,
                suffix: false,
            });
        }
        if code == "nw" || code == "na" {
            let placement = self.exprlist(b'_')?;
            let ty = self.ty()?;
            let init = if self.check(b'E') {
                None
            } else if self.peek() == b'p' && self.peek_at(1) == b'i' {
                self.pos += 2;
                Some(self.exprlist(b'E')?)
            } else if self.peek() == b'i' && self.peek_at(1) == b'l' {
                Some(self.expression_1()?)
            } else {
                return None;
            };
            return self.mk(Kind::New(placement, ty, init));
        }
        // Fold expressions and designated initializers are not decoded.
        if code.starts_with('f') || matches!(code, "di" | "dx" | "dX" | "li") {
            return None;
        }
        match args {
            0 => self.mk(Kind::Nullary(op)),
            1 => {
                // `pp_` and `mm_` are the prefix forms.
                let suffix = matches!(code, "pp" | "mm") && !self.check(b'_');
                let operand = if code.is_empty() && self.check(b'_') {
                    self.exprlist(b'E')?
                } else if code == "sP" {
                    self.template_args_1()?
                } else {
                    self.expression_1()?
                };
                self.mk(Kind::Unary {
                    op,
                    operand,
                    suffix,
                })
            }
            2 => {
                let left = if matches!(code, "sc" | "dc" | "cc" | "rc") {
                    self.ty()?
                } else {
                    self.expression_1()?
                };
                let right = if code == "cl" {
                    self.exprlist(b'E')?
                } else if code == "dt" || code == "pt" {
                    let (peek, next) = (self.peek(), self.peek_at(1));
                    if (peek == b'g' && next == b's') || (peek == b's' && next == b'r') {
                        self.expression_1()?
                    } else {
                        self.unqualified_with_args(None)?
                    }
                } else {
                    self.expression_1()?
                };
                self.mk(Kind::Binary(op, left, right))
            }
            3 if code == "qu" => {
                let first = self.expression_1()?;
                let second = self.expression_1()?;
                let third = self.expression_1()?;
                self.mk(Kind::Trinary(op, first, second, third))
            }
            _ => None,
        }
    }

    fn ty(&mut self) -> Option<N> {
        self.enter()?;
        let r = self.ty_inner()?;
        self.leave();
        Some(r)
    }

    fn ty_inner(&mut self) -> Option<N> {
        if self.next_is_type_qual() {
            let quals = self.cv_quals()?;
            let ret = if self.peek() == b'F' {
                let f = self.function_type()?;
                // Move a ref-qualifier outside the cv-qualifiers.
                let (refq, base) = match &f.kind {
                    Kind::FnQual(q @ (FnQ::Ref | FnQ::RRef), inner) => (Some(*q), inner.clone()),
                    _ => (None, f.clone()),
                };
                let mut r = base;
                for q in quals.iter().rev() {
                    r = self.mk(Kind::FnQual(*q, r))?;
                }
                if let Some(q) = refq {
                    r = self.mk(Kind::FnQual(q, r))?;
                }
                r
            } else {
                let t = self.ty()?;
                // As above, a ref-qualifier stays outside the cv-qualifiers.
                let (refq, mut r) = match &t.kind {
                    Kind::FnQual(q @ (FnQ::Ref | FnQ::RRef), inner) => (Some(*q), inner.clone()),
                    _ => (None, t.clone()),
                };
                for q in quals.iter().rev() {
                    let cv = match q {
                        FnQ::Restrict => Cv::Restrict,
                        FnQ::Volatile => Cv::Volatile,
                        FnQ::Const => Cv::Const,
                        _ => return None,
                    };
                    r = self.mk(Kind::Cv(cv, r))?;
                }
                if let Some(q) = refq {
                    r = self.mk(Kind::FnQual(q, r))?;
                }
                r
            };
            self.add_sub(&ret)?;
            return Some(ret);
        }

        let peek = self.peek();
        let mut can_subst = true;
        let ret = match peek {
            b'a'..=b'z' if BUILTIN_LETTERS[usize::from(peek - b'a')].is_some() => {
                self.pos += 1;
                can_subst = false;
                let b = BUILTIN_LETTERS[usize::from(peek - b'a')].as_ref()?;
                self.mk(Kind::Builtin(b))?
            }
            b'u' => {
                self.pos += 1;
                let n = self.source_name()?;
                self.mk(Kind::Vendor(n))?
            }
            b'F' => self.function_type()?,
            b'A' => self.array_type()?,
            b'M' => self.ptrmem_type()?,
            b'T' => {
                let p = self.template_param()?;
                if self.peek() == b'I' {
                    if self.is_conversion {
                        // The type of a conversion operator: the arguments
                        // belong to a template template parameter only when
                        // another argument list follows them. Otherwise they
                        // are the operator's own and are read by the prefix.
                        //
                        // They are read ahead once a position. Arguments
                        // given up here are read again by the caller, as an
                        // argument pack when this type is itself a template
                        // argument, and that reading meets every read-ahead
                        // inside them again: without the note each level of
                        // `T_I..E` doubled the work (2^16 readings of a
                        // name of 100 bytes). The second reading starts
                        // from the state the first did (the position, the
                        // substitutions, the depth, which is set below to
                        // the pack's), so its outcome is the first one's.
                        let (pos, subs, last_name) =
                            (self.pos, self.subs.len(), self.last_name.clone());
                        let depth = self.depth;
                        let args = if self.read_ahead_failed(pos) {
                            None
                        } else {
                            // `ty` entered a level the caller's reading of
                            // these arguments will have left.
                            self.depth = depth.saturating_sub(1);
                            let args = self.template_args();
                            self.depth = depth;
                            args
                        };
                        match args {
                            Some(a) if self.peek() == b'I' => {
                                self.depth = depth;
                                self.add_sub(&p)?;
                                self.mk(Kind::Template(p, a))?
                            }
                            _ => {
                                // Stopped by the caller's work: the name
                                // is not read on.
                                if WORK_STOPPED.with(Cell::get) {
                                    return None;
                                }
                                self.note_read_ahead_failed(pos);
                                self.pos = pos;
                                self.subs.truncate(subs);
                                self.last_name = last_name;
                                self.depth = depth;
                                p
                            }
                        }
                    } else {
                        self.add_sub(&p)?;
                        let a = self.template_args()?;
                        self.mk(Kind::Template(p, a))?
                    }
                } else {
                    p
                }
            }
            b'O' | b'P' | b'R' | b'C' | b'G' => {
                self.pos += 1;
                let t = self.ty()?;
                self.mk(match peek {
                    b'O' => Kind::RRef(t),
                    b'P' => Kind::Pointer(t),
                    b'R' => Kind::Ref(t),
                    b'C' => Kind::Complex(t),
                    _ => Kind::Imaginary(t),
                })?
            }
            b'U' => {
                // A vendor qualifier, with template arguments or without.
                self.pos += 1;
                let mut name = self.source_name()?;
                if self.peek() == b'I' {
                    let a = self.template_args()?;
                    name = self.mk(Kind::Template(name, a))?;
                }
                let t = self.ty()?;
                self.mk(Kind::VendorQual(t, name))?
            }
            b'D' => {
                can_subst = false;
                self.pos += 1;
                let b: &'static Builtin = match self.next() {
                    b'p' => {
                        let t = self.ty()?;
                        let r = self.mk(Kind::PackExpansion(t))?;
                        self.add_sub(&r)?;
                        return Some(r);
                    }
                    b'T' | b't' => {
                        let e = self.expression()?;
                        if !self.check(b'E') {
                            return None;
                        }
                        let r = self.mk(Kind::Decltype(e))?;
                        self.add_sub(&r)?;
                        return Some(r);
                    }
                    b'v' => {
                        let dim = if self.check(b'_') {
                            self.expression()?
                        } else {
                            let n = self.number()?;
                            self.mk(Kind::Name(n.to_string()))?
                        };
                        if !self.check(b'_') {
                            return None;
                        }
                        let elem = self.ty()?;
                        let r = self.mk(Kind::Vector(dim, elem))?;
                        self.add_sub(&r)?;
                        return Some(r);
                    }
                    b'a' => &B_AUTO,
                    b'c' => &B_DECLTYPE_AUTO,
                    b'f' => &B_DECIMAL32,
                    b'd' => &B_DECIMAL64,
                    b'e' => &B_DECIMAL128,
                    b'h' => &B_HALF,
                    b'u' => &B_CHAR8,
                    b's' => &B_CHAR16,
                    b'i' => &B_CHAR32,
                    b'n' => &B_NULLPTR,
                    b'F' => {
                        // DF<number>_ _FloatN, DF<number>x _FloatNx, DF16b bfloat16.
                        let arg = self.number()?;
                        if self.check(b'b') {
                            if arg != 16 {
                                return None;
                            }
                            &B_BFLOAT16
                        } else {
                            let x = self.peek() == b'x';
                            if !x && self.peek() != b'_' {
                                return None;
                            }
                            self.pos += 1;
                            let name = format!("_Float{arg}{}", if x { "x" } else { "" });
                            return self.mk(Kind::Name(name));
                        }
                    }
                    _ => return None,
                };
                self.mk(Kind::Builtin(b))?
            }
            b'S' => {
                let pn = self.peek_at(1);
                if pn.is_ascii_digit() || pn == b'_' || pn.is_ascii_uppercase() {
                    let r = self.substitution()?;
                    if self.peek() == b'I' {
                        let a = self.template_args()?;
                        self.mk(Kind::Template(r, a))?
                    } else {
                        can_subst = false;
                        r
                    }
                } else {
                    let r = self.name()?;
                    if matches!(r.kind, Kind::StdSub(_)) {
                        can_subst = false;
                    }
                    r
                }
            }
            _ => self.name()?,
        };
        if can_subst {
            self.add_sub(&ret)?;
        }
        Some(ret)
    }

    fn function_type(&mut self) -> Option<N> {
        if !self.check(b'F') {
            return None;
        }
        self.check(b'Y');
        let mut f = self.bare_function_type(true)?;
        match self.peek() {
            b'R' => {
                self.pos += 1;
                f = self.mk(Kind::FnQual(FnQ::Ref, f))?;
            }
            b'O' => {
                self.pos += 1;
                f = self.mk(Kind::FnQual(FnQ::RRef, f))?;
            }
            _ => {}
        }
        if !self.check(b'E') {
            return None;
        }
        Some(f)
    }

    fn bare_function_type(&mut self, has_return: bool) -> Option<N> {
        let has_return = self.check(b'J') || has_return;
        let ret = if has_return { Some(self.ty()?) } else { None };
        let params = self.parmlist()?;
        self.mk(Kind::Function { ret, params })
    }

    fn parmlist(&mut self) -> Option<Vec<N>> {
        let mut v = Vec::new();
        loop {
            let p = self.peek();
            if p == 0 || p == b'E' || p == b'.' || p == b'Q' {
                break;
            }
            if (p == b'R' || p == b'O') && self.peek_at(1) == b'E' {
                break;
            }
            v.push(self.ty()?);
        }
        if v.is_empty() {
            return None;
        }
        if v.len() == 1
            && let Kind::Builtin(b) = &v[0].kind
            && b.print == LitPrint::Void
        {
            v.clear();
        }
        Some(v)
    }

    fn array_type(&mut self) -> Option<N> {
        if !self.check(b'A') {
            return None;
        }
        let dim = if self.peek() == b'_' {
            None
        } else if self.peek().is_ascii_digit() {
            let start = self.pos;
            while self.peek().is_ascii_digit() {
                self.pos += 1;
            }
            let digits = std::str::from_utf8(&self.s[start..self.pos])
                .ok()?
                .to_string();
            Some(self.mk(Kind::Name(digits))?)
        } else {
            Some(self.expression()?)
        };
        if !self.check(b'_') {
            return None;
        }
        let elem = self.ty()?;
        self.mk(Kind::Array { dim, elem })
    }

    fn ptrmem_type(&mut self) -> Option<N> {
        if !self.check(b'M') {
            return None;
        }
        let cl = self.ty()?;
        let mem = self.ty()?;
        self.mk(Kind::PtrMem(cl, mem))
    }

    fn clone_suffix(&mut self, enc: N) -> Option<N> {
        let start = self.pos;
        let is_part = |c: u8| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_';
        if self.peek() == b'.' && is_part(self.peek_at(1)) {
            self.pos += 2;
            while is_part(self.peek()) {
                self.pos += 1;
            }
        }
        while self.peek() == b'.' && self.peek_at(1).is_ascii_digit() {
            self.pos += 2;
            while self.peek().is_ascii_digit() {
                self.pos += 1;
            }
        }
        let sfx = std::str::from_utf8(&self.s[start..self.pos])
            .ok()?
            .to_string();
        self.mk(Kind::Clone(enc, sfx))
    }
}

fn has_return_type(n: &N) -> bool {
    match &n.kind {
        Kind::LocalName(_, r) => has_return_type(r),
        Kind::Template(l, _) => !is_ctor_dtor_or_conversion(l),
        Kind::FnQual(_, l) => has_return_type(l),
        _ => false,
    }
}

fn is_ctor_dtor_or_conversion(n: &N) -> bool {
    match &n.kind {
        Kind::QualName(_, r) | Kind::LocalName(_, r) => is_ctor_dtor_or_conversion(r),
        Kind::Ctor(..) | Kind::Dtor(..) | Kind::Conversion(_) => true,
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Itanium: printer (mirrors libiberty's d_print_* functions)
// ---------------------------------------------------------------------------

type Tpl = Option<Rc<TplLink>>;

struct TplLink {
    decl: N,
    next: Tpl,
}

#[derive(Clone)]
struct Mod {
    node: N,
    printed: bool,
    templates: Tpl,
    next: Option<usize>,
}

struct Printer {
    out: String,
    mods: Vec<Mod>,
    modifiers: Option<usize>,
    templates: Tpl,
    current_template: Option<N>,
    pack_index: usize,
    is_lambda_arg: u32,
    last: u8,
    err: bool,
    steps: usize,
    recursion: usize,
    /// The nodes being printed, outermost first.
    stack: Vec<*const Node>,
    /// Function templates whose requires-clause is printed after the
    /// function type and no longer inside their argument list.
    hoisted: std::collections::HashSet<*const Node>,
    /// The template scope a referenced template parameter was first printed
    /// in, by the parameter's node (libiberty's saved scopes): a
    /// substitution that reaches the reference again from another scope
    /// still means the first one.
    saved_scopes: std::collections::HashMap<*const Node, Tpl>,
}

impl Printer {
    fn new(template: Option<&N>) -> Self {
        Printer {
            // Most printed names fit without the text being moved as it
            // grows.
            out: String::with_capacity(128),
            mods: Vec::with_capacity(8),
            modifiers: None,
            templates: template.map(|t| {
                Rc::new(TplLink {
                    decl: t.clone(),
                    next: None,
                })
            }),
            current_template: None,
            pack_index: 0,
            is_lambda_arg: 0,
            last: 0,
            err: false,
            steps: 0,
            recursion: 0,
            stack: Vec::with_capacity(32),
            hoisted: std::collections::HashSet::new(),
            saved_scopes: std::collections::HashMap::new(),
        }
    }

    fn finish(mut self) -> Option<String> {
        if self.err || self.out.len() > MAX_OUTPUT_BYTES {
            None
        } else {
            // A caller may keep the text: it holds no more than the text.
            self.out.shrink_to_fit();
            Some(self.out)
        }
    }

    fn append(&mut self, s: &str) {
        if self.err {
            return;
        }
        self.out.push_str(s);
        if let Some(&c) = s.as_bytes().last() {
            self.last = c;
        }
        if self.out.len() > MAX_OUTPUT_BYTES {
            bound_hit();
            self.err = true;
        }
    }

    /// Charge one node visit to this string's and this call's work limits.
    /// False (with the error set) when either is spent.
    fn charge(&mut self) -> bool {
        self.steps += 1;
        let call = SYMBOL_STEPS.with(|steps| {
            steps.set(steps.get() + 1);
            steps.get()
        });
        if self.steps > MAX_PRINT_STEPS || call > STEP_LIMIT.with(Cell::get) {
            // The bounds every name has, or else the caller's work.
            if self.steps > MAX_PRINT_STEPS || call > MAX_SYMBOL_STEPS {
                bound_hit();
            } else {
                work_stopped();
            }
            self.err = true;
            return false;
        }
        #[cfg(test)]
        UNITS_DONE.with(|done| done.set(done.get() + 1));
        true
    }

    /// The last character appended. Like libiberty's `last_char`, it is not
    /// rolled back when an argument list drops a trailing ", " for an empty
    /// pack, so "A<B, JE>" prints "A<B>" and a following '>' gets no space.
    fn last_char(&self) -> u8 {
        self.last
    }

    fn push_mod(&mut self, node: &N) -> usize {
        let idx = self.mods.len();
        self.mods.push(Mod {
            node: node.clone(),
            printed: false,
            templates: self.templates.clone(),
            next: self.modifiers,
        });
        self.modifiers = Some(idx);
        idx
    }

    fn comp(&mut self, dc: &N) {
        if self.err {
            return;
        }
        if !self.charge() {
            return;
        }
        if self.recursion >= MAX_PRINT_RECURSION {
            bound_hit();
            self.err = true;
            return;
        }
        if dc.printing.get() > 1 {
            self.err = true;
            return;
        }
        dc.printing.set(dc.printing.get() + 1);
        self.recursion += 1;
        self.stack.push(Rc::as_ptr(dc));
        self.comp_inner(dc);
        self.stack.pop();
        self.recursion -= 1;
        dc.printing.set(dc.printing.get() - 1);
    }

    fn comp_inner(&mut self, dc: &N) {
        match &dc.kind {
            Kind::Name(s) | Kind::StdSub(s) => self.append(s),
            Kind::Tagged(a, b) => {
                self.comp(a);
                self.append("[abi:");
                self.comp(b);
                self.append("]");
            }
            Kind::QualName(a, b) => {
                self.comp(a);
                self.append("::");
                self.comp(b);
            }
            Kind::LocalName(a, b) => {
                self.comp(a);
                self.append("::");
                self.local_right(b);
            }
            Kind::DefaultArg(..) => self.err = true,
            Kind::TypedName(name, ft) => self.typed_name(name, ft),
            Kind::Template(name, args) => {
                let hold_current = self.current_template.replace(dc.clone());
                let hold_mods = self.modifiers.take();
                self.comp(name);
                if self.last_char() == b'<' {
                    self.append(" ");
                }
                self.append("<");
                match &args.kind {
                    Kind::Constraints(list, _) if self.hoisted.contains(&Rc::as_ptr(dc)) => {
                        self.comp(list)
                    }
                    _ => self.comp(args),
                }
                if self.last_char() == b'>' {
                    self.append(" ");
                }
                self.append(">");
                self.modifiers = hold_mods;
                self.current_template = hold_current;
            }
            Kind::TemplateParam(i) => {
                if self.is_lambda_arg > 0 {
                    self.append("auto:");
                    self.append(&(i + 1).to_string());
                    return;
                }
                let Some(a) = self.lookup_indexed(*i) else {
                    self.err = true;
                    return;
                };
                let hold = self.templates.clone();
                self.templates = hold.as_ref().and_then(|t| t.next.clone());
                self.comp(&a);
                self.templates = hold;
            }
            Kind::FnQual(_, inner)
            | Kind::Pointer(inner)
            | Kind::Complex(inner)
            | Kind::Imaginary(inner) => self.modifier(dc, inner),
            Kind::Cv(cv, inner) => {
                // The same qualifier may be pending already, pushed by an
                // array or met again through a template argument: it is
                // printed once.
                let mut p = self.modifiers;
                while let Some(k) = p {
                    if !self.mods[k].printed {
                        let Kind::Cv(pending, _) = &self.mods[k].node.kind else {
                            break;
                        };
                        if pending == cv {
                            self.comp(inner);
                            return;
                        }
                    }
                    p = self.mods[k].next;
                }
                self.modifier(dc, inner);
            }
            Kind::Ref(sub0) | Kind::RRef(sub0) => {
                // Reference collapsing: & + && = &.
                let mut sub = sub0.clone();
                let mut restore: Option<Tpl> = None;
                if self.is_lambda_arg == 0
                    && let Kind::TemplateParam(i) = &sub.kind
                {
                    let key = Rc::as_ptr(&sub);
                    match self.saved_scopes.get(&key).cloned() {
                        // First met: remember the templates in scope.
                        None => {
                            self.saved_scopes.insert(key, self.templates.clone());
                        }
                        // Met again as a substitution. Unless this is
                        // printed beneath itself, it means the scope it
                        // was first met in.
                        Some(scope) => {
                            let this = Rc::as_ptr(dc);
                            let top = self.stack.len().saturating_sub(1);
                            let beneath = self
                                .stack
                                .iter()
                                .enumerate()
                                .any(|(at, &node)| node == key || (node == this && at != top));
                            if !beneath {
                                restore = Some(std::mem::replace(&mut self.templates, scope));
                            }
                        }
                    }
                    match self.lookup_indexed(*i) {
                        Some(a) => sub = a,
                        None => {
                            if let Some(templates) = restore {
                                self.templates = templates;
                            }
                            self.err = true;
                            return;
                        }
                    }
                }
                let same = std::mem::discriminant(&sub.kind) == std::mem::discriminant(&dc.kind);
                if matches!(sub.kind, Kind::Ref(_)) || same {
                    if let Kind::Ref(x) | Kind::RRef(x) = &sub.kind {
                        let inner = x.clone();
                        self.modifier(&sub, &inner);
                    }
                } else if let Kind::RRef(x) = &sub.kind {
                    let x = x.clone();
                    self.modifier(dc, &x);
                } else {
                    self.modifier(dc, sub0);
                }
                if let Some(templates) = restore {
                    self.templates = templates;
                }
            }
            Kind::Builtin(b) => self.append(b.name),
            Kind::Vendor(n) => self.comp(n),
            Kind::Function { ret, .. } => {
                if let Some(r) = ret {
                    let idx = self.push_mod(dc);
                    self.comp(r);
                    self.modifiers = self.mods[idx].next;
                    let printed = self.mods[idx].printed;
                    self.mods.truncate(idx);
                    if printed {
                        return;
                    }
                    self.append(" ");
                }
                let m = self.modifiers;
                self.function_type(dc, m);
            }
            Kind::Array { elem, .. } => self.array(dc, elem),
            Kind::PtrMem(_, mem) => {
                let idx = self.push_mod(dc);
                self.comp(mem);
                if !self.mods[idx].printed {
                    self.print_mod(dc);
                }
                self.modifiers = self.mods[idx].next;
                self.mods.truncate(idx);
            }
            Kind::ArgList(v) => self.list(v),
            Kind::Literal { ty, neg, value } => self.literal(ty, *neg, value),
            Kind::Operator(op) => {
                self.append("operator");
                if op.name.as_bytes()[0].is_ascii_lowercase() {
                    self.append(" ");
                }
                self.append(op.name.strip_suffix(' ').unwrap_or(op.name));
            }
            Kind::Conversion(t) => {
                self.append("operator ");
                self.conversion(t);
            }
            Kind::Ctor(_, n) => self.comp(n),
            Kind::Dtor(_, n) => {
                self.append("~");
                self.comp(n);
            }
            Kind::Lambda(params, num) => {
                self.append("{lambda(");
                self.is_lambda_arg += 1;
                self.comp(params);
                self.is_lambda_arg -= 1;
                self.append(")#");
                self.append(&(u64::from(*num) + 1).to_string());
                self.append("}");
            }
            Kind::Unnamed(num) => {
                self.append("{unnamed type#");
                self.append(&(u64::from(*num) + 1).to_string());
                self.append("}");
            }
            Kind::PackExpansion(inner) => {
                let pack = self.find_pack(inner);
                if self.err {
                    return;
                }
                match pack {
                    None => {
                        let simple = matches!(inner.kind, Kind::Name(_) | Kind::QualName(..));
                        if !simple {
                            self.append("(");
                        }
                        self.comp(inner);
                        if !simple {
                            self.append(")");
                        }
                        self.append("...");
                    }
                    Some(len) => {
                        for i in 0..len {
                            self.pack_index = i;
                            self.comp(inner);
                            if i + 1 < len {
                                self.append(", ");
                            }
                        }
                    }
                }
            }
            Kind::Special(k, c) => {
                self.append(k.prefix());
                self.comp(c);
            }
            Kind::CtorVtable(base, derived) => {
                self.append("construction vtable for ");
                self.comp(base);
                self.append("-in-");
                self.comp(derived);
            }
            Kind::Clone(inner, sfx) => {
                self.comp(inner);
                self.append(" [clone ");
                self.append(sfx);
                self.append("]");
            }
            Kind::Nullary(op) => self.expr_op(op),
            Kind::Unary {
                op,
                operand,
                suffix,
            } => self.unary(op, operand, *suffix),
            Kind::Binary(op, left, right) => self.binary(op, left, right),
            Kind::Trinary(op, first, second, third) => {
                self.subexpr(first);
                self.expr_op(op);
                self.subexpr(second);
                self.append(" : ");
                self.subexpr(third);
            }
            Kind::Cast(t) => {
                self.append("operator ");
                self.comp(t);
            }
            Kind::FunctionParam(0) => self.append("this"),
            Kind::FunctionParam(k) => {
                self.append("{parm#");
                self.append(&k.to_string());
                self.append("}");
            }
            Kind::InitList(ty, list) => {
                if let Some(ty) = ty {
                    self.comp(ty);
                }
                self.append("{");
                self.comp(list);
                self.append("}");
            }
            Kind::Decltype(e) => {
                self.append("decltype (");
                self.comp(e);
                self.append(")");
            }
            Kind::Vector(_, elem) => {
                let idx = self.push_mod(dc);
                self.comp(elem);
                if !self.mods[idx].printed {
                    self.print_mod(dc);
                }
                self.modifiers = self.mods[idx].next;
                self.mods.truncate(idx);
            }
            Kind::VendorQual(t, _) => self.modifier(dc, t),
            Kind::New(placement, ty, init) => {
                self.append("new ");
                if matches!(&placement.kind, Kind::ArgList(v) if !v.is_empty()) {
                    self.subexpr(placement);
                    self.append(" ");
                }
                self.comp(ty);
                if let Some(init) = init {
                    self.subexpr(init);
                }
            }
            Kind::Constraints(inner, e) => {
                self.comp(inner);
                self.append(" requires ");
                self.comp(e);
            }
        }
    }

    /// An operand: parenthesized unless it is a plain name.
    fn subexpr(&mut self, dc: &N) {
        let simple = matches!(
            dc.kind,
            Kind::Name(_) | Kind::QualName(..) | Kind::InitList(..) | Kind::FunctionParam(_)
        );
        if !simple {
            self.append("(");
        }
        self.comp(dc);
        if !simple {
            self.append(")");
        }
    }

    /// The operator of an expression: its spelling without `operator`.
    fn expr_op(&mut self, op: &N) {
        match &op.kind {
            Kind::Operator(info) => self.append(info.name),
            _ => self.comp(op),
        }
    }

    fn unary(&mut self, op: &N, operand: &N, suffix: bool) {
        let code = match &op.kind {
            Kind::Operator(info) => info.code,
            _ => "",
        };
        let mut operand = operand.clone();
        // The address of a function is printed without its parameters.
        if code == "ad"
            && let Kind::TypedName(name, ft) = &operand.kind
            && matches!(name.kind, Kind::QualName(..))
            && matches!(ft.kind, Kind::Function { .. })
        {
            let name = name.clone();
            operand = name;
        }
        if suffix {
            self.subexpr(&operand);
            self.expr_op(op);
            return;
        }
        if code == "sZ" {
            // `sizeof...` prints the length of the pack.
            let length = self.find_pack(&operand).unwrap_or(0);
            self.append(&length.to_string());
            return;
        }
        if code == "sP" {
            let mut length = 0;
            if let Kind::ArgList(args) = &operand.kind {
                for arg in args {
                    length += match &arg.kind {
                        Kind::PackExpansion(inner) => self.find_pack(inner).unwrap_or(0),
                        _ => 1,
                    };
                }
            }
            self.append(&length.to_string());
            return;
        }
        if let Kind::Cast(t) = &op.kind {
            self.append("(");
            self.comp(t);
            self.append(")");
        } else {
            self.expr_op(op);
        }
        match code {
            // No parentheses after `::`, always for `sizeof (type)`.
            "gs" => self.comp(&operand),
            "st" => {
                self.append("(");
                self.comp(&operand);
                self.append(")");
            }
            _ => self.subexpr(&operand),
        }
    }

    fn binary(&mut self, op: &N, left: &N, right: &N) {
        let Kind::Operator(info) = &op.kind else {
            self.err = true;
            return;
        };
        let code = info.code;
        if matches!(code, "sc" | "dc" | "cc" | "rc") {
            self.append(info.name);
            self.append("<");
            self.comp(left);
            self.append(">(");
            self.comp(right);
            self.append(")");
            return;
        }
        // `>` is parenthesized: it would end a template argument list.
        let greater = info.name == ">";
        if greater {
            self.append("(");
        }
        match &left.kind {
            // A called function is printed without its parameter types.
            Kind::TypedName(name, ft) if code == "cl" => {
                if !matches!(ft.kind, Kind::Function { .. }) {
                    self.err = true;
                }
                self.subexpr(name);
            }
            _ => self.subexpr(left),
        }
        if code == "ix" {
            self.append("[");
            self.comp(right);
            self.append("]");
        } else {
            if code != "cl" {
                self.append(info.name);
            }
            self.subexpr(right);
        }
        if greater {
            self.append(")");
        }
    }

    fn local_right(&mut self, b: &N) {
        if let Kind::DefaultArg(n, sub) = &b.kind {
            self.append("{default arg#");
            self.append(&(u64::from(*n) + 1).to_string());
            self.append("}::");
            self.comp(sub);
        } else {
            self.comp(b);
        }
    }

    /// Template argument `i` of the template in scope, indexed by the current
    /// pack index when it is a pack. None is an error.
    fn lookup_indexed(&mut self, i: usize) -> Option<N> {
        let a = self.lookup(i)?;
        if let Kind::ArgList(v) = &a.kind {
            return v.get(self.pack_index).cloned();
        }
        Some(a)
    }

    fn lookup(&mut self, i: usize) -> Option<N> {
        let Some(t) = &self.templates else {
            self.err = true;
            return None;
        };
        if let Kind::Template(_, args) = &t.decl.kind {
            let args = match &args.kind {
                Kind::Constraints(list, _) => list,
                _ => args,
            };
            if let Kind::ArgList(v) = &args.kind {
                return v.get(i).cloned();
            }
        }
        None
    }

    /// Length of the first template-parameter pack referenced by `dc`.
    ///
    /// Substitutions share nodes, so the tree under `dc` is a DAG whose
    /// unfolded size can be exponential in the input. Every visit is charged
    /// like a printed node, and the walk nests no deeper than the printer.
    fn find_pack(&mut self, dc: &N) -> Option<usize> {
        if self.err {
            return None;
        }
        #[cfg(test)]
        FIND_PACK_VISITS.with(|visits| visits.set(visits.get() + 1));
        if !self.charge() {
            return None;
        }
        if self.recursion >= MAX_PRINT_RECURSION {
            bound_hit();
            self.err = true;
            return None;
        }
        self.recursion += 1;
        let found = self.find_pack_inner(dc);
        self.recursion -= 1;
        found
    }

    fn find_pack_inner(&mut self, dc: &N) -> Option<usize> {
        match &dc.kind {
            Kind::TemplateParam(i) => {
                let a = self.lookup(*i)?;
                match &a.kind {
                    Kind::ArgList(v) => Some(v.len()),
                    _ => None,
                }
            }
            Kind::PackExpansion(_)
            | Kind::Lambda(..)
            | Kind::Name(_)
            | Kind::StdSub(_)
            | Kind::Tagged(..)
            | Kind::Operator(_)
            | Kind::FunctionParam(_)
            | Kind::Builtin(_)
            | Kind::Unnamed(_)
            | Kind::DefaultArg(..) => None,
            Kind::Ctor(_, n) | Kind::Dtor(_, n) => self.find_pack(n),
            k => {
                let mut kids = Vec::new();
                k.for_each_child(&mut |c| kids.push(c.clone()));
                for c in &kids {
                    if let Some(r) = self.find_pack(c) {
                        return Some(r);
                    }
                    if self.err {
                        return None;
                    }
                }
                None
            }
        }
    }

    fn modifier(&mut self, dc: &N, inner: &N) {
        let idx = self.push_mod(dc);
        self.comp(inner);
        if !self.mods[idx].printed {
            self.print_mod(dc);
        }
        self.modifiers = self.mods[idx].next;
        self.mods.truncate(idx);
    }

    fn print_mod(&mut self, m: &N) {
        match &m.kind {
            Kind::Cv(Cv::Restrict, _) | Kind::FnQual(FnQ::Restrict, _) => self.append(" restrict"),
            Kind::Cv(Cv::Volatile, _) | Kind::FnQual(FnQ::Volatile, _) => self.append(" volatile"),
            Kind::Cv(Cv::Const, _) | Kind::FnQual(FnQ::Const, _) => self.append(" const"),
            Kind::FnQual(FnQ::TxSafe, _) => self.append(" transaction_safe"),
            Kind::FnQual(FnQ::Noexcept, _) => self.append(" noexcept"),
            Kind::FnQual(FnQ::Ref, _) => self.append(" &"),
            Kind::FnQual(FnQ::RRef, _) => self.append(" &&"),
            Kind::Pointer(_) => self.append("*"),
            Kind::Ref(_) => self.append("&"),
            Kind::RRef(_) => self.append("&&"),
            Kind::Complex(_) => self.append(" _Complex"),
            Kind::Imaginary(_) => self.append(" _Imaginary"),
            Kind::Vector(dim, _) => {
                self.append(" __vector(");
                self.comp(dim);
                self.append(")");
            }
            Kind::VendorQual(_, name) => {
                self.append(" ");
                self.comp(name);
            }
            Kind::PtrMem(cls, _) => {
                if self.last_char() != b'(' {
                    self.append(" ");
                }
                self.comp(cls);
                self.append("::*");
            }
            Kind::TypedName(name, _) => self.comp(name),
            _ => self.comp(m),
        }
    }

    fn mod_list(&mut self, mut m: Option<usize>, suffix: bool) {
        while let Some(i) = m {
            if self.err {
                return;
            }
            let is_fnq = matches!(self.mods[i].node.kind, Kind::FnQual(..));
            if self.mods[i].printed || (!suffix && is_fnq) {
                m = self.mods[i].next;
                continue;
            }
            self.mods[i].printed = true;
            let hold = std::mem::replace(&mut self.templates, self.mods[i].templates.clone());
            let node = self.mods[i].node.clone();
            let next = self.mods[i].next;
            match &node.kind {
                Kind::Function { .. } => {
                    self.function_type(&node, next);
                    self.templates = hold;
                    return;
                }
                Kind::Array { .. } => {
                    self.array_type(&node, next);
                    self.templates = hold;
                    return;
                }
                Kind::LocalName(l, r) => {
                    let hold_mods = self.modifiers.take();
                    self.comp(l);
                    self.modifiers = hold_mods;
                    self.append("::");
                    let mut dc = r.clone();
                    if let Kind::DefaultArg(n, sub) = &dc.kind {
                        self.append("{default arg#");
                        self.append(&(u64::from(*n) + 1).to_string());
                        self.append("}::");
                        dc = sub.clone();
                    }
                    while let Kind::FnQual(_, x) = &dc.kind {
                        dc = x.clone();
                    }
                    self.comp(&dc);
                    self.templates = hold;
                    return;
                }
                _ => {}
            }
            self.print_mod(&node);
            self.templates = hold;
            m = next;
        }
    }

    fn function_type(&mut self, f: &N, mods: Option<usize>) {
        let Kind::Function { params, .. } = &f.kind else {
            self.err = true;
            return;
        };
        let mut need_paren = false;
        let mut need_space = false;
        let mut p = mods;
        while let Some(i) = p {
            if self.mods[i].printed {
                break;
            }
            match &self.mods[i].node.kind {
                Kind::Pointer(_) | Kind::Ref(_) | Kind::RRef(_) => need_paren = true,
                Kind::Cv(..)
                | Kind::VendorQual(..)
                | Kind::Complex(_)
                | Kind::Imaginary(_)
                | Kind::PtrMem(..) => {
                    need_space = true;
                    need_paren = true;
                }
                _ => {}
            }
            if need_paren {
                break;
            }
            p = self.mods[i].next;
        }
        if need_paren {
            if !need_space {
                let lc = self.last_char();
                if lc != b'(' && lc != b'*' {
                    need_space = true;
                }
            }
            if need_space && self.last_char() != b' ' {
                self.append(" ");
            }
            self.append("(");
        }
        let hold = self.modifiers.take();
        self.mod_list(mods, false);
        if need_paren {
            self.append(")");
        }
        self.append("(");
        self.list(params);
        self.append(")");
        self.mod_list(mods, true);
        self.modifiers = hold;
    }

    fn array(&mut self, dc: &N, elem: &N) {
        let hold = self.modifiers;
        let base = self.mods.len();
        let i0 = self.push_mod(dc);
        let mut copies = Vec::new();
        let mut p = hold;
        while let Some(k) = p {
            if !matches!(self.mods[k].node.kind, Kind::Cv(..)) {
                break;
            }
            if !self.mods[k].printed {
                if copies.len() + 1 >= 4 {
                    self.err = true;
                    self.modifiers = hold;
                    self.mods.truncate(base);
                    return;
                }
                let mut c = self.mods[k].clone();
                c.next = self.modifiers;
                self.mods.push(c);
                let ci = self.mods.len() - 1;
                self.modifiers = Some(ci);
                self.mods[k].printed = true;
                copies.push(ci);
            }
            p = self.mods[k].next;
        }
        self.comp(elem);
        self.modifiers = hold;
        if !self.mods[i0].printed {
            for &c in copies.iter().rev() {
                let n = self.mods[c].node.clone();
                self.print_mod(&n);
            }
            self.array_type(dc, hold);
        }
        self.mods.truncate(base);
    }

    fn array_type(&mut self, dc: &N, mods: Option<usize>) {
        let Kind::Array { dim, .. } = &dc.kind else {
            self.err = true;
            return;
        };
        let mut need_space = true;
        if mods.is_some() {
            let mut need_paren = false;
            let mut p = mods;
            while let Some(k) = p {
                if !self.mods[k].printed {
                    if matches!(self.mods[k].node.kind, Kind::Array { .. }) {
                        need_space = false;
                    } else {
                        need_paren = true;
                        need_space = true;
                    }
                    break;
                }
                p = self.mods[k].next;
            }
            if need_paren {
                self.append(" (");
            }
            self.mod_list(mods, false);
            if need_paren {
                self.append(")");
            }
        }
        if need_space {
            self.append(" ");
        }
        self.append("[");
        if let Some(d) = dim {
            self.comp(d);
        }
        self.append("]");
    }

    fn typed_name(&mut self, name: &N, ft: &N) {
        let hold_modifiers = self.modifiers.take();
        let base = self.mods.len();
        let mut idxs: Vec<usize> = Vec::new();
        let mut tn = name.clone();
        loop {
            if idxs.len() >= 4 {
                self.err = true;
                break;
            }
            idxs.push(self.push_mod(&tn));
            match &tn.kind {
                Kind::FnQual(_, x) => {
                    let x = x.clone();
                    tn = x;
                }
                _ => break,
            }
        }
        if let Kind::LocalName(_, r) = &tn.kind {
            let mut t = r.clone();
            if let Kind::DefaultArg(_, sub) = &t.kind {
                let sub = sub.clone();
                t = sub;
            }
            while let Kind::FnQual(_, x) = &t.kind {
                let x = x.clone();
                if idxs.len() >= 4 {
                    self.err = true;
                    break;
                }
                let Some(&prev) = idxs.last() else { break };
                let mut copy = self.mods[prev].clone();
                copy.next = Some(prev);
                self.mods.push(copy);
                let ni = self.mods.len() - 1;
                self.modifiers = Some(ni);
                self.mods[prev].node = t.clone();
                self.mods[prev].printed = false;
                self.mods[prev].templates = self.templates.clone();
                idxs.push(ni);
                t = x;
            }
            tn = t;
        }
        let pushed = matches!(tn.kind, Kind::Template(..));
        let hold_tpl = self.templates.clone();
        let mut requires = None;
        if pushed {
            self.templates = Some(Rc::new(TplLink {
                decl: tn.clone(),
                next: hold_tpl.clone(),
            }));
            // The requires-clause of the template is printed after the
            // function type, where its template arguments are in scope.
            if let Kind::Template(_, args) = &tn.kind
                && let Kind::Constraints(_, e) = &args.kind
            {
                self.hoisted.insert(Rc::as_ptr(&tn));
                requires = Some(e.clone());
            }
        }
        if !self.err {
            self.comp(ft);
        }
        if let Some(e) = requires {
            self.append(" requires ");
            self.comp(&e);
        }
        if pushed {
            self.templates = hold_tpl;
        }
        for &i in idxs.iter().rev() {
            if !self.mods[i].printed {
                self.append(" ");
                let n = self.mods[i].node.clone();
                self.print_mod(&n);
            }
        }
        self.modifiers = hold_modifiers;
        self.mods.truncate(base);
    }

    fn conversion(&mut self, t: &N) {
        let hold = self.templates.clone();
        let pushed = if let Some(ct) = self.current_template.clone() {
            self.templates = Some(Rc::new(TplLink {
                decl: ct,
                next: hold.clone(),
            }));
            true
        } else {
            false
        };
        if let Kind::Template(name, args) = &t.kind {
            self.comp(name);
            if pushed {
                self.templates = hold;
            }
            if self.last_char() == b'<' {
                self.append(" ");
            }
            self.append("<");
            self.comp(args);
            if self.last_char() == b'>' {
                self.append(" ");
            }
            self.append(">");
        } else {
            self.comp(t);
            if pushed {
                self.templates = hold;
            }
        }
    }

    /// libiberty's argument-list printing: a ", " is dropped when everything
    /// after it printed nothing (empty packs).
    fn list(&mut self, v: &[N]) {
        let mut keep = self.out.len();
        for (i, e) in v.iter().enumerate() {
            if i > 0 {
                self.append(", ");
            }
            let before = self.out.len();
            self.comp(e);
            if i == 0 || self.out.len() != before {
                keep = self.out.len();
            }
        }
        if !self.err {
            self.out.truncate(keep);
        }
    }

    fn literal(&mut self, ty: &N, neg: bool, value: &str) {
        let mut tp = LitPrint::Default;
        if let Kind::Builtin(b) = &ty.kind {
            tp = b.print;
            match tp {
                LitPrint::Int
                | LitPrint::Unsigned
                | LitPrint::Long
                | LitPrint::ULong
                | LitPrint::LongLong
                | LitPrint::ULongLong => {
                    if neg {
                        self.append("-");
                    }
                    self.append(value);
                    self.append(match tp {
                        LitPrint::Unsigned => "u",
                        LitPrint::Long => "l",
                        LitPrint::ULong => "ul",
                        LitPrint::LongLong => "ll",
                        LitPrint::ULongLong => "ull",
                        _ => "",
                    });
                    return;
                }
                LitPrint::Bool if !neg => {
                    if value == "0" {
                        self.append("false");
                        return;
                    }
                    if value == "1" {
                        self.append("true");
                        return;
                    }
                }
                _ => {}
            }
        }
        self.append("(");
        self.comp(ty);
        self.append(")");
        if neg {
            self.append("-");
        }
        if tp == LitPrint::Float {
            self.append("[");
        }
        self.append(value);
        if tp == LitPrint::Float {
            self.append("]");
        }
    }
}

fn print_node(n: &N, template: Option<&N>) -> Option<String> {
    let mut p = Printer::new(template);
    p.comp(n);
    p.finish()
}

// ---------------------------------------------------------------------------
// Itanium: public entry points and structured description
// ---------------------------------------------------------------------------

/// An Itanium <type> as it appears in a typeinfo name string (the bytes after `_ZTS`),
/// e.g. "6Animal" -> "Animal", "3BoxIiE" -> "Box<int>", "N2ns5InnerE" -> "ns::Inner",
/// "St9exception" -> "std::exception". The whole input must be consumed.
pub fn itanium_type(mangled: &str) -> Option<String> {
    itanium_type_checked(mangled).ok()
}

/// As [`itanium_type`], saying whether a bound stopped the decoder.
pub fn itanium_type_checked(mangled: &str) -> Result<String, NotDemangled> {
    begin_call();
    itanium_type_inner(mangled).ok_or_else(NotDemangled::of_this_call)
}

fn itanium_type_inner(mangled: &str) -> Option<String> {
    if mangled.len() > MAX_INPUT_BYTES {
        bound_hit();
        return None;
    }
    if mangled.is_empty() || !mangled.is_ascii() {
        return None;
    }
    let t = parse(mangled.as_bytes(), |p| p.ty())?;
    print_node(&t, None)
}

/// Parse the whole of `mangled` with `read`. An input whose unresolved
/// names (`sr`) were read by the current grammar and that did not parse is
/// read again by the older grammar, as libiberty does.
fn parse<'a>(mangled: &'a [u8], read: impl Fn(&mut Parser<'a>) -> Option<N>) -> Option<N> {
    let mut state = 1;
    loop {
        let mut p = Parser::new(mangled);
        p.unresolved_state = state;
        let read = read(&mut p);
        p.account();
        match read {
            Some(n) if p.at_end() => return Some(n),
            _ if p.unresolved_state == -1 => state = 0,
            _ => return None,
        }
    }
}

/// A whole Itanium symbol (`_Z...`; on Mach-O the caller strips one leading `_`).
/// Returns None for anything it cannot decode completely and exactly.
pub fn itanium_symbol(mangled: &str) -> Option<ItaniumSymbol> {
    itanium_symbol_checked(mangled).ok()
}

/// As [`itanium_symbol`], saying whether a bound stopped the decoder: the
/// caller keeps the raw name and can report [`NotDemangled::reason`].
pub fn itanium_symbol_checked(mangled: &str) -> Result<ItaniumSymbol, NotDemangled> {
    begin_call();
    itanium_symbol_inner(mangled).ok_or_else(NotDemangled::of_this_call)
}

/// The name a listing shows for a whole Itanium symbol, within `work`.
///
/// It is what [`itanium_symbol`] gives as `qualified` (as `text` for a
/// special name) and `clones`. The whole text is printed once, which is
/// what refuses a name whose parameters refer to a template argument it
/// does not have, as `c++filt` refuses it; the scope and each parameter
/// are not printed again on their own.
pub fn itanium_shown_name(mangled: &str, work: &mut Work) -> Result<ShownName, NotDemangled> {
    within(mangled, work, || shown_name_inner(mangled))
}

/// [`itanium_symbol_checked`] within `work`.
pub fn itanium_symbol_within(
    mangled: &str,
    work: &mut Work,
) -> Result<ItaniumSymbol, NotDemangled> {
    within(mangled, work, || itanium_symbol_inner(mangled))
}

/// [`itanium_type_checked`] within `work`.
pub fn itanium_type_within(mangled: &str, work: &mut Work) -> Result<String, NotDemangled> {
    within(mangled, work, || itanium_type_inner(mangled))
}

/// One public call over `input` that spends `work`: the parser and the
/// printer stop at the unit that spends what is left.
///
/// What the call takes is its entry (a fixed part and the input's bytes)
/// and the parser units and printer steps it did, and never more than was
/// left. An input whose entry is not covered is not read. A call the work
/// stopped, or did not start, counts as a cut; one stopped by the bounds
/// every name has, or refused as malformed, does not, and is charged what
/// it did like any other.
fn within<T>(
    input: &str,
    work: &mut Work,
    decode: impl FnOnce() -> Option<T>,
) -> Result<T, NotDemangled> {
    begin_call();
    let entry = Work::CALL + input.len().min(MAX_INPUT_BYTES) as u64;
    if work.left <= entry {
        // Looking at the name is not free: a table of names that are each
        // refused here does not keep what is left for ever.
        work.left = work.left.saturating_sub(Work::CALL);
        work.cut();
        return Err(NotDemangled::Budget);
    }
    let limit = work.left - entry;
    UNIT_LIMIT.with(|units| units.set(limit));
    limit_steps();
    let decoded = decode();
    let spent = SYMBOL_NODES
        .with(Cell::get)
        .saturating_add(SYMBOL_STEPS.with(Cell::get) as u64);
    // The unit that passes the limit is the one that stops the call.
    work.left -= entry + spent.min(limit);
    UNIT_LIMIT.with(|units| units.set(u64::MAX));
    STEP_LIMIT.with(|steps| steps.set(MAX_SYMBOL_STEPS));
    let stopped = WORK_STOPPED.with(Cell::get);
    match decoded {
        Some(decoded) if !stopped => Ok(decoded),
        _ => {
            if stopped {
                work.cut();
                return Err(NotDemangled::Budget);
            }
            Err(NotDemangled::of_this_call())
        }
    }
}

fn shown_name_inner(mangled: &str) -> Option<ShownName> {
    let enc = parse_symbol(mangled)?;
    let mut clones = Vec::new();
    let mut inner = &enc;
    while let Kind::Clone(below, suffix) = &inner.kind {
        clones.push(suffix.clone());
        inner = below;
    }
    // The outermost suffix is the last one of the symbol.
    clones.reverse();
    let whole = print_node(inner, None)?;
    let ((text, is_const), special) = match &inner.kind {
        Kind::Special(..) | Kind::CtorVtable(..) => ((whole, false), true),
        Kind::TypedName(name, _) => (
            qualified_name(name, signature_template(name).as_ref())?,
            false,
        ),
        _ => (qualified_name(inner, None)?, false),
    };
    Some(ShownName {
        text,
        special,
        is_const,
        clones,
    })
}

/// The component tree of a whole symbol, clone suffixes included.
fn parse_symbol(mangled: &str) -> Option<N> {
    if mangled.len() > MAX_INPUT_BYTES {
        bound_hit();
        return None;
    }
    if !mangled.is_ascii() {
        return None;
    }
    parse(mangled.as_bytes(), |p| {
        if !p.check(b'_') || !p.check(b'Z') {
            return None;
        }
        let mut enc = p.encoding(true)?;
        while p.peek() == b'.' {
            let c = p.peek_at(1);
            if !(c.is_ascii_lowercase() || c == b'_' || c.is_ascii_digit()) {
                break;
            }
            enc = p.clone_suffix(enc)?;
        }
        Some(enc)
    })
}

fn itanium_symbol_inner(mangled: &str) -> Option<ItaniumSymbol> {
    let enc = parse_symbol(mangled)?;
    let text = print_node(&enc, None)?;
    let mut sym = describe(&enc)?;
    sym.text = text;
    Some(sym)
}

fn empty_symbol() -> ItaniumSymbol {
    ItaniumSymbol {
        text: String::new(),
        qualified: String::new(),
        scope: None,
        params: Vec::new(),
        is_const: false,
        structor: None,
        special: None,
        clones: Vec::new(),
    }
}

fn strip_fnquals(n: &N, is_const: &mut bool) -> N {
    let mut n = n.clone();
    while let Kind::FnQual(q, x) = &n.kind {
        if *q == FnQ::Const {
            *is_const = true;
        }
        let x = x.clone();
        n = x;
    }
    n
}

/// For a local name, the entity (default-arg wrapper and qualifiers removed).
fn local_entity(e: &N, is_const: &mut bool) -> (Option<u32>, N) {
    match &e.kind {
        Kind::DefaultArg(k, sub) => (Some(*k), strip_fnquals(sub, is_const)),
        _ => (None, strip_fnquals(e, is_const)),
    }
}

/// The template whose arguments are in scope for a function's signature.
fn signature_template(name: &N) -> Option<N> {
    let mut dummy = false;
    let n = strip_fnquals(name, &mut dummy);
    let n = match &n.kind {
        Kind::LocalName(_, e) => local_entity(e, &mut dummy).1,
        _ => n,
    };
    matches!(n.kind, Kind::Template(..)).then_some(n)
}

fn prefix_of(n: &N) -> Option<N> {
    match &n.kind {
        Kind::QualName(l, _) => Some(l.clone()),
        Kind::Template(x, _) | Kind::Tagged(x, _) => prefix_of(x),
        _ => None,
    }
}

fn last_component(n: &N) -> N {
    match &n.kind {
        Kind::QualName(_, r) => last_component(r),
        Kind::Template(x, _) | Kind::Tagged(x, _) => last_component(x),
        _ => n.clone(),
    }
}

/// The qualified name [`describe_name`] gives and whether the name is a
/// `const` member function's, without its other parts.
fn qualified_name(name: &N, tpl: Option<&N>) -> Option<(String, bool)> {
    let mut is_const = false;
    let n = strip_fnquals(name, &mut is_const);
    let qualified = if let Kind::LocalName(f, e) = &n.kind {
        let (da, ent) = local_entity(e, &mut is_const);
        let mut base = print_node(f, tpl)?;
        if let Some(k) = da {
            base.push_str(&format!("::{{default arg#{}}}", u64::from(k) + 1));
        }
        format!("{base}::{}", print_node(&ent, tpl)?)
    } else {
        print_node(&n, tpl)?
    };
    if qualified.len() > MAX_OUTPUT_BYTES {
        bound_hit();
        return None;
    }
    Some((qualified, is_const))
}

/// qualified name, scope, is_const, structor of an entity name.
fn describe_name(
    name: &N,
    tpl: Option<&N>,
) -> Option<(String, Option<String>, bool, Option<Structor>)> {
    let mut is_const = false;
    let n = strip_fnquals(name, &mut is_const);
    let (qualified, scope, last) = if let Kind::LocalName(f, e) = &n.kind {
        let (da, ent) = local_entity(e, &mut is_const);
        let mut base = print_node(f, tpl)?;
        if let Some(k) = da {
            base.push_str(&format!("::{{default arg#{}}}", u64::from(k) + 1));
        }
        let qualified = format!("{base}::{}", print_node(&ent, tpl)?);
        let scope = match prefix_of(&ent) {
            Some(p) => format!("{base}::{}", print_node(&p, tpl)?),
            None => base,
        };
        (qualified, Some(scope), last_component(&ent))
    } else {
        let qualified = print_node(&n, tpl)?;
        let scope = match prefix_of(&n) {
            Some(p) => Some(print_node(&p, tpl)?),
            None => None,
        };
        (qualified, scope, last_component(&n))
    };
    let structor = match &last.kind {
        Kind::Ctor(k, _) => Some(Structor::Constructor(*k)),
        Kind::Dtor(k, _) => Some(Structor::Destructor(*k)),
        _ => None,
    };
    if qualified.len() > MAX_OUTPUT_BYTES {
        bound_hit();
        return None;
    }
    Some((qualified, scope, is_const, structor))
}

fn describe_params(params: &[N], tpl: Option<&N>) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for p in params {
        if let Kind::PackExpansion(inner) = &p.kind {
            let mut probe = Printer::new(tpl);
            let pack = probe.find_pack(inner);
            if probe.err {
                return None;
            }
            if let Some(len) = pack {
                for i in 0..len {
                    let mut pr = Printer::new(tpl);
                    pr.pack_index = i;
                    pr.comp(inner);
                    let s = pr.finish()?;
                    if !s.is_empty() {
                        out.push(s);
                    }
                }
                continue;
            }
        }
        let s = print_node(p, tpl)?;
        if !s.is_empty() {
            out.push(s);
        }
    }
    Some(out)
}

fn describe(enc: &N) -> Option<ItaniumSymbol> {
    let mut sym = empty_symbol();
    match &enc.kind {
        Kind::Clone(inner, suffix) => {
            let mut symbol = describe(inner)?;
            symbol.clones.push(suffix.clone());
            return Some(symbol);
        }
        Kind::Special(kind, child) => match kind {
            SpecialKind::Thunk | SpecialKind::VirtualThunk | SpecialKind::CovariantThunk => {
                let mut s = describe(child)?;
                s.params.clear();
                s.special = Some(Special::Thunk);
                return Some(s);
            }
            SpecialKind::HiddenAlias | SpecialKind::TxClone | SpecialKind::NonTxClone => {
                let mut s = describe(child)?;
                s.special = Some(Special::Other(special_label(*kind)));
                return Some(s);
            }
            SpecialKind::Guard | SpecialKind::TlsInit | SpecialKind::TlsWrapper => {
                let (q, scope, _, _) = describe_name(child, None)?;
                sym.qualified = q;
                sym.scope = scope;
                sym.special = Some(match kind {
                    SpecialKind::Guard => Special::Guard,
                    k => Special::Other(special_label(*k)),
                });
            }
            _ => {
                sym.qualified = print_node(child, None)?;
                sym.special = Some(match kind {
                    SpecialKind::Vtable => Special::Vtable,
                    SpecialKind::Vtt => Special::Vtt,
                    SpecialKind::Typeinfo => Special::Typeinfo,
                    SpecialKind::TypeinfoName => Special::TypeinfoName,
                    k => Special::Other(special_label(*k)),
                });
            }
        },
        Kind::CtorVtable(base, _) => {
            sym.qualified = print_node(base, None)?;
            sym.special = Some(Special::ConstructionVtable);
        }
        Kind::TypedName(name, ft) => {
            let tpl = signature_template(name);
            let (q, scope, is_const, structor) = describe_name(name, tpl.as_ref())?;
            sym.qualified = q;
            sym.scope = scope;
            sym.is_const = is_const;
            sym.structor = structor;
            let ft = match &ft.kind {
                Kind::Constraints(inner, _) => inner,
                _ => ft,
            };
            if let Kind::Function { params, .. } = &ft.kind {
                sym.params = describe_params(params, tpl.as_ref())?;
            }
        }
        _ => {
            let (q, scope, is_const, structor) = describe_name(enc, None)?;
            sym.qualified = q;
            sym.scope = scope;
            sym.is_const = is_const;
            sym.structor = structor;
        }
    }
    Some(sym)
}

fn special_label(k: SpecialKind) -> String {
    let p = k.prefix().trim_end();
    p.strip_suffix(" for")
        .or_else(|| p.strip_suffix(" to"))
        .unwrap_or(p)
        .to_string()
}

// ---------------------------------------------------------------------------
// MSVC RTTI type descriptor names (mirrors LLVM's MicrosoftDemangle)
// ---------------------------------------------------------------------------

const MS_CONST: u8 = 1;
const MS_VOLATILE: u8 = 2;
const MS_RESTRICT: u8 = 4;
const MS_UNALIGNED: u8 = 8;

struct Ms<'a> {
    s: &'a [u8],
    pos: usize,
    names: Vec<String>,
    depth: usize,
}

impl Ms<'_> {
    fn peek(&self) -> u8 {
        self.s.get(self.pos).copied().unwrap_or(0)
    }

    fn rest(&self) -> &[u8] {
        &self.s[self.pos.min(self.s.len())..]
    }

    fn eat(&mut self, p: &str) -> bool {
        if self.rest().starts_with(p.as_bytes()) {
            self.pos += p.len();
            true
        } else {
            false
        }
    }

    fn enter(&mut self) -> Option<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            None
        } else {
            Some(())
        }
    }

    fn memorize(&mut self, s: &str) {
        if self.names.len() >= 10 || self.names.iter().any(|n| n == s) {
            return;
        }
        self.names.push(s.to_string());
    }

    fn simple_string(&mut self, memorize: bool) -> Option<String> {
        let rest = self.rest();
        let i = rest.iter().position(|&c| c == b'@')?;
        if i == 0 {
            return None;
        }
        let s = std::str::from_utf8(&rest[..i]).ok()?.to_string();
        self.pos += i + 1;
        if memorize {
            self.memorize(&s);
        }
        Some(s)
    }

    fn backref(&mut self) -> Option<String> {
        let i = usize::from(self.peek().checked_sub(b'0')?);
        self.pos += 1;
        self.names.get(i).cloned()
    }

    fn template_inst(&mut self) -> Option<String> {
        self.enter()?;
        if !self.eat("?$") {
            return None;
        }
        let outer = std::mem::take(&mut self.names);
        let inner = self.template_inst_body();
        self.names = outer;
        let full = inner?;
        if full.len() > MAX_OUTPUT_BYTES {
            return None;
        }
        self.memorize(&full);
        self.depth -= 1;
        Some(full)
    }

    fn template_inst_body(&mut self) -> Option<String> {
        let name = if self.peek().is_ascii_digit() {
            self.backref()?
        } else if self.rest().starts_with(b"?$") {
            self.template_inst()?
        } else if self.peek() == b'?' {
            return None; // operator / special identifiers
        } else {
            self.simple_string(true)?
        };
        let mut params: Vec<String> = Vec::new();
        loop {
            if self.eat("@") {
                break;
            }
            if self.pos >= self.s.len() {
                return None;
            }
            if self.eat("$S") || self.eat("$$V") || self.eat("$$$V") || self.eat("$$Z") {
                continue;
            }
            if self.eat("$$C") {
                // A type argument carrying its own cv-qualifiers.
                let q = ms_cv(self.peek())?;
                self.pos += 1;
                params.push(self.ty_with(q)?);
                continue;
            }
            if self.eat("$0") {
                let neg = self.eat("?");
                let v = self.number()?;
                params.push(if neg { format!("-{v}") } else { v.to_string() });
                continue;
            }
            if self.peek() == b'$'
                && !self.rest().starts_with(b"$$Q")
                && !self.rest().starts_with(b"$$T")
            {
                return None;
            }
            params.push(self.ty()?);
            if params.iter().map(String::len).sum::<usize>() > MAX_OUTPUT_BYTES {
                return None;
            }
        }
        Some(format!("{name}<{}>", params.join(", ")))
    }

    fn number(&mut self) -> Option<u64> {
        if self.peek().is_ascii_digit() {
            let v = u64::from(self.peek() - b'0') + 1;
            self.pos += 1;
            return Some(v);
        }
        let mut v: u64 = 0;
        loop {
            let c = self.peek();
            self.pos += 1;
            match c {
                b'@' => return Some(v),
                b'A'..=b'P' => v = (v << 4) | u64::from(c - b'A'),
                _ => return None,
            }
        }
    }

    fn unqualified_type_name(&mut self) -> Option<String> {
        if self.peek().is_ascii_digit() {
            self.backref()
        } else if self.rest().starts_with(b"?$") {
            self.template_inst()
        } else {
            self.simple_string(true)
        }
    }

    fn scope_piece(&mut self) -> Option<String> {
        if self.peek().is_ascii_digit() {
            self.backref()
        } else if self.rest().starts_with(b"?$") {
            self.template_inst()
        } else if self.eat("?A") {
            let key = self.simple_string(false)?;
            self.memorize(&key);
            Some("`anonymous namespace'".to_string())
        } else if self.peek() == b'?' {
            None // locally scoped names are not decoded
        } else {
            self.simple_string(true)
        }
    }

    fn fully_qualified_type_name(&mut self) -> Option<String> {
        let mut parts = vec![self.unqualified_type_name()?];
        while !self.eat("@") {
            if self.pos >= self.s.len() {
                return None;
            }
            parts.push(self.scope_piece()?);
        }
        parts.reverse();
        let s = parts.join("::");
        (s.len() <= MAX_OUTPUT_BYTES).then_some(s)
    }

    /// demangleType in "drop qualifiers" mode.
    fn ty(&mut self) -> Option<String> {
        self.ty_with(0)
    }

    fn ty_with(&mut self, quals: u8) -> Option<String> {
        self.enter()?;
        let c = self.peek();
        let mut s = match c {
            b'T' | b'U' | b'V' | b'W' => {
                let kw = match c {
                    b'T' => "union",
                    b'U' => "struct",
                    b'V' => "class",
                    _ => "enum",
                };
                if c == b'W' {
                    if !self.eat("W4") {
                        return None;
                    }
                } else {
                    self.pos += 1;
                }
                let n = self.fully_qualified_type_name()?;
                let mut s = format!("{kw} {n}");
                output_ms_quals(&mut s, quals, true);
                s
            }
            b'A' | b'P' | b'Q' | b'R' | b'S' => self.pointer(quals)?,
            b'$' if self.rest().starts_with(b"$$Q") => self.pointer(quals)?,
            _ => {
                let mut s = self.primitive()?.to_string();
                output_ms_quals(&mut s, quals, true);
                s
            }
        };
        if s.len() > MAX_OUTPUT_BYTES {
            return None;
        }
        self.depth -= 1;
        s.shrink_to_fit();
        Some(s)
    }

    fn pointer(&mut self, outer_quals: u8) -> Option<String> {
        let (mut pq, aff) = if self.eat("$$Q") {
            (0, "&&")
        } else {
            let c = self.peek();
            self.pos += 1;
            match c {
                b'A' => (0, "&"),
                b'P' => (0, "*"),
                b'Q' => (MS_CONST, "*"),
                b'R' => (MS_VOLATILE, "*"),
                b'S' => (MS_CONST | MS_VOLATILE, "*"),
                _ => return None,
            }
        };
        if self.peek().is_ascii_digit() {
            return None; // function and member-function pointers
        }
        self.eat("E");
        if self.eat("I") {
            pq |= MS_RESTRICT;
        }
        if self.eat("F") {
            pq |= MS_UNALIGNED;
        }
        // Member pointers (Q..T) and malformed input are refused.
        let pointee_quals = ms_cv(self.peek())?;
        self.pos += 1;
        if matches!(self.peek(), b'Y') || self.rest().starts_with(b"$$A") {
            return None; // arrays and functions
        }
        let mut s = self.ty_with(pointee_quals)?;
        if s.as_bytes()
            .last()
            .is_some_and(|&c| c.is_ascii_alphanumeric() || c == b'>')
        {
            s.push(' ');
        }
        if pq & MS_UNALIGNED != 0 {
            s.push_str("__unaligned ");
        }
        s.push_str(aff);
        output_ms_quals(&mut s, pq | outer_quals, false);
        Some(s)
    }

    fn primitive(&mut self) -> Option<&'static str> {
        if self.eat("$$T") {
            return Some("std::nullptr_t");
        }
        let c = self.peek();
        self.pos += 1;
        Some(match c {
            b'X' => "void",
            b'D' => "char",
            b'C' => "signed char",
            b'E' => "unsigned char",
            b'F' => "short",
            b'G' => "unsigned short",
            b'H' => "int",
            b'I' => "unsigned int",
            b'J' => "long",
            b'K' => "unsigned long",
            b'M' => "float",
            b'N' => "double",
            b'O' => "long double",
            b'_' => {
                let c = self.peek();
                self.pos += 1;
                match c {
                    b'N' => "bool",
                    b'J' => "__int64",
                    b'K' => "unsigned __int64",
                    b'W' => "wchar_t",
                    b'Q' => "char8_t",
                    b'S' => "char16_t",
                    b'U' => "char32_t",
                    _ => return None,
                }
            }
            _ => return None,
        })
    }
}

/// Non-member cv-qualifier letter (A none, B const, C volatile, D both).
fn ms_cv(c: u8) -> Option<u8> {
    match c {
        b'A' => Some(0),
        b'B' => Some(MS_CONST),
        b'C' => Some(MS_VOLATILE),
        b'D' => Some(MS_CONST | MS_VOLATILE),
        _ => None,
    }
}

fn output_ms_quals(s: &mut String, q: u8, space_before: bool) {
    let mut space = space_before;
    for (bit, word) in [
        (MS_CONST, "const"),
        (MS_VOLATILE, "volatile"),
        (MS_RESTRICT, "__restrict"),
    ] {
        if q & bit != 0 {
            if space {
                s.push(' ');
            }
            s.push_str(word);
            space = true;
        }
    }
}

/// An MSVC RTTI type descriptor name, with or without the leading '.': ".?AVCircle@@" -> "Circle",
/// ".?AUPoint@@" -> "Point", ".?AV?$Box@H@@" -> "Box<int>", ".?AVInner@Outer@ns@@" -> "ns::Outer::Inner",
/// ".?AV?$vector@HV?$allocator@H@std@@@std@@" -> "std::vector<int, class std::allocator<int>>"
/// (llvm-undname's spelling: ", " between template arguments and no space in ">>").
/// The type is returned WITHOUT the leading "class "/"struct "/"union "/"enum " keyword of the
/// outer type; keywords inside template arguments are kept as llvm-undname prints them.
pub fn msvc_type_descriptor(name: &str) -> Option<String> {
    if name.len() > MAX_INPUT_BYTES || !name.is_ascii() {
        return None;
    }
    let body = name.strip_prefix('.').unwrap_or(name);
    let mut m = Ms {
        s: body.as_bytes(),
        pos: 0,
        names: Vec::new(),
        depth: 0,
    };
    let quals = if m.eat("?") {
        let q = ms_cv(m.peek())?;
        m.pos += 1;
        q
    } else {
        0
    };
    if m.pos >= m.s.len() {
        return None;
    }
    let s = m.ty_with(quals)?;
    if m.pos != m.s.len() || s.len() > MAX_OUTPUT_BYTES {
        return None;
    }
    for kw in ["class ", "struct ", "union ", "enum "] {
        if let Some(rest) = s.strip_prefix(kw) {
            return Some(rest.to_string());
        }
    }
    Some(s)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> String {
        match itanium_symbol(s) {
            Some(sym) => sym.text,
            None => panic!("not decoded: {s}"),
        }
    }

    fn ty(s: &str) -> String {
        match itanium_type(s) {
            Some(t) => t,
            None => panic!("type not decoded: {s}"),
        }
    }

    fn ms(s: &str) -> String {
        match msvc_type_descriptor(s) {
            Some(t) => t,
            None => panic!("msvc not decoded: {s}"),
        }
    }

    #[test]
    fn typeinfo_names() {
        assert_eq!(ty("6Animal"), "Animal");
        assert_eq!(ty("3BoxIiE"), "Box<int>");
        assert_eq!(ty("N2ns5InnerE"), "ns::Inner");
        assert_eq!(ty("St9exception"), "std::exception");
        assert_eq!(
            ty("N10__cxxabiv117__class_type_infoE"),
            "__cxxabiv1::__class_type_info"
        );
        assert_eq!(ty("3BoxIS_IiEE"), "Box<Box<int> >");
        assert_eq!(ty("PKc"), "char const*");
        assert_eq!(ty("N12_GLOBAL__N_14ImplE"), "(anonymous namespace)::Impl");
        assert_eq!(
            ty("St6vectorIiSaIiEE"),
            "std::vector<int, std::allocator<int> >"
        );
        assert_eq!(
            ty("Ss"),
            "std::basic_string<char, std::char_traits<char>, std::allocator<char> >"
        );
        assert_eq!(
            ty("Si"),
            "std::basic_istream<char, std::char_traits<char> >"
        );
        assert_eq!(
            ty("So"),
            "std::basic_ostream<char, std::char_traits<char> >"
        );
        assert_eq!(
            ty("Sd"),
            "std::basic_iostream<char, std::char_traits<char> >"
        );
        assert_eq!(ty("Sb"), "std::basic_string");
        assert_eq!(ty("SaIcE"), "std::allocator<char>");
    }

    #[test]
    fn builtins() {
        let cases = [
            ("v", "void"),
            ("b", "bool"),
            ("c", "char"),
            ("a", "signed char"),
            ("h", "unsigned char"),
            ("s", "short"),
            ("t", "unsigned short"),
            ("i", "int"),
            ("j", "unsigned int"),
            ("l", "long"),
            ("m", "unsigned long"),
            ("x", "long long"),
            ("y", "unsigned long long"),
            ("n", "__int128"),
            ("o", "unsigned __int128"),
            ("f", "float"),
            ("d", "double"),
            ("e", "long double"),
            ("g", "__float128"),
            ("z", "..."),
            ("w", "wchar_t"),
            ("Dn", "decltype(nullptr)"),
            ("Da", "auto"),
            ("Dc", "decltype(auto)"),
            ("Ds", "char16_t"),
            ("Di", "char32_t"),
            ("Du", "char8_t"),
            ("Df", "decimal32"),
            ("Dd", "decimal64"),
            ("De", "decimal128"),
            ("Dh", "half"),
        ];
        for (m, want) in cases {
            assert_eq!(ty(m), want, "{m}");
        }
    }

    #[test]
    fn compound_types() {
        assert_eq!(ty("PFivE"), "int (*)()");
        assert_eq!(ty("PFviE"), "void (*)(int)");
        assert_eq!(ty("PFPFivEvE"), "int (*(*)())()");
        assert_eq!(ty("PPFivE"), "int (**)()");
        assert_eq!(ty("KPFivE"), "int (* const)()");
        assert_eq!(ty("A10_i"), "int [10]");
        assert_eq!(ty("A2_A3_i"), "int [2][3]");
        assert_eq!(ty("PA10_i"), "int (*) [10]");
        assert_eq!(ty("RA10_i"), "int (&) [10]");
        assert_eq!(ty("A_i"), "int []");
        // The dimension is kept as text, like c++filt, so it cannot overflow.
        assert_eq!(ty("A99999999999999999_i"), "int [99999999999999999]");
        assert_eq!(ty("M3Fooi"), "int Foo::*");
        assert_eq!(ty("M3FooFivE"), "int (Foo::*)()");
        assert_eq!(ty("M3FooKFivE"), "int (Foo::*)() const");
        assert_eq!(ty("RKi"), "int const&");
        assert_eq!(ty("OKi"), "int const&&");
        assert_eq!(ty("PVKi"), "int const volatile*");
        assert_eq!(ty("PrKi"), "int const restrict*");
        assert_eq!(ty("Cd"), "double _Complex");
        assert_eq!(ty("FivE"), "int ()");
        assert_eq!(ty("PDoFvvE"), "void (*)() noexcept");
        assert_eq!(ty("DF128_"), "_Float128");
        assert_eq!(ty("PKDF32x"), "_Float32x const*");
        assert_eq!(ty("DF16b"), "std::bfloat16_t");
        assert_eq!(
            text("_ZSt8to_charsPcS_DF128_"),
            "std::to_chars(char*, char*, _Float128)"
        );
    }

    #[test]
    fn literals_and_template_args() {
        assert_eq!(ty("1AILi5EE"), "A<5>");
        assert_eq!(ty("1AILb1EE"), "A<true>");
        assert_eq!(ty("1AILb0EE"), "A<false>");
        assert_eq!(ty("1AILj3EE"), "A<3u>");
        assert_eq!(ty("1AILin1EE"), "A<-1>");
        assert_eq!(ty("1AILl5EE"), "A<5l>");
        assert_eq!(ty("1AILm5EE"), "A<5ul>");
        assert_eq!(ty("1AILx5EE"), "A<5ll>");
        assert_eq!(ty("1AILy5EE"), "A<5ull>");
        assert_eq!(ty("1AILc65EE"), "A<(char)65>");
        assert_eq!(ty("1AIJicEE"), "A<int, char>");
        assert_eq!(ty("1AIJEE"), "A<>");
        assert_eq!(ty("1AIPFviEE"), "A<void (*)(int)>");
        assert_eq!(text("_Z1fILi3EEvv"), "void f<3>()");
    }

    #[test]
    fn functions_and_members() {
        let s = itanium_symbol("_ZNK3Dog5speakEv").unwrap();
        assert_eq!(s.text, "Dog::speak() const");
        assert_eq!(s.qualified, "Dog::speak");
        assert_eq!(s.scope.as_deref(), Some("Dog"));
        assert!(s.params.is_empty());
        assert!(s.is_const);

        let s = itanium_symbol("_Z10use_animalPK6Animal").unwrap();
        assert_eq!(s.text, "use_animal(Animal const*)");
        assert_eq!(s.qualified, "use_animal");
        assert_eq!(s.scope, None);
        assert_eq!(s.params, vec!["Animal const*"]);
        assert!(!s.is_const);

        let s = itanium_symbol("_ZN6CircleC2Ei").unwrap();
        assert_eq!(s.text, "Circle::Circle(int)");
        assert_eq!(s.qualified, "Circle::Circle");
        assert_eq!(s.structor, Some(Structor::Constructor(2)));
        assert_eq!(s.params, vec!["int"]);

        let s = itanium_symbol("_ZN6CircleD0Ev").unwrap();
        assert_eq!(s.text, "Circle::~Circle()");
        assert_eq!(s.structor, Some(Structor::Destructor(0)));
        assert_eq!(text("_ZN6CircleC1Ev"), "Circle::Circle()");
        assert_eq!(text("_ZN6CircleC3Ev"), "Circle::Circle()");
        assert_eq!(text("_ZN6CircleD1Ev"), "Circle::~Circle()");
        assert_eq!(text("_ZN6CircleD2Ev"), "Circle::~Circle()");
        // Inheriting constructor: c++filt (libiberty) names it after the last
        // source name it saw, the base class, and so do we.
        let s = itanium_symbol("_ZN1BCI11AEi").unwrap();
        assert_eq!(s.text, "B::A(int)");
        assert_eq!(s.structor, Some(Structor::Constructor(1)));

        let s = itanium_symbol("_ZN2ns5Outer1fERKS0_").unwrap();
        assert_eq!(s.text, "ns::Outer::f(ns::Outer const&)");
        assert_eq!(s.scope.as_deref(), Some("ns::Outer"));
        assert_eq!(text("_ZNKR1A1fEv"), "A::f() const &");
        assert_eq!(text("_ZNO1A1fEv"), "A::f() &&");
        assert_eq!(text("_Z1fPFviEz"), "f(void (*)(int), ...)");
        assert_eq!(text("_Z1fM1AKFvvE"), "f(void (A::*)() const)");
        assert_eq!(text("_Z1fRA10_i"), "f(int (&) [10])");
        assert_eq!(text("_Z1fPVKrPc"), "f(char* restrict const volatile*)");
    }

    #[test]
    fn substitutions() {
        assert_eq!(text("_Z1fN1a1bE1cS0_S_"), "f(a::b, c, a::b, a)");
        assert_eq!(
            text("_ZNSt6vectorIiSaIiEE9push_backERKi"),
            "std::vector<int, std::allocator<int> >::push_back(int const&)"
        );
        assert_eq!(
            text("_ZNSsC1Ev"),
            "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::basic_string()"
        );
        assert_eq!(
            text("_ZNSs4sizeEv"),
            "std::basic_string<char, std::char_traits<char>, std::allocator<char> >::size()"
        );
        assert_eq!(text("_ZNSaIcED2Ev"), "std::allocator<char>::~allocator()");
        assert_eq!(
            text("_Z1fSi"),
            "f(std::basic_istream<char, std::char_traits<char> >)"
        );
        assert_eq!(
            text("_Z1fRSo"),
            "f(std::basic_ostream<char, std::char_traits<char> >&)"
        );
        assert_eq!(
            text("_Z1fSd"),
            "f(std::basic_iostream<char, std::char_traits<char> >)"
        );
        // base-36 seq-ids: S9_ and SA_ are the 11th and 12th entries.
        let m = "_Z1fP1aP1bP1cP1dP1eP1fS9_SA_";
        assert_eq!(text(m), "f(a*, b*, c*, d*, e*, f*, f, f*)");
    }

    #[test]
    fn templates_and_return_types() {
        let s = itanium_symbol("_Z3maxIiET_S0_S0_").unwrap();
        assert_eq!(s.text, "int max<int>(int, int)");
        assert_eq!(s.qualified, "max<int>");
        assert_eq!(s.params, vec!["int", "int"]);
        assert_eq!(text("_ZN1AIiE1fIcEEvT_"), "void A<int>::f<char>(char)");
        assert_eq!(text("_Z1fIiEPFivEv"), "int (*f<int>())()");
        assert_eq!(text("_Z1fIJicEEvDpT_"), "void f<int, char>(int, char)");
        let s = itanium_symbol("_Z1fIJicEEvDpRKT_").unwrap();
        assert_eq!(s.params, vec!["int const&", "char const&"]);
        assert_eq!(text("_Z1fIJEEvDpT_"), "void f<>()");
        // A trailing empty pack drops its ", " but c++filt still treats the
        // last character as ' ', so no space separates the closing '>'s.
        assert_eq!(
            text("_ZTIN4llvm6detail11PassConceptINS_6ModuleENS_15AnalysisManagerIS2_JEEEJEEE"),
            "typeinfo for llvm::detail::PassConcept<llvm::Module, llvm::AnalysisManager<llvm::Module>>"
        );
        // A lambda is not a substitution candidate by itself.
        assert_eq!(
            text("_Z1hN1AUlvE_ES0_"),
            "h(A::{lambda()#1}, A::{lambda()#1})"
        );
        assert!(itanium_symbol("_Z1hN1AUlvE_ES1_").is_none());
        assert_eq!(
            text("_Z1hN1AUt_ES0_"),
            "h(A::{unnamed type#1}, {unnamed type#1})"
        );
        assert_eq!(text("_Z1fIRiEvOT_"), "void f<int&>(int&)");
        assert_eq!(text("_ZN1AcviEv"), "A::operator int()");
    }

    #[test]
    fn operators() {
        let cases = [
            ("_ZN1AnwEm", "A::operator new(unsigned long)"),
            ("_ZN1AdlEPv", "A::operator delete(void*)"),
            ("_ZN1AnaEm", "A::operator new[](unsigned long)"),
            ("_ZN1AdaEPv", "A::operator delete[](void*)"),
            ("_ZN1AaSERKS_", "A::operator=(A const&)"),
            ("_ZplRK1AS1_", "operator+(A const&, A const&)"),
            ("_ZmiRK1AS1_", "operator-(A const&, A const&)"),
            ("_ZmlRK1AS1_", "operator*(A const&, A const&)"),
            ("_ZeqRK1AS1_", "operator==(A const&, A const&)"),
            ("_ZneRK1AS1_", "operator!=(A const&, A const&)"),
            ("_ZltRK1AS1_", "operator<(A const&, A const&)"),
            ("_ZgtRK1AS1_", "operator>(A const&, A const&)"),
            ("_ZleRK1AS1_", "operator<=(A const&, A const&)"),
            ("_ZgeRK1AS1_", "operator>=(A const&, A const&)"),
            ("_ZN1AclEv", "A::operator()()"),
            ("_ZN1AixEi", "A::operator[](int)"),
            (
                "_ZlsRSoRK1A",
                "operator<<(std::basic_ostream<char, std::char_traits<char> >&, A const&)",
            ),
            (
                "_ZltIiEbRK1AS2_",
                "bool operator< <int>(A const&, A const&)",
            ),
        ];
        for (m, want) in cases {
            assert_eq!(text(m), want, "{m}");
        }
    }

    #[test]
    fn names_local_anon_abi() {
        assert_eq!(
            text("_ZN12_GLOBAL__N_13fooEv"),
            "(anonymous namespace)::foo()"
        );
        let s = itanium_symbol("_ZZ4mainE1x").unwrap();
        assert_eq!(s.text, "main::x");
        assert_eq!(s.qualified, "main::x");
        assert_eq!(text("_ZZ4mainE1x_0"), "main::x");
        assert_eq!(text("_ZZN1A1fEvE1x"), "A::f()::x");
        assert_eq!(text("_ZZ1fIiEvvE1x"), "f<int>()::x");
        assert_eq!(text("_ZZ1fvEN1B1gEv"), "f()::B::g()");
        assert_eq!(text("_ZZ1fvEs"), "f()::string literal");
        assert_eq!(text("_ZL3foov"), "foo()");
        assert_eq!(text("_Z3fooB5cxx11v"), "foo[abi:cxx11]()");
        assert_eq!(
            text("_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4sizeEv"),
            "std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char> >::size() const"
        );
        assert_eq!(
            text("_ZZ4mainENKUlvE_clEv"),
            "main::{lambda()#1}::operator()() const"
        );
        assert_eq!(
            text("_ZZ4mainENKUliE0_clEi"),
            "main::{lambda(int)#2}::operator()(int) const"
        );
        assert_eq!(ty("N1AUt_E"), "A::{unnamed type#1}");
    }

    #[test]
    fn special_names() {
        let s = itanium_symbol("_ZTV6Widget").unwrap();
        assert_eq!(s.text, "vtable for Widget");
        assert_eq!(s.qualified, "Widget");
        assert_eq!(s.special, Some(Special::Vtable));
        assert_eq!(
            itanium_symbol("_ZTI6Widget").unwrap().special,
            Some(Special::Typeinfo)
        );
        assert_eq!(text("_ZTI6Widget"), "typeinfo for Widget");
        assert_eq!(text("_ZTS6Widget"), "typeinfo name for Widget");
        assert_eq!(
            itanium_symbol("_ZTS6Widget").unwrap().special,
            Some(Special::TypeinfoName)
        );
        assert_eq!(text("_ZTT1D"), "VTT for D");
        assert_eq!(
            itanium_symbol("_ZTT1D").unwrap().special,
            Some(Special::Vtt)
        );
        let s = itanium_symbol("_ZTC1D0_1B").unwrap();
        assert_eq!(s.text, "construction vtable for B-in-D");
        assert_eq!(s.special, Some(Special::ConstructionVtable));
        assert_eq!(s.qualified, "B");
        let s = itanium_symbol("_ZThn8_N1D1fEv").unwrap();
        assert_eq!(s.text, "non-virtual thunk to D::f()");
        assert_eq!(s.special, Some(Special::Thunk));
        assert_eq!(s.qualified, "D::f");
        assert_eq!(text("_ZTv0_n24_N1D1fEv"), "virtual thunk to D::f()");
        assert_eq!(
            text("_ZTch0_h8_N1D1fEv"),
            "covariant return thunk to D::f()"
        );
        let s = itanium_symbol("_ZGVZ4mainE1x").unwrap();
        assert_eq!(s.text, "guard variable for main::x");
        assert_eq!(s.special, Some(Special::Guard));
        assert_eq!(text("_ZTH1x"), "TLS init function for x");
        assert_eq!(text("_ZTW1x"), "TLS wrapper function for x");
    }

    #[test]
    fn clone_suffixes() {
        assert_eq!(text("_Z1fv.cold"), "f() [clone .cold]");
        assert_eq!(text("_Z1fv.isra.0"), "f() [clone .isra.0]");
        assert_eq!(
            text("_Z1fv.constprop.0.isra.0"),
            "f() [clone .constprop.0] [clone .isra.0]"
        );
        let s = itanium_symbol("_ZNK3Dog5speakEv.cold").unwrap();
        assert_eq!(s.qualified, "Dog::speak");
    }

    #[test]
    fn msvc_names() {
        assert_eq!(ms(".?AVCircle@@"), "Circle");
        assert_eq!(ms("?AVCircle@@"), "Circle");
        assert_eq!(ms(".?AUPoint@@"), "Point");
        assert_eq!(ms(".?ATU@@"), "U");
        assert_eq!(ms(".?AW4Color@@"), "Color");
        assert_eq!(ms(".?AV?$Box@H@@"), "Box<int>");
        assert_eq!(ms(".?AU?$Box@H@@"), "Box<int>");
        assert_eq!(ms(".?AVInner@Outer@ns@@"), "ns::Outer::Inner");
        assert_eq!(
            ms(".?AV?$vector@HV?$allocator@H@std@@@std@@"),
            "std::vector<int, class std::allocator<int>>"
        );
        assert_eq!(
            ms(".?AV?$Box@PEAVFoo@@QEBH$0A@$0?3$0BA@@@"),
            "Box<class Foo *, int const *const, 0, -4, 16>"
        );
        assert_eq!(
            ms(".?AV?$B@AEAVFoo@@_K_N@@"),
            "B<class Foo &, unsigned __int64, bool>"
        );
        assert_eq!(
            ms(".?AV?$B@PEBVFoo@@PEAPEAH@@"),
            "B<class Foo const *, int **>"
        );
        assert_eq!(ms(".?AV?$Q@VY@@V0@@@"), "Q<class Y, class Q>");
        assert_eq!(
            ms(".?AVY@?$Q@VY@@V0@@1@"),
            "Q<class Y, class Q>::Q<class Y, class Q>::Y"
        );
        assert_eq!(ms(".?AU?$B@$$T@@"), "B<std::nullptr_t>");
        assert_eq!(ms(".?AV?$B@$$QEAH@@"), "B<int &&>");
        assert_eq!(ms(".?AV?$B@PEIAH@@"), "B<int *__restrict>");
        assert_eq!(ms(".?AV?$B@PEFAH@@"), "B<int __unaligned *>");
        assert_eq!(ms(".?AV?$B@H$$V@@"), "B<int>");
        assert_eq!(
            ms(".?AVInner@?A0x1234abcd@ns@@"),
            "ns::`anonymous namespace'::Inner"
        );
        let prims = "CDEFGHIJKMNO";
        let names = [
            "signed char",
            "char",
            "unsigned char",
            "short",
            "unsigned short",
            "int",
            "unsigned int",
            "long",
            "unsigned long",
            "float",
            "double",
            "long double",
        ];
        for (c, n) in prims.chars().zip(names) {
            assert_eq!(ms(&format!(".?AV?$B@{c}@@")), format!("B<{n}>"));
        }
        for (c, n) in [("_J", "__int64"), ("_W", "wchar_t"), ("X", "void")] {
            assert_eq!(ms(&format!(".?AV?$B@{c}@@")), format!("B<{n}>"));
        }
        assert_eq!(
            ms(".?AU?$deleter@V?$shared_ptr@$$CBD@std@@@blob@bond@@"),
            "bond::blob::deleter<class std::shared_ptr<char const>>"
        );
        assert_eq!(ms(".?AV?$B@$00@@"), "B<1>");
        assert_eq!(ms(".?AV?$B@$09@@"), "B<10>");
    }

    #[test]
    fn hostile_input_is_refused() {
        let bad = [
            "",
            "_Z",
            "_ZN",
            "_ZN3Dog",
            "_Z3fo",
            "_Z9999999999999Av",
            "_Z1fS_",
            "_Z1fS0_",
            "_Z1fSZZZZZZZZ_",
            "_Z1fT_",
            "_Z1fILi5",
            "_ZTV",
            "_Z1f\u{e9}v",
            "_Z1fv\0",
            "_Z1fvX",
            "_ZNK3Dog5speakEv.",
        ];
        for b in bad {
            assert!(itanium_symbol(b).is_none(), "{b:?}");
        }
        for b in ["", "9999999999999A", "S_", "N", "3Bo", "\u{e9}", "Pi\u{e9}"] {
            assert!(itanium_type(b).is_none(), "{b:?}");
        }
        for b in [
            "",
            ".",
            ".?A",
            ".?AV",
            ".?AVFoo@",
            ".?AV?$B@H",
            ".?AV0@@",
            ".?AVA@@x",
            ".?AV\u{e9}@@",
        ] {
            assert!(msvc_type_descriptor(b).is_none(), "{b:?}");
        }
    }

    #[test]
    fn deep_and_huge_input_is_bounded() {
        let deep = format!("_Z1f{}iv", "P".repeat(10_000));
        assert!(itanium_symbol(&deep).is_none());
        assert!(itanium_type(&"P".repeat(10_000)).is_none());
        let long = format!("_Z1f{}i", "P".repeat(MAX_INPUT_BYTES));
        assert!(itanium_symbol(&long).is_none());
        // Each parameter re-uses the previous ones: output would double each time.
        let mut m = String::from("_Z1f1AIiE");
        for k in 0..40 {
            m.push_str(&format!("1BIS{}_S{}_E", seq(k), seq(k)));
        }
        let r = itanium_symbol(&m);
        assert!(r.as_ref().is_none_or(|s| s.text.len() <= MAX_OUTPUT_BYTES));
        let nested = format!("{}i{}", "1AI".repeat(200), "E".repeat(200));
        assert!(itanium_type(&nested).is_none());
        let msdeep = format!(".?AV{}H{}", "?$B@V".repeat(100), "@@@".repeat(100));
        assert!(msvc_type_descriptor(&msdeep).is_none());
        // Back-references that double in size at every level.
        let mut msdouble = String::from(".?AV?$A@");
        for _ in 0..30 {
            msdouble.push_str("V?$A@V0@V0@");
        }
        assert!(msvc_type_descriptor(&msdouble).is_none());
        // Every prefix of a valid symbol is refused or decoded, never a panic.
        let full = "_ZNSt6vectorIiSaIiEE9push_backERKi.cold";
        for i in 0..full.len() {
            let _ = itanium_symbol(&full[..i]);
            let _ = itanium_type(&full[..i]);
        }
        let full = ".?AV?$vector@HV?$allocator@H@std@@@std@@";
        for i in 0..full.len() {
            let _ = msvc_type_descriptor(&full[..i]);
        }
    }

    /// `_Z1fDp1CI1A S_IS0_S0_E S_IS1_S1_E ... E`: every template argument is
    /// `C<previous, previous>` through substitutions, so argument `k` is a
    /// shared node whose unfolded tree has 2^k leaves, in about 11 bytes.
    fn pack_bomb(levels: usize) -> String {
        let mut m = String::from("_Z1fDp1CI1A");
        for k in 0..levels {
            m.push_str(&format!("S_IS{0}_S{0}_E", seq(k + 1)));
        }
        m.push('E');
        m
    }

    #[test]
    fn a_pack_expansion_over_shared_substitutions_is_charged() {
        // Finding 2-H2. Before the fix `find_pack` walked the unfolded tree:
        // 18 levels cost 2,097,094 visits (measured), and each level more
        // doubles that: 40 levels are about 2^43.
        for levels in [18, 40, 60] {
            let bomb = pack_bomb(levels);
            assert!(bomb.len() < 1024, "{}", bomb.len());
            FIND_PACK_VISITS.with(|visits| visits.set(0));
            let started = std::time::Instant::now();
            let outcome = itanium_symbol_checked(&bomb);
            let visits = FIND_PACK_VISITS.with(Cell::get);
            assert!(
                visits > 0,
                "the bomb must reach find_pack ({levels} levels)"
            );
            assert!(
                visits <= MAX_SYMBOL_STEPS as u64 + 1,
                "{levels} levels: {visits} visits"
            );
            assert!(started.elapsed() < std::time::Duration::from_secs(20));
            // The raw name stays the caller's, with the reason.
            assert_eq!(outcome, Err(NotDemangled::Budget), "{levels} levels");
            assert_eq!(NotDemangled::Budget.reason(), "not demangled: budget");
            assert!(itanium_symbol(&bomb).is_none());
        }
        // A small pack over shared arguments is still decoded, and malformed
        // input is not reported as a bound.
        assert!(itanium_symbol_checked(&pack_bomb(3)).is_ok());
        assert_eq!(
            itanium_symbol_checked("_Z1fDp"),
            Err(NotDemangled::Undecoded)
        );
        assert_eq!(
            itanium_type_checked(&"P".repeat(MAX_INPUT_BYTES + 1)),
            Err(NotDemangled::Budget)
        );
    }

    #[test]
    fn one_symbol_has_one_work_limit_across_its_parameters() {
        // Finding 2-L11: each parameter used to print with a fresh limit.
        // The call's counter runs across the full text, the qualified name,
        // the scope and every parameter.
        assert!(itanium_symbol_checked("_ZN3Dog5speakEv").is_ok());
        let none = SYMBOL_STEPS.with(Cell::get);
        assert!(itanium_symbol_checked("_ZN3Dog5speakEiiii").is_ok());
        let four = SYMBOL_STEPS.with(Cell::get);
        assert!(four >= none + 8, "{none} steps, then {four}");
        // A printer started when the call's limit is spent stops at once,
        // and the stop is reported as a bound.
        begin_call();
        SYMBOL_STEPS.with(|steps| steps.set(MAX_SYMBOL_STEPS));
        let mut printer = Printer::new(None);
        assert!(!printer.charge());
        assert!(printer.finish().is_none());
        assert_eq!(NotDemangled::of_this_call(), NotDemangled::Budget);
    }

    /// `_ZcvT_ IT_ IT_ .. E E .. v`: a conversion operator to a template
    /// parameter whose arguments hold the same again, `levels` deep. Each
    /// level is read ahead for a template template parameter and given up.
    fn conversion_bomb(levels: usize) -> String {
        format!("_ZcvT_{}{}v", "IT_".repeat(levels), "E".repeat(levels))
    }

    #[test]
    fn a_conversion_operator_s_arguments_are_read_ahead_once_a_position() {
        // Reading ahead at every visit doubled the work a level: 16 levels
        // (a name of 71 bytes) took 2^16 readings, 2.8 ms in a release
        // build, and 20,000 such names in a table did not finish in five
        // minutes. With the note the work grows with the square of the
        // depth, and the depth is bounded.
        let mut costs = Vec::new();
        for levels in [1, 2, 4, 8, 16, 32, 48, 60] {
            let bomb = conversion_bomb(levels);
            let before = units_done();
            let outcome = itanium_symbol_checked(&bomb);
            let cost = units_done() - before;
            let levels = levels as u64;
            assert!(
                cost <= 8 * levels * levels + 64,
                "{levels} levels: {cost} units"
            );
            // `c++filt` refuses these names too (the operator's type has
            // no template argument to stand for); the deeper ones reach
            // the parser's depth.
            assert!(outcome.is_err(), "{levels} levels");
            if levels <= 16 {
                assert_eq!(outcome, Err(NotDemangled::Undecoded), "{levels} levels");
            }
            costs.push(cost);
        }
        // The reviewer's name, and what it cost before: more than 2^16.
        let reviewed = conversion_bomb(16);
        assert_eq!(
            reviewed,
            format!("_ZcvT_{}{}v", "IT_".repeat(16), "E".repeat(16))
        );
        let before = units_done();
        let _ = itanium_shown_name(&reviewed, &mut Work::new(u64::MAX));
        assert!(units_done() - before < 2_500, "{}", units_done() - before);
        READ_AHEAD_EVERY_VISIT.with(|every| every.set(true));
        let before = units_done();
        let _ = itanium_symbol_checked(&conversion_bomb(12));
        let every_visit = units_done() - before;
        READ_AHEAD_EVERY_VISIT.with(|every| every.set(false));
        assert!(every_visit > 4_096, "{every_visit}");
    }

    #[test]
    fn the_read_ahead_note_changes_no_decoding() {
        // Conversion operators `c++filt` decodes, as before.
        for (mangled, text) in [
            ("_ZN1AcvT_IiEEv", "A::operator int<int>()"),
            ("_ZN1AcviEv", "A::operator int()"),
            ("_ZcvT_IiEv", "operator int<int>()"),
            ("_ZN1AcvT_IJiEEIiEEv", "A::operator int<int><int>()"),
        ] {
            assert_eq!(
                itanium_symbol(mangled).map(|symbol| symbol.text).as_deref(),
                Some(text),
                "{mangled}"
            );
        }
        // And every name made of the pieces the read-ahead meets decodes
        // to the same text, or is refused alike, with and without the
        // note. Names of up to ten pieces: without the note the worst of
        // them is read 2^10 times, within the bounds every name has.
        let pieces = [
            "cv", "T_", "T0_", "I", "E", "J", "i", "1A", "N", "S_", "S0_", "v", "P", "K", "Dp",
            "L", "X", "sr", "ix", "cl",
        ];
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut decoded = 0;
        for round in 0..30_000 {
            let mut name = String::from(if round % 3 == 0 { "_ZN1Acv" } else { "_Zcv" });
            let length = 1 + (state % 10) as usize;
            for _ in 0..length {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                name.push_str(pieces[(state % pieces.len() as u64) as usize]);
            }
            let noted = itanium_symbol_checked(&name);
            READ_AHEAD_EVERY_VISIT.with(|every| every.set(true));
            let every_visit = itanium_symbol_checked(&name);
            READ_AHEAD_EVERY_VISIT.with(|every| every.set(false));
            assert_eq!(noted, every_visit, "{name}");
            decoded += usize::from(noted.is_ok());
        }
        assert!(decoded > 100, "{decoded}");
    }

    #[test]
    fn a_group_s_work_is_a_hard_bound_on_the_parser_and_the_printer() {
        // Names that are costly to parse, to print, or both, and names
        // that are refused only after much work.
        let many_arguments = format!("_Z1fI{}Evv", "i".repeat(3000));
        let long_name = format!("_ZN{}E", "1000".to_owned() + &"a".repeat(1000));
        let pointers = format!("_Z1f{}i", "P".repeat(60));
        let malformed = format!("_Z1fI{}", "1A".repeat(1500));
        let mut names = vec![
            pack_bomb(40),
            pack_bomb(8),
            conversion_bomb(60),
            many_arguments,
            long_name,
            pointers,
            malformed,
        ];
        names.extend(
            crate::symbols::ITANIUM_TABLE
                .iter()
                .map(|(name, _)| (*name).to_owned()),
        );
        let mut stopped = 0;
        for limit in [0, 1, 15, 16, 17, 40, 64, 100, 333, 1_000, 10_000, 100_000] {
            for name in &names {
                let free = itanium_shown_name(name, &mut Work::new(u64::MAX));
                let mut work = Work::new(limit);
                let before = units_done();
                let outcome = itanium_shown_name(name, &mut work);
                let done = units_done() - before;
                let taken = limit - work.left();
                // The decoder did no more than the work allowed, and the
                // work was charged all it did.
                assert!(done <= limit, "{name}: {done} units of {limit}");
                assert!(
                    taken <= limit && taken >= done,
                    "{name}: {taken} of {limit}"
                );
                match &outcome {
                    // Within the work the answer is the one without it.
                    Ok(_) => assert_eq!(outcome, free, "{name} within {limit}"),
                    Err(_) if work.cut_short() => {
                        assert_eq!(outcome, Err(NotDemangled::Budget), "{name}");
                        assert_eq!(work.cuts(), 1);
                        stopped += 1;
                    }
                    // Refused on its own account: the same answer.
                    Err(_) => assert_eq!(outcome, free, "{name} within {limit}"),
                }
                // A name the work stopped takes all of it, or was not
                // started for want of its own bytes.
                if work.cut_short() {
                    assert!(
                        work.left() == 0 || limit <= Work::CALL + name.len() as u64,
                        "{name}: {} left of {limit}",
                        work.left()
                    );
                }
            }
        }
        assert!(stopped > 1_000, "{stopped}");
        // The same holds for the other calls a group's work bounds.
        for name in &names {
            for limit in [100, 2_000] {
                let mut work = Work::new(limit);
                let before = units_done();
                let _ = itanium_symbol_within(name, &mut work);
                let _ = itanium_type_within(&name[2..], &mut work);
                assert!(units_done() - before <= limit, "{name}");
            }
        }
    }

    #[test]
    fn a_name_the_parser_dies_in_is_charged_and_counted() {
        // Before, only the printer's steps were limited by a group's work:
        // a name refused in the parser spent up to 32,768 nodes whatever
        // was left, and never counted as a name the work had stopped.
        let costly = format!("_Z1fI{}", "1A".repeat(1500));
        let alone = {
            let before = units_done();
            assert_eq!(
                itanium_symbol_checked(&costly),
                Err(NotDemangled::Undecoded)
            );
            units_done() - before
        };
        assert!(alone > 1_000, "{alone}");
        // Enough for the name's bytes and a part of its parse.
        let mut work = Work::new(4_000);
        let before = units_done();
        for round in 0..1_000 {
            assert_eq!(
                itanium_shown_name(&costly, &mut work),
                Err(NotDemangled::Budget)
            );
            if round == 0 {
                // Stopped in the parser, which had begun.
                assert!(units_done() - before > 500, "{}", units_done() - before);
                assert_eq!(work.left(), 0);
            }
        }
        assert!(units_done() - before <= 4_000);
        assert_eq!(work.cuts(), 1_000);
    }

    fn seq(k: usize) -> String {
        if k == 0 {
            String::new()
        } else {
            let mut v = k - 1;
            let digits = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
            let mut s = Vec::new();
            loop {
                s.push(digits[v % 36]);
                v /= 36;
                if v == 0 {
                    break;
                }
            }
            s.reverse();
            String::from_utf8(s).unwrap_or_default()
        }
    }

    #[test]
    fn byte_soup_never_panics() {
        // A small deterministic generator over the mangling alphabet.
        let alphabet = b"_ZNKSEIJLTDCdvicPRAOMFrVKt0123456789abcdgsnB.@?$";
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..20_000 {
            let mut s = String::from("_Z");
            let len = (state % 40) as usize;
            for _ in 0..len {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                s.push(alphabet[(state % alphabet.len() as u64) as usize] as char);
            }
            if let Some(sym) = itanium_symbol(&s) {
                assert!(sym.text.len() <= MAX_OUTPUT_BYTES);
            }
            let _ = itanium_type(&s[2..]);
            let _ = msvc_type_descriptor(&s[2..]);
        }
    }
}
