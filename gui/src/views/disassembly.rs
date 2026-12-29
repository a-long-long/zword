// theme-lint: 0
//! The disassembly pane: observed instructions and their original bytes,
//! from the saved graph behind the decompilation, in IDA-style columns.
//!
//! Each row is `address  bytes  mnemonic operands  ; comment`. The byte
//! column is as wide as the function's widest encoding (capped, with `+`
//! for longer ones). Operands are tokenised: registers, immediates and
//! branch or memory targets get their own colours, and targets are links.
//! PC-relative (`$+0x…`) and absolute targets are resolved to addresses and
//! then to names through [`ListingContext::names`]; a target without a name
//! inside the function reads `loc_…`.
//!
//! Label rows (`loc_…:`) start every basic block, the entry block carries
//! the function's name and a ▶ marker, a 1px rule separates blocks and a
//! stronger rule starts a chunk that is not contiguous with the previous
//! one. Block starts and chunks come from the saved control-flow graph
//! (inferred); the address, bytes and instruction text are observed.
//!
//! Resting the pointer on a data target (a global the instruction reads,
//! writes or takes the address of) shows its facts card, as the Globals
//! view does. Copy Function in the item menu copies the listing as shown.

use std::collections::HashSet;
use std::ops::{Range, RangeInclusive};
use std::sync::Arc;

use egui::text::{CCursor, LayoutJob, TextFormat};
use egui::{
    Color32, CursorIcon, FontId, Id, Label, Rect, Response, Role, Sense, Stroke, Ui, WidgetInfo,
    pos2, vec2,
};

use super::global_card::{self, Hovered, Owner};
use super::{autoscroll, find, style};
use crate::item_menu::{ItemAction, ItemTarget, code_item_menu};
use crate::mcp::tools::Instruction;
use crate::model::FunctionView;
use crate::theme::{palette, text, tokens, widgets};
use crate::worker::{DisasmSource, ExactInstructionReply};

/// What the user did in the listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DisasmAction {
    /// A row was clicked (or right-clicked, before its menu opens).
    SelectInstruction(u64),
    /// A target was followed: a double-click on a link, or Follow in a
    /// row's menu.
    Follow(u64),
    /// Another entry of the item menu, for the caller to carry out.
    Item(ItemAction, ItemTarget),
}

/// What the listing knows beyond the instructions: names for addresses,
/// comments and display options. [`ListingContext::default`] has no names
/// or comments and shows the bytes.
pub struct ListingContext<'a> {
    /// The name at an address (function, symbol, global, user label).
    pub names: &'a dyn Fn(u64) -> Option<String>,
    /// The comment at an instruction's address, drawn at the line end.
    pub comments: &'a dyn Fn(u64) -> Option<String>,
    /// Whether the byte column is shown.
    pub show_bytes: bool,
    /// Hex digits of the address column (the binary's width); computed
    /// from the listing's highest address when unknown.
    pub addr_width: Option<usize>,
}

fn nothing(_: u64) -> Option<String> {
    None
}

impl Default for ListingContext<'_> {
    fn default() -> Self {
        Self {
            names: &nothing,
            comments: &nothing,
            show_bytes: true,
            addr_width: None,
        }
    }
}

/// The widest byte column, in characters: eight spaced bytes.
pub const BYTES_CAP: usize = 23;
/// A narrow pane cuts the byte column down to this (four spaced bytes).
pub const BYTES_MIN: usize = 11;
/// Characters the operands keep before a narrow pane cuts the bytes.
const OPERAND_ROOM: usize = 24;
/// The mnemonic column never pads past this many characters.
const MNEMONIC_CAP: usize = 7;
/// The ▶ entry marker's gutter, in characters.
const GUTTER: usize = 2;
/// Spaces between columns.
const GAP: &str = "  ";
/// Between the facts of the header.
const SEPARATOR: &str = "·";

// ---- Header ----------------------------------------------------------------

/// "▲ 40 warnings".
fn warnings_text(view: &FunctionView) -> String {
    format!(
        "{} {}",
        text::WARN_GLYPH,
        text::counted(view.disasm_warnings.len(), "warning", "warnings")
    )
}

/// The header's warning count: the first warnings on hover, a click shows
/// or hides the list under the header.
fn warnings_label(ui: &mut Ui, view: &FunctionView, open: bool) -> Response {
    ui.add(
        Label::new(text::caption(warnings_text(view)).color(palette().warn)).sense(Sense::click()),
    )
    .on_hover_cursor(CursorIcon::PointingHand)
    .on_hover_ui(|ui| {
        for warning in view.disasm_warnings.iter().take(12) {
            ui.label(text::caption(warning).color(palette().warn));
        }
        if view.disasm_warnings.len() > 12 {
            ui.label(text::caption(text::counted(
                view.disasm_warnings.len() - 12,
                "more warning",
                "more warnings",
            )));
        }
        ui.label(text::caption(if open {
            "Click to hide the list."
        } else {
            "Click to show the list under the header."
        }));
    })
}

/// The listing's pane header, as the other panes draw theirs (HEADER
/// title, CAPTION facts joined by " · ", a 1px rule): what the bytes are,
/// where the function's extent comes from, the count and any warnings
/// (a click lists them under the header).
pub fn header(ui: &mut Ui, view: &FunctionView) {
    let warnings_id = ui.scope_id().with(("disasm-warnings-open", view.address));
    let mut open = ui.data(|d| d.get_temp::<bool>(warnings_id).unwrap_or(false));
    let width = ui.available_width();
    let mut own_line = false;
    ui.allocate_ui_with_layout(
        vec2(width, tokens::HEADER_H),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_min_size(vec2(width, tokens::HEADER_H));
            let title = ui.label(text::header("Disassembly"));
            if view.disasm_loading {
                ui.spinner();
            }
            // A narrow pane drops the facts that do not fit, last first,
            // to the title's hover, rather than cutting them at the edge.
            let mut dropped: Vec<&str> = Vec::new();
            let fits = |ui: &mut Ui, fact: &str, dotted: bool| {
                let caption = crate::theme::fonts::caption();
                let mut need = ui.fonts_mut(|f| {
                    f.layout_no_wrap(fact.to_owned(), caption.clone(), palette().text)
                        .size()
                        .x
                }) + ui.spacing().item_spacing.x;
                if dotted {
                    need += ui.fonts_mut(|f| {
                        f.layout_no_wrap(SEPARATOR.to_owned(), caption, palette().text)
                            .size()
                            .x
                    }) + ui.spacing().item_spacing.x;
                }
                ui.available_width() >= need
            };
            let dot = |ui: &mut Ui| {
                ui.label(text::caption(SEPARATOR).color(palette().text_muted));
            };
            const OBSERVED: &str = "Observed bytes";
            const SAVED: &str = "Saved graph";
            let linear = if crate::i18n::is_chinese() {
                format!("{} 线性解码", text::WARN_GLYPH)
            } else {
                format!("{} Linear decode", text::WARN_GLYPH)
            };
            let count = instruction_count(view.instructions.len());
            let observed = fits(ui, OBSERVED, false);
            if observed {
                ui.label(text::caption(OBSERVED).color(palette().observed));
            } else {
                dropped.push(OBSERVED);
            }
            match view.disasm_source {
                Some(DisasmSource::PinnedGraph) if observed && fits(ui, SAVED, true) => {
                    dot(ui);
                    ui.label(text::caption(SAVED)).on_hover_text(
                        "Function membership is inferred from the saved control-flow graph.",
                    );
                }
                Some(DisasmSource::PinnedGraph) => dropped.push(SAVED),
                Some(DisasmSource::Linear) if observed && fits(ui, &linear, true) => {
                    dot(ui);
                    ui.label(text::caption(&linear).color(palette().warn))
                        .on_hover_text(
                            "No saved graph. Linear decoding may include data or neighbouring functions.",
                        );
                }
                Some(DisasmSource::Linear) => dropped.push(&linear),
                None => {}
            }
            if !view.instructions.is_empty() {
                if dropped.is_empty() && fits(ui, &count, true) {
                    dot(ui);
                    ui.label(text::caption(&count));
                } else {
                    dropped.push(&count);
                }
            }
            if !dropped.is_empty() {
                title.on_hover_text(dropped.join(" · "));
            }
            if !view.disasm_warnings.is_empty() {
                // A narrow pane puts the warnings on a line of their own
                // rather than cutting them at the edge.
                let need = ui.fonts_mut(|f| {
                    f.layout_no_wrap(
                        warnings_text(view),
                        crate::theme::fonts::caption(),
                        palette().warn,
                    )
                    .size()
                    .x
                }) + 3.0 * ui.spacing().item_spacing.x
                    + tokens::S4;
                if ui.available_width() >= need {
                    dot(ui);
                    if warnings_label(ui, view, open).clicked() {
                        open = !open;
                    }
                } else {
                    own_line = true;
                }
            }
        },
    );
    if own_line && warnings_label(ui, view, open).clicked() {
        open = !open;
    }
    widgets::rule(ui);
    ui.data_mut(|d| d.insert_temp(warnings_id, open));
    if open && !view.disasm_warnings.is_empty() {
        egui::ScrollArea::vertical()
            .id_salt("disasm-warnings")
            .max_height(tokens::ROW * 6.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for warning in &view.disasm_warnings {
                    ui.label(
                        text::caption(format!("{} {warning}", text::WARN_GLYPH))
                            .color(palette().warn),
                    );
                }
            });
    }
    if let Some(error) = &view.disasm_error {
        let error = text::error_text(error);
        let response = ui.label(text::caption(&error.message).color(palette().bad));
        if let Some(detail) = error.detail {
            response.on_hover_text(detail);
        }
    }
    citation_evidence(ui, view);
}

/// The offset that shows listing row `row` a third of the way down a
/// view `height` tall, at a whole row: the top row is never left partly
/// hidden under the header (a function's label and first instruction
/// stay whole when the target is near the top).
fn scroll_target(row: usize, row_height: f32, height: f32) -> f32 {
    if row_height <= 0.0 {
        return 0.0;
    }
    let target = (row as f32 * row_height - height / 3.0).max(0.0);
    (target / row_height).floor() * row_height
}

/// "1 instruction", "33 instructions".
pub fn instruction_count(n: usize) -> String {
    text::counted(n, "instruction", "instructions")
}

// ---- Operand tokens --------------------------------------------------------

/// What a piece of an instruction's text is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    Mnemonic,
    Register,
    Immediate,
    /// A branch, call or memory target, resolved to an address.
    Target(u64),
    /// Size and pointer words, shifts, extends and condition codes.
    Word,
    /// Any other identifier (a symbol the engine already named).
    Name,
    Punct,
    Space,
}

/// One piece of an instruction's text, with the text as it was written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Token {
    pub text: String,
    pub kind: TokenKind,
}

impl Token {
    fn new(text: impl Into<String>, kind: TokenKind) -> Self {
        Self {
            text: text.into(),
            kind,
        }
    }
}

const PREFIXES: &[&str] = &[
    "rep", "repe", "repz", "repne", "repnz", "lock", "xacquire", "xrelease", "bnd", "notrack",
];

/// Split an instruction into its mnemonic (with any x86 prefix) and its
/// operands.
pub fn split_mnemonic(text: &str) -> (&str, &str) {
    let text = text.trim();
    let mut end = text.find(char::is_whitespace).unwrap_or(text.len());
    if PREFIXES.contains(&text[..end].to_ascii_lowercase().as_str()) {
        let rest = text[end..].trim_start();
        let skip = text.len() - rest.len();
        if let Some(next) = rest.find(char::is_whitespace) {
            end = skip + next;
        } else if !rest.is_empty() {
            end = text.len();
        }
    }
    (&text[..end], text[end..].trim_start())
}

/// Whether a mnemonic transfers control to its operand (so a bare number
/// operand is an address).
pub fn is_branch(mnemonic: &str) -> bool {
    let m = mnemonic.to_ascii_lowercase();
    let m = m.rsplit(' ').next().unwrap_or(&m);
    m.starts_with('j')
        || m.starts_with("call")
        || m.starts_with("loop")
        || m.starts_with("b.")
        || m.starts_with("bc.")
        || matches!(
            m,
            "b" | "bl"
                | "blx"
                | "bx"
                | "cbz"
                | "cbnz"
                | "tbz"
                | "tbnz"
                | "bal"
                | "beq"
                | "bne"
                | "bgt"
                | "blt"
                | "bge"
                | "ble"
                | "bgtz"
                | "bltz"
                | "bgez"
                | "blez"
                | "beqz"
                | "bnez"
        )
}

const X86_REGISTERS: &[&str] = &[
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "rip", "eax", "ebx", "ecx", "edx",
    "esi", "edi", "ebp", "esp", "eip", "ax", "bx", "cx", "dx", "si", "di", "bp", "ip", "al", "bl",
    "cl", "dl", "ah", "bh", "ch", "dh", "sil", "dil", "bpl", "spl", "cs", "ds", "es", "fs", "gs",
    "ss", "st", "eflags", "rflags",
];
const OTHER_REGISTERS: &[&str] = &[
    "sp", "wsp", "xzr", "wzr", "lr", "fp", "pc", "nzcv", "fpcr", "fpsr", "ip0", "ip1", "zero",
    "ra", "gp", "tp", "at",
];
/// Numbered register families: a prefix and up to two digits.
const REGISTER_FAMILIES: &[&str] = &[
    "xmm", "ymm", "zmm", "mm", "cr", "dr", "st", "x", "w", "b", "h", "s", "d", "q", "v", "z", "p",
    "r", "k", "f", "a", "t",
];
const WORDS: &[&str] = &[
    "byte", "word", "dword", "qword", "tbyte", "oword", "xmmword", "ymmword", "zmmword", "ptr",
    "short", "near", "far", "offset", "lsl", "lsr", "asr", "ror", "msl", "uxtb", "uxth", "uxtw",
    "uxtx", "sxtb", "sxth", "sxtw", "sxtx", "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs",
    "vc", "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
];

/// Whether an identifier names a register (x86, AArch64, ARM, RISC-V,
/// MIPS). A vector arrangement (`v0.16b`) counts by its register.
pub fn is_register(word: &str) -> bool {
    let lower = word.to_ascii_lowercase();
    let base = lower.split('.').next().unwrap_or(&lower);
    if X86_REGISTERS.contains(&base) || OTHER_REGISTERS.contains(&base) {
        return true;
    }
    REGISTER_FAMILIES.iter().any(|family| {
        base.strip_prefix(family).is_some_and(|rest| {
            // r8d, r12w, r9b: the x86 extended registers' sub-registers.
            let digits = if *family == "r" {
                rest.trim_end_matches(['d', 'w', 'b', 'l'])
            } else {
                rest
            };
            (1..=2).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit())
        })
    })
}

/// The value of a number as an instruction writes it: `#0x60`, `#-0x10`,
/// `0x1f`, `40h`, `0000000140001060h`, `12`.
pub fn parse_number(token: &str) -> Option<i128> {
    let token = token.trim_start_matches('#');
    let (negative, digits) = match token.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, token.strip_prefix('+').unwrap_or(token)),
    };
    let value = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        i128::from_str_radix(hex, 16).ok()?
    } else if let Some(hex) = digits
        .strip_suffix('h')
        .or_else(|| digits.strip_suffix('H'))
        .filter(|hex| hex.starts_with(|c: char| c.is_ascii_digit()))
    {
        i128::from_str_radix(hex, 16).ok()?
    } else {
        digits.parse::<i128>().ok()?
    };
    Some(if negative { -value } else { value })
}

fn offset_from(base: u64, delta: i128) -> u64 {
    (i128::from(base) + delta) as u64
}

/// Tokenise one instruction at `address`. `$±0x…` operands are resolved
/// against the instruction's address (`adrp` against its page); a bare
/// number operand of a branch, and an absolute memory operand (`[…h]`),
/// become targets.
pub fn tokenize(address: u64, text: &str) -> Vec<Token> {
    let (mnemonic, operands) = split_mnemonic(text);
    let mut tokens = vec![Token::new(mnemonic, TokenKind::Mnemonic)];
    if operands.is_empty() {
        return tokens;
    }
    tokens.push(Token::new(" ", TokenKind::Space));
    let branch = is_branch(mnemonic);
    let page = mnemonic.eq_ignore_ascii_case("adrp");
    let chars: Vec<char> = operands.chars().collect();
    let mut depth = 0usize;
    let mut bracket_start: Vec<usize> = Vec::new();
    let mut i = 0;
    let take = |i: &mut usize, pred: &dyn Fn(char) -> bool| {
        let start = *i;
        while *i < chars.len() && pred(chars[*i]) {
            *i += 1;
        }
        chars[start..*i].iter().collect::<String>()
    };
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            take(&mut i, &|c| c.is_whitespace());
            if !matches!(tokens.last(), Some(t) if t.kind == TokenKind::Space) {
                tokens.push(Token::new(" ", TokenKind::Space));
            }
        } else if c == ',' {
            i += 1;
            tokens.push(Token::new(",", TokenKind::Punct));
            if chars.get(i).is_some_and(|c| !c.is_whitespace()) {
                tokens.push(Token::new(" ", TokenKind::Space));
            }
        } else if c == '$' && matches!(chars.get(i + 1), Some('+' | '-')) {
            let start = i;
            i += 2;
            take(&mut i, &|c| c.is_ascii_alphanumeric());
            let written: String = chars[start..i].iter().collect();
            match parse_number(&written[1..]) {
                Some(delta) => {
                    let base = if page { address & !0xfff } else { address };
                    tokens.push(Token::new(
                        written,
                        TokenKind::Target(offset_from(base, delta)),
                    ));
                }
                None => tokens.push(Token::new(written, TokenKind::Name)),
            }
        } else if c == '#' || c.is_ascii_digit() {
            let start = i;
            i += 1;
            if c == '#' && matches!(chars.get(i), Some('-' | '+')) {
                i += 1;
            }
            take(&mut i, &|c| {
                c.is_ascii_alphanumeric() || c == '.' || c == '_'
            });
            let written: String = chars[start..i].iter().collect();
            let kind = match parse_number(&written) {
                Some(value) if branch && depth == 0 && c != '#' && value >= 0 => {
                    TokenKind::Target(value as u64)
                }
                _ => TokenKind::Immediate,
            };
            tokens.push(Token::new(written, kind));
        } else if c.is_alphabetic() || c == '_' || c == '.' || c == '@' || c == '?' {
            let word = take(&mut i, &|c| {
                c.is_alphanumeric() || matches!(c, '_' | '.' | '@' | '?' | '$')
            });
            let lower = word.to_ascii_lowercase();
            let kind = if is_register(&word) {
                TokenKind::Register
            } else if WORDS.contains(&lower.as_str()) {
                TokenKind::Word
            } else {
                TokenKind::Name
            };
            tokens.push(Token::new(word, kind));
        } else {
            i += 1;
            match c {
                '[' => {
                    depth += 1;
                    bracket_start.push(tokens.len());
                }
                ']' => {
                    depth = depth.saturating_sub(1);
                    if let Some(start) = bracket_start.pop() {
                        absolute_memory(&mut tokens[start..]);
                    }
                }
                _ => {}
            }
            tokens.push(Token::new(c.to_string(), TokenKind::Punct));
        }
    }
    tokens
}

/// `[140005000h]`: a bracket holding only a large number (and no segment
/// override, so `gs:[30h]` stays an offset) is an absolute address.
fn absolute_memory(inside: &mut [Token]) {
    // inside[0] is the '['.
    let Some((open, rest)) = inside.split_first_mut() else {
        return;
    };
    if open.text != "[" {
        return;
    }
    let mut numbers = rest.iter_mut().filter(|t| t.kind != TokenKind::Space);
    if let (Some(only), None) = (numbers.next(), numbers.next())
        && only.kind == TokenKind::Immediate
        && !only.text.starts_with('#')
        && let Some(value) = parse_number(&only.text)
        && value >= 0x10000
    {
        only.kind = TokenKind::Target(value as u64);
    }
}

// ---- The listing model -----------------------------------------------------

/// A row of the listing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    /// A label before the instruction at `index`: a block start, the entry,
    /// or the start of a chunk.
    Label {
        index: usize,
        address: u64,
        entry: bool,
        /// Not contiguous with the previous instruction, or before the
        /// entry's run: a chunk of the function elsewhere.
        chunk: bool,
    },
    Instruction(usize),
}

impl Row {
    /// The instruction the row belongs to (a label's is the one it starts).
    pub fn index(self) -> usize {
        match self {
            Row::Label { index, .. } | Row::Instruction(index) => index,
        }
    }
}

/// Everything about a function's listing that does not change per frame.
#[derive(Debug, Default)]
pub struct Listing {
    pub entry: u64,
    pub rows: Vec<Row>,
    /// The row of each instruction.
    pub instruction_rows: Vec<usize>,
    pub tokens: Vec<Vec<Token>>,
    blocks: HashSet<u64>,
    /// Characters of the widest byte cell (spaced), capped at
    /// [`BYTES_CAP`].
    pub bytes_chars: usize,
    pub mnemonic_chars: usize,
    pub addr_width: usize,
    /// The longest row in characters, with targets as written (names can
    /// make rows longer; the extent only grows).
    pub max_chars: usize,
}

impl Listing {
    pub fn build(instructions: &[Instruction], entry: u64) -> Listing {
        let max_address = instructions
            .iter()
            .map(|i| i.address.saturating_add(i.size.max(1) - 1))
            .max()
            .unwrap_or(entry);
        let widest = instructions
            .iter()
            .map(|i| style::spaced_bytes(&i.bytes).len())
            .max()
            .unwrap_or(0);
        let tokens: Vec<Vec<Token>> = instructions
            .iter()
            .map(|i| tokenize(i.address, &i.text))
            .collect();
        let mnemonic_chars = tokens
            .iter()
            .map(|t| t[0].text.chars().count())
            .max()
            .unwrap_or(0)
            .clamp(4, MNEMONIC_CAP);
        let blocks: HashSet<u64> = instructions.iter().filter_map(|i| i.block).collect();
        // The run of contiguous instructions holding the entry is the
        // function's body; other runs are chunks.
        let mut run_of = Vec::with_capacity(instructions.len());
        let mut run = 0usize;
        for (index, ins) in instructions.iter().enumerate() {
            if index > 0 {
                let prev = &instructions[index - 1];
                if prev.address.saturating_add(prev.size) != ins.address {
                    run += 1;
                }
            }
            run_of.push(run);
        }
        let entry_run = instructions
            .iter()
            .position(|i| i.address == entry)
            .map(|index| run_of[index]);
        let mut rows = Vec::with_capacity(instructions.len() + blocks.len());
        let mut instruction_rows = Vec::with_capacity(instructions.len());
        for (index, ins) in instructions.iter().enumerate() {
            let starts_run = index == 0 || run_of[index] != run_of[index - 1];
            let is_entry = ins.address == entry;
            let block_start = ins.block == Some(ins.address);
            if block_start || is_entry || starts_run {
                rows.push(Row::Label {
                    index,
                    address: ins.address,
                    entry: is_entry,
                    chunk: starts_run && entry_run.is_some_and(|run| run != run_of[index]),
                });
            }
            instruction_rows.push(rows.len());
            rows.push(Row::Instruction(index));
        }
        let mut listing = Listing {
            entry,
            rows,
            instruction_rows,
            tokens,
            blocks,
            bytes_chars: widest.min(BYTES_CAP),
            mnemonic_chars,
            addr_width: text::addr_width(max_address),
            max_chars: 0,
        };
        listing.max_chars = (0..instructions.len())
            .map(|index| listing.base_chars(index))
            .max()
            .unwrap_or(0);
        listing
    }

    /// Characters of an instruction row with targets as written.
    fn base_chars(&self, index: usize) -> usize {
        let operands: usize = self.tokens[index][1..]
            .iter()
            .map(|t| t.text.chars().count())
            .sum();
        self.addr_width
            + GAP.len()
            + self.bytes_chars
            + GAP.len()
            + self
                .mnemonic_chars
                .max(self.tokens[index][0].text.chars().count())
            + operands
    }

    pub fn is_block(&self, address: u64) -> bool {
        self.blocks.contains(&address) || address == self.entry
    }

    /// How a target reads: its name, else the entry's `sub_…` or a block's
    /// `loc_…` inside this function, else its address.
    pub fn target_label(&self, target: u64, context: &ListingContext) -> String {
        if let Some(name) = (context.names)(target) {
            return name;
        }
        if target == self.entry {
            format!("sub_{target:x}")
        } else if self.blocks.contains(&target) {
            format!("loc_{target:x}")
        } else {
            text::addr(target)
        }
    }

    /// The first target of an instruction, if it has one.
    pub fn target_of(&self, index: usize) -> Option<u64> {
        self.tokens[index].iter().find_map(|t| match t.kind {
            TokenKind::Target(target) => Some(target),
            _ => None,
        })
    }
}

/// The byte cell: spaced bytes, cut to whole bytes with a trailing `+` when
/// longer than the column cap ([`BYTES_CAP`]).
pub fn bytes_cell(hex: &str) -> String {
    bytes_cell_within(hex, BYTES_CAP)
}

/// [`bytes_cell`] for a column of `width` characters (a narrow pane gives
/// the operands room first).
pub fn bytes_cell_within(hex: &str, width: usize) -> String {
    let spaced = style::spaced_bytes(hex);
    if spaced.len() <= width {
        return spaced;
    }
    // Whole bytes ("xx" plus a space each) that leave room for the '+'.
    let keep = (width / 3).max(1);
    format!("{}+", &spaced[..keep * 3 - 1])
}

/// The byte column for a pane `available` characters wide: the listing's
/// width, narrowed (never below [`BYTES_MIN`]) so that the operands keep
/// [`OPERAND_ROOM`] characters.
fn fit_bytes_column(listing_bytes: usize, other_chars: usize, available: usize) -> usize {
    let room = available.saturating_sub(other_chars + OPERAND_ROOM);
    listing_bytes.min(room.max(BYTES_MIN))
}

#[derive(Clone)]
struct ListingCache {
    signature: (u64, usize, u64, u64, usize),
    listing: Arc<Listing>,
    /// The widest row seen so far, in points; never shrinks for one
    /// listing, so scrolling does not move the horizontal extent.
    extent: f32,
}

fn signature(view: &FunctionView) -> (u64, usize, u64, u64, usize) {
    (
        view.address,
        view.instructions.len(),
        view.instructions.first().map_or(0, |i| i.address),
        view.instructions.last().map_or(0, |i| i.address),
        // A new reply for the same range (another binary at the same
        // address, a re-read after analysis) is a new listing.
        view.instructions.as_ptr() as usize,
    )
}

// ---- Painting --------------------------------------------------------------

/// Column widths for one frame: the listing's, adjusted by the context.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Columns {
    addr_width: usize,
    /// None when the byte column is hidden.
    bytes_chars: Option<usize>,
    mnemonic_chars: usize,
}

impl Columns {
    /// The columns for a pane `available` characters wide.
    fn new(listing: &Listing, context: &ListingContext, available: usize) -> Self {
        let addr_width = context.addr_width.unwrap_or(listing.addr_width);
        let others = addr_width + 2 * GAP.len() + listing.mnemonic_chars + 1;
        Self {
            addr_width,
            bytes_chars: context
                .show_bytes
                .then(|| fit_bytes_column(listing.bytes_chars, others, available)),
            mnemonic_chars: listing.mnemonic_chars,
        }
    }

    /// The listing's longest row with these columns, in characters.
    fn max_chars(&self, listing: &Listing) -> usize {
        let mut chars = listing.max_chars + self.addr_width;
        chars = chars.saturating_sub(listing.addr_width);
        chars = match self.bytes_chars {
            Some(width) => chars + width,
            None => chars + GAP.len(),
        };
        chars.saturating_sub(listing.bytes_chars + GAP.len())
    }
}

struct Fonts {
    code: FontId,
    bold: FontId,
    advance: f32,
    row_height: f32,
}

/// A link inside a painted row: its character range and target.
struct Link {
    chars: Range<usize>,
    target: u64,
    written: String,
}

/// One row's layout, its links and where its (cut) byte cell is.
struct Line {
    job: LayoutJob,
    links: Vec<Link>,
    bytes: Option<Range<usize>>,
}

struct JobBuilder<'f> {
    job: LayoutJob,
    chars: usize,
    fonts: &'f Fonts,
}

impl<'f> JobBuilder<'f> {
    fn new(fonts: &'f Fonts) -> Self {
        Self {
            job: LayoutJob::default(),
            chars: 0,
            fonts,
        }
    }

    fn push(&mut self, text: &str, color: Color32) {
        self.push_font(text, color, false);
    }

    fn push_font(&mut self, text: &str, color: Color32, bold: bool) {
        if text.is_empty() {
            return;
        }
        let font = if bold {
            self.fonts.bold.clone()
        } else {
            self.fonts.code.clone()
        };
        self.job.append(text, 0.0, TextFormat::simple(font, color));
        self.chars += text.chars().count();
    }

    fn pad_to(&mut self, column: usize) {
        if self.chars < column {
            let spaces = " ".repeat(column - self.chars);
            self.push(&spaces, palette().code_text);
        }
    }
}

fn token_color(kind: TokenKind) -> Color32 {
    match kind {
        TokenKind::Mnemonic => palette().keyword,
        TokenKind::Register | TokenKind::Name => palette().code_text,
        TokenKind::Immediate => palette().literal,
        TokenKind::Target(_) => palette().observed,
        TokenKind::Word | TokenKind::Punct | TokenKind::Space => palette().text_muted,
    }
}

fn instruction_line(
    listing: &Listing,
    columns: Columns,
    ins: &Instruction,
    index: usize,
    context: &ListingContext,
    fonts: &Fonts,
) -> Line {
    let mut b = JobBuilder::new(fonts);
    b.push(
        &text::addr_col(ins.address, columns.addr_width),
        palette().observed,
    );
    b.push(GAP, palette().code_text);
    let mut bytes = None;
    if let Some(width) = columns.bytes_chars {
        let start = b.chars;
        let cell = bytes_cell_within(&ins.bytes, width);
        if cell.ends_with('+') {
            bytes = Some(start..start + cell.chars().count());
        }
        b.push(&cell, palette().observed_bytes);
        b.pad_to(start + width);
        b.push(GAP, palette().code_text);
    }
    let tokens = &listing.tokens[index];
    let operands_at = b.chars + columns.mnemonic_chars + 1;
    b.push_font(&tokens[0].text, palette().keyword, true);
    let mut links = Vec::new();
    for token in &tokens[1..] {
        match token.kind {
            // The first space pads the mnemonic column.
            TokenKind::Space if b.chars < operands_at => b.pad_to(operands_at),
            TokenKind::Target(target) => {
                let start = b.chars;
                b.push(&listing.target_label(target, context), palette().observed);
                links.push(Link {
                    chars: start..b.chars,
                    target,
                    written: token.text.clone(),
                });
            }
            kind => b.push(&token.text, token_color(kind)),
        }
    }
    if let Some(comment) = (context.comments)(ins.address) {
        let first = text::display_label(comment.lines().next().unwrap_or_default());
        b.push(GAP, palette().code_text);
        b.push(&format!("; {first}"), palette().comment);
    }
    Line {
        job: b.job,
        links,
        bytes,
    }
}

fn label_line(
    listing: &Listing,
    columns: Columns,
    address: u64,
    entry: bool,
    chunk: bool,
    context: &ListingContext,
    fonts: &Fonts,
) -> Line {
    let mut b = JobBuilder::new(fonts);
    b.push(
        &text::addr_col(address, columns.addr_width),
        palette().text_weak,
    );
    b.push(GAP, palette().code_text);
    let name = format!("{}:", listing.target_label(address, context));
    if entry {
        b.push_font(&name, palette().text_strong, true);
    } else {
        b.push(&name, palette().code_text);
    }
    if chunk {
        b.push(GAP, palette().code_text);
        b.push("; chunk", palette().comment);
    }
    Line {
        job: b.job,
        links: Vec::new(),
        bytes: None,
    }
}

/// A label row's text, as [`label_line`] draws it.
fn label_text(
    listing: &Listing,
    addr_width: usize,
    address: u64,
    chunk: bool,
    context: &ListingContext,
) -> String {
    let mut row = format!(
        "{}{GAP}{}:",
        text::addr_col(address, addr_width),
        listing.target_label(address, context)
    );
    if chunk {
        row.push_str(GAP);
        row.push_str("; chunk");
    }
    row
}

/// Which label rows a copy of instructions takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyLabels {
    /// The labels inside a range: before each instruction but the first
    /// (the first one's label sits above where the range starts, and a
    /// single line copies alone).
    Inside,
    /// Every label, the first instruction's too (a whole function).
    All,
}

/// Instructions at `indices` as Copy writes them: label rows as the
/// listing shows them ([`CopyLabels`]), and `address  bytes  text` rows
/// with the address at the binary's width, the spaced bytes padded to the
/// widest (when the context shows bytes), the instruction with its targets
/// named as the listing names them, then any comment (`; note`).
pub fn copy_rows(
    instructions: &[Instruction],
    entry: u64,
    indices: RangeInclusive<usize>,
    context: &ListingContext,
    labels: CopyLabels,
) -> String {
    let listing = Listing::build(instructions, entry);
    copy_rows_with(&listing, instructions, indices, context, labels)
}

fn copy_rows_with(
    listing: &Listing,
    instructions: &[Instruction],
    indices: RangeInclusive<usize>,
    context: &ListingContext,
    labels: CopyLabels,
) -> String {
    let Some(picked) = instructions.get(indices.clone()) else {
        return String::new();
    };
    let first = *indices.start();
    let width = context.addr_width.unwrap_or(listing.addr_width);
    let bytes: Vec<String> = if context.show_bytes {
        picked
            .iter()
            .map(|instruction| style::spaced_bytes(&instruction.bytes))
            .collect()
    } else {
        Vec::new()
    };
    let bytes_width = bytes.iter().map(String::len).max().unwrap_or(0);
    let mut out = Vec::new();
    for (offset, instruction) in picked.iter().enumerate() {
        let index = first + offset;
        if (labels == CopyLabels::All || index != first)
            && let Some(Row::Label { address, chunk, .. }) = listing
                .instruction_rows
                .get(index)
                .and_then(|row| row.checked_sub(1))
                .map(|row| listing.rows[row])
        {
            out.push(label_text(listing, width, address, chunk, context));
        }
        let mut shown: String = instruction.raw_text.clone().unwrap_or_else(|| {
            listing.tokens[index]
                .iter()
                .map(|token| match token.kind {
                    TokenKind::Target(target) => listing.target_label(target, context),
                    _ => token.text.clone(),
                })
                .collect()
        });
        if let Some(comment) = (context.comments)(instruction.address) {
            let first = comment.lines().next().unwrap_or_default().to_owned();
            shown.push_str(&format!("{GAP}; {first}"));
        }
        let address = text::addr_col(instruction.address, width);
        let row = match bytes.get(offset) {
            Some(bytes) => format!("{address}{GAP}{bytes:<bytes_width$}{GAP}{shown}"),
            None => format!("{address}{GAP}{shown}"),
        };
        out.push(row.trim_end().to_owned());
    }
    out.join("\n")
}

/// The whole listing as Copy Function takes it, and the notice that says
/// so ("Copied main: 33 instructions").
pub fn function_copy(
    listing: &Listing,
    instructions: &[Instruction],
    context: &ListingContext,
) -> Option<(String, String)> {
    let last = instructions.len().checked_sub(1)?;
    let text = copy_rows_with(listing, instructions, 0..=last, context, CopyLabels::All);
    let notice = format!(
        "Copied {}: {}",
        listing.target_label(listing.entry, context),
        instruction_count(instructions.len())
    );
    Some((text, notice))
}

/// A row's line as the listing draws it.
fn row_line(
    view: &FunctionView,
    listing: &Listing,
    columns: Columns,
    context: &ListingContext,
    fonts: &Fonts,
    row: Row,
) -> Line {
    match row {
        Row::Label {
            address,
            entry,
            chunk,
            ..
        } => label_line(listing, columns, address, entry, chunk, context, fonts),
        Row::Instruction(index) => instruction_line(
            listing,
            columns,
            &view.instructions[index],
            index,
            context,
            fonts,
        ),
    }
}

/// The disassembly listing with no names or comments.
pub fn instructions(ui: &mut Ui, view: &mut FunctionView) -> Option<DisasmAction> {
    instructions_with(ui, view, &ListingContext::default())
}

/// The disassembly listing: IDA-style columns, coloured operands, labels at
/// block starts, comments at the line end and the item menu on every row.
pub fn instructions_with(
    ui: &mut Ui,
    view: &mut FunctionView,
    context: &ListingContext,
) -> Option<DisasmAction> {
    if view.instructions.is_empty() {
        if !view.disasm_loading && view.disasm_error.is_none() {
            ui.label(text::caption("No instructions returned."));
        }
        return None;
    }
    let cache_id = ui.scope_id().with("disasm-listing");
    let signature = signature(view);
    let mut cache = ui
        .data(|d| d.get_temp::<ListingCache>(cache_id))
        .filter(|cache| cache.signature == signature)
        .unwrap_or_else(|| ListingCache {
            signature,
            listing: Arc::new(Listing::build(&view.instructions, view.address)),
            extent: 0.0,
        });
    let listing = cache.listing.clone();
    let code = text::code_font(ui.style());
    let fonts = Fonts {
        bold: text::code_bold_font(ui.style()),
        advance: ui.fonts_mut(|f| f.glyph_width(&code, '0')),
        row_height: widgets::code_row_height(ui),
        code,
    };
    let text_left = tokens::S1 + GUTTER as f32 * fonts.advance;
    let available = ((ui.available_width() - text_left - tokens::S4) / fonts.advance).max(0.0);
    let columns = Columns::new(&listing, context, available as usize);
    let mut extent = cache
        .extent
        .max(text_left + columns.max_chars(&listing) as f32 * fonts.advance + tokens::S4);

    // Find in view: the bar's query, every match in the rows as drawn,
    // and the match a new query or a step moves the cursor to.
    let mut action = None;
    let mut reveal = None;
    let found = find::take_query(ui).map(|query| {
        let cursor = cursor_rows(view, &listing);
        let matches = find::matches(ui, &query, (signature, columns), cursor, |matcher| {
            find::find_all(
                matcher,
                listing.rows.iter().enumerate().map(|(index, &row)| {
                    (
                        index,
                        row_line(view, &listing, columns, context, &fonts, row)
                            .job
                            .text,
                    )
                }),
            )
        });
        (matches, query.matcher)
    });
    let scroll_id = ui.make_persistent_id(egui::IdSalt::new("disassembly"));
    let offset = egui::scroll_area::State::load(ui.ctx(), scroll_id)
        .map_or(egui::Vec2::ZERO, |state| state.clamped_offset());
    if let Some(hit) = found.as_ref().and_then(|(found, _)| found.moved_to.clone()) {
        let text = row_line(
            view,
            &listing,
            columns,
            context,
            &fonts,
            listing.rows[hit.row],
        )
        .job
        .text;
        let chars = find::char_range(&text, &hit.range);
        reveal = Some(find::reveal_offset(
            offset,
            ui.available_size(),
            hit.row as f32 * fonts.row_height,
            fonts.row_height,
            text_left + chars.start as f32 * fonts.advance
                ..text_left + chars.end as f32 * fonts.advance,
        ));
        let address = view.instructions[listing.rows[hit.row].index()].address;
        action = Some(DisasmAction::SelectInstruction(address));
    }
    let sideways = find::sideways(ui, found.is_some(), offset.x, reveal.and_then(|(_, x)| x));

    let mut scroll = egui::ScrollArea::both()
        .id_salt("disassembly")
        .auto_shrink([false, false]);
    if let Some((Some(y), _)) = reveal {
        scroll = scroll.vertical_scroll_offset(y);
    }
    if let Some(x) = sideways {
        scroll = scroll.horizontal_scroll_offset(x);
    }
    if let Some(address) = view.scroll_disasm_to {
        let index = view.instructions.iter().position(|i| i.address == address);
        if let Some(index) = index {
            // Keep a block's label in view with its first instruction.
            let row = listing.instruction_rows[index];
            let row = match row.checked_sub(1).map(|r| listing.rows[r]) {
                Some(Row::Label { .. }) => row - 1,
                _ => row,
            };
            let target = scroll_target(row, fonts.row_height, ui.available_height());
            scroll = scroll.vertical_scroll_offset(target);
        }
        if index.is_some() || !view.disasm_loading {
            view.scroll_disasm_to = None;
        }
    }
    // A drag selection past the top or bottom edge scrolls on.
    if let Some(y) = autoscroll::drag_offset(ui, offset.y) {
        scroll = scroll.vertical_scroll_offset(y);
    }
    let mut stale = false;
    // Rows are packed: show_rows must use the same zero spacing to map the
    // scroll offset to row indices.
    ui.spacing_mut().item_spacing.y = 0.0;
    scroll.show_rows(ui, fonts.row_height, listing.rows.len(), |ui, range| {
        ui.set_min_width(extent);
        let width = ui.available_width().max(extent);
        for row_index in range {
            let row = listing.rows[row_index];
            let (_, rect) = ui.allocate_space(vec2(width, fonts.row_height));
            let found = found
                .as_ref()
                .map(|(found, matcher)| (found, matcher.as_ref()));
            let painted = paint_row(
                ui, view, &listing, columns, context, &fonts, row, row_index, rect, cache_id, found,
            );
            extent = extent.max(text_left + painted.text_width + tokens::S4);
            stale |= painted.stale;
            if painted.action.is_some() {
                action = painted.action;
            }
        }
    });
    if stale {
        find::mark_stale::<((u64, usize, u64, u64, usize), Columns)>(ui);
    }
    cache.extent = extent;
    ui.data_mut(|d| d.insert_temp(cache_id, cache));
    action
}

struct Painted {
    text_width: f32,
    action: Option<DisasmAction>,
    /// The row's find matches differ from the kept ones (a name or comment
    /// changed): find again.
    stale: bool,
}

/// The rows of the cursor's place: the selected instruction's row, with
/// the label row before it.
fn cursor_rows(view: &FunctionView, listing: &Listing) -> Option<std::ops::RangeInclusive<usize>> {
    let address = view.selected_instruction?;
    let index = view.instructions.iter().position(|instruction| {
        address
            .checked_sub(instruction.address)
            .is_some_and(|delta| delta < instruction.size.max(1))
    })?;
    let row = *listing.instruction_rows.get(index)?;
    let start = match row.checked_sub(1).map(|before| listing.rows[before]) {
        Some(Row::Label { .. }) => row - 1,
        _ => row,
    };
    Some(start..=row)
}

#[allow(clippy::too_many_arguments)]
fn paint_row(
    ui: &mut Ui,
    view: &FunctionView,
    listing: &Listing,
    columns: Columns,
    context: &ListingContext,
    fonts: &Fonts,
    row: Row,
    row_index: usize,
    rect: Rect,
    salt: Id,
    found: Option<(&find::Matches, &find::Matcher)>,
) -> Painted {
    let line = row_line(view, listing, columns, context, fonts, row);
    let index = row.index();
    let ins = &view.instructions[index];
    let row_id = match row {
        Row::Label { address, .. } => ("label", address),
        Row::Instruction(_) => ("row", ins.address),
    };
    let is_instruction = matches!(row, Row::Instruction(_));
    let response = ui.interact(rect, salt.with(row_id), Sense::click());
    let plain = line.job.text.clone();
    let galley = ui.painter().layout_job(line.job);
    let text_left = tokens::S1 + GUTTER as f32 * fonts.advance;
    let origin = pos2(
        rect.left() + text_left,
        rect.center().y - galley.size().y / 2.0,
    );
    let painter = ui.painter();
    widgets::code_row(
        painter,
        rect,
        widgets::RowState {
            selected: is_instruction && view.selected_instruction == Some(ins.address),
            highlighted: is_instruction
                && (view.is_cited(ins.address) || view.is_marked(ins.address)),
            hovered: response.hovered(),
            cursor: response.has_focus(),
            pane_focused: response.has_focus(),
        },
    );
    // Block separators, and a stronger rule where a chunk starts.
    if let Row::Label { chunk, .. } = row
        && (row_index > 0 || chunk)
    {
        let color = if chunk {
            palette().line_strong
        } else {
            palette().line
        };
        painter.hline(
            rect.x_range(),
            rect.top() + tokens::HAIRLINE / 2.0,
            Stroke::new(tokens::HAIRLINE, color),
        );
    }
    if is_instruction && ins.address == listing.entry {
        painter.text(
            pos2(rect.left() + tokens::S1, rect.center().y),
            egui::Align2::LEFT_CENTER,
            "▶",
            fonts.code.clone(),
            palette().keyword,
        );
    }
    let span = |chars: &Range<usize>| {
        let start = galley.pos_from_cursor(CCursor::new(chars.start));
        let end = galley.pos_from_cursor(CCursor::new(chars.end));
        Rect::from_min_max(
            origin + start.min.to_vec2(),
            origin + vec2(end.min.x, start.max.y),
        )
    };
    let pointer = response.hover_pos();
    let hovered_link = pointer.and_then(|pos| {
        line.links
            .iter()
            .find(|link| span(&link.chars).expand2(vec2(0.0, 2.0)).contains(pos))
    });
    if let Some(link) = hovered_link {
        let r = span(&link.chars);
        painter.hline(
            r.x_range(),
            r.bottom(),
            Stroke::new(tokens::HAIRLINE, palette().observed),
        );
        ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
    }
    let on_bytes = line
        .bytes
        .as_ref()
        .zip(pointer)
        .is_some_and(|(bytes, pos)| span(bytes).x_range().contains(pos.x));
    // Every match of the find bar's query; the current one edged. The
    // marks follow the row as drawn; kept matches that disagree are found
    // again next frame.
    let mut stale = false;
    if let Some((found, matcher)) = found {
        let live: Vec<Range<usize>> = matcher.find_iter(&plain).collect();
        let kept: Vec<(Range<usize>, bool)> = found.on_row(row_index).collect();
        stale = live.len() != kept.len() || live.iter().zip(&kept).any(|(a, (b, _))| a != b);
        find::paint_marks(
            painter,
            live.iter().map(|bytes| {
                let current = kept
                    .iter()
                    .any(|(range, current)| *current && range == bytes);
                (find::char_range(&plain, bytes), current)
            }),
            |chars| find::mark_rect(&galley, origin, rect, chars),
        );
    }
    let text_width = galley.size().x;
    painter.galley(origin, galley, palette().code_text);
    response.widget_info(|| WidgetInfo::labeled(Role::Row, true, &plain));

    let target = match (row, hovered_link) {
        (_, Some(link)) => ItemTarget::Name {
            address: Some(link.target),
            name: listing.target_label(link.target, context),
        },
        (Row::Label { address, .. }, None) => ItemTarget::Name {
            address: Some(address),
            name: listing.target_label(address, context),
        },
        (Row::Instruction(_), None) => ItemTarget::Line {
            address: Some(ins.address),
            text: if ins.raw_text.is_some() {
                copy_rows_with(
                    listing,
                    &view.instructions,
                    index..=index,
                    context,
                    CopyLabels::Inside,
                )
            } else {
                plain.trim_end().to_owned()
            },
        },
    };
    let follow = hovered_link.map(|link| link.target);
    let response = match hovered_link {
        // A data target: the global's facts card, as the Globals view
        // shows it; else (or for code) where the target goes.
        Some(link) if is_data_target(listing, index, link.target) => {
            let name = listing.target_label(link.target, context);
            response.on_hover_ui(|ui| {
                if global_card::hover(ui, Owner::Function(view.address), &name, link.target)
                    == Hovered::Card
                {
                    return;
                }
                ui.label(text::caption(link_tip(link)));
            })
        }
        Some(link) => response.on_hover_text(link_tip(link)),
        None if on_bytes => response.on_hover_text(style::spaced_bytes(&ins.bytes)),
        None => response,
    };
    let copy_function = || match function_copy(listing, &view.instructions, context) {
        Some((text, notice)) => {
            ui.ctx().copy_text(text);
            widgets::flash(ui.ctx(), notice);
        }
        None => widgets::flash(ui.ctx(), "No code to copy yet"),
    };
    let action = if let Some(picked) = row_menu(
        ui,
        &response,
        target,
        ins.address,
        listing.target_of(index),
        copy_function,
    ) {
        Some(picked)
    } else if let (true, Some(target)) = (response.double_clicked(), follow) {
        Some(DisasmAction::Follow(target))
    } else if response.clicked() {
        Some(DisasmAction::SelectInstruction(ins.address))
    } else {
        None
    };
    Painted {
        text_width,
        action,
        stale,
    }
}

/// What a link's tooltip says: where it goes, as written.
fn link_tip(link: &Link) -> String {
    format!(
        "{} ({}). Double-click to follow.",
        text::addr(link.target),
        link.written
    )
}

/// Whether a target of instruction `index` may be a global: not a branch
/// or call target, not a block of this function, and not an `adrp` page
/// (the global is the page plus the next instruction's offset). A code
/// address that passes (a function's address taken as a value) is told
/// apart by its card read.
fn is_data_target(listing: &Listing, index: usize, target: u64) -> bool {
    let mnemonic = &listing.tokens[index][0].text;
    !is_branch(mnemonic) && !mnemonic.eq_ignore_ascii_case("adrp") && !listing.is_block(target)
}

/// The item menu on a row (the code view's, with Copy Function, which
/// `copy_function` carries out). Its target is fixed when the menu opens
/// (the pointer then moves into the menu). Select and Follow come back as
/// listing actions; other entries as [`DisasmAction::Item`].
fn row_menu(
    ui: &Ui,
    response: &Response,
    target: ItemTarget,
    row_address: u64,
    row_target: Option<u64>,
    copy_function: impl FnOnce(),
) -> Option<DisasmAction> {
    let key = response.id.with("menu-target");
    if response.secondary_clicked() {
        ui.data_mut(|d| d.insert_temp(key, target.clone()));
    }
    let target = ui.data(|d| d.get_temp::<ItemTarget>(key)).unwrap_or(target);
    let picked = code_item_menu(response, &target)?;
    if picked == ItemAction::CopyFunction {
        copy_function();
        return None;
    }
    Some(match (picked, &target) {
        (ItemAction::Select, _) => DisasmAction::SelectInstruction(row_address),
        (ItemAction::Follow, ItemTarget::Line { .. }) => match row_target {
            Some(row_target) => DisasmAction::Follow(row_target),
            None => DisasmAction::Item(picked, target),
        },
        (ItemAction::Follow, other) => match other.address() {
            Some(address) => DisasmAction::Follow(address),
            None => DisasmAction::Item(picked, target),
        },
        _ => DisasmAction::Item(picked, target),
    })
}

// ---- Selection and sources -------------------------------------------------

pub fn selection_summary(ui: &mut Ui, view: &FunctionView) {
    ui.horizontal(|ui| {
        if let Some(index) = view.selected_line {
            ui.label(text::caption(format!("Line {}", index + 1)));
        }
        if let Some(address) = view.selected_instruction {
            ui.label(text::code_meta(text::addr(address)).color(palette().observed));
        }
    });
}

/// The recorded citations and disassembly diagnostics, on demand.
pub fn source_details(ui: &mut Ui, view: &FunctionView) -> Option<u64> {
    let mut selected = None;
    widgets::subheader(ui, "Sources");
    if let Some((index, line)) = view
        .selected_line
        .and_then(|index| view.lines().get(index).map(|line| (index, line)))
    {
        ui.label(text::caption(format!("Line {}", index + 1)));
        let spans = line.cited();
        if spans.is_empty() {
            ui.label(text::caption("No instruction citation for this line."));
        }
        for span in spans {
            let kind = if line.call_sites.iter().any(|c| c.address == span.address) {
                "Call"
            } else if line
                .control
                .as_ref()
                .is_some_and(|c| c.address == span.address)
            {
                "Branch"
            } else {
                "Source"
            };
            if source_row(ui, view, kind, span.address, &span.bytes, true) {
                selected = Some(span.address);
            }
        }
        citation_evidence(ui, view);
        if view
            .decompilation
            .as_ref()
            .is_some_and(|d| d.source_is.as_deref() == Some("lowest_cited_instruction"))
        {
            ui.label(text::caption(
                "Source uses the lowest cited instruction address.",
            ));
        }
    } else if let Some(instruction) = view
        .selected_instruction
        .and_then(|address| view.loaded_instruction(address))
    {
        source_row(
            ui,
            view,
            "Instruction",
            instruction.address,
            &instruction.bytes,
            false,
        );
    } else {
        ui.label(text::caption(
            "Select a line or instruction to inspect its bytes.",
        ));
    }
    if !view.disasm_warnings.is_empty() {
        widgets::rule(ui);
        widgets::subheader(ui, "Disassembly warnings");
        for warning in &view.disasm_warnings {
            ui.label(
                text::caption(format!("{} {warning}", text::WARN_GLYPH)).color(palette().warn),
            );
        }
    }
    selected
}

fn source_row(
    ui: &mut Ui,
    view: &FunctionView,
    kind: &str,
    address: u64,
    bytes: &str,
    clickable: bool,
) -> bool {
    ui.horizontal_wrapped(|ui| {
        ui.label(text::caption(kind));
        let label = text::code(text::addr(address)).color(palette().observed);
        let clicked = if clickable {
            ui.add(
                egui::Button::selectable(view.citation_address() == Some(address), label)
                    .frame_when_inactive(false),
            )
            .on_hover_text("Inspect this instruction")
            .clicked()
        } else {
            ui.label(label);
            false
        };
        ui.label(text::code(style::spaced_bytes(bytes)).color(palette().observed_bytes));
        if let Some(instruction) = view.loaded_instruction(address) {
            ui.label(text::code(&instruction.text).color(palette().code_text));
        }
        clicked
    })
    .inner
}

fn citation_evidence(ui: &mut Ui, view: &FunctionView) {
    use ExactInstructionReply::{Decoded, Failed, Missing, Unsupported};

    let Some(address) = view.citation_address() else {
        return;
    };
    if view.loaded_instruction(address).is_some() {
        return;
    }
    let (label, message, color) = match view.citation_reply() {
        Some(Decoded {
            instruction,
            partial,
        }) => {
            ui.horizontal_wrapped(|ui| {
                let label = if *partial {
                    "Direct decode (partial)"
                } else {
                    "Direct decode"
                };
                ui.label(text::caption(label)).on_hover_text(
                    "Decoded at the cited address. Saved control-flow coverage is unchanged.",
                );
                ui.label(text::code(text::addr(instruction.address)).color(palette().observed));
                ui.label(
                    text::code(style::spaced_bytes(&instruction.bytes))
                        .color(palette().observed_bytes),
                );
                ui.label(text::code(&instruction.text).color(palette().code_text));
            });
            return;
        }
        Some(Missing(message)) => ("No instruction at", message.as_str(), palette().warn),
        Some(Unsupported(message)) => ("Decoding unsupported at", message.as_str(), palette().warn),
        Some(Failed(message)) => (
            "Could not read instruction at",
            message.as_str(),
            palette().bad,
        ),
        None => ("Reading cited instruction at", "", palette().text_muted),
    };
    ui.horizontal_wrapped(|ui| {
        let glyph = if color == palette().warn {
            format!("{} ", text::WARN_GLYPH)
        } else {
            String::new()
        };
        ui.label(text::caption(format!("{glyph}{label} {}", text::addr(address))).color(color));
        if !message.is_empty() {
            ui.label(text::caption(message));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scroll_target_starts_at_a_whole_row() {
        // Near the top: nothing above the label is scrolled off.
        assert_eq!(scroll_target(7, 19.0, 351.0), 0.0);
        assert_eq!(scroll_target(0, 19.0, 600.0), 0.0);
        // Further down: a third of the way, rounded down to a row.
        let target = scroll_target(100, 19.0, 600.0);
        assert_eq!(target % 19.0, 0.0);
        assert!(target <= 100.0 * 19.0 - 200.0 && target > 100.0 * 19.0 - 200.0 - 19.0);
        assert_eq!(scroll_target(5, 0.0, 600.0), 0.0);
    }

    fn ins(address: u64, bytes: &str, text: &str, block: Option<u64>) -> Instruction {
        Instruction {
            address,
            size: (bytes.len() / 2) as u64,
            bytes: bytes.into(),
            text: text.into(),
            raw_text: None,
            block,
        }
    }

    /// The function at 0x1000007f4 in ls (arm64): blocks before the entry,
    /// the entry block, and a stub elsewhere (a chunk).
    fn arm64_function() -> Vec<Instruction> {
        vec![
            ins(
                0x1_0000_0790,
                "283040f9",
                "ldr x8, [x1, #0x60]",
                Some(0x1_0000_0790),
            ),
            ins(0x1_0000_0794, "6d000054", "b.le $+0xc", Some(0x1_0000_0790)),
            ins(
                0x1_0000_0798,
                "20008052",
                "mov w0, #0x1",
                Some(0x1_0000_0798),
            ),
            ins(0x1_0000_079c, "c0035fd6", "ret", Some(0x1_0000_0798)),
            ins(0x1_0000_07a0, "e80300aa", "mov x8, x0", Some(0x1_0000_07a0)),
            ins(0x1_0000_07a4, "e4ffff17", "b $-0x14", Some(0x1_0000_07a0)),
            ins(
                0x1_0000_46f8,
                "31000090",
                "adrp x17, $+0x4000",
                Some(0x1_0000_46f8),
            ),
            ins(
                0x1_0000_46fc,
                "110a1fd7",
                "braa x16, x17",
                Some(0x1_0000_46f8),
            ),
        ]
    }

    fn view_of(entry: u64, instructions: Vec<Instruction>) -> FunctionView {
        let mut view = FunctionView::default();
        view.address = entry;
        view.selection = entry;
        view.instructions = instructions;
        view
    }

    fn texts(shapes: &[egui::epaint::ClippedShape]) -> Vec<String> {
        fn walk(shape: &egui::Shape, out: &mut Vec<String>) {
            match shape {
                egui::Shape::Text(text) => out.push(text.galley.text().to_owned()),
                egui::Shape::Vec(shapes) => shapes.iter().for_each(|s| walk(s, out)),
                _ => {}
            }
        }
        let mut out = Vec::new();
        for clipped in shapes {
            walk(&clipped.shape, &mut out);
        }
        out
    }

    fn screen() -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(900.0, 400.0))),
            ..Default::default()
        }
    }

    /// Run the listing for a few frames and return the last frame's texts
    /// and every action.
    fn run(
        view: &mut FunctionView,
        context: &ListingContext,
        inputs: Vec<egui::RawInput>,
    ) -> (Vec<String>, Vec<DisasmAction>) {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut actions = Vec::new();
        let mut last = Vec::new();
        for input in inputs {
            let mut out = ctx.run_ui(input, |ui| {
                if let Some(action) = instructions_with(ui, view, context) {
                    actions.push(action);
                }
            });
            out.textures_delta.clear();
            last = texts(&out.shapes);
        }
        (last, actions)
    }

    #[test]
    fn the_byte_column_fits_the_widest_encoding() {
        let listing = Listing::build(&arm64_function(), 0x1_0000_07a0);
        assert_eq!(listing.bytes_chars, 11);
        assert_eq!(bytes_cell("e80300aa"), "e8 03 00 aa");
        // x86: a 16-byte encoding caps the column with '+'.
        let long = "f3480f2a8424a0000000c4e2794f0000";
        let x86 = [
            ins(0x1_4000_1150, "4156", "push r14", Some(0x1_4000_1150)),
            ins(
                0x1_4000_1152,
                long,
                "cvtsi2ss xmm0,qword ptr [rsp+0A0h]",
                None,
            ),
        ];
        let listing = Listing::build(&x86, 0x1_4000_1150);
        assert_eq!(listing.bytes_chars, BYTES_CAP);
        let cell = bytes_cell(long);
        assert!(cell.ends_with('+'), "{cell}");
        assert!(cell.len() <= BYTES_CAP, "{cell}");
        assert!(cell.starts_with("f3 48 0f 2a"), "{cell}");
        // A narrow pane narrows the column, never below four bytes.
        assert_eq!(fit_bytes_column(BYTES_CAP, 40, 200), BYTES_CAP);
        assert_eq!(fit_bytes_column(BYTES_CAP, 40, 70), BYTES_MIN);
        assert_eq!(fit_bytes_column(BYTES_CAP, 40, 80), 16);
        assert_eq!(fit_bytes_column(11, 40, 60), 11);
        assert_eq!(bytes_cell_within(long, BYTES_MIN), "f3 48 0f+");
        assert_eq!(bytes_cell_within("e80300aa", BYTES_MIN), "e8 03 00 aa");
        // A full eight bytes still fit.
        assert_eq!(bytes_cell("0102030405060708"), "01 02 03 04 05 06 07 08");
    }

    #[test]
    fn operands_are_tokenised() {
        let kinds = |text: &str| {
            tokenize(0x1000, text)
                .into_iter()
                .filter(|t| t.kind != TokenKind::Space)
                .map(|t| (t.text, t.kind))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            kinds("ldr x8, [x1, #0x60]"),
            [
                ("ldr".into(), TokenKind::Mnemonic),
                ("x8".into(), TokenKind::Register),
                (",".into(), TokenKind::Punct),
                ("[".into(), TokenKind::Punct),
                ("x1".into(), TokenKind::Register),
                (",".into(), TokenKind::Punct),
                ("#0x60".into(), TokenKind::Immediate),
                ("]".into(), TokenKind::Punct),
            ]
        );
        let sub = kinds("sub rsp,40h");
        assert_eq!(sub[1], ("rsp".into(), TokenKind::Register));
        assert_eq!(sub[3], ("40h".into(), TokenKind::Immediate));
        // A comma always gets a space after it.
        let joined: String = tokenize(0, "sub rsp,40h")
            .iter()
            .map(|t| t.text.as_str())
            .collect();
        assert_eq!(joined, "sub rsp, 40h");
        // x86 absolute targets: calls, short jumps, absolute memory.
        assert_eq!(
            kinds("call 0000000140001060h")[1].1,
            TokenKind::Target(0x1_4000_1060)
        );
        assert!(
            kinds("jne short 0000000140001200h")
                .iter()
                .any(|(_, kind)| *kind == TokenKind::Target(0x1_4000_1200))
        );
        assert!(
            kinds("mov rax,[140005000h]")
                .iter()
                .any(|(_, kind)| *kind == TokenKind::Target(0x1_4000_5000))
        );
        // A displacement or a segment offset is not an address.
        assert!(
            kinds("mov [rsp+20h],rdx")
                .iter()
                .all(|(_, kind)| !matches!(kind, TokenKind::Target(_)))
        );
        assert!(
            kinds("mov rax,gs:[30h]")
                .iter()
                .all(|(_, kind)| !matches!(kind, TokenKind::Target(_)))
        );
        // adrp targets the page.
        assert_eq!(
            tokenize(0x1_0000_07d0, "adrp x8, $+0xc000")
                .iter()
                .find_map(|t| match t.kind {
                    TokenKind::Target(t) => Some(t),
                    _ => None,
                }),
            Some(0x1_0000_c000)
        );
        // Prefixes stay with the mnemonic; words and vector registers.
        assert_eq!(split_mnemonic("rep stosb"), ("rep stosb", ""));
        assert_eq!(
            split_mnemonic("lock xadd [rcx],eax"),
            ("lock xadd", "[rcx],eax")
        );
        assert!(is_register("v0.16b") && is_register("r12d") && is_register("xmm15"));
        assert!(!is_register("qword") && !is_register("loc_1000"));
        assert_eq!(kinds("csel x8, x0, x1, eq")[7].1, TokenKind::Word);
    }

    #[test]
    fn a_pc_relative_call_resolves_to_its_name() {
        let tokens = tokenize(0x1_0000_0700, "bl $+0x2cd0");
        assert_eq!(tokens[2].kind, TokenKind::Target(0x1_0000_33d0));
        assert_eq!(tokens[2].text, "$+0x2cd0");
        let names = |address: u64| (address == 0x1_0000_33d0).then(|| "_strcoll".to_owned());
        let context = ListingContext {
            names: &names,
            ..Default::default()
        };
        let mut view = view_of(
            0x1_0000_06f8,
            vec![
                ins(0x1_0000_06f8, "e80300aa", "mov x8, x0", Some(0x1_0000_06f8)),
                ins(0x1_0000_06fc, "e00301aa", "mov x0, x1", Some(0x1_0000_06f8)),
                ins(
                    0x1_0000_0700,
                    "340b0094",
                    "bl $+0x2cd0",
                    Some(0x1_0000_06f8),
                ),
            ],
        );
        let (texts, _) = run(&mut view, &context, vec![screen(), screen()]);
        let row = texts
            .iter()
            .find(|t| t.starts_with("0000000100000700"))
            .unwrap_or_else(|| panic!("{texts:?}"));
        assert!(row.contains("bl"), "{row}");
        assert!(row.trim_end().ends_with("_strcoll"), "{row}");
        assert!(!row.contains("$+"), "{row}");
        // No gap after the four bytes: one column gap, then the mnemonic.
        assert!(row.contains("34 0b 00 94  bl"), "{row}");
    }

    #[test]
    fn a_label_row_starts_every_block() {
        let instructions = arm64_function();
        let entry = 0x1_0000_07a0;
        let listing = Listing::build(&instructions, entry);
        let blocks: HashSet<u64> = instructions.iter().filter_map(|i| i.block).collect();
        let labels: Vec<(u64, bool, bool)> = listing
            .rows
            .iter()
            .filter_map(|row| match *row {
                Row::Label {
                    address,
                    entry,
                    chunk,
                    ..
                } => Some((address, entry, chunk)),
                Row::Instruction(_) => None,
            })
            .collect();
        assert_eq!(labels.len(), blocks.len());
        for (row_index, row) in listing.rows.iter().enumerate() {
            if let Row::Instruction(index) = *row
                && instructions[index].block == Some(instructions[index].address)
            {
                assert!(
                    matches!(listing.rows[row_index - 1], Row::Label { address, .. } if address == instructions[index].address)
                );
            }
        }
        // The entry is marked; the stub after a gap is a chunk.
        assert!(labels.contains(&(entry, true, false)));
        assert!(labels.contains(&(0x1_0000_46f8, false, true)));
        assert!(labels.contains(&(0x1_0000_0790, false, false)));
        assert_eq!(listing.instruction_rows.len(), instructions.len());
        // Branches inside the function read as its labels.
        let context = ListingContext::default();
        assert_eq!(
            listing.target_label(0x1_0000_0798, &context),
            "loc_100000798"
        );
        assert_eq!(listing.target_label(entry, &context), "sub_1000007a0");
        assert_eq!(listing.target_label(0x1_0000_9000, &context), "0x100009000");

        let mut view = view_of(entry, instructions);
        let (texts, _) = run(&mut view, &context, vec![screen(), screen()]);
        assert!(
            texts.iter().any(|t| t.ends_with("loc_100000798:")),
            "{texts:?}"
        );
        assert!(
            texts.iter().any(|t| t.ends_with("sub_1000007a0:")),
            "{texts:?}"
        );
        assert!(
            texts.iter().any(|t| t.ends_with("loc_1000046f8:  ; chunk")),
            "{texts:?}"
        );
        assert!(texts.iter().any(|t| t == "▶"), "{texts:?}");
        // b.le $+0xc at 0x100000794 goes to the block at 0x1000007a0.
        assert!(
            texts
                .iter()
                .any(|t| t.starts_with("0000000100000794") && t.ends_with("b.le sub_1000007a0")),
            "{texts:?}"
        );
    }

    #[test]
    fn one_instruction_is_singular() {
        assert_eq!(instruction_count(1), "1 instruction");
        assert_eq!(instruction_count(33), "33 instructions");
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let view = view_of(0x10, vec![ins(0x10, "c0035fd6", "ret", Some(0x10))]);
        let mut out = ctx.run_ui(screen(), |ui| header(ui, &view));
        out.textures_delta.clear();
        let texts = texts(&out.shapes);
        assert!(texts.iter().any(|t| t == "1 instruction"), "{texts:?}");
    }

    #[test]
    fn warnings_are_counted_and_open_on_click() {
        let mut view = view_of(0x10, vec![ins(0x10, "c0035fd6", "ret", Some(0x10))]);
        view.disasm_warnings = vec!["Block 0x20 overlaps 0x1c".into()];
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let frame = |input: egui::RawInput| {
            let mut found = Vec::new();
            let mut out = ctx.run_ui(input, |ui| header(ui, &view));
            out.textures_delta.clear();
            for clipped in &out.shapes {
                if let egui::Shape::Text(text) = &clipped.shape {
                    found.push((text.galley.text().to_owned(), text.visual_bounding_rect()));
                }
            }
            found
        };
        let first = frame(screen());
        let (_, rect) = first
            .iter()
            .find(|(t, _)| t == "▲ 1 warning")
            .unwrap_or_else(|| panic!("{first:?}"))
            .clone();
        assert!(!first.iter().any(|(t, _)| t.contains("overlaps")));
        let at = rect.center();
        let press = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        let mut input = screen();
        input.events = vec![egui::Event::PointerMoved(at), press(true)];
        frame(input);
        let mut input = screen();
        input.events = vec![press(false)];
        frame(input);
        let opened = frame(screen());
        assert!(
            opened
                .iter()
                .any(|(t, _)| t == "▲ Block 0x20 overlaps 0x1c"),
            "{opened:?}"
        );
    }

    #[test]
    fn the_comment_is_drawn_at_the_line_end() {
        let comments = |address: u64| (address == 0x14).then(|| "checks the flag".to_owned());
        let context = ListingContext {
            comments: &comments,
            ..Default::default()
        };
        let mut view = view_of(
            0x10,
            vec![
                ins(0x10, "1f010071", "cmp w8, #0x0", Some(0x10)),
                ins(0x14, "0800819a", "csel x8, x0, x1, eq", Some(0x10)),
            ],
        );
        let (texts, _) = run(&mut view, &context, vec![screen(), screen()]);
        let row = texts
            .iter()
            .find(|t| t.starts_with("00000014"))
            .unwrap_or_else(|| panic!("{texts:?}"));
        assert!(row.ends_with("eq  ; checks the flag"), "{row}");
        // Without bytes, the mnemonic follows the address.
        let hidden = ListingContext {
            show_bytes: false,
            ..Default::default()
        };
        let (texts, _) = run(&mut view, &hidden, vec![screen(), screen()]);
        assert!(
            texts.iter().any(|t| t.starts_with("00000014  csel")),
            "{texts:?}"
        );
    }

    #[test]
    fn the_extent_comes_from_every_row() {
        let mut instructions: Vec<Instruction> = (0..400u64)
            .map(|i| ins(0x1000 + i * 4, "1f2003d5", "nop", Some(0x1000)))
            .collect();
        // The longest row is far below the first screen.
        instructions[399].text = "ldp x29, x30, [sp, #0x40] ; a long operand list here".into();
        let listing = Listing::build(&instructions, 0x1000);
        assert_eq!(listing.max_chars, listing.base_chars(399));
        assert!(listing.base_chars(399) > listing.base_chars(0) + 30);
    }

    #[test]
    fn a_right_click_selects_the_row_and_opens_the_item_menu() {
        let mut view = view_of(
            0x10,
            vec![
                ins(0x10, "1f010071", "cmp w8, #0x0", Some(0x10)),
                ins(0x14, "c0035fd6", "ret", Some(0x10)),
            ],
        );
        let row_height = tokens::CODE + tokens::CODE_ROW_EXTRA;
        // Row 0 is the label, row 1 the first instruction.
        let at = pos2(200.0, row_height * 1.5);
        let press = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Secondary,
            pressed,
            modifiers: Default::default(),
        };
        let mut down = screen();
        down.events = vec![egui::Event::PointerMoved(at), press(true)];
        let mut up = screen();
        up.events = vec![press(false)];
        let (texts, actions) = run(
            &mut view,
            &ListingContext::default(),
            vec![screen(), down, up, screen()],
        );
        assert_eq!(actions, [DisasmAction::SelectInstruction(0x10)]);
        for label in ["Copy Line", "Copy Address", "Xrefs", "Comment…"] {
            assert!(texts.iter().any(|t| t == label), "{label}: {texts:?}");
        }
    }

    /// One frame of the listing with the find bar's `query` handed to it:
    /// the action, the count the bar shows and the find marks (highlight
    /// fills).
    fn find_frame(
        ctx: &egui::Context,
        view: &mut FunctionView,
        context: &ListingContext,
        query: Option<find::Query>,
    ) -> (Option<DisasmAction>, Option<String>, usize) {
        let mut action = None;
        let mut count = None;
        let mut out = ctx.run_ui(screen(), |ui| {
            count = query
                .as_ref()
                .and_then(|q| find::summary(ui, q.generation))
                .map(|s| s.label());
            find::publish(ui, query.clone());
            action = instructions_with(ui, view, context);
        });
        out.textures_delta.clear();
        let marks = out
            .shapes
            .iter()
            .filter(|clipped| {
                matches!(&clipped.shape, egui::Shape::Rect(rect) if rect.fill == palette().highlight)
            })
            .count();
        (action, count, marks)
    }

    fn query(text: &str, generation: u64, step: Option<find::Step>) -> find::Query {
        find::Query {
            matcher: Arc::new(
                find::Matcher::new(text, find::Options::default())
                    .unwrap()
                    .unwrap(),
            ),
            generation,
            step,
        }
    }

    #[test]
    fn find_marks_rows_as_drawn_and_steps_through_them() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let entry = 0x1_0000_07a0;
        let mut view = view_of(entry, arm64_function());
        view.selected_instruction = Some(0x1_0000_0798);
        let context = ListingContext::default();
        // x8 is in `ldr x8, [x1, #0x60]` and `mov x8, x0`: the nearest at
        // or after the cursor (0x100000798) is the mov.
        let (action, _, marks) = find_frame(&ctx, &mut view, &context, Some(query("X8", 1, None)));
        assert_eq!(action, Some(DisasmAction::SelectInstruction(0x1_0000_07a0)));
        assert_eq!(marks, 2);
        view.select_instruction(0x1_0000_07a0);
        let (action, count, _) = find_frame(
            &ctx,
            &mut view,
            &context,
            Some(query("X8", 1, Some(find::Step::Next))),
        );
        assert_eq!(count.as_deref(), Some("2 of 2"));
        assert_eq!(
            action,
            Some(DisasmAction::SelectInstruction(0x1_0000_0790)),
            "wraps to the first"
        );
        view.select_instruction(0x1_0000_0790);
        let (action, _, _) = find_frame(
            &ctx,
            &mut view,
            &context,
            Some(query("X8", 1, Some(find::Step::Previous))),
        );
        assert_eq!(action, Some(DisasmAction::SelectInstruction(0x1_0000_07a0)));
        // A label row's match moves the cursor to the instruction it starts.
        let (action, _, marks) = find_frame(
            &ctx,
            &mut view,
            &context,
            Some(query("loc_100000798", 2, None)),
        );
        assert_eq!(action, Some(DisasmAction::SelectInstruction(0x1_0000_0798)));
        assert_eq!(marks, 1);
        // No query: no marks, no move.
        let (action, _, marks) = find_frame(&ctx, &mut view, &context, None);
        assert_eq!((action, marks), (None, 0));
    }

    #[test]
    fn find_counts_again_when_a_drawn_row_changes() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut view = view_of(0x1_0000_07a0, arm64_function());
        let plain = ListingContext::default();
        let names = |address| (address == 0x1_0000_0798).then(|| "x8_ready".to_owned());
        let named = ListingContext {
            names: &names,
            ..ListingContext::default()
        };
        let q = || Some(query("x8", 1, None));
        find_frame(&ctx, &mut view, &plain, q());
        let (_, count, _) = find_frame(&ctx, &mut view, &plain, q());
        assert_eq!(count.as_deref(), Some("1 of 2"));
        // The block at 0x100000798 gets a name with x8 in it: the drawn
        // label row disagrees, so the next frame finds again.
        let (_, _, marks) = find_frame(&ctx, &mut view, &named, q());
        assert_eq!(marks, 3, "the drawn row is marked at once");
        find_frame(&ctx, &mut view, &named, q());
        let (_, count, _) = find_frame(&ctx, &mut view, &named, q());
        assert_eq!(count.as_deref(), Some("1 of 3"));
    }

    #[test]
    fn a_copied_range_takes_the_label_rows_inside_it() {
        let instructions = arm64_function();
        let entry = 0x1_0000_07a0;
        let listing = Listing::build(&instructions, entry);
        let context = ListingContext::default();
        let addr = |address| text::addr_col(address, listing.addr_width);
        // 0x798 (loc_100000798) to 0x7a0 (the entry): the entry's label is
        // inside, 0x798's sits above where the range starts.
        let text = copy_rows(&instructions, entry, 2..=4, &context, CopyLabels::Inside);
        let rows: Vec<&str> = text.lines().collect();
        assert_eq!(
            rows,
            [
                format!("{}  20 00 80 52  mov w0, #0x1", addr(0x1_0000_0798)),
                format!("{}  c0 03 5f d6  ret", addr(0x1_0000_079c)),
                format!("{}  sub_1000007a0:", addr(0x1_0000_07a0)),
                format!("{}  e8 03 00 aa  mov x8, x0", addr(0x1_0000_07a0)),
            ]
        );
        // A single line copies alone.
        let one = copy_rows(&instructions, entry, 4..=4, &context, CopyLabels::Inside);
        assert_eq!(one.lines().count(), 1);
        // The whole function: every label, the chunk marked as drawn.
        let all = copy_rows(&instructions, entry, 0..=7, &context, CopyLabels::All);
        let rows: Vec<&str> = all.lines().collect();
        assert_eq!(rows.len(), instructions.len() + 4);
        assert_eq!(rows[0], format!("{}  loc_100000790:", addr(0x1_0000_0790)));
        assert!(
            rows.contains(&format!("{}  loc_1000046f8:  ; chunk", addr(0x1_0000_46f8)).as_str())
        );
        // The label rows read as the listing draws them.
        let fonts = Fonts {
            code: crate::theme::fonts::mono(tokens::CODE),
            bold: crate::theme::fonts::mono_bold(tokens::CODE),
            advance: 8.0,
            row_height: tokens::ROW,
        };
        let columns = Columns::new(&listing, &context, 200);
        for (address, entry, chunk) in [(0x1_0000_07a0, true, false), (0x1_0000_46f8, false, true)]
        {
            assert_eq!(
                label_text(&listing, columns.addr_width, address, chunk, &context),
                label_line(&listing, columns, address, entry, chunk, &context, &fonts)
                    .job
                    .text
            );
        }
        // Without the byte column, none is copied.
        let no_bytes = ListingContext {
            show_bytes: false,
            ..ListingContext::default()
        };
        let text = copy_rows(&instructions, entry, 3..=3, &no_bytes, CopyLabels::Inside);
        assert_eq!(text, format!("{}  ret", addr(0x1_0000_079c)));
    }

    #[test]
    fn copy_function_takes_the_listing_with_its_labels_and_says_so() {
        let instructions = arm64_function();
        let listing = Listing::build(&instructions, 0x1_0000_07a0);
        let names = |address| (address == 0x1_0000_07a0).then(|| "compare".to_owned());
        let context = ListingContext {
            names: &names,
            ..ListingContext::default()
        };
        let (text, notice) = function_copy(&listing, &instructions, &context).unwrap();
        assert_eq!(notice, "Copied compare: 8 instructions");
        assert!(
            text.lines().any(|row| row.ends_with("  compare:")),
            "{text}"
        );
        assert!(
            text.lines().any(|row| row.ends_with("b.le compare")),
            "{text}"
        );
        assert!(function_copy(&Listing::default(), &[], &context).is_none());
    }

    #[test]
    fn data_targets_get_the_card_and_branches_do_not() {
        let instructions = arm64_function();
        let listing = Listing::build(&instructions, 0x1_0000_07a0);
        // adrp x17, $+0x4000: a page, not the global.
        assert!(!is_data_target(&listing, 6, 0x1_0000_8000));
        // adr x0, $+0x8000 and an absolute memory operand: data.
        let data = Listing::build(
            &[
                ins(0x1000, "00000010", "adr x0, $+0x8000", None),
                ins(0x1004, "488b0500000000", "mov rax, [140005000h]", None),
            ],
            0x1000,
        );
        assert!(is_data_target(&data, 0, 0x9000));
        assert!(is_data_target(&data, 1, 0x1_4000_5000));
        // b.le $+0xc: a branch.
        assert!(!is_data_target(&listing, 1, 0x1_0000_07a0));
        // A block of this function is code.
        assert!(!is_data_target(&listing, 0, 0x1_0000_0798));
    }

    #[test]
    fn dragging_past_the_bottom_edge_scrolls_the_listing() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let instructions: Vec<Instruction> = (0..200u64)
            .map(|i| ins(0x1000 + i * 4, "1f2003d5", "nop", None))
            .collect();
        let mut view = view_of(0x1000, instructions);
        let context = ListingContext::default();
        let inside = egui::pos2(200.0, 60.0);
        let below = egui::pos2(200.0, 320.0);
        let mut offset = 0.0;
        let mut frame = |events: Vec<egui::Event>| {
            let input = egui::RawInput { events, ..screen() };
            let mut out = ctx.run_ui(input, |ui| {
                // The listing fills the top 200 pt.
                ui.allocate_ui(vec2(900.0, 200.0), |ui| {
                    instructions_with(ui, &mut view, &context);
                    let id = ui.make_persistent_id(egui::IdSalt::new("disassembly"));
                    offset = egui::scroll_area::State::load(ui.ctx(), id)
                        .map_or(0.0, |state| state.clamped_offset().y);
                });
            });
            out.textures_delta.clear();
            offset
        };
        frame(vec![]);
        frame(vec![egui::Event::PointerMoved(inside)]);
        frame(vec![egui::Event::PointerButton {
            pos: inside,
            button: egui::PointerButton::Primary,
            pressed: true,
            modifiers: Default::default(),
        }]);
        frame(vec![egui::Event::PointerMoved(below)]);
        let mut last = 0.0;
        for _ in 0..6 {
            let now = frame(vec![]);
            assert!(now >= last);
            last = now;
        }
        assert!(last > 0.0, "scrolled down while held past the edge");
        // Released: it stops.
        frame(vec![egui::Event::PointerButton {
            pos: below,
            button: egui::PointerButton::Primary,
            pressed: false,
            modifiers: Default::default(),
        }]);
        let stopped = frame(vec![]);
        assert_eq!(frame(vec![]), stopped);
    }
}
