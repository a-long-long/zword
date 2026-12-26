//! How many low bits of a value the expression around it uses.
//!
//! A register has 64 bits and an `int` 32. The text reads the whole register
//! where the instruction does, but `(idx >> 0x1f) & 1` tests bit 31, and
//! `idx << 0x20` keeps the lower half: the bits above the `int` are cut off
//! again, and the declared type describes all that is read. [`low_bits`]
//! follows the expression from the statement down to the value. What it does
//! not know takes all bits.

use super::values::{self, Kind, Scope};
use std::ops::Range;

/// More than any type has.
const ALL: u32 = u32::MAX;

/// Operators, casts and brackets around one value that are followed.
const MAX_STEPS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct LowBits {
    /// The number of low bits that decide the result.
    pub bits: u32,
    /// They are shifted to the left before they are cut off, so the shift
    /// needs the width of the stored type.
    pub shifted: bool,
}

/// How the operators bind, the loosest first. Assignments and `?` group from
/// the right.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Separator,
    Assignment,
    Choice,
    Else,
    Test,
    Or,
    Xor,
    And,
    Shift,
    Sum,
    Product,
}

/// The low bits that count of the value at `place`, which the text gives
/// `width` bits. None where the line does not show it.
///
/// `number` is the size of the floating-point number a register holds. What
/// is above it in the register means nothing, so a copy of the register, an
/// operation that carries the upper part along and a call that is handed the
/// register use only the number.
///
/// With `callees` an argument is what the called function declares.
pub(super) fn low_bits(
    text: &str,
    place: &Range<usize>,
    width: u32,
    number: Option<u32>,
    callees: bool,
    scope: &dyn Scope,
) -> Option<LowBits> {
    let all = LowBits {
        bits: ALL,
        shifted: false,
    };
    // The next line may go on with the expression.
    if !values::without_notes(text).ends_with([';', '{', '}']) {
        return None;
    }
    let whole = |ty: Option<_>| match ty.map(|ty| scope.kind(&ty)) {
        Some(Kind::Int { bits, .. }) => bits,
        _ => ALL,
    };
    let (mut low, mut range) = (all, 0..text.len());
    // Each step leaves a smaller range.
    for _ in 0..MAX_STEPS {
        range = trim(text, range);
        if range == *place {
            return Some(low);
        }
        if range.start > place.start || range.end < place.end {
            return None;
        }
        let found = operator(text, &range)?;
        // `return` binds looser than all but the end of a statement.
        if !matches!(found, Some((Level::Separator, _)))
            && let Some(value) = returned(text, &range).filter(|value| *value <= place.start)
        {
            low = LowBits {
                bits: whole(scope.result()),
                ..all
            };
            range.start = value;
            continue;
        }
        if let Some((level, sign)) = found {
            let (left, right) = (range.start..sign.start, sign.end..range.end);
            let on_left = place.end <= sign.start;
            let other = if on_left { &right } else { &left };
            match (level, &text[sign.clone()]) {
                (Level::Assignment, "<<=" | ">>=" | "/=" | "%=") => low = all,
                (Level::Assignment, _) => {
                    let left = &text[left.clone()];
                    let bits = target(left, scope).map_or(ALL, |ty| whole(Some(ty)));
                    let copy =
                        number.filter(|_| bits >= width && !left.contains(['*', '>', '[', '.']));
                    low = LowBits {
                        bits: copy.unwrap_or(bits),
                        ..all
                    };
                }
                // An argument needs what [`argument`] says, and `for (..)`
                // all.
                (Level::Separator, _) => {}
                (Level::Choice, _) if !on_left => {}
                (Level::Else | Level::Or | Level::Xor | Level::Sum, _) | (_, "*") => {}
                (Level::And, _) => {
                    if let Some(mask) = constant(&text[other.clone()]) {
                        low.bits = low.bits.min(u128::BITS - mask.leading_zeros());
                    }
                }
                (Level::Shift, shift) if on_left => match constant(&text[other.clone()]) {
                    Some(by @ 0..=127) if shift == ">>" => {
                        low.bits = low.bits.saturating_add(by as u32);
                    }
                    Some(by @ 0..=127) => {
                        // C computes in the type of what it shifts.
                        let shifted = trim(text, left.clone());
                        let own = if shifted == *place {
                            width
                        } else {
                            whole(cast(text, &shifted).and_then(|(ty, _)| scope.written(ty)))
                        };
                        low.bits = low.bits.min(own.max(32));
                        if low.bits != ALL {
                            low.bits = low.bits.saturating_sub(by as u32);
                        }
                        low.shifted = true;
                    }
                    _ => low = all,
                },
                _ => low = all,
            }
            range = if on_left { left } else { right };
            continue;
        }
        let first = text[range.clone()].chars().next()?;
        if text[range.clone()].starts_with("/*") {
            range.start += text[range.clone()].find("*/")? + 2;
        } else if let Some((ty, end)) = cast(text, &range).filter(|(_, end)| *end <= place.start) {
            match scope.written(ty).map(|ty| scope.kind(&ty)) {
                Some(Kind::Int { bits, .. }) => low.bits = low.bits.min(bits),
                Some(Kind::Pointer) => {}
                // `(_Bool)n` and `(double)n` depend on every bit.
                _ => low = all,
            }
            range.start = end;
        } else if matches!(first, '-' | '~') {
            range.start += 1;
        } else if matches!(first, '!' | '&' | '*') {
            low = all;
            range.start += 1;
        } else {
            let word = text[range.clone()]
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map_or("", |end| &text[range.start..][..end]);
            let named = &text[range.start + word.len()..range.end];
            match word {
                // `src1=x`: the operand of an instruction by its role.
                _ if named.starts_with('=') => range.start += word.len() + 1,
                "else" | "do" => range.start += word.len(),
                _ => {
                    let bracket = around(text, &range, place)?;
                    if bracket.end <= place.start {
                        // `if (..) value;`
                        if !matches!(word, "if" | "while") {
                            return None;
                        }
                        range.start = bracket.end;
                    } else {
                        // All of the brackets, or an argument, an index or
                        // an address.
                        if bracket != range || first != '(' {
                            let (head, called) = text.split_at(bracket.start);
                            let list = called.starts_with('(');
                            let operands = &text[bracket.start + 1..bracket.end - 1];
                            let at = place.start - bracket.start - 1;
                            let bits = number
                                .filter(|number| list && argument(head, operands, at, *number));
                            let taken = || {
                                let index = commas(text, bracket.start + 1..place.start)?;
                                match scope.kind(&scope.argument(head, index)?) {
                                    Kind::Int { bits, .. } => Some(bits),
                                    Kind::Bool => Some(8),
                                    _ => None,
                                }
                            };
                            let bits = bits.or_else(|| taken().filter(|_| callees && list));
                            low = LowBits {
                                bits: bits.unwrap_or(ALL),
                                ..all
                            };
                        }
                        range = bracket.start + 1..bracket.end - 1;
                    }
                }
            }
        }
    }
    None
}

/// A range without the spaces around it and the notes at its end.
fn trim(text: &str, range: Range<usize>) -> Range<usize> {
    let part = &text[range.clone()];
    let start = range.start + part.len() - part.trim_start().len();
    let end = range.start + values::without_notes(part).len();
    start..end.max(start)
}

/// The loosest operator of a range outside of its brackets: the one that is
/// applied last. The printer puts a space on both sides of each that takes
/// two operands. None if a bracket does not close.
fn operator(text: &str, range: &Range<usize>) -> Option<Option<(Level, Range<usize>)>> {
    const SIGNS: [(&str, Level); 31] = [
        ("<<=", Level::Assignment),
        (">>=", Level::Assignment),
        ("+=", Level::Assignment),
        ("-=", Level::Assignment),
        ("*=", Level::Assignment),
        ("/=", Level::Assignment),
        ("%=", Level::Assignment),
        ("&=", Level::Assignment),
        ("|=", Level::Assignment),
        ("^=", Level::Assignment),
        ("=", Level::Assignment),
        ("?", Level::Choice),
        (":", Level::Else),
        ("||", Level::Test),
        ("&&", Level::Test),
        ("==", Level::Test),
        ("!=", Level::Test),
        ("<=", Level::Test),
        (">=", Level::Test),
        ("<", Level::Test),
        (">", Level::Test),
        ("|", Level::Or),
        ("^", Level::Xor),
        ("&", Level::And),
        ("<<", Level::Shift),
        (">>", Level::Shift),
        ("+", Level::Sum),
        ("-", Level::Sum),
        ("*", Level::Product),
        ("/", Level::Product),
        ("%", Level::Product),
    ];
    let mut loosest: Option<(Level, Range<usize>)> = None;
    let mut at = range.start;
    while at < range.end {
        let rest = &text[at..range.end];
        let next = rest.chars().next()?;
        if rest.starts_with("/*") {
            at += rest.find("*/")? + 2;
            continue;
        }
        if matches!(next, '(' | '[' | '"' | '\'') {
            at = values::matching(text, at).filter(|end| *end <= range.end)?;
            continue;
        }
        let found = if matches!(next, ',' | ';' | '{' | '}') {
            Some((Level::Separator, 1))
        } else if text[..at].ends_with(' ') {
            let end = rest.find(' ').unwrap_or(rest.len());
            let sign = SIGNS.iter().find(|(sign, _)| *sign == &rest[..end]);
            sign.map(|(sign, level)| (*level, sign.len()))
        } else {
            None
        };
        let Some((level, length)) = found else {
            at += next.len_utf8();
            continue;
        };
        // Of equal ones the last is applied last, but for `a = b = c`.
        let from_right = matches!(level, Level::Assignment | Level::Choice);
        if loosest
            .as_ref()
            .is_none_or(|(old, _)| level < *old || level == *old && !from_right)
        {
            loosest = Some((level, at..at + length));
        }
        at += length;
    }
    Some(loosest)
}

/// Where the value of a `return` outside of the brackets of a range begins.
fn returned(text: &str, range: &Range<usize>) -> Option<usize> {
    let mut at = range.start;
    while at < range.end {
        let rest = &text[at..range.end];
        let word = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .unwrap_or(rest.len());
        at += match rest.chars().next()? {
            _ if &rest[..word] == "return" => return Some(at + word),
            _ if word > 0 => word,
            '/' if rest.starts_with("/*") => rest.find("*/")? + 2,
            '(' | '[' | '"' | '\'' => {
                values::matching(text, at).filter(|end| *end <= range.end)? - at
            }
            next => next.len_utf8(),
        };
    }
    None
}

/// The commas of a range outside of its brackets. The bracket the range ends
/// in is one of them.
fn commas(text: &str, range: Range<usize>) -> Option<usize> {
    let (mut at, mut count) = (range.start, 0);
    while at < range.end {
        match text[at..].chars().next()? {
            '(' | '[' | '"' | '\'' => at = values::matching(text, at)?,
            next => {
                count += usize::from(next == ',');
                at += next.len_utf8();
            }
        }
    }
    Some(count)
}

/// The type and the end of a cast at the start of a range.
fn cast<'a>(text: &'a str, range: &Range<usize>) -> Option<(&'a str, usize)> {
    if !text[range.clone()].starts_with('(') {
        return None;
    }
    let end = values::matching(text, range.start).filter(|end| *end < range.end)?;
    let next = text[end..range.end].chars().next()?;
    let operand = next.is_ascii_alphanumeric() || matches!(next, '_' | '(' | '-' | '~' | '*' | '&');
    operand.then(|| (&text[range.start + 1..end - 1], end))
}

/// The bracket of a range that holds the place, or the last one before it.
fn around(text: &str, range: &Range<usize>, place: &Range<usize>) -> Option<Range<usize>> {
    let (mut at, mut last) = (range.start, None);
    while at < place.start {
        let next = text[at..].chars().next()?;
        if !matches!(next, '(' | '[' | '"' | '\'') {
            at += next.len_utf8();
            continue;
        }
        let end = values::matching(text, at).filter(|end| *end <= range.end)?;
        last = Some(at..end);
        if end > place.start {
            break;
        }
        at = end;
    }
    last
}

/// Whether what `head` calls takes a floating-point number of `bits` bits in
/// the register at `at` of its `operands`, or nothing of it: every function
/// but the instructions this program names itself.
fn argument(head: &str, operands: &str, at: usize, bits: u32) -> bool {
    let end = head.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
    let name = &head[end.len()..];
    match name {
        "" => values::through_pointer(head),
        "if" | "while" | "for" | "switch" | "return" => false,
        _ if name.starts_with("__") || name.starts_with("zw_") => {
            instruction(name, operands, at, bits).unwrap_or(false)
        }
        _ => true,
    }
}

/// Whether the instruction `name` on one floating-point number, as
/// `__x86_float_bits64_add__xmm0`, takes one of `bits` bits of the register at
/// `at` of its `operands`, or only what is above the number. None for every
/// other instruction.
fn instruction(name: &str, operands: &str, at: usize, bits: u32) -> Option<bool> {
    let (machine, operation) = ["__x86", "__aarch64", "__arm32"]
        .into_iter()
        .find_map(|machine| Some((machine, name.strip_prefix(machine)?)))?;
    let operation = operation.strip_prefix("_float_")?;
    let operation = operation.strip_prefix("fixed_").unwrap_or(operation);
    let (width, operation) = operation.strip_prefix("bits")?.split_once('_')?;
    let width: u32 = width.parse().ok()?;
    let (operation, target) = operation.split_once("__").unwrap_or((operation, ""));
    let from = ["from_i", "from_u"].into_iter().find_map(|from| {
        let (integer, _) = operation.strip_prefix(from)?.split_once('_')?;
        integer.parse::<u32>().ok()
    });

    // An operand that is a whole register has its name: `xmm1=x`.
    let register = |operand: &Range<usize>| {
        let (name, _) = operands[operand.clone()].split_once('=')?;
        let name = name.trim();
        let numbered = |letters: &&str| {
            let number = name.strip_prefix(*letters);
            number.is_some_and(|number| number.parse::<u8>().is_ok())
        };
        ["xmm", "v", "x", "w"].iter().any(numbered).then_some(name)
    };
    let list = split(operands)?;
    let own = list.iter().find(|operand| operand.contains(&at))?;
    // `cvtss2sd xmm1, xmm0` leaves the upper half of xmm1 as it was and does
    // not read the number in it. An operation on two numbers reads both.
    let upper = match machine {
        "__x86" => {
            let integer = operation.starts_with("integer_") && operation.ends_with("_from_signed");
            (integer || matches!(operation, "widen" | "narrow" | "square_root"))
                && register(own).is_some_and(|name| name.starts_with("xmm"))
        }
        "__aarch64" => {
            let mut others = list.iter().filter(|operand| *operand != own);
            (from.is_some()
                || operation.starts_with("frint")
                || matches!(operation, "abs" | "negate" | "square_root" | "convert"))
                && register(own) == Some(target)
                && others.any(|operand| register(operand).is_some())
        }
        _ => false,
    };
    // A conversion has the name of the number it gives.
    let taken = match (machine, operation) {
        _ if upper => return Some(true),
        (_, "packed_narrow") => return Some(false),
        ("__x86", "narrow") => 64,
        ("__x86", "widen") => 32,
        ("__aarch64", "convert") if width == 64 => 32,
        ("__aarch64", "convert") => 64,
        _ => match from {
            Some(integer) => integer,
            None => return Some(width == bits),
        },
    };
    Some(taken <= bits)
}

/// The places of the operands of a list.
fn split(list: &str) -> Option<Vec<Range<usize>>> {
    let (mut at, mut start, mut found) = (0, 0, Vec::new());
    while at < list.len() {
        match list[at..].chars().next()? {
            '(' | '[' | '"' | '\'' => at = values::matching(list, at)?,
            next => {
                if next == ',' {
                    found.push(start..at);
                    start = at + 1;
                }
                at += next.len_utf8();
            }
        }
    }
    found.push(start..at);
    Some(found)
}

/// The type of what an assignment writes: of `uint32_t v1` or `v1->field_8`.
fn target(left: &str, scope: &dyn Scope) -> Option<super::model::Ty> {
    let left = left.trim();
    values::stored(left, scope).or_else(|| {
        let (ty, name) = left.rsplit_once(' ')?;
        scope.written(ty).filter(|_| !name.starts_with('*'))
    })
}

fn constant(text: &str) -> Option<u128> {
    let text = text.trim();
    match text.strip_prefix("0x") {
        Some(digits) => u128::from_str_radix(digits, 16).ok(),
        None => text.parse().ok(),
    }
}
