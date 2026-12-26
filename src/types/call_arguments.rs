//! Arguments a declared function does not take.
//!
//! What a call passes is read from the registers the caller wrote and what
//! the callee reads. Where neither ends the list, it has registers that are
//! no argument (`/* arguments inferred */`). The prototype of the callee ends
//! it: what stands behind goes, unless evaluating it does something. A list
//! that then is the one of the declaration is not inferred any more.
//!
//! The registers do not say how integers and floating-point numbers follow
//! each other, so the list has the integers first. C takes an argument by its
//! place: where every one is known, they are written in the declared order.

use std::ops::Range;

use super::{
    present::LineEdit,
    values::matching,
    void_returns::{effects, mask},
};
use crate::decompile::{
    SourceLine,
    tokens::{EntityRef, TokenKind},
};

/// What a function takes in registers, and that it takes nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Taken {
    /// Integers and numbers have registers of their own. Where numbers are
    /// not `in_order`, more of them than declared say nothing of which.
    Registers {
        integers: usize,
        numbers: usize,
        in_order: bool,
    },
    /// Every argument has the register of its position (Windows on x86-64);
    /// a bit for each position that is a number.
    Positions { count: usize, numbers: u32 },
    /// Not each argument has a certain place in the list: one can be on the
    /// stack or a structure. `whole`: the code takes them all, and is not a
    /// copy without some of them.
    Unplaced { whole: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Callee {
    pub taken: Taken,
    /// Each argument is one parameter.
    pub exact: bool,
    /// Where the argument of each parameter stands in a list that has the
    /// integers first and then the numbers by their registers. Empty where the
    /// declaration has them in that order too. For [`Taken::Unplaced`] it says
    /// of the first parameters, as far as that is known, which are numbers (1)
    /// and which are not (0).
    pub order: Vec<u8>,
    /// A bit for each number of eight bytes, by its place among the numbers,
    /// or by its position.
    pub wide: u32,
    /// The declared result is one whose address AArch64 passes in x8.
    pub through_x8: bool,
    /// ARM32 passes nothing in R1: an argument of eight bytes is behind one
    /// word, in R2 and R3. The integers of `taken` count the empty register.
    /// None where the file does not say that it follows AAPCS32: before it the
    /// argument was in R1 and R2.
    pub second_empty: Option<bool>,
}

/// Whether `mask` has the bit of `place`.
fn has_bit(mask: u32, place: usize) -> bool {
    let place = u32::try_from(place).unwrap_or(u32::MAX);
    mask.checked_shr(place).is_some_and(|bits| bits % 2 == 1)
}

impl Callee {
    /// Whether the last of `numbers` numbers has eight bytes.
    fn is_wide(&self, numbers: usize) -> bool {
        has_bit(self.wide, numbers.saturating_sub(1))
    }
}

/// What a list lacks.
#[derive(Debug, PartialEq, Eq)]
enum Missing {
    /// These argument registers of integers.
    Integers(Range<usize>),
    /// A number, or perhaps one.
    Number,
    /// The integer in R1, and the text has the one behind it in its place.
    Second,
}

/// A call that shows less than its function takes.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Short {
    pub address: u64,
    /// The name in the text.
    pub name: String,
    missing: Missing,
}

impl Short {
    /// Whether the code of the function, which reads the argument registers
    /// of integers in `mask`, reads none of those that are not shown.
    pub fn unread(&self, mask: u32) -> bool {
        match &self.missing {
            Missing::Integers(registers) => registers
                .clone()
                .all(|register| register < 32 && mask & (1 << register) == 0),
            Missing::Number | Missing::Second => false,
        }
    }
}

#[derive(Default)]
pub(super) struct Calls {
    /// The lines without the arguments that go: spaces stand there. None
    /// where nothing changes.
    pub lines: Option<Vec<SourceLine>>,
    /// By the index of the line.
    pub edits: Vec<(usize, LineEdit)>,
    pub short: Vec<Short>,
    pub reordered: Vec<Reordered>,
    /// The functions, by address and name, of the calls whose list has another
    /// order than the declaration and cannot be written in that one.
    pub unordered: Vec<(u64, String)>,
}

/// A list that has every argument of the declaration, in another order.
pub(super) struct Reordered {
    /// The index of the line.
    pub line: usize,
    /// The address and the name of the function called.
    pub function: (u64, String),
    arguments: Vec<Range<usize>>,
    /// [`Callee::order`].
    order: Vec<u8>,
    /// Takes the remark away, where nothing is left open.
    pub note: Option<LineEdit>,
}

impl Reordered {
    /// Whether each of `edits` leaves the arguments apart, so that they can
    /// change their places.
    pub fn fits(&self, edits: &[LineEdit]) -> bool {
        let arguments = &self.arguments;
        let inside = |edit: &LineEdit| {
            let within = |from: usize, to: usize| from <= edit.start && edit.end <= to;
            within(0, arguments[0].start)
                || arguments.iter().any(|one| within(one.start, one.end))
                || arguments
                    .windows(2)
                    .any(|two| within(two[0].end, two[1].start))
                || arguments[arguments.len() - 1].end <= edit.start
                    && self
                        .note
                        .as_ref()
                        .is_none_or(|note| edit.end <= note.start || note.end <= edit.start)
        };
        edits.iter().all(inside)
    }

    /// The arguments that get another place.
    pub fn moves(&self) -> impl Iterator<Item = Moved> {
        let places = self.arguments.iter().zip(&self.order);
        places.filter_map(move |(place, &from)| {
            let argument = &self.arguments[usize::from(from)];
            (place != argument).then_some(Moved {
                line: self.line as u32,
                start: place.start as u32,
                end: place.end as u32,
                from: argument.start as u32,
                to: argument.end as u32,
            })
        })
    }
}

/// An argument of a call: `from..to` of the stored line is written where
/// `start..end` stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Moved {
    pub line: u32,
    pub start: u32,
    pub end: u32,
    pub from: u32,
    pub to: u32,
}

/// A piece of a stored line.
pub(crate) struct Part {
    pub range: Range<usize>,
    /// What is put in at its start and at its end is a part of it.
    first: bool,
    last: bool,
}

impl Part {
    /// All of a line of `len` bytes.
    pub fn line(len: usize) -> Self {
        Self {
            range: 0..len,
            first: true,
            last: true,
        }
    }

    /// Whether an edit of `start..end` is one of this piece.
    pub fn has(&self, start: usize, end: usize) -> bool {
        let Range {
            start: from,
            end: to,
        } = self.range;
        if start < end {
            return from <= start && start < to;
        }
        (from < start || self.first && from == start) && (start < to || self.last && start == to)
    }

    /// Its pieces in the order they are written. `moved` are the arguments of
    /// the line that get another place, by the place.
    pub fn split(self, moved: &[Moved]) -> Vec<Self> {
        let mut parts = Vec::new();
        self.add(moved, &mut parts);
        parts
    }

    fn add(self, moved: &[Moved], parts: &mut Vec<Self>) {
        let Self {
            range,
            mut first,
            last,
        } = self;
        let mut at = range.start;
        for one in moved {
            let place = one.start as usize..one.end as usize;
            // The list of a call never begins or ends where an argument does.
            if place.start < at || place.start <= range.start || place.end >= range.end {
                continue;
            }
            parts.push(Self {
                range: at..place.start,
                first,
                last: false,
            });
            let argument = Self {
                range: one.from as usize..one.to as usize,
                first: true,
                last: true,
            };
            argument.add(moved, parts);
            (at, first) = (place.end, false);
        }
        parts.push(Self {
            range: at..range.end,
            first,
            last,
        });
    }
}

const NOTE: &str = "/* arguments inferred";
const UNCERTAIN: &str = "/*?*/";

/// `callee` is asked for the function at an address, with the name the text
/// has for it.
pub(super) fn compare(
    lines: &[SourceLine],
    mut callee: impl FnMut(u64, &str) -> Option<Callee>,
) -> Calls {
    let mut found = Calls::default();
    for (index, line) in lines.iter().enumerate() {
        if !line.text.contains(NOTE) {
            continue;
        }
        let code = mask(&line.text);
        for token in &line.tokens {
            let (TokenKind::Function, Some(EntityRef::Address { address })) =
                (token.kind, token.entity)
            else {
                continue;
            };
            let start = token.start as usize;
            let open = start + usize::from(token.len);
            let Some(arguments) = inferred(line, &code, open) else {
                continue;
            };
            let name = &line.text[start..open];
            let Some(callee) = callee(address, name) else {
                continue;
            };
            if let Taken::Unplaced { whole } = callee.taken {
                let ahead = usize::from(result_ahead(line, open));
                let arguments = arguments.get(ahead..).unwrap_or_default();
                if is_out_of_order(line, arguments, &callee.order, whole) {
                    found.unordered.push((address, name.to_owned()));
                }
                continue;
            }
            let Changes {
                edits,
                missing,
                unordered,
                reordered,
            } = changes(line, &code, open, &arguments, &callee);
            if let Some((arguments, order, note)) = reordered {
                found.reordered.push(Reordered {
                    line: index,
                    function: (address, name.to_owned()),
                    arguments,
                    order,
                    note,
                });
            }
            if unordered {
                found.unordered.push((address, name.to_owned()));
            }
            if let Some(missing) = missing {
                found.short.push(Short {
                    address,
                    name: name.to_owned(),
                    missing,
                });
            }
            for edit in edits {
                let gone = edit.start..edit.end;
                let shown = &mut found.lines.get_or_insert_with(|| lines.to_vec())[index];
                shown.tokens.retain(|token| {
                    let start = token.start as usize;
                    start < gone.start || start >= gone.end
                });
                let spaces = " ".repeat(gone.len());
                shown.text.replace_range(gone, &spaces);
                found.edits.push((index, edit));
            }
        }
    }
    found
}

/// The arguments of the call whose bracket opens at `open`, when the text
/// says that their number is inferred.
fn inferred(line: &SourceLine, code: &[u8], open: usize) -> Option<Vec<Range<usize>>> {
    if code.get(open) != Some(&b'(') {
        return None;
    }
    let end = matching(std::str::from_utf8(code).ok()?, open)?;
    if !line.text.get(end..)?.trim_start().starts_with(NOTE) {
        return None;
    }
    let mut depth = 0usize;
    let mut starts = vec![open + 1];
    for (at, byte) in code.iter().enumerate().take(end - 1).skip(open + 1) {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.checked_sub(1)?,
            b',' if depth == 0 => starts.push(at + 1),
            _ => {}
        }
    }
    let ends = starts[1..].iter().map(|next| next - 1);
    let ends = ends.chain(std::iter::once(end - 1));
    let mut found = Vec::with_capacity(starts.len());
    for (&start, end) in starts.iter().zip(ends) {
        let text = line.text.get(start..end)?;
        let from = start + text.len() - text.trim_start().len();
        // `xmm0=v1` and `&rdx=v2` are further results and what a call leaves
        // in a register.
        let value = code[from..end].trim_ascii_start();
        let name = value
            .iter()
            .position(|byte| !matches!(byte, b'&' | b'_') && !byte.is_ascii_alphanumeric());
        let named = name.is_some_and(|at| value[at] == b'=');
        if text.trim().is_empty() || named {
            return None;
        }
        found.push(from..start + text.trim_end().len());
    }
    Some(found)
}

/// Whether a list, whose bracket opens at `open`, begins with the address the
/// function writes its result to. AArch64 passes it in x8, which is the
/// register of no argument. The bracket names the value then; an address the
/// text does not know has the name of the register.
pub(super) fn result_ahead(line: &SourceLine, open: usize) -> bool {
    let bracket = line.tokens.iter().any(|token| {
        token.kind == TokenKind::Punct
            && token.start as usize == open
            && matches!(token.entity, Some(EntityRef::Value { .. }))
    });
    bracket || line.text[open..].starts_with("(unknown_x8_")
}

/// Whether 32-bit ARM code leaves R1 out of the list and the argument behind the
/// first is in R2. The comma between the two names the value then.
fn leaves_second_out(line: &SourceLine, arguments: &[Range<usize>]) -> bool {
    let [first, second, ..] = arguments else {
        return false;
    };
    line.tokens.iter().any(|token| {
        token.kind == TokenKind::Punct
            && (first.end..second.start).contains(&(token.start as usize))
            && matches!(token.entity, Some(EntityRef::Value { .. }))
    })
}

/// An argument without the mark in front of it.
fn label(text: &str) -> &str {
    text.strip_prefix(UNCERTAIN).unwrap_or(text).trim_start()
}

/// `/*double*/ v1`, `/*xmm1*/ xmm1`.
fn is_number(text: &str) -> bool {
    label(text).starts_with("/*")
}

/// Whether an argument stands where the declaration has one of the other kind,
/// which comes further behind in the list. `declared` is [`Callee::order`] of
/// [`Taken::Unplaced`].
fn is_out_of_order(
    line: &SourceLine,
    arguments: &[Range<usize>],
    declared: &[u8],
    whole: bool,
) -> bool {
    let texts = || arguments.iter().map(|at| &line.text[at.clone()]);
    if texts().any(|text| matches!(text, "?" | "...")) {
        return false;
    }
    let kind = |text| u8::from(is_number(text));
    if !whole {
        // Those the copy takes have the order they are declared in. One too
        // many is not a matter of the order.
        let mut left = [0, 1].map(|one| declared.iter().filter(|kind| **kind == one).count());
        let mut declared = declared.iter();
        let sure = texts().filter(|text| !text.starts_with(UNCERTAIN));
        let mut sure = sure.map(kind).filter(|&kind| {
            let left = &mut left[usize::from(kind)];
            let known = *left > 0;
            *left = left.saturating_sub(1);
            known
        });
        return !sure.all(|kind| declared.any(|one| *one == kind));
    }
    let listed: Vec<u8> = texts().map(kind).collect();
    let mut pairs = listed.iter().zip(declared);
    let other = pairs.position(|(listed, declared)| listed != declared);
    other.is_some_and(|at| listed[at..].contains(&declared[at]))
}

struct Changes {
    edits: Vec<LineEdit>,
    missing: Option<Missing>,
    /// Whether the list has every argument and stays in another order than
    /// the declared one.
    unordered: bool,
    /// The arguments of a list in another order than the declared one, the
    /// one that comes to each place, and the edit that takes the remark away.
    reordered: Option<(Vec<Range<usize>>, Vec<u8>, Option<LineEdit>)>,
}

fn changes(
    line: &SourceLine,
    code: &[u8],
    open_at: usize,
    arguments: &[Range<usize>],
    callee: &Callee,
) -> Changes {
    let taken = callee.taken;
    let ahead = usize::from(result_ahead(line, open_at));
    let (address, arguments) = arguments.split_at(ahead.min(arguments.len()));
    let edit = |start: usize, end: usize, text: &str| LineEdit {
        start,
        end,
        text: text.to_owned(),
        kind: "argument",
        was: line.text[start..end].to_owned(),
        declared: None,
    };
    let (mut integers, mut numbers) = (0usize, 0usize);
    let mut edits = Vec::new();
    // Whether an argument stays of which the text says that the function may
    // not take it. The same goes for the address of a result.
    let mut uncertain = address
        .iter()
        .any(|address| !callee.through_x8 || line.text[address.clone()].starts_with(UNCERTAIN));
    let labelled = || {
        let texts = arguments
            .iter()
            .map(|argument| &line.text[argument.clone()]);
        texts.filter(|text| is_number(text)).count()
    };
    // `f(r0, r2, r3)`.
    let second_out = matches!(taken, Taken::Registers { .. }) && leaves_second_out(line, arguments);
    // `?` and `...` stand for what the text does not know.
    let mut whole = true;
    // The arguments that stay, where they can get another order: the declared
    // integers and numbers among them, and those the function does not take.
    let mut stay = Vec::new();
    let mut of_kind: [Vec<u8>; 3] = Default::default();
    // The end of the last argument that stays, and the first one behind it
    // that goes.
    let (mut kept, mut gone) = (address.last().map(|address| address.end), None::<usize>);
    for (index, argument) in arguments.iter().enumerate() {
        let text = &line.text[argument.clone()];
        let marked = text.starts_with(UNCERTAIN);
        let label = label(text);
        let number = is_number(text);
        // How many of its kind there are up to this one.
        let kind = if number { &mut numbers } else { &mut integers };
        *kind += 1 + usize::from(second_out && index == 1);
        let open = matches!(text, "?" | "...");
        let excess = match taken {
            Taken::Positions { count, .. } => index >= count,
            // It can be the number that the list does not have.
            Taken::Registers { numbers, .. } if open && numbers > labelled() => false,
            Taken::Registers {
                numbers, in_order, ..
            } if number => *kind > numbers && (in_order || numbers == 0),
            Taken::Registers { integers, .. } => {
                *kind > integers || callee.second_empty == Some(true) && *kind == 2
            }
            Taken::Unplaced { .. } => false,
        };
        if excess {
            let effects = effects(line, code, argument.clone());
            if effects.nothing() {
                gone.get_or_insert(argument.start);
                continue;
            }
            // It stays, as one the function does not take.
            if !marked {
                edits.push(edit(argument.start, argument.start, "/*?*/ "));
            }
        }
        if let Some(from) = gone.take() {
            match kept {
                // The comma behind the last one that stays belongs to this.
                Some(end) => edits.push(edit(end, arguments[index - 1].end, "")),
                None => edits.push(edit(from, argument.start, "")),
            }
        }
        kept = Some(argument.end);
        if !callee.order.is_empty() {
            let kind = if excess { 2 } else { usize::from(number) };
            of_kind[kind].push(stay.len() as u8);
            stay.push(argument.clone());
        }
        // A number of another size than the declared one is not it, nor is
        // what the other register of a position has.
        let (wide, wanted) = match taken {
            Taken::Positions { numbers, .. } => {
                (has_bit(callee.wide, index), has_bit(numbers, index))
            }
            _ => (callee.is_wide(numbers), number),
        };
        let size = if wide { "/*float*/" } else { "/*double*/" };
        let other = wanted != number || label.starts_with(size);
        uncertain |= marked || excess || other;
        whole &= !open;
    }
    let (listed, takes, number) = match taken {
        Taken::Positions { count, numbers } => {
            let short = arguments.len() < count;
            (arguments.len(), count, short && numbers != 0)
        }
        Taken::Registers {
            integers: takes,
            numbers: count,
            ..
        } => (integers, takes, numbers < count),
        Taken::Unplaced { .. } => (0, 0, false),
    };
    let missing = match number {
        _ if !whole => None,
        // The declaration has an argument in the register that is left out.
        _ if second_out && callee.second_empty == Some(false) && takes > 1 => Some(Missing::Second),
        true => Some(Missing::Number),
        false => (listed < takes).then_some(Missing::Integers(listed..takes)),
    };
    // Which of several numbers is the declared one is not known.
    let several = matches!(
        taken,
        Taken::Registers { numbers: count, in_order: false, .. } if numbers > count && count > 0
    );
    uncertain |= several;
    let close = arguments.last().or(address.last());
    let close = close.map_or(open_at + 1, |last| last.end);
    if gone.is_some() {
        edits.push(edit(kept.unwrap_or(open_at + 1), close, ""));
    }
    // An empty list says nothing that is inferred, nor does one that is the
    // declaration's.
    let settled = callee.exact && whole && missing.is_none() && !uncertain;
    let mut remark = None;
    if (kept.is_none() && gone.is_some() || settled)
        && let Some(note) = line.text[close..].find(NOTE)
        && let Some(length) = line.text[close + note..].find("*/")
    {
        let end = close + note + length + 2;
        let from = close + line.text[close..].find(')').map_or(0, |at| at + 1);
        remark = Some(edit(from, end, ""));
    }
    let mut unordered = whole && missing.is_none() && !callee.order.is_empty();
    let mut reordered = None;
    let [mut declared, declared_numbers, further] = of_kind;
    declared.extend(declared_numbers);
    if unordered && !several && declared.len() == callee.order.len() && stay.len() < 0x100 {
        let of_parameter = callee.order.iter().map(|&at| declared[usize::from(at)]);
        // What the function does not take comes behind.
        let order = of_parameter.chain(further).collect();
        reordered = Some((stay, order, remark.take()));
        unordered = false;
    }
    edits.extend(remark);
    Changes {
        edits,
        missing,
        unordered,
        reordered,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::{origin::Basis, tokens::Token};

    /// The line with its functions as tokens: `f` at 1, `g` at 2.
    fn line(text: &str) -> SourceLine {
        let mut line = SourceLine {
            text: text.to_owned(),
            source: None,
            call_sites: Vec::new(),
            stack_accesses: Vec::new(),
            tokens: Vec::new(),
        };
        for (at, _) in text.match_indices(['f', 'g']) {
            let before = text[..at].bytes().next_back();
            let word = before.is_some_and(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
            if word || text.as_bytes().get(at + 1) != Some(&b'(') {
                continue;
            }
            line.tokens.push(Token {
                start: at as u32,
                len: 1,
                kind: TokenKind::Function,
                origin: 0,
                basis: Basis::Derived,
                origin_truncated: false,
                entity: Some(EntityRef::Address {
                    address: 1 + u64::from(text.as_bytes()[at] == b'g'),
                }),
                assumption: None,
            });
        }
        line
    }

    fn shown(text: &str, taken: Taken) -> String {
        shown_of(text, callee(taken, false))
    }

    fn callee(taken: Taken, exact: bool) -> Callee {
        Callee {
            taken,
            exact,
            order: Vec::new(),
            wide: !0,
            through_x8: false,
            second_empty: Some(false),
        }
    }

    fn shown_of(text: &str, callee: Callee) -> String {
        shown_in(line(text), callee)
    }

    fn shown_in(line: SourceLine, callee: Callee) -> String {
        let text = line.text.clone();
        let text = text.as_str();
        let lines = [line];
        let found = compare(&lines, |address, _| (address == 1).then(|| callee.clone()));
        match &found.lines {
            Some(left) => assert_eq!(left[0].text.len(), text.len()),
            None => assert!(found.edits.is_empty()),
        }
        let mut edits: Vec<LineEdit> = found.edits.into_iter().map(|(_, edit)| edit).collect();
        let mut moved = Vec::new();
        for list in &found.reordered {
            assert!(list.fits(&edits), "{text}");
            edits.extend(list.note.clone());
            moved.extend(list.moves());
        }
        edits.sort_by_key(|edit| edit.start);
        moved.sort_by_key(|one| one.start);
        assert!(edits.windows(2).all(|two| two[0].end <= two[1].start));
        written(text, &edits, &moved)
    }

    /// The line as the answer has it.
    fn written(text: &str, edits: &[LineEdit], moved: &[Moved]) -> String {
        let mut shown = String::new();
        let mut done = 0;
        for part in Part::line(text.len()).split(moved) {
            let mut last = part.range.start;
            for edit in edits.iter().filter(|edit| part.has(edit.start, edit.end)) {
                assert_eq!(text[edit.start..edit.end], edit.was);
                shown.push_str(&text[last..edit.start]);
                shown.push_str(&edit.text);
                last = edit.end;
                done += 1;
            }
            shown.push_str(&text[last..part.range.end]);
        }
        assert_eq!(done, edits.len(), "{text}");
        shown
    }

    #[test]
    fn a_call_passes_what_its_function_takes() {
        for (text, integers, numbers, wanted) in [
            (
                "    f(a, b, /*?*/ rdx, v2, v1) /* arguments inferred */;",
                2,
                0,
                "    f(a, b) /* arguments inferred */;",
            ),
            (
                "    if (g(f(a, /*?*/ x1), 3) == 0) return 1;",
                1,
                0,
                "    if (g(f(a, /*?*/ x1), 3) == 0) return 1;",
            ),
            (
                "    v1 = g(f(a, /*?*/ x1) /* arguments inferred */, 3) /* arguments inferred */;",
                1,
                0,
                "    v1 = g(f(a) /* arguments inferred */, 3) /* arguments inferred */;",
            ),
            // Each kind has its own registers.
            (
                "    return f(n, p, /*?*/ rdx, /*double*/ (uint64_t)xmm0, /*?*/ /*xmm1*/ xmm1) /* arguments inferred */;",
                2,
                1,
                "    return f(n, p, /*double*/ (uint64_t)xmm0) /* arguments inferred */;",
            ),
            (
                "    f(n, /*double*/ v1) /* arguments inferred */;",
                0,
                1,
                "    f(/*double*/ v1) /* arguments inferred */;",
            ),
            (
                "    f(a, b + 1, \"x, y)\" /* 0x10 */, &g_2000) /* arguments inferred */; /* tail call */",
                1,
                0,
                "    f(a) /* arguments inferred */; /* tail call */",
            ),
            // None at all.
            (
                "    f(/*?*/ rdi, 5) /* arguments inferred */;",
                0,
                0,
                "    f();",
            ),
            // What does something stays, and says that it is not taken.
            (
                "    f(a, b, g(b), c) /* arguments inferred */;",
                1,
                0,
                "    f(a, /*?*/ g(b)) /* arguments inferred */;",
            ),
            (
                "    f(a, *(uint64_t*)(a + 8), c, /*?*/ *b, 1) /* arguments inferred */;",
                1,
                0,
                "    f(a, /*?*/ *(uint64_t*)(a + 8), /*?*/ *b) /* arguments inferred */;",
            ),
            (
                "    f(b, c, *a, 1) /* arguments inferred */;",
                0,
                0,
                "    f(/*?*/ *a) /* arguments inferred */;",
            ),
        ] {
            let taken = Taken::Registers {
                integers,
                numbers,
                in_order: true,
            };
            assert_eq!(shown(text, taken), wanted);
        }
        // On Windows the fourth register is the fourth argument.
        let text = "    f(a, /*double*/ v1, b, /*?*/ r9) /* arguments inferred */;";
        let two = Taken::Positions {
            count: 2,
            numbers: 0b10,
        };
        assert_eq!(
            shown(text, two),
            "    f(a, /*double*/ v1) /* arguments inferred */;"
        );
    }

    /// The list is the one of the declaration, so nothing of it is inferred.
    #[test]
    fn a_list_as_declared_has_no_remark() {
        let integers = |integers| Taken::Registers {
            integers,
            numbers: 0,
            in_order: true,
        };
        let numbers = |numbers, in_order| Taken::Registers {
            integers: 1,
            numbers,
            in_order,
        };
        for (text, taken, wanted) in [
            (
                "    f(a, b, /*?*/ rdx) /* arguments inferred */; /* tail call */",
                integers(2),
                "    f(a, b); /* tail call */",
            ),
            (
                "    v1 = g(f(a) /* arguments inferred */, 3) /* arguments inferred */;",
                integers(1),
                "    v1 = g(f(a), 3) /* arguments inferred */;",
            ),
            (
                "    f(a, /*double*/ v1) /* arguments inferred */;",
                numbers(1, false),
                "    f(a, /*double*/ v1);",
            ),
            // Which of the two is the declared one is not known.
            (
                "    f(a, /*double*/ v1, /*double*/ v2) /* arguments inferred */;",
                numbers(1, false),
                "    f(a, /*double*/ v1, /*double*/ v2) /* arguments inferred */;",
            ),
            // The remark stands for these.
            (
                "    f(a, /*?*/ rsi) /* arguments inferred */;",
                integers(2),
                "    f(a, /*?*/ rsi) /* arguments inferred */;",
            ),
            (
                "    f(a, g(b)) /* arguments inferred */;",
                integers(1),
                "    f(a, /*?*/ g(b)) /* arguments inferred */;",
            ),
            (
                "    f(a) /* arguments inferred */;",
                integers(2),
                "    f(a) /* arguments inferred */;",
            ),
            (
                "    f(a, ?) /* arguments inferred */;",
                integers(1),
                "    f(a);",
            ),
            (
                "    f(a, ?) /* arguments inferred */;",
                integers(3),
                "    f(a, ?) /* arguments inferred */;",
            ),
        ] {
            assert_eq!(shown_of(text, callee(taken, true)), wanted);
        }
        // A declaration whose order the list does not have.
        let text = "    f(a, b) /* arguments inferred */;";
        assert_eq!(shown(text, integers(2)), text);
    }

    /// `int f(double, void *)`: the text has the pointer first.
    #[test]
    fn a_list_is_written_in_the_declared_order() {
        let list = |integers, numbers, order: &[u8]| Callee {
            order: order.to_vec(),
            ..callee(
                Taken::Registers {
                    integers,
                    numbers,
                    in_order: true,
                },
                true,
            )
        };
        let one = || list(1, 1, &[1, 0]);
        for (text, callee, wanted) in [
            (
                "    v1 = f(&p, /*double*/ v2) /* arguments inferred */;",
                one(),
                "    v1 = f(/*double*/ v2, &p);",
            ),
            (
                "    return f(a, /*?*/ b, /*?*/ c, /*double*/ v2, /*xmm1*/ xmm1) /* arguments inferred */; /* tail call */",
                one(),
                "    return f(/*double*/ v2, a); /* tail call */",
            ),
            (
                "    f(a, b, c, /*double*/ v1, /*double*/ v2) /* arguments inferred */;",
                list(3, 2, &[0, 3, 1, 4, 2]),
                "    f(a, /*double*/ v1, b, /*double*/ v2, c);",
            ),
            // One call in a list of another, and in one of its own.
            (
                "    g(f(\"x, y)\", /*double*/ v1) /* arguments inferred */, 1) /* arguments inferred */;",
                one(),
                "    g(f(/*double*/ v1, \"x, y)\"), 1) /* arguments inferred */;",
            ),
            (
                "    f(f(a, /*double*/ v1) /* arguments inferred */ + 1, /*double*/ v2) /* arguments inferred */;",
                one(),
                "    f(/*double*/ v2, f(/*double*/ v1, a) + 1);",
            ),
            // One is not there, one is not known, one more is there, and one
            // has another size.
            (
                "    f(a) /* arguments inferred */;",
                one(),
                "    f(a) /* arguments inferred */;",
            ),
            (
                "    f(?, /*double*/ v1) /* arguments inferred */;",
                one(),
                "    f(?, /*double*/ v1) /* arguments inferred */;",
            ),
            (
                "    f(a, g(b), /*double*/ v1) /* arguments inferred */;",
                one(),
                "    f(/*double*/ v1, a, /*?*/ g(b)) /* arguments inferred */;",
            ),
            (
                "    f(a, /*float*/ v1) /* arguments inferred */;",
                one(),
                "    f(/*float*/ v1, a) /* arguments inferred */;",
            ),
            (
                "    f(/*?*/ a, b, /*double*/ v1) /* arguments inferred */;",
                list(2, 1, &[0, 2, 1]),
                "    f(/*?*/ a, /*double*/ v1, b) /* arguments inferred */;",
            ),
        ] {
            let found = compare(&[line(text)], |_, _| Some(callee.clone()));
            assert!(found.unordered.is_empty(), "{text}");
            assert_eq!(shown_of(text, callee), wanted);
        }
        // Which of two numbers is the declared one is not known in ARM code,
        // so the other order stays and is said.
        let text = "    f(a, /*double*/ v1, /*double*/ v2) /* arguments inferred */;";
        let mut callee = one();
        callee.taken = Taken::Registers {
            integers: 1,
            numbers: 1,
            in_order: false,
        };
        let found = compare(&[line(text)], |_, _| Some(callee.clone()));
        assert_eq!(found.unordered.len(), 1);
        assert_eq!(shown_of(text, callee), text);

        // Each edit goes with the argument it is at.
        let text = "    f(ab, /*double*/ v1) /* arguments inferred */;";
        let found = compare(&[line(text)], |_, _| Some(one()));
        let list = &found.reordered[0];
        let edit = |start: usize, end: usize, shown: &str| LineEdit {
            start,
            end,
            text: shown.to_owned(),
            kind: "value",
            was: text[start..end].to_owned(),
            declared: None,
        };
        let mut edits = vec![
            edit(0, 0, "x = "),
            edit(6, 6, "("),
            edit(6, 7, "c"),
            edit(8, 8, ")"),
            edit(21, 23, "n"),
        ];
        assert!(list.fits(&edits));
        let moved: Vec<_> = list.moves().collect();
        edits.extend(list.note.clone());
        assert_eq!(
            written(text, &edits, &moved),
            "x =     f(/*double*/ n, (cb));"
        );
        // One that takes more than an argument keeps the list together.
        for (start, end) in [(4, 24), (7, 9), (20, 26), (0, 50), (28, 34)] {
            assert!(!list.fits(&[edit(start, end, "")]), "{start} {end}");
        }
    }

    /// On Windows each position has two registers. What the other one of the
    /// declared kind holds is not the argument, and the remark says so.
    #[test]
    fn an_argument_of_another_kind_keeps_the_remark() {
        // `void f(double, int)`.
        let taken = Taken::Positions {
            count: 2,
            numbers: 0b01,
        };
        let shown = |list: &str, wide| {
            let callee = Callee {
                wide,
                ..callee(taken, true)
            };
            shown_of(&format!("    f({list}) /* arguments inferred */;"), callee)
        };
        for list in ["/*double*/ v1, 3", "/*xmm0*/ xmm0, 3"] {
            assert_eq!(shown(list, 0b01), format!("    f({list});"));
        }
        assert_eq!(shown("/*float*/ v1, 3", 0), "    f(/*float*/ v1, 3);");
        for (list, wide) in [
            ("rcx, 3", 0b01),
            ("/*double*/ v1, /*xmm1*/ xmm1", 0b01),
            ("/*float*/ v1, 3", 0b01),
            ("/*double*/ v1, 3", 0),
        ] {
            let expected = format!("    f({list}) /* arguments inferred */;");
            assert_eq!(shown(list, wide), expected);
        }
    }

    /// `struct big make(long, long)` on AArch64: the address in x8 stands in
    /// front of the arguments and is none of them.
    #[test]
    fn the_address_of_a_result_is_no_argument() {
        let make = |integers, numbers, order: &[u8]| Callee {
            order: order.to_vec(),
            through_x8: true,
            ..callee(
                Taken::Registers {
                    integers,
                    numbers,
                    in_order: true,
                },
                true,
            )
        };
        let ahead = |text: &str| {
            let mut line = line(text);
            let name = line.tokens[0].clone();
            line.tokens.push(Token {
                start: name.start + u32::from(name.len),
                kind: TokenKind::Punct,
                entity: Some(EntityRef::Value { id: 7 }),
                ..name
            });
            line
        };
        for (list, callee, wanted) in [
            ("&v, p, 7", make(2, 0, &[]), "&v, p, 7"),
            ("&v, p, 7, /*?*/ x2", make(2, 0, &[]), "&v, p, 7"),
            ("&v, /*?*/ x0", make(0, 0, &[]), "&v"),
            (
                "&v, p, /*double*/ v1",
                make(1, 1, &[1, 0]),
                "&v, /*double*/ v1, p",
            ),
            ("&v", make(0, 0, &[]), "&v"),
        ] {
            let text = format!("    f({list}) /* arguments inferred */;");
            assert_eq!(shown_in(ahead(&text), callee), format!("    f({wanted});"));
        }
        // It is not sure that it is one, or the declaration has none.
        let none = Callee {
            through_x8: false,
            ..make(1, 0, &[])
        };
        for (list, callee) in [("/*?*/ &v, p", make(1, 0, &[])), ("&v, p", none)] {
            let text = format!("    f({list}) /* arguments inferred */;");
            assert_eq!(shown_in(ahead(&text), callee), text);
        }
        // The second argument is missing, and not the third.
        let text = "    f(&v, p) /* arguments inferred */;";
        let found = compare(&[ahead(text)], |_, _| Some(make(2, 0, &[])));
        assert_eq!(found.short[0].missing, Missing::Integers(1..2));
        assert!(found.edits.is_empty() && found.reordered.is_empty());
        // An address the text does not know, without a token for it.
        let text = "    f(unknown_x8_10, p, 7) /* arguments inferred */;";
        assert_eq!(
            shown_of(text, make(2, 0, &[])),
            "    f(unknown_x8_10, p, 7);"
        );
        // Without a sign the first one is an argument as every other.
        let text = "    f(a, b, 7) /* arguments inferred */;";
        assert_eq!(shown_of(text, make(2, 0, &[])), "    f(a, b);");
    }

    #[test]
    fn a_call_that_passes_too_little_is_found() {
        let taken = Taken::Registers {
            integers: 1,
            numbers: 1,
            in_order: false,
        };
        for (text, short) in [
            ("    f(a, /*double*/ v1) /* arguments inferred */;", false),
            ("    f(a) /* arguments inferred */;", true),
            ("    f(/*double*/ v1) /* arguments inferred */;", true),
            // The number is missing, whatever else is there.
            ("    f(a, b) /* arguments inferred */;", true),
            ("    f(a, ?) /* arguments inferred */;", false),
            // Its list says nothing of a guess.
            ("    f(a);", false),
            ("    g(a) /* arguments inferred */;", false),
        ] {
            let found = compare(&[line(text)], |address, _| {
                (address == 1).then(|| callee(taken, false))
            });
            assert_eq!(!found.short.is_empty(), short, "{text}");
        }
        // It may be the number, so it stays.
        let text = "    f(a, ?) /* arguments inferred */;";
        assert_eq!(shown(text, taken), text);
        // Two numbers where one is declared: which of them is not known.
        let text = "    f(a, /*double*/ v1, /*double*/ v2) /* arguments inferred */;";
        assert_eq!(shown(text, taken), text);
        let missing = |text: &str, taken| {
            let mut found = compare(&[line(text)], |_, _| Some(callee(taken, false)));
            assert_eq!(found.short.len(), 1, "{text}");
            let short = found.short.remove(0);
            assert_eq!((short.address, short.name.as_str()), (1, "f"));
            short
        };
        let four = |numbers| Taken::Positions { count: 5, numbers };
        assert_eq!(missing(text, four(1)).missing, Missing::Number);
        // The code of the function says whether it reads them.
        let short = missing(text, four(0));
        assert_eq!(short.missing, Missing::Integers(3..5));
        assert!(short.unread(0b00111) && short.unread(0));
        assert!(!short.unread(0b01000) && !short.unread(0b10000));
        let short = missing("    f(b) /* arguments inferred */;", taken);
        assert!(!short.unread(0));
    }

    #[test]
    fn other_calls_stay() {
        for text in [
            "    f(a, b);",
            "    f(a) /* arguments inferred */;",
            "    f(a, xmm0=v1) /* arguments inferred */;",
            "    f(a, b, /*?*/ rdx=v1) /* arguments inferred */;",
            "    f(a, b, &rdx=v1) /* arguments inferred */;",
            "    g(a, b) /* arguments inferred */;",
            "    f() /* arguments inferred */;",
            "    f(a, b /* arguments inferred */;",
            "    f(a, , b) /* arguments inferred */;",
            "    f(a, b)) /* arguments inferred */;",
            "    f",
            "    f(",
        ] {
            let taken = Taken::Registers {
                integers: 1,
                numbers: 0,
                in_order: true,
            };
            assert_eq!(shown(text, taken), text);
        }
        // A damaged line is no reason to stop.
        let text = "    v1 = f(a, (b + 1), \"é\", '\\'', /*?*/ x3) /* arguments inferred */;";
        let positions = |count| Taken::Positions { count, numbers: 0 };
        for (end, _) in text.char_indices() {
            shown(&text[..end], positions(0));
            for piece in ["(", ")", "\"", "/*", "*/", ",", "'"] {
                let text = format!("{}{piece}{}", &text[..end], &text[end..]);
                shown(&text, positions(1));
            }
        }
    }
}
