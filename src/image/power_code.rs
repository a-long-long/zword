//! What a PowerPC ELF image says about its functions where the call of
//! one does not name the address its symbol does: the import stubs of the
//! linker, the local entry points of ELFv2 and the descriptors of ELFv1.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    Image,
    loader_slots::{MAX_STUB_CODE, TOO_MUCH_CODE},
    table_reader::{Page, Segments},
};
use crate::power::{self, Variant};
use crate::power_plt::{self, MAX_STUB_BYTES, Slot32, Table};

/// See [`Image::power_stubs`], [`Image::code_extents`] and
/// [`Image::power_noreturn_name`].
#[derive(Default)]
pub(super) struct Code {
    stubs: BTreeMap<u64, u64>,
    extents: BTreeMap<u64, Option<u64>>,
    noreturn: BTreeMap<u64, String>,
    /// See [`Image::power_stubs_unread`].
    unread: Option<&'static str>,
    /// See [`Image::power_stubs_without_slot`].
    without_slot: BTreeSet<u64>,
}

impl Image {
    /// The import stubs of a PowerPC ELF image (`crate::power_plt`),
    /// each with the slot it jumps through: those whose slot a relocation of
    /// the loader binds to a symbol ([`Image::loader_slots`]). Read once, from
    /// the executable segments.
    ///
    /// A 64-bit stub names its slot by the distance from the TOC pointer, which
    /// follows from the section table ([`Image::power_toc`]). A linker gives
    /// an image too large for one TOC several, each with a pointer of its own.
    /// So there are no stubs where a function's first instructions (ELFv2) or
    /// a descriptor (ELFv1) give another pointer than that one, and none in an
    /// image with more than [`MAX_SCANNED`] bytes of code, which is not read
    /// to the end.
    ///
    /// The slot of a 32-bit stub that names it by the distance from `r30`
    /// follows from its callers: each calls it with the address of the same
    /// table in `r30` (`power_plt::Table`). A stub whose callers have
    /// different ones, or none that is known, is left out. One with callers of
    /// both kinds is not: that its slot is an import's agrees with those that
    /// are known. A caller is known by the range a table of the image declares
    /// for its function, an unwind row or a symbol with a size. Without one it
    /// is known only up to its first call.
    pub(crate) fn power_stubs(&self) -> &BTreeMap<u64, u64> {
        &self.power_code().stubs
    }

    /// The code of a 32-bit image that has the form of an import stub whose slot
    /// its callers would have to tell, where none of them does or two differ.
    pub(crate) fn power_stubs_without_slot(&self) -> &BTreeSet<u64> {
        &self.power_code().without_slot
    }

    /// Why [`Image::power_stubs`] has none, or not all, although the image has
    /// import slots.
    pub(crate) fn power_stubs_unread(&self) -> Option<&'static str> {
        self.power_code().unread
    }

    /// Whether the code at `target` has the form of an import stub, whatever
    /// slot it names.
    pub(crate) fn has_power_stub_form(&self, variant: Variant, target: u64) -> bool {
        let mut buffer = [0; MAX_STUB_BYTES];
        self.read_code_into(target, &mut buffer)
            .is_ok_and(|bytes| power_plt::is_stub(variant, self.is_power_elfv1(), bytes))
    }

    /// The `bctr` that does what the `bnectr+` at `address` does where it
    /// jumps, when that ends an import stub of a library that is bound lazily
    /// (`crate::power_plt`). The branch behind it leads to the entry of the
    /// slot, `li r0,number` or `lis` and `ori`, and that branches to the code
    /// that binds a slot for all of them. The `bctr` at the end of that code
    /// is the one.
    pub(crate) fn power_lazy_jump(&self, address: u64) -> Option<u64> {
        /// More than the instructions of that code (`__glink_PLTresolve`).
        const MAX_RESOLVER_WORDS: u64 = 24;
        let variant = Variant::for_architecture(&self.info.architecture)?;
        let (&stub, _) = self.power_stubs().range(..=address).next_back()?;
        if address - stub >= MAX_STUB_BYTES as u64 {
            return None;
        }
        let word = |at: u64| {
            let mut buffer = [0; 4];
            let bytes = self.read_code_into(at, &mut buffer).ok()?;
            Some(variant.word(bytes.try_into().ok()?))
        };
        // The target of `b`.
        let branch = |at: u64| {
            let word = word(at).filter(|word| word & 0xfc00_0003 == 0x4800_0000)?;
            let distance = (word << 6) as i32 >> 6;
            at.checked_add_signed(i64::from(distance))
        };
        let entry = branch(address.checked_add(4)?)?;
        let resolver = [4, 8]
            .into_iter()
            .find_map(|distance| branch(entry.checked_add(distance)?))?;
        (0..MAX_RESOLVER_WORDS)
            .map_while(|index| resolver.checked_add(4 * index))
            .find(|&at| word(at) == Some(power_plt::BCTR))
    }

    /// [`Image::function_extents`] by the address of the code: for an ELFv1
    /// image, whose symbols name descriptors, the code each of those gives.
    pub(crate) fn code_extents(&self) -> &BTreeMap<u64, Option<u64>> {
        if self.is_power_elfv1() {
            &self.power_code().extents
        } else {
            self.function_extents()
        }
    }

    /// The well-known name that says of the function a call of `target`
    /// enters that it does not return ([`Image::noreturn_names`]). `target` is
    /// code: behind the descriptor the symbol names (ELFv1), or the local
    /// entry point behind the instructions that set up the TOC pointer
    /// (ELFv2).
    pub(crate) fn power_noreturn_name(&self, variant: Variant, target: u64) -> Option<&str> {
        if self.is_power_elfv1() {
            return self.power_code().noreturn.get(&target).map(String::as_str);
        }
        let entries = &self.noreturn_names().entries;
        if entries.is_empty() {
            return None;
        }
        entries
            .get(&target)
            .or_else(|| entries.get(&power::call_target(self, variant, target)))
            .map(String::as_str)
    }

    /// The entries of [`Image::noreturn_names`] by the address of the code.
    pub(crate) fn noreturn_code_names(&self) -> &BTreeMap<u64, String> {
        if self.is_power_elfv1() {
            &self.power_code().noreturn
        } else {
            &self.noreturn_names().entries
        }
    }

    fn power_code(&self) -> &Code {
        self.function_evidence
            .power_code
            .get_or_init(|| self.read_power_code().unwrap_or_default())
    }

    fn read_power_code(&self) -> Option<Code> {
        let variant = Variant::for_architecture(&self.info.architecture)
            .filter(|_| self.info.format == "elf")?;
        let mut code = Code::default();
        if self.is_power_elfv1() {
            // Where segments overlap, what a descriptor holds is not known.
            let segments = Segments::of(self);
            let mut page = Page::default();
            let mut code_of = |address| {
                let segments = segments.as_ref()?;
                segments.descriptor_code(&mut page, address)
            };
            for (&start, &end) in self.function_extents() {
                let entry = code_of(start).unwrap_or(start);
                let end = end
                    .and_then(|end| end.checked_sub(start))
                    .and_then(|size| entry.checked_add(size));
                let known = code.extents.entry(entry).or_insert(end);
                *known = known.or(end);
            }
            for (&start, name) in &self.noreturn_names().entries {
                let entry = code_of(start).unwrap_or(start);
                code.noreturn.insert(entry, name.clone());
            }
        }
        let stubs = if self.loader_slots().is_empty() {
            Ok(BTreeMap::new())
        } else if variant.wide() {
            self.read_power_stubs(variant)
        } else {
            self.read_power_stubs_32(variant, &mut code.without_slot)
        };
        match stubs {
            Ok(stubs) => code.stubs = stubs,
            Err(reason) => code.unread = Some(reason),
        }
        if variant.wide() && !self.loader_slots().is_empty() && self.power_toc().is_none() {
            code.unread.get_or_insert(NO_TOC);
        }
        Some(code)
    }

    fn read_power_stubs(
        &self,
        variant: Variant,
    ) -> std::result::Result<BTreeMap<u64, u64>, &'static str> {
        let slots = self.loader_slots();
        let elfv1 = self.is_power_elfv1();
        let toc = self.power_toc();
        let mut stubs = BTreeMap::new();
        let mut scanned = 0_u64;
        for segment in self.info.segments.iter().filter(|part| part.executable) {
            let length = segment.file_size.min(segment.memory_size);
            scanned += length.min(MAX_SCANNED + 1);
            if scanned > MAX_SCANNED {
                return Err(TOO_MUCH_CODE);
            }
            let mut offset = segment.address.wrapping_neg() % 4;
            while offset < length {
                let start = segment.address.checked_add(offset).ok_or(UNREADABLE)?;
                let want = (length - offset).min(WINDOW as u64) as usize;
                let bytes = self.read_code(start, want).map_err(|_| UNREADABLE)?;
                // The last bytes of a window are the first of the next, but
                // for those of the segment's end.
                let last = bytes.len() < WINDOW || offset + WINDOW as u64 >= length;
                let whole = if last {
                    bytes.len()
                } else {
                    WINDOW - MAX_STUB_BYTES
                };
                for at in (0..whole).step_by(4) {
                    let (here, rest) = (start + at as u64, &bytes[at..]);
                    let before = || match at.checked_sub(8) {
                        Some(before) => bytes[before..at].try_into().ok(),
                        None => {
                            let read = self.read_code(here.checked_sub(8)?, 8).ok()?;
                            read.try_into().ok()
                        }
                    };
                    if !elfv1
                        && toc.is_some()
                        && power_plt::entry_toc(variant, here, rest, before)
                            .is_some_and(|own| own != toc)
                    {
                        return Err(SEVERAL_TOCS);
                    }
                    if let Some(slot) = power_plt::stub_slot(variant, elfv1, toc, here, rest)
                        && slots.contains_key(&slot)
                    {
                        stubs.insert(here, slot);
                    }
                }
                if last {
                    break;
                }
                offset += whole as u64;
            }
        }
        if elfv1 && !stubs.is_empty() && !toc.is_some_and(|toc| self.descriptors_have_toc(toc)) {
            return Err(SEVERAL_TOCS);
        }
        Ok(stubs)
    }

    fn read_power_stubs_32(
        &self,
        variant: Variant,
        without_slot: &mut BTreeSet<u64>,
    ) -> std::result::Result<BTreeMap<u64, u64>, &'static str> {
        /// The table the callers of a stub have in `r30`.
        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Callers {
            Unknown,
            One(u32),
            Several,
        }
        impl Callers {
            fn add(&mut self, r30: u32) {
                *self = match *self {
                    Self::Unknown => Self::One(r30),
                    Self::One(other) if other == r30 => Self::One(r30),
                    _ => Self::Several,
                };
            }
        }
        let slots = self.loader_slots();
        let mut stubs = BTreeMap::new();
        let mut open: BTreeMap<u32, (u32, Callers)> = BTreeMap::new();
        let mut last = [0; 4];
        let mut next = None;
        self.visit_power_code(variant, &mut |address, word| {
            if next != Some(address) {
                last = [0; 4];
            }
            next = address.checked_add(4);
            last = [last[1], last[2], last[3], word];
            let Some((count, slot)) = power_plt::stub_32(last) else {
                return;
            };
            let start = address.wrapping_sub(count as u32 * 4 - 4);
            match slot {
                Slot32::At(slot) if slots.contains_key(&u64::from(slot)) => {
                    stubs.insert(u64::from(start), u64::from(slot));
                }
                Slot32::At(_) => {}
                Slot32::FromTable(distance) => {
                    open.insert(start, (distance, Callers::Unknown));
                }
            }
        })?;
        if open.is_empty() {
            return Ok(stubs);
        }
        let mut table = Table::default();
        let mut next = None;
        // The end of the declared range that is being read, or of the code in
        // front of the next one, and the stubs that the range calls.
        let (mut declared, mut end) = (false, 0);
        let mut called = BTreeSet::new();
        let segments = Segments::of(self).filter(|_| !self.loader_writes_code());
        let mut page = Page::default();
        let mut left = MAX_DISTANCES;
        let mut read = |address: u32| {
            left = left.checked_sub(1)?;
            let raw = segments.as_ref()?.fixed_code(&mut page, address.into())?;
            Some(variant.word(raw.try_into().ok()?))
        };
        let settle = |table: &Table,
                      called: &mut BTreeSet<u32>,
                      open: &mut BTreeMap<u32, (u32, Callers)>| {
            let r30 = table.r30().filter(|_| table.holds());
            while let Some(stub) = called.pop_first() {
                if let Some(r30) = r30
                    && let Some((_, callers)) = open.get_mut(&stub)
                {
                    Callers::add(callers, r30);
                }
            }
        };
        self.visit_power_code(variant, &mut |address, word| {
            if next != Some(address) || u64::from(address) >= end {
                settle(&table, &mut called, &mut open);
                (declared, end) = self.declared_code_at(address.into());
                table = Table::at_start(declared);
            }
            next = address.checked_add(4);
            // bl
            if word & 0xfc00_0003 == 0x4800_0001 {
                let distance = ((word << 6) as i32 >> 6) as u32 & !3;
                let stub = address.wrapping_add(distance);
                if let Some(r30) = table.r30()
                    && let Some((_, callers)) = open.get_mut(&stub)
                {
                    if declared {
                        called.insert(stub);
                    } else {
                        callers.add(r30);
                    }
                }
            }
            table.step(address, word, &mut read);
        })?;
        settle(&table, &mut called, &mut open);
        for (start, (distance, callers)) in open {
            let Callers::One(r30) = callers else {
                without_slot.insert(start.into());
                continue;
            };
            let slot = u64::from(r30.wrapping_add(distance));
            if slots.contains_key(&slot) {
                stubs.insert(u64::from(start), slot);
            }
        }
        Ok(stubs)
    }

    /// Whether `address` lies in the range that a table of the image declares
    /// for one function, and where that ends: the row of an unwind index, or
    /// else a symbol with a size, that no other declared start lies in. For
    /// any other address, where the next declared start is.
    fn declared_code_at(&self, address: u64) -> (bool, u64) {
        let starts = self.function_extents();
        let next = address
            .checked_add(1)
            .and_then(|above| starts.range(above..).next())
            .map_or(u64::MAX, |(&next, _)| next);
        let row = |start| {
            let (first, end) = self.unwind_cover()?.range(start)?;
            (first == start).then_some(end)
        };
        starts
            .range(..=address)
            .next_back()
            .and_then(|(&start, &size)| row(start).or(size))
            .filter(|&end| address < end && end <= next)
            .map_or((false, next), |end| (true, end))
    }

    /// Give `visit` each word of the executable segments of a 32-bit image
    /// with its address, in the order of the segments. Not where they have
    /// more than [`MAX_SCANNED`] bytes or cannot be read.
    fn visit_power_code(
        &self,
        variant: Variant,
        visit: &mut dyn FnMut(u32, u32),
    ) -> std::result::Result<(), &'static str> {
        let mut scanned = 0_u64;
        for segment in self.info.segments.iter().filter(|part| part.executable) {
            let length = segment.file_size.min(segment.memory_size);
            scanned += length.min(MAX_SCANNED + 1);
            if scanned > MAX_SCANNED {
                return Err(TOO_MUCH_CODE);
            }
            let mut offset = segment.address.wrapping_neg() % 4;
            while offset + 4 <= length {
                let start = segment.address.checked_add(offset).ok_or(UNREADABLE)?;
                let want = (length - offset).min(WINDOW as u64) as usize;
                let bytes = self.read_code(start, want).map_err(|_| UNREADABLE)?;
                if bytes.len() < 4 {
                    return Err(UNREADABLE);
                }
                for (index, raw) in bytes.chunks_exact(4).enumerate() {
                    let address =
                        u32::try_from(start + index as u64 * 4).map_err(|_| UNREADABLE)?;
                    visit(address, variant.word(raw.try_into().expect("four bytes")));
                }
                offset += bytes.len() as u64 / 4 * 4;
            }
        }
        Ok(())
    }

    /// Whether no descriptor in `.opd` gives another TOC pointer than `toc`: a
    /// descriptor is the address of code followed by one of data. The words of
    /// a file whose loader fills them may be zero, which says nothing.
    fn descriptors_have_toc(&self, toc: u64) -> bool {
        let Some(section) = &self.power_toc_and_descriptors().1 else {
            return true;
        };
        if section.end - section.start > MAX_SCANNED {
            return false;
        }
        let mut code = false;
        let mut at = section.start;
        while at < section.end {
            let want = (section.end - at).min(super::MAX_MAPPED_BYTE_READ as u64) as usize;
            let Ok(read) = self.read_mapped_prefix(at, want) else {
                return false;
            };
            if read.bytes.len() < 8 {
                return section.end - at < 8;
            }
            for raw in read.bytes.chunks_exact(8) {
                let word = u64::from_be_bytes(raw.try_into().expect("eight bytes"));
                let executable = self.is_executable_address(word);
                if code && !executable && word != toc && word != 0 {
                    return false;
                }
                code = executable;
            }
            at += read.bytes.len() as u64 / 8 * 8;
        }
        true
    }
}

/// Bytes of code read at most for the stubs of one image.
const MAX_SCANNED: u64 = MAX_STUB_CODE;
/// Words of the code that are read for the distance of a table.
const MAX_DISTANCES: usize = 1 << 20;
const UNREADABLE: &str = "a part of the code cannot be read";
const SEVERAL_TOCS: &str = "its functions use more than one TOC pointer";
const NO_TOC: &str = "no section table gives its TOC pointer";
/// Bytes read at once.
const WINDOW: usize = 1 << 16;
