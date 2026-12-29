//! The image answers that can change a derived document. Constant folds and
//! Darwin's canary can change the simplified function. Even a data symbol
//! used once can change how many tokens the emitter records in provenance.

use std::cell::RefCell;
use std::collections::{BTreeMap, btree_map::Entry};

use crate::decompile::literals::{
    FIRST_READ_BYTES, FunctionValue, ImportPointer, LiteralSource, StringWindow, WindowAnswer,
};
use crate::decompile::names::AddressName;
use crate::decompile::profile::{
    AARCH64_CALL_ARGUMENTS_PROFILE_OFFSET, ARM_CALL_ARGUMENT_OFFSETS, ProfileId,
    SCALAR_FLOATS_PROFILE_OFFSET, SSA_PROVENANCE_PROFILE_OFFSET, SYSTEM_FLOAT_VALUES_PROFILE,
    base_profile_id, pe_x64_literal_row,
};

use super::MAX_CALLEE_LOG_BYTES;
use super::callee_log::{LiteralVersion, MAX_STRING_BYTES};

/// Recording and replay use the same selected row and graph. Mach-O keeps
/// its original AArch64 layer. Bit 105 covers ELF row 83, scalar Mach-O
/// x64 row 83 and the PE x64 rows that render literals, including leaves
/// without bit 119.
/// A dispatcher with both ARM bits has not been selected for a graph yet.
pub(super) fn version(
    profile: ProfileId,
    architecture: &str,
    format: &str,
) -> Option<LiteralVersion> {
    let calls = profile & ARM_CALL_ARGUMENT_OFFSETS;
    let aarch64 =
        calls == AARCH64_CALL_ARGUMENTS_PROFILE_OFFSET && crate::aarch64::is_aarch64(architecture);
    if format == "macho" && aarch64 {
        return Some(LiteralVersion::MachoAarch64);
    }
    if profile & SSA_PROVENANCE_PROFILE_OFFSET == 0 {
        return None;
    }
    if format == "pe" && architecture == "x86_64" && calls == 0 && pe_x64_literal_row(profile) {
        return Some(LiteralVersion::PeX64);
    }
    // Only scalar candidates keep the Mach-O sweep's row 83 dispatcher.
    // A direct non-scalar selection can have bit 105 alone. ELF scalar
    // rows can have both bits but carry their own rendering layers.
    if format == "macho"
        && architecture == "x86_64"
        && calls == 0
        && base_profile_id(profile) == SYSTEM_FLOAT_VALUES_PROFILE
        && profile & SCALAR_FLOATS_PROFILE_OFFSET != 0
    {
        let selected = crate::decompile::profile::profile(profile)?;
        return (selected.renders_constant_literals()
            && !selected.has_unwind_owners()
            && !selected.has_string_slots()
            && !selected.has_plt_arguments()
            && !selected.has_elf_i386_stack_words()
            && !selected.has_pe_zeroed_arguments())
        .then_some(LiteralVersion::MachoX64);
    }
    if format != "elf" || base_profile_id(profile) != SYSTEM_FLOAT_VALUES_PROFILE {
        return None;
    }
    if architecture == "x86_64" && calls == 0 {
        Some(LiteralVersion::ElfX64)
    } else if aarch64 {
        Some(LiteralVersion::ElfAarch64)
    } else {
        None
    }
}

pub(super) const MAX_WINDOW: usize = crate::decompile::literals::MAX_STRING_BYTES + 2;
pub(super) const MAX_CF_BYTES: usize = 4096;
/// Bound the number of keys independently of their compact encoding.
pub(super) const MAX_ANSWERS: usize = 1 << 16;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct LiteralAnswers {
    pub(super) reads: BTreeMap<(u64, u16), u64>,
    pub(super) imports: BTreeMap<u64, ImportPointer>,
    pub(super) symbols: BTreeMap<u64, (u64, String)>,
    pub(super) functions: BTreeMap<u64, (String, bool)>,
    pub(super) kinds: BTreeMap<u64, FunctionValue>,
    pub(super) addresses: BTreeMap<u64, AddressName>,
    /// Address, layered lookup, requested size. A successful read that
    /// parses as no string still charges its whole length to the budget.
    pub(super) windows: BTreeMap<(u64, bool, u16), WindowAnswer>,
}

impl LiteralAnswers {
    fn window(&self, address: u64, layered: bool, max: usize) -> Option<WindowAnswer> {
        self.windows
            .get(&(address, layered, u16::try_from(max).ok()?))
            .cloned()
    }

    /// Delay compaction until all reads have been charged and repeated
    /// answers compared in full. Keep every byte if a third, overlapping
    /// long request would need its own consistency check.
    pub(super) fn compact_pe_retries(&mut self) -> bool {
        let mut compact = false;
        let mut windows = self.windows.iter_mut().peekable();
        while let Some((&(address, layered, max), answer)) = windows.next() {
            if !layered || usize::from(max) != FIRST_READ_BYTES {
                continue;
            }
            // Layered windows are last at this address, in size order.
            let Some((&(_, _, limit), retry)) = windows.next_if(|((at, ..), _)| *at == address)
            else {
                continue;
            };
            if matches!(retry, WindowAnswer::RejectedFullRead) {
                // Recording from an existing log. The wire validator still
                // requires the adjacent first probe to prove this rejection.
                compact = true;
            } else if windows.peek().is_none_or(|((at, ..), _)| *at != address)
                && let WindowAnswer::Bytes(first) = answer
                && let WindowAnswer::Bytes(long) = retry
                && long.bytes.len() == usize::from(limit)
                && long.bytes.starts_with(&first.bytes)
                && long.previous == first.previous
                && long.pure == first.pure
                && long.wide == first.wide
                && first.rejects_retry(address)
            {
                *retry = WindowAnswer::RejectedFullRead;
                compact = true;
            }
        }
        compact
    }
}

impl LiteralSource for LiteralAnswers {
    fn function_value(&self, address: u64) -> FunctionValue {
        self.kinds
            .get(&address)
            .copied()
            .unwrap_or(FunctionValue::Exact)
    }

    fn string_window(&self, address: u64, max: usize) -> Option<StringWindow> {
        self.window(address, false, max)?.into_bytes()
    }

    fn layer_string_window(&self, address: u64, max: usize) -> Option<StringWindow> {
        self.window(address, true, max)?.into_bytes()
    }

    fn layer_literal_retry(&self, address: u64, max: usize) -> Option<WindowAnswer> {
        self.window(address, true, max)
    }

    fn data_symbol(&self, address: u64) -> Option<(u64, String)> {
        self.symbols.get(&address).cloned()
    }

    fn import_pointer(&self, slot: u64) -> Option<&ImportPointer> {
        self.imports.get(&slot)
    }

    fn read_only_value(&self, address: u64, bits: u16) -> Option<u128> {
        self.reads.get(&(address, bits)).copied().map(u128::from)
    }
}

/// Account for variable-length data before cloning it. The callee codec
/// checks the final size including all keys and nonliteral answers.
#[derive(Default)]
struct Pending {
    answers: Option<Box<LiteralAnswers>>,
    count: usize,
    bytes: usize,
    error: Option<&'static str>,
}

const TOO_LARGE: &str = "serialized artifact exceeds storage limit";

pub(super) struct LiteralRecorder<'a> {
    inner: &'a dyn LiteralSource,
    pending: RefCell<Pending>,
}

impl<'a> LiteralRecorder<'a> {
    pub(super) fn new(inner: &'a dyn LiteralSource) -> Self {
        Self {
            inner,
            pending: RefCell::default(),
        }
    }

    pub(super) fn finish(self) -> (Option<Box<LiteralAnswers>>, Option<&'static str>) {
        let pending = self.pending.into_inner();
        (pending.answers, pending.error)
    }

    /// Always return the original answer to the pipeline. A recording that
    /// cannot be replayed will fail at encode time, before publication.
    fn keep<K: Ord, V: Clone + Eq>(
        &self,
        table: impl FnOnce(&mut LiteralAnswers) -> &mut BTreeMap<K, V>,
        key: K,
        answer: &V,
        size: usize,
    ) {
        let mut pending = self.pending.borrow_mut();
        let Pending {
            answers,
            count,
            bytes,
            error,
        } = &mut *pending;
        if error.is_some() {
            return;
        }
        match table(answers.get_or_insert_with(Default::default)).entry(key) {
            Entry::Occupied(entry) => {
                if entry.get() != answer {
                    *error = Some("literal answers changed while recording");
                }
            }
            Entry::Vacant(entry) => {
                if *count >= MAX_ANSWERS || size > MAX_CALLEE_LOG_BYTES as usize - *bytes {
                    *error = Some(TOO_LARGE);
                    return;
                }
                *count += 1;
                *bytes += size;
                entry.insert(answer.clone());
            }
        }
    }

    pub(super) fn function_start(&self, address: u64, answer: &(String, bool)) {
        self.keep(|a| &mut a.functions, address, answer, text_bytes(&answer.0));
    }

    pub(super) fn address_name(&self, address: u64, answer: &AddressName) {
        let bytes = match answer {
            AddressName::ImportThunk(name) => text_bytes(name),
            AddressName::CfString(bytes) if bytes.len() > MAX_CF_BYTES => usize::MAX,
            AddressName::CfString(bytes) => bytes.len(),
            AddressName::Landing | AddressName::Data => 0,
        };
        self.keep(|a| &mut a.addresses, address, answer, bytes);
    }

    fn keep_window(&self, address: u64, layered: bool, max: usize, answer: &WindowAnswer) {
        let size = answer.charged_len(max);
        if max <= MAX_WINDOW && size <= max {
            self.keep(
                |a| &mut a.windows,
                (address, layered, max as u16),
                answer,
                size,
            );
        } else {
            self.pending.borrow_mut().error = Some(TOO_LARGE);
        }
    }
}

fn text_bytes(text: &str) -> usize {
    if text.len() as u64 <= MAX_STRING_BYTES {
        text.len()
    } else {
        usize::MAX
    }
}

impl LiteralSource for LiteralRecorder<'_> {
    fn function_value(&self, address: u64) -> FunctionValue {
        let answer = self.inner.function_value(address);
        if answer != FunctionValue::Exact {
            self.keep(|a| &mut a.kinds, address, &answer, 0);
        }
        answer
    }

    fn string_window(&self, address: u64, max: usize) -> Option<StringWindow> {
        let answer = WindowAnswer::Bytes(self.inner.string_window(address, max)?);
        self.keep_window(address, false, max, &answer);
        answer.into_bytes()
    }

    fn layer_string_window(&self, address: u64, max: usize) -> Option<StringWindow> {
        let answer = WindowAnswer::Bytes(self.inner.layer_string_window(address, max)?);
        self.keep_window(address, true, max, &answer);
        answer.into_bytes()
    }

    fn layer_literal_retry(&self, address: u64, max: usize) -> Option<WindowAnswer> {
        let answer = self.inner.layer_literal_retry(address, max)?;
        self.keep_window(address, true, max, &answer);
        Some(answer)
    }

    fn data_symbol(&self, address: u64) -> Option<(u64, String)> {
        let answer = self.inner.data_symbol(address)?;
        self.keep(|a| &mut a.symbols, address, &answer, text_bytes(&answer.1));
        Some(answer)
    }

    fn import_pointer(&self, slot: u64) -> Option<&ImportPointer> {
        let answer = self.inner.import_pointer(slot)?;
        let size = text_bytes(&answer.name)
            .saturating_add(text_bytes(&answer.raw))
            .saturating_add(answer.library.as_deref().map_or(0, text_bytes));
        self.keep(|a| &mut a.imports, slot, answer, size);
        Some(answer)
    }

    fn read_only_value(&self, address: u64, bits: u16) -> Option<u128> {
        let answer = self.inner.read_only_value(address, bits)?;
        if let Ok(value) = u64::try_from(answer) {
            self.keep(|a| &mut a.reads, (address, bits), &value, 0);
        } else {
            self.pending.borrow_mut().error = Some("constant data exceeds the load width");
        }
        Some(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decomp_store::{CalleeLog, Recording};
    use crate::decompile::{calls::CalleeSource, profile};

    struct Image;

    impl CalleeSource for Image {
        fn constant_literals(&self) -> Option<&dyn LiteralSource> {
            Some(self)
        }

        fn darwin_stack_check_slot(&self, slot: u64) -> bool {
            slot == 0x2000
        }

        fn function_start(&self, address: u64) -> Option<(String, bool)> {
            (address == 0x2400).then(|| ("alias".to_owned(), false))
        }

        fn address_name(&self, address: u64) -> Option<AddressName> {
            (address == 0x3000).then(|| AddressName::CfString(b"text".to_vec()))
        }
    }

    impl LiteralSource for Image {
        fn function_value(&self, address: u64) -> FunctionValue {
            if address == 0x2400 {
                FunctionValue::Address
            } else {
                FunctionValue::Exact
            }
        }

        fn string_window(&self, _: u64, max: usize) -> Option<StringWindow> {
            Some(StringWindow {
                bytes: vec![0; max],
                previous: None,
                pure: true,
                wide: false,
            })
        }

        fn data_symbol(&self, _: u64) -> Option<(u64, String)> {
            None
        }

        fn layer_string_window(&self, address: u64, max: usize) -> Option<StringWindow> {
            let mut window = self.string_window(address, max)?;
            window.previous = Some(0);
            Some(window)
        }

        fn read_only_value(&self, address: u64, bits: u16) -> Option<u128> {
            match (address, bits) {
                (0x4000, 32) => Some(0),
                (0x4000, 64) => Some(1 << 40),
                _ => None,
            }
        }
    }

    #[test]
    fn a_selected_macho_run_keeps_literals_alongside_its_stack_check() -> anyhow::Result<()> {
        let graph = crate::ir::arm64e_x1_tests::graph(0xd503_201f, 0x1000, "next");
        let selected = profile::for_graph_with_callees(profile::current(), &graph, &Image);
        let ask = |source: &dyn CalleeSource| {
            assert!(source.darwin_stack_check_slot(0x2000));
            assert_eq!(source.function_start(0x2400), Image.function_start(0x2400));
            assert_eq!(source.address_name(0x3000), Image.address_name(0x3000));
            let literals = source.constant_literals().unwrap();
            assert_eq!(literals.function_value(0x2400), FunctionValue::Address);
            for bits in [8, 32, 64] {
                assert_eq!(
                    literals.read_only_value(0x4000, bits),
                    Image.read_only_value(0x4000, bits)
                );
            }
            for max in [2, 256] {
                assert_eq!(
                    literals.string_window(0x5000, max),
                    Image.string_window(0x5000, max)
                );
                assert_eq!(
                    literals.layer_string_window(0x5000, max),
                    Image.layer_string_window(0x5000, max)
                );
            }
        };
        let recording = Recording::for_graph(&Image, selected, &graph);
        ask(&recording);
        let log = recording.into_log();
        let bytes = log.encode(graph.entry)?;
        assert_eq!(&bytes[..2], &[6, 1]);
        let decode = |id, arch: &str, format: &str| {
            CalleeLog::decode_for_profile(&bytes, graph.entry, id, arch, format)
        };
        let saved = decode(selected.id, "aarch64", "macho")?;
        assert_eq!(saved, log);
        ask(&saved);
        assert!(decode(selected.id | ARM_CALL_ARGUMENT_OFFSETS, "aarch64", "macho").is_err());
        assert!(decode(selected.id, "x86_64", "macho").is_err());
        assert!(decode(selected.id, "aarch64", "elf").is_err());

        // Older runs retain exactly the v5 stack-check log.
        let old = profile::for_graph_with_callees(
            profile::before_aarch64_call_arguments(),
            &graph,
            &Image,
        );
        let previous = Recording::for_graph(&Image, old, &graph);
        ask(&previous);
        let legacy = Recording::for_profile(&Image, old);
        assert!(legacy.darwin_stack_check_slot(0x2000));
        let old_bytes = previous.into_log().encode(graph.entry)?;
        assert_eq!(old_bytes[0], 5);
        assert_eq!(old_bytes, legacy.into_log().encode(graph.entry)?);

        let empty = Recording::for_graph(&Image, selected, &graph);
        let source = empty.constant_literals().unwrap();
        assert_eq!(source.function_value(0), FunctionValue::Exact);
        assert_eq!(source.data_symbol(0), None);
        assert_eq!(empty.into_log(), CalleeLog::default());
        Ok(())
    }

    #[test]
    fn macho_x64_scalar_runs_keep_literal_reads_only_on_the_new_profile() -> anyhow::Result<()> {
        const ENTRY: u64 = 0x1000;
        let mut graph = crate::analysis::test_x64_graph(
            &[
                0x48, 0x8b, 0x05, 0xf9, 0x2f, 0, 0, // mov rax, [rip + 0x2ff9]
                0xf2, 0x0f, 0x59, 0xc1, 0xc3, // mulsd xmm0, xmm1; ret
            ],
            ENTRY,
            ENTRY,
        );
        graph.format = "macho".to_owned();
        let old = profile::for_graph_with_callees(profile::before_ssa_provenance(), &graph, &Image);
        let selected = profile::for_graph_with_callees(profile::current(), &graph, &Image);
        assert_eq!(base_profile_id(selected.id), SYSTEM_FLOAT_VALUES_PROFILE);
        assert!(selected.has_scalar_floats() && selected.renders_constant_literals());
        assert_eq!(
            selected.id ^ old.id,
            SSA_PROVENANCE_PROFILE_OFFSET
                | profile::OUTPUTS_025_PROFILE_OFFSET
                | profile::OUTPUTS_026_PROFILE_OFFSET
                | profile::OUTPUTS_027_PROFILE_OFFSET
        );

        let ask = |source: &dyn CalleeSource| {
            let literals = source.constant_literals().unwrap();
            assert_eq!(literals.read_only_value(0x4000, 64), Some(1 << 40));
        };
        let previous = Recording::for_graph(&Image, old, &graph);
        ask(&previous);
        let legacy = previous.into_log().encode(ENTRY)?;
        assert_eq!(legacy, [4, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let empty = Recording::for_graph(&Image, selected, &graph);
        let literals = empty.constant_literals().unwrap();
        assert_eq!(literals.read_only_value(0x4000, 8), None);
        assert_eq!(empty.into_log().encode(ENTRY)?, legacy);

        let recording = Recording::for_graph(&Image, selected, &graph);
        ask(&recording);
        let log = recording.into_log();
        let bytes = log.encode(ENTRY)?;
        assert_eq!(&bytes[..3], &[12, 0, 1]);
        let decode =
            |raw: &[u8], id| CalleeLog::decode_for_profile(raw, ENTRY, id, "x86_64", "macho");
        let replay = decode(&bytes, selected.id)?;
        assert_eq!(replay, log);
        ask(&replay);
        assert_eq!(replay.encode(ENTRY)?, bytes);
        assert!(decode(&bytes, old.id).is_err());
        assert_eq!(decode(&legacy, selected.id)?.encode(ENTRY)?, legacy);
        Ok(())
    }

    #[test]
    fn only_distinct_answers_spend_the_recording_budget() {
        for (count, bytes) in [
            (MAX_ANSWERS - 1, 0),
            (0, MAX_CALLEE_LOG_BYTES as usize - MAX_WINDOW),
        ] {
            let recorder = LiteralRecorder::new(&Image);
            // Start with just enough room for one further window.
            recorder.pending.borrow_mut().count = count;
            recorder.pending.borrow_mut().bytes = bytes;
            let expected = Image.string_window(0, MAX_WINDOW);
            for _ in 0..2 {
                assert_eq!(recorder.string_window(0, MAX_WINDOW), expected);
            }
            assert_eq!(recorder.pending.borrow().count, count + 1);
            assert_eq!(recorder.pending.borrow().bytes, bytes + MAX_WINDOW);
            assert!(recorder.pending.borrow().error.is_none());
            // A different lookup of the same bytes has a different key.
            assert_eq!(
                recorder.layer_string_window(0, MAX_WINDOW),
                Image.layer_string_window(0, MAX_WINDOW)
            );
            let (answers, error) = recorder.finish();
            assert_eq!(answers.unwrap().windows.len(), 1);
            assert_eq!(error, Some(TOO_LARGE));
        }
    }

    #[test]
    fn an_unrecordable_answer_reaches_the_renderer_but_prevents_encoding() {
        let graph = crate::ir::arm64e_x1_tests::graph(0xd503_201f, 0x1000, "next");
        let profile = profile::for_graph_with_callees(profile::current(), &graph, &Image);
        let recording = Recording::for_graph(&Image, profile, &graph);
        let source = recording.constant_literals().unwrap();
        assert_eq!(
            source.string_window(0, MAX_WINDOW + 1),
            Image.string_window(0, MAX_WINDOW + 1)
        );
        let error = recording.into_log().encode(graph.entry).unwrap_err();
        assert_eq!(error.to_string(), TOO_LARGE);
    }

    #[test]
    fn conflicting_answers_cannot_produce_a_log() {
        let recorder = LiteralRecorder::new(&Image);
        recorder.address_name(0x1000, &AddressName::Landing);
        recorder.address_name(0x1000, &AddressName::Data);
        assert!(recorder.finish().1.is_some());
    }
}
