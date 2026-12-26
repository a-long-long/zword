//! Sweep v197. On a stripped Cortex-M ELF two Thumb BL encodings can
//! agree on a destination even though neither caller was reached. Keep
//! only destinations that also save LR on entry. These are speculative:
//! data embedded in text could still have the same encodings.

use super::*;
use crate::arm32::{self, DecodeProfile};

const THUMB: InstructionSet = InstructionSet::Arm32(ArmMode::Thumb);
const SPECULATIVE: CandidateConfidence = CandidateConfidence::Speculative;

/// Two sites per target, only in the one immutable .text. Keep the
/// evidence table bounded independently of the discovery candidate cap.
const MAX_TARGETS: usize = 1 << 16;

struct Text<'a> {
    base: u64,
    bytes: &'a [u8],
    literals: AddressBits,
    after_return: AddressBits,
}

impl Text<'_> {
    fn instruction(&self, address: u64) -> Option<&[u8]> {
        let at = usize::try_from(address.checked_sub(self.base)?).ok()?;
        let bytes = self.bytes.get(at..)?;
        let first = u16::from_le_bytes(*bytes.first_chunk()?);
        let len = if first >= 0xe800 { 4 } else { 2 };
        bytes.get(..len)
    }

    /// A halfword immediately following a possible wide prefix might
    /// itself be a suffix. An IT governs up to four instructions, so
    /// conservatively exclude every potential slot, even after data.
    fn boundary(&self, address: u64) -> bool {
        let Some(at) = address
            .checked_sub(self.base)
            .and_then(|at| usize::try_from(at).ok())
        else {
            return false;
        };
        if at % 2 != 0 || at >= self.bytes.len() {
            return false;
        }
        self.bytes[..at]
            .last_chunk()
            .is_none_or(|b| u16::from_le_bytes(*b) < 0xe800)
            && !self.possible_it_slot(at)
    }

    fn possible_it_slot(&self, at: usize) -> bool {
        self.bytes[at.saturating_sub(14)..at]
            .chunks_exact(2)
            .any(|b| b[1] == 0xbf && b[0] & 15 != 0)
    }

    /// Thumb PC-relative loads can veto their literal even after both
    /// witnesses. A slot supplies no pointer or candidate of its own.
    fn mark_literal(&mut self, address: u64) {
        let Some(bytes) = self.instruction(address) else {
            return;
        };
        let (slot, len) = if let Some(slot) =
            crate::quick_refs::arm32_literal_pool(ArmMode::Thumb, bytes, address)
        {
            (slot, 4)
        } else {
            let &[a, b, c, d] = bytes else { return };
            let first = u16::from_le_bytes([a, b]);
            let second = u16::from_le_bytes([c, d]);
            let scaled = u64::from(c) * 4;
            let (offset, len) = match first & 0xff7f {
                // LDRB / LDRSB, LDRH / LDRSH, LDRD, VLDR S / D.
                0xf81f | 0xf91f => (u64::from(second & 0xfff), 1),
                0xf83f | 0xf93f => (u64::from(second & 0xfff), 2),
                0xe95f => (scaled, 8),
                0xed1f | 0xed5f if second & 0xe00 == 0xa00 => {
                    (scaled, if second & 0x100 == 0 { 4 } else { 8 })
                }
                _ => return,
            };
            let pc = (address + 4) & !3;
            let slot = if first & 0x80 != 0 {
                pc + offset
            } else {
                pc.wrapping_sub(offset)
            };
            (slot & 0xffff_ffff, len)
        };
        let end = self.base + self.bytes.len() as u64;
        self.literals
            .insert_range(slot.max(self.base)..(slot + len).min(end));
    }

    fn available(&self, state: &Traversal<'_>, address: u64, len: usize) -> bool {
        let range = address..address + len as u64;
        self.literals.next_member(range.clone()).is_none()
            && state.decoded.covered.next_member(range.clone()).is_none()
            && state.thumb_it_slots.range(range.clone()).next().is_none()
            && state.candidates.range(range).next().is_none()
    }

    fn frame(&self, state: &Traversal<'_>, target: u64) -> bool {
        let Some(bytes) = self.instruction(target) else {
            return false;
        };
        let saves_lr = match bytes {
            // PUSH T1, or STMDB sp! with LR and at least one other
            // register, with neither SP nor PC in the list (PUSH T2).
            [_, 0xb5] => true,
            [0x2d, 0xe9, lo, hi] => {
                let mask = u16::from_le_bytes([*lo, *hi]);
                mask & 0xe000 == 0x4000 && mask & 0x1fff != 0
            }
            _ => false,
        };
        saves_lr
            && self.boundary(target)
            && !state.queued.contains(target)
            && !Self::inside_retained(state, target)
            && self.available(state, target, bytes.len())
    }

    // The stripped image has no declared sizes. Its ordinary extents
    // end by the next entry. Do not split an earlier inferred interval
    // even if there is a hole in the decoded bytes.
    fn inside_retained(state: &Traversal<'_>, target: u64) -> bool {
        state
            .candidates
            .range(..target)
            .next_back()
            .and_then(|(_, previous)| previous.extent)
            .is_some_and(|extent| target < extent.end)
    }

    fn sources(&mut self, state: &mut Traversal<'_>) -> Option<BTreeMap<u64, [u64; 2]>> {
        let mut pairs = BTreeMap::new();
        let cap = state.limits.max_candidates.min(MAX_TARGETS);
        // Mark potential function boundaries once, in instruction order,
        // so a run of padding cannot be rescanned for every transfer.
        let mut after_return = false;
        let mut after_call = false;
        let mut at = 0;
        while at + 2 <= self.bytes.len() {
            let source = self.base + at as u64;
            let Some(encoded) = self.instruction(source) else {
                break;
            };
            let half = u16::from_le_bytes(*encoded.first_chunk().unwrap());
            let next = at + encoded.len();
            let call = arm32::direct_call(ArmMode::Thumb, encoded, source);
            if after_return && half != 0xbf00 {
                self.after_return.insert(source);
            }
            if half == 0xbf00 || half == 0x4770 || half & 0xff00 == 0xbd00 {
                // NOP padding can follow a BX LR or POP {..., PC}. Neither
                // a conditional return nor a literal can establish a split.
                after_return = (half != 0xbf00 || after_return)
                    // Literal data can desynchronize the linear scan.
                    // A return after a BL still has a known boundary if
                    // the preceding call has its own unambiguous start.
                    && (after_call || self.boundary(source))
                    && !self.possible_it_slot(at)
                    && !state.decoded.is_interior(source)
                    && self.literals.next_member(source..source + 2).is_none();
            } else {
                after_return = false;
            }
            after_call = matches!(call, Some((_, ArmMode::Thumb)))
                && self.boundary(source)
                && !state.decoded.is_interior(source)
                && self.literals.next_member(source..source + 4).is_none();
            at = next;
            let Some((target, ArmMode::Thumb)) = call else {
                continue;
            };
            if target.abs_diff(source + 4) > 1 << 24
                || (source..=source + 4).contains(&target)
                || !self.boundary(source)
                || !self.available(state, source, 4)
                || !self.frame(state, target)
            {
                continue;
            }
            if pairs.len() == cap && !pairs.contains_key(&target) {
                state.warnings.insert("Thumb call evidence limit reached");
                return None;
            }
            // A repeated first site denotes one witness. The ascending
            // scan retains the first two distinct non-overlapping sites.
            let pair = pairs.entry(target).or_insert([source; 2]);
            if pair[0] == pair[1] && source >= pair[0] + 4 {
                pair[1] = source;
            }
        }
        Some(pairs)
    }

    fn decode(&self, state: &mut Traversal<'_>, address: u64) -> Option<arm32::Decoded> {
        let bytes = self.instruction(address)?;
        if bytes[..2] == [0, 0]
            || bytes[..2] == [0xff, 0xff]
            || self
                .literals
                .next_member(address..address + bytes.len() as u64)
                .is_some()
        {
            return None;
        }
        if state.attempts >= state.limits.max_instructions {
            state.warnings.insert("instruction decode limit reached");
            return None;
        }
        if state
            .decode_read_budget
            .saturating_sub(state.decode_read_bytes)
            < bytes.len()
        {
            state.warnings.insert("decode read budget reached");
            return None;
        }
        state.attempts += 1;
        state.decode_read_bytes += bytes.len();
        Some(arm32::decode_with_profile(
            ArmMode::Thumb,
            bytes,
            address,
            DecodeProfile::System,
        ))
    }

    /// Preserve the completed walk and its IT state. A speculative path
    /// cannot replay the verified seeds, promote a tail or literal jump,
    /// or add evidence to an existing candidate. Branches stay local.
    fn follow(&self, state: &mut Traversal<'_>) {
        // Use the same intervals for every path. A secondary inference
        // must not become corroboration for the next one in queue order.
        let seeds: Vec<_> = state.candidates.keys().copied().collect();
        while let Some((mut pc, _, _)) = state.pending.pop_front() {
            let start = pc;
            let mut it = ThumbItState::default();
            loop {
                if state.decoded.is_start(pc) {
                    break;
                }
                let Some(decoded) = self.decode(state, pc) else {
                    state
                        .warnings
                        .insert("speculative Thumb path stopped at unverified bytes");
                    break;
                };
                let len = decoded.len();
                let next = pc + len as u64;
                if state.decoded.is_interior(pc)
                    || state.decoded.next_start(pc..next).is_some()
                    || state.thumb_it_slots.range(pc..next).next().is_some()
                    || state
                        .candidates
                        .range(pc + u64::from(pc == start)..next)
                        .next()
                        .is_some()
                {
                    state
                        .warnings
                        .insert("speculative Thumb path overlaps other code");
                    break;
                }
                let bytes = self.instruction(pc).expect("bounded instruction");
                let ThumbItStep::Instruction {
                    flow: Some(flow), ..
                } = it.step(pc, bytes, decoded.flow())
                else {
                    state
                        .warnings
                        .insert("speculative Thumb path has unsupported control flow");
                    break;
                };
                state.decoded.insert(pc, len as u8);
                state.decoded_end = state.decoded_end.max(next);
                match flow {
                    FlowControl::Next => {}
                    FlowControl::Return => break,
                    FlowControl::Call
                    | FlowControl::ConditionalBranch
                    | FlowControl::UnconditionalBranch => {
                        if decoded.target_mode() == Some(ArmMode::Arm) {
                            state
                                .warnings
                                .insert("speculative Thumb path changes instruction mode");
                            break;
                        }
                        let target = decoded.direct_target(pc).filter(|&target| {
                            decoded.target_mode() == Some(ArmMode::Thumb)
                                && target.abs_diff(pc + 4) <= 1 << 24
                                && target != next
                                && (flow != FlowControl::Call || !(pc..next).contains(&target))
                                && self.boundary(target)
                        });
                        if !target.is_some_and(|target| {
                            self.transfer(state, target, pc, flow == FlowControl::Call, &seeds)
                        }) {
                            state
                                .warnings
                                .insert("speculative Thumb transfer remains unresolved");
                            if flow == FlowControl::Call {
                                break;
                            }
                        }
                        if flow == FlowControl::UnconditionalBranch {
                            break;
                        }
                    }
                    _ => {
                        state
                            .warnings
                            .insert("speculative Thumb transfer remains unresolved");
                        break;
                    }
                }
                pc = next;
            }
        }
    }

    fn transfer(
        &self,
        state: &mut Traversal<'_>,
        target: u64,
        source: u64,
        call: bool,
        seeds: &[u64],
    ) -> bool {
        // An earlier walk can decode the first instruction but reject
        // its mode switch, or queue the address and fail to decode it.
        let Some(first) = self.decode(state, target) else {
            return false;
        };
        if first.flow().is_none() || first.target_mode() == Some(ArmMode::Arm) {
            return false;
        }
        // An internal helper can also be entered by BL. Within the
        // same seed interval require an independent frame or a return
        // before the target, even for bytes already decoded locally.
        if Self::inside_retained(state, target)
            || (call
                && seeds.binary_search(&target).is_err()
                && seeds.partition_point(|&a| a <= source)
                    == seeds.partition_point(|&a| a <= target)
                && !self.after_return.contains(target)
                && !self.frame(state, target))
        {
            return false;
        }
        if state.decoded.is_start(target) {
            return true;
        }
        if state.queued.contains(target) || !self.available(state, target, first.len()) {
            return false;
        }
        if state.pending.len() >= state.limits.max_candidates {
            state.warnings.insert("candidate limit reached");
            return false;
        }
        if call {
            state.candidate_in_mode(
                target,
                SPECULATIVE,
                CandidateEvidence::Arm32SpeculativeCall { source },
                THUMB,
            );
        } else {
            state.enqueue(target, SPECULATIVE, THUMB);
        }
        true
    }
}

impl Traversal<'_> {
    pub(super) fn seed_thumb_calls(
        &mut self,
        discovery: &mut Discovery,
        user_starts: &[UserStart],
    ) {
        if !self.pending.is_empty() {
            self.warnings
                .insert("Thumb call scan skipped after incomplete traversal");
            return;
        }
        if self.candidates.len() >= self.limits.max_candidates {
            self.warnings.insert("candidate limit reached");
            return;
        }
        if self
            .candidates
            .values()
            .any(|candidate| candidate.arm_mode != Some(ArmMode::Thumb))
            || user_starts
                .iter()
                .any(|entry| entry.arm_mode != Some(ArmMode::Thumb))
        {
            self.warnings
                .insert("Thumb call scan skipped on conflicting instruction modes");
            return;
        }
        let Some((base, range, captured)) = self.image.arm32_thumb_call_text() else {
            self.warnings.insert("Thumb call scan lacks verified text");
            return;
        };
        let bytes = &captured[range];
        // Reserve the complete scan before inspecting bytes. Both passes
        // visit at most one position per halfword. If either pass cannot
        // fit, there is no safe prefix (a later LDR could veto a site).
        let scan = bytes.len() * 2;
        let attempts = bytes.len();
        if self
            .limits
            .max_scan_bytes
            .saturating_sub(discovery.scanned_bytes)
            < scan
        {
            self.warnings.insert("executable gap scan limit reached");
            return;
        }
        if self.limits.max_instructions.saturating_sub(self.attempts) < attempts {
            self.warnings.insert("instruction decode limit reached");
            return;
        }
        if self
            .decode_read_budget
            .saturating_sub(self.decode_read_bytes)
            < scan
        {
            self.warnings.insert("decode read budget reached");
            return;
        }
        discovery.scanned_bytes += scan;
        self.attempts += attempts;
        self.decode_read_bytes += scan;
        let mut text = Text {
            base,
            bytes,
            literals: AddressBits::new(base..base + bytes.len() as u64),
            after_return: AddressBits::new(base..base + bytes.len() as u64),
        };
        for at in (0..bytes.len()).step_by(2) {
            text.mark_literal(base + at as u64);
        }
        let Some(pairs) = text.sources(self) else {
            discovery
                .limits_reached
                .push(DiscoveryLimitReached::MetadataRows);
            return;
        };
        for (target, sources) in pairs {
            if sources[0] == sources[1] {
                continue;
            }
            if self.candidates.len() == self.limits.max_candidates {
                self.warnings.insert("candidate limit reached");
                break;
            }
            self.candidate_in_mode(
                target,
                SPECULATIVE,
                CandidateEvidence::Arm32ThumbCalls { sources },
                THUMB,
            );
        }
        if !self.pending.is_empty() {
            self.warnings
                .insert("additional Thumb starts from call encodings are speculative");
            text.follow(self);
        }
    }
}

/// A stripped linker fixture. The entry returns immediately. Two
/// otherwise unreachable runs BL to +60, which in turn calls +76.
#[cfg(test)]
pub(crate) fn thumb_call_fixture() -> Vec<u8> {
    let mut bytes = include_bytes!("../../tests/fixtures/arm32_modes/cortex-m.elf").to_vec();
    let code = &mut bytes[0x100..0x152];
    for half in code[16..].chunks_exact_mut(2) {
        half.copy_from_slice(&0xbf00u16.to_le_bytes());
    }
    for (at, word) in [
        (16, 0x4770u16),
        (24, 0xf000),
        (26, 0xf810),
        (40, 0xf000),
        (42, 0xf808),
        (60, 0xb510),
        (62, 0xf000),
        (64, 0xf805),
        (66, 0xbd10),
        (76, 0x4770),
    ] {
        code[at..at + 2].copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x0800_0000;

    fn image(bytes: &[u8]) -> Image {
        Image::open_snapshot_bytes(std::path::Path::new("thumb.elf"), bytes.into()).unwrap()
    }

    fn policy() -> DiscoveryPolicy {
        DiscoveryPolicy {
            arm32_thumb_calls: true,
            ..DiscoveryPolicy::CURRENT
        }
    }

    fn find(bytes: &[u8]) -> Discovery {
        discover_with_policy(&image(bytes), DiscoveryLimits::default(), policy())
    }

    fn starts(result: &Discovery) -> Vec<u64> {
        result
            .candidates
            .iter()
            .map(|entry| entry.address - BASE)
            .collect()
    }

    fn change(changes: &[(usize, u16)]) -> Vec<u8> {
        let mut bytes = thumb_call_fixture();
        for &(at, word) in changes {
            bytes[0x100 + at..0x102 + at].copy_from_slice(&word.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn two_bl_sites_seed_the_frame_then_its_direct_callee() {
        let bytes = thumb_call_fixture();
        let old = discover(&image(&bytes), DiscoveryLimits::default());
        assert_eq!(starts(&old), [16]);
        let current = find(&bytes);
        assert_eq!(starts(&current), [16, 60, 76]);
        assert_eq!(current.status, DiscoveryStatus::Partial);
        assert!(current.limits_reached.is_empty());
        assert_eq!(current.scanned_bytes, 164);
        assert_eq!(
            current.candidates[0].confidence,
            old.candidates[0].confidence
        );
        assert_eq!(current.candidates[0].evidence, old.candidates[0].evidence);
        assert_eq!(current.candidates[0], old.candidates[0]);
        for candidate in &current.candidates[1..] {
            assert_eq!(candidate.confidence, SPECULATIVE);
            assert_eq!(candidate.arm_mode, Some(ArmMode::Thumb));
            // No speculative start may look like a call the walk reached.
            assert!(
                !candidate
                    .evidence
                    .iter()
                    .any(|e| matches!(e, CandidateEvidence::DirectCall { .. }))
            );
        }
        assert_eq!(
            current.candidates[1].evidence,
            [CandidateEvidence::Arm32ThumbCalls {
                sources: [BASE + 24, BASE + 40]
            }]
        );
        assert_eq!(
            current.candidates[2].evidence,
            [CandidateEvidence::Arm32SpeculativeCall { source: BASE + 62 }]
        );
        // The first two addresses are retained even with three witnesses.
        let third = find(&change(&[(48, 0xf000), (50, 0xf804)]));
        assert_eq!(third.candidates[1].evidence, current.candidates[1].evidence);
        // The source sites are not decoded and are still in the gap.
        assert!(
            current
                .unexplored_ranges
                .iter()
                .any(|gap| gap.start <= BASE + 24 && gap.end >= BASE + 44)
        );
        let wide = find(&change(&[(60, 0xe92d), (62, 0x4010), (64, 0xbd10)]));
        assert_eq!(starts(&wide), [16, 60]);
        // No four-byte alignment requirement for a Thumb start.
        let half = find(&change(&[
            (26, 0xf811),
            (42, 0xf809),
            (60, 0xbf00),
            (62, 0xb510),
            (64, 0xbd10),
        ]));
        assert_eq!(starts(&half), [16, 62]);
    }

    #[test]
    fn scan_rejects_ambiguous_widths_it_slots_literals_and_bad_pushes() {
        for changes in [
            &[(24, 0xbf00)][..], // only one call
            &[(26, 0xe810)],     // BLX
            &[(26, 0xb810)],     // B.W
            &[(22, 0xf000)],     // potential wide suffix at source
            &[(58, 0xf000)],     // potential wide suffix at target
            &[(10, 0xbf08)],     // possible fourth IT slot
            &[(38, 0xbf08)],
            &[(58, 0xbf08)],
            &[(20, 0x4800)],               // LDR r0,[pc] names source +24
            &[(48, 0x4802)],               // literal at +60
            &[(72, 0xf85f), (74, 0x0010)], // backward literal at +60
            &[(48, 0xf89f), (50, 9)],      // byte literal at +61
            &[(48, 0xf8bf), (50, 8)],      // halfword at +60
            &[(48, 0xe9df), (50, 0x0101)], // doubleword at +56
            &[(48, 0xed9f), (50, 0x0b01)], // double at +56
            &[(60, 0x0000)],
            &[(60, 0xb410)],                             // LR absent
            &[(60, 0xe92d), (62, 0xc010)],               // PC
            &[(60, 0xe92d), (62, 0x6010)],               // SP
            &[(60, 0xe92d), (62, 0x4000)],               // LR alone in T2
            &[(26, 0xf81a), (42, 0xf812), (80, 0xe92d)], // truncated wide PUSH
        ] {
            assert_eq!(starts(&find(&change(changes))), [16], "{changes:x?}");
        }
        for changes in [
            &[(76, 0)][..], // no zero padding seed
            &[
                (62, 0xf000),
                (64, 0xe800),
                (66, 0xf000),
                (68, 0xf803),
                (70, 0xbd10),
            ], // BLX to A32 before another BL
            &[(76, 0xffff)],
            &[
                (62, 0xf7ff),
                (64, 0xfffe), // BL to itself cannot return
                (66, 0xf000),
                (68, 0xf803),
                (70, 0xbd10),
            ],
            &[
                (16, 0xd01e), // B.EQ queues +80 in the ordinary walk
                (18, 0x4770),
                (64, 0xf807), // speculative BL to the failed address
                (66, 0xf000),
                (68, 0xf803), // later BL to +76 must stay unreachable
                (70, 0xbd10),
                (80, 0xe92d), // truncated
            ],
            &[(76, 0xf000), (78, 0xe800)], // target starts with BLX to A32
            &[
                (16, 0xd01c), // prior walk decodes the BLX at +76
                (18, 0x4770),
                (52, 0x4770),
                (66, 0xf7ff),
                (68, 0xfff7), // must not follow the later BL to +52
                (70, 0xbd10),
                (76, 0xf000),
                (78, 0xe800),
                (80, 0x4770),
            ],
            &[(74, 0xbf08)],
            &[(74, 0xf000)],
            &[(72, 0x4800)], // literal at +76
            &[(64, 0xf809)], // target beyond the section
        ] {
            assert_eq!(starts(&find(&change(changes))), [16, 60], "{changes:x?}");
        }
    }

    #[test]
    fn existing_targets_and_user_modes_are_not_reinterpreted() {
        let conflict = discover_with_policy(
            &image(&thumb_call_fixture()),
            DiscoveryLimits::default(),
            DiscoveryPolicy {
                user_starts: vec![UserStart {
                    address: BASE + 16,
                    arm_mode: Some(ArmMode::Arm),
                }],
                ..policy()
            },
        );
        assert_eq!(starts(&conflict), [16]);
        assert_eq!(conflict.scanned_bytes, 0);
        for (at, mode) in [
            (60, ArmMode::Thumb),
            (24, ArmMode::Thumb),
            (40, ArmMode::Arm),
        ] {
            let image = image(&thumb_call_fixture());
            let run = |enabled| {
                discover_with_policy(
                    &image,
                    DiscoveryLimits::default(),
                    DiscoveryPolicy {
                        arm32_thumb_calls: enabled,
                        user_starts: vec![UserStart {
                            address: BASE + at,
                            arm_mode: Some(mode),
                        }],
                        ..DiscoveryPolicy::CURRENT
                    },
                )
            };
            let old = run(false);
            let current = run(true);
            assert_eq!(current.candidates, old.candidates);
            assert!(
                current
                    .candidates
                    .iter()
                    .any(|c| c.address == BASE + at && c.confidence == CandidateConfidence::User)
            );
        }
    }

    #[test]
    fn only_static_stripped_immutable_cortex_m_text_is_eligible() {
        let original = thumb_call_fixture();
        assert!(image(&original).arm32_thumb_call_text().is_some());
        for (offset, byte) in [
            (16, 3),                   // ET_DYN
            (24, 0x10),                // even entry
            (52 + 24, 7),              // writable load
            (52 + 2 * 32, 2),          // PT_DYNAMIC
            (0x200 + 36, b'A'),        // application profile
            (0x200 + 38, 1),           // ARM ISA permitted
            (0x200 + 40, 0),           // no Thumb
            (0x200 + 40, 1),           // Thumb-1 only
            (0x200 + 40, 127),         // unknown Thumb ISA tag
            (628 + 40 + 8, 7),         // writable section
            (628 + 40 + 16, 2),        // mismatched file offset
            (628 + 2 * 40 + 16, 0x34), // alias of .text bytes
            (628 + 2 * 40 + 12, 0x34), // alias of .text addresses
            (628 + 4 * 40 + 4, 2),     // conflicting symbol table
        ] {
            let mut bytes = original.clone();
            bytes[offset] = byte;
            assert!(image(&bytes).arm32_thumb_call_text().is_none(), "{offset}");
        }
        assert!(
            image(include_bytes!(
                "../../tests/fixtures/arm32_modes/cortex-a.elf"
            ))
            .arm32_thumb_call_text()
            .is_none()
        );
        for conflict in [[7, b'A'], [8, 1]] {
            let mut bytes = original.clone();
            bytes[0x200 + 33..0x200 + 35].copy_from_slice(&conflict);
            let parsed = image(&bytes);
            assert_eq!(parsed.arm32_elf_core_mode(BASE), Some(ArmMode::Thumb));
            assert!(parsed.arm32_thumb_call_text().is_none());
        }
        for field in [4, 8] {
            let mut bytes = original.clone();
            let header = 52 + 4 * 32;
            // An exception index pointing into .text by file or virtual address.
            let start = if field == 4 { 0x118 } else { BASE as u32 + 24 };
            bytes[header + field..header + field + 4].copy_from_slice(&start.to_le_bytes());
            assert!(image(&bytes).arm32_thumb_call_text().is_none());
        }
    }

    #[test]
    fn same_interval_calls_need_an_independent_boundary() {
        for changes in [
            &[(66, 0xe7fe)][..], // local helper, no intervening return
            &[
                (52, 0x4770),
                (62, 0xbf00),
                (64, 0xf7ff),
                (66, 0xfffd),
                (68, 0xf7ff),
                (70, 0xfff6),
                (72, 0xe7fe),
            ], // BL back to a decoded NOP cannot justify a later BL
            &[
                (52, 0xf8bf),
                (54, 0x0010),
                (56, 0x4770),
                (64, 0xf806),
                (66, 0xe7fe),
                (72, 0xf000),
                (74, 0xf000),
                (76, 0xbd10),
                (78, 0x4770),
            ], // a literal prefix cannot make a wide branch suffix a POP
            &[(66, 0xe7fe), (72, 0xf000), (74, 0xbd10)], // suffix resembles POP
            &[(66, 0xe7fe), (68, 0x4800), (72, 0x4770)], // literal resembles BX
            &[(66, 0xe7fe), (72, 0xbf08), (74, 0x4770)], // predicated BX
            &[
                (52, 0xb510),
                (54, 0xbd10),
                (66, 0xf7ff),
                (68, 0xfff7),
                (70, 0xe7fe),
            ], // do not continue into the second BL
        ] {
            let result = find(&change(changes));
            assert_eq!(starts(&result), [16, 60], "{changes:x?}");
            assert!(
                result
                    .warnings
                    .iter()
                    .any(|w| w.contains("transfer remains unresolved"))
            );
        }
        for changes in [
            &[(66, 0xe7fe), (76, 0xb510), (78, 0xbd10)][..], // independent frame
            &[(66, 0x4770)],                                 // BX LR and padding
            &[(66, 0xbf00), (74, 0xbd10)],                   // adjacent POP
        ] {
            assert_eq!(
                starts(&find(&change(changes))),
                [16, 60, 76],
                "{changes:x?}"
            );
        }
    }

    #[test]
    fn speculation_cannot_split_a_retained_extent_or_supply_a_missing_one() {
        // A jump to +68 leaves the frame at +60 in a hole in the entry's
        // inferred extent, which is bounded by the user's start at +76.
        let bytes = change(&[(16, 0xe018), (68, 0x4770)]);
        let run = |enabled| {
            discover_with_policy(
                &image(&bytes),
                DiscoveryLimits::default(),
                DiscoveryPolicy {
                    arm32_thumb_calls: enabled,
                    user_starts: vec![UserStart {
                        address: BASE + 76,
                        arm_mode: Some(ArmMode::Thumb),
                    }],
                    ..DiscoveryPolicy::CURRENT
                },
            )
        };
        let prior = run(false);
        assert_eq!(starts(&prior), [16, 76]);
        assert_eq!(prior.candidates[0].extent.unwrap().end, BASE + 70);
        assert_eq!(run(true).candidates, prior.candidates);

        // Even a local branch must not walk back into a retained hole
        // and manufacture a subsequent callee at +68.
        let hole = change(&[
            (16, 0xe010),
            (52, 0x4770),
            (62, 0xe7ef),
            (64, 0xbf00),
            (66, 0xbf00),
            (32, 0xf000),
            (34, 0xf810),
            (36, 0x4770),
            (68, 0x4770),
        ]);
        let guarded = discover_with_policy(
            &image(&hole),
            DiscoveryLimits::default(),
            DiscoveryPolicy {
                user_starts: vec![UserStart {
                    address: BASE + 76,
                    arm_mode: Some(ArmMode::Thumb),
                }],
                ..policy()
            },
        );
        assert_eq!(starts(&guarded), [16, 60, 76]);
        assert_eq!(guarded.candidates[0].extent.unwrap().end, BASE + 54);

        let mut truncated = change(&[(80, 0xe92d)]);
        truncated[24..28].copy_from_slice(&(BASE as u32 + 81).to_le_bytes());
        let old = discover(&image(&truncated), DiscoveryLimits::default());
        assert_eq!(starts(&old), [80]);
        assert_eq!(old.candidates[0].extent, None);
        let new = find(&truncated);
        assert_eq!(starts(&new), [60, 76, 80]);
        assert_eq!(new.candidates[2], old.candidates[0]);
    }

    #[test]
    fn thumb_evidence_limit_counts_distinct_targets_and_discards_a_cut_scan() {
        // Move .text to the end of the file so it can grow. The fixture's
        // exception index is no longer mapped or allocated.
        const TEXT: usize = 0x400;
        const SH: usize = 628;
        let mut bytes = thumb_call_fixture();
        bytes.resize(TEXT + 0x100, 0);
        bytes.copy_within(0x100..0x152, TEXT);
        let put = |buf: &mut [u8], offset: usize, value: usize| {
            buf[offset..offset + 4].copy_from_slice(&u32::try_from(value).unwrap().to_le_bytes());
        };
        put(&mut bytes, 52 + 4, TEXT);
        put(&mut bytes, SH + 40 + 16, TEXT);
        put(&mut bytes, 52 + 32, 0);
        put(&mut bytes, 52 + 4 * 32, 0);
        put(&mut bytes, SH + 2 * 40 + 8, 0);
        let extend = |buf: &mut Vec<u8>| {
            // Each record has just one BL site and one new frame.
            for half in [0xbf00u16, 0xf000, 0xf801, 0xbf00, 0xb510, 0xbd10] {
                buf.extend_from_slice(&half.to_le_bytes());
            }
        };
        let update_size = |buf: &mut Vec<u8>| {
            let len = buf.len() - TEXT;
            for offset in [52 + 16, 52 + 20, SH + 40 + 20] {
                put(buf, offset, len);
            }
        };

        // The original two calls to +60 use one evidence slot.
        assert_eq!(MAX_TARGETS, 65_536);
        for _ in 1..MAX_TARGETS {
            extend(&mut bytes);
        }
        update_size(&mut bytes);
        let exact = find(&bytes);
        assert_eq!(starts(&exact), [16, 60, 76]);
        assert!(exact.limits_reached.is_empty());

        extend(&mut bytes);
        update_size(&mut bytes);
        let over = find(&bytes);
        assert_eq!(starts(&over), [16]);
        assert_eq!(over.decoded_instructions, 1);
        assert_eq!(over.status, DiscoveryStatus::Partial);
        assert_eq!(over.limits_reached, [DiscoveryLimitReached::MetadataRows]);
        assert!(
            over.warnings
                .iter()
                .any(|w| w == "Thumb call evidence limit reached")
        );
    }

    #[test]
    fn thumb_scan_cuts_are_explicit_and_the_previous_walk_goes_first() {
        let thumb = image(&thumb_call_fixture());
        let limits = DiscoveryLimits::default();
        let run = |limits| discover_with_policy(&thumb, limits, policy());
        let disabled = run(DiscoveryLimits {
            max_scan_bytes: 0,
            ..limits
        });
        assert_eq!(starts(&disabled), [16]);
        assert_eq!(disabled.scanned_bytes, 0);
        assert!(disabled.limits_reached.is_empty());
        for (small, reason) in [
            (
                DiscoveryLimits {
                    max_scan_bytes: 163,
                    ..limits
                },
                DiscoveryLimitReached::GapScanBytes,
            ),
            (
                DiscoveryLimits {
                    max_candidates: 1,
                    ..limits
                },
                DiscoveryLimitReached::Candidates,
            ),
            (
                DiscoveryLimits {
                    max_instructions: 82,
                    ..limits
                },
                DiscoveryLimitReached::DecodeAttempts,
            ),
        ] {
            let cut = run(small);
            assert_eq!(starts(&cut), [16]);
            assert_eq!(cut.decoded_instructions, 1);
            assert_eq!(cut.status, DiscoveryStatus::Partial);
            assert_eq!(cut.limits_reached, [reason]);
        }
        let cut = run(DiscoveryLimits {
            max_candidates: 2,
            ..limits
        });
        assert_eq!(starts(&cut), [16, 60]);
        assert_eq!(cut.limits_reached, [DiscoveryLimitReached::Candidates]);
    }
}
