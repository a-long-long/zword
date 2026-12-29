//! A sweep of a MIPS or SPARC program lists the functions found by the
//! instructions that open them; a plan of an earlier release keeps the
//! functions it was made with.

use super::*;
use crate::discovery::frame_starts_tests::{mips, sparc64};

#[test]
fn only_a_new_plan_has_the_functions_found_by_their_opening() -> Result<()> {
    let programs = [
        mips(&[0x03e0_0008, 0, 0x27bd_ffe0, 0xafbf_001c, 0x03e0_0008, 0]),
        sparc64(&[
            0x81c3_e008,
            0x0100_0000,
            0x9de3_bf50,
            0x81c7_e008,
            0x81e8_0000,
        ]),
    ];
    for bytes in programs {
        let scratch = crate::strings::fixtures::Scratch::new("frame-starts-sweep");
        let root = &scratch.0;
        let binary_id = crate::native_view::publish(root, &bytes)?.binary_id;
        let snapshot = open_snapshot(root, &binary_id)?;
        let limits = DiscoveryLimits::default();
        let new = prepare_sweep_with_snapshot(root, &binary_id, limits, &snapshot)?;
        assert_eq!(new.candidate_count, 2);

        let (key, _) = verified_snapshot_sweep_profile(root, &snapshot, &binary_id)?;
        assert!(made_with_outputs_025(Some(&key)));
        let key = SnapshotCpu::Other.prior_rendering_key(&key.name);
        assert!(!made_with_outputs_025(Some(&key)));
        let old = prepare_sweep_profile(root, &binary_id, limits, key, None, || {
            ImageSource::resolve_in_store(root, &snapshot).map(SweepPlanImage::Stored)
        })?;
        assert_ne!(old.sweep_id, new.sweep_id);
        assert_eq!(old.candidate_count, 1);
    }
    Ok(())
}
