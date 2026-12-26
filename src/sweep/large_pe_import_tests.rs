//! The plans of a PE image whose import tables releases up to 0.2.4 refused
//! for their size ([`LARGE_PE_IMPORTS`]).

use super::*;
use fixture::{Body, image, kernel32, libraries};

#[path = "../../tests/pe_import_fixture.rs"]
mod fixture;

#[test]
fn only_a_large_image_has_plans_of_its_own() -> Result<()> {
    for wide in [true, false] {
        for (count, large) in [(100, false), (9_300, true)] {
            let scratch = std::env::temp_dir().join(format!(
                "zword-large-import-plans-{wide}-{count}-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&scratch);
            fs::create_dir_all(&scratch)?;
            let root = scratch.join("store");
            let mut all = libraries(count, 3, false, false);
            all.push(kernel32());
            let made = image(
                wide,
                &all,
                &[(Body::Call, count), (Body::CallLast, count + 1)],
            );
            let path = scratch.join("input.bin");
            fs::write(&path, &made.bytes)?;
            let id = crate::store::hash_file(&path)?;
            let limits = DiscoveryLimits::default();

            // Planned as before the rule: the store holds no snapshot.
            let before = prepare_sweep_with_source(&root, &id, limits, || {
                Ok(ImageSource::Native(path.clone()))
            })?;
            crate::store::snapshot_input(&path, &root, u64::MAX)?;
            assert_eq!(
                crate::catalog::best_native_sweep(&root, &id)?.is_none(),
                large
            );
            let after = prepare_sweep(&root, &id, limits)?;
            assert_eq!(after.sweep_id != before.sweep_id, large, "{wide} {count}");
            assert_eq!(prepare_sweep(&root, &id, limits)?.sweep_id, after.sweep_id);
            assert_eq!(
                plan_reads_large_pe_imports(&root, &id, &after.sweep_id),
                large
            );
            assert!(!plan_reads_large_pe_imports(&root, &id, &before.sweep_id));

            let run = |sweep_id: &str| run_sweep_slice(&root, &id, sweep_id, 32);
            if large {
                let error = run(&before.sweep_id).unwrap_err();
                assert!(format!("{error:#}").contains("read-only"), "{error:#}");
            }
            let done = run(&after.sweep_id)?;
            assert_eq!(done.pending, 0);
            assert_eq!(done.complete, done.candidate_count, "{wide} {count}");
            assert_eq!(
                crate::catalog::best_native_sweep(&root, &id)?.as_deref(),
                Some(after.sweep_id.as_str())
            );

            // The plan is found again when the input has left the store.
            fs::remove_dir_all(root.join("objects"))?;
            crate::store::forget_large_pe_imports();
            assert_eq!(
                crate::catalog::best_native_sweep(&root, &id)?.as_deref(),
                Some(after.sweep_id.as_str()),
                "{wide} {count}"
            );
            let detached = prepare_sweep(&root, &id, limits)?;
            assert_eq!(detached.sweep_id, after.sweep_id);
            fs::remove_dir_all(&scratch)?;
        }
    }
    Ok(())
}
