//! A sweep that is run in pieces, each by a process of its own, ends as one
//! that is run in one go.

use super::*;

/// `mx64.macho` with a case in the `switch` of `table` that calls
/// `___stack_chk_fail` (see `every_kind::stack_check`). `entry` calls `table`,
/// so what it shows depends on how the callee is read: a whole run reads the
/// callees from the capture its workers share, and a piece from the stored
/// file. Until 0.2.6 only the capture proved where the stub goes. In a piece the
/// `switch` was given up, and `entry` came out `partial`.
#[test]
fn a_sweep_in_pieces_ends_as_one_in_one_go() -> Result<()> {
    let mut bytes = include_bytes!("../../../tests/fixtures/every_kind/mx64.macho").to_vec();
    let call = [0xe8, 0x8b, 1, 0, 0, 0xeb, 0xcf, 0x90, 0x90, 0x90, 0x90];
    bytes[0x668..0x673].copy_from_slice(&call);
    let (whole, pieces) = (
        Fixture::build_with_bytes(&bytes),
        Fixture::build_with_bytes(&bytes),
    );
    let id = &whole.binary_id;
    let prepare = |fixture: &Fixture| -> Result<String> {
        let sweep = prepare_sweep(&fixture.root, id, DiscoveryLimits::default())?.sweep_id;
        let name = open_sweep(&fixture.root, id, &sweep)?.1.profile_version;
        assert_eq!(
            name.as_deref(),
            Some(MACHO_EARLY_STACK_FAILURE_SWEEP_PROFILE)
        );
        Ok(sweep)
    };
    let rows = |fixture: &Fixture, sweep: &str| -> Result<Vec<_>> {
        let page = read_sweep_page(&fixture.root, id, sweep, 0, 100)?;
        ensure!(page.next_offset.is_none(), "more than a page of functions");
        let mut rows = Vec::new();
        for entry in page.entries {
            let address = entry.candidate.address;
            let row = entry.result.context("no row")?;
            let pin = row.decompilation_artifact_id.clone().context("no text")?;
            let text = crate::decomp_store::read_decompilation_page(
                &fixture.root,
                id,
                address,
                &pin,
                0,
                128,
            )?;
            let lines: Vec<String> = text.lines.into_iter().map(|line| line.text).collect();
            rows.push((
                address,
                row.status,
                lines.join("\n"),
                row.graph_artifact_id,
                pin,
            ));
        }
        Ok(rows)
    };

    let sweep = prepare(&whole)?;
    let options = SweepRunOptions {
        workers: Some(1),
        ..SweepRunOptions::default()
    };
    let report = run_sweep_to_completion(&whole.root, id, &sweep, &options, &mut |_| {})?;
    assert_eq!(report.progress.pending, 0);
    let expected = rows(&whole, &sweep)?;
    let entry = expected.iter().find(|row| row.2.contains("entry("));
    let (_, status, text, ..) = entry.context("no `entry`")?;
    assert_eq!(*status, SweepResultStatus::Complete, "{text}");
    assert!(text.contains("table("), "{text}");

    assert_eq!(prepare(&pieces)?, sweep);
    let mut pending = expected.len();
    while pending > 0 {
        // Opens the sweep anew, as another process does.
        let left = run_sweep_slice(&pieces.root, id, &sweep, 1)?.pending;
        assert_eq!(left, pending - 1);
        pending = left;
    }
    for (piece, whole) in rows(&pieces, &sweep)?.iter().zip(&expected) {
        assert_eq!(piece, whole);
    }
    Ok(())
}
