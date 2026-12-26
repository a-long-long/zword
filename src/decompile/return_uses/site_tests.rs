use super::{Code, CodeScan, Rows, SITE_MASK, Sites};

fn sorted(base: u64, span: u64, offsets: &[(u64, u64)]) -> Sites {
    let mut sites = Sites::for_code(base, base + span);
    for &(target, site) in offsets {
        sites.push(base + target, base + site);
    }
    sites.finish();
    sites
}

fn check_rows(rows: Rows<'_>, expected: &[(u64, u64)]) {
    assert_eq!(rows.len(), expected.len());
    assert_eq!(rows.is_empty(), expected.is_empty());
    assert_eq!(rows.iter().collect::<Vec<_>>(), expected);
    let mut seen = Vec::new();
    rows.each(|target, site| seen.push((target, site)));
    assert_eq!(seen, expected);
}

#[test]
fn every_slice_and_suffix_agrees_with_unpacked_pairs() {
    // Leading and interior empty windows, a window boundary, duplicate
    // rows and a final target at the largest possible address.
    let offsets = [
        (1023, 1023),
        (256, 0),
        (511, 1),
        (511, 1),
        (510, 511),
        (511, 0),
        (1023, 9),
        (257, 3),
        (1022, 0),
        (511, 1023),
    ];
    for base in [0, 0x2_0000_0011, u64::MAX - 1023] {
        let mut sites = sorted(base, 1023, &offsets);
        let pairs = sites.all().iter().collect::<Vec<_>>();
        sites.pack();
        assert!(matches!(sites, Sites::Packed(_)));
        check_rows(sites.all(), &pairs);
        for from in 0..=pairs.len() {
            for end in from..=pairs.len() {
                check_rows(sites.slice(from..end), &pairs[from..end]);
            }
        }
        let entries = (0..=1023).map(|offset| base + offset).chain([
            0,
            base.saturating_sub(1),
            base.saturating_add(1024),
            u64::MAX,
        ]);
        for entry in entries {
            let first = pairs.partition_point(|&(target, _)| target < entry);
            let end = pairs.partition_point(|&(target, _)| target <= entry);
            check_rows(sites.targeting(entry), &pairs[first..end]);
            for from in 0..=pairs.len() {
                assert_eq!(sites.seek(from, entry), from.max(first));
            }
        }
    }
}

#[test]
fn busy_window_and_last_possible_packed_word() {
    let last = u64::from(SITE_MASK);
    let base = u64::MAX - last;
    let mut offsets = vec![(0, 1); 65536];
    offsets.extend([(last, last), (1, last), (last - 1, 0)]);
    let mut sites = sorted(base, last, &offsets);
    sites.pack();
    let Sites::Packed(table) = &sites else {
        panic!("dense table")
    };
    assert_eq!(table.starts.len(), 65537);
    assert_eq!(table.rows.last(), Some(&u32::MAX));
    check_rows(sites.targeting(u64::MAX), &[(u64::MAX, u64::MAX)]);
    check_rows(
        sites.slice(65536..65539),
        &[
            (base + 1, u64::MAX),
            (u64::MAX - 1, base),
            (u64::MAX, u64::MAX),
        ],
    );
    for from in 0..=offsets.len() {
        assert_eq!(sites.seek(from, base + 1), from.max(65536));
        assert_eq!(sites.seek(from, base + 2), from.max(65537));
        assert_eq!(sites.seek(from, u64::MAX), from.max(65538));
    }
}

#[test]
fn keep_sparse_large_and_wrapped_pairs() {
    let limit = 1 << 24;
    for (span, offsets) in [
        (1024, vec![]),
        (1024, vec![(1023, 0); 5]), // Equal payload including the sentinel.
        (limit, vec![(0, limit); 10]), // Return address one past the code.
        (limit + 1, vec![(0, 1); 10]),
        (1 << 32, vec![(0, 1); 10]),
    ] {
        let mut sites = sorted(0, span, &offsets);
        sites.pack();
        assert!(!matches!(sites, Sites::Packed(_)));
        check_rows(sites.all(), &offsets);
    }
    let mut sites = sorted(u64::MAX - 100, 100, &[(1, 2); 10]);
    sites.push(u64::MAX, 0);
    sites.finish();
    sites.pack();
    assert!(matches!(sites, Sites::Wide(_)));
    check_rows(sites.targeting(u64::MAX), &[(u64::MAX, 0)]);
    assert_eq!(sites.all().len(), 11);
}

#[test]
fn packed_jumps_keep_the_tail_bits_across_windows() {
    let mut scan = CodeScan::new(vec![0..512], 0);
    let mut tails = Vec::new();
    for i in (0..140).rev() {
        let target = i % 2 * 256;
        scan.jumps.push(target, i);
        if i % 3 == 0 {
            scan.tail_jumps.push(target, i);
            tails.push((target, i));
        }
    }
    let index = scan.into_index(Code::default());
    assert!(matches!(index.jumps, Sites::Packed(_)));
    tails.sort_unstable();
    assert_eq!(index.tail_jump_rows().collect::<Vec<_>>(), tails);
}
