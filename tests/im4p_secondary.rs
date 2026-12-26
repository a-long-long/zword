//! A krnl IM4P can hold a primary complzss stream and a separate executable.

mod kernel_fixture;
#[path = "common/native_fixtures.rs"]
mod native_fixtures;

use kernel_fixture::*;
use sha2::{Digest, Sha256};
use std::io::Cursor;
use zword::img4_decode::{DecodeOutcome, decode_plaintext, decode_range};

fn primary() -> Vec<u8> {
    let mut kernel = prelinked_kernelcache();
    kernel[8..12].fill(0); // CPU_SUBTYPE_ARM64_ALL
    kernel
}

fn secondary() -> Vec<u8> {
    let command = |kind: u32, size: u32| {
        let mut cmd = Bytes(vec![0; size as usize]);
        cmd.code(0, &[kind, size]);
        cmd.0
    };
    let mut data = Bytes(segment_command(
        "__DATA",
        va(0x8000),
        0x8000,
        0x8000,
        0,
        3,
        &[("__bss", va(0x8000), 32)],
    ));
    data.u32(72 + 48, 0);
    data.u32(72 + 64, 1); // S_ZEROFILL
    let mut image = Bytes(mach_header(
        2,
        &[
            segment_command(
                "__TEXT",
                BASE,
                0x8000,
                0,
                0x8000,
                5,
                &[("__text", va(0x2000), 8)],
            ),
            data.0,
            segment_command("__IMAGEEND", va(0x10000), 0, 0xc000, 0, 3, &[]),
            segment_command("__LINKEDIT", va(0x10000), 0, 0xc000, 0, 1, &[]),
            command(2, 24),    // empty LC_SYMTAB
            command(0x1b, 24), // LC_UUID
            command(0x2a, 16), // LC_SOURCE_VERSION
            unix_thread(va(0x2004)),
        ],
    ));
    image.u32(8, 0);
    image.0.resize(0xc000, 0);
    image.code(0x2000, &[RET, RET]);
    image.0
}

fn decode(wrapper: &[u8], limit: u64, out: &mut Vec<u8>) -> anyhow::Result<DecodeOutcome> {
    let mut embedded = vec![0; 31];
    embedded.extend(wrapper);
    embedded.extend(b"outside");
    decode_range(
        &mut Cursor::new(embedded),
        31,
        wrapper.len() as u64,
        limit,
        out,
    )
}

#[test]
fn separate_source_range_and_digest_do_not_change_kernel_or_checksum() -> anyhow::Result<()> {
    let kernel = primary();
    let mut payload = complzss(&kernel);
    let compressed_end = payload.len() as u64;
    let limit = kernel.len() as u64;
    let mut out = Vec::new();
    let DecodeOutcome::Decoded(plain) = decode(&im4p(&payload, None), limit, &mut out)? else {
        panic!("expected a single stream");
    };
    assert!(
        serde_json::to_value(&plain)?
            .get("secondary_payload")
            .is_none()
    );
    assert_eq!(out, kernel);
    out.clear();
    let suffix = secondary();
    payload.extend(&suffix);
    let wrapper = im4p(&payload, None);
    let DecodeOutcome::Decoded(result) = decode(&wrapper, limit, &mut out)? else {
        panic!("expected a kernel with a separate executable");
    };
    assert_eq!(out, kernel);
    assert_eq!(result.adler32, plain.adler32);
    assert_eq!(result.expanded_length, limit);
    assert_eq!(result.compressed_length, plain.compressed_length);
    let image = result.secondary_payload.unwrap();
    assert_eq!(
        image.source_offset,
        result.compressed_offset + result.compressed_length
    );
    assert_eq!(
        image.source_offset + image.length,
        31 + wrapper.len() as u64
    );
    assert_eq!(image.payload_offset, compressed_end);
    assert_eq!(image.length, suffix.len() as u64);
    assert_eq!(image.sha256, format!("{:x}", Sha256::digest(&suffix)));
    assert_eq!(image.entry, va(0x2004));
    assert_eq!(serde_json::to_value(&image)?["entry"], "0xfffffe0007006004");
    assert!(!image.included_in_output && !image.covered_by_adler32);
    Ok(())
}

#[test]
fn secondary_entry_preserves_low_bits_in_stored_and_reused_records() -> anyhow::Result<()> {
    let scratch = native_fixtures::Scratch::new("im4p-secondary");
    let input = scratch.0.join("kernel.im4p");
    let store = scratch.0.join("store");
    let mut payload = complzss(&primary());
    payload.extend(secondary());
    std::fs::write(&input, im4p(&payload, None))?;
    for reused in [false, true] {
        let record = zword::kernel_query::open(&store, &input)?.img4.unwrap();
        assert_eq!(record["reused"], reused);
        let secondary = &record["decoded"]["decoded"]["secondary_payload"];
        assert_eq!(secondary["entry"], "0xfffffe0007006004");
        assert_eq!(secondary["length"], 0xc000);
    }
    Ok(())
}

#[test]
fn arbitrary_or_damaged_secondary_data_is_unsupported_before_output() -> anyhow::Result<()> {
    let kernel = primary();
    let limit = kernel.len() as u64;
    let mut payload = complzss(&kernel);
    let start = payload.len();
    payload.extend(secondary());
    let mut out = Vec::new();
    let mut reject = |input: &[u8]| -> anyhow::Result<()> {
        assert!(matches!(
            decode(&im4p(input, None), limit, &mut out)?,
            DecodeOutcome::Unsupported {
                reason: "im4p_complzss_payload_suffix"
            }
        ));
        assert!(out.is_empty());
        Ok(())
    };
    for at in [
        0,
        4,
        8,
        12,
        16,
        20, // header
        32 + 4,
        32 + 48,
        32 + 64,                                  // command size, file size, section count
        32 + 72 + 48,                             // section file offset
        32 + 2 * 152 + 40,                        // __IMAGEEND file offset
        32 + 2 * 152 + 2 * 72 + 64 + 16 + 32 * 8, // thread PC
        0x1000,
        0xbfff, // unmapped bytes before code and at the end
    ] {
        payload[start + at] ^= 1;
        reject(&payload)?;
        payload[start + at] ^= 1;
    }
    reject(&payload[..payload.len() - 1])?;
    reject(&payload[..payload.len() - 0x4000])?;
    payload[start + 32 + 72 + 64] = 2; // S_CSTRING_LITERALS
    reject(&payload)?;
    payload[start + 32 + 72 + 64] = 0;
    payload[start + 0x2007] = 0; // no unclassified nonzero padding
    payload[start + 32 + 72 + 40] = 7; // last instruction would straddle the section end
    reject(&payload)?;
    payload[start + 32 + 72 + 40] = 8;
    payload.extend([0; 0x4000]);
    reject(&payload)?;
    Ok(())
}

#[test]
fn secondary_layout_does_not_bypass_primary_or_wrapper_checks() -> anyhow::Result<()> {
    let kernel = primary();
    let limit = kernel.len() as u64;
    let mut payload = complzss(&kernel);
    payload.extend(secondary());
    let mut out = Vec::new();
    assert!(matches!(
        decode_plaintext(&payload, None, None, limit, &mut out)?,
        DecodeOutcome::Unsupported {
            reason: "im4p_complzss_payload_suffix"
        }
    ));
    let mut other = im4p(&payload, None);
    let kind = other.windows(4).position(|v| v == b"krnl").unwrap();
    other[kind..kind + 4].copy_from_slice(b"ibot");
    assert!(matches!(
        decode(&other, limit, &mut out)?,
        DecodeOutcome::Unsupported { .. }
    ));
    assert!(matches!(
        decode(&im4p(&payload, None), limit - 1, &mut out)?,
        DecodeOutcome::Unsupported {
            reason: "im4p_expanded_length_exceeds_limit"
        }
    ));
    assert!(decode(&im4p(&payload, Some(1)), limit, &mut out).is_err());
    let mut arm64e = complzss(&prelinked_kernelcache());
    arm64e.extend(secondary());
    assert!(matches!(
        decode(&im4p(&arm64e, None), limit, &mut out)?,
        DecodeOutcome::Unsupported {
            reason: "im4p_complzss_payload_suffix"
        }
    ));
    let mut invalid = complzss(b"checksum-correct non-kernel");
    invalid.extend(secondary());
    assert!(decode(&im4p(&invalid, None), limit, &mut out).is_err());
    let mut broken = kernel;
    broken[32..40].fill(0); // invalid first load command with a correct checksum
    let mut invalid = complzss(&broken);
    invalid.extend(secondary());
    assert!(decode(&im4p(&invalid, None), limit, &mut out).is_err());
    assert!(out.is_empty());
    payload[8] ^= 1;
    let error = decode(&im4p(&payload, None), limit, &mut out).unwrap_err();
    assert!(error.to_string().contains("Adler-32 mismatch"));
    Ok(())
}
