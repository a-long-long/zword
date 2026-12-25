//! ELF AArch64 system calls (issue #69).
//!
//! A stripped Android library's syscall wrapper stopped at its first `svc`:
//! `__svc_0x0(...); __unknown_continuation();`, and the function was
//! partial. The kernel returns to the instruction after `svc #0`, so the
//! path goes on; `exit`, `exit_group` and `rt_sigreturn` (X8 = 93, 94, 139
//! in Linux's generic table) do not return, and end it.
//!
//! The image is built here, byte by byte: a little-endian ELF64 AArch64
//! executable with one R+X load segment, file offset 0x100 at 0x1000. Every
//! instruction word is listed with its assembly; the words were checked
//! against `clang --target=aarch64-linux-gnu -c` and `objdump -d`. The
//! image is analyzed only, never run.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

/// | address | word       | instruction        |
/// |---------|------------|--------------------|
/// | 0x1000  | d28021c8   | mov x8, #270       |
/// | 0x1004  | d4000001   | svc #0             |
/// | 0x1008  | b5000080   | cbnz x0, 0x1018    |
/// | 0x100c  | d28007e8   | mov x8, #63        |
/// | 0x1010  | d4000001   | svc #0             |
/// | 0x1014  | d65f03c0   | ret                |
/// | 0x1018  | 52800bc8   | mov w8, #94        |
/// | 0x101c  | d4000001   | svc #0             |
/// | 0x1020  | d2800000   | mov x0, #0         |
/// | 0x1024  | d65f03c0   | ret                |
const WORDS: [u32; 10] = [
    0xd280_21c8,
    0xd400_0001,
    0xb500_0080,
    0xd280_07e8,
    0xd400_0001,
    0xd65f_03c0,
    0x5280_0bc8,
    0xd400_0001,
    0xd280_0000,
    0xd65f_03c0,
];

/// The image with `EI_OSABI` `os_abi`.
fn image(os_abi: u8) -> Vec<u8> {
    let code: Vec<u8> = WORDS.iter().flat_map(|word| word.to_le_bytes()).collect();
    let mut bytes = vec![0_u8; 0x100 + code.len()];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[7] = os_abi;
    bytes[16..18].copy_from_slice(&2_u16.to_le_bytes()); // ET_EXEC
    bytes[18..20].copy_from_slice(&183_u16.to_le_bytes()); // EM_AARCH64
    bytes[20..24].copy_from_slice(&1_u32.to_le_bytes());
    bytes[24..32].copy_from_slice(&0x1000_u64.to_le_bytes()); // e_entry
    bytes[32..40].copy_from_slice(&64_u64.to_le_bytes()); // e_phoff
    bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
    // PT_LOAD, R+X, offset 0x100 at 0x1000.
    bytes[64..68].copy_from_slice(&1_u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&5_u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
    bytes[80..88].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[88..96].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&(code.len() as u64).to_le_bytes());
    bytes[104..112].copy_from_slice(&(code.len() as u64).to_le_bytes());
    bytes[112..120].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[0x100..].copy_from_slice(&code);
    bytes
}

fn decompile(scratch: &fixtures::Scratch, path: &Path, address: &str) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(["decompile", path.to_str().unwrap(), address, "--store"])
        .arg(scratch.0.join("store"))
        .env("HOME", scratch.0.join("home"))
        .env("ZWORD_STATE_DIR", scratch.0.join("st"))
        .answer()
        .expect("running zword");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

fn text(answer: &Value) -> &str {
    answer["pseudocode"].as_str().expect("pseudocode")
}

/// The issue's shape: the second call is decoded, the error path ends at
/// `exit_group` as a call that does not return, and the function is
/// complete. The next function (0x1020) is not shown.
#[test]
fn a_linux_syscall_wrapper_continues_after_each_svc() {
    let scratch = fixtures::Scratch::new("elf-a64-syscalls");
    let path = scratch.0.join("linux.a64");
    std::fs::write(&path, image(0)).unwrap();
    let answer = decompile(&scratch, &path, "0x1000");
    let text = text(&answer);
    assert_eq!(answer["status"], "complete", "{answer}");
    assert_eq!(answer["graph"]["status"], "complete", "{answer}");
    assert!(!text.contains("__unknown_continuation"), "{text}");
    assert!(text.contains("x8=0x10e"), "{text}");
    assert!(text.contains("x8=0x3f"), "{text}");
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let exit = lines
        .iter()
        .position(|line| line.starts_with("__linux_exit_group_0x0(") && line.contains("x8=0x5e"))
        .unwrap_or_else(|| panic!("no exit_group call:\n{text}"));
    assert_eq!(lines[exit + 1], "__trap();", "{text}");
    assert!(!text.contains("return 0;"), "{text}");
}

/// A FreeBSD image (`ELFOSABI_FREEBSD`) numbers its calls otherwise, so 94
/// is not taken for `exit_group`: the call returns, and the path runs on
/// into the code after it, which the bytes show.
#[test]
fn another_kernels_numbers_are_not_read_as_linux_exit() {
    let scratch = fixtures::Scratch::new("elf-a64-syscalls-freebsd");
    let path = scratch.0.join("freebsd.a64");
    std::fs::write(&path, image(9)).unwrap();
    let answer = decompile(&scratch, &path, "0x1000");
    let text = text(&answer);
    assert_eq!(answer["status"], "complete", "{answer}");
    assert!(!text.contains("__linux_exit"), "{text}");
    assert!(!text.contains("__unknown_continuation"), "{text}");
    assert_eq!(text.matches("__svc_0x0").count(), 3, "{text}");
}
