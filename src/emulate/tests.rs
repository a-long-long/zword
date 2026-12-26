//! Emulator runs on hand-encoded code. Every expected value below is worked
//! out from the instruction listing beside it, not taken from the tool.

use std::collections::HashMap;

use super::*;
use crate::strings::fixtures;

const CODE: u64 = 0x1000;
const DATA: u64 = 0x10000;

fn le16(b: &mut [u8], at: usize, v: u16) {
    b[at..at + 2].copy_from_slice(&v.to_le_bytes());
}
fn le32(b: &mut [u8], at: usize, v: u32) {
    b[at..at + 4].copy_from_slice(&v.to_le_bytes());
}
fn le64(b: &mut [u8], at: usize, v: u64) {
    b[at..at + 8].copy_from_slice(&v.to_le_bytes());
}

/// ELF64 executable for `machine` (62 x86-64, 183 AArch64): `code` R+X at
/// 0x1000 (file 0x1000), `data` R+W at 0x10000 (file 0x2000), no sections.
fn elf(machine: u16, code: &[u8], data: &[u8]) -> Vec<u8> {
    assert!(code.len() <= 0x1000 && data.len() <= 0x1000);
    let mut b = vec![0_u8; 0x3000];
    b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    le16(&mut b, 16, 2);
    le16(&mut b, 18, machine);
    le32(&mut b, 20, 1);
    le64(&mut b, 24, CODE);
    le64(&mut b, 32, 64);
    le16(&mut b, 52, 64);
    le16(&mut b, 54, 56);
    le16(&mut b, 56, 2);
    for (index, (flags, offset, address, size)) in [
        (5_u32, 0x1000_u64, CODE, code.len().max(1) as u64),
        (6, 0x2000, DATA, 0x1000),
    ]
    .into_iter()
    .enumerate()
    {
        let at = 64 + index * 56;
        le32(&mut b, at, 1);
        le32(&mut b, at + 4, flags);
        le64(&mut b, at + 8, offset);
        le64(&mut b, at + 16, address);
        le64(&mut b, at + 24, address);
        le64(&mut b, at + 32, size);
        le64(&mut b, at + 40, size);
        le64(&mut b, at + 48, 0x1000);
    }
    b[0x1000..0x1000 + code.len()].copy_from_slice(code);
    b[0x2000..0x2000 + data.len()].copy_from_slice(data);
    b
}

/// PE32+ x86-64 image, base 0x140000000: `.text` RX at RVA 0x1000.
fn pe(code: &[u8]) -> Vec<u8> {
    let mut b = vec![0_u8; 0x600];
    b[..2].copy_from_slice(b"MZ");
    le32(&mut b, 0x3c, 0x80);
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    le16(&mut b, 0x84, 0x8664);
    le16(&mut b, 0x86, 1);
    le16(&mut b, 0x94, 0xf0);
    le16(&mut b, 0x96, 0x22);
    let optional = 0x98;
    le16(&mut b, optional, 0x20b);
    le32(&mut b, optional + 16, 0x1000);
    le32(&mut b, optional + 20, 0x1000);
    le64(&mut b, optional + 24, 0x1_4000_0000);
    le32(&mut b, optional + 32, 0x1000);
    le32(&mut b, optional + 36, 0x200);
    le16(&mut b, optional + 40, 6);
    le16(&mut b, optional + 48, 6);
    le32(&mut b, optional + 56, 0x2000);
    le32(&mut b, optional + 60, 0x200);
    le16(&mut b, optional + 68, 3);
    le32(&mut b, optional + 108, 16);
    let at = 0x188;
    b[at..at + 8].copy_from_slice(b".text\0\0\0");
    le32(&mut b, at + 8, code.len() as u32);
    le32(&mut b, at + 12, 0x1000);
    le32(&mut b, at + 16, 0x200);
    le32(&mut b, at + 20, 0x200);
    le32(&mut b, at + 36, 0x6000_0020);
    b[0x200..0x200 + code.len()].copy_from_slice(code);
    b
}

struct Fixture {
    image: Image,
    _scratch: fixtures::Scratch,
}

fn open(name: &str, bytes: &[u8]) -> Fixture {
    let scratch = fixtures::Scratch::new(name);
    let path = fixtures::write(&scratch.0, bytes);
    Fixture {
        image: Image::open(&path).expect("fixture opens"),
        _scratch: scratch,
    }
}

fn run_with(
    fixture: &Fixture,
    request: &Request,
    names: &HashMap<u64, &str>,
    render: Render,
) -> (String, Map<String, Value>) {
    let callee_name = |address: u64| names.get(&address).map(|name| (*name).to_owned());
    let function_start = |_: u64| false;
    let slot_name = |_: u64| None;
    let import_stub = |_: u64| false;
    let defined = |_: &str| None;
    let env = Environment {
        image: &fixture.image,
        callee_name: &callee_name,
        function_start: &function_start,
        slot_name: &slot_name,
        import_stub: &import_stub,
        defined: &defined,
    };
    match run(&env, request, render).expect("request is valid") {
        Ok(report) => (report.status.to_owned(), report.body),
        Err(Unsupported(message)) => panic!("unsupported: {message}"),
    }
}

fn go(fixture: &Fixture, request: &Request) -> (String, Map<String, Value>) {
    run_with(fixture, request, &HashMap::new(), Render::default())
}

fn request(entry: u64, args: &[&str]) -> Request {
    Request {
        entry,
        args: args
            .iter()
            .map(|arg| ArgSpec::parse(arg).unwrap())
            .collect(),
        builtin_stubs: true,
        ..Request::default()
    }
}

fn reason(body: &Map<String, Value>) -> &str {
    body["stop"]["reason"].as_str().unwrap()
}

#[test]
fn sysv_add_returns_the_sum() {
    // lea rax, [rdi+rsi]; ret
    let fixture = open("emu-add", &elf(62, &[0x48, 0x8d, 0x04, 0x37, 0xc3], &[]));
    let (status, body) = go(&fixture, &request(CODE, &["5", "7"]));
    assert_eq!(status, "complete", "{body:?}");
    assert_eq!(reason(&body), "returned");
    assert_eq!(body["return"]["rax"], "0xc");
    assert_eq!(body["instructions"], 2);
    let (_, negative) = go(&fixture, &request(CODE, &["-1", "-2"]));
    assert_eq!(negative["return"]["signed"], -3);
}

/// | 0x1000 | 48 85 f6 | test rsi, rsi        |
/// | 0x1003 | 74 0a    | je 0x100f            |
/// | 0x1005 | 30 17    | xor [rdi], dl        |
/// | 0x1007 | 48 ff c7 | inc rdi              |
/// | 0x100a | 48 ff ce | dec rsi              |
/// | 0x100d | 75 f6    | jne 0x1005           |
/// | 0x100f | c3       | ret                  |
const XOR_DECODER: [u8; 16] = [
    0x48, 0x85, 0xf6, 0x74, 0x0a, 0x30, 0x17, 0x48, 0xff, 0xc7, 0x48, 0xff, 0xce, 0x75, 0xf6, 0xc3,
];

#[test]
fn a_string_decoder_writes_the_decoded_text_to_the_buffer() {
    let fixture = open("emu-xor", &elf(62, &XOR_DECODER, &[]));
    let encoded: Vec<u8> = b"secret!".iter().map(|byte| byte ^ 0x5a).collect();
    let hex: String = encoded.iter().map(|byte| format!("{byte:02x}")).collect();
    let (status, body) = go(
        &fixture,
        &request(CODE, &[&format!("hex:{hex}"), "7", "0x5a"]),
    );
    assert_eq!(status, "complete", "{body:?}");
    let ranges = body["memory_written"]["ranges"].as_array().unwrap();
    assert_eq!(ranges.len(), 1);
    assert_eq!(ranges[0]["text"], "secret!");
    assert_eq!(ranges[0]["region"], "buffer arg:1");
    assert_eq!(ranges[0]["length"], 7);
    // 2 before the loop, 4 per byte, ret.
    assert_eq!(body["instructions"], 2 + 7 * 4 + 1);
}

/// | 0x1000 | bf 05 00 00 00 | mov edi, 5          |
/// | 0x1005 | e8 16 00 00 00 | call 0x1020         |
/// | 0x100a | 48 83 c0 01    | add rax, 1          |
/// | 0x100e | c3             | ret                 |
/// | 0x1020 | 48 8d 04 3f    | lea rax, [rdi+rdi]  |
/// | 0x1024 | c3             | ret                 |
fn caller_code() -> Vec<u8> {
    let mut code = vec![
        0xbf, 0x05, 0x00, 0x00, 0x00, 0xe8, 0x16, 0x00, 0x00, 0x00, 0x48, 0x83, 0xc0, 0x01, 0xc3,
    ];
    code.resize(0x20, 0xcc);
    code.extend_from_slice(&[0x48, 0x8d, 0x04, 0x3f, 0xc3]);
    code
}

#[test]
fn a_callee_in_the_image_is_emulated_and_a_stub_replaces_it() {
    let fixture = open("emu-call", &elf(62, &caller_code(), &[]));
    let (status, body) = go(&fixture, &request(CODE, &[]));
    assert_eq!(status, "complete", "{body:?}");
    assert_eq!(body["return"]["rax"], "0xb");
    let call = &body["calls"]["rows"][0];
    assert_eq!(call["kind"], "emulated");
    assert_eq!(call["at"], "0x1005");
    assert_eq!(call["target"], "0x1020");
    assert_eq!(call["depth"], 1);
    assert_eq!(call["arguments"][0], "0x5");

    let mut stubbed = request(CODE, &[]);
    stubbed.stubs = vec![Stub::parse("0x1020=100").unwrap()];
    let (status, body) = go(&fixture, &stubbed);
    assert_eq!(status, "complete", "{body:?}");
    assert_eq!(body["return"]["rax"], "0x65");
    assert_eq!(body["calls"]["rows"][0]["kind"], "stub");
    assert_eq!(body["stubs_used"][0]["uses"], 1);

    let mut shallow = request(CODE, &[]);
    shallow.limits.max_depth = 0;
    let (status, body) = go(&fixture, &shallow);
    assert_eq!(status, "partial");
    assert_eq!(reason(&body), "call_depth_limit");
    shallow.unknown_calls = Some(UnknownCalls::Return(1));
    let (_, body) = go(&fixture, &shallow);
    assert_eq!(body["return"]["rax"], "0x2");
    assert_eq!(body["calls"]["rows"][0]["kind"], "unknown_return");
}

/// | 0x1000 | 48 c7 c0 00 50 00 00 | mov rax, 0x5000 |
/// | 0x1007 | ff d0                | call rax        |
/// | 0x1009 | c3                   | ret             |
const CALL_RAX: [u8; 10] = [0x48, 0xc7, 0xc0, 0x00, 0x50, 0x00, 0x00, 0xff, 0xd0, 0xc3];

#[test]
fn a_call_outside_the_image_stops_with_its_arguments_or_is_stubbed() {
    let fixture = open("emu-unknown", &elf(62, &CALL_RAX, &[]));
    let (status, body) = go(&fixture, &request(CODE, &["str:hello", "3"]));
    assert_eq!(status, "partial");
    assert_eq!(reason(&body), "stopped_at_call");
    assert_eq!(body["stop"]["at"], "0x1007");
    assert_eq!(body["stop"]["target"], "0x5000");
    let first = &body["stop"]["arguments"][0];
    assert_eq!(first["points_to"]["text"], "hello");
    assert_eq!(first["points_to"]["region"], "buffer arg:1");
    assert_eq!(body["stop"]["arguments"][1]["value"], "0x3");

    // The name the image's tables give selects a built-in.
    let names = HashMap::from([(0x5000, "strlen")]);
    let (status, body) = run_with(
        &fixture,
        &request(CODE, &["str:hello"]),
        &names,
        Render::default(),
    );
    assert_eq!(status, "complete", "{body:?}");
    assert_eq!(body["return"]["rax"], "0x5");
    assert_eq!(body["calls"]["rows"][0]["kind"], "builtin");
    assert_eq!(body["builtin_stubs_used"]["strlen"], 1);

    // A stub by name, with a write through its first argument.
    let mut stubbed = request(CODE, &["buf:8"]);
    stubbed.stubs = vec![Stub::parse("fill=arg:1,write:arg:1+0x2:str:ok").unwrap()];
    let names = HashMap::from([(0x5000, "_fill")]);
    let (status, body) = run_with(&fixture, &stubbed, &names, Render::default());
    assert_eq!(status, "complete", "{body:?}");
    assert_eq!(body["return"]["rax"], format!("0x{:x}", BUFFER_BASE));
    let range = &body["memory_written"]["ranges"][0];
    assert_eq!(range["address"], format!("0x{:x}", BUFFER_BASE + 2));
    assert_eq!(range["text"], "ok");

    // keep leaves rax (0x5000, the call target); stop ends the run.
    let mut kept = request(CODE, &[]);
    kept.stubs = vec![Stub::parse("0x5000=keep").unwrap()];
    let (_, body) = go(&fixture, &kept);
    assert_eq!(body["return"]["rax"], "0x5000");
    kept.stubs = vec![Stub::parse("0x5000=stop").unwrap()];
    kept.unknown_calls = Some(UnknownCalls::Return(0));
    let (_, body) = go(&fixture, &kept);
    assert_eq!(reason(&body), "stopped_at_call");
    assert_eq!(body["calls"]["rows"][0]["kind"], "stub_stop");

    // A huge allocation returns NULL and says so.
    let names = HashMap::from([(0x5000, "malloc")]);
    let (status, body) = run_with(
        &fixture,
        &request(CODE, &["0x10000000000"]),
        &names,
        Render::default(),
    );
    assert_eq!(status, "partial");
    assert_eq!(body["return"]["rax"], "0x0");
    assert!(
        body["partial_reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|reason| reason.as_str().unwrap().starts_with("heap_exhausted"))
    );
}

#[test]
fn hostile_code_stops_at_its_limits() {
    // jmp $
    let fixture = open("emu-loop", &elf(62, &[0xeb, 0xfe], &[]));
    let mut looping = request(CODE, &[]);
    looping.limits.max_instructions = 1000;
    let (status, body) = go(&fixture, &looping);
    assert_eq!(status, "partial");
    assert_eq!(reason(&body), "instruction_limit");
    assert_eq!(body["instructions"], 1000);

    // call 0x1000 (itself)
    let fixture = open(
        "emu-recurse",
        &elf(62, &[0xe8, 0xfb, 0xff, 0xff, 0xff], &[]),
    );
    let (_, body) = go(&fixture, &request(CODE, &[]));
    assert_eq!(reason(&body), "call_depth_limit");
    assert_eq!(body["calls"]["total"], 17);

    // mov rax, [0]
    let fixture = open(
        "emu-fault",
        &elf(62, &[0x48, 0x8b, 0x04, 0x25, 0, 0, 0, 0, 0xc3], &[]),
    );
    let (_, body) = go(&fixture, &request(CODE, &[]));
    assert_eq!(reason(&body), "memory_fault");
    assert_eq!(body["stop"]["address"], "0x0");
    assert_eq!(body["stop"]["access"], "read");

    // rep stosb with rcx = 2^40: bounded by the instruction budget.
    let fixture = open("emu-rep", &elf(62, &[0xf3, 0xaa, 0xc3], &[]));
    let mut filling = request(CODE, &["buf:16"]);
    filling.registers = vec![("rcx".to_owned(), 1 << 40)];
    let (_, body) = go(&fixture, &filling);
    assert_eq!(reason(&body), "memory_fault");
    assert_eq!(body["stop"]["address"], format!("0x{:x}", BUFFER_BASE + 16));

    // ud2
    let fixture = open("emu-ud2", &elf(62, &[0x0f, 0x0b], &[]));
    let (_, body) = go(&fixture, &request(CODE, &[]));
    assert_eq!(reason(&body), "trap");
}

/// | 0x1000 | c6 05 05 00 00 00 c3 | mov byte [rip+5], 0xc3 (0x100c) |
/// | 0x1007 | b8 01 00 00 00       | mov eax, 1                      |
/// | 0x100c | 90                   | nop                             |
/// | 0x100d | b8 02 00 00 00       | mov eax, 2                      |
/// | 0x1012 | c3                   | ret                             |
#[test]
fn self_modifying_code_runs_as_lifted_and_says_so() {
    let code = [
        0xc6, 0x05, 0x05, 0x00, 0x00, 0x00, 0xc3, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x90, 0xb8, 0x02,
        0x00, 0x00, 0x00, 0xc3,
    ];
    let fixture = open("emu-smc", &elf(62, &code, &[]));
    let (status, body) = go(&fixture, &request(CODE, &[]));
    assert_eq!(status, "partial");
    assert_eq!(reason(&body), "returned");
    assert_eq!(body["return"]["rax"], "0x2");
    assert_eq!(body["code_written"]["ranges"][0]["address"], "0x100c");
    assert_eq!(
        body["code_written"]["stale_instructions_executed"][0],
        "0x100c"
    );
}

#[test]
fn aarch64_checksum_and_add() {
    let words: [u32; 8] = [
        0xd280_0002, // mov x2, #0
        0xb400_00a1, // cbz x1, 0x18
        0x3840_1403, // ldrb w3, [x0], #1
        0x8b03_0042, // add x2, x2, x3
        0xd100_0421, // sub x1, x1, #1
        0xb5ff_ffa1, // cbnz x1, 0x8
        0xaa02_03e0, // mov x0, x2
        0xd65f_03c0, // ret
    ];
    let code: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    let fixture = open("emu-a64", &elf(183, &code, &[]));
    let (status, body) = go(&fixture, &request(CODE, &["hex:01020304ff", "5"]));
    assert_eq!(status, "complete", "{body:?}");
    assert_eq!(body["return"]["x0"], "0x109");
    assert_eq!(body["entry"]["convention"], "aapcs64");
    let (_, empty) = go(&fixture, &request(CODE, &["0", "0"]));
    assert_eq!(empty["return"]["x0"], "0x0");

    // add x0, x0, x1; ret
    let code: Vec<u8> = [0x8b01_0000_u32, 0xd65f_03c0]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let fixture = open("emu-a64-add", &elf(183, &code, &[]));
    let (_, body) = go(&fixture, &request(CODE, &["40", "2"]));
    assert_eq!(body["return"]["x0"], "0x2a");
}

#[test]
fn windows_x64_arguments_in_registers_and_on_the_stack() {
    const TEXT: u64 = 0x1_4000_1000;
    // lea rax, [rcx+rdx]; ret
    let fixture = open("emu-pe-add", &pe(&[0x48, 0x8d, 0x04, 0x11, 0xc3]));
    let (status, body) = go(&fixture, &request(TEXT, &["30", "12"]));
    assert_eq!(status, "complete", "{body:?}");
    assert_eq!(body["return"]["rax"], "0x2a");
    assert_eq!(body["entry"]["convention"], "microsoft_x64");
    // mov rax, [rsp+0x28]; ret: the fifth argument.
    let fixture = open("emu-pe-fifth", &pe(&[0x48, 0x8b, 0x44, 0x24, 0x28, 0xc3]));
    let (_, body) = go(&fixture, &request(TEXT, &["1", "2", "3", "4", "0x55"]));
    assert_eq!(body["return"]["rax"], "0x55");
    assert_eq!(body["entry"]["arguments"][4]["place"], "stack+0x28");
    // mov rax, gs:[0x30]; ret: the TEB's self pointer.
    let fixture = open(
        "emu-pe-teb",
        &pe(&[0x65, 0x48, 0x8b, 0x04, 0x25, 0x30, 0, 0, 0, 0xc3]),
    );
    let (_, body) = go(&fixture, &request(TEXT, &[]));
    assert_eq!(body["return"]["rax"], format!("0x{THREAD_BASE:x}"));
}

#[test]
fn the_same_request_gives_the_same_answer() {
    let fixture = open("emu-determinism", &elf(62, &XOR_DECODER, &[]));
    let mut request = request(CODE, &["str:determinism", "13", "0x11"]);
    request.limits.trace = 4;
    let render = Render {
        full: true,
        ..Render::default()
    };
    let first = run_with(&fixture, &request, &HashMap::new(), render);
    let second = run_with(&fixture, &request, &HashMap::new(), render);
    assert_eq!(first.1, second.1);
    assert_eq!(first.1["trace"].as_array().unwrap().len(), 4);
}

#[test]
fn until_stops_at_the_nth_arrival_and_shows_memory() {
    let fixture = open("emu-until", &elf(62, &XOR_DECODER, &[]));
    let mut until = request(CODE, &["str:abcdef", "6", "0x20"]);
    until.until = Some((0x1007, 3));
    until.views = vec![
        View::parse("arg:1:6").unwrap(),
        View::parse("reg:rdi:2").unwrap(),
    ];
    let (status, body) = go(&fixture, &until);
    assert_eq!(status, "complete", "{body:?}");
    assert_eq!(reason(&body), "reached");
    // Three bytes are decoded (case flipped by 0x20) when 0x1007 is reached the third time.
    assert_eq!(body["memory"][0]["text"], "ABCdef");
    assert_eq!(body["registers"]["rdi"], format!("0x{:x}", BUFFER_BASE + 2));
    assert_eq!(body["memory"][1]["bytes"], "4364");
}

#[test]
fn malformed_requests_are_errors() {
    for bad in [
        "",
        "str",
        "0x",
        "0xzz",
        "hex:abc",
        "buf:0",
        "buf:99999999",
        "--1",
        "1.5",
    ] {
        assert!(ArgSpec::parse(bad).is_err(), "{bad} was accepted");
    }
    for bad in [
        "name",
        "=1",
        "f=",
        "f=1,writes:0x1:00",
        "f=1,write:0x1",
        "f=arg:0",
    ] {
        assert!(Stub::parse(bad).is_err(), "{bad} was accepted");
    }
    for bad in ["0x1000", "arg:1", "reg:rax:0", "0x10:99999"] {
        assert!(View::parse(bad).is_err(), "{bad} was accepted");
    }
    let mut request = request(CODE, &[]);
    request.limits.max_instructions = MAX_INSTRUCTIONS + 1;
    assert!(request.check().is_err());
    request.limits = Limits::default();
    request.args = vec![ArgSpec::Int(0); MAX_ARGS + 1];
    assert!(request.check().is_err());
}

#[test]
fn flags_can_be_set_and_mach_o_names_match_either_spelling() {
    // setc al; movzx eax, al; ret
    let fixture = open(
        "emu-flags",
        &elf(62, &[0x0f, 0x92, 0xc0, 0x0f, 0xb6, 0xc0, 0xc3], &[]),
    );
    let mut carry = request(CODE, &[]);
    carry.registers = vec![("rflags".to_owned(), 1)];
    let (_, body) = go(&fixture, &carry);
    assert_eq!(body["return"]["rax"], "0x1");
    let (_, body) = go(&fixture, &request(CODE, &[]));
    assert_eq!(body["return"]["rax"], "0x0");

    // The image names the import __stack_chk_fail; the symbol is
    // ___stack_chk_fail. Either spelling selects the stub.
    let fixture = open("emu-macho-name", &elf(62, &CALL_RAX, &[]));
    let names = HashMap::from([(0x5000, "__stack_chk_fail")]);
    for spelling in ["___stack_chk_fail=stop", "__stack_chk_fail=stop"] {
        let mut stopped = request(CODE, &[]);
        stopped.stubs = vec![Stub::parse(spelling).unwrap()];
        stopped.unknown_calls = Some(UnknownCalls::Return(0));
        let (_, body) = run_with(&fixture, &stopped, &names, Render::default());
        assert_eq!(body["calls"]["rows"][0]["kind"], "stub_stop", "{spelling}");
    }
}

/// Packed conversions run on the host processor (x86-64 hosts only).
#[cfg(target_arch = "x86_64")]
mod x86_native;

mod aarch64_structures;
/// 32-bit x86 calls against the emulator's execution of the lifted code.
mod i386_abi;

mod limits;

/// A run applies the packed relative relocations, and a table it cannot
/// read whole is named beside the result.
#[test]
fn packed_relocations_are_applied_or_reported() {
    use crate::elf_relr::tests::{CODE as ENTRY, DATA as SLOTS, Elf};

    // mov rax, [rip + 0xff9] (the word at 0x2000); ret
    let code = u64::from_le_bytes([0x48, 0x8b, 0x05, 0xf9, 0x0f, 0x00, 0x00, 0xc3]);
    for (table, note) in [
        (vec![SLOTS], false),
        (vec![SLOTS, SLOTS + 8, SLOTS + 8], true),
    ] {
        let elf = Elf::packed(&table).word(ENTRY, code).word(SLOTS, 0x1010);
        let fixture = open("emu-relr", &elf.bytes());
        let (status, body) = go(&fixture, &request(ENTRY, &[]));
        assert_eq!(status, "complete", "{body:?}");
        assert_eq!(body["return"]["rax"], "0x1010");
        let text = serde_json::to_string(&body).unwrap();
        let reported = text.contains("not all relative relocations are applied");
        assert_eq!(reported, note, "{text}");
        assert!(!text.contains("only the first"), "{text}");
    }
}
