//! Objective-C message sends in `callers`, `xrefs` and `decompile`, on
//! synthetic Mach-O images (arm64 and x86-64) laid out by hand from
//! objc4's `objc-runtime-new.h` and `<mach-o/loader.h>`, `<mach-o/nlist.h>`.
//!
//! Classes: Base (root) and Foo : Base and Sub : Foo, each implementing
//! `-doThing:with:`; Foo also has `+create` and `-run`. `-[Foo run]` sends:
//!
//! 1. `[Foo create]` to the class loaded from a class reference;
//! 2. `doThing:with:` to the result of that send (receiver unknown);
//! 3. `doThing:with:` to self;
//! 4. `doThing:with:` to self through the `objc_msgSend$doThing:with:` stub;
//! 5. (arm64) `[super doThing:with:]` through `objc_msgSendSuper2`;
//! 6. (arm64) `doThing:with:` to `objc_alloc(Base)`.
//!
//! The runtime entry points are local functions named by an `LC_SYMTAB`
//! (their bodies read the receiver and selector registers). Expected
//! values are the values written into the fixture.

#[path = "objc_builder.rs"]
mod objc_builder;

use std::path::{Path, PathBuf};
use std::process::Command;

use objc_builder::*;
use serde_json::Value;

const CODE: u32 = S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS;

fn a(offset: u64) -> u64 {
    BASE + offset
}

const IMP_BASE: u64 = 0x1000;
const IMP_FOO: u64 = 0x1040;
const IMP_CREATE: u64 = 0x1080;
const IMP_SUB: u64 = 0x10c0;
const IMP_RUN: u64 = 0x1100;
const MSGSEND: u64 = 0x1700;
const SUPER2: u64 = 0x1720;
const ALLOC: u64 = 0x1740;
const STUB: u64 = 0x1800;
const SEL_DO: u64 = 0x8000;
const SEL_CREATE: u64 = 0x8008;
const CLASSREF_FOO: u64 = 0x8100;
const CLASSREF_BASE: u64 = 0x8108;
const SUPERREF_FOO: u64 = 0x8200;

// AArch64 encodings (Arm ARM C6).
fn stp_pre(rt: u32, rt2: u32, rn: u32, offset: i32) -> u32 {
    0xa980_0000 | ((((offset / 8) as u32) & 0x7f) << 15) | (rt2 << 10) | (rn << 5) | rt
}
fn stp(rt: u32, rt2: u32, rn: u32, offset: i32) -> u32 {
    0xa900_0000 | ((((offset / 8) as u32) & 0x7f) << 15) | (rt2 << 10) | (rn << 5) | rt
}
fn ldp_post(rt: u32, rt2: u32, rn: u32, offset: i32) -> u32 {
    0xa8c0_0000 | ((((offset / 8) as u32) & 0x7f) << 15) | (rt2 << 10) | (rn << 5) | rt
}
fn str64(rt: u32, rn: u32, offset: u64) -> u32 {
    0xf900_0000 | (((offset / 8) as u32) << 10) | (rn << 5) | rt
}
fn mov(rd: u32, rm: u32) -> u32 {
    0xaa00_03e0 | (rm << 16) | rd
}
fn add_imm(rd: u32, rn: u32, imm: u32) -> u32 {
    0x9100_0000 | (imm << 10) | (rn << 5) | rd
}
fn bl(pc: u64, target: u64) -> u32 {
    0x9400_0000 | ((((target as i64 - pc as i64) / 4) as u32) & 0x03ff_ffff)
}
const RET: u32 = 0xd65f_03c0;
/// `orr x0, x0, x1`: reads the receiver and the selector and leaves another
/// value, as a method does whose result nothing is known of.
const READ_X0_X1: u32 = 0xaa01_0000;

/// The Objective-C metadata shared by both architectures.
fn metadata(m: &mut MachO) {
    m.section("__TEXT", "__text", 0x1000, 0x800, CODE);
    m.section("__TEXT", "__objc_stubs", 0x1800, 0x20, CODE);
    m.section(
        "__TEXT",
        "__objc_methname",
        0x2000,
        0x100,
        S_CSTRING_LITERALS,
    );
    m.section(
        "__TEXT",
        "__objc_classname",
        0x2200,
        0x100,
        S_CSTRING_LITERALS,
    );
    m.section(
        "__TEXT",
        "__objc_methtype",
        0x2400,
        0x100,
        S_CSTRING_LITERALS,
    );
    m.section("__DATA_CONST", "__objc_classlist", 0x4000, 0x18, 0);
    m.section("__DATA_CONST", "__objc_imageinfo", 0x4300, 8, 0);
    m.section("__DATA_CONST", "__objc_const", 0x5000, 0x1000, 0);
    m.section("__DATA", "__objc_selrefs", 0x8000, 0x10, 0);
    m.section("__DATA", "__objc_classrefs", 0x8100, 0x10, 0);
    m.section("__DATA", "__objc_superrefs", 0x8200, 8, 0);
    m.section("__DATA", "__objc_data", 0x9000, 0x400, 0);
    for (offset, text) in [
        (0x2000, "doThing:with:"),
        (0x2010, "create"),
        (0x2020, "run"),
        (0x2200, "Base"),
        (0x2210, "Foo"),
        (0x2220, "Sub"),
        (0x2400, "v32@0:8@16@24"),
        (0x2420, "@16@0:8"),
        (0x2430, "v16@0:8"),
    ] {
        m.string(a(offset), text);
    }
    // class_ro_t: flags, instanceStart, instanceSize, ..., name (24),
    // baseMethods (32).
    let ro = |m: &mut MachO, at: u64, flags: u32, name: u64, methods: u64| {
        m.u32(a(at), flags);
        m.u32(a(at + 4), 8);
        m.u32(a(at + 8), 8);
        m.u64(a(at + 24), a(name));
        if methods != 0 {
            m.u64(a(at + 32), a(methods));
        }
    };
    // method_list_t (absolute, entsize 24): name, types, imp.
    let methods = |m: &mut MachO, at: u64, rows: &[(u64, u64, u64)]| {
        m.u32(a(at), 24);
        m.u32(a(at + 4), rows.len() as u32);
        for (index, (name, types, imp)) in rows.iter().enumerate() {
            let row = at + 8 + index as u64 * 24;
            m.u64(a(row), a(*name));
            m.u64(a(row + 8), a(*types));
            m.u64(a(row + 16), a(*imp));
        }
    };
    ro(m, 0x5000, 0x2, 0x2200, 0x5400); // Base, root
    ro(m, 0x5048, 0x3, 0x2200, 0); // Base meta
    ro(m, 0x5090, 0x0, 0x2210, 0x5440); // Foo
    ro(m, 0x50d8, 0x1, 0x2210, 0x5480); // Foo meta
    ro(m, 0x5120, 0x0, 0x2220, 0x54c0); // Sub
    ro(m, 0x5168, 0x1, 0x2220, 0); // Sub meta
    methods(m, 0x5400, &[(0x2000, 0x2400, IMP_BASE)]);
    methods(
        m,
        0x5440,
        &[(0x2000, 0x2400, IMP_FOO), (0x2020, 0x2430, IMP_RUN)],
    );
    methods(m, 0x5480, &[(0x2010, 0x2420, IMP_CREATE)]);
    methods(m, 0x54c0, &[(0x2000, 0x2400, IMP_SUB)]);
    // class_t: isa, superclass, cache, vtable, data.
    let class = |m: &mut MachO, at: u64, isa: u64, superclass: u64, data: u64| {
        m.u64(a(at), a(isa));
        if superclass != 0 {
            m.u64(a(at + 8), a(superclass));
        }
        m.u64(a(at + 32), a(data));
    };
    class(m, 0x9000, 0x9028, 0, 0x5000); // Base
    class(m, 0x9028, 0x9028, 0x9000, 0x5048);
    class(m, 0x9050, 0x9078, 0x9000, 0x5090); // Foo
    class(m, 0x9078, 0x9028, 0x9028, 0x50d8);
    class(m, 0x90a0, 0x90c8, 0x9050, 0x5120); // Sub
    class(m, 0x90c8, 0x9028, 0x9078, 0x5168);
    for (index, at) in [0x9000, 0x9050, 0x90a0].into_iter().enumerate() {
        m.u64(a(0x4000 + index as u64 * 8), a(at));
    }
    m.u64(a(SEL_DO), a(0x2000));
    m.u64(a(SEL_CREATE), a(0x2010));
    m.u64(a(CLASSREF_FOO), a(0x9050));
    m.u64(a(CLASSREF_BASE), a(0x9000));
    m.u64(a(SUPERREF_FOO), a(0x9050));
}

/// An `LC_SYMTAB` naming the runtime entry points (local `N_SECT`
/// symbols in section 1, `__text`), with its tables at 0xc000.
fn symbols(m: &mut MachO, names: &[(&str, u64)]) {
    let symoff = 0xc000_u64;
    let stroff = 0xc400_u64;
    let mut strings = vec![0_u8];
    for (index, (name, offset)) in names.iter().enumerate() {
        let entry = a(symoff + index as u64 * 16);
        m.u32(entry, strings.len() as u32);
        m.bytes(entry + 4, &[0x0e, 1]);
        m.u16(entry + 6, 0);
        m.u64(entry + 8, a(*offset));
        strings.extend_from_slice(name.as_bytes());
        strings.push(0);
    }
    m.bytes(a(stroff), &strings);
    let mut command = Vec::new();
    for word in [
        0x2_u32,
        24,
        symoff as u32,
        names.len() as u32,
        stroff as u32,
        strings.len() as u32,
    ] {
        command.extend_from_slice(&word.to_le_bytes());
    }
    m.extra_commands.push(command);
}

fn arm64() -> Vec<u8> {
    let mut m = MachO::new(CPU_TYPE_ARM64);
    metadata(&mut m);
    for imp in [IMP_BASE, IMP_FOO, IMP_CREATE, IMP_SUB] {
        m.u32(a(imp), RET);
    }
    for entry in [MSGSEND, SUPER2] {
        m.u32(a(entry), READ_X0_X1);
        m.u32(a(entry + 4), RET);
    }
    // add x0, x0, #16: reads the class and leaves another value, as the
    // allocator does.
    m.u32(a(ALLOC), 0x9100_4000);
    m.u32(a(ALLOC + 4), RET);
    // -[Foo run]
    let mut pc = a(IMP_RUN);
    let code: Vec<Box<dyn Fn(u64) -> u32>> = vec![
        Box::new(|_| stp_pre(29, 30, 31, -48)),
        Box::new(|_| add_imm(29, 31, 0)),
        Box::new(|_| str64(19, 31, 16)),
        Box::new(|_| mov(19, 0)),
        // 1: [Foo create]
        Box::new(|pc| adrp(pc, a(CLASSREF_FOO), 8)),
        Box::new(|_| ldr64(0, 8, a(CLASSREF_FOO) & 0xfff)),
        Box::new(|pc| adrp(pc, a(SEL_CREATE), 8)),
        Box::new(|_| ldr64(1, 8, a(SEL_CREATE) & 0xfff)),
        Box::new(|pc| bl(pc, a(MSGSEND))),
        // 2: [result doThing:with:]
        Box::new(|pc| adrp(pc, a(SEL_DO), 8)),
        Box::new(|_| ldr64(1, 8, a(SEL_DO) & 0xfff)),
        Box::new(|pc| bl(pc, a(MSGSEND))),
        // 3: [self doThing:with:]
        Box::new(|_| mov(0, 19)),
        Box::new(|pc| adrp(pc, a(SEL_DO), 8)),
        Box::new(|_| ldr64(1, 8, a(SEL_DO) & 0xfff)),
        Box::new(|pc| bl(pc, a(MSGSEND))),
        // 4: [self doThing:with:] through the stub
        Box::new(|_| mov(0, 19)),
        Box::new(|pc| bl(pc, a(STUB))),
        // 5: [super doThing:with:]
        Box::new(|pc| adrp(pc, a(SUPERREF_FOO), 8)),
        Box::new(|_| ldr64(8, 8, a(SUPERREF_FOO) & 0xfff)),
        Box::new(|_| stp(19, 8, 31, 32)),
        Box::new(|_| add_imm(0, 31, 32)),
        Box::new(|pc| adrp(pc, a(SEL_DO), 8)),
        Box::new(|_| ldr64(1, 8, a(SEL_DO) & 0xfff)),
        Box::new(|pc| bl(pc, a(SUPER2))),
        // 6: [objc_alloc(Base) doThing:with:]
        Box::new(|pc| adrp(pc, a(CLASSREF_BASE), 8)),
        Box::new(|_| ldr64(0, 8, a(CLASSREF_BASE) & 0xfff)),
        Box::new(|pc| bl(pc, a(ALLOC))),
        Box::new(|pc| adrp(pc, a(SEL_DO), 8)),
        Box::new(|_| ldr64(1, 8, a(SEL_DO) & 0xfff)),
        Box::new(|pc| bl(pc, a(MSGSEND))),
        Box::new(|_| 0xf940_0bf3), // ldr x19, [sp, #16]
        Box::new(|_| ldp_post(29, 30, 31, 48)),
        Box::new(|_| RET),
    ];
    for word in code {
        m.u32(pc, word(pc));
        pc += 4;
    }
    // The stub: load the selector into x1, then jump to objc_msgSend.
    let stub = a(STUB);
    m.u32(stub, adrp(stub, a(SEL_DO), 1));
    m.u32(stub + 4, ldr64(1, 1, a(SEL_DO) & 0xfff));
    m.u32(stub + 8, adrp(stub + 8, a(0x8300), 16));
    m.u32(stub + 12, ldr64(16, 16, a(0x8300) & 0xfff));
    m.u32(stub + 16, 0xd61f_0200); // br x16
    m.section("__DATA", "__got", 0x8300, 8, 0);
    symbols(
        &mut m,
        &[
            ("_objc_msgSend", MSGSEND),
            ("_objc_msgSendSuper2", SUPER2),
            ("_objc_alloc", ALLOC),
        ],
    );
    m.finish()
}

fn x86_64() -> Vec<u8> {
    let mut m = MachO::new(CPU_TYPE_X86_64);
    metadata(&mut m);
    for imp in [IMP_BASE, IMP_FOO, IMP_CREATE, IMP_SUB] {
        m.bytes(a(imp), &[0xc3]);
    }
    // objc_msgSend: mov rax, rdi; add rax, rsi; ret
    m.bytes(a(MSGSEND), &[0x48, 0x89, 0xf8, 0x48, 0x01, 0xf0, 0xc3]);
    let mut code: Vec<u8> = Vec::new();
    let at = |code: &Vec<u8>| a(IMP_RUN) + code.len() as u64;
    let rip = |code: &mut Vec<u8>, prefix: &[u8], target: u64| {
        let end = a(IMP_RUN) + code.len() as u64 + prefix.len() as u64 + 4;
        code.extend_from_slice(prefix);
        code.extend_from_slice(&((a(target) as i64 - end as i64) as i32).to_le_bytes());
    };
    let call = |code: &mut Vec<u8>, target: u64| {
        let end = a(IMP_RUN) + code.len() as u64 + 5;
        code.push(0xe8);
        code.extend_from_slice(&((a(target) as i64 - end as i64) as i32).to_le_bytes());
    };
    code.push(0x53); // push rbx
    code.extend_from_slice(&[0x48, 0x89, 0xfb]); // mov rbx, rdi
    rip(&mut code, &[0x48, 0x8b, 0x3d], CLASSREF_FOO); // mov rdi, [classref]
    rip(&mut code, &[0x48, 0x8b, 0x35], SEL_CREATE); // mov rsi, [selref]
    call(&mut code, MSGSEND);
    code.extend_from_slice(&[0x48, 0x89, 0xc7]); // mov rdi, rax
    rip(&mut code, &[0x48, 0x8b, 0x35], SEL_DO);
    call(&mut code, MSGSEND);
    code.extend_from_slice(&[0x48, 0x89, 0xdf]); // mov rdi, rbx
    rip(&mut code, &[0x48, 0x8b, 0x35], SEL_DO);
    call(&mut code, MSGSEND);
    code.extend_from_slice(&[0x48, 0x89, 0xdf]); // mov rdi, rbx
    call(&mut code, STUB);
    code.push(0x5b); // pop rbx
    code.push(0xc3);
    let _ = at(&code);
    m.bytes(a(IMP_RUN), &code);
    // The stub: mov rsi, [rip+selref]; jmp [rip+0].
    let pc = a(STUB);
    let disp = (a(SEL_DO) as i64 - (pc as i64 + 7)) as i32;
    m.bytes(pc, &[0x48, 0x8b, 0x35]);
    m.i32(pc + 3, disp);
    m.bytes(pc + 7, &[0xff, 0x25, 0, 0, 0, 0]);
    symbols(&mut m, &[("_objc_msgSend", MSGSEND)]);
    m.finish()
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch(name: &str) -> Scratch {
    let dir = std::env::temp_dir().join(
        format!(
            "zword-objc-sends-{name}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
        )
        .replace([':', ' '], "_"),
    );
    std::fs::create_dir_all(&dir).unwrap();
    Scratch(dir)
}

fn zword(store: &Path, args: &[&str]) -> Value {
    // args: the command, "--", then the positional arguments.
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg(args[0])
        .args(["--detail", "full", "--budget-ms", "60000", "--store"])
        .arg(store)
        .args(&args[1..])
        .output()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|error| {
        panic!(
            "{args:?}: {error}: {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn text(store: &Path, path: &str, function: &str) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(["decompile", "--text", "--budget-ms", "60000", "--store"])
        .arg(store)
        .args(["--", path, function])
        .output()
        .expect("running zword");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn hexa(offset: u64) -> String {
    format!("0x{:x}", a(offset))
}

/// The `objc_message_send` sends listed for each caller row of `callers`.
fn sends(answer: &Value) -> Vec<Value> {
    answer["callers"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|row| {
            row["objc_message_sends"]
                .as_array()
                .cloned()
                .unwrap_or_default()
        })
        .collect()
}

fn site(sends: &[Value], source: u64) -> Option<&Value> {
    sends.iter().find(|send| send["source"] == hexa(source))
}

fn check(name: &str, bytes: Vec<u8>, arm: bool) {
    let dir = scratch(name);
    let path = dir.0.join(format!("{name}.dylib"));
    std::fs::write(&path, &bytes).unwrap();
    let path = path.to_str().unwrap().to_owned();
    let store = dir.0.join("store");
    // The sends of -[Foo run], by call instruction.
    let (create, result, self_send, stub_send) = if arm {
        (0x1120, 0x112c, 0x113c, 0x1144)
    } else {
        (0x1112, 0x1121, 0x1130, 0x1138)
    };

    // callers of -[Foo doThing:with:]: the self sends reach it by the
    // class of self; the send to an unknown receiver may reach it; the
    // super send and the send to an allocated Base reach Base's method.
    if std::env::var_os("ZWORD_OBJC_SENDS_PRINT").is_some() {
        eprintln!("{}", text(&store, &path, "-[Foo run]"));
    }
    let answer = zword(&store, &["callers", "--", &path, "-[Foo doThing:with:]"]);
    let listed = sends(&answer);
    assert_eq!(answer["callers"][0]["address"], hexa(IMP_RUN), "{answer}");
    assert_eq!(answer["callers"][0]["via"], "objc_message_send", "{answer}");
    let row = site(&listed, self_send).unwrap_or_else(|| panic!("{answer}"));
    assert_eq!(row["confidence"], "receiver_class_known", "{row}");
    assert_eq!(row["receiver"]["kind"], "self", "{row}");
    assert_eq!(row["receiver"]["class"], "Foo", "{row}");
    assert_eq!(row["selector"], "doThing:with:");
    assert_eq!(row["selector_basis"], "selector_reference");
    assert_eq!(row["implementation"], "-[Foo doThing:with:]");
    let row = site(&listed, stub_send).unwrap_or_else(|| panic!("{answer}"));
    assert_eq!(row["selector_basis"], "stub_name", "{row}");
    assert_eq!(row["confidence"], "receiver_class_known", "{row}");
    let row = site(&listed, result).unwrap_or_else(|| panic!("{answer}"));
    assert_eq!(row["confidence"], "selector_only", "{row}");
    assert_eq!(row["receiver"]["kind"], "unknown", "{row}");
    assert!(site(&listed, create).is_none(), "{answer}");
    let summary = &answer["objc_message_send"];
    assert_eq!(summary["edge_kind"], "objc_message_send");
    assert_eq!(summary["sites"]["receiver_class_known"], 2, "{summary}");
    assert_eq!(summary["sites"]["selector_only"], 1, "{summary}");
    assert_eq!(
        summary["sites"]["excluded_by_receiver_class"],
        if arm { 2 } else { 0 },
        "{summary}"
    );
    assert_eq!(summary["truncated"], false, "{summary}");

    // -[Sub doThing:with:]: self of Foo may be a Sub.
    let answer = zword(&store, &["callers", "--", &path, "-[Sub doThing:with:]"]);
    let listed = sends(&answer);
    let row = site(&listed, self_send).unwrap_or_else(|| panic!("{answer}"));
    assert_eq!(row["confidence"], "receiver_class_known");
    assert!(row["basis"].as_str().unwrap().contains("subclass"), "{row}");

    // +[Foo create]: the class object from the class reference.
    let answer = zword(&store, &["callers", "--", &path, "+[Foo create]"]);
    let listed = sends(&answer);
    let row = site(&listed, create).unwrap_or_else(|| panic!("{answer}"));
    assert_eq!(row["confidence"], "receiver_class_known", "{row}");
    assert_eq!(row["receiver"]["kind"], "class_reference", "{row}");
    assert_eq!(row["receiver"]["class_reference"], hexa(CLASSREF_FOO));

    if arm {
        // -[Base doThing:with:]: super from Foo, and an allocated Base.
        let answer = zword(&store, &["callers", "--", &path, "-[Base doThing:with:]"]);
        let listed = sends(&answer);
        let row = site(&listed, 0x1160).unwrap_or_else(|| panic!("{answer}"));
        assert_eq!(row["receiver"]["kind"], "super", "{row}");
        assert_eq!(row["confidence"], "receiver_class_known", "{row}");
        let row = site(&listed, 0x1178).unwrap_or_else(|| panic!("{answer}"));
        assert_eq!(row["receiver"]["kind"], "allocated_instance", "{row}");
        assert_eq!(row["receiver"]["class"], "Base", "{row}");
        assert_eq!(row["confidence"], "receiver_class_known", "{row}");
        // The self sends reach Foo's override, not Base's.
        assert!(site(&listed, self_send).is_none(), "{answer}");
    }

    // xrefs lists the same sends after the encoded references.
    let answer = zword(&store, &["xrefs", "--", &path, "-[Foo doThing:with:]"]);
    assert_eq!(answer["by_kind"]["objc_message_send"], 3, "{answer}");
    let rows = answer["references"].as_array().unwrap();
    assert!(
        rows.iter().any(|row| row["kind"] == "objc_message_send"
            && row["source"] == hexa(self_send)
            && row["target"] == hexa(IMP_FOO)),
        "{answer}"
    );

    // Pseudocode: each send is a comment after its call; the method is
    // named above its definition.
    let printed = text(&store, &path, "-[Foo run]");
    assert!(
        printed.contains("// Objective-C method: -[Foo run]"),
        "{printed}"
    );
    assert!(printed.contains("/* objc: [Foo create] */"), "{printed}");
    assert!(
        printed.contains("/* objc: [self doThing:with:] self: instance of Foo or a subclass */"),
        "{printed}"
    );
    assert!(
        printed.contains("/* objc: [? doThing:with:] receiver class unknown */"),
        "{printed}"
    );
    if arm {
        assert!(
            printed.contains("/* objc: [super doThing:with:] lookup from the superclass of Foo */"),
            "{printed}"
        );
        assert!(
            printed
                .contains("/* objc: [(Base instance) doThing:with:] receiver from objc_alloc */"),
            "{printed}"
        );
    }
}

#[test]
fn arm64_message_sends_reach_callers_xrefs_and_pseudocode() {
    check("arm64", arm64(), true);
}

#[test]
fn x86_64_message_sends_reach_callers_xrefs_and_pseudocode() {
    check("x86_64", x86_64(), false);
}

/// Callers of a function that is no IMP, and of a non-Mach-O image, carry
/// no Objective-C summary.
#[test]
fn functions_that_are_no_method_have_no_message_send_edges() {
    let dir = scratch("plain");
    let path = dir.0.join("plain.dylib");
    std::fs::write(&path, arm64()).unwrap();
    let store = dir.0.join("store");
    let answer = zword(
        &store,
        &["callers", "--", path.to_str().unwrap(), "objc_msgSend"],
    );
    assert!(answer.get("objc_message_send").is_none(), "{answer}");
}
