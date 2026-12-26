use super::{declarations, is_type};

fn header(architecture: &str, names: &[&str]) -> String {
    declarations(architecture, |name| names.contains(&name)).unwrap()
}

#[test]
fn only_the_target_stack_pointer_is_bound() {
    let names = [
        "rsp",
        "esp",
        "arm_r13",
        "sp",
        "memory",
        "g_4030",
        "unknown_rsp_1",
    ];
    for (arch, expected) in [
        ("x86_64", "extern uint64_t rsp;\n"),
        ("i386", "extern uint32_t esp;\n"),
        ("arm", "extern uint32_t arm_r13;\n"),
        ("aarch64", "extern uint64_t sp;\n"),
        ("aarch64_ilp32", "extern uint64_t sp;\n"),
    ] {
        assert_eq!(header(arch, &names), expected);
        assert!(header(arch, &[]).is_empty());
    }
}

#[test]
fn x86_roots_and_segment_bases_keep_their_lifted_widths() {
    let names = [
        "r15", "eax", "edx", "fs_base", "flags", "df", "xmm0", "xmm15", "xmm16", "rax", "rax",
    ];
    assert_eq!(
        header("x86_64", &names),
        "extern uint64_t rax;\nextern uint64_t r15;\nextern uint64_t fs_base;\n\
         extern uint64_t flags;\nextern bool df;\nextern unsigned __int128 xmm0;\n\
         extern unsigned __int128 xmm15;\n"
    );
    assert_eq!(
        header("i386", &names),
        "extern uint32_t eax;\nextern uint32_t edx;\nextern uint64_t fs_base;\n\
         extern uint64_t flags;\nextern bool df;\n"
    );
}

#[test]
fn arm_uses_register_roots_and_separate_status_fields() {
    let names = [
        "arm_r14",
        "arm_r15",
        "arm_s0",
        "arm_d31",
        "arm_d32",
        "arm_ge",
        "arm_fpscr_nzcv",
        "nzcv",
        "x30",
        "x31",
        "w0",
        "v31",
        "v32",
        "v01",
        "dit",
    ];
    assert_eq!(
        header("arm", &names),
        "extern uint32_t arm_r14;\nextern uint32_t arm_ge;\nextern uint32_t arm_fpscr_nzcv;\n\
         extern uint64_t nzcv;\nextern uint64_t arm_d31;\n"
    );
    assert_eq!(
        header("aarch64", &names),
        "extern uint64_t x30;\nextern uint64_t nzcv;\nextern uint64_t dit;\n\
         extern unsigned __int128 v31;\n"
    );
}

#[test]
fn type_aliases_respect_the_storage_model() {
    let names = ["flags_t", "uint128_t", "int128_t", "code_ptr_t"];
    assert!(names.iter().all(|name| is_type(name)));
    assert!(!is_type("flags"));
    assert!(!is_type("other_t"));
    let flags = "typedef uint64_t flags_t;\n";
    let wide = format!("{flags}typedef unsigned __int128 uint128_t;\ntypedef __int128 int128_t;\n");
    let pointers = format!("{wide}typedef uint64_t (*code_ptr_t)();\n");
    assert_eq!(header("i386", &names), flags);
    assert_eq!(header("arm", &names), flags);
    assert_eq!(header("aarch64_ilp32", &names), wide);
    assert_eq!(header("aarch64", &names), pointers);
    assert_eq!(header("x86_64", &names), pointers);
    assert_eq!(header("x86_64", &["flags_t"]), flags);
}

#[test]
fn unknown_architectures_cannot_supply_declaration_text() {
    for arch in ["", "mipsel", "x86_64\n#include <other.h>"] {
        let error = declarations(arch, |_| panic!("unexpected lookup")).unwrap_err();
        assert!(error.to_string().contains("unsupported architecture"));
        assert!(!error.to_string().contains("other.h"));
    }
}
