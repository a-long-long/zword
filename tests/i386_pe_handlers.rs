//! Code of 32-bit Windows functions that only an exception reaches: the
//! answer for such a function is partial and names the code, which can then
//! be asked for.

use std::process::Command;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

#[path = "pe32_handler_fixture.rs"]
mod program;
use program::{
    CALLEE, CATCH, FUNCTION, REGISTER, REGISTER_SHARED, RETURNS, RETURNS_SHARED, ROUTINE, SHARED,
    TABLE, THROWS,
};

/// What `decompile` answers for the function at `address` of `bytes`.
fn decompile(scratch: &fixtures::Scratch, bytes: &[u8], address: u32) -> serde_json::Value {
    ask(scratch, bytes, address, &[])
}

/// The text of the block at `address`. No instruction leads there, so the
/// first answer says how to ask for it.
fn decompile_block(scratch: &fixtures::Scratch, bytes: &[u8], address: u32) -> String {
    const OPTION: &str = "--assume-entry";
    let answer = decompile(scratch, bytes, address);
    let next = answer["next"].as_str().unwrap_or_default();
    assert!(next.contains(OPTION), "{answer}");
    let answer = ask(scratch, bytes, address, &[OPTION]);
    let text = answer["pseudocode"].as_str();
    text.unwrap_or_else(|| panic!("{answer}")).to_owned()
}

fn ask(
    scratch: &fixtures::Scratch,
    bytes: &[u8],
    address: u32,
    options: &[&str],
) -> serde_json::Value {
    let path = scratch.0.join("handler.exe");
    std::fs::write(&path, bytes).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .arg("decompile")
        .arg(&path)
        .arg(format!("0x{address:x}"))
        .arg("--store")
        .arg(scratch.0.join("store"))
        .args(options)
        .answer()
        .expect("running zword");
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{error}");
    serde_json::from_slice(&output.stdout).expect("JSON output")
}

/// `try { throw 0; } catch (...) {} return 5;`
#[test]
fn a_catch_block_is_named_and_can_be_asked_for() {
    let scratch = fixtures::Scratch::new("i386-catch-block");
    let code = [REGISTER.concat(), THROWS.concat()].concat();
    // The function goes on where the block says: `mov eax, REST; ret`.
    const REST: u32 = CATCH + 16;
    let block = [&[0xb8][..], &REST.to_le_bytes(), &[0xc3]].concat();
    let rest = [&[0xb8, 5, 0, 0, 0][..], &RETURNS[2..]].concat();
    let parts: [(u32, &[u8]); 3] = [(FUNCTION, &code), (CATCH, &block), (REST, &rest)];
    let bytes = program::program(&program::func_info(&[&[CATCH]]), &parts);

    let answer = decompile(&scratch, &bytes, FUNCTION);
    assert_eq!(answer["status"], "partial", "{answer}");
    let text = answer["pseudocode"].as_str().unwrap();
    assert!(text.contains("_CxxThrowException(0, 0);"), "{text}");
    assert_eq!(
        answer["partial_reasons"]["decompilation"]["reasons"],
        serde_json::json!([{
            "reason": format!(
                "C++ exceptions: the handler with the table 0x{TABLE:x} goes on in the catch \
                 block at 0x{CATCH:x}, which is not shown"
            ),
            "at": format!("0x{ROUTINE:x}"),
        }]),
        "{answer}"
    );
    let text = decompile_block(&scratch, &bytes, CATCH);
    assert!(text.contains(&format!("return 0x{REST:x};")), "{text}");
}

/// `__try { f(); } __except (filter()) { return 5; } return 0;`
#[test]
fn an_except_block_is_named_with_its_filter() {
    let scratch = fixtures::Scratch::new("i386-except-block");
    const FILTER: u32 = CATCH + 32;
    let mut code = REGISTER_SHARED.concat();
    code.extend(program::level(0));
    code.extend(program::call(FUNCTION + code.len() as u32, CALLEE));
    code.extend(program::level(-2_i32 as u32));
    code.extend_from_slice(RETURNS_SHARED);
    let block = [&[0xb8, 5, 0, 0, 0][..], &RETURNS_SHARED[2..]].concat();
    let filter = [0xb8, 1, 0, 0, 0, 0xc3];
    let parts: [(u32, &[u8]); 4] = [
        (FUNCTION, &code),
        (SHARED, &[0xc3]),
        (CATCH, &block),
        (FILTER, &filter),
    ];
    let table = program::scopes(&[[-2_i32 as u32, FILTER, CATCH]]);
    let bytes = program::program(&table, &parts);

    let answer = decompile(&scratch, &bytes, FUNCTION);
    assert_eq!(answer["status"], "partial", "{answer}");
    let reasons = &answer["partial_reasons"]["decompilation"]["reasons"];
    assert_eq!(
        reasons,
        &serde_json::json!([{
            "reason": format!(
                "structured exceptions: the handler with the table 0x{TABLE:x} goes on in the \
                 __except block at 0x{CATCH:x} (filter 0x{FILTER:x}), which is not shown"
            ),
            "at": format!("0x{SHARED:x}"),
        }]),
        "{answer}"
    );
    let text = decompile_block(&scratch, &bytes, FILTER);
    assert!(text.contains("return 1;"), "{text}");
}
