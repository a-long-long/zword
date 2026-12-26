//! Calls of the C++ runtime under the 0.2.5 outputs
//! (`callees::cxx_runtime_parameters`): the compiler's own code leaves copies
//! in the argument registers behind the last argument, and only the name of the
//! function says that they are none.

use super::DecompilationStatus;
use super::calls::{Callee, CalleeSource, NoCallees, Prototype};
use super::entry_registers_tests::Piece::{self, Call, Code};
use super::entry_registers_tests::{AARCH64, ARM, I386, PE32, Program, X86_64};
use super::profile;

/// A function that calls the one behind it with its own first argument, of
/// which it leaves a copy in the second register, and one that uses both.
fn copied(machine: u16) -> [Vec<Piece>; 2] {
    match machine {
        AARCH64 => [
            vec![
                Code(&[0xfd, 0x7b, 0xbf, 0xa9]), // stp x29, x30, [sp, #-16]!
                Code(&[0xe1, 0x03, 0x00, 0xaa]), // mov x1, x0
                Call(1),
                Code(&[0xfd, 0x7b, 0xc1, 0xa8]), // ldp x29, x30, [sp], #16
                Code(&[0xc0, 0x03, 0x5f, 0xd6]), // ret
            ],
            vec![
                Code(&[0x01, 0x00, 0x00, 0xf9]), // str x1, [x0]
                Code(&[0xc0, 0x03, 0x5f, 0xd6]), // ret
            ],
        ],
        ARM => [
            vec![
                Code(&[0x10, 0x40, 0x2d, 0xe9]), // push {r4, lr}
                Code(&[0x00, 0x10, 0xa0, 0xe1]), // mov r1, r0
                Call(1),
                Code(&[0x10, 0x80, 0xbd, 0xe8]), // pop {r4, pc}
            ],
            vec![
                Code(&[0x00, 0x10, 0x80, 0xe5]), // str r1, [r0]
                Code(&[0x1e, 0xff, 0x2f, 0xe1]), // bx lr
            ],
        ],
        _ => [
            vec![
                Code(&[0x53]),             // push rbx
                Code(&[0x48, 0x89, 0xfe]), // mov rsi, rdi
                Call(1),
                Code(&[0x5b]), // pop rbx
                Code(&[0xc3]), // ret
            ],
            vec![
                Code(&[0x48, 0x89, 0x37]), // mov [rdi], rsi
                Code(&[0xc3]),             // ret
            ],
        ],
    }
}

/// The program whose second function has the name `name`.
fn calling(machine: u16, functions: &[Vec<Piece>; 2], name: &str) -> Program {
    Program::named(
        machine,
        &functions.each_ref().map(|code| &code[..]),
        |number| match number {
            0 => "f0".to_owned(),
            _ => name.to_owned(),
        },
    )
}

/// How many arguments the one call of `name` in `text` has.
fn passed(text: &str, name: &str) -> usize {
    let call = format!("{name}(");
    let mut calls = text.match_indices(&call);
    let (at, _) = calls.next().unwrap_or_else(|| panic!("no call: {text}"));
    assert_eq!(calls.next(), None, "{text}");
    let list = text[at + call.len()..].split_once(')').unwrap().0;
    list.split(", ").filter(|arg| !arg.is_empty()).count()
}

#[test]
fn a_copy_in_the_second_register_is_no_argument_of_the_unwinder() {
    for machine in [AARCH64, X86_64, ARM] {
        let program = calling(machine, &copied(machine), "_Unwind_Resume");
        let text = program.text(0);
        assert_eq!(passed(&text, "_Unwind_Resume"), 1, "{machine}: {text}");
    }
}

/// Without the name nothing says so, and the code of the callee uses both.
#[test]
fn a_file_without_the_name_keeps_both_arguments() {
    for machine in [AARCH64, X86_64, ARM] {
        let text = calling(machine, &copied(machine), "").text(0);
        assert_eq!(passed(&text, "sub_1080"), 2, "{machine}: {text}");
        // Nor does a longer name say it.
        let name = "_Unwind_Resume_other";
        let text = calling(machine, &copied(machine), name).text(0);
        assert_eq!(passed(&text, name), 2, "{machine}: {text}");
    }
}

#[test]
fn an_earlier_profile_keeps_its_text() {
    let before = profile::before_outputs_025();
    for machine in [AARCH64, X86_64, ARM] {
        let functions = copied(machine);
        let text = |name| {
            let program = calling(machine, &functions, name);
            program.answer(0, before).text()
        };
        let named = text("_Unwind_Resume");
        assert_eq!(passed(&named, "_Unwind_Resume"), 2, "{machine}: {named}");
        // One that comes back, as a function of another name does.
        let (name, other) = ("__cxa_begin_catch", "a_function_of_c");
        assert_eq!(text(name).replace(name, other), text(other));
    }
}

/// i386 passes the argument on the stack, where no copy is left: the word is
/// shown as for any other function.
#[test]
fn an_i386_call_shows_the_word_on_the_stack() {
    let functions = [
        vec![
            Code(&[0x83, 0xec, 0x18]),       // sub esp, 0x18
            Code(&[0x8b, 0x44, 0x24, 0x1c]), // mov eax, [esp+0x1c]
            Code(&[0x50]),                   // push eax
            Call(1),
            Code(&[0x83, 0xc4, 0x1c]), // add esp, 0x1c
            Code(&[0xc3]),             // ret
        ],
        vec![
            Code(&[0x8b, 0x44, 0x24, 0x04]), // mov eax, [esp+4]
            Code(&[0xc7, 0, 1, 0, 0, 0]),    // mov dword [eax], 1
            Code(&[0xc3]),                   // ret
        ],
    ];
    let shown = |machine, source: &dyn CalleeSource| {
        let program = calling(machine, &functions, "");
        let answer = program.answer_with(0, profile::current(), source);
        (answer.status, answer.text())
    };
    let (status, text) = shown(PE32, &Import(None));
    assert_eq!(passed(&text, "_Unwind_Resume"), 1, "{text}");
    assert!(!text.contains("unknown arguments"), "{text}");
    for machine in [PE32, I386] {
        let (known, named) = shown(machine, &Import(None));
        let (other, plain) = shown(machine, &NoCallees);
        assert_eq!(named.replace("_Unwind_Resume", "sub_1080"), plain);
        assert_eq!(known, other);
    }
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
}

/// The names with their parameters, and some that are not in the table: ARM32
/// has them with others, or a file may define them otherwise.
#[test]
fn each_function_of_the_runtime_has_its_own_parameters() {
    // Four registers set, of a callee that uses them all.
    let a64 = [
        vec![
            Code(&[0xfd, 0x7b, 0xbf, 0xa9]), // stp x29, x30, [sp, #-16]!
            Code(&[0xe1, 0x03, 0x00, 0xaa]), // mov x1, x0
            Code(&[0xe2, 0x03, 0x00, 0xaa]), // mov x2, x0
            Code(&[0xe3, 0x03, 0x00, 0xaa]), // mov x3, x0
            Call(1),
            Code(&[0xfd, 0x7b, 0xc1, 0xa8]), // ldp x29, x30, [sp], #16
            Code(&[0xc0, 0x03, 0x5f, 0xd6]), // ret
        ],
        vec![
            Code(&[0x01, 0x08, 0x00, 0xa9]), // stp x1, x2, [x0]
            Code(&[0x03, 0x08, 0x00, 0xf9]), // str x3, [x0, #16]
            Code(&[0xc0, 0x03, 0x5f, 0xd6]), // ret
        ],
    ];
    let arm = [
        vec![
            Code(&[0x10, 0x40, 0x2d, 0xe9]), // push {r4, lr}
            Code(&[0x00, 0x10, 0xa0, 0xe1]), // mov r1, r0
            Code(&[0x00, 0x20, 0xa0, 0xe1]), // mov r2, r0
            Code(&[0x00, 0x30, 0xa0, 0xe1]), // mov r3, r0
            Call(1),
            Code(&[0x10, 0x80, 0xbd, 0xe8]), // pop {r4, pc}
        ],
        vec![
            Code(&[0x0e, 0x00, 0x80, 0xe8]), // stm r0, {r1, r2, r3}
            Code(&[0x1e, 0xff, 0x2f, 0xe1]), // bx lr
        ],
    ];
    for (name, parameters) in [
        ("_Unwind_Resume", 1),
        ("_Unwind_Resume_or_Rethrow", 1),
        ("_Unwind_DeleteException", 1),
        ("__cxa_allocate_exception", 1),
        ("__cxa_free_exception", 1),
        ("__cxa_begin_catch", 1),
        ("__cxa_end_catch", 0),
        ("__cxa_rethrow", 0),
        ("__cxa_throw", 3),
        ("_Unwind_RaiseException", 4),
        ("__cxa_end_cleanup", 4),
        ("_cxa_end_catch", 4),
    ] {
        for (machine, functions) in [(AARCH64, &a64), (ARM, &arm)] {
            let text = calling(machine, functions, name).text(0);
            assert_eq!(passed(&text, name), parameters, "{machine}: {text}");
        }
    }
}

/// An import: its stub at 0x1080 and its slot at 0x3000 have the name alone.
struct Import(Option<Prototype>);

impl CalleeSource for Import {
    fn name(&self, address: u64) -> Option<String> {
        (address == 0x1080).then(|| "_Unwind_Resume".to_owned())
    }

    fn slot_name(&self, slot: u64) -> Option<String> {
        (slot == 0x3000).then(|| "_Unwind_Resume".to_owned())
    }

    fn prototype(&self, _: &Callee<'_>) -> Option<Prototype> {
        self.0
    }
}

#[test]
fn an_import_takes_the_parameters_of_its_name_and_a_declaration_comes_first() {
    let [stub, body] = copied(X86_64);
    let slot = vec![
        Code(&[0x53]),                         // push rbx
        Code(&[0x48, 0x89, 0xfe]),             // mov rsi, rdi
        Code(&[0xff, 0x15, 0xf6, 0x1f, 0, 0]), // call [rip+0x1ff6]
        Code(&[0x5b]),                         // pop rbx
        Code(&[0xc3]),                         // ret
    ];
    let declared = Prototype {
        parameters: 2,
        variadic: false,
        row: 0,
    };
    for caller in [stub, slot] {
        let program = calling(X86_64, &[caller, body.clone()], "");
        for (source, expected) in [(Import(None), 1), (Import(Some(declared)), 2)] {
            let answer = program.answer_with(0, profile::current(), &source);
            let text = answer.text();
            assert_eq!(passed(&text, "_Unwind_Resume"), expected, "{text}");
        }
    }
}
