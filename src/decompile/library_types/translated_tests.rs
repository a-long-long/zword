//! One SysV integer argument held in RBX across a translation call.
use crate::decomp_store::{CalleeLog, Recording};
use crate::decompile::calls::{Callee, CalleeSource, Prototype, Source};
use crate::decompile::pipeline::{self, Context, Output};
use crate::decompile::{callees, profile, protos};

const ENTRY: u64 = 0x1000;
const TRANSLATE: u64 = 0x2000;
const PRINT: u64 = 0x2100;
const MESSAGE: u64 = 0x3000;

struct Plt {
    translate: &'static str,
    print: &'static str,
    message: &'static str,
    wide: bool,
    missing: u64,
    mismatch: u64,
    pointer: u16,
    width: u16,
    other_libc: bool,
}

const DEFAULT: Plt = Plt {
    translate: "gettext",
    print: "printf",
    message: "name = %s\n",
    wide: false,
    missing: 0,
    mismatch: 0,
    pointer: 0,
    width: 0,
    other_libc: false,
};

impl CalleeSource for Plt {
    fn name(&self, address: u64) -> Option<String> {
        match address {
            TRANSLATE => Some(self.translate.to_owned()),
            PRINT => Some(self.print.to_owned()),
            _ => None,
        }
    }

    fn defined_name(&self, address: u64) -> Option<String> {
        // A definition in this image may interpose the library function.
        (address == self.missing)
            .then(|| self.name(address))
            .flatten()
    }

    fn prototype(&self, callee: &Callee<'_>) -> Option<Prototype> {
        if *callee == super::C_LIBRARY_QUERY && self.other_libc {
            return Some(Prototype {
                parameters: 0,
                variadic: false,
                row: super::OTHER_C_LIBRARY_ROW,
            });
        }
        let Callee::Address(address) = *callee else {
            return None;
        };
        if address == self.missing {
            return None;
        }
        let name = if self.mismatch == address {
            if address == TRANSLATE {
                "strdup"
            } else {
                "warn"
            }
            .to_owned()
        } else {
            self.name(address)?
        };
        let row = protos::lookup_exact(protos::Family::Posix, &name)?;
        callees::convert(row, "elf", "x86_64")
    }

    fn string_at(&self, address: u64) -> Option<(String, bool)> {
        match address {
            MESSAGE => Some((self.message.to_owned(), self.wide)),
            0x3100 => Some(("%s".to_owned(), false)), // domain
            _ => None,
        }
    }

    fn call_pointers(&self, _: u64) -> u16 {
        self.pointer
    }
    fn call_widths(&self, _: u64) -> u16 {
        self.width
    }
}

fn caller(before: &[u8], after: &[u8]) -> Vec<u8> {
    fn call(code: &mut Vec<u8>, target: u64) {
        let relative = target - (ENTRY + code.len() as u64 + 5);
        code.push(0xe8);
        code.extend_from_slice(&(relative as i32).to_le_bytes());
    }
    let mut code = vec![0x53, 0x48, 0x89, 0xfb]; // push rbx; mov rbx, rdi
    code.extend_from_slice(before);
    call(&mut code, TRANSLATE);
    code.extend_from_slice(after);
    code.extend_from_slice(&[0x31, 0xc0]); // no XMM arguments
    call(&mut code, PRINT);
    code.extend_from_slice(&[0x5b, 0xc3]); // pop rbx; ret
    code
}

const GET: &[u8] = &[0xbf, 0, 0x30, 0, 0]; // edi = MESSAGE
const SHOW: &[u8] = &[0x48, 0x89, 0xc7, 0x48, 0x89, 0xde]; // rdi = rax; rsi = rbx
const DOMAIN: &[u8] = &[
    0xbf, 0, 0x31, 0, 0, // edi = domain
    0xbe, 0, 0x30, 0, 0, // esi = MESSAGE
    0xba, 5, 0, 0, 0, // edx = category
];

fn render(code: &[u8], source: &dyn CalleeSource, now: bool) -> Output {
    let graph = crate::analysis::test_x64_graph(code, ENTRY, ENTRY);
    let version = if now {
        profile::current()
    } else {
        profile::before_string_slots()
    };
    pipeline::run_owned_with(graph, &Context::for_profile(version), source)
}

fn check(code: &[u8], source: &Plt, expect: bool) {
    let old = render(code, source, false);
    let new = render(code, source, true);
    let slots = pipeline::run_owned_with(
        crate::analysis::test_x64_graph(code, ENTRY, ENTRY),
        &Context::for_profile(profile::before_ssa_provenance()),
        source,
    );
    assert_eq!(slots.profile.id ^ old.profile.id, 1 << 113);
    let status = pipeline::run_owned_with(
        crate::analysis::test_x64_graph(code, ENTRY, ENTRY),
        &Context::for_profile(profile::before_individual_frame_declarations()),
        source,
    );
    assert_eq!(status.profile.id ^ slots.profile.id, 1 << 105);
    assert_eq!(
        new.profile.id ^ status.profile.id,
        (1 << 60)
            | (1 << 88)
            | (1 << 89)
            | (1 << 93)
            | (1 << 94)
            | (1 << 96)
            | (1 << 98)
            | (1 << 106)
            | (1 << 107)
            | (1 << 108)
    );
    assert_eq!(status.decompilation.text(), new.decompilation.text());
    assert_eq!(slots.decompilation.text(), new.decompilation.text());
    assert!(old.fallback.is_none() && new.fallback.is_none());
    assert_eq!(old.decompilation.status, new.decompilation.status);
    let calls = |out: &Output| out.emitted.as_ref().unwrap().calls.calls.clone();
    assert_eq!(calls(&old), calls(&new));
    let before = old.decompilation.text();
    let after = new.decompilation.text();
    if !expect {
        assert_eq!(after, before);
        assert_eq!(
            old.decompilation.library_types,
            new.decompilation.library_types
        );
        return;
    }
    assert_eq!(calls(&new)[1].arity, Source::Heuristic);
    assert!(before.contains("uint64_t rdi"), "{before}");
    assert!(after.contains("uint8_t *rdi"), "{after}");
    assert_eq!(after, before.replacen("uint64_t rdi", "uint8_t *rdi", 1));
    let report = new.decompilation.library_types.as_ref().unwrap();
    let row = report.inferred.iter().find(|r| r.name == "rdi").unwrap();
    assert_eq!(row.source, "inferred_from_use");
    assert!(row.role.contains("translation") && row.role.contains("%s"));
}

#[test]
fn narrow_message_only_types_the_printed_argument() {
    check(&caller(GET, SHOW), &DEFAULT, true);
    for translate in ["dgettext", "dcgettext"] {
        let source = Plt {
            translate,
            print: "error",
            ..DEFAULT
        };
        let show = [
            0x31, 0xff, 0x31, 0xf6, // status, errno
            0x48, 0x89, 0xc2, 0x48, 0x89, 0xd9, // rdx = rax; rcx = rbx
        ];
        let code = caller(DOMAIN, &show);
        check(&code, &source, true);
        check(
            &code,
            &Plt {
                message: "id = %d",
                ..source
            },
            false,
        );
    }
}

#[test]
fn recorded_and_prior_profiles_reproduce_their_own_text() {
    let code = caller(GET, SHOW);
    let old = profile::before_string_slots();
    let now = profile::current();
    let previous = Recording::for_profile(&DEFAULT, old);
    let current = Recording::for_profile(&DEFAULT, now);
    let before = render(&code, &previous, false);
    let after = render(&code, &current, true);
    let bytes = current.into_log().encode(ENTRY).unwrap();
    assert_eq!(bytes, previous.into_log().encode(ENTRY).unwrap());
    let replay = CalleeLog::decode(&bytes, ENTRY).unwrap();
    assert!(after.decompilation.text().contains("uint8_t *rdi"));
    assert!(before.decompilation.text().contains("uint64_t rdi"));
    let printed = after.emitted.as_ref().unwrap();
    let legacy = crate::decompile::emit_text::emit_typed(
        &after.ir,
        after.ssa.hir().unwrap(),
        &printed.calls,
        &printed.summary,
        before.profile,
        &[],
        crate::decompile::limits::Budget::new(1_000_000),
        printed.types.as_ref(),
    )
    .unwrap();
    assert_eq!(legacy.decompilation.text(), before.decompilation.text());
    for (new, out) in [(true, after), (false, before)] {
        for source in [&replay as &dyn CalleeSource, &DEFAULT] {
            let rendered = render(&code, source, new);
            assert_eq!(out.decompilation.text(), rendered.decompilation.text());
            assert_eq!(
                out.decompilation.library_types,
                rendered.decompilation.library_types
            );
        }
    }
}

#[test]
fn non_lp64_or_unknown_libc_is_vetoed_even_in_replay() {
    let code = caller(GET, SHOW);
    let source = Plt {
        other_libc: true,
        ..DEFAULT
    };
    check(&code, &source, false);
    let recording = Recording::for_profile(&source, profile::current());
    let direct = render(&code, &recording, true);
    let bytes = recording.into_log().encode(ENTRY).unwrap();
    let replay = CalleeLog::decode(&bytes, ENTRY).unwrap();
    assert_eq!(
        replay.prototype(&super::C_LIBRARY_QUERY).unwrap().row,
        super::OTHER_C_LIBRARY_ROW
    );
    assert_eq!(
        direct.decompilation.text(),
        render(&code, &replay, true).decompilation.text()
    );
}

#[test]
fn widths_precisions_and_extra_arguments_keep_their_places() {
    let show = [
        0x48, 0x89, 0xc7, // rdi = message
        0xbe, 6, 0, 0, 0, // width
        0xba, 4, 0, 0, 0, // precision
        0x48, 0x89, 0xd9, // rcx = rbx
        0x41, 0xb8, 7, 0, 0, 0, // an extra argument remains visible
    ];
    let code = caller(GET, &show);
    let source = Plt {
        message: "%% %*.*s",
        ..DEFAULT
    };
    check(&code, &source, true);
    let out = render(&code, &source, true);
    assert_eq!(out.emitted.unwrap().calls.calls[1].args.len(), 5);
    for message in ["%.*s", "%*s", "%s", "%d %d %ls", "%d %d %1$s", "%s %s %s %"] {
        check(&code, &Plt { message, ..DEFAULT }, false);
    }
    let reused = [SHOW, &[0x48, 0x89, 0xda]].concat(); // rdx also holds rbx
    check(
        &caller(GET, &reused),
        &Plt {
            message: "%s %d",
            ..DEFAULT
        },
        false,
    );
}

#[test]
fn an_unknown_in_another_operand_vetoes_the_message_hint() {
    let after = [
        0x48, 0x89, 0xc7, // rdi = message
        0x48, 0x8d, 0x76, 1, // rsi = unknown rsi after gettext + 1
        0x48, 0x89, 0xda, // rdx = rbx
    ];
    let source = Plt {
        message: "%d %s",
        ..DEFAULT
    };
    let code = caller(GET, &after);
    let now = render(&code, &source, true);
    assert_eq!(
        now.decompilation.status,
        crate::decompile::DecompilationStatus::Partial
    );
    check(&code, &source, false);
}

#[test]
fn argument_registers_are_mapped_in_abi_order() {
    let mut code = caller(GET, SHOW);
    code[3] = 0xf3; // mov rbx, rsi
    let old = render(&code, &DEFAULT, false);
    let now = render(&code, &DEFAULT, true);
    let new = now.decompilation.text();
    assert!(new.contains("uint8_t *rsi"), "{new}");
    assert_eq!(
        new,
        old.decompilation
            .text()
            .replacen("uint64_t rsi", "uint8_t *rsi", 1)
    );
}

#[test]
fn other_abis_and_partial_graphs_are_unchanged() {
    let code = caller(GET, SHOW);
    for format in ["elf", "macho", "pe"] {
        let mut graph = crate::analysis::test_x64_graph(&code, ENTRY, ENTRY);
        graph.format = format.to_owned();
        if format == "elf" {
            graph.status = crate::analysis::AnalysisStatus::Partial;
            graph.warnings.clear();
        }
        let run = |version| pipeline::run_with(&graph, &Context::for_profile(version), &DEFAULT);
        let old = run(profile::before_string_slots());
        let now = run(profile::current());
        // With bit 60 a blank stands behind the comment.
        let old_text = old.decompilation.text().replace(
            "/* unknown arguments */rax=",
            "/* unknown arguments */ rax=",
        );
        assert_eq!(old_text, now.decompilation.text());
        assert_eq!(
            old.decompilation.library_types,
            now.decompilation.library_types
        );
    }
}

#[test]
fn no_inference_from_names_dynamic_formats_or_conflicting_evidence() {
    let code = caller(GET, SHOW);
    for source in [
        Plt {
            mismatch: TRANSLATE,
            ..DEFAULT
        },
        Plt {
            mismatch: PRINT,
            ..DEFAULT
        },
        Plt {
            pointer: 0x101,
            ..DEFAULT
        },
        Plt {
            missing: TRANSLATE,
            ..DEFAULT
        },
        Plt {
            missing: PRINT,
            ..DEFAULT
        },
        Plt {
            wide: true,
            ..DEFAULT
        },
        Plt {
            translate: "strdup",
            ..DEFAULT
        },
        Plt {
            print: "scanf",
            ..DEFAULT
        },
        Plt {
            print: "wprintf",
            ..DEFAULT
        },
        Plt {
            pointer: 1,
            ..DEFAULT
        },
        Plt {
            width: 3,
            ..DEFAULT
        },
    ] {
        check(&code, &source, false);
    }
    for message in [
        "%d", "%%s", "%1$s", "%ls", "%s %", "%s %q", "%*s", "%s %s", "%s %n", "%s %ls",
    ] {
        check(&code, &Plt { message, ..DEFAULT }, false);
    }
    check(&caller(&[0x48, 0x89, 0xf7], SHOW), &DEFAULT, false); // dynamic
    check(
        &caller(GET, &[0x48, 0x89, 0xc7, 0x89, 0xde]),
        &DEFAULT,
        false,
    ); // narrow
    let share = [&[0x48, 0x89, 0xc2][..], SHOW].concat(); // pass translation again in rdx
    check(&caller(GET, &share), &DEFAULT, false);
    let escape = [&[0x48, 0x89, 0x1e][..], GET].concat(); // mov [rsi], rbx
    check(&caller(&escape, SHOW), &DEFAULT, false);
}
