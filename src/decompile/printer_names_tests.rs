use super::*;
use crate::decompile::abi::AbiId;
use crate::decompile::literals::generated_name;

/// Every text a `format!`, `format_args!` or `write!` of `source` starts
/// with a word and a value: the word, the number `12` for each value (a
/// decimal and a hexadecimal number both), and what follows up to the
/// first byte that is no part of a name.
fn generated_samples(source: &str) -> Vec<String> {
    let mut samples = Vec::new();
    for (macro_name, skips_target) in [
        ("format!(", false),
        ("format_args!(", false),
        ("write!(", true),
        ("writeln!(", true),
    ] {
        for (at, _) in source.match_indices(macro_name) {
            let mut rest = &source[at + macro_name.len()..];
            if skips_target {
                let Some(comma) = rest.find(',') else {
                    continue;
                };
                rest = &rest[comma + 1..];
            }
            let Some(text) = rest.trim_start().strip_prefix('"') else {
                continue;
            };
            let Some(end) = text.find('"') else { continue };
            let text = &text[..end];
            let word = text
                .bytes()
                .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
                .count();
            if word == 0
                || text.as_bytes()[0].is_ascii_digit()
                || !text[word..].starts_with('{')
                || text[word..].starts_with("{{")
            {
                continue;
            }
            let mut sample = String::new();
            let mut bytes = text.bytes();
            while let Some(byte) = bytes.next() {
                match byte {
                    b'{' => {
                        bytes.by_ref().find(|byte| *byte == b'}');
                        sample.push_str("12");
                    }
                    byte if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b':') => {
                        sample.push(char::from(byte));
                    }
                    _ => break,
                }
            }
            samples.push(sample.trim_end_matches(':').to_owned());
        }
    }
    samples
}

/// The decompiler's sources that print: every file of `src/decompile` but
/// the tests and the prototype tables.
fn printing_sources() -> Vec<(String, String)> {
    fn read(directory: &std::path::Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_str().unwrap().to_owned();
            if path.is_dir() {
                if name != "tests" && name != "protos" {
                    read(&path, out);
                }
            } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
                out.push((name, std::fs::read_to_string(&path).unwrap()));
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut sources = vec![(
        "decompile.rs".to_owned(),
        std::fs::read_to_string(root.join("decompile.rs")).unwrap(),
    )];
    read(&root.join("decompile"), &mut sources);
    sources
}

/// Each name a generator of the decompiler writes is one the predicate
/// knows: a new generator has to be given its shape here.
#[test]
fn every_generated_name_of_the_sources_is_a_printer_name() {
    // A text that starts like a name and is none: a mangled name put
    // together again. A `_` and a number is the end of a name, whose
    // start is another text's.
    const NOT_NAMES: &[&str] = &["_Z12"];
    let suffix = |sample: &str| {
        sample
            .strip_prefix('_')
            .is_some_and(|rest| rest.starts_with(|first: char| first.is_ascii_digit()))
    };
    let sources = printing_sources();
    assert!(sources.len() > 100, "{}", sources.len());
    let mut seen = std::collections::BTreeSet::new();
    let mut missed = Vec::new();
    for (file, source) in &sources {
        // The tests a file keeps inline are not generators.
        let source = source.split("#[cfg(test)]\nmod ").next().unwrap();
        let source = source.split("#[cfg(test)]\r\nmod ").next().unwrap();
        for sample in generated_samples(source) {
            if NOT_NAMES.contains(&sample.as_str()) || suffix(&sample) {
                continue;
            }
            if !printer_name(&sample) {
                missed.push(format!("{file}: {sample}"));
            }
            seen.insert(sample);
        }
    }
    assert!(missed.is_empty(), "{missed:#?}");
    // The scan reads the generators: the names of the review are there.
    for sample in [
        "sub_12",
        "g_12",
        "import_12",
        "local_12",
        "local_res12",
        "var_12",
        "buf_12",
        "field_12",
        "landing_pad_12",
        "stack_12",
        "L_12",
        "v12",
        "x12",
        "xmm12",
        "uint12_t",
        "s_12_12",
        "vtable_12::vfunc_12",
        "unknown_12_12",
    ] {
        assert!(seen.contains(sample), "{sample} of {seen:?}");
    }
}

#[test]
fn registers_words_and_types_are_printer_names() {
    // Every register an ABI model names.
    for abi in AbiId::ALL {
        let model = abi.model();
        let registers = [
            model.int_args,
            model.fp_args,
            model.int_ret,
            model.fp_ret,
            model.preserved,
            model.extra_inputs,
        ];
        for register in registers
            .iter()
            .flat_map(|registers| registers.iter().copied())
            .chain([model.stack_pointer])
            .chain(model.indirect_result)
            .chain(model.partially_preserved.iter().map(|(name, _)| *name))
        {
            assert!(printer_name(register), "{}: {register}", model.name);
        }
    }
    // The registers the lifters name by number, and the parts of x86's.
    for number in 0..32 {
        for name in [
            crate::ir::aarch64_x(number).to_string(),
            crate::ir::aarch64_v(number).to_string(),
            format!("arm_r{number}"),
            format!("mips_r{number}"),
            format!("ppc32_r{number}"),
            format!("xmm{number}"),
            format!("r{number}d"),
        ] {
            assert!(printer_name(&name), "{name}");
        }
    }
    for name in [
        "rax", "eax", "al", "rsp", "sp", "flags", "arm_ge", "r5900_f3",
    ] {
        assert!(printer_name(name), "{name}");
    }
    // The C words and type names the text gives a meaning, and the names
    // of loop counters.
    for word in [
        "int",
        "return",
        "uint32_t",
        "int64_t",
        "uint128_t",
        "uint80_t",
        "bool",
        "NULL",
        "memory",
        "INT32_MIN",
        "UINT64_MAX",
        "flags_t",
        "size_t",
        "while",
        "sizeof",
    ] {
        assert!(printer_name(word), "{word}");
    }
    for counter in crate::decompile::emit_text::LOOP_COUNTER_NAMES {
        assert!(printer_name(counter), "{counter}");
    }
}

#[test]
fn the_shapes_of_generated_names_and_no_more() {
    for name in [
        // What the released rule knows.
        "v12",
        "sub_401000",
        "stack_28",
        "L_401000",
        "unknown_rax_401000",
        "undefined_cf_bit_401000_3",
        // What it does not.
        "g_401000",
        "g_1",
        "import_601018",
        "local_28",
        "local_28_4",
        "local_res8",
        "var_10",
        "buf_40",
        "field_8",
        "landing_pad_401000",
        "exception_continuation_401000",
        "s_401000_2",
        "vtable_4a0::vfunc_2",
        "L_entry",
        "L_leave_3_401000",
        "__load32",
        "__flag_zf",
        "zw_arm_udiv32",
        "arm_r0",
        "x0",
        "var3",
        "load64",
    ] {
        assert!(printer_name(name), "{name}");
    }
    // Everything the released rule calls generated is a printer's name.
    for name in [
        "unknown_",
        "undefined_x::y",
        "v0",
        "sub_a",
        "stack_0",
        "L_f",
    ] {
        assert!(generated_name(name) && printer_name(name), "{name}");
    }
    // Decoded spellings of real names stay names.
    for name in [
        "foo_int::bar",
        "f_int",
        "f_int_ptr",
        "g_neg_1",
        "g_buffer_int",
        "vtable_for_Foo",
        "typeinfo_for_Foo",
        "operator_new",
        "std::vector_int_std::allocator_int::push_back",
        "__gnu_cxx::__normal_iterator_char_ptr::operator_inc",
        "std::__cxx11::basic_string_char::_M_create",
        "local_static::get",
        "copy_to_user",
        "A::~A",
        "subtotal",
        "vtable",
        "import_module_int",
        "g",
        "sub",
    ] {
        assert!(!printer_name(name), "{name}");
    }
}
