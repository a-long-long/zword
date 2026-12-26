//! Lets rustc assemble the file that `ASM_SOURCE` names; see build.sh.
#![feature(asm_experimental_arch, no_core, lang_items, rustc_attrs)]
#![allow(internal_features)]
#![no_core]

#[lang = "pointee_sized"]
pub trait PointeeSized {}
#[lang = "meta_sized"]
pub trait MetaSized: PointeeSized {}
#[lang = "sized"]
pub trait Sized: MetaSized {}

#[rustc_builtin_macro]
macro_rules! global_asm {
    ($($t:tt)*) => {};
}
#[rustc_builtin_macro]
macro_rules! include_str {
    ($($t:tt)*) => {};
}
#[rustc_builtin_macro]
macro_rules! env {
    ($($t:tt)*) => {};
}

global_asm!(include_str!(env!("ASM_SOURCE")), options(raw));
