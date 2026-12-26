// Panics in functions with destructors, and one that is caught. Nothing of the
// Rust libraries is linked in; see README.md.
#![feature(core_intrinsics, lang_items)]
#![allow(internal_features)]
#![no_std]
#![crate_type = "lib"]

extern "C-unwind" {
    fn _Unwind_RaiseException(exception: *mut u8) -> i32;
}
extern "C" {
    fn abort() -> !;
    fn puts(text: *const u8) -> i32;
}

#[lang = "eh_personality"]
extern "C" fn rust_eh_personality() {}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    unsafe { abort() }
}

struct Guard;

impl Drop for Guard {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe {
            puts(c"left".as_ptr().cast());
        }
    }
}

/// Unwinds, and ends the process where nothing catches.
#[inline(never)]
#[no_mangle]
unsafe fn raise(exception: *mut u8) -> ! {
    _Unwind_RaiseException(exception);
    abort()
}

/// The landing pad runs the destructor and unwinds on.
#[inline(never)]
#[no_mangle]
unsafe fn panics_guarded(exception: *mut u8) -> ! {
    let _guard = Guard;
    raise(exception)
}

#[inline(never)]
#[no_mangle]
unsafe fn calls_guarded(x: usize) -> usize {
    if x == 7 {
        panics_guarded(x as *mut u8);
    }
    x + 3
}

/// Runs a destructor on both paths, behind a call that panics on one.
#[inline(never)]
#[no_mangle]
unsafe fn panics_with_guard(x: usize) -> usize {
    let _guard = Guard;
    if x == 7 {
        raise(x as *mut u8);
    }
    x + 4
}

fn run(exception: *mut u8) {
    unsafe { panics_guarded(exception) }
}

fn caught(_: *mut u8, _: *mut u8) {}

/// The code before the landing pad always panics, and this returns.
#[inline(never)]
#[no_mangle]
unsafe fn catches_panic(exception: *mut u8) -> bool {
    core::intrinsics::catch_unwind(run, exception, caught)
}

#[inline(never)]
#[no_mangle]
unsafe fn calls_catcher(x: usize) -> usize {
    if x == 7 {
        catches_panic(x as *mut u8);
    }
    x + 5
}
