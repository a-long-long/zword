// zword PDB fixture: how the Rust calling convention hands over parameters
// and results. No standard library.
#![no_std]
#![no_main]

use core::hint::black_box;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

pub struct Meter {
    pub side: u64,
    pub depth: u64,
}
pub struct Span {
    pub start: u64,
    pub len: u64,
}
pub struct Odd {
    pub start: u32,
    pub mid: u32,
    pub len: u32,
}
pub struct Triple {
    pub x: u64,
    pub y: u64,
    pub z: u64,
}
#[repr(C)]
pub struct Pair {
    pub start: u64,
    pub len: u64,
}

impl Meter {
    #[inline(never)]
    pub fn area(&self, factor: u64) -> u64 {
        self.side.wrapping_mul(factor)
    }
    #[inline(never)]
    pub fn split(&self, by: u64) -> (u64, u64) {
        (self.side ^ by, self.depth & by)
    }
    #[inline(never)]
    pub fn span(&self, by: u64) -> Span {
        Span { start: self.side ^ by, len: self.depth & by }
    }
    #[inline(never)]
    pub fn odd(&self, by: u32) -> Odd {
        Odd { start: self.side as u32 ^ by, mid: by, len: self.depth as u32 & by }
    }
    #[inline(never)]
    pub fn triple(&self, factor: u64) -> Triple {
        Triple { x: self.side ^ factor, y: self.side & factor, z: self.depth }
    }
    #[inline(never)]
    pub fn find(&self, wanted: u64) -> Option<u64> {
        if self.side == wanted { Some(self.depth) } else { None }
    }
    #[inline(never)]
    pub fn unused(&self, _spare: u64, factor: u64) -> u64 {
        self.depth.wrapping_mul(factor)
    }
}

#[inline(never)]
pub fn add(left: u64, right: u64) -> u64 {
    left.wrapping_add(right.wrapping_mul(2))
}
#[inline(never)]
pub fn count(values: &[u64], extra: u64) -> u64 {
    (values.len() as u64).wrapping_add(extra ^ values.as_ptr() as u64)
}
#[inline(never)]
pub fn text(extra: u64, name: &str, last: u64) -> u64 {
    (name.len() as u64 ^ extra).wrapping_add(last)
}
#[inline(never)]
pub fn by_value(meter: Meter, extra: u64) -> u64 {
    meter.side ^ meter.depth ^ extra
}
#[inline(never)]
pub fn large(triple: Triple, extra: u64) -> u64 {
    triple.x ^ triple.z ^ extra
}
#[inline(never)]
pub extern "C" fn c_pair(source: &u64, bonus: u64) -> Pair {
    Pair { start: *source ^ bonus, len: bonus }
}
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn plain_pair(source: &u64, bonus: u64) -> Pair {
    Pair { start: *source & bonus, len: bonus }
}

#[unsafe(no_mangle)]
pub extern "C" fn main() -> i32 {
    let meter = black_box(Meter { side: 3, depth: 4 });
    let n = black_box(5u64);
    black_box(meter.area(n));
    black_box(meter.split(n));
    black_box(meter.span(n));
    black_box(meter.odd(n as u32));
    black_box(meter.triple(n));
    black_box(meter.find(n));
    black_box(meter.unused(1, n));
    black_box(add(n, 7));
    black_box(count(black_box(&[1, 2, 3][..]), n));
    black_box(text(n, black_box("name"), 9));
    black_box(by_value(black_box(Meter { side: 1, depth: 2 }), n));
    black_box(large(black_box(Triple { x: 1, y: 2, z: 3 }), n));
    black_box(c_pair(&n, 7));
    black_box(plain_pair(&n, 7));
    0
}
