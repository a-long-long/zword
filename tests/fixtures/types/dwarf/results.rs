// Rust's own convention: results in memory or in registers, a slice in two.
#![no_std]
#![crate_type = "cdylib"]
#[panic_handler]
fn stop(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
pub struct Vec3 {
    pub x: i64,
    pub y: i64,
    pub z: i64,
}
impl Vec3 {
    #[inline(never)]
    pub fn scaled(&self, factor: i64) -> Vec3 {
        Vec3 { x: self.x.wrapping_mul(factor), y: self.y, z: self.z }
    }
    #[inline(never)]
    pub fn both(&self, factor: i64) -> (i64, i64) {
        (self.x, self.y.wrapping_mul(factor))
    }
    #[inline(never)]
    pub fn area(&self, factor: i64) -> i64 {
        self.x.wrapping_mul(factor)
    }
}
#[inline(never)]
pub fn sum(values: &[i64], bonus: i64) -> i64 {
    values.iter().fold(bonus, |sum, value| sum.wrapping_add(*value))
}
#[no_mangle]
pub extern "C" fn total(input: &Vec3, values: *const i64, count: usize) -> i64 {
    let values = unsafe { core::slice::from_raw_parts(values, count) };
    let both = input.both(3);
    input.scaled(2).area(5).wrapping_add(both.0).wrapping_add(both.1).wrapping_add(sum(values, 7))
}
