// no-prefer-dynamic
// compile-flags: --crate-type rlib

#![feature(asm_experimental_arch)]
#![no_std]

#[inline(never)]
#[unsafe(no_mangle)]
pub extern "C" fn inline_asm_dependency() -> u64 {
    let value;
    unsafe {
        core::arch::asm!("mov64 {}, 0x1234", lateout(reg) value);
    }
    value
}
