// assembly-output: ptx-linker
// compile-flags: --crate-type=bin -C opt-level=3 -C panic=abort -C relocation-model=static

#![no_std]
#![no_main]

// aux-build: loop-panic-handler.rs
extern crate loop_panic_handler;

#[unsafe(link_section = ".text.constant")]
#[unsafe(no_mangle)]
pub static VALUE: u64 = 0x1234;

#[unsafe(link_section = ".rodata.helper")]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn helper(value: u64) -> u64 {
    value.wrapping_add(1)
}

#[unsafe(no_mangle)]
pub extern "C" fn entrypoint() -> u64 {
    helper(unsafe { core::ptr::read_volatile(&VALUE) })
}

// CHECK: rodata-count: 2
// CHECK: rodata[8]: byte 52, 18, 0, 0, 0, 0, 0, 0{{ *$}}
// CHECK: label entrypoint
// CHECK: lddw r{{[0-9]+}}, rodata[8]
// CHECK: call helper
// CHECK: label helper
