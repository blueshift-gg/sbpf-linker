// assembly-output: ptx-linker
// compile-flags: --crate-type=bin -C opt-level=3 -C panic=abort -C relocation-model=static

// Custom-named sections merge into the output text and rodata.

#![no_std]
#![no_main]

// aux-build: loop-panic-handler.rs
extern crate loop_panic_handler;

// Data in a custom section.
#[link_section = ".custom.data"]
#[unsafe(no_mangle)]
pub static CUSTOM_DATA: [u64; 2] = [0x1234, 0x2345];

// Read-only data pointer into the custom data section.
#[unsafe(no_mangle)]
pub static DATA_1: [&'static u64; 1] = [&CUSTOM_DATA[1]];

// Unreferenced data in a custom section with #[used] must survive the link.
#[link_section = ".custom.marker"]
#[used]
pub static MARKER: [u64; 2] = [0x2345, 0x3456];

// Function in a custom section referencing the custom data section.
#[link_section = ".custom.function"]
#[unsafe(no_mangle)]
#[inline(never)]
pub extern "C" fn custom_function() -> u64 {
    unsafe { core::ptr::read_volatile(&CUSTOM_DATA[0]) }
}

// Read-only function pointer into the custom text section.
#[unsafe(no_mangle)]
pub static CUSTOM_FUNCTION: extern "C" fn() -> u64 = custom_function;

#[unsafe(no_mangle)]
pub extern "C" fn entrypoint() -> u64 {
    custom_function()
}

// CHECK: rodata-count: 6
// CHECK: rodata[16]: byte{{ *$}}
// CHECK: rodata[8]: byte 52, 18, 0, 0, 0, 0, 0, 0, 69, 35, 0, 0, 0, 0, 0, 0{{ *$}}
// CHECK: rodata[24]: byte 69, 35, 0, 0, 0, 0, 0, 0, 86, 52, 0, 0, 0, 0, 0, 0{{ *$}}
// CHECK: rodata-relocation[40] -> text[{{[0-9]+}}] (custom_function)
// CHECK: rodata-relocation[48] -> rodata[16] (.rodata.__at__0x10)
// CHECK: label entrypoint
// CHECK: call custom_function
// CHECK: label custom_function
// CHECK: lddw r{{[0-9]+}}, rodata[8]
