// assembly-output: ptx-linker
// compile-flags: --crate-type bin -C opt-level=3 -C panic=abort -C debuginfo=2 -C link-arg=--btf -C link-arg=--sbpf-optimize=false

// Functions in separate `.text.*` sections and statics in `.rodata.*` must get
// distinct, non-zero relocated addresses in `.debug_info`.

#![no_std]
#![no_main]

// aux-build: loop-panic-handler.rs
extern crate loop_panic_handler;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".rodata.a")]
pub static STATIC_A: [u8; 8] = [1; 8];

#[unsafe(no_mangle)]
#[unsafe(link_section = ".rodata.b")]
pub static STATIC_B: [u8; 8] = [2; 8];

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text.helper")]
#[inline(never)]
pub extern "C" fn helper(x: u64) -> u64 {
    x.wrapping_add(1)
}

#[unsafe(no_mangle)]
pub fn entrypoint(input: *const u8) -> u64 {
    let val = unsafe { core::ptr::read_volatile(input) as u64 };
    let a = unsafe { core::ptr::read_volatile(STATIC_A.as_ptr()) as u64 };
    let b = unsafe { core::ptr::read_volatile(STATIC_B.as_ptr()) as u64 };
    helper(val + a + b)
}

// CHECK: DW_TAG_subprogram
// CHECK-NEXT: DW_AT_low_pc (0x{{[1-9a-f][0-9a-f]*}})
// CHECK-NEXT: DW_AT_name ("entrypoint")
// CHECK: DW_TAG_subprogram
// CHECK-NEXT: DW_AT_low_pc (0x{{[1-9a-f][0-9a-f]*}})
// CHECK-NEXT: DW_AT_name ("helper")
// CHECK: DW_TAG_variable
// CHECK-NEXT: DW_AT_name ("STATIC_A")
// CHECK-NEXT: DW_AT_location (DW_OP_addr 0x{{[0-9a-f]+}})
// CHECK: DW_TAG_variable
// CHECK-NEXT: DW_AT_name ("STATIC_B")
// CHECK-NEXT: DW_AT_location (DW_OP_addr 0x{{[1-9a-f][0-9a-f]*}})
