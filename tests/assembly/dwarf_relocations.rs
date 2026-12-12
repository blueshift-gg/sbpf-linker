// assembly-output: ptx-linker
// revisions: unoptimized optimized4 optimized5
// compile-flags: --crate-type bin -C opt-level=3 -C panic=abort -C debuginfo=2 -C link-arg=--btf -C link-arg=--export=unused
//[unoptimized] compile-flags: -C dwarf-version=4 -C link-arg=--sbpf-optimize=false
//[optimized4] compile-flags: -C dwarf-version=4 -C link-arg=--sbpf-optimize=true
//[optimized5] compile-flags: -C dwarf-version=5 -C link-arg=--sbpf-optimize=true

// Export `unused` to retain it through LLVM's linking step. The sBPF optimizer
// can remove it and shrink .text, which moves .rodata in v0.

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
#[unsafe(link_section = ".text.unused")]
pub extern "C" fn unused(x: u64) -> u64 {
    x.wrapping_mul(3)
}

#[unsafe(no_mangle)]
pub fn entrypoint(input: *const u8) -> u64 {
    let val = unsafe { core::ptr::read_volatile(input) as u64 };
    let a = unsafe { core::ptr::read_volatile(STATIC_A.as_ptr()) as u64 };
    let b = unsafe { core::ptr::read_volatile(STATIC_B.as_ptr()) as u64 };
    helper(val + a + b)
}

// CHECK-DAG: rodata[[[#%u,A:]]]: byte 1, 1, 1, 1, 1, 1, 1, 1
// CHECK-DAG: rodata[[[#%u,B:]]]: byte 2, 2, 2, 2, 2, 2, 2, 2
// CHECK: .rodata address (0x[[#%x,RODATA:]])
// CHECK-DAG: function symbol entrypoint (0x[[#%x,ENTRY:]]..0x[[#%x,ENTRY_END:]])
// CHECK-DAG: function symbol helper (0x[[#%x,HELPER:]]..0x[[#%x,HELPER_END:]])
// CHECK,unoptimized-DAG: function symbol unused (0x[[#%x,UNUSED:]]..0x[[#%x,UNUSED_END:]])
// CHECK,optimized4-NOT: function symbol unused
// CHECK,optimized5-NOT: function symbol unused
// CHECK: DW_TAG_subprogram
// CHECK-NEXT: DW_AT_low_pc (0x[[#ENTRY]])
// CHECK-NEXT: DW_AT_name ("entrypoint")
// CHECK-NEXT: DW_AT_high_pc (0x[[#ENTRY_END]])
// CHECK: DW_TAG_subprogram
// CHECK-NEXT: DW_AT_low_pc (0x[[#HELPER]])
// CHECK-NEXT: DW_AT_name ("helper")
// CHECK-NEXT: DW_AT_high_pc (0x[[#HELPER_END]])
// CHECK,unoptimized: DW_TAG_subprogram
// CHECK,unoptimized-NEXT: DW_AT_low_pc (0x[[#UNUSED]])
// CHECK,unoptimized-NEXT: DW_AT_name ("unused")
// CHECK,unoptimized-NEXT: DW_AT_high_pc (0x[[#UNUSED_END]])
// CHECK,optimized4-NOT: DW_AT_name ("unused")
// CHECK,optimized5-NOT: DW_AT_name ("unused")
// CHECK: DW_TAG_variable
// CHECK-NEXT: DW_AT_name ("STATIC_A")
// CHECK-NEXT: DW_AT_location (DW_OP_addr 0x[[#%x,RODATA+A]])
// CHECK: DW_TAG_variable
// CHECK-NEXT: DW_AT_name ("STATIC_B")
// CHECK-NEXT: DW_AT_location (DW_OP_addr 0x[[#%x,RODATA+B]])
