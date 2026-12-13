// ignore-sbpf-arch: v3
// assembly-output: ptx-linker
// compile-flags: --crate-type=bin -C opt-level=3 -C panic=abort -C debuginfo=2 -C link-arg=--btf

#![no_std]
#![no_main]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[repr(C, align(64))]
pub struct Aligned([u8; 64]);

#[unsafe(no_mangle)]
pub static ALIGNED: Aligned = Aligned([91; 64]);

#[unsafe(no_mangle)]
pub extern "C" fn entrypoint() -> u64 {
    core::hint::black_box(&ALIGNED) as *const Aligned as u64
}

// CHECK: rodata[[[#%u,DATA_OFFSET:]]]: byte 91, 91, 91
// CHECK: .rodata address (0x[[#%x,RODATA:]])
// CHECK: DW_AT_name ("ALIGNED")
// CHECK-NEXT: DW_AT_location (DW_OP_addr 0x[[#%x,RODATA+DATA_OFFSET]])
