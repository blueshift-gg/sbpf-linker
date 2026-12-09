// assembly-output: ptx-linker
// compile-flags: --crate-type=bin -C opt-level=3 -C panic=abort

// SBPF v3 maps rodata at address 0. The first 8 bytes stay empty so X does
// not get address 0, where `Some(&X)` would read back as `None`.

#![no_std]
#![no_main]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

static X: u64 = 5;

#[unsafe(no_mangle)]
pub extern "C" fn entrypoint() -> u64 {
    core::hint::black_box(Some(&X)).is_none() as u64
}

// CHECK: rodata-count: 2
// CHECK: rodata[0]: byte 0, 0, 0, 0, 0, 0, 0, 0
// CHECK: rodata[8]: byte 5, 0, 0, 0, 0, 0, 0, 0
// CHECK: lddw r{{[0-9]+}}, rodata[8]
