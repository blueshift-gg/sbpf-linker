// ignore-sbpf-arch: v3
// assembly-output: ptx-linker
// compile-flags: --crate-type=bin -C opt-level=3 -C panic=abort

// ALIGNED needs 64-byte alignment. On v0 rodata starts after the ELF header,
// the program headers and the text: 64 + 3 * 56 + 0x70 = 344, only 8-aligned.
// 40 zero bytes move rodata to 384, and ALIGNED to 384 + 64 = 448 = 7 * 64.

#![no_std]
#![no_main]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[repr(C, align(64))]
pub struct Align64([u8; 64]);

static SMALL: u64 = 7;
static ALIGNED: Align64 = Align64([1; 64]);

#[unsafe(no_mangle)]
pub extern "C" fn entrypoint() -> u64 {
    let small = core::hint::black_box(&SMALL) as *const u64 as u64;
    let aligned = core::hint::black_box(&ALIGNED) as *const Align64 as u64;
    small + aligned
}

// CHECK: rodata-count: 4
// CHECK: rodata-label[0]: data_0000
// CHECK: rodata-label[40]: data_0028
// CHECK: rodata-label[104]: data_0068
// CHECK: lddw r1, rodata[40]
// CHECK: lddw r2, rodata[104]
// CHECK: 0068: exit
