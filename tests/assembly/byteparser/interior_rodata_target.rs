// assembly-output: ptx-linker
// compile-flags: --crate-type=bin -C opt-level=3 -C panic=abort -C relocation-model=static -C link-arg=--export=RECORD

// Both pointers in RECORD target the same field at byte 16.

#![no_std]
#![no_main]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
pub extern "C" fn entrypoint() -> u64 {
    0
}

#[repr(C)]
pub struct Record {
    pointers: [&'static u64; 2],
    value: u64,
}

#[unsafe(no_mangle)]
pub static RECORD: Record = Record { pointers: [&RECORD.value; 2], value: 42 };

// CHECK: rodata-count: 3
// CHECK: rodata-relocation[8] -> rodata[24] (.rodata.__at__0x18)
// CHECK-NEXT: rodata-relocation[16] -> rodata[24] (.rodata.__at__0x18)
