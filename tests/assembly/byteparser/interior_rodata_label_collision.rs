// assembly-output: ptx-linker
// compile-flags: --crate-type=bin -C opt-level=3 -C panic=abort -C relocation-model=static -C link-arg=--export=RECORD -C link-arg=--export=.rodata.__at__0x18

#![no_std]
#![no_main]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[repr(C)]
pub struct Record {
    pointer: &'static u64,
    value: u64,
}

#[unsafe(no_mangle)]
pub static RECORD: Record = Record { pointer: &RECORD.value, value: 42 };

#[unsafe(export_name = ".rodata.__at__0x18")]
#[unsafe(link_section = ".data.rel.ro.collision")]
pub static COLLISION: u64 = 7;

#[unsafe(no_mangle)]
pub extern "C" fn entrypoint() -> u64 {
    0
}

// CHECK: rodata-relocation[16] -> rodata[24] (.rodata.__at__0x18_0)
