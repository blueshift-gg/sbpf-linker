// assembly-output: ptx-linker
// compile-flags: --crate-type=bin -C opt-level=3 -C panic=abort -C link-arg=--export=CALLBACK

#![no_std]
#![no_main]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(export_name = ".rodata.__reserved")]
extern "C" fn callback() -> u64 {
    7
}

#[unsafe(no_mangle)]
pub static CALLBACK: extern "C" fn() -> u64 = callback;

#[unsafe(no_mangle)]
pub extern "C" fn entrypoint() -> u64 {
    0
}

// CHECK: rodata-relocation[8] -> text[{{[0-9]+}}] (.rodata.__reserved)
