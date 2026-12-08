// compile-flags: --crate-type=bin -C opt-level=3 -C panic=abort -C relocation-model=static -C link-arg=--export=TABLE
// error-pattern: Error handling rodata relocation in section=.rodata address=0x0: relocation target has no section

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

unsafe extern "C" {
    static MISSING: u64;
}

#[unsafe(no_mangle)]
pub static TABLE: [&u64; 1] = [unsafe { &MISSING }];
