// compile-flags: --crate-type=bin -C opt-level=3 -C panic=abort -C relocation-model=static -C link-arg=--export=TABLE
// error-pattern: Error handling rodata relocation in section=.rodata address=0x0: relocation target is not rodata or text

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

#[unsafe(no_mangle)]
pub static mut WRITABLE: u64 = 1;

#[repr(transparent)]
pub struct Pointer(*const u64);

// The pointer is stored as data and never dereferenced.
unsafe impl Sync for Pointer {}

#[unsafe(no_mangle)]
pub static TABLE: Pointer = Pointer(&raw const WRITABLE);
