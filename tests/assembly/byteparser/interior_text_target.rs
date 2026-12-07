// assembly-output: ptx-linker
// compile-flags: --crate-type=bin -C opt-level=3 -C panic=abort -C relocation-model=static -C link-arg=--export=TABLE

#![no_std]
#![no_main]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(no_mangle)]
pub extern "C" fn entrypoint() -> u64 {
    7
}

#[repr(transparent)]
pub struct Pointer(*const u8);

// The pointer is stored as data and never dereferenced.
unsafe impl Sync for Pointer {}

#[unsafe(no_mangle)]
pub static TABLE: Pointer = Pointer((entrypoint as *const u8).wrapping_add(8));

// CHECK: rodata-relocation[0] -> text[8] (.text.__at__0x8)
// CHECK: 0008: label .text.__at__0x8
