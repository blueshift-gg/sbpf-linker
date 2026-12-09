// assembly-output: ptx-linker
// compile-flags: --crate-type=bin -C opt-level=3 -C panic=abort

// Taking a slice of EMPTY emits a relocation to a zero-sized static.

#![no_std]
#![no_main]

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}

static EMPTY: [u64; 0] = [];

#[unsafe(no_mangle)]
pub extern "C" fn entrypoint(input: *const u8) -> u64 {
    let k = unsafe { input.read_volatile() } as usize;
    let s: &[u64] = core::hint::black_box(&EMPTY[..]);
    (s.len() + k) as u64
}

// CHECK: rodata-count: 2
// CHECK: rodata[8]: byte{{ *$}}
// CHECK: label entrypoint
// CHECK: lddw
