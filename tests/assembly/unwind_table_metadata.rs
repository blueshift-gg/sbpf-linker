// assembly-output: ptx-linker
// compile-flags: --crate-type=bin -C opt-level=3 -C panic=abort -C force-unwind-tables=yes

#![no_std]
#![no_main]

// aux-build: loop-panic-handler.rs
extern crate loop_panic_handler;

#[unsafe(no_mangle)]
pub extern "C" fn entrypoint() -> u64 {
    42
}

// CHECK: rodata-count: 0
// CHECK: label entrypoint
