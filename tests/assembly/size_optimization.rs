// assembly-output: ptx-linker
// revisions: size minsize
// compile-flags: --crate-type bin -C panic=abort
//[size] compile-flags: -C opt-level=s
//[minsize] compile-flags: -C opt-level=z
// aux-build: loop-panic-handler.rs

#![no_std]
#![no_main]

extern crate loop_panic_handler;

#[unsafe(no_mangle)]
pub extern "C" fn entrypoint(_input: *mut u8) -> u64 {
    7
}

// CHECK: label entrypoint
// CHECK: mov64 r0, 0x7
// CHECK-NEXT: exit
