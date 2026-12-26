// assembly-output: ptx-linker
// compile-flags: --crate-type=bin -C opt-level=3 -C panic=abort -C relocation-model=static

// END points just after BYTES' last byte. The linker should resolve this pointer.

#![no_std]
#![no_main]

// aux-build: loop-panic-handler.rs
extern crate loop_panic_handler;

#[used]
static BYTES: [u8; 8] = [7; 8];

static END: &[u8] = BYTES.split_at(8).1;

#[unsafe(no_mangle)]
pub extern "C" fn entrypoint() -> u64 {
    core::hint::black_box(&END).as_ptr() as u64
}

// CHECK: rodata-count: 4
// CHECK-DAG: rodata[[[#%u,BYTES:]]]: byte 7, 7, 7, 7, 7, 7, 7, 7{{ *$}}
// CHECK-DAG: rodata[[[#BYTES+8]]]: byte{{ *$}}
// CHECK-DAG: rodata[[[#%u,END:]]]: byte {{([0-9]+, ){8}(0, ){7}0 *$}}
// CHECK: rodata-relocation[[[#END]]] -> rodata[[[#BYTES+8]]] (.rodata.__at__0x[[#%x,BYTES+8]])
// CHECK: label entrypoint
