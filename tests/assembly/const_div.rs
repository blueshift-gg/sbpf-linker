// assembly-output: ptx-linker
// revisions: kept expanded
// compile-flags: --crate-type bin -C opt-level=3 -C panic=abort
//[expanded] compile-flags: -C link-arg=--sbpf-const-div=false

// Unsigned division and remainder by a constant must stay a single sBPF
// `div`/`mod` instruction (1 CU) rather than LLVM's magic-number expansion.
//
// Upstream LLVM's BPF backend reports division as expensive, so when a value
// provably fits in 32 bits (here: a u32 load) SelectionDAG narrows
// `urem i64 x, 12289` to i32 and rewrites it as multiply, shift and
// multiply-subtract. The linker's `--sbpf-const-div` pass (on by default)
// prevents that; the `expanded` revision pins down the upstream behaviour.

#![no_std]
#![no_main]

// aux-build: loop-panic-handler.rs
extern crate loop_panic_handler;

#[unsafe(no_mangle)]
pub unsafe fn entrypoint(input: *const u8) -> u64 {
    let a = unsafe { core::ptr::read_volatile(input.cast::<u32>()) } as u64;
    let b = unsafe { core::ptr::read_volatile(input.add(8).cast::<u64>()) };
    (a % 12289) + (b / 10)
}

// CHECK-LABEL: label entrypoint
// kept-NOT:    mul
// kept-DAG:    mod{{32|64}} {{[rw]}}{{[0-9]}}, 0x3001
// kept-DAG:    div64 r{{[0-9]}}, 0xa
// expanded:    mul
// CHECK:       exit
