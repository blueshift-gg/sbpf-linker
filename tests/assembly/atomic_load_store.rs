// assembly-output: ptx-linker
// ignore-sbpf-arch: v0
// compile-flags: --crate-type bin -C opt-level=3 -C panic=abort

// LLVM lowers atomic load-acquire and store-release operations to the following
// opcodes: 0xdb (64-bit), 0xc3 (32-bit), 0xcb (16-bit), and 0xd3 (8-bit),
// with imm values 0x100/0x110. sbpf remaps these to plain ldx*/stx* instructions
// of the matching width, preserving registers and offsets. Without the remap,
// linking fails with "invalid opcode: <opcode>".

#![no_std]
#![no_main]
#![allow(internal_features)]
#![feature(core_intrinsics)]

// aux-build: loop-panic-handler.rs
extern crate loop_panic_handler;

use core::intrinsics::{AtomicOrdering, atomic_load, atomic_store};


#[unsafe(no_mangle)]
#[inline(never)]
fn load_store_u8(input: *mut u8) -> u64 {
    let received =
        unsafe { atomic_load::<_, { AtomicOrdering::Acquire }, false>(input.cast::<u8>()) };
    unsafe {
        atomic_store::<_, { AtomicOrdering::Release }, false>(
            input.add(1).cast::<u8>(),
            received.wrapping_add(1),
        );
    }
    received as u64
}

#[unsafe(no_mangle)]
#[inline(never)]
fn load_store_u16(input: *mut u8) -> u64 {
    let received =
        unsafe { atomic_load::<_, { AtomicOrdering::Acquire }, false>(input.cast::<u16>()) };
    unsafe {
        atomic_store::<_, { AtomicOrdering::Release }, false>(
            input.add(2).cast::<u16>(),
            received.wrapping_add(1),
        );
    }
    received as u64
}

#[unsafe(no_mangle)]
#[inline(never)]
fn load_store_u32(input: *mut u8) -> u64 {
    let received =
        unsafe { atomic_load::<_, { AtomicOrdering::Acquire }, false>(input.cast::<u32>()) };
    unsafe {
        atomic_store::<_, { AtomicOrdering::Release }, false>(
            input.add(4).cast::<u32>(),
            received.wrapping_add(1),
        );
    }
    received as u64
}

#[unsafe(no_mangle)]
#[inline(never)]
fn load_store_u64(input: *mut u8) -> u64 {
    let received =
        unsafe { atomic_load::<_, { AtomicOrdering::Acquire }, false>(input.cast::<u64>()) };
    unsafe {
        atomic_store::<_, { AtomicOrdering::Release }, false>(
            input.add(8).cast::<u64>(),
            received.wrapping_add(1),
        );
    }
    received
}

#[unsafe(no_mangle)]
pub fn entrypoint(input: *mut u8) -> u64 {
    let a = load_store_u8(input);
    let b = load_store_u16(unsafe { input.add(4) });
    let c = load_store_u32(unsafe { input.add(8) });
    let d = load_store_u64(unsafe { input.add(16) });
    a.wrapping_add(b).wrapping_add(c).wrapping_add(d)
}

// CHECK: rodata-count: 0
// CHECK: label entrypoint
// CHECK: call load_store_u8
// CHECK: call load_store_u16
// CHECK: call load_store_u32
// CHECK: call load_store_u64
// CHECK: exit

// CHECK: label load_store_u8
// CHECK: ldxb r{{[0-9]+}}, [r1+0x0]
// CHECK: stxb [r1+0x1], r{{[0-9]+}}

// CHECK: label load_store_u16
// CHECK: ldxh r{{[0-9]+}}, [r1+0x0]
// CHECK: stxh [r1+0x2], r{{[0-9]+}}

// CHECK: label load_store_u32
// CHECK: ldxw r{{[0-9]+}}, [r1+0x0]
// CHECK: stxw [r1+0x4], r{{[0-9]+}}

// CHECK: label load_store_u64
// CHECK: ldxdw r{{[0-9]+}}, [r1+0x0]
// CHECK: stxdw [r1+0x8], r{{[0-9]+}}
