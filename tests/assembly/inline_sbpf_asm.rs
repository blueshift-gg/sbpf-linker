// assembly-output: ptx-linker
// compile-flags: --crate-type bin -C opt-level=3 -C panic=abort

// sBPF inline assembly is translated to LLVM BPF syntax before linking.

#![feature(asm_experimental_arch)]
#![no_std]
#![no_main]

// aux-build: loop-panic-handler.rs
extern crate loop_panic_handler;

// aux-build: inline-sbpf-asm-dependency.rs
extern crate inline_sbpf_asm_dependency;

#[inline(never)]
#[unsafe(no_mangle)]
extern "C" fn helper_fn() {}

#[unsafe(no_mangle)]
#[allow(named_asm_labels)]
pub fn entrypoint(x: *mut u8, len: u64, code: u64) -> u64 {
    let mut result = 0u64;
    #[cfg(any(target_arch = "bpf", target_os = "solana"))]
    unsafe {
        // Directive + LLVM-dialect syntax passes through unchanged.
        core::arch::asm!(".text", "r2 = 0");

        // Multi-line template with multiple positional `{}` operands.
        core::arch::asm!(
            "
            mov64 r1, {}
            mov64 r2, {}
            call sol_log_
            mov64 r0, {}
            exit
            ",
            in(reg) x,
            in(reg) len,
            in(reg) code,
        );

        // sBPF ALU, memory, endian, callx, and labels.
        core::arch::asm!(
            "lddw r1, 0x1_0 + (2 * 4)",
            "lddw r2, {helper}",
            "call sol_log_64_",
            ".equ INLINE_ASM_BASE, 40",
            "mov64 r0, (INLINE_ASM_BASE + 0x2)",
            "call {helper}; r0 = 7",
            "be16 r1",
            "neg64 r1",
            "add32 r1, 1 + 2",
            "and64 r1, {mask}",
            "stb [{ptr} - 8], 7",
            "ldxdw r1, [{ptr} + -12 + 4]",
            "ja +0",
            ".Lend_{helper}: mov64 r0, r1",
            "callx r4",
            ptr = in(reg) x,
            mask = const 0xFFFF_FFFF_FFFF_FFF8u64,
            helper = sym helper_fn,
        );

        let _ = inline_sbpf_asm_dependency::inline_asm_dependency();

        core::arch::asm!(
            "mov64 {0}, {0}",
            inout(reg) code => _,
        );

        #[cfg(target_feature = "alu32")]
        core::arch::asm!(
            "ldxw {0}, [{1} + 0]",
            "add32 {0}, 1",
            out(wreg) _,
            in(reg) x,
        );

        // Inline assembly with `label` target.
        core::arch::asm!(
            "ldxb r3, [{ptr} + 0]",
            "stxb [{ptr}+1], r3",
            "mov64 r2, {ptr}",
            "2:",
            "add64 r2, 1",
            "jne r2, 3, 2b",
            "call sol_log_",
            "call {helper}",
            "ja {done}",
            ptr = in(reg) x,
            helper = sym helper_fn,
            done = label {
                result = 5;
            },
        );
    }
    result
}

// CHECK: label entrypoint
// CHECK: mov64 r2, 0x0
// CHECK: mov64 r1, {{r[0-9]+}}
// CHECK: mov64 r2, {{r[0-9]+}}
// CHECK: call {{-0x1|0x[0-9a-f]+}}
// CHECK: mov64 r0, {{r[0-9]+}}
// CHECK: exit
// CHECK: lddw r1, 0x18
// CHECK: lddw r2, 0x{{[0-9a-f]+}}
// CHECK: call {{-0x1|0x5c2a3178}}
// CHECK: mov64 r0, 0x2a
// CHECK: call helper_fn
// CHECK-NEXT: mov64 r0, 0x7
// CHECK: be16 r1
// CHECK: neg64 r1
// CHECK: add32 r1, 0x3
// CHECK: and64 r1, -0x8
// CHECK: stb [r{{[0-9]+}}-0x8], 0x7
// CHECK: ldxdw r1, [r{{[0-9]+}}-0x8]
// CHECK: ja +0x0
// CHECK: mov64 r0, r1
// CHECK: callx r4
// CHECK: mov64 r{{[0-9]+}}, r{{[0-9]+}}
// CHECK: ldxb r3, [r{{[0-9]+}}+0x0]
// CHECK: stxb [r{{[0-9]+}}+0x1], r3
// CHECK: mov64 r2, {{r[0-9]+}}
// CHECK: add64 r2, 0x1
// CHECK: jne r2, 0x3, -0x2
// CHECK: call {{-0x1|0x[0-9a-f]+}}
// CHECK: call helper_fn
// CHECK: ja +0x{{[0-9a-f]+}}
// CHECK: mov64 r0, 0x5
// CHECK: label inline_asm_dependency
// CHECK: mov64 r0, 0x1234
