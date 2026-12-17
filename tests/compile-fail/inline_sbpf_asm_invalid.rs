// compile-flags: --crate-type bin -C opt-level=3 -C panic=abort

// Invalid sBPF inline assembly passes through untouched so LLVM rejects them cleanly.

#![feature(asm_experimental_arch)]
#![no_std]
#![no_main]

// aux-build: loop-panic-handler.rs
extern crate loop_panic_handler;

#[unsafe(no_mangle)]
#[allow(named_asm_labels)]
pub fn entrypoint() -> u64 {
    #[cfg(any(target_arch = "bpf", target_os = "solana"))]
    unsafe {
        core::arch::asm!("$$: mov64 r1, 1");
        core::arch::asm!("r11: mov64 r1, 1");
        core::arch::asm!("MOV64 r1, 1");
        core::arch::asm!("mov64r1, 1");
        core::arch::asm!("be r1");
        core::arch::asm!("ldxdw r1, [r2]");
        core::arch::asm!("ldxdw r1, [r2 +]");
        core::arch::asm!("ldxdw r1, [r2 8]");
        core::arch::asm!("ldxdw r1, [r2 + OFFSET]");
        core::arch::asm!("mov64 r1, @bad");
        core::arch::asm!("mov64 r1, 1 2");
        core::arch::asm!("mov64 r1, 1 + 2)");
        core::arch::asm!("mov643 r2, 2");
        core::arch::asm!("add32 {0}, 1", in(reg) 0u64);
        #[cfg(target_feature = "alu32")]
        core::arch::asm!("mov64 {0}, 1", in(wreg) 0u32);
    }
    0
}

// error-pattern: unexpected token at start of statement
// error-pattern: $$: mov64 r1, 1
// error-pattern: invalid register/token name
// error-pattern: r11: mov64 r1, 1
// error-pattern: invalid register/token name
// error-pattern: MOV64 r1, 1
// error-pattern: invalid register/token name
// error-pattern: mov64r1, 1
// error-pattern: invalid register/token name
// error-pattern: be r1
// error-pattern: invalid register/token name
// error-pattern: ldxdw r1, [r2]
// error-pattern: invalid register/token name
// error-pattern: ldxdw r1, [r2 +]
// error-pattern: invalid register/token name
// error-pattern: ldxdw r1, [r2 8]
// error-pattern: operand is not a 16-bit signed integer
// error-pattern: r1 = *(u64 *)(r2 + OFFSET)
// error-pattern: invalid register/token name
// error-pattern: mov64 r1, @bad
// error-pattern: invalid register/token name
// error-pattern: mov64 r1, 1 2
// error-pattern: invalid register/token name
// error-pattern: mov64 r1, 1 + 2)
// error-pattern: invalid register/token name
// error-pattern: mov643 r2, 2
// error-pattern: Error: LLVM issued diagnostic with error severity
