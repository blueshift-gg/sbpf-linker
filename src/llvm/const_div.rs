//! Post-optimization codegen that keeps unsigned division and remainder by a
//! constant as a single sBPF `div`/`mod` instruction.
//!
//! Upstream LLVM's BPF backend reports integer division as expensive
//! (`BPFTargetLowering::isIntDivCheap` returns `false`). SelectionDAG therefore
//! rewrites `udiv`/`urem` by a constant into a magic-number multiply, shift
//! and multiply-subtract sequence whenever the operation can be narrowed to a
//! type whose high-half multiply is available. On eBPF JITs that may pay off;
//! on sBPF every instruction costs one compute unit, so a 1-CU `mod64 r0, C`
//! becomes 5+ CU. Solana's own LLVM fork returns `true` from the same hook.
//!
//! The hook is compiled C++ and cannot be configured, so instead this pass
//! runs after the optimization pipeline, just before code generation, and
//! replaces each eligible `udiv`/`urem` with an equivalent single-instruction
//! inline asm. Earlier IR optimizations still see the plain instruction; only
//! SelectionDAG's expansion is bypassed.

use std::{
    cell::Cell,
    ffi::{CStr, CString, c_void},
    path::Path,
    ptr,
};

use bpf_linker::{
    OutputType,
    llvm_sys::{
        LLVMDiagnosticSeverity, LLVMInlineAsmDialect, LLVMOpcode,
        LLVMTypeKind,
        core::{
            LLVMBuildCall2, LLVMBuildTrunc, LLVMBuildZExt,
            LLVMConstIntGetZExtValue, LLVMContextSetDiagnosticHandler,
            LLVMCreateBuilderInContext, LLVMDisposeBuilder,
            LLVMDisposeMessage, LLVMFunctionType, LLVMGetDiagInfoDescription,
            LLVMGetDiagInfoSeverity, LLVMGetInlineAsm,
            LLVMGetInstructionOpcode, LLVMGetIntTypeWidth,
            LLVMGetModuleContext, LLVMGetOperand, LLVMGetTarget,
            LLVMGetTypeKind, LLVMInstructionEraseFromParent,
            LLVMInt64TypeInContext, LLVMIsAConstantInt, LLVMIsAInstruction,
            LLVMPositionBuilderBefore, LLVMReplaceAllUsesWith, LLVMTypeOf,
        },
        prelude::{LLVMDiagnosticInfoRef, LLVMModuleRef, LLVMValueRef},
        target_machine::{
            LLVMCodeGenFileType, LLVMCodeGenOptLevel, LLVMCodeModel,
            LLVMCreateTargetMachine, LLVMDisposeTargetMachine,
            LLVMGetTargetFromTriple, LLVMRelocMode,
            LLVMTargetMachineEmitToFile,
        },
    },
};

use super::{
    Module, ScratchContext,
    iter::{
        IterBasicBlocks as _, IterInstructions as _, IterModuleFunctions as _,
    },
};

/// Target configuration for [`codegen_with_const_div`]. Mirrors the target
/// machine `bpf-linker` would create from the same options.
pub struct ConstDivTarget<'a> {
    /// Explicit `--target` triple; defaults to the module's BPF triple.
    pub triple: Option<&'a CStr>,
    pub cpu: &'a CStr,
    pub features: &'a CStr,
    /// Whether 32-bit ALU instructions (`w` registers) are available.
    pub alu32: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ConstDivError {
    #[error("failed to parse optimized bitcode")]
    ParseBitcode,
    #[error("invalid target `{triple}`: {message}")]
    InvalidTarget { triple: String, message: String },
    #[error("failed to create target machine for `{0}`")]
    TargetMachine(String),
    #[error("failed to emit code: {0}")]
    Emit(String),
    #[error("output type {0:?} does not go through code generation")]
    UnsupportedOutput(OutputType),
}

#[derive(Debug, Clone, Copy)]
pub struct ConstDivOutcome {
    /// Number of `udiv`/`urem` instructions replaced.
    pub rewritten: usize,
    /// Whether LLVM reported an error-severity diagnostic during codegen.
    pub has_errors: bool,
}

/// Parses linked, optimized `bitcode`, rewrites eligible constant divisions
/// and emits `output_type` (object or assembly) to `output`.
pub fn codegen_with_const_div(
    bitcode: &[u8],
    output: &Path,
    output_type: OutputType,
    target: &ConstDivTarget<'_>,
) -> Result<ConstDivOutcome, ConstDivError> {
    let file_type = match output_type {
        OutputType::Object => LLVMCodeGenFileType::LLVMObjectFile,
        OutputType::Assembly => LLVMCodeGenFileType::LLVMAssemblyFile,
        other => return Err(ConstDivError::UnsupportedOutput(other)),
    };

    let ctx = ScratchContext::new();
    // Codegen diagnostics (e.g. stack limit exceeded) must still surface the
    // way bpf-linker reports them, so replace the scratch context's
    // ignore-all handler with a logging one.
    let has_errors = Box::new(Cell::new(false));
    // SAFETY: `log_diagnostic` matches LLVM's callback signature and the
    // boxed cell outlives `ctx`, which is dropped first (declared later).
    unsafe {
        LLVMContextSetDiagnosticHandler(
            ctx.0,
            Some(log_diagnostic),
            ptr::from_ref::<Cell<bool>>(&has_errors).cast_mut().cast(),
        );
    }

    let module = Module::parse_bitcode(&ctx, bitcode)
        .ok_or(ConstDivError::ParseBitcode)?;
    // SAFETY: `module.raw` is a valid module owned by `module`.
    let rewritten = unsafe { rewrite_const_div(module.raw, target.alu32) };

    let triple = match target.triple {
        Some(triple) => triple.to_owned(),
        None => {
            // SAFETY: `LLVMGetTarget` returns the module's NUL-terminated
            // triple, valid while `module` is alive.
            let triple = unsafe { CStr::from_ptr(LLVMGetTarget(module.raw)) };
            if triple.to_bytes().starts_with(b"bpf") {
                triple.to_owned()
            } else {
                c"bpf".to_owned()
            }
        }
    };

    // SAFETY: all pointers passed to LLVM are valid NUL-terminated strings or
    // out-parameters; returned messages are disposed and the target machine
    // is disposed after emission.
    unsafe {
        let mut llvm_target = ptr::null_mut();
        let mut message = ptr::null_mut();
        if LLVMGetTargetFromTriple(
            triple.as_ptr(),
            &mut llvm_target,
            &mut message,
        ) != 0
        {
            return Err(ConstDivError::InvalidTarget {
                triple: triple.to_string_lossy().into_owned(),
                message: take_message(message),
            });
        }

        // Same settings as bpf-linker's `LLVMTargetMachine::new`.
        let tm = LLVMCreateTargetMachine(
            llvm_target,
            triple.as_ptr(),
            target.cpu.as_ptr(),
            target.features.as_ptr(),
            LLVMCodeGenOptLevel::LLVMCodeGenLevelAggressive,
            LLVMRelocMode::LLVMRelocStatic,
            LLVMCodeModel::LLVMCodeModelDefault,
        );
        if tm.is_null() {
            return Err(ConstDivError::TargetMachine(
                triple.to_string_lossy().into_owned(),
            ));
        }

        let path = CString::new(output.as_os_str().as_encoded_bytes())
            .expect("output path contains NUL");
        let mut message = ptr::null_mut();
        let failed = LLVMTargetMachineEmitToFile(
            tm,
            module.raw,
            path.as_ptr(),
            file_type,
            &mut message,
        ) != 0;
        LLVMDisposeTargetMachine(tm);
        if failed {
            return Err(ConstDivError::Emit(take_message(message)));
        }
    }

    drop(module);
    drop(ctx);
    Ok(ConstDivOutcome { rewritten, has_errors: has_errors.get() })
}

/// Replaces every `udiv`/`urem` by an eligible constant with a single-
/// instruction inline asm. Returns the number of instructions replaced.
///
/// Eligible divisors are non-powers-of-two in `2..2^31`: powers of two are
/// already lowered to shifts and masks, and larger values do not fit the
/// sign-extended 32-bit immediate. 64-bit operations are only rewritten when
/// the dividend provably fits in 32 bits, the only case SelectionDAG expands.
///
/// # Safety
///
/// `module` must be a valid LLVM module.
pub(crate) unsafe fn rewrite_const_div(
    module: LLVMModuleRef,
    alu32: bool,
) -> usize {
    struct Candidate {
        inst: LLVMValueRef,
        rem: bool,
        width: u32,
        divisor: u64,
    }

    let mut candidates = Vec::new();
    // SAFETY: the caller guarantees `module` is valid; instructions are only
    // inspected here and mutated after iteration completes.
    unsafe {
        for function in module.functions_iter() {
            for basic_block in function.basic_blocks_iter() {
                for inst in basic_block.instructions_iter() {
                    let rem = match LLVMGetInstructionOpcode(inst) {
                        LLVMOpcode::LLVMURem => true,
                        LLVMOpcode::LLVMUDiv => false,
                        _ => continue,
                    };
                    let ty = LLVMTypeOf(inst);
                    if LLVMGetTypeKind(ty) != LLVMTypeKind::LLVMIntegerTypeKind
                    {
                        continue;
                    }
                    let width = LLVMGetIntTypeWidth(ty);
                    if width != 32 && width != 64 {
                        continue;
                    }
                    let divisor = LLVMGetOperand(inst, 1);
                    if LLVMIsAConstantInt(divisor).is_null() {
                        continue;
                    }
                    let divisor = LLVMConstIntGetZExtValue(divisor);
                    if !(2..1 << 31).contains(&divisor)
                        || divisor.is_power_of_two()
                    {
                        continue;
                    }
                    // Without a 64-bit high multiply, SelectionDAG can only
                    // expand a 64-bit division it can narrow to 32 bits;
                    // leave the others as they are.
                    if width == 64
                        && max_active_bits(LLVMGetOperand(inst, 0), 0) > 32
                    {
                        continue;
                    }
                    candidates.push(Candidate { inst, rem, width, divisor });
                }
            }
        }
    }

    if candidates.is_empty() {
        return 0;
    }

    // SAFETY: every candidate is a live instruction in `module`; each is
    // replaced and erased exactly once, and the builder is disposed after.
    unsafe {
        let ctx = LLVMGetModuleContext(module);
        let builder = LLVMCreateBuilderInContext(ctx);
        let i64_ty = LLVMInt64TypeInContext(ctx);
        for Candidate { inst, rem, width, divisor } in &candidates {
            let op = if *rem { '%' } else { '/' };
            let asm = format!("$0 {op}= {divisor}");
            LLVMPositionBuilderBefore(builder, *inst);
            let dividend = LLVMGetOperand(*inst, 0);
            // A 32-bit op with ALU32 uses a `w` register directly; without
            // it, zero-extend to 64 bits (exact for unsigned semantics).
            let (operand, op_ty, constraints, widened) =
                if *width == 32 && !alu32 {
                    let wide =
                        LLVMBuildZExt(builder, dividend, i64_ty, c"".as_ptr());
                    (wide, i64_ty, "=r,0", true)
                } else if *width == 32 {
                    (dividend, LLVMTypeOf(*inst), "=w,0", false)
                } else {
                    (dividend, LLVMTypeOf(*inst), "=r,0", false)
                };
            let mut params = [op_ty];
            let fn_ty = LLVMFunctionType(op_ty, params.as_mut_ptr(), 1, 0);
            let inline_asm = LLVMGetInlineAsm(
                fn_ty,
                asm.as_ptr().cast(),
                asm.len(),
                constraints.as_ptr().cast(),
                constraints.len(),
                0, // no side effects: pure, may be CSE'd or sunk by codegen
                0,
                LLVMInlineAsmDialect::LLVMInlineAsmDialectATT,
                0,
            );
            let mut args = [operand];
            let mut result = LLVMBuildCall2(
                builder,
                fn_ty,
                inline_asm,
                args.as_mut_ptr(),
                1,
                c"".as_ptr(),
            );
            if widened {
                result = LLVMBuildTrunc(
                    builder,
                    result,
                    LLVMTypeOf(*inst),
                    c"".as_ptr(),
                );
            }
            LLVMReplaceAllUsesWith(*inst, result);
            LLVMInstructionEraseFromParent(*inst);
        }
        LLVMDisposeBuilder(builder);
    }
    candidates.len()
}

/// Conservative upper bound on the number of significant bits of the integer
/// value `v`: the value is always below `2^max_active_bits(v)`. Follows only
/// operations whose result range follows from their operands' ranges.
///
/// # Safety
///
/// `v` must be a valid LLVM integer value.
unsafe fn max_active_bits(v: LLVMValueRef, depth: u32) -> u32 {
    const MAX_DEPTH: u32 = 8;
    // SAFETY: `v` and its operands are valid values of the same module.
    unsafe {
        let ty = LLVMTypeOf(v);
        if LLVMGetTypeKind(ty) != LLVMTypeKind::LLVMIntegerTypeKind {
            return 64;
        }
        let width = LLVMGetIntTypeWidth(ty).min(64);
        if !LLVMIsAConstantInt(v).is_null() {
            return 64 - LLVMConstIntGetZExtValue(v).leading_zeros();
        }
        if depth >= MAX_DEPTH || LLVMIsAInstruction(v).is_null() {
            return width;
        }
        let bits = |i: u32| max_active_bits(LLVMGetOperand(v, i), depth + 1);
        let const_operand = |i: u32| {
            let op = LLVMGetOperand(v, i);
            (!LLVMIsAConstantInt(op).is_null())
                .then(|| LLVMConstIntGetZExtValue(op))
        };
        let bound = match LLVMGetInstructionOpcode(v) {
            LLVMOpcode::LLVMZExt | LLVMOpcode::LLVMTrunc => bits(0),
            LLVMOpcode::LLVMAnd => bits(0).min(bits(1)),
            LLVMOpcode::LLVMOr | LLVMOpcode::LLVMXor => bits(0).max(bits(1)),
            // a < 2^p, b < 2^q  =>  a + b < 2^(max(p, q) + 1)
            LLVMOpcode::LLVMAdd => bits(0).max(bits(1)) + 1,
            // a < 2^p, b < 2^q  =>  a * b < 2^(p + q)
            LLVMOpcode::LLVMMul => bits(0) + bits(1),
            LLVMOpcode::LLVMShl => match const_operand(1) {
                Some(c) if c < 64 => bits(0) + c as u32,
                _ => width,
            },
            LLVMOpcode::LLVMLShr => match const_operand(1) {
                Some(c) if c < 64 => bits(0).saturating_sub(c as u32),
                _ => bits(0),
            },
            LLVMOpcode::LLVMURem => match const_operand(1) {
                Some(c) if c > 0 => bits(0).min(64 - (c - 1).leading_zeros()),
                _ => bits(0),
            },
            LLVMOpcode::LLVMUDiv => match const_operand(1) {
                Some(c) if c > 0 => bits(0).saturating_sub(c.ilog2()),
                _ => bits(0),
            },
            LLVMOpcode::LLVMSelect => bits(1).max(bits(2)),
            _ => width,
        };
        // Bounds past the type width mean the operation may have wrapped.
        bound.min(width)
    }
}

/// Logs LLVM diagnostics with the same severities bpf-linker uses.
extern "C" fn log_diagnostic(info: LLVMDiagnosticInfoRef, ctx: *mut c_void) {
    // SAFETY: `ctx` is the `Cell<bool>` registered in
    // `codegen_with_const_div`, alive for the context's lifetime; `info` is
    // valid for the callback's duration.
    let (has_errors, severity, message) = unsafe {
        let has_errors = &*ctx.cast::<Cell<bool>>();
        let severity = LLVMGetDiagInfoSeverity(info);
        let message = take_message(LLVMGetDiagInfoDescription(info));
        (has_errors, severity, message)
    };
    match severity {
        LLVMDiagnosticSeverity::LLVMDSError => {
            has_errors.set(true);
            tracing::error!("llvm: {message}");
        }
        LLVMDiagnosticSeverity::LLVMDSWarning => {
            tracing::warn!("llvm: {message}");
        }
        LLVMDiagnosticSeverity::LLVMDSRemark => {
            tracing::debug!("remark: {message}");
        }
        LLVMDiagnosticSeverity::LLVMDSNote => {
            tracing::debug!("note: {message}");
        }
    }
}

/// Copies and disposes an LLVM-allocated message.
///
/// # Safety
///
/// `message` must be null or an LLVM-allocated NUL-terminated string.
unsafe fn take_message(message: *mut std::ffi::c_char) -> String {
    if message.is_null() {
        return String::new();
    }
    // SAFETY: guaranteed by the caller.
    unsafe {
        let text = CStr::from_ptr(message).to_string_lossy().into_owned();
        LLVMDisposeMessage(message);
        text
    }
}
