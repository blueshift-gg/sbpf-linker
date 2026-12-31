//! Pre-link LLVM bitcode pass that translates sBPF inline assembly
//! into LLVM BPF dialect.

mod asm_translate;
mod const_div;
mod iter;

use std::{
    ffi::c_void,
    fs,
    io::{self, Read as _},
    marker::PhantomData,
    path::{Path, PathBuf},
    ptr, slice, str,
};

use ar::{Archive, Builder};
use bpf_linker::{
    LinkerInput,
    llvm_sys::{
        LLVMOpcode,
        bit_reader::LLVMParseBitcodeInContext2,
        bit_writer::LLVMWriteBitcodeToMemoryBuffer,
        core::{
            LLVMContextCreate, LLVMContextDispose,
            LLVMContextSetDiagnosticHandler,
            LLVMCreateMemoryBufferWithMemoryRange, LLVMDisposeMemoryBuffer,
            LLVMDisposeModule, LLVMGetBufferSize, LLVMGetBufferStart,
            LLVMGetCalledValue, LLVMGetInlineAsm, LLVMGetInlineAsmAsmString,
            LLVMGetInlineAsmCanUnwind, LLVMGetInlineAsmConstraintString,
            LLVMGetInlineAsmDialect, LLVMGetInlineAsmFunctionType,
            LLVMGetInlineAsmHasSideEffects, LLVMGetInlineAsmNeedsAlignedStack,
            LLVMGetInstructionOpcode, LLVMGetNumOperands, LLVMGetOperand,
            LLVMIsAInlineAsm, LLVMSetOperand,
        },
        prelude::{
            LLVMContextRef, LLVMDiagnosticInfoRef, LLVMMemoryBufferRef,
            LLVMModuleRef,
        },
    },
};
use iter::{
    IterBasicBlocks as _, IterInstructions as _, IterModuleFunctions as _,
};
use object::{Object, ObjectSection};

pub use const_div::{
    ConstDivError, ConstDivOutcome, ConstDivTarget, codegen_with_const_div,
};

extern "C" fn ignore_diagnostic(_: LLVMDiagnosticInfoRef, _: *mut c_void) {}

/// Owned scratch `LLVMContext` with a non-aborting diagnostic handler.
struct ScratchContext(LLVMContextRef);

impl ScratchContext {
    fn new() -> Self {
        // SAFETY: `LLVMContextCreate` creates a standalone context and
        // `ignore_diagnostic` matches LLVM's diagnostic callback signature.
        unsafe {
            let raw = LLVMContextCreate();
            assert!(!raw.is_null(), "LLVMContextCreate returned null");
            // The default handler exits the process on malformed bitcode.
            LLVMContextSetDiagnosticHandler(
                raw,
                Some(ignore_diagnostic),
                ptr::null_mut(),
            );
            Self(raw)
        }
    }
}

impl Drop for ScratchContext {
    fn drop(&mut self) {
        // SAFETY: `self.0` is non-null and uniquely owned by `self`.
        unsafe { LLVMContextDispose(self.0) };
    }
}

/// Owned `LLVMMemoryBuffer` optionally borrowing its backing byte slice `'a`.
struct MemoryBuffer<'a> {
    raw: LLVMMemoryBufferRef,
    _borrow: PhantomData<&'a [u8]>,
}

impl<'a> MemoryBuffer<'a> {
    fn from_bitcode(bytes: &'a [u8]) -> Self {
        // SAFETY: `bytes` outlives the returned buffer via `'a`; the buffer
        // name is `'static` and NUL-terminated.
        let raw = unsafe {
            LLVMCreateMemoryBufferWithMemoryRange(
                bytes.as_ptr().cast(),
                bytes.len(),
                c"inline_asm_rewrite".as_ptr(),
                0,
            )
        };
        assert!(
            !raw.is_null(),
            "LLVMCreateMemoryBufferWithMemoryRange returned null"
        );
        Self { raw, _borrow: PhantomData }
    }

    fn as_bytes(&self) -> &[u8] {
        // SAFETY: `self.raw` is a valid memory buffer owned by `self`.
        unsafe {
            let start = LLVMGetBufferStart(self.raw);
            assert!(!start.is_null(), "LLVMGetBufferStart returned null");
            let size = LLVMGetBufferSize(self.raw);
            slice::from_raw_parts(start.cast::<u8>(), size)
        }
    }
}

impl Drop for MemoryBuffer<'_> {
    fn drop(&mut self) {
        // SAFETY: `self.raw` is non-null and uniquely owned by `self`.
        unsafe { LLVMDisposeMemoryBuffer(self.raw) };
    }
}

/// Owned `LLVMModule` bound to the lifetime of its parent [`ScratchContext`].
struct Module<'ctx> {
    raw: LLVMModuleRef,
    _ctx: PhantomData<&'ctx ScratchContext>,
}

impl<'ctx> Module<'ctx> {
    fn parse_bitcode(
        ctx: &'ctx ScratchContext,
        bitcode: &[u8],
    ) -> Option<Self> {
        let buffer = MemoryBuffer::from_bitcode(bitcode);
        let mut raw = ptr::null_mut();
        // SAFETY: `ctx.0` and `buffer.raw` are valid; `LLVMParseBitcodeInContext2`
        // materializes the module and does not retain `buffer`.
        let failed =
            unsafe { LLVMParseBitcodeInContext2(ctx.0, buffer.raw, &mut raw) };
        (failed == 0 && !raw.is_null())
            .then_some(Self { raw, _ctx: PhantomData })
    }

    fn write_bitcode(&self) -> Vec<u8> {
        // SAFETY: `self.raw` is a valid module owned by `self`.
        let raw = unsafe { LLVMWriteBitcodeToMemoryBuffer(self.raw) };
        assert!(
            !raw.is_null(),
            "LLVMWriteBitcodeToMemoryBuffer returned null"
        );
        let buffer = MemoryBuffer::<'static> { raw, _borrow: PhantomData };
        buffer.as_bytes().to_vec()
    }
}

impl Drop for Module<'_> {
    fn drop(&mut self) {
        // SAFETY: `self.raw` is non-null, uniquely owned, and dropped before
        // its parent `ScratchContext`.
        unsafe { LLVMDisposeModule(self.raw) };
    }
}

fn rewrite_inline_asm(
    ctx: &ScratchContext,
    bitcode: &[u8],
) -> Option<Vec<u8>> {
    let module = Module::parse_bitcode(ctx, bitcode)?;
    let mut rewritten = false;
    // SAFETY: `module.raw` is valid for the duration of this call; returned
    // LLVM pointers are verified non-null and constraint/asm slices are read
    // before `LLVMSetOperand` replaces the callee operand.
    unsafe {
        for function in module.raw.functions_iter() {
            for basic_block in function.basic_blocks_iter() {
                for inst in basic_block.instructions_iter() {
                    if !matches!(
                        LLVMGetInstructionOpcode(inst),
                        LLVMOpcode::LLVMCall
                            | LLVMOpcode::LLVMInvoke
                            | LLVMOpcode::LLVMCallBr
                    ) {
                        continue;
                    }
                    let callee = LLVMGetCalledValue(inst);
                    assert!(
                        !callee.is_null(),
                        "LLVMGetCalledValue returned null"
                    );
                    let inline_asm = LLVMIsAInlineAsm(callee);
                    if inline_asm.is_null() {
                        continue;
                    }

                    let mut asm_len = 0;
                    let asm_ptr =
                        LLVMGetInlineAsmAsmString(inline_asm, &mut asm_len);
                    assert!(
                        !asm_ptr.is_null(),
                        "LLVMGetInlineAsmAsmString returned null"
                    );
                    let asm =
                        slice::from_raw_parts(asm_ptr.cast::<u8>(), asm_len);

                    let mut constraint_len = 0;
                    let constraint_ptr = LLVMGetInlineAsmConstraintString(
                        inline_asm,
                        &mut constraint_len,
                    );
                    assert!(
                        !constraint_ptr.is_null(),
                        "LLVMGetInlineAsmConstraintString returned null"
                    );
                    let constraints = slice::from_raw_parts(
                        constraint_ptr.cast::<u8>(),
                        constraint_len,
                    );

                    let Some(replacement) = str::from_utf8(asm)
                        .ok()
                        .zip(str::from_utf8(constraints).ok())
                        .and_then(|(asm, constraints)| {
                            asm_translate::translate_inline_asm(
                                asm,
                                constraints,
                            )
                        })
                    else {
                        continue;
                    };

                    let function_type =
                        LLVMGetInlineAsmFunctionType(inline_asm);
                    assert!(
                        !function_type.is_null(),
                        "LLVMGetInlineAsmFunctionType returned null"
                    );
                    let new_inline_asm = LLVMGetInlineAsm(
                        function_type,
                        replacement.as_ptr().cast(),
                        replacement.len(),
                        constraint_ptr,
                        constraint_len,
                        LLVMGetInlineAsmHasSideEffects(inline_asm),
                        LLVMGetInlineAsmNeedsAlignedStack(inline_asm),
                        LLVMGetInlineAsmDialect(inline_asm),
                        LLVMGetInlineAsmCanUnwind(inline_asm),
                    );
                    assert!(
                        !new_inline_asm.is_null(),
                        "LLVMGetInlineAsm returned null"
                    );

                    // In LLVM IR `CallBase` instructions, arguments (and
                    // invoke/callbr labels) precede the callee operand, so
                    // search from the end to locate the callee slot.
                    let operand_count = LLVMGetNumOperands(inst).max(0) as u32;
                    let callee_index = (0..operand_count)
                        .rev()
                        .find(|&i| LLVMGetOperand(inst, i) == callee)
                        .expect("call instruction must contain its callee");
                    LLVMSetOperand(inst, callee_index, new_inline_asm);
                    rewritten = true;
                }
            }
        }
    }
    rewritten.then(|| module.write_bitcode())
}

fn is_bitcode_or_elf_magic(magic: &[u8]) -> bool {
    matches!(
        magic.get(..4),
        Some(b"BC\xC0\xDE" | b"\xDE\xC0\x17\x0B" | b"\x7fELF")
    )
}

/// Extracts raw LLVM bitcode from a bitcode or ELF input.
fn extract_bitcode(data: &[u8]) -> Option<&[u8]> {
    match data.get(..4)? {
        b"\x7fELF" => {
            let file = object::File::parse(data).ok()?;
            file.sections()
                .find(|section| section.name() == Ok(".llvmbc"))
                .and_then(|section| section.data().ok())
        }
        b"BC\xC0\xDE" | b"\xDE\xC0\x17\x0B" => Some(data),
        _ => None,
    }
}

fn rewrite_bitcode_input(
    data: &[u8],
    ctx: &mut Option<ScratchContext>,
) -> Option<Vec<u8>> {
    let bitcode = extract_bitcode(data)?;
    rewrite_inline_asm(ctx.get_or_insert_with(ScratchContext::new), bitcode)
}

const ARCHIVE_MAGIC: &[u8] = b"!<arch>\n";

fn rewrite_archive(
    data: &[u8],
    ctx: &mut Option<ScratchContext>,
) -> io::Result<Option<Vec<u8>>> {
    let mut archive = Archive::new(data);
    let mut rewritten = Vec::new();
    let mut member_data = Vec::new();
    let mut index = 0;
    while let Some(entry) = archive.next_entry() {
        member_data.clear();
        entry?.read_to_end(&mut member_data)?;
        if let Some(bytes) = rewrite_bitcode_input(&member_data, ctx) {
            rewritten.push((index, bytes));
        }
        index += 1;
    }
    if rewritten.is_empty() {
        return Ok(None);
    }

    // bpf-linker visits every member in archive order. Rebuild the archive
    // with the replacement bitcode and copy the remaining members verbatim.
    let mut archive = Archive::new(data);
    let mut builder = Builder::new(Vec::new());
    let mut rewritten = rewritten.into_iter().peekable();
    let mut index = 0;
    while let Some(entry) = archive.next_entry() {
        let entry = entry?;
        let mut header = entry.header().clone();
        if rewritten.peek().is_some_and(|(i, _)| *i == index) {
            let (_, bytes) = rewritten.next().unwrap();
            header.set_size(bytes.len() as u64);
            builder.append(&header, bytes.as_slice())?;
        } else {
            builder.append(&header, entry)?;
        }
        index += 1;
    }
    builder.into_inner().map(Some)
}

pub enum PreparedInput {
    File(PathBuf),
    Buffer { name: String, bytes: Vec<u8> },
}

impl PreparedInput {
    pub fn as_linker_input(&self) -> LinkerInput<'_> {
        match self {
            Self::File(path) => LinkerInput::new_from_file(path.as_path()),
            Self::Buffer { name, bytes } => {
                LinkerInput::new_from_buffer(name, bytes)
            }
        }
    }
}

/// Rewrites sBPF inline assembly in bitcode, including bitcode in ELF files
/// and archive members. Inputs without a rewrite keep their original path.
pub fn prepare_linker_inputs<P: AsRef<Path>>(
    paths: &[P],
) -> io::Result<Vec<PreparedInput>> {
    let mut ctx = None;
    paths
        .iter()
        .map(|path| prepare_linker_input(path.as_ref(), &mut ctx))
        .collect()
}

fn prepare_linker_input(
    path: &Path,
    ctx: &mut Option<ScratchContext>,
) -> io::Result<PreparedInput> {
    // Peek magic bytes.
    let mut file = fs::File::open(path)?;
    let mut data = Vec::with_capacity(ARCHIVE_MAGIC.len());
    file.by_ref().take(ARCHIVE_MAGIC.len() as u64).read_to_end(&mut data)?;
    let is_archive = data.starts_with(ARCHIVE_MAGIC);
    if !is_archive && !is_bitcode_or_elf_magic(&data) {
        return Ok(PreparedInput::File(path.to_path_buf()));
    }

    file.read_to_end(&mut data)?;
    let rewritten = if is_archive {
        rewrite_archive(&data, ctx)?
    } else {
        rewrite_bitcode_input(&data, ctx)
    };
    match rewritten {
        None => Ok(PreparedInput::File(path.to_path_buf())),
        Some(bytes) => {
            let name = path
                .file_name()
                .unwrap_or(path.as_os_str())
                .to_string_lossy()
                .into_owned();
            Ok(PreparedInput::Buffer { name, bytes })
        }
    }
}
