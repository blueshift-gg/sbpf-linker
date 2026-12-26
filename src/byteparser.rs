use crate::{ProgramOptions, SbpfLinkerError};

use sbpf_assembler::ast::{AST, build_program};
use sbpf_assembler::astnode::{
    ASTNode, GlobalDecl, Label, ROData, reserve_synthetic_label,
};
use sbpf_assembler::section::DebugSection;
use sbpf_assembler::{ProgramLayout, SbpfArch, Token};
use sbpf_common::{
    inst_param::Number, instruction::Instruction, opcode::Opcode,
};

use either::Either;
use object::RelocationTarget::Symbol;
use object::{
    File, Object as _, ObjectSection as _, ObjectSymbol as _, RelocationFlags,
    SectionFlags, SectionIndex, elf,
};

use std::collections::{HashMap, HashSet};

use crate::fuse_args_stack::{
    FunctionRange, diagnose_stack_arg_overlaps, rewrite_r11_stack_args,
};

const BPF_TRAP: &str = "__bpf_trap";
const ABORT_SYSCALL: &str = "abort";

// Relocation types that `object` does not name.
const R_BPF_64_ABS32: u32 = 3;
const R_BPF_64_NODYLD32: u32 = 4;

fn is_32_bit_relocation(relocation: &object::Relocation) -> bool {
    let RelocationFlags::Elf { r_type } = relocation.flags() else {
        return relocation.size() == 32;
    };
    relocation.size() == 32
        || r_type == object::elf::R_BPF_64_32
        || matches!(r_type.0, R_BPF_64_ABS32 | R_BPF_64_NODYLD32)
}

fn decode_instruction_for_arch(
    data: &[u8],
    arch: SbpfArch,
) -> Result<Instruction, sbpf_common::errors::SBPFError> {
    if arch.is_v3() {
        Instruction::from_bytes_sbpf_v3(data)
    } else {
        Instruction::from_bytes(data)
    }
}

// Staged rodata region. We collect these before emitting so we can sort by
// address and fill anonymous gaps before the AST is built.
struct RodataEntry {
    section_index: SectionIndex,
    // Offset within the original input section
    address: u64,
    // Offset within the combined rodata section in the output
    address_out: u64,
    size: u64,
    name: String,
    bytes: Vec<Number>,
}

pub fn parse_bytecode(
    bytes: &[u8],
    options: ProgramOptions,
) -> Result<ProgramLayout, Vec<SbpfLinkerError>> {
    let ProgramOptions { optimization, arch, stack_frame_size } = options;
    let mut ast = AST::new();
    let mut errors: Vec<SbpfLinkerError> = Vec::new();

    let obj = File::parse(bytes).map_err(|error| vec![error.into()])?;

    let mut ro_sections = HashMap::new();
    let mut text_section_bases = HashMap::new();
    let mut text_size = 0u64;
    for section in obj.sections() {
        let name = section.name().unwrap_or_default();
        let is_relro = name.starts_with(".data.rel.ro");
        let (is_text, is_rodata) = match section.flags() {
            SectionFlags::Elf { sh_flags, sh_type } => {
                // LLVM also emits unwind tables as allocated SHT_PROGBITS.
                if sh_type != elf::SHT_PROGBITS
                    || !sh_flags.contains(elf::SHF_ALLOC)
                    || matches!(name, ".eh_frame" | ".eh_frame_hdr")
                {
                    continue;
                }

                let executable = sh_flags.contains(elf::SHF_EXECINSTR);
                let read_only = !sh_flags.contains(elf::SHF_WRITE);
                // RELRO becomes read-only after load-time pointer patching.
                (
                    executable && read_only,
                    !executable && (read_only || is_relro),
                )
            }
            _ => (
                name.starts_with(".text"),
                name.starts_with(".rodata") || is_relro,
            ),
        };
        if is_text {
            text_section_bases.insert(section.index(), text_size);
            text_size += section.size();
        } else if is_rodata {
            ro_sections.insert(section.index(), section);
        }
    }
    let mut pending_rodata: Vec<RodataEntry> = Vec::new();

    let mut function_starts = Vec::new();
    // Reserve all input names, including undefined symbols, before generating
    // labels for relocation targets.
    let mut reserved_names = HashSet::new();
    for symbol in obj.symbols() {
        if let Ok(name) = symbol.name() {
            reserved_names.insert(name.to_owned());
        }
        if let Some(ro_section) = symbol
            .section_index()
            .and_then(|section_index| ro_sections.get(&section_index))
        {
            // STT_SECTION symbols have size == 0; anonymous gaps they cover
            // are handled by the gap-fill pass below.
            if symbol.kind() == object::SymbolKind::Section {
                continue;
            }
            // A zero-sized static (e.g. `static EMPTY: [u64; 0]`) still has an
            // address that code can take, so it is kept as an empty entry.

            let data = ro_section.data().unwrap();
            let bytes: Vec<Number> = (0..symbol.size())
                .map(|i| {
                    Number::Int(i64::from(
                        data[(symbol.address() + i) as usize],
                    ))
                })
                .collect();
            pending_rodata.push(RodataEntry {
                section_index: ro_section.index(),
                address: symbol.address(),
                address_out: 0,
                size: symbol.size(),
                name: symbol.name().unwrap().to_owned(),
                bytes,
            });
        } else if let Some(section_index) = symbol.section_index()
            && let Some(section_base) = text_section_bases.get(&section_index)
        {
            let sym_name = symbol.name().unwrap_or("");
            if sym_name.is_empty() {
                continue;
            }
            ast.nodes.push(ASTNode::Label {
                label: Label { name: sym_name.to_owned(), span: 0..1 },
                offset: section_base + symbol.address(),
            });
            if symbol.kind() == object::SymbolKind::Text {
                ast.add_function_entry(sym_name.to_owned());
                function_starts.push((
                    section_base + symbol.address(),
                    sym_name.to_owned(),
                ));
            }
            if sym_name == "entrypoint" {
                ast.nodes.push(ASTNode::GlobalDecl {
                    global_decl: GlobalDecl {
                        entry_label: sym_name.to_owned(),
                        span: 0..1,
                    },
                });
            }
        }
    }

    // Mapping from offset to known labels
    let mut labels_by_offset: HashMap<u64, String> = HashMap::new();
    for node in &ast.nodes {
        if let ASTNode::Label { label, offset } = node {
            labels_by_offset
                .entry(*offset)
                .or_insert_with(|| label.name.clone());
        }
    }
    // Mapping from offset to synthetic labels
    let mut synthetic_labels_by_offset: HashMap<u64, String> = HashMap::new();

    // Gap-fill pass: synthesize rodata entries for byte ranges not covered by
    // any named symbol (e.g. compiler-generated lookup tables).
    let mut synthetic_rodata: Vec<RodataEntry> = Vec::new();
    for (section_index, ro_section) in &ro_sections {
        let section_data = ro_section.data().unwrap();
        let section_size = section_data.len() as u64;

        let mut section_entries: Vec<&RodataEntry> = pending_rodata
            .iter()
            .filter(|e| &e.section_index == section_index)
            .collect();
        section_entries.sort_by_key(|e| e.address);

        let mut gap_entry = |start: u64, end: u64| RodataEntry {
            section_index: *section_index,
            address: start,
            address_out: 0,
            size: end - start,
            name: reserve_synthetic_label(
                format!(".rodata.__anon_{:#x}_{start:#x}", section_index.0),
                &mut reserved_names,
            ),
            bytes: section_data[start as usize..end as usize]
                .iter()
                .map(|&b| Number::Int(i64::from(b)))
                .collect(),
        };

        let mut cursor = 0u64;
        for entry in &section_entries {
            if cursor < entry.address {
                synthetic_rodata.push(gap_entry(cursor, entry.address));
            }
            cursor = cursor.max(entry.address + entry.size);
        }

        if cursor < section_size {
            synthetic_rodata.push(gap_entry(cursor, section_size));
        }
    }

    pending_rodata.extend(synthetic_rodata);
    pending_rodata.sort_by_key(|e| (e.section_index.0, e.address));

    // Calculate each rodata section's aligned output offset.
    // SBPF v3 maps rodata at address 0, and Rust assumes no object lives
    // there: a reference to one would compare equal to null. Leave the first
    // 8 bytes empty so nothing lands at 0. v0 gets the same layout so both
    // arches place rodata identically.
    let reserved: u64 = if pending_rodata.is_empty() { 0 } else { 8 };
    let mut rodata_size = reserved;
    let mut leading_padding = reserved;
    let mut rodata_alignment = 1u64;
    let mut previous_entry: Option<&mut RodataEntry> = None;
    let mut rodata_section_bases: HashMap<SectionIndex, u64> = HashMap::new();

    for entries in
        pending_rodata.chunk_by_mut(|a, b| a.section_index == b.section_index)
    {
        let section = &ro_sections[&entries[0].section_index];
        rodata_alignment = rodata_alignment.max(section.align());
        let section_base =
            rodata_size.next_multiple_of(section.align().max(1));
        rodata_section_bases.insert(entries[0].section_index, section_base);

        // Check if padding bytes are required before the next rodata section and apply if needed.
        let padding = (section_base - rodata_size) as usize;
        match previous_entry.take() {
            Some(previous) if padding > 0 => {
                previous
                    .bytes
                    .resize(previous.bytes.len() + padding, Number::Int(0));
            }
            Some(_) => {}
            None => leading_padding = section_base,
        }

        for entry in &mut *entries {
            entry.address_out = section_base + entry.address;
        }

        rodata_size = section_base + section.size();
        previous_entry = entries.last_mut();
    }
    for &section_index in ro_sections.keys() {
        rodata_section_bases.entry(section_index).or_insert(rodata_size);
    }

    // Map each rodata relocation to its output offset and target label.
    let mut rodata_target_labels: HashMap<u64, String> = HashMap::new();
    let mut rodata_target_nodes = Vec::new();
    for (section_index, ro_section) in &ro_sections {
        let section_name = ro_section.name().unwrap_or("<invalid>");
        let section_data =
            ro_section.data().map_err(|error| vec![error.into()])?;
        for (relocation_address, rel) in ro_section.relocations() {
            let relocation_error =
                |detail: &str| SbpfLinkerError::RodataRelocationError {
                    section: section_name.to_owned(),
                    address: relocation_address,
                    detail: detail.to_owned(),
                };

            let result: Result<(), SbpfLinkerError> = (|| {
                let Symbol(symbol_index) = rel.target() else {
                    return Err(relocation_error("invalid relocation target"));
                };
                let symbol = obj.symbol_by_index(symbol_index)?;
                // A 32-bit entry cannot hold an address. LLVM emits them for
                // relative lookup tables, where the value is an offset from
                // the table; BPF has no PC-relative data relocation, so the
                // object does not say which table. Reject it rather than
                // read the neighbouring entry as part of a 64-bit addend.
                if is_32_bit_relocation(&rel) {
                    return Err(relocation_error(
                        "32-bit relocations are not supported in read-only \
                         data; compile with `-C relocation-model=static`",
                    ));
                }
                let target_section =
                    symbol.section_index().ok_or_else(|| {
                        relocation_error("relocation target has no section")
                    })?;
                let addend = if rel.has_implicit_addend() {
                    let stored = section_data
                        .get(
                            relocation_address as usize
                                ..relocation_address as usize + 8,
                        )
                        .ok_or_else(|| {
                            relocation_error(
                                "relocation location out of bounds",
                            )
                        })?;
                    i64::from_le_bytes(stored.try_into().unwrap())
                } else {
                    rel.addend()
                };
                let relocation_offset = find_rodata_entry(
                    &pending_rodata,
                    *section_index,
                    relocation_address,
                )
                .map(|entry| {
                    entry.address_out + (relocation_address - entry.address)
                })
                .ok_or_else(|| {
                    relocation_error("relocation location is not rodata")
                })?;

                let target = symbol.address().wrapping_add(addend as u64);

                let target_name = resolve_rodata_label(
                    target_section,
                    target,
                    &pending_rodata,
                    &mut rodata_target_labels,
                    &mut rodata_target_nodes,
                    &mut reserved_names,
                )
                .or_else(|| {
                    resolve_text_label(
                        target_section,
                        target,
                        &text_section_bases,
                        text_size,
                        &mut labels_by_offset,
                        &mut synthetic_labels_by_offset,
                        &mut reserved_names,
                    )
                })
                .ok_or_else(|| {
                    relocation_error("relocation target is not rodata or text")
                })?;

                // Add the relocation to the AST.
                ast.add_rodata_relocation(relocation_offset, target_name);
                Ok(())
            })();
            if let Err(error) = result {
                errors.push(error);
            }
        }
    }

    ast.set_rodata_size(rodata_size);
    // Offsets above are aligned from the start of rodata. On v0 that start
    // comes after the text, so the assembler pads it to this alignment.
    ast.set_rodata_alignment(rodata_alignment);

    for section in obj.sections() {
        if let Some(&section_base) = text_section_bases.get(&section.index()) {
            let section_data = section.data().unwrap();
            // parse text section and build instruction nodes
            // lddw takes 16 bytes, other instructions take 8 bytes
            let mut offset = 0;
            while offset < section_data.len() {
                let data = &section_data[offset..];
                match decode_instruction_for_arch(data, arch) {
                    Ok(instruction) => {
                        let node_len = match instruction.opcode {
                            Opcode::Lddw => 16,
                            _ => 8,
                        };
                        ast.nodes.push(ASTNode::Instruction {
                            instruction,
                            offset: section_base + offset as u64,
                            origin: None,
                        });
                        offset += node_len;
                    }
                    Err(error) => {
                        errors.push(SbpfLinkerError::InstructionParseError(
                            error.to_string(),
                        ));
                        return Err(errors);
                    }
                }
            }

            // handle relocations
            let section_name = section.name().unwrap_or("<invalid>");
            for (rel_offset, rel) in section.relocations() {
                let result: Result<(), SbpfLinkerError> = (|| {
                    // handle relocations for call targets and rodata referenced by lddw
                    let Symbol(sym) = rel.target() else {
                        return Ok(());
                    };
                    let symbol = obj.symbol_by_index(sym)?;

                    let Some(node) = ast
                        .get_instruction_at_offset(section_base + rel_offset)
                    else {
                        return Err(SbpfLinkerError::InstructionParseError(
                            format!(
                                "relocation at offset {rel_offset:#x} in section {section_name} does not point at an instruction"
                            ),
                        ));
                    };

                    // An implicit addend is stored in the instruction immediate.
                    let addend = match node.imm {
                        Some(Either::Right(
                            Number::Int(val) | Number::Addr(val),
                        )) if rel.has_implicit_addend() => val,
                        _ => rel.addend(),
                    };

                    if node.opcode == Opcode::Lddw {
                        let relocation_error = |detail: &str| {
                            SbpfLinkerError::LddwRelocationError {
                                section: section_name.to_owned(),
                                address: rel_offset,
                                detail: detail.to_owned(),
                            }
                        };

                        let target_section =
                            symbol.section_index().ok_or_else(|| {
                                relocation_error(
                                    "relocation target has no section",
                                )
                            })?;
                        let target = symbol
                            .address()
                            .checked_add_signed(addend)
                            .ok_or_else(|| {
                                relocation_error("relocation target overflow")
                            })?;

                        let target_name = resolve_rodata_label(
                            target_section,
                            target,
                            &pending_rodata,
                            &mut rodata_target_labels,
                            &mut rodata_target_nodes,
                            &mut reserved_names,
                        )
                        .or_else(|| {
                            resolve_text_label(
                                target_section,
                                target,
                                &text_section_bases,
                                text_size,
                                &mut labels_by_offset,
                                &mut synthetic_labels_by_offset,
                                &mut reserved_names,
                            )
                        })
                        .ok_or_else(|| {
                            relocation_error(
                                "relocation target is not rodata or text",
                            )
                        })?;
                        // Replace the immediate value with the rodata label
                        node.imm = Some(Either::Left(target_name));
                    } else if node.opcode == Opcode::Call {
                        if symbol.kind() == object::SymbolKind::Section {
                            let target_section_base =
                                symbol.section_index().and_then(|idx| {
                                    text_section_bases.get(&idx).copied()
                                });

                            let resolved_target_offset = target_section_base
                                .zip(addend.checked_add(1))
                                .and_then(|(section_base, slots)| {
                                    let slots = u64::try_from(slots).ok()?;
                                    let local = slots
                                        .checked_mul(8)?
                                        .checked_add(symbol.address())?;
                                    section_base.checked_add(local)
                                })
                                .filter(|target| *target < text_size);

                            let Some(target_offset) = resolved_target_offset
                            else {
                                return Err(
                                    SbpfLinkerError::UnresolvedSectionCallRelocation {
                                        section: section_name.to_owned(),
                                        abs_off: section_base + rel_offset,
                                        addend,
                                    },
                                );
                            };
                            let target_name = text_label_at(
                                target_offset,
                                &mut labels_by_offset,
                                &mut synthetic_labels_by_offset,
                                &mut reserved_names,
                                || {
                                    format!(
                                        ".__sbpf_section_call_{target_offset:x}"
                                    )
                                },
                            );

                            node.imm = Some(Either::Left(target_name));
                        } else {
                            let name = symbol.name().unwrap_or("");
                            assert!(
                                !name.is_empty(),
                                "non-STT_SECTION call target has empty name"
                            );
                            // LLVM lowers `llvm.trap` to a call to the
                            // kernel kfunc `__bpf_trap`, which SBPF does not
                            // provide. Unless the program defines the symbol
                            // itself, bind it to the `abort` syscall.
                            let name =
                                if name == BPF_TRAP && symbol.is_undefined() {
                                    ABORT_SYSCALL
                                } else {
                                    name
                                };
                            node.imm = Some(Either::Left(name.to_owned()));
                        }
                    }
                    Ok(())
                })();

                if let Err(error) = result {
                    errors.push(error);
                }
            }
        }
    }

    if leading_padding > 0 {
        ast.rodata_nodes.push(ASTNode::ROData {
            rodata: ROData {
                name: reserve_synthetic_label(
                    String::from(".rodata.__reserved"),
                    &mut reserved_names,
                ),
                args: vec![
                    Token::Directive(String::from("byte"), 0..1),
                    Token::VectorLiteral(
                        vec![Number::Int(0); leading_padding as usize],
                        0..1,
                    ),
                ],
                span: 0..1,
            },
            offset: 0,
        });
    }
    ast.rodata_nodes.extend(rodata_target_nodes);
    for entry in pending_rodata {
        ast.rodata_nodes.push(ASTNode::ROData {
            rodata: ROData {
                name: entry.name,
                args: vec![
                    Token::Directive(String::from("byte"), 0..1),
                    Token::VectorLiteral(entry.bytes, 0..1),
                ],
                span: 0..1,
            },
            offset: entry.address_out,
        });
    }

    // Add synthetic labels to AST
    let mut synthetic_labels =
        synthetic_labels_by_offset.into_iter().collect::<Vec<_>>();
    synthetic_labels.sort_by_key(|(offset, _)| *offset);
    for (offset, name) in synthetic_labels {
        ast.nodes.push(ASTNode::Label {
            label: Label { name, span: 0..1 },
            offset,
        });
    }

    ast.set_text_size(text_size);

    // Sort ast.nodes in source order: each label immediately before the
    // instruction at the same byte offset. The CFG builder expects source-order
    // input and no longer sorts internally. Non-label/instruction nodes
    // (GlobalDecl, etc.) are kept at the front in their original order.
    {
        let (mut metadata, mut text): (Vec<ASTNode>, Vec<ASTNode>) =
            std::mem::take(&mut ast.nodes).into_iter().partition(|n| {
                !matches!(
                    n,
                    ASTNode::Label { .. } | ASTNode::Instruction { .. }
                )
            });
        text.sort_by_key(|node| match node {
            ASTNode::Label { offset, .. } => (*offset, 0u8),
            ASTNode::Instruction { offset, .. } => (*offset, 1u8),
            _ => unreachable!(),
        });
        metadata.append(&mut text);
        ast.nodes = metadata;
    }

    function_starts.sort_by_key(|(start, _)| *start);
    // Function aliases can produce multiple STT_FUNC symbols at the same
    // address. Keep one entry per address when constructing function ranges.
    function_starts.dedup_by_key(|(start, _)| *start);
    let functions = function_starts
        .iter()
        .enumerate()
        .map(|(index, (start, name))| FunctionRange {
            name: name.clone(),
            start: *start,
            end: function_starts
                .get(index + 1)
                .map_or(text_size, |(next_start, _)| *next_start),
        })
        .collect::<Vec<_>>();

    for overlap in
        diagnose_stack_arg_overlaps(&ast, stack_frame_size, &functions)
    {
        errors.push(SbpfLinkerError::StackArgOverlap {
            function: overlap.function,
            local_start: overlap.local_stack.start,
            local_end: overlap.local_stack.end,
            argument_start: overlap.incoming_args.start,
            argument_end: overlap.incoming_args.end,
        });
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    let mut compile_errors =
        rewrite_r11_stack_args(&mut ast, stack_frame_size)
            .err()
            .unwrap_or_default();

    match build_program(ast, arch, optimization) {
        Ok(mut parse_result) => {
            if compile_errors.is_empty() {
                // In v0, the input DWARF addresses .rodata after the
                // original .text. The assembler maps it to the output layout.
                parse_result.debug_sections = relocate_debug_sections(
                    &obj,
                    &text_section_bases,
                    &rodata_section_bases,
                    parse_result.text_vaddr(),
                    parse_result.input_rodata_vaddr(),
                )?;
                Ok(parse_result)
            } else {
                Err(SbpfLinkerError::from_compile_errors(compile_errors))
            }
        }
        Err(errors) => {
            compile_errors.extend(errors);
            Err(SbpfLinkerError::from_compile_errors(compile_errors))
        }
    }
}

fn relocate_debug_sections(
    obj: &File<'_>,
    text_section_bases: &HashMap<SectionIndex, u64>,
    rodata_section_bases: &HashMap<SectionIndex, u64>,
    text_vaddr: u64,
    rodata_vaddr: u64,
) -> Result<Vec<DebugSection>, Vec<SbpfLinkerError>> {
    let mut section_bases: HashMap<SectionIndex, u64> =
        text_section_bases
            .iter()
            .map(|(&index, &base)| (index, text_vaddr.wrapping_add(base)))
            .chain(rodata_section_bases.iter().map(|(&index, &base)| {
                (index, rodata_vaddr.wrapping_add(base))
            }))
            .collect();
    for section in obj.sections() {
        if section.name().is_ok_and(|name| name.starts_with(".debug_")) {
            section_bases.insert(section.index(), 0);
        }
    }

    let mut debug_sections = Vec::new();
    let mut errors = Vec::new();

    for section in obj.sections() {
        let Some(section_name) =
            section.name().ok().filter(|name| name.starts_with(".debug_"))
        else {
            continue;
        };

        let mut data =
            section.data().map_err(|error| vec![error.into()])?.to_vec();

        for (rel_offset, rel) in section.relocations() {
            let relocation_error =
                |detail: &str| SbpfLinkerError::DebugRelocationError {
                    section: section_name.to_owned(),
                    address: rel_offset,
                    detail: detail.to_owned(),
                };

            let result: Result<(), SbpfLinkerError> = (|| {
                let is_32_bit = is_32_bit_relocation(&rel);
                let byte_len = if is_32_bit { 4 } else { 8 };

                let Symbol(symbol_index) = rel.target() else {
                    return Err(relocation_error("invalid relocation target"));
                };
                let symbol = obj.symbol_by_index(symbol_index)?;
                let target_section =
                    symbol.section_index().ok_or_else(|| {
                        relocation_error("relocation target has no section")
                    })?;
                let section_base =
                    *section_bases.get(&target_section).ok_or_else(|| {
                        relocation_error(
                            "relocation target is not text, rodata, or debug",
                        )
                    })?;
                let base = section_base.wrapping_add(symbol.address());

                let start = usize::try_from(rel_offset)
                    .ok()
                    .and_then(|start| {
                        start
                            .checked_add(byte_len)
                            .filter(|&end| end <= data.len())
                            .map(|_| start)
                    })
                    .ok_or_else(|| {
                        relocation_error("relocation location out of bounds")
                    })?;
                let slot = &mut data[start..start + byte_len];

                let addend = if !rel.has_implicit_addend() {
                    rel.addend() as u64
                } else if is_32_bit {
                    u64::from(u32::from_le_bytes(slot.try_into().unwrap()))
                } else {
                    u64::from_le_bytes(slot.try_into().unwrap())
                };
                let value = base.wrapping_add(addend);
                if is_32_bit {
                    slot.copy_from_slice(&(value as u32).to_le_bytes());
                } else {
                    slot.copy_from_slice(&value.to_le_bytes());
                }

                Ok(())
            })();

            if let Err(error) = result {
                errors.push(error);
            }
        }

        debug_sections.push(DebugSection::new(
            section_name,
            0, // will compute during emitting
            data,
        ));
    }

    if errors.is_empty() { Ok(debug_sections) } else { Err(errors) }
}

fn find_rodata_entry(
    entries: &[RodataEntry],
    section: SectionIndex,
    address: u64,
) -> Option<&RodataEntry> {
    entries.iter().find(|entry| {
        entry.section_index == section
            && ((entry.address..entry.address + entry.size).contains(&address)
                || (entry.size == 0 && entry.address == address))
    })
}

fn resolve_rodata_label(
    section: SectionIndex,
    address: u64,
    entries: &[RodataEntry],
    labels: &mut HashMap<u64, String>,
    nodes: &mut Vec<ASTNode>,
    reserved_names: &mut HashSet<String>,
) -> Option<String> {
    // A pointer may point just after an object's last byte.
    // Try the normal lookup first, then check for that case.
    let entry =
        find_rodata_entry(entries, section, address).or_else(|| {
            entries.iter().find(|entry| {
                entry.section_index == section
                    && entry.address.checked_add(entry.size) == Some(address)
            })
        })?;
    let offset = entry.address_out + address - entry.address;
    if offset == entry.address_out {
        return Some(entry.name.clone());
    }
    if let Some(name) = labels.get(&offset) {
        return Some(name.clone());
    }

    let name = reserve_synthetic_label(
        format!(".rodata.__at__{offset:#x}"),
        reserved_names,
    );
    nodes.push(ASTNode::ROData {
        rodata: ROData {
            name: name.clone(),
            args: vec![
                Token::Directive(String::from("byte"), 0..1),
                Token::VectorLiteral(Vec::new(), 0..1),
            ],
            span: 0..1,
        },
        offset,
    });
    labels.insert(offset, name.clone());
    Some(name)
}

fn resolve_text_label(
    section: SectionIndex,
    address: u64,
    section_bases: &HashMap<SectionIndex, u64>,
    text_size: u64,
    labels: &mut HashMap<u64, String>,
    synthetic_labels: &mut HashMap<u64, String>,
    reserved_names: &mut HashSet<String>,
) -> Option<String> {
    let offset = section_bases
        .get(&section)?
        .checked_add(address)
        .filter(|offset| *offset < text_size)?;
    Some(text_label_at(
        offset,
        labels,
        synthetic_labels,
        reserved_names,
        || format!(".text.__at__{offset:#x}"),
    ))
}

/// Returns the label at text `offset`, synthesizing one if none exists.
fn text_label_at(
    offset: u64,
    labels: &mut HashMap<u64, String>,
    synthetic_labels: &mut HashMap<u64, String>,
    reserved_names: &mut HashSet<String>,
    synthetic_name: impl FnOnce() -> String,
) -> String {
    if let Some(name) = labels.get(&offset) {
        return name.clone();
    }

    let name = synthetic_labels
        .entry(offset)
        .or_insert_with(|| {
            reserve_synthetic_label(synthetic_name(), reserved_names)
        })
        .clone();
    labels.insert(offset, name.clone());
    name
}
