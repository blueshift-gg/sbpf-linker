//! Supply compiler builtins to a native BPF relocatable object
//!
//! Native objects arrive with builtins still undefined, so we must merge
//! with a relocatable object that holds the builtins, such that the byteparser
//! sees a single object with every call resolved

use std::collections::{HashMap, HashSet};

use object::{
    Architecture, BinaryFormat, Endianness, File, Object as _, ObjectKind,
    ObjectSection as _, ObjectSymbol as _, RelocationTarget, SectionIndex,
    SectionKind, SymbolFlags, SymbolIndex, SymbolKind, SymbolScope,
    SymbolSection as InputSymbolSection,
    write::{
        Object, Relocation, SectionId, Symbol, SymbolId,
        SymbolSection as OutputSymbolSection,
    },
};

use crate::SbpfLinkerError;

/// Builtins that return a 128-bit integer
pub const WIDE_RET_BUILTINS: [&str; 5] =
    ["__multi3", "__udivti3", "__umodti3", "__divti3", "__modti3"];

struct Input<'data, 'file> {
    object: &'file File<'data>,
    sections: HashMap<SectionIndex, SectionId>,
    symbols: HashMap<SymbolIndex, SymbolId>,
}

impl Input<'_, '_> {
    fn copy_sections(
        &mut self,
        output: &mut Object<'_>,
        keep: impl Fn(&str, SectionKind) -> bool,
    ) -> Result<(), SbpfLinkerError> {
        for section in self.object.sections() {
            let name = section.name()?;
            let kind = section.kind();
            if !keep(name, kind) {
                continue;
            }
            let id =
                output.add_section(Vec::new(), name.as_bytes().to_vec(), kind);
            if kind == SectionKind::UninitializedData {
                output.append_section_bss(id, section.size(), section.align());
            } else {
                output.append_section_data(
                    id,
                    section.data()?,
                    section.align(),
                );
            }
            self.sections.insert(section.index(), id);
        }
        Ok(())
    }

    fn copy_defined_symbols(
        &mut self,
        output: &mut Object<'_>,
        rename: impl Fn(&str) -> Option<String>,
    ) -> Result<(), SbpfLinkerError> {
        for symbol in self.object.symbols() {
            let InputSymbolSection::Section(section) = symbol.section() else {
                continue;
            };

            let Some(&section) = self.sections.get(&section) else {
                continue;
            };

            let id = if symbol.kind() == SymbolKind::Section {
                output.section_symbol(section)
            } else {
                let name = symbol.name()?;
                let name = rename(name).unwrap_or_else(|| name.to_owned());

                output.add_symbol(Symbol {
                    name: name.into_bytes(),
                    value: symbol.address(),
                    size: symbol.size(),
                    kind: symbol.kind(),
                    scope: symbol.scope(),
                    weak: symbol.is_weak(),
                    section: OutputSymbolSection::Section(section),
                    flags: output_symbol_flags(&symbol),
                })
            };

            self.symbols.insert(symbol.index(), id);
        }

        Ok(())
    }

    fn copy_relocations(
        &self,
        output: &mut Object<'_>,
        input_name: &str,
    ) -> Result<(), SbpfLinkerError> {
        for section in self.object.sections() {
            let Some(&section_id) = self.sections.get(&section.index()) else {
                continue;
            };
            let section_name = section.name()?;

            if !(section_name.starts_with(".text")
                || section_name.starts_with(".rodata")
                || section_name.starts_with(".data.rel.ro"))
            {
                continue;
            }

            for (offset, relocation) in section.relocations() {
                let unsupported = |detail: &str| {
                    SbpfLinkerError::BuiltinsMergeError(format!(
                        "{input_name}: relocation at {section_name}+{offset:#x} {detail}"
                    ))
                };

                let RelocationTarget::Symbol(symbol) = relocation.target()
                else {
                    return Err(unsupported("has no symbol"));
                };
                let Some(&symbol) = self.symbols.get(&symbol) else {
                    return Err(unsupported(
                        "targets a symbol outside the program's sections",
                    ));
                };

                if !relocation.has_implicit_addend()
                    && relocation.addend() != 0
                {
                    return Err(unsupported(
                        "has an explicit addend, which is not supported",
                    ));
                }

                output
                    .add_relocation(
                        section_id,
                        Relocation {
                            offset,
                            symbol,
                            addend: 0,
                            flags: relocation.flags(),
                        },
                    )
                    .map_err(|error| unsupported(&error.to_string()))?;
            }
        }

        Ok(())
    }
}

fn output_symbol_flags(
    symbol: &object::Symbol<'_, '_>,
) -> SymbolFlags<SectionId, SymbolId> {
    match symbol.flags() {
        SymbolFlags::Elf { st_info, st_other } => {
            SymbolFlags::Elf { st_info, st_other }
        }
        _ => SymbolFlags::None,
    }
}

fn add_undefined<'name>(
    undefined: &mut HashMap<&'name str, SymbolId>,
    output: &mut Object<'_>,
    symbol: &object::Symbol<'_, '_>,
    name: &'name str,
) -> SymbolId {
    *undefined.entry(name).or_insert_with(|| {
        output.add_symbol(Symbol {
            name: name.as_bytes().to_vec(),
            value: 0,
            size: 0,
            kind: symbol.kind(),
            scope: SymbolScope::Unknown,
            weak: symbol.is_weak(),
            section: OutputSymbolSection::Undefined,
            flags: output_symbol_flags(symbol),
        })
    })
}

pub fn merge_builtins(
    program: &[u8],
    builtins: &[u8],
) -> Result<Option<Vec<u8>>, SbpfLinkerError> {
    let program_object = File::parse(program)?;
    let builtins_object = File::parse(builtins)?;

    if builtins_object.format() != BinaryFormat::Elf
        || builtins_object.architecture() != Architecture::Bpf
        || builtins_object.kind() != ObjectKind::Relocatable
        || !builtins_object.is_64()
        || !builtins_object.is_little_endian()
    {
        return Err(SbpfLinkerError::BuiltinsMergeError(
            "the builtins object must be a little-endian 64-bit BPF relocatable ELF"
                .to_owned(),
        ));
    }

    let mut program_names = HashSet::new();
    let mut program_undefined = Vec::new();

    for symbol in program_object.symbols() {
        let name = symbol.name()?;
        if name.is_empty() {
            continue;
        }
        if symbol.is_undefined() {
            program_undefined.push((symbol.index(), name));
        } else {
            program_names.insert(name);
        }
    }

    let mut builtin_definitions = HashMap::new();

    for symbol in builtins_object.symbols() {
        if symbol.is_definition() && symbol.is_global() {
            builtin_definitions.insert(symbol.name()?, symbol.index());
        }
    }

    if !program_undefined
        .iter()
        .any(|(_, name)| builtin_definitions.contains_key(name))
    {
        return Ok(None);
    }

    if let Some((_, name)) = program_undefined.iter().find(|(_, name)| {
        WIDE_RET_BUILTINS.contains(name)
            && builtin_definitions.contains_key(name)
    }) {
        // @note BPF convention mandates that wide returns spill into r2. LLVM defines this properly
        // for __int128 builtins, but gcc's current behavior is to spill into r1, hence the mismatch and reject
        //
        // in practice you only ever hit this path if you're relinking an object compiled with gcc anyway
        return Err(SbpfLinkerError::BuiltinsMergeError(format!(
            "program calls {name}: temporarily unsupported until toolchains agree on wide ret conventions"
        )));
    }

    let mut output =
        Object::new(BinaryFormat::Elf, Architecture::Bpf, Endianness::Little);

    let mut program_input = Input {
        object: &program_object,
        sections: HashMap::new(),
        symbols: HashMap::new(),
    };

    program_input.copy_sections(&mut output, |_, kind| {
        matches!(
            kind,
            SectionKind::Text
                | SectionKind::Data
                | SectionKind::ReadOnlyData
                | SectionKind::ReadOnlyDataWithRel
                | SectionKind::ReadOnlyString
                | SectionKind::UninitializedData
                | SectionKind::Debug
                | SectionKind::DebugString
        )
    })?;

    let mut builtins_input = Input {
        object: &builtins_object,
        sections: HashMap::new(),
        symbols: HashMap::new(),
    };

    builtins_input.copy_sections(&mut output, |name, _| {
        name.starts_with(".text")
            || name.starts_with(".rodata")
            || name.starts_with(".data.rel.ro")
    })?;

    program_input.copy_defined_symbols(&mut output, |_| None)?;

    // a builtins symbol cant share a name with anything the program defines
    builtins_input.copy_defined_symbols(&mut output, |name| {
        program_names
            .contains(name)
            .then(|| format!(".__sbpf_builtins.{name}"))
    })?;

    // bind whatever is still undefined
    //
    // the program's references go to a builtin where available, rest stay undefined to be
    // bound to syscalls or reported by the assembler
    let mut undefined = HashMap::new();

    for (index, name) in &program_undefined {
        let id = if let Some(builtin) = builtin_definitions.get(name) {
            builtins_input.symbols[builtin]
        } else {
            let symbol = program_object.symbol_by_index(*index)?;
            add_undefined(&mut undefined, &mut output, &symbol, name)
        };
        program_input.symbols.insert(*index, id);
    }

    for symbol in builtins_object.symbols() {
        let name = symbol.name()?;
        if symbol.is_undefined() && !name.is_empty() {
            let id = add_undefined(&mut undefined, &mut output, &symbol, name);
            builtins_input.symbols.insert(symbol.index(), id);
        }
    }

    program_input.copy_relocations(&mut output, "program")?;
    builtins_input.copy_relocations(&mut output, "builtins")?;

    output.write().map(Some).map_err(|error| {
        SbpfLinkerError::BuiltinsMergeError(error.to_string())
    })
}
