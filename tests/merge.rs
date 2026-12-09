#![allow(unused_crate_dependencies, reason = "used in test harness")]

use object::write::{Object, Relocation, SectionId, Symbol, SymbolSection};
use object::{
    Architecture, BinaryFormat, Endianness, RelocationFlags, SectionKind,
    SymbolFlags, SymbolKind, SymbolScope, elf,
};
use sbpf_assembler::{OptimizationConfig, SbpfArch, astnode::ASTNode};
use sbpf_linker::{
    ProgramOptions, SbpfLinkerError, byteparser::parse_bytecode,
    merge::merge_builtins,
};

const DEFAULT_STACK_FRAME_SIZE: i32 = 4096;
const CALL_INSTRUCTION: [u8; 8] = [0x85, 0x10, 0, 0, 0xff, 0xff, 0xff, 0xff];
const EXIT_INSTRUCTION: [u8; 8] = [0x95, 0, 0, 0, 0, 0, 0, 0];

struct TestObject {
    object: Object<'static>,
    text: SectionId,
    size: u64,
}

impl TestObject {
    fn new() -> Self {
        let mut object = Object::new(
            BinaryFormat::Elf,
            Architecture::Bpf,
            Endianness::Little,
        );

        let text = object.add_section(
            Vec::new(),
            b".text".to_vec(),
            SectionKind::Text,
        );

        Self { object, text, size: 0 }
    }

    fn function(mut self, name: &str, global: bool, callees: &[&str]) -> Self {
        let start = self.size;

        for callee in callees {
            let symbol = self.object.add_symbol(Symbol {
                name: callee.as_bytes().to_vec(),
                value: 0,
                size: 0,
                kind: SymbolKind::Text,
                scope: SymbolScope::Unknown,
                weak: false,
                section: SymbolSection::Undefined,
                flags: SymbolFlags::None,
            });
            let offset = self.object.append_section_data(
                self.text,
                &CALL_INSTRUCTION,
                8,
            );
            self.object
                .add_relocation(
                    self.text,
                    Relocation {
                        offset,
                        symbol,
                        addend: 0,
                        flags: RelocationFlags::Elf {
                            r_type: elf::R_BPF_64_32,
                        },
                    },
                )
                .expect("failed to add call relocation");
        }

        self.object.append_section_data(self.text, &EXIT_INSTRUCTION, 8);
        self.size = start + (callees.len() as u64 + 1) * 8;

        self.object.add_symbol(Symbol {
            name: name.as_bytes().to_vec(),
            value: start,
            size: self.size - start,
            kind: SymbolKind::Text,
            scope: if global {
                SymbolScope::Linkage
            } else {
                SymbolScope::Compilation
            },
            weak: false,
            section: SymbolSection::Section(self.text),
            flags: SymbolFlags::None,
        });

        self
    }

    fn write(self) -> Vec<u8> {
        self.object.write().expect("failed to write object")
    }
}

fn builtins() -> Vec<u8> {
    TestObject::new()
        .function("helper", false, &[])
        .function("memcmp", true, &[])
        .function("__lshrdi3", true, &[])
        .function("__multi3", true, &[])
        .write()
}

fn labels(object: &[u8]) -> Result<Vec<String>, Vec<SbpfLinkerError>> {
    let program = parse_bytecode(
        object,
        ProgramOptions::new(
            OptimizationConfig::disabled(),
            SbpfArch::V0,
            DEFAULT_STACK_FRAME_SIZE,
        ),
    )?;

    Ok(program
        .code_section
        .get_nodes()
        .iter()
        .filter_map(|node| match node {
            ASTNode::Label { label, .. } => Some(label.name.clone()),
            _ => None,
        })
        .collect())
}

#[test]
fn merge_skipped() {
    let program =
        TestObject::new().function("entrypoint", true, &["sol_log_"]).write();

    assert!(
        merge_builtins(&program, &builtins()).expect("merge failed").is_none()
    );
}

#[test]
fn merge_resolves_undefined_builtins() {
    let program = TestObject::new()
        .function("entrypoint", true, &["memcmp", "sol_log_"])
        .write();

    assert!(labels(&program).is_err(), "memcmp should be unresolved");

    let merged = merge_builtins(&program, &builtins())
        .expect("merge failed")
        .expect("the program needs memcmp");

    assert_eq!(
        labels(&merged).expect("merged program should link"),
        ["entrypoint", "helper", "memcmp", "__lshrdi3", "__multi3"]
    );
}

#[test]
fn merge_rejects_wide_ret_builtins() {
    let program =
        TestObject::new().function("entrypoint", true, &["__multi3"]).write();

    let Err(SbpfLinkerError::BuiltinsMergeError(detail)) =
        merge_builtins(&program, &builtins())
    else {
        panic!("a call to the LLVM-built __multi3 should be rejected");
    };

    assert!(detail.contains("__multi3"), "{detail}");
}

#[test]
fn merge_keeps_program_defs() {
    let program = TestObject::new()
        .function("helper", false, &[])
        .function("memcmp", true, &[])
        .function("entrypoint", true, &["memcmp", "__lshrdi3"])
        .write();

    let merged = merge_builtins(&program, &builtins())
        .expect("merge failed")
        .expect("the program needs __lshrdi3");

    assert_eq!(
        labels(&merged).expect("merged program should link"),
        [
            "helper",
            "memcmp",
            "entrypoint",
            ".__sbpf_builtins.helper",
            ".__sbpf_builtins.memcmp",
            "__lshrdi3",
            "__multi3"
        ]
    );
}

#[test]
fn merge_rejects_builtins_object_for_another_arch() {
    let program =
        TestObject::new().function("entrypoint", true, &["memcmp"]).write();

    let mut other = Object::new(
        BinaryFormat::Elf,
        Architecture::X86_64,
        Endianness::Little,
    );

    other.add_section(Vec::new(), b".text".to_vec(), SectionKind::Text);
    let other = other.write().expect("failed to write object");

    assert!(matches!(
        merge_builtins(&program, &other),
        Err(SbpfLinkerError::BuiltinsMergeError(_))
    ));
}
