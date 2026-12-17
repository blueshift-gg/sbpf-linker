use std::str::FromStr;

use sbpf_common::{OpcodeTable, opcode::Opcode, optype::OperationType};

/// Register width of an LLVM inline-asm constraint slot.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RegWidth {
    R64,
    R32,
}

struct Translator(Vec<Option<RegWidth>>);

/// Translates sBPF inline-assembly template to LLVM BPF dialect.
pub(crate) fn translate_inline_asm(
    asm: &str,
    constraints: &str,
) -> Option<String> {
    Translator::from_constraints(constraints).translate(asm)
}

impl Translator {
    fn from_constraints(constraints: &str) -> Self {
        let mut regs = Vec::new();
        for raw in constraints.split(',') {
            let c = raw.trim_start_matches(['=', '&', '+']);
            let width = match c {
                "r" => Some(RegWidth::R64),
                "w" => Some(RegWidth::R32),
                _ => c.parse::<usize>().ok().and_then(|i| *regs.get(i)?),
            };
            regs.push(width);
        }
        Self(regs)
    }

    fn translate(&self, asm: &str) -> Option<String> {
        let mut out = Vec::new();
        let mut translated = false;

        for raw_line in asm.split('\n') {
            match self.translate_line(raw_line) {
                Some(line) => {
                    translated = true;
                    out.push(line);
                }
                None => out.push(raw_line.to_string()),
            }
        }

        translated.then(|| out.join("\n"))
    }

    fn translate_line(&self, raw_line: &str) -> Option<String> {
        let (labels, rest) =
            self.peel_labels(strip_comment(raw_line).trim())?;

        let stmt = self.translate_instruction(rest)?;
        Some(if labels.is_empty() {
            stmt
        } else {
            format!("{} {stmt}", labels.join(" "))
        })
    }

    /// Peels zero or more leading labels off a trimmed line.
    /// Returns `None` if a leading label token is malformed.
    fn peel_labels<'a>(
        &self,
        mut s: &'a str,
    ) -> Option<(Vec<&'a str>, &'a str)> {
        let mut labels = Vec::new();
        loop {
            let end = scan_word_end(s, 0)?;
            if s.as_bytes().get(end) != Some(&b':') {
                break;
            }
            let name = &s[..end];
            if !(is_numeric_label(name) || self.is_symbol(name)) {
                return None;
            }
            labels.push(&s[..=end]);
            s = s[end + 1..].trim_start();
        }
        Some((labels, s))
    }

    /// Translates a single sBPF instruction into LLVM BPF dialect.
    fn translate_instruction(&self, line: &str) -> Option<String> {
        let (mnemonic, operands_str) = match line.find(char::is_whitespace) {
            Some(idx) => (&line[..idx], line[idx..].trim()),
            None => (line, ""),
        };

        // `Opcode::from_str` is case-insensitive; sBPF mnemonics are lowercase.
        if mnemonic.bytes().any(|b| b.is_ascii_uppercase()) {
            return None;
        }

        // Endian instructions (`be16`..`le64`) are distinct mnemonics in sBPF
        // assembly; `Opcode::from_str` matches only bare `"be"`/`"le"`, which
        // are rejected in the match below.
        if matches!(
            mnemonic,
            "be16" | "be32" | "be64" | "le16" | "le32" | "le64"
        ) {
            let [dst] = split_operands(operands_str)?;
            return self
                .is_reg64(dst)
                .then(|| format!("{dst} = {mnemonic} {dst}"));
        }

        let opcode = Opcode::from_str(mnemonic).ok()?;
        match opcode.group() {
            // These instructions share their syntax with LLVM, where a
            // semicolon can introduce another instruction on the same line.
            OperationType::Exit
            | OperationType::CallImmediate
            | OperationType::CallRegister => None,
            OperationType::LoadImmediate => {
                let [dst, imm] = split_operands(operands_str)?;
                self.is_reg64(dst).then_some(())?;
                Some(format!("{dst} = {} ll", self.normalize_value(imm)?))
            }
            OperationType::LoadMemory => {
                let size = opcode.to_size()?;
                let [dst, mem] = split_operands(operands_str)?;
                self.is_mem_value_reg(dst, size).then_some(())?;
                let mem = self.normalize_mem_ref(mem)?;
                Some(format!("{dst} = *({size} *)({mem})"))
            }
            OperationType::StoreImmediate => {
                let size = opcode.to_size()?;
                let [mem, imm] = split_operands(operands_str)?;
                let mem = self.normalize_mem_ref(mem)?;
                let imm = self.normalize_value(imm)?;
                Some(format!("*({size} *)({mem}) = {imm}"))
            }
            OperationType::StoreRegister => {
                let size = opcode.to_size()?;
                let [mem, src] = split_operands(operands_str)?;
                let mem = self.normalize_mem_ref(mem)?;
                self.is_mem_value_reg(src, size)
                    .then(|| format!("*({size} *)({mem}) = {src}"))
            }
            OperationType::BinaryImmediate => {
                let op = opcode.to_operator()?;
                let [dst, rhs] = split_operands(operands_str)?;
                let is_32 = opcode.is_32bit();
                let dst = self.parse_reg(dst, is_32)?;
                let rhs = self.parse_reg_or_value(rhs, is_32)?;
                Some(format!("{dst} {op} {rhs}"))
            }
            OperationType::Unary => {
                let [dst] = split_operands(operands_str)?;
                let dst = self.parse_reg(dst, opcode.is_32bit())?;
                Some(format!("{dst} = -{dst}"))
            }
            OperationType::Jump => {
                let [target] = split_operands(operands_str)?;
                Some(format!("goto {}", self.normalize_jump_target(target)?))
            }
            OperationType::JumpImmediate | OperationType::Jump32Immediate => {
                let op = opcode.to_operator()?;
                let [dst, rhs, target] = split_operands(operands_str)?;
                let is_32 = opcode.is_32bit();
                let dst = self.parse_reg(dst, is_32)?;
                let rhs = self.parse_reg_or_value(rhs, is_32)?;
                let target = self.normalize_jump_target(target)?;
                Some(format!("if {dst} {op} {rhs} goto {target}"))
            }
            // `Endian` rejects bare `"be"`/`"le"`; the `*Register` variants are
            // unreachable via `Opcode::from_str` (which maps shared mnemonics
            // to their `*Immediate` variant).
            OperationType::BinaryRegister
            | OperationType::JumpRegister
            | OperationType::Jump32Register
            | OperationType::Endian => None,
        }
    }

    fn placeholder_reg(&self, s: &str) -> Option<RegWidth> {
        if !s.starts_with('$') || advance_placeholder(s, 0) != Some(s.len()) {
            return None;
        }
        let idx =
            s[2..s.len() - 1].split(':').next()?.parse::<usize>().ok()?;
        *self.0.get(idx)?
    }

    fn is_reg64(&self, s: &str) -> bool {
        is_sbpf_reg(s) || self.placeholder_reg(s) == Some(RegWidth::R64)
    }

    fn is_mem_value_reg(&self, s: &str, size: &str) -> bool {
        self.is_reg64(s)
            || (size != "u64"
                && self.placeholder_reg(s) == Some(RegWidth::R32))
    }

    /// Validates a non-register symbol or non-register placeholder token.
    fn is_symbol(&self, s: &str) -> bool {
        let bytes = s.as_bytes();
        let is_reserved_reg = matches!(
            bytes,
            [b'r', b'0'..=b'9', ..]
                | [b'w', b'0'..=b'9']
                | [b'w', b'1', b'0' | b'1']
        );
        !bytes.is_empty()
            && !bytes[0].is_ascii_digit()
            && !is_reserved_reg
            && self.placeholder_reg(s).is_none()
            && scan_word_end(s, 0) == Some(s.len())
            && bytes.iter().any(|&b| b != b'.')
    }

    /// Validates a register operand for 32-bit (`wN`/`wreg`) or 64-bit
    /// (`rN`/`reg`) ALU, unary, and conditional-jump instructions, rewriting
    /// literal `rN` -> `wN` for 32-bit ops and rejecting mismatched widths.
    fn parse_reg(&self, s: &str, is_32bit: bool) -> Option<String> {
        if is_sbpf_reg(s) {
            return Some(if is_32bit {
                format!("w{}", &s[1..])
            } else {
                s.to_string()
            });
        }
        let expected = if is_32bit { RegWidth::R32 } else { RegWidth::R64 };
        (self.placeholder_reg(s) == Some(expected)).then(|| s.to_string())
    }

    fn parse_reg_or_value(&self, s: &str, is_32bit: bool) -> Option<String> {
        self.parse_reg(s, is_32bit).or_else(|| self.normalize_value(s))
    }

    /// Normalizes `[base (± off)+]` into LLVM's inner memory form
    /// (`base (± off)+`).
    fn normalize_mem_ref(&self, s: &str) -> Option<String> {
        let inner = s.strip_prefix('[')?.strip_suffix(']')?.trim();
        let sep = |c: char| matches!(c, '+' | '-') || c.is_whitespace();
        let (base, mut rest) =
            inner.split_at(inner.find(sep).unwrap_or(inner.len()));
        self.is_reg64(base).then_some(())?;

        rest = rest.trim_start();
        if rest.is_empty() {
            return None;
        }

        let mut out = base.to_string();
        while !rest.is_empty() {
            let mut neg = match rest.as_bytes()[0] {
                b'+' => false,
                b'-' => true,
                _ => return None,
            };
            rest = rest[1..].trim_start();
            let term_end = scan_signed_word_end(rest)?;
            let raw = &rest[..term_end];
            let term = if let Some(val) = parse_numeric_literal(raw) {
                if val < 0 {
                    neg = !neg;
                }
                val.unsigned_abs().to_string()
            } else if self.is_symbol(raw) {
                raw.to_string()
            } else {
                return None;
            };
            let op = if neg { '-' } else { '+' };
            out.push_str(&format!(" {op} {term}"));
            rest = rest[term_end..].trim_start();
        }
        Some(out)
    }

    /// Validates and normalizes an immediate expression with numeric, symbol,
    /// or non-register placeholder terms.
    fn normalize_value(&self, mut s: &str) -> Option<String> {
        let mut out = String::new();
        if s.starts_with('(') {
            // LLVM BPF requires an immediate to start with a literal or symbol.
            out.push_str("0 + ");
        }
        let mut expect_term = true;
        let mut depth = 0usize;

        while !s.is_empty() {
            let b = s.as_bytes()[0];
            if expect_term {
                if b == b'(' {
                    depth += 1;
                    out.push('(');
                    s = s[1..].trim_start();
                } else {
                    let end = scan_signed_word_end(s)?;
                    let term = &s[..end];
                    if let Some(value) = parse_numeric_literal(term) {
                        out.push_str(&value.to_string());
                    } else if self.is_symbol(term) {
                        out.push_str(term);
                    } else {
                        return None;
                    }
                    s = s[end..].trim_start();
                    expect_term = false;
                }
            } else if b == b')' {
                depth = depth.checked_sub(1)?;
                out.push(')');
                s = s[1..].trim_start();
            } else if matches!(b, b'+' | b'-' | b'*' | b'/') {
                out.push_str(&format!(" {} ", b as char));
                s = s[1..].trim_start();
                expect_term = true;
            } else {
                return None;
            }
        }

        (!expect_term && depth == 0).then_some(out)
    }

    /// Validates a jump target: numeric label ref (`2b`), signed
    /// numeric offset (`+1`, `-2`, `+-1`, `0x10`), placeholder (`${0:l}`), or
    /// symbol.
    fn normalize_jump_target(&self, s: &str) -> Option<String> {
        if s.strip_suffix(['f', 'b']).is_some_and(is_numeric_label)
            || self.is_symbol(s)
        {
            return Some(s.to_string());
        }
        parse_numeric_literal(s.strip_prefix('+').unwrap_or(s))
            .map(|v| v.to_string())
    }
}

/// Strips a trailing `//`, `#`, or `;` comment from a line.
fn strip_comment(line: &str) -> &str {
    let end = line
        .find([';', '#'])
        .into_iter()
        .chain(line.find("//"))
        .min()
        .unwrap_or(line.len());
    &line[..end]
}

fn split_operands<const N: usize>(s: &str) -> Option<[&str; N]> {
    let mut parts = s.split(',').map(str::trim);
    let mut out = [""; N];
    for slot in &mut out {
        *slot = parts.next().filter(|p| !p.is_empty())?;
    }
    parts.next().is_none().then_some(out)
}

fn is_sbpf_reg(s: &str) -> bool {
    matches!(s.as_bytes(), [b'r', b'0'..=b'9'] | [b'r', b'1', b'0'])
}

fn is_numeric_label(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit())
        && (s.len() == 1 || !s.starts_with('0'))
        && s.parse::<u32>().is_ok()
}

fn scan_word_end(s: &str, start: usize) -> Option<usize> {
    let bytes = s.as_bytes();
    let mut i = start;
    while i < bytes.len() {
        match bytes[i] {
            b'$' => i = advance_placeholder(s, i)?,
            b if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.') => {
                i += 1;
            }
            _ => break,
        }
    }
    Some(i)
}

fn advance_placeholder(s: &str, start: usize) -> Option<usize> {
    let after = s[start + 1..].strip_prefix('{')?;
    let close = after.find('}')?;
    let body = &after[..close];
    (!body.is_empty()
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b':')))
    .then_some(start + 2 + close + 1)
}

fn scan_signed_word_end(s: &str) -> Option<usize> {
    let start = usize::from(s.starts_with('-'));
    scan_word_end(s, start)
}

fn is_digit_groups(s: &str, is_digit: fn(&u8) -> bool) -> bool {
    s.split('_').all(|p| !p.is_empty() && p.as_bytes().iter().all(is_digit))
}

fn parse_numeric_literal(tok: &str) -> Option<i64> {
    let (neg, magnitude) = match tok.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, tok),
    };

    if let Some(hex) = magnitude.strip_prefix("0x") {
        is_digit_groups(hex, u8::is_ascii_hexdigit).then_some(())?;
        let val = u64::from_str_radix(&hex.replace('_', ""), 16).ok()? as i64;
        Some(if neg { val.wrapping_neg() } else { val })
    } else {
        is_digit_groups(magnitude, u8::is_ascii_digit).then_some(())?;
        let clean = tok.replace('_', "");
        clean.parse::<i64>().ok().or_else(|| {
            (!neg).then(|| clean.parse::<u64>().ok().map(|v| v as i64))?
        })
    }
}
