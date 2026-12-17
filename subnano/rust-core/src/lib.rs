// First rewritten Zword path: decode one x86-64 PE function to C-like text.
// The source is intentionally small; this branch expands it one checked path
// at a time against the recompile-and-compare gate.
use anyhow::{Context, Result, bail, ensure};
use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::{ffi::CStr, fs, os::raw::c_char, path::Path};

struct Section {
    virtual_address: u32,
    virtual_size: u32,
    raw_size: u32,
    raw_offset: u32,
}

struct Pe {
    bytes: Vec<u8>,
    image_base: u64,
    sections: Vec<Section>,
    export_directory: Option<(u32, u32)>,
}

fn u16_at(bytes: &[u8], offset: usize) -> Result<u16> {
    let b = bytes.get(offset..offset + 2).context("truncated PE")?;
    Ok(u16::from_le_bytes([b[0], b[1]]))
}
fn u32_at(bytes: &[u8], offset: usize) -> Result<u32> {
    let b = bytes.get(offset..offset + 4).context("truncated PE")?;
    Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn u64_at(bytes: &[u8], offset: usize) -> Result<u64> {
    let b = bytes.get(offset..offset + 8).context("truncated PE")?;
    Ok(u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]))
}

impl Pe {
    fn read(path: &Path) -> Result<Self> {
        let bytes = fs::read(path).with_context(|| format!("read {}", path.display()))?;
        Self::parse(bytes)
    }

    fn parse(bytes: Vec<u8>) -> Result<Self> {
        ensure!(bytes.starts_with(b"MZ"), "not a PE file");
        let pe = u32_at(&bytes, 0x3c)? as usize;
        ensure!(bytes.get(pe..pe + 4) == Some(b"PE\0\0"), "missing PE signature");
        let sections_count = u16_at(&bytes, pe + 6)? as usize;
        let optional_size = u16_at(&bytes, pe + 20)? as usize;
        let optional = pe + 24;
        ensure!(u16_at(&bytes, pe + 4)? == 0x8664, "expected AMD64");
        ensure!(optional_size >= 120 && u16_at(&bytes, optional)? == 0x20b, "expected PE32+");
        let image_base = u64_at(&bytes, optional + 24)?;
        let data_dir = optional + 112;
        let export_count = u32_at(&bytes, optional + 108)?;
        let export_directory = if export_count > 0 {
            let rva = u32_at(&bytes, data_dir)?;
            let size = u32_at(&bytes, data_dir + 4)?;
            (rva != 0 && size != 0).then_some((rva, size))
        } else {
            None
        };
        let section_table = optional + optional_size;
        let mut sections = Vec::with_capacity(sections_count);
        for index in 0..sections_count {
            let at = section_table + index * 40;
            sections.push(Section {
                virtual_size: u32_at(&bytes, at + 8)?,
                virtual_address: u32_at(&bytes, at + 12)?,
                raw_size: u32_at(&bytes, at + 16)?,
                raw_offset: u32_at(&bytes, at + 20)?,
            });
        }
        Ok(Self { bytes, image_base, sections, export_directory })
    }

    fn rva_to_offset(&self, rva: u32) -> Result<usize> {
        for section in &self.sections {
            let span = section.virtual_size.max(section.raw_size);
            if rva >= section.virtual_address && rva - section.virtual_address < span {
                let delta = rva - section.virtual_address;
                ensure!(delta < section.raw_size, "RVA 0x{rva:x} is not file-backed");
                let offset = section.raw_offset as usize + delta as usize;
                ensure!(offset < self.bytes.len(), "RVA outside file");
                return Ok(offset);
            }
        }
        bail!("RVA 0x{rva:x} is outside PE sections")
    }

    fn export(&self, name: &str) -> Result<u32> {
        let (directory_rva, directory_size) = self.export_directory.context("PE has no export directory")?;
        let directory = self.rva_to_offset(directory_rva)?;
        let names_count = u32_at(&self.bytes, directory + 24)? as usize;
        let functions = u32_at(&self.bytes, directory + 28)?;
        let names = u32_at(&self.bytes, directory + 32)?;
        let ordinals = u32_at(&self.bytes, directory + 36)?;
        for index in 0..names_count {
            let name_rva = u32_at(&self.bytes, self.rva_to_offset(names)? + index * 4)?;
            let name_at = self.rva_to_offset(name_rva)?;
            let end = self.bytes[name_at..].iter().position(|b| *b == 0)
                .map(|n| name_at + n).unwrap_or(name_at);
            if &self.bytes[name_at..end] == name.as_bytes() {
                let ordinal = u16_at(&self.bytes, self.rva_to_offset(ordinals)? + index * 2)? as usize;
                ensure!(ordinal < u32_at(&self.bytes, directory + 20)? as usize, "bad ordinal");
                let rva = u32_at(&self.bytes, self.rva_to_offset(functions)? + ordinal * 4)?;
                ensure!(rva != 0 && (rva < directory_rva || rva - directory_rva >= directory_size),
                        "not a local function");
                return Ok(rva);
            }
        }
        bail!("export {name} not found")
    }

    fn read_code(&self, rva: u32) -> Result<(u64, Vec<u8>)> {
        let offset = self.rva_to_offset(rva)?;
        let end = self.sections.iter().filter_map(|s| {
            let start = s.raw_offset as usize;
            let finish = start + s.raw_size as usize;
            (offset >= start && offset < finish).then_some(finish)
        }).min().unwrap_or(self.bytes.len());
        Ok((self.image_base.checked_add(rva as u64).context("invalid address")?, self.bytes[offset..end.min(self.bytes.len())].to_vec()))
    }
}

fn reg_info(register: Register) -> Option<(&'static str, u32)> {
    let info = match register {
        Register::RAX | Register::EAX => ("rax", if register == Register::RAX { 64 } else { 32 }),
        Register::RBX | Register::EBX => ("rbx", if register == Register::RBX { 64 } else { 32 }),
        Register::RCX | Register::ECX => ("rcx", if register == Register::RCX { 64 } else { 32 }),
        Register::RDX | Register::EDX => ("rdx", if register == Register::RDX { 64 } else { 32 }),
        Register::RSI | Register::ESI => ("rsi", if register == Register::RSI { 64 } else { 32 }),
        Register::RDI | Register::EDI => ("rdi", if register == Register::RDI { 64 } else { 32 }),
        Register::RBP | Register::EBP => ("rbp", if register == Register::RBP { 64 } else { 32 }),
        Register::RSP | Register::ESP => ("rsp", if register == Register::RSP { 64 } else { 32 }),
        Register::R8 | Register::R8D => ("r8", if register == Register::R8 { 64 } else { 32 }),
        Register::R9 | Register::R9D => ("r9", if register == Register::R9 { 64 } else { 32 }),
        Register::R10 | Register::R10D => ("r10", if register == Register::R10 { 64 } else { 32 }),
        Register::R11 | Register::R11D => ("r11", if register == Register::R11 { 64 } else { 32 }),
        Register::R12 | Register::R12D => ("r12", if register == Register::R12 { 64 } else { 32 }),
        Register::R13 | Register::R13D => ("r13", if register == Register::R13 { 64 } else { 32 }),
        Register::R14 | Register::R14D => ("r14", if register == Register::R14 { 64 } else { 32 }),
        Register::R15 | Register::R15D => ("r15", if register == Register::R15 { 64 } else { 32 }),
        _ => return None,
    };
    Some(info)
}

fn read_reg(instr: &Instruction, operand: u32) -> Result<(&'static str, u32)> {
    let register = instr.op_register(operand);
    Ok(reg_info(register).with_context(|| format!("unsupported register {register:?} at {:#x}", instr.ip()))?)
}

fn reg_expr(instr: &Instruction, operand: u32) -> Result<String> {
    let (name, bits) = read_reg(instr, operand)?;
    Ok(if bits == 64 { name.to_owned() } else { format!("(uint32_t){name}") })
}

fn set_reg(name: &str, bits: u32, expr: &str) -> String {
    match bits {
        64 => format!("{name} = {expr};"),
        32 => format!("{name} = (uint64_t)(uint32_t)({expr});"),
        _ => format!("{name} = (uint64_t)(uint32_t)({expr});"),
    }
}

fn memory_address(instr: &Instruction) -> Result<String> {
    let base = instr.memory_base();
    let index = instr.memory_index();
    let scale = instr.memory_index_scale();
    let disp = instr.memory_displacement64();
    let mut terms = Vec::new();
    if base != Register::None {
        let (name, _) = reg_info(base).context("unsupported memory base")?;
        terms.push(format!("(uint64_t){name}"));
    }
    if index != Register::None {
        let (name, _) = reg_info(index).context("unsupported memory index")?;
        terms.push(format!("(uint64_t){name} * {scale}ULL"));
    }
    if disp != 0 {
        terms.push(format!("{}ULL", disp));
    }
    if terms.is_empty() {
        terms.push("0ULL".to_owned());
    }
    Ok(format!("({})", terms.join(" + ")))
}

fn operand_expr(instr: &Instruction, operand: u32) -> Result<String> {
    match instr.op_kind(operand) {
        OpKind::Register => reg_expr(instr, operand),
        OpKind::Immediate8 | OpKind::Immediate16 | OpKind::Immediate32 | OpKind::Immediate64
        | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64
        | OpKind::Immediate32to64 => {
            let value = instr.immediate(operand);
            Ok(format!("0x{value:x}ULL"))
        }
        OpKind::Memory => {
            let address = memory_address(instr)?;
            let bits = instr.memory_size().size() * 8;
            let ty = match bits {
                8 => "uint8_t", 16 => "uint16_t", 32 => "uint32_t", 64 => "uint64_t",
                _ => bail!("unsupported memory read width {bits}"),
            };
            Ok(format!("(*(const {ty} *)(uintptr_t){address})"))
        }
        other => bail!("unsupported operand kind {other:?} at {:#x}", instr.ip()),
    }
}

#[derive(Clone)]
enum Flags {
    None,
    Zero { name: &'static str, bits: u32 },
    Test { expr: String, bits: u32 },
    Compare { left: String, right: String, bits: u32 },
}

fn condition(flags: &Flags, mnemonic: Mnemonic) -> Result<String> {
    let signed = |value: &str, bits: u32| match bits {
        32 => format!("(int32_t)({value})"),
        64 => format!("(int64_t)({value})"),
        _ => format!("(int32_t)({value})"),
    };
    let kind = match mnemonic {
        Mnemonic::Je => "eq", Mnemonic::Jne => "ne",
        Mnemonic::Jl => "l", Mnemonic::Jle => "le",
        Mnemonic::Jg => "g", Mnemonic::Jge => "ge",
        Mnemonic::Ja => "a", Mnemonic::Jae => "ae",
        Mnemonic::Jb => "b", Mnemonic::Jbe => "be",
        _ => bail!("unsupported condition {mnemonic:?}"),
    };
    Ok(match flags {
        Flags::None => bail!("conditional branch without flags"),
        Flags::Zero { name, bits } => {
            let value = if *bits == 64 { (*name).to_owned() } else { format!("(uint32_t){name}") };
            match kind {
                "eq" => format!("({value} == 0)"),
                "ne" => format!("({value} != 0)"),
                _ => bail!("zero flag does not carry {kind}"),
            }
        }
        Flags::Test { expr, .. } => match kind {
            "eq" => format!("(({expr}) == 0)"),
            "ne" => format!("(({expr}) != 0)"),
            _ => bail!("test flag does not carry {kind}"),
        },
        Flags::Compare { left, right, bits } => match kind {
            "eq" => format!("({left} == {right})"),
            "ne" => format!("({left} != {right})"),
            "l" => format!("({} < {})", signed(left, *bits), signed(right, *bits)),
            "le" => format!("({} <= {})", signed(left, *bits), signed(right, *bits)),
            "g" => format!("({} > {})", signed(left, *bits), signed(right, *bits)),
            "ge" => format!("({} >= {})", signed(left, *bits), signed(right, *bits)),
            "a" => format!("({left} > {right})"),
            "ae" => format!("({left} >= {right})"),
            "b" => format!("({left} < {right})"),
            "be" => format!("({left} <= {right})"),
            _ => unreachable!(),
        },
    })
}

fn compile_function(name: &str, code: &[u8], ip: u64) -> Result<String> {
    let mut decoder = Decoder::with_ip(64, code, ip, DecoderOptions::NONE);
    let mut instructions = Vec::new();
    while decoder.can_decode() {
        let instr = decoder.decode();
        if instr.is_invalid() || instr.mnemonic() == Mnemonic::Int3 {
            break;
        }
        instructions.push(instr);
        if instructions.len() > 100_000 {
            bail!("function is too large for the first rewrite path");
        }
    }
    ensure!(instructions.last().is_some_and(|i| i.mnemonic() == Mnemonic::Ret),
            "incomplete function {name}");
    let mut targets = Vec::new();
    for instr in &instructions {
        if matches!(instr.flow_control(), FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch) {
            let target = instr.near_branch_target();
            ensure!(instructions.binary_search_by_key(&target, |i| i.ip()).is_ok(),
                    "unresolved branch target");
            targets.push(target);
        }
    }
    targets.sort_unstable();
    let mut out = String::new();
    out.push_str(&format!(
        "uint64_t {name}(uint64_t rcx, uint64_t rdx, uint64_t r8, uint64_t r9) {{\n"
    ));
    out.push_str("    uint64_t rax = 0, rbx = 0, rsi = 0, rdi = 0, rbp = 0, rsp = 0;\n");
    out.push_str("    uint64_t r10 = 0, r11 = 0, r12 = 0, r13 = 0, r14 = 0, r15 = 0;\n");
    let mut flags = Flags::None;
    for instr in &instructions {
        let address = instr.ip();
        if targets.binary_search(&address).is_ok() {
            out.push_str(&format!("L_{address:x}:\n"));
        }
        match instr.mnemonic() {
            Mnemonic::Nop => {}
            Mnemonic::Ret => {
                out.push_str("    return rax;\n");
            }
            Mnemonic::Mov => {
                let dest = instr.op0_kind();
                let src = instr.op1_kind();
                if dest == OpKind::Register {
                    let (name, bits) = read_reg(instr, 0)?;
                    let expr = operand_expr(instr, 1)?;
                    let adjusted = if bits == 32 && src == OpKind::Immediate32to64 {
                        format!("(uint32_t){expr}")
                    } else if bits == 32 {
                        format!("(uint32_t)({expr})")
                    } else { expr };
                    out.push_str(&format!("    {}\n", set_reg(name, bits, &adjusted)));
                } else if dest == OpKind::Memory {
                    let address = memory_address(instr)?;
                    let bits = instr.memory_size().size() * 8;
                    let ty = match bits {
                        8 => "uint8_t", 16 => "uint16_t", 32 => "uint32_t", 64 => "uint64_t",
                        _ => bail!("unsupported memory store width {bits}"),
                    };
                    let expr = operand_expr(instr, 1)?;
                    out.push_str(&format!(
                        "    *({ty} *)(uintptr_t)({address}) = ({ty})({expr});\n"
                    ));
                } else {
                    bail!("unsupported mov at {address:#x}");
                }
            }
            Mnemonic::Lea => {
                let (name, bits) = read_reg(instr, 0)?;
                let address = memory_address(instr)?;
                let expr = if bits == 32 {
                    format!("(uint32_t)({address})")
                } else {
                    address
                };
                out.push_str(&format!("    {}\n", set_reg(name, bits, &expr)));
            }
            Mnemonic::Xor => {
                let (name, bits) = read_reg(instr, 0)?;
                let left = reg_expr(instr, 0)?;
                let right = operand_expr(instr, 1)?;
                let expr = if bits == 32 {
                    format!("(uint32_t)({left} ^ {right})")
                } else {
                    format!("({left} ^ {right})")
                };
                out.push_str(&format!("    {}\n", set_reg(name, bits, &expr)));
                flags = Flags::Zero { name, bits };
            }
            Mnemonic::Test | Mnemonic::Cmp => {
                let left = operand_expr(instr, 0)?;
                let (_, bits) = if instr.op0_kind() == OpKind::Register {
                    read_reg(instr, 0)?
                } else { ("", instr.memory_size().size() as u32 * 8) };
                let right = operand_expr(instr, 1)?;
                flags = if instr.mnemonic() == Mnemonic::Test {
                    Flags::Test { expr: format!("({left}) & ({right})"), bits }
                } else {
                    Flags::Compare { left, right, bits }
                };
            }
            Mnemonic::Add | Mnemonic::Sub => {
                let (name, bits) = read_reg(instr, 0)?;
                let left = reg_expr(instr, 0)?;
                let right = operand_expr(instr, 1)?;
                let op = if instr.mnemonic() == Mnemonic::Add { "+" } else { "-" };
                let expr = if bits == 32 {
                    format!("(uint32_t)((uint32_t)({left}) {op} (uint32_t)({right}))")
                } else {
                    format!("({left} {op} {right})")
                };
                out.push_str(&format!("    {}\n", set_reg(name, bits, &expr)));
                flags = Flags::Zero { name, bits };
            }
            Mnemonic::Inc | Mnemonic::Dec => {
                let (name, bits) = read_reg(instr, 0)?;
                let left = reg_expr(instr, 0)?;
                let op = if instr.mnemonic() == Mnemonic::Inc { "+" } else { "-" };
                let expr = if bits == 32 {
                    format!("(uint32_t)((uint32_t)({left}) {op} 1u)")
                } else {
                    format!("({left} {op} 1ULL)")
                };
                out.push_str(&format!("    {}\n", set_reg(name, bits, &expr)));
                flags = Flags::Zero { name, bits };
            }
            Mnemonic::Imul => {
                let (name, bits) = read_reg(instr, 0)?;
                ensure!(instr.op_count() == 3, "only three-operand imul is supported");
                let left = operand_expr(instr, 1)?;
                let right = operand_expr(instr, 2)?;
                let expr = if bits == 32 {
                    format!("(uint32_t)((uint32_t)({left}) * (uint32_t)({right}))")
                } else {
                    format!("({left} * {right})")
                };
                out.push_str(&format!("    {}\n", set_reg(name, bits, &expr)));
            }
            Mnemonic::Jmp => {
                out.push_str(&format!("    goto L_{:x};\n", instr.near_branch_target()));
            }
            Mnemonic::Je | Mnemonic::Jne | Mnemonic::Jl | Mnemonic::Jle | Mnemonic::Jg
            | Mnemonic::Jge | Mnemonic::Ja | Mnemonic::Jae | Mnemonic::Jb | Mnemonic::Jbe => {
                let cond = condition(&flags, instr.mnemonic())?;
                out.push_str(&format!("    if ({cond}) goto L_{:x};\n", instr.near_branch_target()));
            }
            Mnemonic::Cmove | Mnemonic::Cmovne | Mnemonic::Cmovl | Mnemonic::Cmovle
            | Mnemonic::Cmovg | Mnemonic::Cmovge => {
                let (name, bits) = read_reg(instr, 0)?;
                let source = operand_expr(instr, 1)?;
                let branch = match instr.mnemonic() {
                    Mnemonic::Cmove => Mnemonic::Je,
                    Mnemonic::Cmovne => Mnemonic::Jne,
                    Mnemonic::Cmovl => Mnemonic::Jl,
                    Mnemonic::Cmovle => Mnemonic::Jle,
                    Mnemonic::Cmovg => Mnemonic::Jg,
                    Mnemonic::Cmovge => Mnemonic::Jge,
                    _ => unreachable!(),
                };
                let cond = condition(&flags, branch)?;
                let adjusted = if bits == 32 { format!("(uint32_t)({source})") } else { source };
                out.push_str(&format!("    if ({cond}) {{ {} }}\n", set_reg(name, bits, &adjusted)));
            }
            other => bail!("unsupported instruction {other:?} at {address:#x}"),
        }
    }
    out.push_str("}\n");
    Ok(out)
}

pub fn decompile_text(path: &str, function: &str) -> Result<String> {
    decompile_parsed(Pe::read(Path::new(path))?, function)
}

fn decompile_parsed(pe: Pe, function: &str) -> Result<String> {
    let rva = pe.export(function)?;
    let (ip, code) = pe.read_code(rva)?;
    compile_function(function, &code, ip)
}

/// C ABI entry point used by the SubNano Ultra hybrid executable.
/// Writes a NUL-terminated C string and returns its byte length, or -1.
#[no_mangle]
pub extern "C" fn subnano_rust_decompile(
    path: *const c_char,
    function: *const c_char,
    out: *mut u8,
    cap: usize,
) -> i32 {
    if path.is_null() || function.is_null() || out.is_null() || cap == 0 {
        return -1;
    }
    // SAFETY: callers pass NUL-terminated strings and a writable buffer of `cap` bytes.
    let (path_text, function_text) = unsafe {
        let Ok(path) = CStr::from_ptr(path).to_str() else { return -1 };
        let Ok(function) = CStr::from_ptr(function).to_str() else { return -1 };
        (path.to_owned(), function.to_owned())
    };
    let Ok(text) = decompile_text(&path_text, &function_text) else { return -1 };
    let bytes = text.as_bytes();
    if bytes.len() + 1 > cap {
        return -1;
    }
    // SAFETY: capacity was checked above and the ranges do not overlap.
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out, bytes.len());
        *out.add(bytes.len()) = 0;
    }
    i32::try_from(bytes.len()).unwrap_or(-1)
}

#[cfg(feature = "verified-store-test")]
/// Test bridge used only with immutable memory retained by the verified C++ reader.
///
/// # Safety
/// Input points to len readable bytes and name is NUL-terminated. Output is
/// writable for cap bytes; the memory regions do not overlap.
#[no_mangle]
pub unsafe extern "C" fn subnano_rust_test_verified(
    input: *const u8, len: usize, name: *const c_char, output: *mut u8, cap: usize
) -> i32 {
    if input.is_null() || name.is_null() || output.is_null() || len > 104857600 || cap == 0 {
        return -1;
    }
    let Ok(name) = (unsafe { CStr::from_ptr(name) }).to_str() else { return -1 };
    let Ok(text) = Pe::parse(unsafe { std::slice::from_raw_parts(input,len) }.to_vec())
        .and_then(|pe| decompile_parsed(pe,name)) else { return -1 };
    if text.len() >= cap || text.len() > i32::MAX as usize { return -1; }
    unsafe {
        std::ptr::copy_nonoverlapping(text.as_ptr(),output,text.len());
        *output.add(text.len())=0;
    }
    text.len() as i32
}
