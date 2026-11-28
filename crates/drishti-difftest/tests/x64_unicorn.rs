//! x86-64 lifter + IR interpreter vs Unicorn, one instruction at a time.
//!
//! The AArch64 side is property-tested over random words; x86-64 words are
//! too sparse in the 32-bit space to sample, so this suite runs a curated
//! set covering the integer subset compilers emit at `-O2` (mov/movzx/
//! movsx/movsxd/lea/xchg/cmovcc/setcc, add/adc/sub/sbb/and/or/xor/not/neg/
//! inc/dec/imul, shl/shr/sar, cmp/test, push/pop/call, jcc, and the
//! sign-extension forms cdq/cqo/cwd/cwde/cdqe).
//!
//! Every case compares all 16 GPRs, CF/PF/ZF/SF/OF (AF is deliberately not
//! modelled), the memory bytes the IR wrote, and the next PC. Instructions
//! whose flag semantics the IR documents as approximate (`adc`, `sbb`,
//! `imul`, variable-count shifts) compare registers and memory only.

use drishti_ir::x64;
use drishti_ir::{Arch, RegId, State, Step};
use iced_x86::{Decoder, DecoderOptions, Instruction};
use unicorn_engine::RegisterX86;
use unicorn_engine::Unicorn;
use unicorn_engine::unicorn_const::{Arch as UArch, Mode, Prot};

/// Code region: 64 KiB, instruction under test at `PC`.
const CODE: u64 = 0x1000_0000;
const CODE_LEN: u64 = 0x1_0000;
const PC: u64 = CODE + 0x8000;
/// Data region: 16 KiB, pointer registers land in its middle.
const DATA: u64 = 0x4000_0000;
const DATA_LEN: u64 = 0x4000;

/// EFLAGS bits the IR models: CF(0) PF(2) ZF(6) SF(7) OF(11).
const FLAG_MASK: u64 = 0x8C5;

fn id(name: &str) -> RegId {
    Arch::X86_64.reg(name).unwrap_or(RegId(0))
}

/// Register index → Unicorn's RegisterX86.
fn ureg(n: usize) -> RegisterX86 {
    match n {
        0 => RegisterX86::RAX,
        1 => RegisterX86::RCX,
        2 => RegisterX86::RDX,
        3 => RegisterX86::RBX,
        4 => RegisterX86::RSP,
        5 => RegisterX86::RBP,
        6 => RegisterX86::RSI,
        7 => RegisterX86::RDI,
        8 => RegisterX86::R8,
        9 => RegisterX86::R9,
        10 => RegisterX86::R10,
        11 => RegisterX86::R11,
        12 => RegisterX86::R12,
        13 => RegisterX86::R13,
        14 => RegisterX86::R14,
        _ => RegisterX86::R15,
    }
}

const REG_NAMES: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

/// Deterministic byte pattern so both sides read the same memory.
fn pattern(i: usize) -> u8 {
    ((i.wrapping_mul(37).wrapping_add(11)) & 0xff) as u8
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Machine {
    regs: [u64; 16],
    flags: u64,
}

fn base_machine(mem: bool, idx: usize) -> Machine {
    let mut regs = [0u64; 16];
    if mem {
        // Every GPR points into DATA so any addressing form is valid.
        for (n, r) in regs.iter_mut().enumerate() {
            *r = DATA + 0x1000 + (n as u64) * 0x40;
        }
    } else {
        // Edge values plus a deterministic spread.
        const EDGES: [u64; 6] = [
            0,
            1,
            0x7fff_ffff_ffff_ffff,
            0x8000_0000_0000_0000,
            0xffff_ffff_ffff_ffff,
            0x1234_5678_9abc_def0,
        ];
        for (n, r) in regs.iter_mut().enumerate() {
            *r = EDGES[(idx + n) % EDGES.len()];
        }
    }
    regs[4] = DATA + 0x2000; // rsp
    Machine {
        regs,
        flags: ((idx as u64).wrapping_mul(37).wrapping_add(5)) & FLAG_MASK,
    }
}

fn seed_ir(st: &mut State, m: &Machine) {
    for (n, &v) in m.regs.iter().enumerate() {
        st.set_reg(id(REG_NAMES[n]), u128::from(v));
    }
    for (bit, name) in [(0u64, "CF"), (2, "PF"), (6, "ZF"), (7, "SF"), (11, "OF")] {
        st.set_reg(id(name), u128::from((m.flags >> bit) & 1));
    }
    for i in 0..DATA_LEN as usize {
        st.store_byte(DATA + i as u64, pattern(i));
    }
}

fn eflags(m: &Machine) -> u64 {
    m.flags
}

fn run_unicorn(bytes: &[u8], m: &Machine) -> Result<(u64, [u64; 16], u64, Vec<u8>), String> {
    let e = |x: unicorn_engine::unicorn_const::uc_error| format!("{x:?}");
    let mut uc = Unicorn::new(UArch::X86, Mode::MODE_64).map_err(e)?;
    uc.mem_map(CODE, CODE_LEN, Prot::ALL).map_err(e)?;
    uc.mem_map(DATA, DATA_LEN, Prot::ALL).map_err(e)?;
    uc.mem_write(PC, bytes).map_err(e)?;
    let mut data = vec![0u8; DATA_LEN as usize];
    for (i, b) in data.iter_mut().enumerate() {
        *b = pattern(i);
    }
    uc.mem_write(DATA, &data).map_err(e)?;
    for (n, &v) in m.regs.iter().enumerate() {
        uc.reg_write(ureg(n), v).map_err(e)?;
    }
    uc.reg_write(RegisterX86::RFLAGS, eflags(m)).map_err(e)?;
    uc.emu_start(PC, u64::MAX, 0, 1).map_err(e)?;
    let mut regs = [0u64; 16];
    for (n, r) in regs.iter_mut().enumerate() {
        *r = uc.reg_read(ureg(n)).map_err(e)?;
    }
    let flags = uc.reg_read(RegisterX86::RFLAGS).map_err(e)? & FLAG_MASK;
    let pc = uc.reg_read(RegisterX86::RIP).map_err(e)?;
    let mem = uc.mem_read_as_vec(DATA, DATA_LEN as usize).map_err(e)?;
    Ok((pc, regs, flags, mem))
}

fn run_ir(bytes: &[u8], m: &Machine) -> Result<(u64, [u64; 16], u64, Vec<u8>), String> {
    let mut dec = Decoder::with_ip(64, bytes, PC, DecoderOptions::NONE);
    let instr: Instruction = dec.decode();
    if instr.is_invalid() || instr.len() != bytes.len() {
        return Err(format!("decoder: invalid or len {}", instr.len()));
    }
    let mut insns = Vec::new();
    if let x64::Lifted::Intrinsic(c) = x64::lift(&instr, PC, &mut insns) {
        return Err(format!("not lifted ({c})"));
    }
    let mut st = State::new();
    seed_ir(&mut st, m);
    let mut next_pc = PC + bytes.len() as u64;
    for insn in &insns {
        match st.exec(insn).map_err(|e| format!("{e:?}"))? {
            Step::Next | Step::NotTaken => {}
            Step::Branch(t) | Step::Call(t) | Step::Indirect(t) => {
                next_pc = t;
                break;
            }
            Step::Return => {
                next_pc = st.reg(id("rsp")) as u64;
                break;
            }
        }
    }
    let mut regs = [0u64; 16];
    for (n, r) in regs.iter_mut().enumerate() {
        *r = st.reg(id(REG_NAMES[n])) as u64;
    }
    let flags = [(0u64, "CF"), (2, "PF"), (6, "ZF"), (7, "SF"), (11, "OF")]
        .into_iter()
        .fold(0u64, |acc, (bit, name)| {
            acc | ((st.reg(id(name)) as u64 & 1) << bit)
        });
    let mut mem = vec![0u8; DATA_LEN as usize];
    for (i, b) in mem.iter_mut().enumerate() {
        *b = pattern(i);
    }
    for (addr, b) in st.written() {
        if !(DATA..DATA + DATA_LEN).contains(&addr) {
            return Err(format!("IR wrote outside DATA: {addr:#x}"));
        }
        mem[(addr - DATA) as usize] = b;
    }
    Ok((next_pc, regs, flags, mem))
}

/// Compare one instruction. `flags_ok = false` for instructions whose flag
/// semantics the lifter documents as approximate.
fn check(name: &str, bytes: &[u8], mem: bool, flags_ok: bool, idx: usize) {
    let m = base_machine(mem, idx);
    let ir = run_ir(bytes, &m).unwrap_or_else(|e| panic!("{name}: IR: {e}"));
    let uc = run_unicorn(bytes, &m).unwrap_or_else(|e| panic!("{name}: unicorn: {e}"));
    for n in 0..16 {
        assert_eq!(
            ir.1[n], uc.1[n],
            "{name}: r{n} ir={:#x} unicorn={:#x}",
            ir.1[n], uc.1[n]
        );
    }
    if flags_ok {
        assert_eq!(
            ir.2, uc.2,
            "{name}: flags ir={:#06b} unicorn={:#06b}",
            ir.2, uc.2
        );
    }
    assert_eq!(ir.0, uc.0, "{name}: next pc");
    assert_eq!(ir.3, uc.3, "{name}: memory");
}

#[test]
fn moves_and_extends() {
    let cases: &[(&str, &[u8], bool)] = &[
        ("mov r64,r64", &[0x48, 0x89, 0xd8], false),
        ("mov r32,r32", &[0x89, 0xd8], false),
        (
            "mov r64,imm32",
            &[0x48, 0xc7, 0xc0, 0x78, 0x56, 0x34, 0x12],
            false,
        ),
        ("mov r64,[r64]", &[0x48, 0x8b, 0x03], true),
        ("mov [r64],r64", &[0x48, 0x89, 0x03], true),
        ("mov [r64+8],r32", &[0x89, 0x43, 0x08], true),
        ("mov r8,[r64]", &[0x8a, 0x03], true),
        ("mov [r64],r8", &[0x88, 0x03], true),
        ("mov r16,r16", &[0x66, 0x89, 0xd8], false),
        ("movzx r32,r8", &[0x0f, 0xb6, 0xc3], false),
        ("movzx r64,r8", &[0x48, 0x0f, 0xb6, 0xc3], false),
        ("movsx r32,r8", &[0x0f, 0xbe, 0xc3], false),
        ("movsx r64,r8", &[0x48, 0x0f, 0xbe, 0xc3], false),
        ("movsx r64,r16", &[0x48, 0x0f, 0xbf, 0xc3], false),
        ("movsxd r64,r32", &[0x48, 0x63, 0xc3], false),
        ("movzx r64,[r64]", &[0x48, 0x0f, 0xb6, 0x03], true),
        ("movsx r64,[r64]", &[0x48, 0x0f, 0xbe, 0x03], true),
        ("movsxd r64,[r64]", &[0x48, 0x63, 0x03], true),
        (
            "lea r64,[r64+r64*4+0x10]",
            &[0x48, 0x8d, 0x44, 0x8b, 0x10],
            false,
        ),
        ("xchg r64,r64", &[0x48, 0x87, 0xd8], false),
    ];
    for (i, (name, bytes, mem)) in cases.iter().enumerate() {
        check(name, bytes, *mem, true, i);
    }
}

#[test]
fn arithmetic_and_logic() {
    let cases: &[(&str, &[u8], bool, bool)] = &[
        ("add r64,r64", &[0x48, 0x01, 0xd8], false, true),
        ("add r64,imm8", &[0x48, 0x83, 0xc0, 0x05], false, true),
        ("add r32,r32", &[0x01, 0xd8], false, true),
        ("add [r64],r64", &[0x48, 0x01, 0x03], true, true),
        ("sub r64,r64", &[0x48, 0x29, 0xd8], false, true),
        ("sub r64,imm8", &[0x48, 0x83, 0xe8, 0x05], false, true),
        ("and r64,r64", &[0x48, 0x21, 0xd8], false, true),
        ("or r64,r64", &[0x48, 0x09, 0xd8], false, true),
        ("xor r64,r64", &[0x48, 0x31, 0xd8], false, true),
        ("not r64", &[0x48, 0xf7, 0xd0], false, true),
        ("neg r64", &[0x48, 0xf7, 0xd8], false, true),
        ("inc r64", &[0x48, 0xff, 0xc0], false, true),
        ("dec r64", &[0x48, 0xff, 0xc8], false, true),
        ("imul r64,r64", &[0x48, 0x0f, 0xaf, 0xc3], false, false),
        ("adc r64,r64", &[0x48, 0x11, 0xd8], false, false),
        ("sbb r64,r64", &[0x48, 0x19, 0xd8], false, false),
        ("and [r64],imm8", &[0x48, 0x83, 0x23, 0x05], true, true),
        ("add [r64],imm8", &[0x48, 0x83, 0x03, 0x05], true, true),
    ];
    for (i, (name, bytes, mem, flags_ok)) in cases.iter().enumerate() {
        check(name, bytes, *mem, *flags_ok, i);
    }
}

#[test]
fn shifts() {
    let cases: &[(&str, &[u8], bool)] = &[
        ("shl r64,1", &[0x48, 0xd1, 0xe0], true),
        ("shr r64,1", &[0x48, 0xd1, 0xe8], true),
        ("sar r64,1", &[0x48, 0xd1, 0xf8], true),
        ("shl r64,cl", &[0x48, 0xd3, 0xe0], false),
        ("shr r64,cl", &[0x48, 0xd3, 0xe8], false),
        ("sar r64,cl", &[0x48, 0xd3, 0xf8], false),
        ("shl r32,1", &[0xd1, 0xe0], true),
        ("shr r32,1", &[0xd1, 0xe8], true),
        ("sar r32,1", &[0xd1, 0xf8], true),
    ];
    for (i, (name, bytes, flags_ok)) in cases.iter().enumerate() {
        check(name, bytes, false, *flags_ok, i);
    }
}

/// Rotates (CF/OF are not compared: OF is left undefined by the lifter).
#[test]
fn rotates() {
    let cases: &[(&str, &[u8])] = &[
        ("rol r64,1", &[0x48, 0xd1, 0xc0]),
        ("ror r64,1", &[0x48, 0xd1, 0xc8]),
        ("rol r64,cl", &[0x48, 0xd3, 0xc0]),
        ("ror r64,cl", &[0x48, 0xd3, 0xc8]),
        ("rol r32,5", &[0xc1, 0xc0, 0x05]),
        ("ror r32,27", &[0xc1, 0xc8, 0x1b]),
        ("rol r32,cl", &[0xd3, 0xc0]),
        ("rol r16,cl", &[0x66, 0xd3, 0xc0]),
        ("ror r8,cl", &[0xd2, 0xc8]),
        ("rol r64,0", &[0x48, 0xc1, 0xc0, 0x00]),
    ];
    for (i, (name, bytes)) in cases.iter().enumerate() {
        check(name, bytes, false, false, i);
    }
}

#[test]
fn compares_and_conditionals() {
    let cases: &[(&str, &[u8], bool)] = &[
        ("cmp r64,r64", &[0x48, 0x39, 0xd8], true),
        ("cmp r64,imm8", &[0x48, 0x83, 0xf8, 0x05], true),
        ("test r64,r64", &[0x48, 0x85, 0xd8], true),
        ("sete r8", &[0x0f, 0x94, 0xc0], true),
        ("setne r8", &[0x0f, 0x95, 0xc0], true),
        ("setl r8", &[0x0f, 0x9c, 0xc0], true),
        ("setae r8", &[0x0f, 0x93, 0xc0], true),
        ("cmove r64,r64", &[0x48, 0x0f, 0x44, 0xd8], true),
        ("cmovne r64,r64", &[0x48, 0x0f, 0x45, 0xd8], true),
        ("cmovl r64,r64", &[0x48, 0x0f, 0x4c, 0xd8], true),
    ];
    for (i, (name, bytes, flags_ok)) in cases.iter().enumerate() {
        check(name, bytes, false, *flags_ok, i);
    }
}

#[test]
fn stack_and_control_flow() {
    let cases: &[(&str, &[u8], bool)] = &[
        ("push r64", &[0x50], true),
        ("pop r64", &[0x58], true),
        ("call rel32", &[0xe8, 0x00, 0x00, 0x00, 0x00], true),
        ("jmp rel8", &[0xeb, 0x10], true),
        ("je rel8", &[0x74, 0x10], true),
        ("jne rel8", &[0x75, 0x10], true),
        ("jl rel8", &[0x7c, 0x10], true),
        ("jae rel8", &[0x73, 0x10], true),
    ];
    for (i, (name, bytes, _)) in cases.iter().enumerate() {
        check(name, bytes, true, true, i);
    }
}

#[test]
fn sign_extension_forms() {
    let cases: &[(&str, &[u8])] = &[
        ("cwd", &[0x66, 0x99]),
        ("cdq", &[0x99]),
        ("cwde", &[0x98]),
        ("cdqe", &[0x48, 0x98]),
        ("cqo", &[0x48, 0x99]),
    ];
    for (i, (name, bytes)) in cases.iter().enumerate() {
        check(name, bytes, false, true, i);
    }
}
