//! x86-64 → IR lifter (milestone B2, Phase 5).
//!
//! The disassembler already decodes x86-64 with `iced-x86`, so this lifter
//! consumes the decoded [`Instruction`] instead of writing a second decoder.
//! It covers the integer subset compilers emit at `-O2`: `mov`/`movzx`/
//! `movsx`/`movsxd`/`lea`/`xchg`/`cmovcc`/`setcc`, `add`/`adc`/`sub`/`sbb`/
//! `and`/`or`/`xor`/`not`/`neg`/`inc`/`dec`/`imul`, `shl`/`shr`/`sar`,
//! `cmp`/`test`, `push`/`pop`/`leave`/`call`/`ret`, and direct/indirect
//! `jmp`/`jcc`.
//!
//! Everything else (FPU/SSE/AVX, string ops, `div`/`idiv`, `cpuid`, ...)
//! lifts to `INTRINSIC` with the mnemonic as its name, so the coverage
//! report is honest rather than silently dropping instructions.
//!
//! Flags: `add`/`sub`/`cmp`/logic set SF/ZF/PF/CF/OF. AF and DF are not
//! modelled (compilers at `-O2` do not use BCD or string ops). `adc`/`sbb`
//! model the carry chain only approximately; the IR keeps the flag writes
//! explicit so a reader can see them.
//!
//! Writes narrower than 32 bits read-modify-write the full register (x86
//! partial-register semantics); 32-bit writes zero-extend, which is exactly
//! what `Place::Reg` does.

use crate::{BinOp, Insn, Op, Place, RegId, UnOp, Var, Width};
use iced_x86::{ConditionCode, Instruction, Mnemonic, OpKind, Register};

// Register ids in the x86-64 table (`regs.rs`). The table is append-only.
const TAG: u16 = 0x200;
const fn x(i: u16) -> RegId {
    RegId(TAG | i)
}
pub const RAX: RegId = x(0);
pub const RCX: RegId = x(1);
pub const RDX: RegId = x(2);
pub const RBX: RegId = x(3);
pub const RSP: RegId = x(4);
pub const RBP: RegId = x(5);
pub const RSI: RegId = x(6);
pub const RDI: RegId = x(7);
pub const R8: RegId = x(8);
pub const R9: RegId = x(9);
pub const R10: RegId = x(10);
pub const R11: RegId = x(11);
pub const R12: RegId = x(12);
pub const R13: RegId = x(13);
pub const R14: RegId = x(14);
pub const R15: RegId = x(15);
pub const RIP: RegId = x(16);
pub const CF: RegId = x(17);
pub const PF: RegId = x(18);
pub const AF: RegId = x(19);
pub const ZF: RegId = x(20);
pub const SF: RegId = x(21);
// DF occupies slot 22 in the append-only table; OF is 23.
pub const OF: RegId = x(23);

/// Result of lifting one instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifted {
    /// Full semantics.
    Ok,
    /// Only an `INTRINSIC` placeholder; the class names what is missing.
    Intrinsic(&'static str),
}

/// Map an iced register to `(Drishti id, width in bits)`.
/// High-byte registers (`ah`) and segment/vector registers return `None`.
pub fn reg_of(r: Register) -> Option<(RegId, Width)> {
    let full = r.full_register();
    let id = match full {
        Register::RAX => RAX,
        Register::RCX => RCX,
        Register::RDX => RDX,
        Register::RBX => RBX,
        Register::RSP => RSP,
        Register::RBP => RBP,
        Register::RSI => RSI,
        Register::RDI => RDI,
        Register::R8 => R8,
        Register::R9 => R9,
        Register::R10 => R10,
        Register::R11 => R11,
        Register::R12 => R12,
        Register::R13 => R13,
        Register::R14 => R14,
        Register::R15 => R15,
        Register::RIP => RIP,
        _ => return None,
    };
    Some((id, (r.size() * 8) as Width))
}

/// Lift one decoded instruction at `pc`, appending IR to `out`.
pub fn lift(instr: &Instruction, pc: u64, out: &mut Vec<Insn>) -> Lifted {
    let mut l = L { pc, out };
    match l.instruction(instr) {
        Some(()) => Lifted::Ok,
        None => {
            let class = class_of(instr.mnemonic());
            out.push(Insn::new(pc, Op::intrinsic(class, Vec::new(), None)));
            clobber(instr, pc, out);
            Lifted::Intrinsic(class)
        }
    }
}

/// An instruction without semantics still writes what it writes: every
/// general register and flag it may change becomes undefined, so later code
/// never sees the old value as if nothing happened (a `rol` left out made a
/// hash function look like it skipped the rotate). The stack and instruction
/// pointers are kept: an unknown instruction that moved them would make the
/// rest of the function unreadable anyway.
fn clobber(instr: &Instruction, pc: u64, out: &mut Vec<Insn>) {
    use iced_x86::{InstructionInfoFactory, OpAccess, RflagsBits};
    let mut regs: Vec<RegId> = Vec::new();
    let mut f = InstructionInfoFactory::new();
    for u in f.info(instr).used_registers() {
        if matches!(
            u.access(),
            OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        ) && let Some((id, _)) = reg_of(u.register())
            && id != RSP
            && id != RIP
            && !regs.contains(&id)
        {
            regs.push(id);
        }
    }
    let fl = instr.rflags_modified();
    for (bit, id) in [
        (RflagsBits::CF, CF),
        (RflagsBits::PF, PF),
        (RflagsBits::AF, AF),
        (RflagsBits::ZF, ZF),
        (RflagsBits::SF, SF),
        (RflagsBits::OF, OF),
    ] {
        if fl & bit != 0 {
            regs.push(id);
        }
    }
    for id in regs {
        out.push(Insn::new(
            pc,
            Op::Undef {
                dst: Place::reg(id),
            },
        ));
    }
}

/// Coarse class for an unlifted instruction, for coverage reports.
pub fn class_of(m: Mnemonic) -> &'static str {
    use Mnemonic::*;
    match m {
        Add | Adc | Sub | Sbb | And | Or | Xor | Not | Neg | Inc | Dec | Imul | Mul | Div
        | Idiv | Shl | Shr | Sar | Rol | Ror | Cmp | Test | Mov | Movzx | Movsx | Movsxd | Lea
        | Push | Pop | Leave | Jmp | Call | Ret | Nop | Xchg | Cmovb | Cmove | Cmovne | Sete
        | Setne | Cdq | Cdqe | Cwd | Cwde | Cqo | Endbr64 => "x86.core",
        _ => "x86.other",
    }
}

struct L<'a> {
    pc: u64,
    out: &'a mut Vec<Insn>,
}

impl L<'_> {
    fn op(&mut self, op: Op) {
        self.out.push(Insn::new(self.pc, op));
    }

    /// A fresh temporary. Ids only need to be distinct within one lifted
    /// instruction, so the output position is a stable discriminator and
    /// costs no allocation.
    fn tmp(&mut self, w: Width) -> Place {
        Place::Temp {
            id: self.out.len() as u32,
            width: w,
        }
    }

    fn copy(&mut self, dst: Place, a: Var) {
        self.op(Op::Copy { dst, a });
    }

    fn bin_to(&mut self, dst: Place, op: BinOp, a: Var, b: Var) -> Var {
        self.op(Op::Bin {
            dst,
            op,
            a: a.clone(),
            b,
        });
        Var::from(dst)
    }

    fn bin(&mut self, op: BinOp, a: Var, b: Var, w: Width) -> Var {
        let t = self.tmp(w);
        self.bin_to(t, op, a, b)
    }

    fn un_to(&mut self, dst: Place, op: UnOp, a: Var) -> Var {
        self.op(Op::Un {
            dst,
            op,
            a: a.clone(),
        });
        Var::from(dst)
    }

    fn un(&mut self, op: UnOp, a: Var, w: Width) -> Var {
        let t = self.tmp(w);
        self.un_to(t, op, a)
    }

    fn extract_to(&mut self, dst: Place, a: Var, lo: Width, hi: Width) -> Var {
        self.op(Op::Extract {
            dst,
            a: a.clone(),
            lo,
            hi,
        });
        Var::from(dst)
    }

    fn extract(&mut self, a: Var, lo: Width, hi: Width) -> Var {
        let t = self.tmp(hi - lo);
        self.extract_to(t, a, lo, hi)
    }

    fn zext_to(&mut self, dst: Place, a: Var) -> Var {
        self.op(Op::Zext { dst, a: a.clone() });
        Var::from(dst)
    }

    fn sext_to(&mut self, dst: Place, a: Var) -> Var {
        self.op(Op::Sext { dst, a: a.clone() });
        Var::from(dst)
    }

    fn concat_to(&mut self, dst: Place, hi: Var, lo: Var) -> Var {
        self.op(Op::Concat {
            dst,
            hi: hi.clone(),
            lo,
        });
        Var::from(dst)
    }

    /// Write `value` to a register of `width`, preserving the upper bits for
    /// 8/16-bit writes and zero-extending for 32-bit writes.
    fn write_reg(&mut self, id: RegId, width: Width, value: Var) {
        match width {
            64 => self.copy(Place::reg(id), value),
            32 => self.copy(Place::Reg { id, width: 32 }, value),
            8 | 16 => {
                let old = Var::Reg { id, width: 64 };
                let hi = self.extract(old, width, 64);
                self.concat_to(Place::reg(id), hi, value);
            }
            _ => self.copy(Place::Reg { id, width }, value),
        }
    }

    /// Width in bits of the value an instruction works on.
    fn op_width(instr: &Instruction) -> Width {
        for i in 0..instr.op_count() {
            match instr.op_kind(i) {
                OpKind::Memory => {
                    let b = instr.memory_size().size() * 8;
                    if b != 0 {
                        return b as Width;
                    }
                }
                OpKind::Register => {
                    let r = instr.op_register(i);
                    if r != Register::None {
                        return (r.size() * 8) as Width;
                    }
                }
                _ => {}
            }
        }
        64
    }

    /// Source width of `movzx`/`movsx`/`movsxd`.
    fn src_width(instr: &Instruction) -> Width {
        match instr.op_kind(1) {
            OpKind::Register => (instr.op_register(1).size() * 8) as Width,
            OpKind::Memory => (instr.memory_size().size() * 8) as Width,
            _ => 8,
        }
    }

    /// Effective address of a memory operand, as a 64-bit `Var`.
    fn mem_addr(&mut self, instr: &Instruction) -> Var {
        if instr.is_ip_rel_memory_operand() {
            return Var::con(u128::from(instr.ip_rel_memory_address()), 64);
        }
        let base = instr.memory_base();
        let index = instr.memory_index();
        let scale = instr.memory_index_scale();
        let disp = instr.memory_displacement64();
        let mut addr = match base {
            Register::None => Var::con(0, 64),
            r => match reg_of(r) {
                Some((id, _)) => Var::Reg { id, width: 64 },
                None => Var::con(0, 64),
            },
        };
        if let Some((id, _)) = (index != Register::None).then(|| reg_of(index)).flatten() {
            let idx = Var::Reg { id, width: 64 };
            let scaled = if scale > 1 {
                self.bin(BinOp::Mul, idx, Var::con(u128::from(scale), 64), 64)
            } else {
                idx
            };
            addr = self.bin(BinOp::Add, addr, scaled, 64);
        }
        if disp != 0 {
            addr = self.bin(BinOp::Add, addr, Var::con(u128::from(disp), 64), 64);
        }
        addr
    }

    /// Read operand `i` as a `Var` of width `w`.
    fn read(&mut self, instr: &Instruction, i: u32, w: Width) -> Var {
        match instr.op_kind(i) {
            OpKind::Register => match reg_of(instr.op_register(i)) {
                Some((id, rw)) => Var::Reg {
                    id,
                    width: w.min(rw),
                },
                None => Var::con(0, w),
            },
            OpKind::Memory => {
                let addr = self.mem_addr(instr);
                let t = self.tmp(w);
                self.op(Op::Load { dst: t, addr });
                Var::from(t)
            }
            _ => Var::con(u128::from(instr.immediate(i)), w),
        }
    }

    /// Write a value to operand `i` (register or memory).
    fn write(&mut self, instr: &Instruction, i: u32, w: Width, value: Var) {
        match instr.op_kind(i) {
            OpKind::Register => {
                if let Some((id, rw)) = reg_of(instr.op_register(i)) {
                    self.write_reg(id, w.min(rw), value);
                }
            }
            OpKind::Memory => {
                let addr = self.mem_addr(instr);
                self.op(Op::Store { addr, a: value });
            }
            _ => {}
        }
    }

    // ---- flags ---------------------------------------------------------

    /// SF, ZF and PF from a result. AF is deliberately not modelled.
    fn set_szp(&mut self, r: &Var, w: Width) {
        self.extract_to(Place::reg(SF), r.clone(), w - 1, w);
        self.bin_to(Place::reg(ZF), BinOp::Eq, r.clone(), Var::con(0, w));
        let low = self.extract(r.clone(), 0, 8);
        let ones = self.un(UnOp::Popcount, low, 8);
        // PF is set when the low byte has an even number of set bits.
        let odd = self.bin(BinOp::And, ones, Var::con(1, 8), 8);
        self.bin_to(Place::reg(PF), BinOp::Eq, odd, Var::con(0, 8));
    }

    fn set_add_flags(&mut self, a: &Var, b: &Var, r: &Var, w: Width) {
        self.bin_to(Place::reg(CF), BinOp::Carry, a.clone(), b.clone());
        self.bin_to(Place::reg(OF), BinOp::Scarry, a.clone(), b.clone());
        self.set_szp(r, w);
    }

    fn set_sub_flags(&mut self, a: &Var, b: &Var, r: &Var, w: Width) {
        self.bin_to(Place::reg(CF), BinOp::Ult, a.clone(), b.clone());
        self.bin_to(Place::reg(OF), BinOp::Sborrow, a.clone(), b.clone());
        self.set_szp(r, w);
    }

    fn set_logic_flags(&mut self, r: &Var, w: Width) {
        self.copy(Place::reg(CF), Var::con(0, 1));
        self.copy(Place::reg(OF), Var::con(0, 1));
        self.set_szp(r, w);
    }

    // ---- condition codes ----------------------------------------------

    fn cond(&mut self, cc: ConditionCode) -> Var {
        use ConditionCode::*;
        let cf = Var::reg(CF);
        let zf = Var::reg(ZF);
        let sf = Var::reg(SF);
        let of = Var::reg(OF);
        let pf = Var::reg(PF);
        match cc {
            o => of,
            no => self.un(UnOp::Not, of, 1),
            b => cf,
            ae => self.un(UnOp::Not, cf, 1),
            e => zf,
            ne => self.un(UnOp::Not, zf, 1),
            be => self.bin(BinOp::Or, cf, zf, 1),
            a => {
                let ncf = self.un(UnOp::Not, cf, 1);
                let nzf = self.un(UnOp::Not, zf, 1);
                self.bin(BinOp::And, ncf, nzf, 1)
            }
            s => sf,
            ns => self.un(UnOp::Not, sf, 1),
            p => pf,
            np => self.un(UnOp::Not, pf, 1),
            l => self.bin(BinOp::Xor, sf, of, 1),
            ge => {
                let x = self.bin(BinOp::Xor, sf, of, 1);
                self.un(UnOp::Not, x, 1)
            }
            le => {
                let x = self.bin(BinOp::Xor, sf, of, 1);
                self.bin(BinOp::Or, zf, x, 1)
            }
            g => {
                let x = self.bin(BinOp::Xor, sf, of, 1);
                let nz = self.un(UnOp::Not, zf, 1);
                let nx = self.un(UnOp::Not, x, 1);
                self.bin(BinOp::And, nz, nx, 1)
            }
            None => Var::con(0, 1),
        }
    }

    // ---- dispatch ------------------------------------------------------

    fn instruction(&mut self, instr: &Instruction) -> Option<()> {
        use Mnemonic::*;
        let m = instr.mnemonic();
        let w = Self::op_width(instr);
        match m {
            Mov => {
                let src = self.read(instr, 1, w);
                self.write(instr, 0, w, src);
            }
            Movzx => {
                let sw = Self::src_width(instr);
                let src = self.read(instr, 1, sw);
                let t = self.tmp(w);
                self.zext_to(t, src);
                self.write(instr, 0, w, Var::from(t));
            }
            Movsx | Movsxd => {
                let sw = Self::src_width(instr);
                let src = self.read(instr, 1, sw);
                let t = self.tmp(w);
                self.sext_to(t, src);
                self.write(instr, 0, w, Var::from(t));
            }
            Lea => {
                let addr = self.mem_addr(instr);
                self.write(instr, 0, w, addr);
            }
            Add => {
                let a = self.read(instr, 0, w);
                let b = self.read(instr, 1, w);
                let r = self.bin(BinOp::Add, a.clone(), b.clone(), w);
                self.set_add_flags(&a, &b, &r, w);
                self.write(instr, 0, w, r);
            }
            Adc => {
                let a = self.read(instr, 0, w);
                let b = self.read(instr, 1, w);
                let carry = Var::reg(CF);
                let sum = self.bin(BinOp::Add, a.clone(), b.clone(), w);
                let r = self.bin(BinOp::Add, sum, carry, w);
                // Carry out of the full chain, approximated by the first add.
                self.bin_to(Place::reg(CF), BinOp::Carry, a.clone(), b.clone());
                self.bin_to(Place::reg(OF), BinOp::Scarry, a, b);
                self.set_szp(&r, w);
                self.write(instr, 0, w, r);
            }
            Sub => {
                let a = self.read(instr, 0, w);
                let b = self.read(instr, 1, w);
                let r = self.bin(BinOp::Sub, a.clone(), b.clone(), w);
                self.set_sub_flags(&a, &b, &r, w);
                self.write(instr, 0, w, r);
            }
            Sbb => {
                let a = self.read(instr, 0, w);
                let b = self.read(instr, 1, w);
                let borrow = Var::reg(CF);
                let diff = self.bin(BinOp::Sub, a.clone(), b.clone(), w);
                let r = self.bin(BinOp::Sub, diff, borrow, w);
                self.bin_to(Place::reg(CF), BinOp::Ult, a.clone(), b.clone());
                self.bin_to(Place::reg(OF), BinOp::Sborrow, a, b);
                self.set_szp(&r, w);
                self.write(instr, 0, w, r);
            }
            And | Or | Xor => {
                let a = self.read(instr, 0, w);
                let b = self.read(instr, 1, w);
                let op = match m {
                    And => BinOp::And,
                    Or => BinOp::Or,
                    _ => BinOp::Xor,
                };
                let r = self.bin(op, a, b, w);
                self.set_logic_flags(&r, w);
                self.write(instr, 0, w, r);
            }
            Not => {
                let a = self.read(instr, 0, w);
                let r = self.un(UnOp::Not, a, w);
                self.write(instr, 0, w, r);
            }
            Neg => {
                let a = self.read(instr, 0, w);
                let r = self.un(UnOp::Neg, a.clone(), w);
                self.bin_to(Place::reg(CF), BinOp::Ne, a.clone(), Var::con(0, w));
                self.bin_to(Place::reg(OF), BinOp::Sborrow, Var::con(0, w), a);
                self.set_szp(&r, w);
                self.write(instr, 0, w, r);
            }
            Inc | Dec => {
                let a = self.read(instr, 0, w);
                let one = Var::con(1, w);
                let (op, of) = if m == Inc {
                    (BinOp::Add, BinOp::Scarry)
                } else {
                    (BinOp::Sub, BinOp::Sborrow)
                };
                let r = self.bin(op, a.clone(), one.clone(), w);
                self.bin_to(Place::reg(OF), of, a, one);
                self.set_szp(&r, w);
                self.write(instr, 0, w, r);
            }
            Imul => {
                // Two/three-operand forms only; the one-operand form writes
                // rdx:rax and is left as an intrinsic.
                if instr.op_count() < 2 {
                    return None;
                }
                // dest = dest * src (two-operand) or dest = src * imm (three).
                let (a, b) = if instr.op_count() >= 3 {
                    (self.read(instr, 1, w), self.read(instr, 2, w))
                } else {
                    (self.read(instr, 0, w), self.read(instr, 1, w))
                };
                let r = self.bin(BinOp::Mul, a, b, w);
                self.write(instr, 0, w, r);
            }
            Shl | Shr | Sar => {
                let a = self.read(instr, 0, w);
                // Snapshot the operand: the flag computations below must read the
                // *original* value, but the destination register is overwritten
                // before they run, and `Var::Reg` reads are lazy.
                let src = self.tmp(w);
                self.copy(src, a);
                let srcv = Var::from(src);
                // A count of 1 (implicit or an explicit imm8 of 1) has defined
                // flag results; the CL form only defines them when CL == 1, which
                // the IR does not track, so those compare registers only.
                let count_one = instr.op_count() < 2
                    || (instr.op_kind(1) == OpKind::Immediate8 && instr.immediate8() == 1);
                // x86 masks the shift count: 5 bits for 8/16/32-bit operands,
                // 6 bits for 64-bit ones. Without this a CL of e.g. 0xF0 would
                // be an out-of-range shift.
                let raw = if count_one {
                    Var::con(1, 8)
                } else {
                    self.read(instr, 1, 8)
                };
                let cmask = if w == 64 { 63u128 } else { 31u128 };
                let count = self.bin(BinOp::And, raw, Var::con(cmask, 8), 8);
                let op = match m {
                    Shl => BinOp::Shl,
                    Shr => BinOp::Lshr,
                    _ => BinOp::Ashr,
                };
                let r = self.bin(op, srcv.clone(), count, w);
                self.write(instr, 0, w, r.clone());
                // Flags are only defined for a count of 1.
                if count_one {
                    let cf = match m {
                        Shl => self.extract(srcv.clone(), w - 1, w),
                        _ => self.extract(srcv.clone(), 0, 1),
                    };
                    self.copy(Place::reg(CF), cf.clone());
                    let of = match m {
                        Shl => {
                            let sf = self.extract(r.clone(), w - 1, w);
                            self.bin(BinOp::Xor, sf, cf, 1)
                        }
                        Shr => self.extract(srcv.clone(), w - 1, w),
                        _ => Var::con(0, 1),
                    };
                    self.copy(Place::reg(OF), of);
                }
                self.set_szp(&r, w);
            }
            Rol | Ror => {
                // rol a, c = (a << c') | (a >> ((w - c') & (w - 1))) with
                // c' = (count & 31|63) & (w - 1): the second shift is 0 when
                // c' is 0, so the formula is exact for every count.
                let a = self.read(instr, 0, w);
                let src = self.tmp(w);
                self.copy(src, a);
                let srcv = Var::from(src);
                let raw = if instr.op_count() < 2 {
                    Var::con(1, 8)
                } else {
                    self.read(instr, 1, 8)
                };
                let cmask = if w == 64 { 63u128 } else { 31u128 };
                let c0 = self.bin(BinOp::And, raw, Var::con(cmask, 8), 8);
                let c8 = self.bin(BinOp::And, c0, Var::con(u128::from(w - 1), 8), 8);
                let cw = self.tmp(w);
                self.op(Op::Zext { dst: cw, a: c8 });
                let c = Var::from(cw);
                let back0 = self.bin(BinOp::Sub, Var::con(u128::from(w), w), c.clone(), w);
                let back = self.bin(BinOp::And, back0, Var::con(u128::from(w - 1), w), w);
                let (l, r) = if m == Rol {
                    (BinOp::Shl, BinOp::Lshr)
                } else {
                    (BinOp::Lshr, BinOp::Shl)
                };
                let hi = self.bin(l, srcv.clone(), c, w);
                let lo = self.bin(r, srcv, back, w);
                let res = self.bin(BinOp::Or, hi, lo, w);
                self.write(instr, 0, w, res.clone());
                // CF: the bit rotated into the low (rol) / high (ror) end.
                // (A zero count leaves the flags alone; not tracked here.)
                let cf = if m == Rol {
                    self.extract(res, 0, 1)
                } else {
                    self.extract(res, w - 1, w)
                };
                self.copy(Place::reg(CF), cf);
                self.op(Op::Undef {
                    dst: Place::reg(OF),
                });
            }
            Cmp => {
                let a = self.read(instr, 0, w);
                let b = self.read(instr, 1, w);
                let r = self.bin(BinOp::Sub, a.clone(), b.clone(), w);
                self.set_sub_flags(&a, &b, &r, w);
            }
            Test => {
                let a = self.read(instr, 0, w);
                let b = self.read(instr, 1, w);
                let r = self.bin(BinOp::And, a, b, w);
                self.set_logic_flags(&r, w);
            }
            Cwd => {
                // AX -> DX: DX is the sign of AX (high half of the sext).
                let t = self.tmp(32);
                self.sext_to(t, Var::Reg { id: RAX, width: 16 });
                let hi = self.extract(Var::from(t), 16, 32);
                self.write_reg(RDX, 16, hi);
            }
            Cdq => {
                // EAX -> EDX: EDX is the sign of EAX (high half of the sext).
                let t = self.tmp(64);
                self.sext_to(t, Var::Reg { id: RAX, width: 32 });
                let hi = self.extract(Var::from(t), 32, 64);
                self.copy(Place::Reg { id: RDX, width: 32 }, hi);
            }
            Cwde => {
                // AX -> EAX (32-bit write zero-extends).
                let t = self.tmp(32);
                self.sext_to(t, Var::Reg { id: RAX, width: 16 });
                self.copy(Place::Reg { id: RAX, width: 32 }, Var::from(t));
            }
            Cdqe => {
                // EAX -> RAX.
                let t = self.tmp(64);
                self.sext_to(t, Var::Reg { id: RAX, width: 32 });
                self.copy(Place::reg(RAX), Var::from(t));
            }
            Cqo => {
                // RAX -> RDX:RAX.
                let t = self.tmp(128);
                self.sext_to(t, Var::reg(RAX));
                let hi = self.extract(Var::from(t), 64, 128);
                self.copy(Place::reg(RDX), hi);
            }
            Push => {
                let v = self.read(instr, 0, 64);
                let sp = Var::Reg { id: RSP, width: 64 };
                let new = self.bin(BinOp::Sub, sp, Var::con(8, 64), 64);
                self.copy(Place::reg(RSP), new.clone());
                self.op(Op::Store { addr: new, a: v });
            }
            Pop => {
                let sp = Var::Reg { id: RSP, width: 64 };
                let t = self.tmp(64);
                self.op(Op::Load {
                    dst: t,
                    addr: sp.clone(),
                });
                let new = self.bin(BinOp::Add, sp, Var::con(8, 64), 64);
                self.copy(Place::reg(RSP), new);
                self.write(instr, 0, 64, Var::from(t));
            }
            Leave => {
                self.copy(Place::reg(RSP), Var::reg(RBP));
                let sp = Var::Reg { id: RSP, width: 64 };
                let t = self.tmp(64);
                self.op(Op::Load {
                    dst: t,
                    addr: sp.clone(),
                });
                self.copy(Place::reg(RBP), Var::from(t));
                let new = self.bin(BinOp::Add, sp, Var::con(8, 64), 64);
                self.copy(Place::reg(RSP), new);
            }
            Jmp => {
                if instr.op_count() == 1
                    && matches!(instr.op_kind(0), OpKind::Register | OpKind::Memory)
                {
                    // Widths are in bits: the target is a full 64-bit address.
                    let t = self.read(instr, 0, 64);
                    self.op(Op::BranchInd { target: t });
                } else {
                    self.op(Op::Branch {
                        target: instr.near_branch_target(),
                    });
                }
            }
            Call => {
                // x86 has no link register: the return address goes on the
                // stack for both direct and indirect calls.
                let target = if instr.op_count() == 1
                    && matches!(instr.op_kind(0), OpKind::Register | OpKind::Memory)
                {
                    Some(self.read(instr, 0, 64))
                } else {
                    None
                };
                let ret = Var::con(u128::from(self.pc + instr.len() as u64), 64);
                let sp = Var::Reg { id: RSP, width: 64 };
                let new = self.bin(BinOp::Sub, sp, Var::con(8, 64), 64);
                self.copy(Place::reg(RSP), new.clone());
                self.op(Op::Store { addr: new, a: ret });
                match target {
                    Some(t) => self.op(Op::CallInd { target: t }),
                    None => self.op(Op::Call {
                        target: instr.near_branch_target(),
                    }),
                }
            }
            Ret => {
                let sp = Var::Reg { id: RSP, width: 64 };
                let extra = u128::from(instr.immediate16());
                let new = self.bin(BinOp::Add, sp, Var::con(8 + extra, 64), 64);
                self.copy(Place::reg(RSP), new);
                self.op(Op::Return);
            }
            Nop | Endbr64 => {}
            Xchg => {
                // Capture both operands before either write: `Var::Reg` reads
                // are lazy, so the first write would otherwise be observed by
                // the second.
                let a = self.read(instr, 0, w);
                let b = self.read(instr, 1, w);
                let ta = self.tmp(w);
                self.copy(ta, a);
                let tb = self.tmp(w);
                self.copy(tb, b);
                self.write(instr, 0, w, Var::from(tb));
                self.write(instr, 1, w, Var::from(ta));
            }
            Sete | Setne | Setl | Setle | Setg | Setb | Setbe | Seta | Setae | Sets | Setns
            | Seto | Setno | Setp | Setnp => {
                let c = self.cond(instr.condition_code());
                let t = self.tmp(8);
                self.zext_to(t, c);
                self.write(instr, 0, 8, Var::from(t));
            }
            Cmove | Cmovne | Cmovl | Cmovle | Cmovg | Cmovb | Cmovbe | Cmova | Cmovae | Cmovs
            | Cmovns | Cmovo | Cmovno | Cmovp | Cmovnp => {
                let c = self.cond(instr.condition_code());
                let src = self.read(instr, 1, w);
                let dst = self.read(instr, 0, w);
                let mask = self.un(UnOp::Neg, c, w);
                let keep = self.un(UnOp::Not, mask.clone(), w);
                let take = self.bin(BinOp::And, src, mask, w);
                let old = self.bin(BinOp::And, dst, keep, w);
                let r = self.bin(BinOp::Or, take, old, w);
                self.write(instr, 0, w, r);
            }
            _ => {
                if instr.is_jcc_near() || instr.is_jcc_short() {
                    let c = self.cond(instr.condition_code());
                    self.op(Op::CBranch {
                        cond: c,
                        target: instr.near_branch_target(),
                    });
                } else {
                    return None;
                }
            }
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::{Decoder, DecoderOptions};

    fn decode(bytes: &[u8]) -> Instruction {
        let mut d = Decoder::with_ip(64, bytes, 0x1000, DecoderOptions::NONE);
        d.decode()
    }

    fn lift_bytes(bytes: &[u8]) -> (Lifted, Vec<Insn>) {
        let instr = decode(bytes);
        let mut out = Vec::new();
        let r = lift(&instr, 0x1000, &mut out);
        (r, out)
    }

    #[test]
    fn mov_imm_writes_rax() {
        let (r, out) = lift_bytes(&[0x48, 0xb8, 0x2a, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(r, Lifted::Ok);
        assert!(out.iter().any(|i| matches!(
            &i.op,
            Op::Copy { dst, a } if *dst == Place::reg(RAX) && *a == Var::con(42, 64)
        )));
    }

    #[test]
    fn add_sets_carry_and_zero() {
        let (r, out) = lift_bytes(&[0x48, 0x01, 0xd8]); // add rax, rbx
        assert_eq!(r, Lifted::Ok);
        assert!(out.iter().any(|i| matches!(
            &i.op,
            Op::Bin { dst: Place::Reg { id, .. }, op: BinOp::Carry, .. } if *id == CF
        )));
        assert!(out.iter().any(|i| matches!(
            &i.op,
            Op::Bin { dst: Place::Reg { id, .. }, op: BinOp::Eq, .. } if *id == ZF
        )));
    }

    #[test]
    fn cmp_writes_no_operand() {
        let (r, out) = lift_bytes(&[0x48, 0x39, 0xd8]); // cmp rax, rbx
        assert_eq!(r, Lifted::Ok);
        assert!(!out.iter().any(|i| matches!(
            &i.op,
            Op::Copy { dst: Place::Reg { id, .. }, .. } if *id == RAX
        )));
    }

    #[test]
    fn lea_scales_index() {
        // lea rax, [rbx + rcx*4 + 0x10]
        let (r, out) = lift_bytes(&[0x48, 0x8d, 0x44, 0x8b, 0x10]);
        assert_eq!(r, Lifted::Ok);
        assert!(
            out.iter()
                .any(|i| matches!(&i.op, Op::Bin { op: BinOp::Mul, .. }))
        );
    }

    /// Widths are bits: `jmp rax` / `call rax` jump to all 64 bits of rax
    /// (was read as 8 bits, which hid every x86 jump table's target).
    #[test]
    fn indirect_jump_and_call_use_the_full_register() {
        let (_, out) = lift_bytes(&[0xff, 0xe0]); // jmp rax
        assert!(out.iter().any(|i| matches!(
            &i.op,
            Op::BranchInd { target: Var::Reg { id, width: 64 } } if *id == RAX
        )));
        let (_, out) = lift_bytes(&[0xff, 0xd0]); // call rax
        assert!(out.iter().any(|i| matches!(
            &i.op,
            Op::CallInd { target: Var::Reg { id, width: 64 } } if *id == RAX
        )));
    }

    #[test]
    fn jcc_is_cbranch() {
        let (r, out) = lift_bytes(&[0x74, 0x05]); // je +5
        assert_eq!(r, Lifted::Ok);
        assert!(matches!(&out[0].op, Op::CBranch { .. }));
    }

    #[test]
    fn ret_adjusts_stack() {
        let (r, out) = lift_bytes(&[0xc3]);
        assert_eq!(r, Lifted::Ok);
        assert!(out.iter().any(|i| matches!(&i.op, Op::Return)));
        assert!(out.iter().any(|i| matches!(
            &i.op,
            Op::Copy { dst: Place::Reg { id, .. }, .. } if *id == RSP
        )));
    }

    #[test]
    fn unknown_is_intrinsic() {
        let (r, out) = lift_bytes(&[0x0f, 0xa2]); // cpuid
        assert_eq!(r, Lifted::Intrinsic("x86.other"));
        assert!(matches!(&out[0].op, Op::Intrinsic(_)));
        // What it writes is unknown afterwards, not left as it was.
        for reg in [RAX, RBX, RCX, RDX] {
            assert!(
                out.iter().any(
                    |i| matches!(&i.op, Op::Undef { dst: Place::Reg { id, .. } } if *id == reg)
                ),
                "{reg:?} not clobbered: {out:?}"
            );
        }
        assert!(
            !out.iter()
                .any(|i| matches!(&i.op, Op::Undef { dst: Place::Reg { id, .. } } if *id == RSP))
        );
    }
}
