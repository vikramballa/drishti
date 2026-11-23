//! Calling conventions (AAPCS64, System V AMD64, Windows x64): where a
//! function's arguments, return value, stack pointer, frame pointer and return
//! address live for a given image.
//!
//! It lives here (not in `drishti-analysis`) so the taint interpreter in
//! [`crate::taint`] can use it without a dependency cycle; `drishti-analysis`
//! re-exports it as `drishti_analysis::abi::Abi` and builds frame and
//! signature recovery on top.

use drishti_ir::{Arch as IrArch, RegId};
use drishti_loader::Image;

/// A calling convention. Selected from the image's architecture and format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Abi {
    /// AArch64 (ARM64): `x0`–`x7` args, `x0` return, `x30` link register.
    Aapcs64,
    /// x86-64 System V (ELF/Mach-O): `rdi,rsi,rdx,rcx,r8,r9`, `rax` return.
    SysVAmd64,
    /// x86-64 Windows (PE): `rcx,rdx,r8,r9`, `rax` return.
    Win64,
}

const A64_ARGS: &[&str] = &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];
const A64_CALLEE: &[&str] = &[
    "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28",
];
const SYSV_ARGS: &[&str] = &["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
const SYSV_CALLEE: &[&str] = &["rbx", "rbp", "r12", "r13", "r14", "r15"];
const WIN_ARGS: &[&str] = &["rcx", "rdx", "r8", "r9"];
const WIN_CALLEE: &[&str] = &["rbx", "rbp", "rdi", "rsi", "r12", "r13", "r14", "r15"];

impl Abi {
    /// The convention for an image, or `None` when the arch has no lifter/A B I.
    pub fn of(img: &Image) -> Option<Abi> {
        match img.arch {
            drishti_model::Arch::Aarch64 => Some(Abi::Aapcs64),
            drishti_model::Arch::X86_64 => match img.format {
                drishti_model::Format::Pe | drishti_model::Format::PeDotnet => Some(Abi::Win64),
                _ => Some(Abi::SysVAmd64),
            },
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Abi::Aapcs64 => "AAPCS64",
            Abi::SysVAmd64 => "System V AMD64",
            Abi::Win64 => "Windows x64",
        }
    }

    pub fn ir_arch(self) -> IrArch {
        match self {
            Abi::Aapcs64 => IrArch::Aarch64,
            _ => IrArch::X86_64,
        }
    }

    fn reg(self, name: &str) -> RegId {
        self.ir_arch().reg(name).unwrap_or(RegId(0))
    }

    /// The stack pointer (`sp` / `rsp`).
    pub fn sp(self) -> RegId {
        match self {
            Abi::Aapcs64 => self.reg("sp"),
            _ => self.reg("rsp"),
        }
    }

    /// The frame pointer (`x29` / `rbp`).
    pub fn fp(self) -> RegId {
        match self {
            Abi::Aapcs64 => self.reg("x29"),
            _ => self.reg("rbp"),
        }
    }

    /// The canonical name of a register this ABI saves (`x30`, `x29`, `rbp`,
    /// or a callee-saved register), if it is one.
    pub fn reg_name(self, id: RegId) -> Option<&'static str> {
        if Some(id) == self.lr() {
            Some("x30")
        } else if id == self.fp() {
            Some(self.fp_name())
        } else {
            self.callee_name(id)
        }
    }

    /// The frame pointer's name (`x29` / `rbp`).
    pub fn fp_name(self) -> &'static str {
        match self {
            Abi::Aapcs64 => "x29",
            _ => "rbp",
        }
    }

    /// The link register (`x30`), or `None` when the return address is on the
    /// stack (`call` pushes it on x86-64).
    pub fn lr(self) -> Option<RegId> {
        match self {
            Abi::Aapcs64 => Some(self.reg("x30")),
            _ => None,
        }
    }

    /// The integer return register (`x0` / `rax`).
    pub fn ret(self) -> RegId {
        match self {
            Abi::Aapcs64 => self.reg("x0"),
            _ => self.reg("rax"),
        }
    }

    /// Whether `call` pushes the return address on the stack (x86-64) rather
    /// than putting it in a link register (AArch64).
    pub fn ret_addr_on_stack(self) -> bool {
        self.lr().is_none()
    }

    pub fn arg_names(self) -> &'static [&'static str] {
        match self {
            Abi::Aapcs64 => A64_ARGS,
            Abi::SysVAmd64 => SYSV_ARGS,
            Abi::Win64 => WIN_ARGS,
        }
    }

    fn callee_names(self) -> &'static [&'static str] {
        match self {
            Abi::Aapcs64 => A64_CALLEE,
            Abi::SysVAmd64 => SYSV_CALLEE,
            Abi::Win64 => WIN_CALLEE,
        }
    }

    /// Integer argument registers, in ABI order.
    pub fn arg_regs(self) -> Vec<RegId> {
        self.arg_names().iter().map(|n| self.reg(n)).collect()
    }

    /// Callee-saved integer registers (excluding `sp`/`fp`, which `Frame`
    /// reports separately).
    pub fn callee_saved(self) -> Vec<RegId> {
        self.callee_names().iter().map(|n| self.reg(n)).collect()
    }

    pub fn callee_name(self, id: RegId) -> Option<&'static str> {
        self.callee_names()
            .iter()
            .copied()
            .find(|n| self.reg(n) == id)
    }

    /// Whether a call may overwrite register `id`: everything except the
    /// callee-saved registers, the stack pointer and the frame pointer.
    pub fn clobbered_by_call(self, id: RegId) -> bool {
        id != self.sp() && id != self.fp() && !self.callee_saved().contains(&id)
    }
}
