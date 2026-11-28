//! Calling conventions and stack frames (spec §7.4 / milestone B5).
//!
//! One `Abi` says where a function's arguments, return value, stack pointer,
//! frame pointer and return address live for a given image. On top of it:
//!
//! * `Frame` recovers the **prologue** from the lifted IR — how far the stack
//!   pointer is pushed down (the frame size) and which callee-saved registers
//!   the prologue spills — with no DWARF and no execution.
//! * `Signature` recovers how many **integer arguments** a function takes and
//!   whether it writes a return value, from read-before-write order of the
//!   argument registers. An argument register that is never read but is
//!   still live when the function calls (or tail-jumps to) a callee that
//!   takes it is a **pass-through** argument (`open_conn(host, …)` handing
//!   `host` straight to `getaddrinfo`): callee arity comes from the
//!   [`crate::sigdb`] for imports and from the callee's own recovered
//!   signature (bottom-up, memoised) for internal functions.
//! * The frame is cross-checked against the **unwind tables**
//!   (`drishti_loader::unwind`: compact unwind, `.eh_frame` CFI, `.pdata`):
//!   `Frame::unwind` holds what the table says, `Frame::agrees` whether the
//!   saved-register slots and the stack size match the IR walk.
//!
//! The recovery is deliberately conservative: it reports what the code proves
//! (a register read before any write is an incoming argument), never a guess
//! from a name. `main(argc, argv)`, `open_conn(host, port)` and
//! `send_all(fd, buf, n)` come out as 2, 2 and 3 on both AAPCS64 and SysV
//! AMD64 (see `tests`).

use crate::Cfg;
pub use drishti_disasm::abi::Abi;
use drishti_disasm::analyze::Analysis;
use drishti_ir::{BinOp, Insn, Op, Place, RegId, Var};
use drishti_loader::Image;
use drishti_loader::unwind::{UnwindFrame, UnwindTables};
use std::collections::HashMap;

/// A recovered stack frame: the size of the prologue's stack allocation and
/// the callee-saved registers it spills.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Frame {
    /// Bytes the stack pointer is pushed down by (0 = leaf, no frame).
    pub size: u32,
    /// The frame pointer is set up (`mov rbp, rsp` / `mov x29, sp`).
    pub uses_fp: bool,
    /// The old frame pointer is saved.
    pub saves_fp: bool,
    /// The link register is saved (AArch64 only).
    pub saves_lr: bool,
    /// Other callee-saved registers spilled on entry, by name.
    pub saved: Vec<&'static str>,
    /// Every prologue spill as `(register, offset from the entry stack
    /// pointer)` — frame pointer and link register included. The stack
    /// layout of the saved-register area.
    pub slots: Vec<(&'static str, i64)>,
    /// What the unwind table says about this function, when it has an entry.
    pub unwind: Option<UnwindFrame>,
    /// The unwind table and the IR prologue agree on every saved-register
    /// slot (and on the stack size, when the table encodes it). `None` when
    /// there is no table entry to check against.
    pub agrees: Option<bool>,
    /// The prologue is not in the entry block: the compiler *shrink-wrapped*
    /// it into the path that needs a frame (`if (bad) { save; call; }`).
    pub shrink_wrapped: bool,
}

impl Frame {
    /// Compare the IR prologue with an unwind-table frame.
    pub fn check(&mut self, u: UnwindFrame) {
        let mut a: Vec<(&str, i64)> = self.slots.clone();
        let mut b: Vec<(&str, i64)> = u.saved.clone();
        // Vector callee-saved (d8–d15) are not tracked by the integer walk.
        b.retain(|(r, _)| !r.starts_with('d'));
        a.sort_unstable();
        b.sort_unstable();
        let size_ok = u.size.is_none_or(|s| s == self.size);
        self.agrees = Some(a == b && size_ok);
        self.unwind = Some(u);
    }
}

/// A recovered integer signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// Leading integer argument registers read before being written.
    pub params: usize,
    /// The registers those arguments arrive in, by name.
    pub param_regs: Vec<&'static str>,
    /// A return value is written to the return register.
    pub returns: bool,
}

impl Frame {
    /// Recover the frame from the IR of the function's **entry block**.
    pub fn detect(abi: Abi, entry: &[Insn]) -> Frame {
        let (sp, fp, lr) = (abi.sp(), abi.fp(), abi.lr());
        // temp id -> offset of its value relative to the *entry* stack pointer.
        let mut offs: HashMap<u32, i64> = HashMap::new();
        let mut sp_off: i64 = 0;
        let mut min_off: i64 = 0;
        // The frame depth before the latest stack-pointer write: x86-64's
        // `call` is lifted as `push <return address>; call`, and that push
        // belongs to the callee's frame, not ours.
        let mut min_before_push: i64 = 0;
        let mut frame = Frame::default();
        // Registers already overwritten in this block: storing one of those
        // spills a new value, it does not save the caller's.
        let mut written: Vec<RegId> = Vec::new();

        // The register this op writes; it joins `written` once the op has
        // been handled, so `x = x + 1` still reads the entry value.
        let mut pending: Option<RegId> = None;

        for insn in entry {
            if let Some(r) = pending.take()
                && !written.contains(&r)
            {
                written.push(r);
            }
            each_place(&insn.op, |p| {
                if let Place::Reg { id, .. } = p
                    && *id != sp
                {
                    pending = Some(*id);
                }
            });
            match &insn.op {
                // The prologue ends at the first control-flow op.
                Op::Call { .. } | Op::CallInd { .. } => {
                    if abi.ret_addr_on_stack() {
                        min_off = min_before_push;
                    }
                    break;
                }
                Op::Branch { .. } | Op::CBranch { .. } | Op::BranchInd { .. } | Op::Return => {
                    break;
                }
                Op::Bin { dst, op, a, b } => {
                    let (BinOp::Add | BinOp::Sub) = op else {
                        continue;
                    };
                    let Some(base) = offset_of(a, sp, sp_off, &offs) else {
                        continue;
                    };
                    let Var::Const { value, .. } = b else {
                        continue;
                    };
                    let c = *value as i64;
                    let v = if *op == BinOp::Add {
                        base + c
                    } else {
                        base - c
                    };
                    if matches!(dst, Place::Reg { id, .. } if *id == sp) {
                        min_before_push = min_off;
                    }
                    record_offset(dst, v, sp, &mut offs, &mut sp_off, &mut min_off);
                }
                Op::Copy { dst, a } => {
                    if matches!(dst, Place::Reg { id, .. } if *id == fp)
                        && offset_of(a, sp, sp_off, &offs).is_some()
                    {
                        // The frame pointer is set from the stack pointer: the
                        // function keeps a frame. (On Win64 `rbp` is often just
                        // a callee-saved scratch register.)
                        frame.uses_fp = true;
                    }
                    if let Some(v) = offset_of(a, sp, sp_off, &offs) {
                        if matches!(dst, Place::Reg { id, .. } if *id == sp) {
                            min_before_push = min_off;
                        }
                        record_offset(dst, v, sp, &mut offs, &mut sp_off, &mut min_off);
                    }
                }
                Op::Store { addr, a } => {
                    // A store below the entry stack pointer is a spill.
                    let Some(off) = offset_of(addr, sp, sp_off, &offs) else {
                        continue;
                    };
                    if off >= 0 {
                        continue;
                    }
                    let Var::Reg { id, .. } = a else { continue };
                    if frame.slots.iter().any(|(_, o)| *o == off) {
                        continue; // a later store to a saved slot is not a save
                    }
                    // Only the caller's value, stored once, is a save.
                    if written.contains(id)
                        || frame
                            .slots
                            .iter()
                            .any(|(r, _)| abi.reg_name(*id) == Some(r))
                    {
                        continue;
                    }
                    if Some(*id) == lr {
                        frame.saves_lr = true;
                        frame.slots.push(("x30", off));
                    } else if *id == fp {
                        frame.saves_fp = true;
                        frame.slots.push((abi.fp_name(), off));
                    } else if let Some(name) = abi.callee_name(*id) {
                        if frame.saved.contains(&name) {
                            continue;
                        }
                        frame.saved.push(name);
                        frame.slots.push((name, off));
                    }
                }
                _ => {}
            }
        }
        frame.size = min_off.unsigned_abs() as u32;
        frame
    }
}

/// Update the offset of `dst` and the frame depth.
fn record_offset(
    dst: &Place,
    v: i64,
    sp: RegId,
    offs: &mut HashMap<u32, i64>,
    sp_off: &mut i64,
    min_off: &mut i64,
) {
    match dst {
        Place::Temp { id, .. } => {
            offs.insert(*id, v);
        }
        Place::Reg { id, .. } if *id == sp => {
            *sp_off = v;
            *min_off = (*min_off).min(v);
        }
        _ => {}
    }
}

/// Offset of `v` relative to the entry stack pointer, if it tracks `sp`.
fn offset_of(v: &Var, sp: RegId, sp_off: i64, offs: &HashMap<u32, i64>) -> Option<i64> {
    match v {
        Var::Reg { id, .. } if *id == sp => Some(sp_off),
        Var::Temp { id, .. } => offs.get(id).copied(),
        _ => None,
    }
}

impl Signature {
    /// Recover the integer signature from a function's whole IR, with no
    /// knowledge of callees.
    pub fn recover(abi: Abi, insns: &[Insn]) -> Signature {
        Self::recover_with(abi, insns, &mut |_| None)
    }

    /// Recover the signature; `arity(target)` gives the number of integer
    /// arguments a call (or tail jump) target takes, when known. Argument
    /// registers still untouched at such a call are pass-through arguments.
    pub fn recover_with(
        abi: Abi,
        insns: &[Insn],
        arity: &mut dyn FnMut(u64) -> Option<usize>,
    ) -> Signature {
        let names = abi.arg_names();
        let ids: Vec<RegId> = abi.arg_regs();
        let ret = abi.ret();
        #[derive(Clone, Copy, PartialEq)]
        enum Seen {
            Unused,
            Read,
            Written,
        }
        let mut st = vec![Seen::Unused; ids.len()];
        let mut returns = false;

        for insn in insns {
            match &insn.op {
                Op::Call { target } | Op::Branch { target } => {
                    let is_call = matches!(insn.op, Op::Call { .. });
                    if let Some(n) = arity(*target) {
                        for s in st.iter_mut().take(n) {
                            if *s == Seen::Unused {
                                *s = Seen::Read; // passed straight through
                            }
                        }
                    } else if !is_call {
                        continue; // an ordinary jump inside the function
                    }
                    if is_call {
                        // The call clobbers every argument register: a later
                        // read sees the callee's value, not ours.
                        for s in st.iter_mut() {
                            if *s == Seen::Unused {
                                *s = Seen::Written;
                            }
                        }
                    }
                    continue;
                }
                Op::CallInd { .. } => {
                    for s in st.iter_mut() {
                        if *s == Seen::Unused {
                            *s = Seen::Written;
                        }
                    }
                    continue;
                }
                _ => {}
            }
            // `xor r, r` / `sub r, r` is a zeroing idiom: the register is
            // *written*, not read (otherwise a scratch `xor ecx,ecx` would
            // look like an incoming argument).
            let zeroed = match &insn.op {
                Op::Bin {
                    op: BinOp::Xor | BinOp::Sub,
                    a,
                    b,
                    ..
                } => match (a, b) {
                    (Var::Reg { id: x, .. }, Var::Reg { id: y, .. }) if x == y => Some(*x),
                    _ => None,
                },
                _ => None,
            };
            // Reads first: a single op that both reads and writes a register
            // (e.g. `x0 = x0 + 1`) reads the incoming value.
            each_var(&insn.op, |v| {
                let hit = match v {
                    Var::Reg { id, .. } if Some(*id) != zeroed => {
                        ids.iter().position(|a| *a == *id)
                    }
                    _ => None,
                };
                if let Some(i) = hit.filter(|i| st[*i] == Seen::Unused) {
                    st[i] = Seen::Read;
                }
            });
            each_place(&insn.op, |p| {
                let hit = match p {
                    Place::Reg { id, .. } => {
                        if *id == ret {
                            returns = true;
                        }
                        ids.iter().position(|a| *a == *id)
                    }
                    _ => None,
                };
                if let Some(i) = hit.filter(|i| st[*i] == Seen::Unused) {
                    st[i] = Seen::Written;
                }
            });
        }

        let params = st.iter().take_while(|s| **s == Seen::Read).count();
        Signature {
            params,
            param_regs: names.iter().take(params).copied().collect(),
            returns,
        }
    }
}

/// Recover the ABI, frame and signature of the function at `entry`.
/// For many functions, keep one [`AbiCtx`] instead (it shares the unwind
/// index and the callee-signature memo).
pub fn analyze_abi(
    img: &Image,
    analysis: &Analysis,
    entry: u64,
) -> Option<(Abi, Frame, Signature)> {
    AbiCtx::new(img, analysis)?.analyze(entry)
}

/// Deepest callee chain followed for pass-through arguments.
const MAX_DEPTH: u32 = 6;
/// Most callee signatures recovered (lifted) for one `analyze` call, so a
/// single query stays fast; memoised results are free.
const CALLEE_BUDGET: u32 = 256;

/// Frame + signature recovery over one image, with shared state.
pub struct AbiCtx<'a> {
    img: &'a Image,
    analysis: &'a Analysis,
    abi: Abi,
    unwind: UnwindTables<'a>,
    /// Recovered integer-argument count per internal function (`None` while
    /// it is being computed — a recursion cycle).
    params: HashMap<u64, Option<usize>>,
    budget: u32,
}

impl<'a> AbiCtx<'a> {
    pub fn new(img: &'a Image, analysis: &'a Analysis) -> Option<Self> {
        Some(AbiCtx {
            img,
            analysis,
            abi: Abi::of(img)?,
            unwind: UnwindTables::new(img),
            params: HashMap::new(),
            budget: CALLEE_BUDGET,
        })
    }

    pub fn abi(&self) -> Abi {
        self.abi
    }

    /// Frame (checked against the unwind table) and signature of `entry`.
    pub fn analyze(&mut self, entry: u64) -> Option<(Abi, Frame, Signature)> {
        self.budget = CALLEE_BUDGET;
        let cfg = Cfg::build(self.img, self.analysis, entry)?;
        let mut frame = Frame::detect(self.abi, &cfg.blocks.get(cfg.entry)?.insns);
        if frame.slots.is_empty() && frame.size == 0 {
            // Shrink-wrapping: the entry block left sp untouched, so a later
            // block that saves registers below the *same* sp is the prologue.
            // Take the first one in address order.
            let mut order: Vec<usize> = (0..cfg.blocks.len()).filter(|&i| i != cfg.entry).collect();
            order.sort_by_key(|&i| cfg.blocks[i].start);
            for i in order {
                let f = Frame::detect(self.abi, &cfg.blocks[i].insns);
                if !f.slots.is_empty() {
                    frame = f;
                    frame.shrink_wrapped = true;
                    break;
                }
            }
        }
        if let Some(u) = self.unwind.frame_at(entry) {
            frame.check(u);
        }
        let sig = self.signature_of(&cfg, entry, 0);
        Some((self.abi, frame, sig))
    }

    fn signature_of(&mut self, cfg: &Cfg, entry: u64, depth: u32) -> Signature {
        let all: Vec<Insn> = cfg
            .blocks
            .iter()
            .flat_map(|b| b.insns.iter().cloned())
            .collect();
        self.params.insert(entry, None); // in progress
        let abi = self.abi;
        let sig = Signature::recover_with(abi, &all, &mut |t| self.arity(t, entry, depth));
        self.params.insert(entry, Some(sig.params));
        sig
    }

    /// Integer arguments a call target takes, when known: the signature
    /// database for imports and thunks, the callee's own recovered signature
    /// (memoised, small budget per query) for internal functions.
    pub fn callee_arity(&mut self, target: u64) -> Option<usize> {
        self.budget = 8;
        self.arity(target, u64::MAX, 0)
    }

    /// Integer arguments a call/jump target takes, when known.
    fn arity(&mut self, target: u64, from: u64, depth: u32) -> Option<usize> {
        if target == from {
            return None;
        }
        if let Some(s) = self.img.import_at(target) {
            return crate::sigdb::arity(s.display_name());
        }
        let f = self.analysis.function_at(target)?;
        if f.is_thunk {
            return crate::sigdb::arity(&f.name);
        }
        if let Some(p) = self.params.get(&target) {
            return *p; // memoised, or None inside a recursion cycle
        }
        if depth >= MAX_DEPTH || f.insns > 6000 || self.budget == 0 {
            return None;
        }
        self.budget -= 1;
        let cfg = Cfg::build(self.img, self.analysis, target)?;
        Some(self.signature_of(&cfg, target, depth + 1).params)
    }
}

// ---- IR walkers --------------------------------------------------------

/// Call `f` for every `Var` an op reads.
fn each_var(op: &Op, mut f: impl FnMut(&Var)) {
    match op {
        Op::Copy { a, .. }
        | Op::Load { addr: a, .. }
        | Op::Un { a, .. }
        | Op::Zext { a, .. }
        | Op::Sext { a, .. }
        | Op::Trunc { a, .. }
        | Op::Extract { a, .. } => f(a),
        Op::Store { addr, a } => {
            f(addr);
            f(a);
        }
        Op::Bin { a, b, .. } | Op::Concat { hi: a, lo: b, .. } => {
            f(a);
            f(b);
        }
        Op::CBranch { cond, .. } => f(cond),
        Op::BranchInd { target } | Op::CallInd { target } => f(target),
        Op::Intrinsic(i) => {
            for v in &i.ins {
                f(v);
            }
        }
        Op::Branch { .. } | Op::Call { .. } | Op::Return | Op::Undef { .. } => {}
    }
}

/// Call `f` for every `Place` an op writes.
fn each_place(op: &Op, mut f: impl FnMut(&Place)) {
    match op {
        Op::Copy { dst, .. }
        | Op::Load { dst, .. }
        | Op::Bin { dst, .. }
        | Op::Un { dst, .. }
        | Op::Zext { dst, .. }
        | Op::Sext { dst, .. }
        | Op::Trunc { dst, .. }
        | Op::Concat { dst, .. }
        | Op::Extract { dst, .. }
        | Op::Undef { dst } => f(dst),
        Op::Intrinsic(i) => {
            if let Some(p) = &i.out {
                f(p);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use drishti_ir::Arch as IrArch;

    fn a64(name: &str) -> RegId {
        IrArch::Aarch64.reg(name).unwrap()
    }
    fn x64(name: &str) -> RegId {
        IrArch::X86_64.reg(name).unwrap()
    }

    fn call(target: u64) -> Insn {
        Insn::new(0, Op::Call { target })
    }

    /// `open_conn(host, port)` at -O2: `port` was constant-propagated (rsi is
    /// overwritten with a literal) and `host` goes straight to
    /// `getaddrinfo` in rdi without being read. With the callee's arity, rdi
    /// is a pass-through argument.
    #[test]
    fn pass_through_argument_needs_callee_arity() {
        let abi = Abi::SysVAmd64;
        let body = vec![
            copy(
                Place::Reg {
                    id: x64("rsi"),
                    width: 64,
                },
                cst(0x1000),
            ),
            call(0x9000),
        ];
        assert_eq!(Signature::recover(abi, &body).params, 0);
        let s = Signature::recover_with(abi, &body, &mut |t| (t == 0x9000).then_some(4));
        assert_eq!(s.params, 1);
        assert_eq!(s.param_regs, vec!["rdi"]);
    }

    /// After a call, an argument register holds the callee's leftovers: a
    /// later read is not an incoming argument.
    #[test]
    fn reads_after_a_call_are_not_parameters() {
        let abi = Abi::Aapcs64;
        let body = vec![
            call(0x9000),
            copy(
                Place::Reg {
                    id: a64("x19"),
                    width: 64,
                },
                regv(a64("x1")),
            ),
        ];
        assert_eq!(Signature::recover(abi, &body).params, 0);
    }

    fn bin(dst: Place, op: BinOp, a: Var, b: Var) -> Insn {
        Insn::new(0, Op::Bin { dst, op, a, b })
    }
    fn copy(dst: Place, a: Var) -> Insn {
        Insn::new(0, Op::Copy { dst, a })
    }
    fn store(addr: Var, a: Var) -> Insn {
        Insn::new(0, Op::Store { addr, a })
    }
    fn tmp(id: u32) -> Place {
        Place::Temp { id, width: 64 }
    }
    fn tvar(id: u32) -> Var {
        Var::Temp { id, width: 64 }
    }
    fn cst(v: u64) -> Var {
        Var::Const {
            value: v,
            width: 64,
        }
    }
    fn regv(id: RegId) -> Var {
        Var::Reg { id, width: 64 }
    }

    /// The prologue shape the AArch64 corpus emits for `_open_conn`:
    /// `sub sp, sp, #0x60`, then `stp x20,x19,[sp,#0x40]`,
    /// `stp x29,x30,[sp,#0x50]`, `add x29, sp, #0x50`.
    #[test]
    fn aarch64_frame_and_signature() {
        let abi = Abi::Aapcs64;
        let (sp, x19, x20, x29, x30) = (
            abi.sp(),
            a64("x19"),
            a64("x20"),
            abi.fp(),
            abi.lr().unwrap(),
        );
        let prologue = vec![
            bin(tmp(0), BinOp::Sub, regv(sp), cst(0x60)),
            copy(Place::Reg { id: sp, width: 64 }, tvar(0)),
            bin(tmp(1), BinOp::Add, regv(sp), cst(0x40)),
            bin(tmp(2), BinOp::Add, tvar(1), cst(8)),
            store(tvar(1), regv(x20)),
            store(tvar(2), regv(x19)),
            bin(tmp(3), BinOp::Add, regv(sp), cst(0x50)),
            bin(tmp(4), BinOp::Add, tvar(3), cst(8)),
            store(tvar(3), regv(x29)),
            store(tvar(4), regv(x30)),
            bin(tmp(5), BinOp::Add, regv(sp), cst(0x50)),
            copy(Place::Reg { id: x29, width: 64 }, tvar(5)),
        ];
        let f = Frame::detect(abi, &prologue);
        assert_eq!(f.size, 0x60, "frame size");
        assert!(f.uses_fp, "frame pointer set up");
        assert!(f.saves_fp, "x29 spilled");
        assert!(f.saves_lr, "x30 spilled");
        assert_eq!(f.saved, vec!["x20", "x19"]);

        // Three incoming arguments in x0/x1/x2, copied out of the way.
        let body = vec![
            copy(
                Place::Reg {
                    id: a64("x22"),
                    width: 64,
                },
                regv(a64("x2")),
            ),
            copy(
                Place::Reg {
                    id: a64("x21"),
                    width: 64,
                },
                regv(a64("x1")),
            ),
            copy(
                Place::Reg {
                    id: a64("x20"),
                    width: 64,
                },
                regv(a64("x0")),
            ),
        ];
        let s = Signature::recover(abi, &body);
        assert_eq!(s.params, 3);
        assert_eq!(s.param_regs, vec!["x0", "x1", "x2"]);
    }

    /// The x86-64 prologue shape the corpus emits for `_open_conn`:
    /// `push rbp; mov rbp,rsp; push rbx; sub rsp,0x38`.
    #[test]
    fn sysv_frame_and_signature() {
        let abi = Abi::SysVAmd64;
        let (sp, fp) = (abi.sp(), abi.fp());
        let prologue = vec![
            bin(tmp(0), BinOp::Sub, regv(sp), cst(8)),
            copy(Place::Reg { id: sp, width: 64 }, tvar(0)),
            store(tvar(0), regv(fp)),
            copy(Place::Reg { id: fp, width: 64 }, regv(sp)),
            bin(tmp(1), BinOp::Sub, regv(sp), cst(8)),
            copy(Place::Reg { id: sp, width: 64 }, tvar(1)),
            store(tvar(1), regv(x64("rbx"))),
            bin(tmp(2), BinOp::Sub, regv(sp), cst(0x38)),
            copy(Place::Reg { id: sp, width: 64 }, tvar(2)),
        ];
        let f = Frame::detect(abi, &prologue);
        assert_eq!(f.size, 0x48, "8 + 8 + 0x38");
        assert!(f.uses_fp);
        assert!(f.saves_fp);
        assert!(!f.saves_lr, "x86-64 has no link register");
        assert_eq!(f.saved, vec!["rbx"]);

        // `send_all(fd, buf, n)` reads rdi, rsi, rdx.
        let body = vec![
            copy(
                Place::Reg {
                    id: x64("rbx"),
                    width: 64,
                },
                regv(x64("rdi")),
            ),
            copy(
                Place::Reg {
                    id: x64("r12"),
                    width: 64,
                },
                regv(x64("rsi")),
            ),
            copy(
                Place::Reg {
                    id: x64("r13"),
                    width: 64,
                },
                regv(x64("rdx")),
            ),
        ];
        assert_eq!(Signature::recover(abi, &body).params, 3);
        assert!(!Signature::recover(abi, &body).returns);
    }

    /// A register written before it is read is not an incoming argument.
    #[test]
    fn written_before_read_is_not_a_parameter() {
        let abi = Abi::SysVAmd64;
        let rdi = x64("rdi");
        let body = vec![
            copy(Place::Reg { id: rdi, width: 64 }, cst(0)),
            copy(
                Place::Reg {
                    id: x64("rbx"),
                    width: 64,
                },
                regv(rdi),
            ),
            copy(Place::Reg { id: rdi, width: 64 }, cst(1)),
        ];
        assert_eq!(Signature::recover(abi, &body).params, 0);
    }

    /// A return value is proved by a write to the return register.
    #[test]
    fn return_register_write_is_proved() {
        let abi = Abi::Aapcs64;
        let body = vec![copy(
            Place::Reg {
                id: abi.ret(),
                width: 64,
            },
            cst(0),
        )];
        let s = Signature::recover(abi, &body);
        assert!(s.returns);
        assert_eq!(s.params, 0);
    }

    /// `xor ecx, ecx` is a zeroing idiom, not a read of an incoming argument.
    #[test]
    fn zeroing_idiom_is_not_a_parameter() {
        let abi = Abi::SysVAmd64;
        let rcx = x64("rcx");
        let body = vec![
            copy(
                Place::Reg {
                    id: x64("r12"),
                    width: 64,
                },
                regv(x64("rdi")),
            ),
            bin(
                Place::Reg { id: rcx, width: 32 },
                BinOp::Xor,
                Var::Reg { id: rcx, width: 32 },
                Var::Reg { id: rcx, width: 32 },
            ),
        ];
        // rdi is a parameter; the self-xor of rcx is not.
        assert_eq!(Signature::recover(abi, &body).params, 1);
    }
}
