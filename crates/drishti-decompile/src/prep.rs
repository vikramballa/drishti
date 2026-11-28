//! IR preparation before SSA: make calls, returns and sub-register reads
//! explicit, so the SSA form carries the data flow the C output needs.
//!
//! * A call becomes `out = INTRINSIC call#N(arg0, arg1, …)`: the arguments
//!   are the ABI argument registers (as many as the callee takes — from the
//!   signature database, the callee's recovered signature, or, for variadic
//!   and unknown callees, the argument registers set up just before the
//!   call), the result is the return register, and every other
//!   caller-saved register is clobbered (`UNDEF`) so no value appears to
//!   survive the call.
//! * On x86-64 the `call` instruction's own push of the return address (and
//!   the stack-pointer moves around it) is dropped: the callee's `ret` pops
//!   it again, so the net effect on the caller is nothing.
//! * A jump to another function (a tail call) becomes a call plus a return.
//! * A return becomes `INTRINSIC ret(x0/rax)` + `RETURN` when the function
//!   returns a value, so the returned value is a use the SSA keeps alive.
//! * A read of a register's low bits (`w0`, `eax`, `al`) becomes an explicit
//!   `TRUNC` of the whole register: the SSA form names whole registers.

use drishti_analysis::Cfg;
use drishti_analysis::abi::{Abi, AbiCtx};
use drishti_analysis::sigdb::{self, Proto};
use drishti_disasm::analyze::Analysis;
use drishti_ir::{Insn, Op, Place, RegId, Var};
use drishti_loader::Image;
use std::collections::{BTreeMap, HashMap, HashSet};

/// One call site's callee.
#[derive(Debug, Clone)]
pub struct CallInfo {
    /// The direct target, if known.
    pub target: Option<u64>,
    /// The callee's display name (`printf`, `sub_100003f20`); empty for an
    /// indirect call (the target expression is the intrinsic's first input).
    pub name: String,
    /// The library prototype, when the signature database knows the callee.
    pub proto: Option<Proto>,
    pub indirect: bool,
    /// An Objective-C message send (B8): how the selector is passed.
    pub send: Option<crate::objc::Send>,
}

/// First temporary id the preparation pass allocates (well above anything
/// a lifter uses for one instruction).
const FRESH_TEMP: u32 = 1 << 30;

pub struct Env<'a, 'b> {
    pub img: &'a Image,
    pub analysis: &'a Analysis,
    pub abi: Abi,
    pub ctx: &'b mut AbiCtx<'a>,
    /// The function returns a value in the return register.
    pub returns: bool,
    /// Memo: width of the value each internal callee returns.
    pub ret_widths: &'b mut HashMap<u64, u16>,
    /// Memo: integer arguments each callee takes (`None`: unknown — also
    /// remembered, so an unknown callee is not re-lifted at every call).
    pub arities: &'b mut HashMap<u64, Option<usize>>,
    /// Objective-C metadata (Mach-O with `__objc_*` sections).
    pub objc: Option<&'b crate::objc::Objc<'a>>,
    /// The `__objc_selrefs` slot loaded into the selector register before
    /// the call being emitted (set per call by `prepare`).
    pub selref: Option<u64>,
}

/// Rewrite the CFG's IR in place. Returns the call table the `call#N`
/// intrinsics index into.
pub fn prepare(cfg: &mut Cfg, env: &mut Env) -> Vec<CallInfo> {
    let starts: HashSet<u64> = cfg.blocks.iter().map(|b| b.start).collect();
    let mut calls: Vec<CallInfo> = Vec::new();
    let mut fresh = FRESH_TEMP;
    let x86 = env.abi != Abi::Aapcs64;
    let sp = env.abi.sp();
    let args = env.abi.arg_regs();
    let ret = env.abi.ret();
    let clobbered = clobbers(env.abi);
    // Apple AArch64 passes variadic arguments on the stack.
    let stack_varargs = env.abi == Abi::Aapcs64 && env.img.format == drishti_model::Format::Macho;
    // The returned value's width: the widest write of the return register
    // outside calls (`mov w0, #0` → 32).
    let ret_w = cfg
        .blocks
        .iter()
        .flat_map(|b| b.insns.iter())
        .filter_map(|i| match (&i.op, dest(&i.op)) {
            (Op::Call { .. } | Op::CallInd { .. }, _) => None,
            (_, Some(Place::Reg { id, width })) if id == ret => Some(width),
            _ => None,
        })
        .max()
        .unwrap_or(64);

    for bi in 0..cfg.blocks.len() {
        let has_succs = !cfg.blocks[bi].succs.is_empty();
        let insns = std::mem::take(&mut cfg.blocks[bi].insns);
        // x86: the addresses of `call` instructions, whose push of the return
        // address is dropped.
        let call_addrs: HashSet<u64> = if x86 {
            insns
                .iter()
                .filter(|i| matches!(i.op, Op::Call { .. } | Op::CallInd { .. }))
                .map(|i| i.addr)
                .collect()
        } else {
            HashSet::new()
        };
        let mut out: Vec<Insn> = Vec::with_capacity(insns.len() + 8);
        // Argument registers written since the block start or the last call.
        let mut written = vec![false; args.len()];
        // Stack-pointer temporaries (`t = sp + c`) and the outgoing-argument
        // slots stored since the last call, by offset.
        let mut sp_tmp: HashMap<(bool, u32), i64> = HashMap::new();
        let mut stored: BTreeMap<i64, u16> = BTreeMap::new();
        // Registers/temporaries loaded from an import's pointer slot in this
        // block (`mov r12, [objc_msgSend@GOT]` … `call r12`).
        let mut slot_loads: HashMap<(bool, u32), u64> = HashMap::new();
        // Known constant values (`adrp x8, page` / `add t, x8, #off`), so a
        // load's address is known when it is computed.
        let mut known: HashMap<(bool, u32), u64> = HashMap::new();
        // Registers loaded from a `__objc_selrefs` slot: the selector a
        // following `objc_msgSend` sends (so its arity is known here).
        let mut sel_loads: HashMap<(bool, u32), u64> = HashMap::new();

        for mut insn in insns {
            let addr = insn.addr;
            if call_addrs.contains(&addr) {
                let drop = match &insn.op {
                    Op::Store { .. } => true,
                    Op::Copy { dst, .. } | Op::Bin { dst, .. } => {
                        matches!(dst, Place::Reg { id, .. } if *id == sp)
                    }
                    _ => false,
                };
                if drop {
                    continue;
                }
            }
            env.selref = args
                .get(1)
                .and_then(|r| sel_loads.get(&(true, u32::from(r.0))).copied());
            match &insn.op {
                Op::Call { target } => {
                    let t = *target;
                    let extra = if stack_varargs {
                        &stored
                    } else {
                        &BTreeMap::new()
                    };
                    emit_call(
                        env,
                        &mut calls,
                        &mut out,
                        &mut fresh,
                        addr,
                        Some(t),
                        None,
                        None,
                        &written,
                        extra,
                    );
                    clobber(&mut out, addr, &clobbered);
                    written.iter_mut().for_each(|w| *w = false);
                    stored.clear();
                    continue;
                }
                Op::CallInd { target } => {
                    let slot = key_of(target).and_then(|k| slot_loads.get(&k).copied());
                    let t = target.clone();
                    let mut pre = Vec::new();
                    let t = split_reads_var(t, addr, &mut fresh, &mut pre);
                    out.extend(pre);
                    emit_call(
                        env,
                        &mut calls,
                        &mut out,
                        &mut fresh,
                        addr,
                        None,
                        Some(t),
                        slot,
                        &written,
                        &BTreeMap::new(),
                    );
                    clobber(&mut out, addr, &clobbered);
                    written.iter_mut().for_each(|w| *w = false);
                    stored.clear();
                    continue;
                }
                Op::Branch { target } if !starts.contains(target) && is_function(env, *target) => {
                    // A tail call: call, then return what the callee returned.
                    let t = *target;
                    emit_call(
                        env,
                        &mut calls,
                        &mut out,
                        &mut fresh,
                        addr,
                        Some(t),
                        None,
                        None,
                        &written,
                        &BTreeMap::new(),
                    );
                    emit_return(env, &mut out, addr, ret, ret_w, &mut fresh);
                    continue;
                }
                Op::BranchInd { target } if !has_succs => {
                    // An indirect jump with no known successors: a tail call
                    // through a register or an import slot.
                    let slot = key_of(target).and_then(|k| slot_loads.get(&k).copied());
                    let t = target.clone();
                    let mut pre = Vec::new();
                    let t = split_reads_var(t, addr, &mut fresh, &mut pre);
                    out.extend(pre);
                    emit_call(
                        env,
                        &mut calls,
                        &mut out,
                        &mut fresh,
                        addr,
                        None,
                        Some(t),
                        slot,
                        &written,
                        &BTreeMap::new(),
                    );
                    emit_return(env, &mut out, addr, ret, ret_w, &mut fresh);
                    continue;
                }
                Op::Return => {
                    // The width of the last write to the return register in
                    // this block, if there is one (`mov w0, #0` → 32).
                    let w = out
                        .iter()
                        .rev()
                        .find_map(|i| match dest(&i.op) {
                            Some(Place::Reg { id, width }) if id == ret => Some(width),
                            _ => None,
                        })
                        .unwrap_or(ret_w);
                    emit_return(env, &mut out, addr, ret, w, &mut fresh);
                    continue;
                }
                _ => {}
            }
            // Track stores to the outgoing-argument area (`sp + 8k`), also
            // through copies of the stack pointer (`mov x9, sp`).
            let key = |v: &Var| -> Option<(bool, u32)> {
                match v {
                    Var::Reg { id, .. } => Some((true, u32::from(id.0))),
                    Var::Temp { id, .. } => Some((false, *id)),
                    _ => None,
                }
            };
            let off_of = |v: &Var, m: &HashMap<(bool, u32), i64>| -> Option<i64> {
                match v {
                    Var::Reg { id, .. } if *id == sp => Some(0),
                    _ => key(v).and_then(|k| m.get(&k).copied()),
                }
            };
            match &insn.op {
                Op::Store { addr: x, a } => {
                    if let Some(o) = off_of(x, &sp_tmp) {
                        stored.insert(o, a.width());
                    }
                }
                op => {
                    if let Some(d) = dest(op) {
                        if matches!(d, Place::Reg { id, .. } if id == sp) {
                            sp_tmp.clear();
                            stored.clear();
                        } else {
                            let dk = key(&Var::from(d));
                            let off = match op {
                                Op::Copy { a, .. } => off_of(a, &sp_tmp),
                                Op::Bin {
                                    op: drishti_ir::BinOp::Add,
                                    a,
                                    b: Var::Const { value, .. },
                                    ..
                                } => off_of(a, &sp_tmp).map(|o| o.wrapping_add(*value as i64)),
                                _ => None,
                            };
                            if let Some(k) = dk {
                                match off {
                                    Some(o) => {
                                        sp_tmp.insert(k, o);
                                    }
                                    None => {
                                        sp_tmp.remove(&k);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Some(d) = dest(&insn.op)
                && let Some(k) = key_of(&Var::from(d))
            {
                let val = |v: &Var| -> Option<u64> {
                    match v {
                        Var::Const { value, .. } => Some(*value),
                        _ => key_of(v).and_then(|j| known.get(&j).copied()),
                    }
                };
                let value = match &insn.op {
                    Op::Copy { a, .. } => val(a),
                    Op::Bin {
                        op: drishti_ir::BinOp::Add,
                        a,
                        b,
                        ..
                    } => val(a).zip(val(b)).map(|(x, y)| x.wrapping_add(y)),
                    _ => None,
                };
                let slot = match &insn.op {
                    Op::Load { addr: x, .. } => val(x).filter(|a| env.img.import_at(*a).is_some()),
                    Op::Copy { a, .. } => key_of(a).and_then(|j| slot_loads.get(&j).copied()),
                    _ => None,
                };
                let selref = match &insn.op {
                    Op::Load { addr: x, .. } => val(x).filter(|a| {
                        env.img
                            .section_name(*a)
                            .is_some_and(|s| s.ends_with("__objc_selrefs"))
                    }),
                    Op::Copy { a, .. } => key_of(a).and_then(|j| sel_loads.get(&j).copied()),
                    _ => None,
                };
                match selref {
                    Some(v) => sel_loads.insert(k, v),
                    None => sel_loads.remove(&k),
                };
                match value {
                    Some(v) => known.insert(k, v),
                    None => known.remove(&k),
                };
                match slot {
                    Some(sl) => slot_loads.insert(k, sl),
                    None => slot_loads.remove(&k),
                };
            }
            let mut pre = Vec::new();
            split_reads(&mut insn.op, addr, &mut fresh, &mut pre);
            out.extend(pre);
            if let Some(Place::Reg { id, .. }) = dest(&insn.op)
                && let Some(i) = args.iter().position(|a| *a == id)
            {
                written[i] = true;
            }
            out.push(insn);
        }
        cfg.blocks[bi].insns = out;
    }
    calls
}

/// Identity of a register or temporary (for per-block tracking).
fn key_of(v: &Var) -> Option<(bool, u32)> {
    match v {
        Var::Reg { id, .. } => Some((true, u32::from(id.0))),
        Var::Temp { id, .. } => Some((false, *id)),
        _ => None,
    }
}

fn is_function(env: &Env, target: u64) -> bool {
    env.img.import_at(target).is_some() || env.analysis.function_at(target).is_some()
}

/// Display name of a call target: the import or function name without the
/// Mach-O leading underscore and the `$NOCANCEL` / `@GLIBC` / `@plt` tails.
pub fn callee_name(img: &Image, analysis: &Analysis, target: u64) -> String {
    let raw: Option<String> = img
        .import_at(target)
        .map(|s| s.display_name().to_string())
        .or_else(|| analysis.function_at(target).map(|f| f.name.to_string()));
    match raw {
        Some(n) if !n.is_empty() && !n.starts_with("sub_") && !n.starts_with("fcn.") => {
            clean_name(&n)
        }
        _ => format!("sub_{target:x}"),
    }
}

/// `_printf$NOCANCEL` → `printf`; `memcpy@GLIBC_2.14` → `memcpy`.
pub fn clean_name(raw: &str) -> String {
    // Mangled Swift (`_$s10Foundation…`): module/type/member, not the `_`
    // that precedes the `$`.
    if let Some(s) = crate::objc::swift_ident(raw) {
        return s;
    }
    // An Objective-C method named from the runtime metadata.
    if (raw.starts_with("-[") || raw.starts_with("+[")) && raw.ends_with(']') {
        return crate::objc::method_ident(raw);
    }
    let n = raw.split(['$', '@']).next().unwrap_or(raw);
    let n = n.strip_prefix('_').unwrap_or(n);
    let s: String = n
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() || s.starts_with(|c: char| c.is_ascii_digit()) {
        format!("f_{s}")
    } else {
        s
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_call(
    env: &mut Env,
    calls: &mut Vec<CallInfo>,
    out: &mut Vec<Insn>,
    fresh: &mut u32,
    addr: u64,
    target: Option<u64>,
    ind: Option<Var>,
    // For an indirect call: the import pointer slot the target was loaded
    // from, which names the callee.
    slot: Option<u64>,
    written: &[bool],
    stack: &BTreeMap<i64, u16>,
) {
    let args = env.abi.arg_regs();
    let named = target.or(slot.filter(|s| env.img.import_at(*s).is_some()));
    let (name, proto) = match named {
        Some(t) => {
            let name = callee_name(env.img, env.analysis, t);
            let raw = env
                .img
                .import_at(t)
                .map(|s| s.display_name().to_string())
                .or_else(|| env.analysis.function_at(t).map(|f| f.name.to_string()))
                .unwrap_or_default();
            (name, sigdb::prototype(&raw))
        }
        None => (String::new(), None),
    };
    // Argument registers set up just before the call (leading run).
    let set_up = written.iter().take_while(|w| **w).count();
    let send = match (env.objc, named) {
        (Some(o), Some(t)) => o.send_kind(env.img, t, &name),
        _ => None,
    };
    let n = match (&send, &proto, target) {
        // A selector stub sets the selector register itself: the receiver,
        // then one argument per colon (from the third register on).
        (Some(crate::objc::Send::Stub(sel)), ..) => {
            let k = 2 + crate::objc::selector_arity(sel);
            if crate::objc::Objc::variadic_selector(sel) {
                k.max(set_up)
            } else {
                k
            }
        }
        // `objc_msgSend(recv, sel, …)`: one argument per colon of the
        // selector loaded just before; otherwise what the caller set up (the
        // printer keeps as many as the selector has colons).
        (Some(_), ..) => match env.selref.zip(env.objc).and_then(|(r, o)| o.selector_at(r)) {
            Some(sel) if !crate::objc::Objc::variadic_selector(&sel) => {
                2 + crate::objc::selector_arity(&sel)
            }
            _ => set_up.max(2),
        },
        (None, p, t) => match (p, t) {
            (Some(p), _) if !p.variadic => p.params.len(),
            (Some(p), _) => p.params.len().max(set_up),
            (None, Some(t)) => {
                let k = match env.arities.get(&t) {
                    Some(k) => *k,
                    None => {
                        let k = env.ctx.callee_arity(t);
                        env.arities.insert(t, k);
                        k
                    }
                };
                k.unwrap_or(set_up)
            }
            (None, None) => set_up,
        },
    }
    .min(args.len());
    let mut ins: Vec<Var> = Vec::with_capacity(n + 1);
    if let Some(t) = ind {
        ins.push(t);
    }
    if matches!(send, Some(crate::objc::Send::Stub(_))) {
        // Receiver, then the selector's arguments (x2, x3, …): x1 is the
        // stub's business.
        ins.extend(args.first().map(|r| Var::reg(*r)));
        ins.extend(
            args.iter()
                .skip(2)
                .take(n.saturating_sub(2))
                .map(|r| Var::reg(*r)),
        );
    } else {
        ins.extend(args.iter().take(n).map(|r| Var::reg(*r)));
    }
    // Variadic arguments on the stack (Apple AArch64): `sp + 0, 8, 16, …`
    // stored just before the call. Message sends are not C variadics: their
    // arguments follow the method's own (fixed) prototype in registers.
    let variadic_send = match &send {
        Some(crate::objc::Send::Stub(sel)) => crate::objc::Objc::variadic_selector(sel),
        // Plain sends: the selector is only known after SSA; Apple AArch64
        // passes a variadic tail on the stack, so collect what was stored
        // there just before the call (the printer drops it otherwise).
        Some(_) => true,
        None => false,
    };
    let stack_variadic = match &send {
        Some(_) => variadic_send,
        None => proto.as_ref().is_some_and(|p| p.variadic),
    };
    if stack_variadic {
        let sp = env.abi.sp();
        let mut k = 0i64;
        while let Some(&w) = stack.get(&(k * 8)) {
            let (ta, tv) = (*fresh, fresh.wrapping_add(1));
            *fresh = fresh.wrapping_add(2);
            out.push(Insn::new(
                addr,
                Op::Bin {
                    dst: Place::temp(ta, 64),
                    op: drishti_ir::BinOp::Add,
                    a: Var::reg(sp),
                    b: Var::con(u128::from(k as u64 * 8), 64),
                },
            ));
            out.push(Insn::new(
                addr,
                Op::Load {
                    dst: Place::temp(tv, w),
                    addr: Var::temp(ta, 64),
                },
            ));
            ins.push(Var::temp(tv, w));
            k += 1;
        }
    }
    // The result: as wide as the callee returns it; a `void` callee only
    // clobbers the return register.
    let rw: Option<u16> = match (&proto, target) {
        _ if send.is_some() => Some(64),
        (Some(p), _) => match p.ret {
            "void" => None,
            "int" | "uint" => Some(32),
            "short" | "ushort" => Some(16),
            "char" | "uchar" => Some(8),
            _ => Some(64),
        },
        (None, Some(t)) => Some(callee_ret_width(env, t)),
        (None, None) => Some(64),
    };
    let k = calls.len();
    calls.push(CallInfo {
        target,
        name,
        // A send's arguments follow the method, not `objc_msgSend`'s C
        // prototype (which would type the first argument `const char *`).
        proto: if send.is_some() { None } else { proto },
        indirect: target.is_none(),
        send,
    });
    let ret = env.abi.ret();
    out.push(Insn::new(
        addr,
        Op::intrinsic(&format!("call#{k}"), ins, rw.map(|w| Place::reg_w(ret, w))),
    ));
    if rw.is_none() {
        out.push(Insn::new(
            addr,
            Op::Undef {
                dst: Place::reg(ret),
            },
        ));
    }
}

/// Width of the value an internal function returns: the widest last write
/// of the return register before any of its returns (64 when unknown).
fn callee_ret_width(env: &mut Env, target: u64) -> u16 {
    if let Some(w) = env.ret_widths.get(&target) {
        return *w;
    }
    let ret = env.abi.ret();
    let small = env
        .analysis
        .function_at(target)
        .is_some_and(|f| !f.is_thunk && f.insns <= 4000);
    let w = if small {
        linear_ir(env.img, env.analysis, target, 4000)
            .map(|ir| {
                // Before each return: the last write of the return register,
                // looking back no further than the previous jump.
                let mut best: Option<u16> = None;
                for (i, insn) in ir.iter().enumerate() {
                    if !matches!(insn.op, Op::Return) {
                        continue;
                    }
                    let w = ir[..i]
                        .iter()
                        .rev()
                        .take_while(|x| {
                            !matches!(x.op, Op::Branch { .. } | Op::Return | Op::Call { .. })
                        })
                        .find_map(|x| match dest(&x.op) {
                            Some(Place::Reg { id, width }) if id == ret => Some(width),
                            _ => None,
                        })
                        .unwrap_or(64);
                    best = Some(best.map_or(w, |b| b.max(w)));
                }
                best.unwrap_or(64)
            })
            .unwrap_or(64)
    } else {
        64
    };
    env.ret_widths.insert(target, w);
    w
}

fn emit_return(env: &Env, out: &mut Vec<Insn>, addr: u64, ret: RegId, w: u16, fresh: &mut u32) {
    if env.returns {
        let v = split_reads_var(Var::reg_w(ret, w), addr, fresh, out);
        // The width rides in the name: constant propagation may replace
        // the operand with a bare constant, which has no width.
        out.push(Insn::new(
            addr,
            Op::intrinsic(&format!("ret:{w}"), vec![v], None),
        ));
    }
    out.push(Insn::new(addr, Op::Return));
}

fn clobber(out: &mut Vec<Insn>, addr: u64, regs: &[RegId]) {
    for r in regs {
        out.push(Insn::new(
            addr,
            Op::Undef {
                dst: Place::reg(*r),
            },
        ));
    }
}

/// Caller-saved integer registers other than the return register.
fn clobbers(abi: Abi) -> Vec<RegId> {
    let names: &[&str] = match abi {
        Abi::Aapcs64 => &[
            "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
            "x14", "x15", "x16", "x17",
        ],
        Abi::SysVAmd64 => &["rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"],
        Abi::Win64 => &["rcx", "rdx", "r8", "r9", "r10", "r11"],
    };
    names.iter().filter_map(|n| abi.ir_arch().reg(n)).collect()
}

fn dest(op: &Op) -> Option<Place> {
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
        | Op::Undef { dst } => Some(*dst),
        Op::Intrinsic(i) => i.out,
        _ => None,
    }
}

/// Replace every narrow register read in `op` with a temporary holding an
/// explicit truncation of the whole register (emitted into `pre`).
fn split_reads(op: &mut Op, addr: u64, fresh: &mut u32, pre: &mut Vec<Insn>) {
    let fix = |v: &mut Var, fresh: &mut u32, pre: &mut Vec<Insn>| {
        let taken = std::mem::replace(v, Var::con(0, 1));
        *v = split_reads_var(taken, addr, fresh, pre);
    };
    match op {
        Op::Copy { a, .. }
        | Op::Un { a, .. }
        | Op::Zext { a, .. }
        | Op::Sext { a, .. }
        | Op::Trunc { a, .. }
        | Op::Extract { a, .. } => fix(a, fresh, pre),
        Op::Load { addr: a, .. } => fix(a, fresh, pre),
        Op::Store { addr: x, a } => {
            fix(x, fresh, pre);
            fix(a, fresh, pre);
        }
        Op::Bin { a, b, .. } => {
            fix(a, fresh, pre);
            fix(b, fresh, pre);
        }
        Op::Concat { hi, lo, .. } => {
            fix(hi, fresh, pre);
            fix(lo, fresh, pre);
        }
        Op::CBranch { cond, .. } => fix(cond, fresh, pre),
        Op::BranchInd { target } | Op::CallInd { target } => fix(target, fresh, pre),
        Op::Intrinsic(i) => {
            for v in i.ins.iter_mut() {
                fix(v, fresh, pre);
            }
        }
        _ => {}
    }
}

fn split_reads_var(v: Var, addr: u64, fresh: &mut u32, pre: &mut Vec<Insn>) -> Var {
    match v {
        Var::Reg { id, width } if width < id.width() => {
            let t = *fresh;
            *fresh = fresh.wrapping_add(1);
            pre.push(Insn::new(
                addr,
                Op::Trunc {
                    dst: Place::temp(t, width),
                    a: Var::reg(id),
                },
            ));
            Var::temp(t, width)
        }
        other => other,
    }
}

/// Does any caller read the return register after calling `entry`?
/// `Some(false)` when every call site found overwrites it (or ignores it)
/// first: the function returns nothing useful (`void`). `None` without
/// callers to look at.
pub fn callers_use_result(img: &Image, analysis: &Analysis, abi: Abi, entry: u64) -> Option<bool> {
    let f = analysis.function_at(entry)?;
    let ret = abi.ret();
    let mut checked = 0usize;
    for &c in f.called_by.iter().take(8) {
        let Some(ir) = linear_ir(img, analysis, c, 20_000) else {
            continue;
        };
        for (i, insn) in ir.iter().enumerate() {
            if !matches!(insn.op, Op::Call { target } if target == entry) {
                continue;
            }
            checked += 1;
            // Straight-line code after the call, up to the next jump.
            let after = ir.get(i + 1..).unwrap_or(&[]);
            let end = after
                .iter()
                .position(|x| {
                    matches!(
                        x.op,
                        Op::Branch { .. } | Op::CBranch { .. } | Op::BranchInd { .. }
                    )
                })
                .map_or(after.len(), |p| p + 1);
            if reads_first(&after[..end], ret) == Some(true) {
                return Some(true);
            }
        }
    }
    (checked > 0).then_some(false)
}

/// Is `reg` read before it is written in `insns`? `None` when neither
/// happens. A return counts as a read (the value may be passed on).
fn reads_first(insns: &[Insn], reg: RegId) -> Option<bool> {
    for i in insns {
        let mut read = false;
        let mut visit = |v: &Var| {
            if matches!(v, Var::Reg { id, .. } if *id == reg) {
                read = true;
            }
        };
        match &i.op {
            Op::Copy { a, .. }
            | Op::Un { a, .. }
            | Op::Zext { a, .. }
            | Op::Sext { a, .. }
            | Op::Trunc { a, .. }
            | Op::Extract { a, .. } => visit(a),
            Op::Load { addr, .. } => visit(addr),
            Op::Store { addr, a } => {
                visit(addr);
                visit(a);
            }
            Op::Bin { a, b, .. } => {
                visit(a);
                visit(b);
            }
            Op::Concat { hi, lo, .. } => {
                visit(hi);
                visit(lo);
            }
            Op::CBranch { cond, .. } => visit(cond),
            Op::BranchInd { target } | Op::CallInd { target } => visit(target),
            Op::Intrinsic(x) => x.ins.iter().for_each(&mut visit),
            Op::Return => return Some(true),
            Op::Call { .. } => return Some(false),
            _ => {}
        }
        if read {
            return Some(true);
        }
        if matches!(dest(&i.op), Some(Place::Reg { id, .. }) if id == reg) {
            return Some(false);
        }
    }
    None
}

/// The function's IR in address order, lifted straight from its byte ranges
/// (no CFG exploration): cheap enough to look at many callers and callees.
fn linear_ir(img: &Image, analysis: &Analysis, entry: u64, max_insns: u32) -> Option<Vec<Insn>> {
    let f = analysis.function_at(entry)?;
    if f.insns > max_insns {
        return None;
    }
    let mut out = Vec::new();
    for &(s, e) in f.ranges.iter() {
        match img.arch {
            drishti_model::Arch::Aarch64 => {
                let mut pc = s;
                while pc.checked_add(4).is_some_and(|x| x <= e) {
                    let Some(b) = img.read(pc, 4).filter(|b| b.len() >= 4) else {
                        break;
                    };
                    let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                    drishti_ir::a64::lift(w, pc, &mut out);
                    pc += 4;
                }
            }
            drishti_model::Arch::X86_64 => {
                drishti_disasm::lift::lift_x64_range(img, s, e, &mut out);
            }
            _ => return None,
        }
    }
    Some(out)
}
