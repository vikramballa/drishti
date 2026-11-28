//! From SSA to statements: expression inlining, block terminators, and the
//! way out of SSA (variables).
//!
//! **Inlining.** A pure value used once is folded into its use, so
//! `t = x0 - x1; N = t <s 0; … if (N != V)` becomes `if (a1 < a2)`. A value
//! that reads memory (a load, a call) is folded only into a use in the
//! **same block** with no store or call in between, so evaluation order is
//! kept. Small pure trees (≤ 3 nodes) are folded even when used more than
//! once. Anything used by a φ is kept in a variable.
//!
//! **Out of SSA.** A φ and its operands form a *web* that would like to share
//! one variable. Liveness is computed over the statements *as placed* (after
//! inlining moved uses), and a web whose members are ever live at the same
//! time is split: each member gets its own variable and each φ gets a fresh
//! copy variable assigned at the end of every predecessor (Sreedhar's
//! method I — always correct, never a lost copy or a swap problem). Webs
//! with no interference keep a single variable and the φ simply disappears.

use crate::ast::Stmt;
use crate::expr::{self, E};
use crate::prep::CallInfo;
use drishti_analysis::abi::Abi;
use drishti_analysis::ssa::{ExtOp, Operand, SsaFn, SsaOp, VarKey};
use drishti_analysis::{Dom, NONE};
use drishti_ir::{BinOp, RegId, Width};
use std::collections::HashMap;

/// How a block ends.
#[derive(Debug, Clone)]
pub enum Term {
    Jump(usize),
    Cond {
        cond: E,
        t: usize,
        f: usize,
    },
    Ret(Option<E>),
    /// No successor and no return (a call that never returns).
    Exit,
    /// A computed jump (jump table) to these blocks. `target` is the jump
    /// address as an expression (`*(int *)(T + i * 4) + T`), which the switch
    /// recovery (`switch.rs`) evaluates for each index.
    Indirect {
        target: Option<E>,
        succs: Vec<usize>,
    },
}

#[derive(Debug, Clone)]
pub struct BlockOut {
    pub start: u64,
    pub stmts: Vec<Stmt>,
    pub term: Term,
    pub term_at: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarKind {
    /// The n-th incoming argument.
    Param(usize),
    Local,
    /// A register read before the function ever set it (not an argument).
    Unaff,
}

#[derive(Debug, Clone)]
pub struct VarInfo {
    pub name: String,
    pub kind: VarKind,
    pub width: Width,
}

pub const NO_VAR: u32 = u32::MAX;

pub struct Body {
    pub blocks: Vec<BlockOut>,
    pub vars: Vec<VarInfo>,
    /// SSA value → variable (`NO_VAR` for values folded into expressions).
    pub val_var: Vec<u32>,
    pub nparams: usize,
    /// Width of the returned value (`None`: the function returns nothing).
    pub ret_width: Option<Width>,
    /// Jump tables read back as `switch` statements (`switch.rs`).
    pub switches: Vec<crate::switch::SwitchInfo>,
}

/// Most addresses kept per statement for the line map.
const MAX_AT: usize = 24;
/// Deepest expression tree built by inlining.
const MAX_DEPTH: usize = 40;

pub struct Builder<'a> {
    pub f: &'a SsaFn,
    pub dom: &'a Dom,
    pub abi: Abi,
    pub calls: &'a [CallInfo],
    /// Recovered integer parameter count.
    pub params: usize,
    /// Addresses whose contents never change once the program is loaded
    /// (import slots, Objective-C selector and class references): a load
    /// from one is a constant and may be repeated at every use.
    pub fixed: &'a dyn Fn(u64) -> bool,
}

struct Use {
    block: usize,
    idx: usize,
    phi: bool,
}

/// A side effect inside a block, for deciding whether a memory read may move
/// past it.
#[derive(Debug, Clone, Copy)]
enum Eff {
    /// A store to the stack slot `[off, off + bytes)` (relative to the entry
    /// stack pointer).
    Stack(i64, i64),
    /// A store through any other pointer.
    Store,
    /// A call (reads and writes anything that escaped).
    Call,
}

/// What evaluating an inlined tree reads: where its first memory access sits
/// in the block, which stack slots it loads, and whether it loads through
/// another pointer or calls something.
#[derive(Debug, Clone, Default)]
struct Reads {
    first: usize,
    stack: Vec<(i64, i64)>,
    other: bool,
    call: bool,
}

impl Reads {
    fn merge(a: Option<Reads>, b: &Reads) -> Reads {
        match a {
            None => b.clone(),
            Some(mut x) => {
                x.first = x.first.min(b.first);
                x.stack.extend(b.stack.iter().copied());
                x.other |= b.other;
                x.call |= b.call;
                x
            }
        }
    }
}

impl<'a> Builder<'a> {
    pub fn run(&self) -> Body {
        let f = self.f;
        let nv = f.defs.len();
        let nb = f.blocks.len();
        let args: Vec<RegId> = self.abi.arg_regs();
        let sp = self.abi.sp();

        // ---- uses and effects ------------------------------------------------
        let mut uses: Vec<Vec<Use>> = (0..nv).map(|_| Vec::new()).collect();
        let mut effects: Vec<Vec<usize>> = vec![Vec::new(); nb];
        for (bi, blk) in f.blocks.iter().enumerate() {
            for (ii, op) in blk.insns.iter().enumerate() {
                if let SsaOp::Phi { args: pa, .. } = op {
                    for (k, a) in pa.iter().enumerate() {
                        if let (Operand::V(v), Some(&p)) = (a, blk.preds.get(k))
                            && let Some(u) = uses.get_mut(*v as usize)
                        {
                            u.push(Use {
                                block: p,
                                idx: usize::MAX,
                                phi: true,
                            });
                        }
                    }
                    continue;
                }
                for u in op.uses() {
                    if let Operand::V(v) = u
                        && let Some(list) = uses.get_mut(v as usize)
                    {
                        list.push(Use {
                            block: bi,
                            idx: ii,
                            phi: false,
                        });
                    }
                }
                if matches!(
                    op,
                    SsaOp::Store { .. }
                        | SsaOp::Intrinsic { .. }
                        | SsaOp::Call { .. }
                        | SsaOp::CallInd { .. }
                ) {
                    effects[bi].push(ii);
                }
            }
        }
        // Stack offsets of values (`sp0 + c`), and the lowest stack address
        // that escapes (passed on, stored, merged): slots below it are
        // private to this function and no pointer or call can touch them.
        let mut spoff: Vec<Option<i64>> = vec![None; nv];
        for &bi in &self.dom.rpo {
            for op in &f.blocks[bi].insns {
                let off = |o: &Operand, spoff: &[Option<i64>]| match o {
                    Operand::V(v) => spoff.get(*v as usize).copied().flatten(),
                    Operand::C(_) => None,
                };
                match op {
                    SsaOp::Undef { dst } => {
                        let d = &f.defs[dst.v as usize];
                        if d.block == f.entry && d.addr == 0 && d.reg == Some(VarKey::Reg(sp.0)) {
                            spoff[dst.v as usize] = Some(0);
                        }
                    }
                    SsaOp::Copy { dst, a } => spoff[dst.v as usize] = off(a, &spoff),
                    SsaOp::Bin {
                        dst,
                        op: bop @ (BinOp::Add | BinOp::Sub),
                        a,
                        b: Operand::C(c),
                    } => {
                        spoff[dst.v as usize] = off(a, &spoff).map(|o| {
                            let c = drishti_ir::sign_extend(u128::from(*c), dst.width.clamp(1, 64))
                                as i64;
                            if *bop == BinOp::Add {
                                o.wrapping_add(c)
                            } else {
                                o.wrapping_sub(c)
                            }
                        });
                    }
                    _ => {}
                }
            }
        }
        let mut escape_min: Option<i64> = None;
        let mut effects: Vec<Vec<(usize, Eff)>> = vec![Vec::new(); nb];
        for (bi, blk) in f.blocks.iter().enumerate() {
            for (ii, op) in blk.insns.iter().enumerate() {
                let off = |o: &Operand| match o {
                    Operand::V(v) => spoff.get(*v as usize).copied().flatten(),
                    Operand::C(_) => None,
                };
                let mut escape =
                    |o: i64| escape_min = Some(escape_min.map_or(o, |m: i64| m.min(o)));
                match op {
                    SsaOp::Load { .. } => {}
                    SsaOp::Store { addr, a, width } => {
                        if let Some(o) = off(a) {
                            escape(o);
                        }
                        effects[bi].push((
                            ii,
                            match off(addr) {
                                Some(o) => Eff::Stack(o, i64::from(*width / 8).max(1)),
                                None => Eff::Store,
                            },
                        ));
                    }
                    SsaOp::Copy { .. } => {}
                    SsaOp::Bin {
                        op: BinOp::Add | BinOp::Sub,
                        b: Operand::C(_),
                        ..
                    } => {}
                    other => {
                        for u in other.uses() {
                            if let Some(o) = off(&u) {
                                escape(o);
                            }
                        }
                        if matches!(
                            other,
                            SsaOp::Intrinsic { .. } | SsaOp::Call { .. } | SsaOp::CallInd { .. }
                        ) && !matches!(other, SsaOp::Intrinsic { name, .. } if name.starts_with("ret:"))
                        {
                            effects[bi].push((ii, Eff::Call));
                        }
                    }
                }
            }
        }
        let private = |o: i64| escape_min.is_none_or(|m| o < m);
        // May a tree with reads `r`, now at position `lo`, move to `hi`? (Its
        // inner loads were already checked up to `lo` when they were folded
        // into it.)
        let blocked = |b: usize, r: &Reads, lo: usize, hi: usize| -> bool {
            let shared = r.call || r.other || r.stack.iter().any(|(o, _)| !private(*o));
            effects[b].iter().any(|&(e, k)| {
                e > lo.max(r.first)
                    && e < hi
                    && match k {
                        Eff::Call | Eff::Store => shared,
                        Eff::Stack(o, n) => {
                            ((r.call || r.other) && !private(o))
                                || r.stack.iter().any(|&(lo, len)| lo < o + n && o < lo + len)
                        }
                    }
            })
        };

        // ---- entry values: parameters, the stack pointer, unaffected regs ---
        let is_entry_undef = |v: u32| -> bool {
            let d = &f.defs[v as usize];
            d.block == f.entry && d.addr == 0 && !d.is_phi
        };
        let mut nparams = self.params;
        for v in 0..nv as u32 {
            if is_entry_undef(v)
                && !uses[v as usize].is_empty()
                && let Some(VarKey::Reg(r)) = f.defs[v as usize].reg
                && let Some(i) = args.iter().position(|a| a.0 == r)
            {
                nparams = nparams.max(i + 1);
            }
        }

        // ---- expression building ----------------------------------------------
        let mut tree: Vec<Option<E>> = vec![None; nv];
        let mut mem: Vec<Option<Reads>> = vec![None; nv];
        let mut at: Vec<Vec<u64>> = vec![Vec::new(); nv];
        let mut mat: Vec<bool> = vec![false; nv];
        // Small pure definitions of values kept in variables: a flag test
        // (`N != V`) may look through them to fold into `a < b`.
        let mut defn: Vec<Option<E>> = vec![None; nv];
        let mut blocks: Vec<BlockOut> = f
            .blocks
            .iter()
            .map(|b| BlockOut {
                start: b.start,
                stmts: Vec::new(),
                term: Term::Exit,
                term_at: Vec::new(),
            })
            .collect();
        let width_of = |v: u32| f.defs.get(v as usize).map_or(64, |d| d.width);
        // Uses not yet consumed: a folded tree is moved into its last user
        // rather than cloned, so big functions do not keep every subtree.
        let mut remaining: Vec<u32> = uses.iter().map(|u| u.len() as u32).collect();

        for &bi in &self.dom.rpo {
            let blk = &f.blocks[bi];
            let mut stmts: Vec<Stmt> = Vec::new();
            let mut pending_ret: Option<(E, Vec<u64>)> = None;
            let mut term: Option<(Term, Vec<u64>)> = None;
            for (ii, op) in blk.insns.iter().enumerate() {
                let addr = blk.addrs.get(ii).copied().unwrap_or(blk.start);
                // Operand → expression, plus the memory position and addresses
                // it carries along.
                let opnd = |o: &Operand,
                            hint: Width,
                            m: &mut Option<Reads>,
                            a: &mut Vec<u64>,
                            tree: &mut Vec<Option<E>>,
                            remaining: &mut Vec<u32>|
                 -> E {
                    match o {
                        Operand::C(c) => expr::con(*c, hint),
                        Operand::V(v) => {
                            let v = *v;
                            let left = remaining.get_mut(v as usize).map(|r| {
                                *r = r.saturating_sub(1);
                                *r
                            });
                            let t = match left {
                                Some(0) => tree.get_mut(v as usize).and_then(|t| t.take()),
                                _ => tree.get(v as usize).and_then(|t| t.clone()),
                            };
                            match t {
                                Some(t) => {
                                    if let Some(p) = &mem[v as usize] {
                                        *m = Some(Reads::merge(m.take(), p));
                                    }
                                    // A stack address is frame bookkeeping (`rbp = rsp - 8`):
                                    // its prologue address does not belong to
                                    // every line that touches a local.
                                    if !matches!(t, E::Sp(_)) {
                                        for x in &at[v as usize] {
                                            if a.len() < MAX_AT && !a.contains(x) {
                                                a.push(*x);
                                            }
                                        }
                                    }
                                    t
                                }
                                None => E::V(v, width_of(v)),
                            }
                        }
                    }
                };
                let mut m: Option<Reads> = None;
                let mut a: Vec<u64> = vec![addr];
                // (value, its expression) for a definition to place.
                let mut def: Option<(u32, E)> = None;
                match op {
                    SsaOp::Phi { dst, .. } => {
                        mat[dst.v as usize] = true;
                    }
                    SsaOp::Undef { dst } => {
                        let v = dst.v;
                        if is_entry_undef(v) {
                            match f.defs[v as usize].reg {
                                Some(VarKey::Reg(r)) if r == sp.0 => {
                                    tree[v as usize] = Some(E::Sp(0));
                                }
                                _ => mat[v as usize] = true,
                            }
                        } else {
                            tree[v as usize] = Some(E::Undef(dst.width));
                        }
                    }
                    SsaOp::Copy { dst, a: x } => {
                        let e = opnd(x, dst.width, &mut m, &mut a, &mut tree, &mut remaining);
                        def = Some((dst.v, e));
                    }
                    SsaOp::Bin {
                        dst,
                        op: bop,
                        a: x,
                        b: y,
                    } => {
                        let cmp = matches!(
                            bop,
                            BinOp::Eq
                                | BinOp::Ne
                                | BinOp::Ult
                                | BinOp::Ule
                                | BinOp::Slt
                                | BinOp::Sle
                                | BinOp::Carry
                                | BinOp::Scarry
                                | BinOp::Sborrow
                        );
                        let hint = |o: &Operand, other: &Operand| -> Width {
                            if !cmp {
                                return dst.width;
                            }
                            match (o, other) {
                                (Operand::C(_), Operand::V(v)) => width_of(*v),
                                (Operand::V(v), _) => width_of(*v),
                                _ => 64,
                            }
                        };
                        let (hx, hy) = (hint(x, y), hint(y, x));
                        let ex = opnd(x, hx, &mut m, &mut a, &mut tree, &mut remaining);
                        let ey = opnd(y, hy, &mut m, &mut a, &mut tree, &mut remaining);
                        def = Some((dst.v, expr::bin(*bop, ex, ey, dst.width)));
                    }
                    SsaOp::Un { dst, op: uop, a: x } => {
                        let e = opnd(x, dst.width, &mut m, &mut a, &mut tree, &mut remaining);
                        def = Some((dst.v, expr::un(*uop, e, dst.width)));
                    }
                    SsaOp::Ext { dst, op: eop, a: x } => {
                        let hint = match eop {
                            ExtOp::Trunc => 64,
                            _ => dst.width,
                        };
                        let e = opnd(x, hint, &mut m, &mut a, &mut tree, &mut remaining);
                        def = Some((dst.v, expr::ext(*eop, e, dst.width)));
                    }
                    SsaOp::Extract { dst, a: x, lo, hi } => {
                        let e = opnd(
                            x,
                            (*hi).max(dst.width),
                            &mut m,
                            &mut a,
                            &mut tree,
                            &mut remaining,
                        );
                        def = Some((dst.v, expr::extract(e, *lo, *hi)));
                    }
                    SsaOp::Concat {
                        dst,
                        hi,
                        lo,
                        lo_width,
                    } => {
                        let eh = opnd(
                            hi,
                            dst.width.saturating_sub(*lo_width),
                            &mut m,
                            &mut a,
                            &mut tree,
                            &mut remaining,
                        );
                        let el = opnd(lo, *lo_width, &mut m, &mut a, &mut tree, &mut remaining);
                        def = Some((dst.v, expr::concat(eh, el, *lo_width, dst.width)));
                    }
                    SsaOp::Load { dst, addr: x } => {
                        let e = opnd(x, 64, &mut m, &mut a, &mut tree, &mut remaining);
                        if let E::C(addr, _) = e
                            && dst.width == 64
                            && (self.fixed)(addr)
                        {
                            def = Some((dst.v, E::Mem(Box::new(e), dst.width)));
                            // `m` unchanged: reading a load-time constant.
                        } else {
                            let here = match x {
                                Operand::V(v) => spoff.get(*v as usize).copied().flatten(),
                                Operand::C(_) => None,
                            };
                            let r = Reads {
                                first: ii,
                                stack: here
                                    .map(|o| vec![(o, i64::from(dst.width / 8).max(1))])
                                    .unwrap_or_default(),
                                other: here.is_none(),
                                call: false,
                            };
                            m = Some(Reads::merge(m.take(), &r));
                            def = Some((dst.v, E::Mem(Box::new(e), dst.width)));
                        }
                    }
                    SsaOp::Store {
                        addr: x,
                        a: y,
                        width,
                    } => {
                        // A callee-saved register spilled in the prologue is
                        // not program state: drop the save.
                        if let Operand::V(v) = y
                            && is_entry_undef(*v)
                            && let Some(VarKey::Reg(r)) = f.defs[*v as usize].reg
                            && !args.iter().any(|q| q.0 == r)
                        {
                            continue;
                        }
                        let ex = opnd(x, 64, &mut m, &mut a, &mut tree, &mut remaining);
                        let ey = opnd(y, *width, &mut m, &mut a, &mut tree, &mut remaining);
                        stmts.push(Stmt::Assign {
                            lhs: E::Mem(Box::new(ex), *width),
                            rhs: ey,
                            at: std::mem::take(&mut a),
                        });
                    }
                    SsaOp::Intrinsic { name, ins, out } => {
                        if let Some(w) = name.strip_prefix("ret:") {
                            let w: Width = w.parse().unwrap_or(64);
                            let e = ins
                                .first()
                                .map(|o| opnd(o, w, &mut m, &mut a, &mut tree, &mut remaining))
                                .unwrap_or(E::Undef(64));
                            pending_ret = Some((e, std::mem::take(&mut a)));
                            continue;
                        }
                        let w = out.map_or(64, |d| d.width);
                        let call = if let Some(k) = name.strip_prefix("call#") {
                            let k: u32 = k.parse().unwrap_or(0);
                            let info = self.calls.get(k as usize);
                            let mut es: Vec<E> = ins
                                .iter()
                                .map(|o| opnd(o, 64, &mut m, &mut a, &mut tree, &mut remaining))
                                .collect();
                            if info.is_some_and(|c| c.indirect) && !es.is_empty() {
                                let t = es.remove(0);
                                E::CallPtr(Box::new(t), es, w)
                            } else {
                                E::Call(k, es, w)
                            }
                        } else {
                            let es: Vec<E> = ins
                                .iter()
                                .map(|o| opnd(o, 64, &mut m, &mut a, &mut tree, &mut remaining))
                                .collect();
                            E::Intrin(name.clone(), es, w)
                        };
                        let r = Reads {
                            first: ii,
                            stack: Vec::new(),
                            other: false,
                            call: true,
                        };
                        m = Some(Reads::merge(m.take(), &r));
                        match out {
                            Some(d) if !uses[d.v as usize].is_empty() => def = Some((d.v, call)),
                            _ => stmts.push(Stmt::Expr {
                                e: call,
                                at: std::mem::take(&mut a),
                            }),
                        }
                    }
                    SsaOp::Call { target } => {
                        stmts.push(Stmt::Expr {
                            e: E::Intrin(format!("call_{target:x}"), Vec::new(), 64),
                            at: std::mem::take(&mut a),
                        });
                    }
                    SsaOp::CallInd { target } => {
                        let t = opnd(target, 64, &mut m, &mut a, &mut tree, &mut remaining);
                        stmts.push(Stmt::Expr {
                            e: E::CallPtr(Box::new(t), Vec::new(), 64),
                            at: std::mem::take(&mut a),
                        });
                    }
                    SsaOp::Branch { target } => {
                        let t = if *target == NONE {
                            Term::Exit
                        } else {
                            Term::Jump(*target)
                        };
                        term = Some((t, std::mem::take(&mut a)));
                    }
                    SsaOp::CBranch { cond, target } => {
                        let c = opnd(cond, 1, &mut m, &mut a, &mut tree, &mut remaining);
                        let other = blk.succs.iter().copied().find(|s| s != target);
                        let t = match (other, *target == NONE) {
                            (Some(fb), true) => {
                                stmts.push(Stmt::If {
                                    cond: c,
                                    then: vec![Stmt::Comment(
                                        "tail jump out of the function".into(),
                                    )],
                                    els: Vec::new(),
                                    at: a.clone(),
                                });
                                Term::Jump(fb)
                            }
                            (Some(fb), false) => Term::Cond {
                                cond: c,
                                t: *target,
                                f: fb,
                            },
                            (None, false) => Term::Jump(*target),
                            (None, true) => Term::Exit,
                        };
                        term = Some((t, std::mem::take(&mut a)));
                    }
                    SsaOp::Return => {
                        let (e, a2) = match pending_ret.take() {
                            Some((e, x)) => (Some(e), x),
                            None => (None, std::mem::take(&mut a)),
                        };
                        term = Some((Term::Ret(e), a2));
                    }
                    SsaOp::Opaque { target } => {
                        let e = opnd(target, 64, &mut m, &mut a, &mut tree, &mut remaining);
                        let t = if blk.succs.is_empty() {
                            Term::Exit
                        } else {
                            Term::Indirect {
                                target: Some(e),
                                succs: blk.succs.clone(),
                            }
                        };
                        term = Some((t, std::mem::take(&mut a)));
                    }
                }
                let Some((v, mut e)) = def else { continue };
                if e.width() == 1 && e.has_flag_op() {
                    let alt = expr::subst(&e, &|x| defn.get(x as usize).cloned().flatten());
                    if !alt.has_flag_op() {
                        e = alt;
                    }
                }
                let vi = v as usize;
                let us = &uses[vi];
                if us.is_empty() {
                    continue;
                }
                let phi_use = us.iter().any(|u| u.phi);
                let leaf = matches!(e, E::C(..) | E::Sp(_) | E::V(..) | E::Var(..) | E::Undef(_));
                let inline = if phi_use {
                    false
                } else if leaf {
                    true
                } else if e.depth() > MAX_DEPTH {
                    false
                } else if let Some(mp) = &m {
                    // Reads memory or calls: only into uses in this block with
                    // nothing in between that could change what it reads. A
                    // small load may be repeated (flag computations read the
                    // same value several times and mostly fold away).
                    let last = us.iter().map(|u| u.idx).max().unwrap_or(0);
                    let calls = matches!(e, E::Call(..) | E::CallPtr(..) | E::Intrin(..))
                        || e.children()
                            .iter()
                            .any(|c| matches!(c, E::Call(..) | E::CallPtr(..)));
                    us.iter().all(|u| u.block == bi)
                        && !blocked(bi, mp, ii, last)
                        && (us.len() == 1 || (!calls && e.size() <= 8))
                } else {
                    us.len() == 1 || e.size() <= 6
                };
                if inline {
                    tree[vi] = Some(e);
                    mem[vi] = m;
                    at[vi] = a;
                } else {
                    mat[vi] = true;
                    if m.is_none() && e.size() <= 5 {
                        defn[vi] = Some(e.clone());
                    }
                    stmts.push(Stmt::Assign {
                        lhs: E::V(v, width_of(v)),
                        rhs: e,
                        at: a,
                    });
                }
            }
            let (t, ta) = match term {
                Some(t) => t,
                None => match blk.succs.first() {
                    Some(&s) => (Term::Jump(s), vec![blk.start]),
                    None => match pending_ret.take() {
                        Some((e, a)) => (Term::Ret(Some(e)), a),
                        None => (Term::Exit, vec![blk.start]),
                    },
                },
            };
            blocks[bi].stmts = stmts;
            blocks[bi].term = t;
            blocks[bi].term_at = ta;
        }

        // ---- out of SSA -------------------------------------------------------
        let mut vars: Vec<VarInfo> = Vec::new();
        for i in 0..nparams {
            vars.push(VarInfo {
                name: format!("a{}", i + 1),
                kind: VarKind::Param(i),
                width: 64,
            });
        }
        let mut val_var = vec![NO_VAR; nv];
        let webs = Webs::compute(f, self.dom, &blocks, &mat);
        let mut next_local = 1usize;
        let mut new_var =
            |vars: &mut Vec<VarInfo>, kind: VarKind, width: Width, name: Option<String>| -> u32 {
                let name = name.unwrap_or_else(|| {
                    let n = format!("v{next_local}");
                    next_local += 1;
                    n
                });
                vars.push(VarInfo { name, kind, width });
                (vars.len() - 1) as u32
            };
        // The variable an entry value names (parameter or unaffected register).
        let entry_name = |v: u32| -> Option<(VarKind, String)> {
            if !is_entry_undef(v) {
                return None;
            }
            let Some(VarKey::Reg(r)) = f.defs[v as usize].reg else {
                return None;
            };
            if let Some(i) = args.iter().position(|a| a.0 == r)
                && i < nparams
            {
                return Some((VarKind::Param(i), format!("a{}", i + 1)));
            }
            let name = RegId(r).info().map_or("reg", |i| i.name);
            Some((VarKind::Unaff, format!("unaff_{name}")))
        };
        // Coalesced webs first: one variable for every member.
        let mut root_var: HashMap<u32, u32> = HashMap::new();
        for v in 0..nv as u32 {
            if !mat[v as usize] {
                continue;
            }
            let r = webs.root(v);
            let shared = webs.in_web(v) && !webs.split(r);
            if shared && let Some(&x) = root_var.get(&r) {
                val_var[v as usize] = x;
                continue;
            }
            let var = match entry_name(v) {
                Some((VarKind::Param(i), _)) => i as u32,
                Some((k, name)) => new_var(&mut vars, k, width_of(v), Some(name)),
                None => new_var(&mut vars, VarKind::Local, width_of(v), None),
            };
            val_var[v as usize] = var;
            if shared {
                root_var.insert(r, var);
            }
        }
        // A web whose first member got a plain local but that also holds a
        // parameter: name it after the parameter.
        for v in 0..nv as u32 {
            if let Some((VarKind::Param(i), _)) = entry_name(v)
                && mat[v as usize]
                && webs.in_web(v)
                && !webs.split(webs.root(v))
            {
                let r = webs.root(v);
                if let Some(&x) = root_var.get(&r)
                    && x as usize != i
                {
                    for (w, slot) in val_var.iter_mut().enumerate() {
                        if *slot == x && webs.root(w as u32) == r {
                            *slot = i as u32;
                        }
                    }
                    root_var.insert(r, i as u32);
                }
            }
        }
        // φ copies.
        for (bi, blk) in f.blocks.iter().enumerate() {
            if self.dom.num[bi] == NONE {
                continue;
            }
            let mut top: Vec<Stmt> = Vec::new();
            for op in &blk.insns {
                let SsaOp::Phi { dst, args: pa } = op else {
                    continue;
                };
                let d = dst.v;
                let split = webs.split(webs.root(d));
                if split {
                    let p = new_var(&mut vars, VarKind::Local, dst.width, None);
                    for (k, arg) in pa.iter().enumerate() {
                        let Some(&pred) = blk.preds.get(k) else {
                            continue;
                        };
                        if self.dom.num[pred] == NONE {
                            continue;
                        }
                        let rhs = match arg {
                            Operand::C(c) => expr::con(*c, dst.width),
                            Operand::V(v) => E::V(*v, width_of(*v)),
                        };
                        blocks[pred].stmts.push(Stmt::Assign {
                            lhs: E::Var(p, dst.width),
                            rhs,
                            at: vec![blk.start],
                        });
                    }
                    top.push(Stmt::Assign {
                        lhs: E::V(d, dst.width),
                        rhs: E::Var(p, dst.width),
                        at: vec![blk.start],
                    });
                } else {
                    let var = val_var[d as usize];
                    for (k, arg) in pa.iter().enumerate() {
                        let Some(&pred) = blk.preds.get(k) else {
                            continue;
                        };
                        if self.dom.num[pred] == NONE {
                            continue;
                        }
                        let rhs = match arg {
                            Operand::C(c) => Some(expr::con(*c, dst.width)),
                            Operand::V(v) if val_var[*v as usize] != var => {
                                Some(E::V(*v, width_of(*v)))
                            }
                            Operand::V(_) => None,
                        };
                        if let Some(rhs) = rhs {
                            blocks[pred].stmts.push(Stmt::Assign {
                                lhs: E::Var(var, dst.width),
                                rhs,
                                at: vec![blk.start],
                            });
                        }
                    }
                }
            }
            if !top.is_empty() {
                top.append(&mut blocks[bi].stmts);
                blocks[bi].stmts = top;
            }
        }

        // Every return hands back a value the code never set (a tail call
        // to a `void` callee, a clobbered register): the function returns
        // nothing.
        let all_undef = blocks.iter().any(|b| matches!(b.term, Term::Ret(Some(_))))
            && blocks.iter().all(|b| match &b.term {
                Term::Ret(Some(e)) => matches!(e, E::Undef(_)),
                _ => true,
            });
        if all_undef {
            for b in &mut blocks {
                if let Term::Ret(Some(_)) = b.term {
                    b.term = Term::Ret(None);
                }
            }
        }
        let ret_width = blocks
            .iter()
            .filter_map(|b| match &b.term {
                Term::Ret(Some(e)) => Some(e.width()),
                _ => None,
            })
            .max();
        Body {
            blocks,
            vars,
            val_var,
            nparams,
            ret_width,
            switches: Vec::new(),
        }
    }
}

/// φ webs: union-find over φ results and operands, with liveness-checked
/// interference.
struct Webs {
    parent: Vec<u32>,
    member: Vec<bool>,
    split_root: Vec<bool>,
}

impl Webs {
    fn root(&self, mut v: u32) -> u32 {
        while let Some(&p) = self.parent.get(v as usize) {
            if p == v {
                break;
            }
            v = p;
        }
        v
    }
    fn in_web(&self, v: u32) -> bool {
        self.member.get(v as usize).copied().unwrap_or(false)
    }
    fn split(&self, r: u32) -> bool {
        self.split_root.get(r as usize).copied().unwrap_or(false)
    }

    fn compute(f: &SsaFn, dom: &Dom, blocks: &[BlockOut], mat: &[bool]) -> Webs {
        let nv = f.defs.len();
        let mut parent: Vec<u32> = (0..nv as u32).collect();
        fn find(p: &mut [u32], mut v: u32) -> u32 {
            while p[v as usize] != v {
                let g = p[p[v as usize] as usize];
                p[v as usize] = g;
                v = g;
            }
            v
        }
        let mut member = vec![false; nv];
        for blk in &f.blocks {
            for op in &blk.insns {
                let SsaOp::Phi { dst, args } = op else {
                    continue;
                };
                member[dst.v as usize] = true;
                for a in args {
                    if let Operand::V(v) = a
                        && (*v as usize) < nv
                        && mat[*v as usize]
                    {
                        member[*v as usize] = true;
                        let (x, y) = (find(&mut parent, dst.v), find(&mut parent, *v));
                        if x != y {
                            parent[y as usize] = x;
                        }
                    }
                }
            }
        }
        for v in 0..nv as u32 {
            let r = find(&mut parent, v);
            parent[v as usize] = r;
        }
        let mut split_root = vec![false; nv];
        // Dense index of the values in webs.
        let ids: Vec<u32> = (0..nv as u32).filter(|v| member[*v as usize]).collect();
        if ids.is_empty() {
            return Webs {
                parent,
                member,
                split_root,
            };
        }
        let mut dense = vec![u32::MAX; nv];
        for (i, v) in ids.iter().enumerate() {
            dense[*v as usize] = i as u32;
        }
        let m = ids.len();
        let words = m.div_ceil(64);
        let nb = f.blocks.len();
        let set = |s: &mut [u64], v: u32| {
            let i = dense[v as usize];
            if i != u32::MAX {
                s[i as usize / 64] |= 1 << (i % 64);
            }
        };
        let clear = |s: &mut [u64], v: u32| {
            let i = dense[v as usize];
            if i != u32::MAX {
                s[i as usize / 64] &= !(1 << (i % 64));
            }
        };
        // Per block: φ results, statement (defs, uses), φ operands sent to
        // each successor, terminator uses.
        let leaves = |e: &E, out: &mut Vec<u32>| {
            e.walk(&mut |x| {
                if let E::V(v, _) = x {
                    out.push(*v);
                }
            });
        };
        struct Info {
            phi_defs: Vec<u32>,
            stmts: Vec<(Option<u32>, Vec<u32>)>,
            term_uses: Vec<u32>,
        }
        let mut info: Vec<Info> = Vec::with_capacity(nb);
        for (bi, b) in blocks.iter().enumerate() {
            let mut phi_defs = Vec::new();
            for op in &f.blocks[bi].insns {
                if let SsaOp::Phi { dst, .. } = op {
                    phi_defs.push(dst.v);
                }
            }
            let mut stmts = Vec::new();
            for s in &b.stmts {
                let mut u = Vec::new();
                let mut d = None;
                match s {
                    Stmt::Assign { lhs, rhs, .. } => {
                        leaves(rhs, &mut u);
                        match lhs {
                            E::V(v, _) => d = Some(*v),
                            other => leaves(other, &mut u),
                        }
                    }
                    Stmt::Expr { e, .. } => leaves(e, &mut u),
                    Stmt::If { cond, .. } => leaves(cond, &mut u),
                    _ => {}
                }
                stmts.push((d, u));
            }
            let mut term_uses = Vec::new();
            match &b.term {
                Term::Cond { cond, .. } => leaves(cond, &mut term_uses),
                Term::Ret(Some(e)) => leaves(e, &mut term_uses),
                Term::Indirect {
                    target: Some(e), ..
                } => leaves(e, &mut term_uses),
                _ => {}
            }
            info.push(Info {
                phi_defs,
                stmts,
                term_uses,
            });
        }
        // φ operands each block sends: (successor's φ result, operand).
        let mut sends: Vec<Vec<(u32, Operand)>> = vec![Vec::new(); nb];
        for blk in &f.blocks {
            for op in &blk.insns {
                let SsaOp::Phi { dst, args } = op else {
                    continue;
                };
                for (k, a) in args.iter().enumerate() {
                    if let Some(&p) = blk.preds.get(k) {
                        sends[p].push((dst.v, *a));
                    }
                }
            }
        }
        let mut live_in = vec![vec![0u64; words]; nb];
        let mut live_out = vec![vec![0u64; words]; nb];
        let order: Vec<usize> = dom.rpo.iter().rev().copied().collect();
        let mut changed = true;
        let mut rounds = 0;
        while changed && rounds < 200 {
            changed = false;
            rounds += 1;
            for &b in &order {
                let mut out = vec![0u64; words];
                for &s in &f.blocks[b].succs {
                    for (o, i) in out.iter_mut().zip(&live_in[s]) {
                        *o |= *i;
                    }
                }
                for (_, a) in &sends[b] {
                    if let Operand::V(v) = a {
                        set(&mut out, *v);
                    }
                }
                let mut live = out.clone();
                for v in &info[b].term_uses {
                    set(&mut live, *v);
                }
                for (d, u) in info[b].stmts.iter().rev() {
                    if let Some(d) = d {
                        clear(&mut live, *d);
                    }
                    for v in u {
                        set(&mut live, *v);
                    }
                }
                for d in &info[b].phi_defs {
                    clear(&mut live, *d);
                }
                if live != live_in[b] || out != live_out[b] {
                    live_in[b] = live;
                    live_out[b] = out;
                    changed = true;
                }
            }
        }
        // Interference: at each definition, another member of the same web
        // must not be live.
        let root_of = |v: u32| parent[v as usize];
        let bad = |live: &[u64], d: u32, split_root: &mut Vec<bool>| {
            if !member[d as usize] {
                return;
            }
            let r = root_of(d);
            for (wi, word) in live.iter().enumerate() {
                let mut w = *word;
                while w != 0 {
                    let bit = w.trailing_zeros() as usize;
                    w &= w - 1;
                    let x = ids[wi * 64 + bit];
                    if x != d && root_of(x) == r {
                        split_root[r as usize] = true;
                        return;
                    }
                }
            }
        };
        for &b in &dom.rpo {
            let mut live = live_out[b].clone();
            for v in &info[b].term_uses {
                set(&mut live, *v);
            }
            // A constant operand is a write of the web's variable at the end
            // of this block.
            for (d, a) in &sends[b] {
                if let Operand::C(_) = a {
                    bad(&live, *d, &mut split_root);
                }
            }
            for (d, u) in info[b].stmts.iter().rev() {
                if let Some(d) = d {
                    bad(&live, *d, &mut split_root);
                    clear(&mut live, *d);
                }
                for v in u {
                    set(&mut live, *v);
                }
            }
            for d in &info[b].phi_defs {
                bad(&live, *d, &mut split_root);
            }
            // Entry values are defined before the first statement.
            if b == f.entry {
                for v in 0..nv as u32 {
                    let dd = &f.defs[v as usize];
                    if dd.block == f.entry && dd.addr == 0 && !dd.is_phi {
                        bad(&live, v, &mut split_root);
                    }
                }
            }
        }
        Webs {
            parent,
            member,
            split_root,
        }
    }
}
