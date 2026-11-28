//! SSA construction (Cytron) and the verifier.
//!
//! Values are versioned **registers and lifter temporaries**; memory is not
//! versioned. φ nodes sit at the top of a block and carry one operand per
//! predecessor, in predecessor order.
//!
//! The verifier is the contract: every value is defined exactly once, and every
//! use is dominated by its definition (a φ operand must be dominated by its
//! definition in the corresponding predecessor). `verify` recomputes definition
//! sites from the blocks, so it does not trust the bookkeeping.

use crate::fasthash::{FastMap as HashMap, FastSet as HashSet};
use crate::{Cfg, Dom, NONE};
use drishti_ir::{BinOp, Op, Place, UnOp, Var, Width};

/// A variable before versioning: a register or a lifter temporary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VarKey {
    Reg(u16),
    Temp(u32),
}

/// A versioned value.
pub type V = u32;

/// A versioned operand: a value, or a constant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operand {
    V(V),
    C(u64),
}

impl Operand {
    pub fn value(self) -> Option<V> {
        match self {
            Operand::V(v) => Some(v),
            Operand::C(_) => None,
        }
    }
}

/// A definition site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Def {
    pub v: V,
    pub width: Width,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtOp {
    Zext,
    Sext,
    Trunc,
}

/// One SSA operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsaOp {
    Copy {
        dst: Def,
        a: Operand,
    },
    Bin {
        dst: Def,
        op: BinOp,
        a: Operand,
        b: Operand,
    },
    Un {
        dst: Def,
        op: UnOp,
        a: Operand,
    },
    Ext {
        dst: Def,
        op: ExtOp,
        a: Operand,
    },
    /// `dst = bits [lo, hi) of a`.
    Extract {
        dst: Def,
        a: Operand,
        lo: Width,
        hi: Width,
    },
    /// `dst = (hi << width(lo)) | lo`; `lo_width` is the low part's width.
    Concat {
        dst: Def,
        hi: Operand,
        lo: Operand,
        lo_width: Width,
    },
    Load {
        dst: Def,
        addr: Operand,
    },
    /// `memory[addr] = a`, `width` bits (kept here because a constant
    /// operand has no width of its own).
    Store {
        addr: Operand,
        a: Operand,
        width: Width,
    },
    Call {
        target: u64,
    },
    CallInd {
        target: Operand,
    },
    Branch {
        /// Target block, or `NONE` when the edge leaves the function.
        target: usize,
    },
    CBranch {
        cond: Operand,
        target: usize,
    },
    Return,
    Undef {
        dst: Def,
    },
    Phi {
        dst: Def,
        /// One operand per predecessor, in `preds` order.
        args: Vec<Operand>,
    },
    Intrinsic {
        name: String,
        ins: Vec<Operand>,
        out: Option<Def>,
    },
    /// An indirect branch (`jmp rax`, `br x8`): a jump table, or an exit
    /// with unknown successors. The target is kept so a decompiler can read
    /// the table back.
    Opaque {
        target: Operand,
    },
}

impl SsaOp {
    pub fn def(&self) -> Option<Def> {
        match self {
            SsaOp::Copy { dst, .. }
            | SsaOp::Bin { dst, .. }
            | SsaOp::Un { dst, .. }
            | SsaOp::Ext { dst, .. }
            | SsaOp::Extract { dst, .. }
            | SsaOp::Concat { dst, .. }
            | SsaOp::Load { dst, .. }
            | SsaOp::Undef { dst }
            | SsaOp::Phi { dst, .. } => Some(*dst),
            SsaOp::Intrinsic { out, .. } => *out,
            _ => None,
        }
    }
    /// The definition site, mutably (used when renumbering values).
    pub fn def_mut(&mut self) -> Option<&mut Def> {
        match self {
            SsaOp::Copy { dst, .. }
            | SsaOp::Bin { dst, .. }
            | SsaOp::Un { dst, .. }
            | SsaOp::Ext { dst, .. }
            | SsaOp::Extract { dst, .. }
            | SsaOp::Concat { dst, .. }
            | SsaOp::Load { dst, .. }
            | SsaOp::Undef { dst }
            | SsaOp::Phi { dst, .. } => Some(dst),
            SsaOp::Intrinsic { out, .. } => out.as_mut(),
            _ => None,
        }
    }
    pub fn uses(&self) -> Vec<Operand> {
        match self {
            SsaOp::Copy { a, .. }
            | SsaOp::Un { a, .. }
            | SsaOp::Ext { a, .. }
            | SsaOp::Extract { a, .. } => vec![*a],
            SsaOp::Bin { a, b, .. } => vec![*a, *b],
            SsaOp::Concat { hi, lo, .. } => vec![*hi, *lo],
            SsaOp::Load { addr, .. } => vec![*addr],
            SsaOp::Store { addr, a, .. } => vec![*addr, *a],
            SsaOp::CallInd { target } | SsaOp::Opaque { target } => vec![*target],
            SsaOp::CBranch { cond, .. } => vec![*cond],
            SsaOp::Intrinsic { ins, .. } => ins.clone(),
            // A φ's operands are uses: dead-code elimination must keep their
            // definitions alive (the verifier checks the φ operands itself).
            SsaOp::Phi { args, .. } => args.clone(),
            _ => Vec::new(),
        }
    }
    /// The operands, mutably (used by the passes).
    pub fn uses_mut(&mut self) -> Vec<&mut Operand> {
        match self {
            SsaOp::Copy { a, .. }
            | SsaOp::Un { a, .. }
            | SsaOp::Ext { a, .. }
            | SsaOp::Extract { a, .. } => vec![a],
            SsaOp::Bin { a, b, .. } => vec![a, b],
            SsaOp::Concat { hi, lo, .. } => vec![hi, lo],
            SsaOp::Load { addr, .. } => vec![addr],
            SsaOp::Store { addr, a, .. } => vec![addr, a],
            SsaOp::CallInd { target } | SsaOp::Opaque { target } => vec![target],
            SsaOp::CBranch { cond, .. } => vec![cond],
            SsaOp::Intrinsic { ins, .. } => ins.iter_mut().collect(),
            SsaOp::Phi { args, .. } => args.iter_mut().collect(),
            _ => Vec::new(),
        }
    }
    /// Does this operation have an effect that must be kept?
    pub fn has_effect(&self) -> bool {
        matches!(
            self,
            SsaOp::Store { .. }
                | SsaOp::Call { .. }
                | SsaOp::CallInd { .. }
                | SsaOp::Branch { .. }
                | SsaOp::CBranch { .. }
                | SsaOp::Return
                | SsaOp::Intrinsic { .. }
                | SsaOp::Opaque { .. }
        )
    }
    /// Is this a φ node?
    pub fn is_phi(&self) -> bool {
        matches!(self, SsaOp::Phi { .. })
    }
}

/// Where a value came from (for the printer and for passes).
#[derive(Debug, Clone)]
pub struct DefInfo {
    pub block: usize,
    pub reg: Option<VarKey>,
    pub width: Width,
    pub is_phi: bool,
    pub addr: u64,
}

#[derive(Debug, Clone)]
pub struct SsaBlock {
    pub start: u64,
    /// φ nodes first, then the block body.
    pub insns: Vec<SsaOp>,
    /// The machine address each operation was lifted from, parallel to
    /// `insns` (a φ has the block start; an entry `undef` has 0).
    pub addrs: Vec<u64>,
    pub preds: Vec<usize>,
    pub succs: Vec<usize>,
}

/// A function in SSA form.
#[derive(Debug, Clone)]
pub struct SsaFn {
    pub name: String,
    pub entry: usize,
    pub blocks: Vec<SsaBlock>,
    /// One entry per value id.
    pub defs: Vec<DefInfo>,
}

impl SsaBlock {
    /// Keep the operations (and their addresses) for which `keep` is true.
    pub fn retain_ops(&mut self, mut keep: impl FnMut(&SsaOp) -> bool) {
        let ops = std::mem::take(&mut self.insns);
        let addrs = std::mem::take(&mut self.addrs);
        let mut addrs = addrs.into_iter();
        for op in ops {
            let a = addrs.next().unwrap_or(self.start);
            if keep(&op) {
                self.insns.push(op);
                self.addrs.push(a);
            }
        }
    }
}

impl SsaFn {
    pub fn phi_count(&self) -> usize {
        self.blocks
            .iter()
            .map(|b| b.insns.iter().filter(|i| i.is_phi()).count())
            .sum()
    }

    /// Build SSA from the CFG. `dom` must be `Dom::compute(cfg)`.
    pub fn build(name: &str, cfg: &Cfg, dom: &Dom) -> SsaFn {
        let n = cfg.blocks.len();
        // 1. Lower every block to pre-SSA operations.
        let mut widths: HashMap<VarKey, Width> = HashMap::default();
        let pre: Vec<Vec<(u64, PreOp)>> = (0..n)
            .map(|b| {
                cfg.blocks[b]
                    .insns
                    .iter()
                    .filter_map(|i| lower(i, cfg, &mut widths).map(|p| (i.addr, p)))
                    .collect()
            })
            .collect();

        // 2. φ placement: iterated dominance frontier of each variable's defs.
        //    Registers get minimal SSA (a φ wherever definitions meet, also
        //    for a value only live at the function's exit — the return
        //    register — which no op reads explicitly). Lifter *temporaries*
        //    are semi-pruned (Briggs et al.): only a temporary read in some
        //    block before that block writes it can need a φ. Temporaries are
        //    per-instruction scratch, so that is almost never; placing φs for
        //    all of them (blocks × temporaries) cost ~150 MB on a
        //    6,000-instruction function before dead-code elimination threw
        //    every one away.
        let df = dom.frontier(cfg);
        let mut globals: HashSet<VarKey> = HashSet::default();
        {
            let mut killed: HashSet<VarKey> = HashSet::default();
            for ops in &pre {
                killed.clear();
                for (_, op) in ops {
                    op.for_each_use(|k| {
                        if !killed.contains(&k) {
                            globals.insert(k);
                        }
                    });
                    if let Some(k) = op.def_key() {
                        killed.insert(k);
                    }
                }
            }
        }
        let mut defsites: HashMap<VarKey, Vec<usize>> = HashMap::default();
        for (b, ops) in pre.iter().enumerate() {
            for (_, op) in ops {
                if let Some(k) = op.def_key()
                    && (matches!(k, VarKey::Reg(_)) || globals.contains(&k))
                {
                    let e = defsites.entry(k).or_default();
                    if e.last() != Some(&b) {
                        e.push(b);
                    }
                }
            }
        }
        // (var, block) → φ slot index in that block.
        let mut phi_var: Vec<Vec<VarKey>> = vec![Vec::new(); n];
        let mut phi_at: HashMap<(VarKey, usize), usize> = HashMap::default();
        // In a fixed variable order: φ order decides value numbering, and
        // with it every name the decompiler prints (was hash order — the
        // same binary printed differently from run to run).
        let mut keys: Vec<VarKey> = defsites.keys().copied().collect();
        keys.sort_unstable();
        for k in keys {
            let sites = &defsites[&k];
            let mut work: Vec<usize> = sites.clone();
            let mut done: HashSet<usize> = HashSet::default();
            while let Some(b) = work.pop() {
                for &f in &df[b] {
                    if phi_at.contains_key(&(k, f)) {
                        continue;
                    }
                    phi_at.insert((k, f), phi_var[f].len());
                    phi_var[f].push(k);
                    if done.insert(f) {
                        work.push(f);
                    }
                }
            }
        }

        // 3. Rename along the dominator tree.
        let mut kids: Vec<Vec<usize>> = vec![Vec::new(); n];
        for i in 0..n {
            if dom.idom[i] != NONE && dom.idom[i] != i {
                kids[dom.idom[i]].push(i);
            }
        }
        let mut r = Renamer {
            defs: Vec::new(),
            widths,
            stacks: HashMap::default(),
            undef: HashMap::default(),
            entry_undefs: Vec::new(),
            phi_args: vec![Vec::new(); n],
            entry: cfg.entry,
        };
        let mut out: Vec<Vec<SsaOp>> = vec![Vec::new(); n];
        let mut out_addr: Vec<Vec<u64>> = vec![Vec::new(); n];
        let mut work = vec![(cfg.entry, false)];
        // The variables each block pushed a version of, so leaving the block
        // pops exactly those (and nothing that belongs to a dominator).
        let mut pushed: Vec<Vec<VarKey>> = vec![Vec::new(); n];
        while let Some((b, done)) = work.pop() {
            if done {
                r.pop(&std::mem::take(&mut pushed[b]));
                continue;
            }
            work.push((b, true));
            let mut count: Vec<VarKey> = Vec::new();
            // φ defs come first: each φ is a new version of its variable.
            for &k in &phi_var[b] {
                let w = r.width_of(k);
                let v = r.new_value(b, Some(k), w, true, cfg.blocks[b].start);
                r.push_stack(k, v);
                count.push(k);
                out[b].push(SsaOp::Phi {
                    dst: Def { v, width: w },
                    args: Vec::new(),
                });
                out_addr[b].push(cfg.blocks[b].start);
            }
            for (pa, op) in &pre[b] {
                let s = r.rename(op, b, *pa);
                out_addr[b].push(*pa);
                if let Some(v) = s.def()
                    && let Some(k) = op.def_key()
                {
                    r.push_stack(k, v.v);
                    count.push(k);
                }
                out[b].push(s);
            }
            // Fill the φ arguments of every successor.
            for &s in &cfg.blocks[b].succs {
                let Some(idx) = cfg.blocks[s].preds.iter().position(|&p| p == b) else {
                    continue;
                };
                for (i, &k) in phi_var[s].iter().enumerate() {
                    let v = r.current(k, cfg.entry);
                    if r.phi_args[s].len() < i + 1 {
                        r.phi_args[s].resize(i + 1, Vec::new());
                    }
                    let args = &mut r.phi_args[s][i];
                    if args.len() < idx + 1 {
                        args.resize(idx + 1, None);
                    }
                    args[idx] = Some(v);
                }
            }
            pushed[b] = count;
            for &k in kids[b].iter().rev() {
                work.push((k, false));
            }
        }

        // 4. Materialise: φ args in predecessor order, plus the entry-block
        //    `undef` definitions created for values used before any def.
        let mut blocks = Vec::with_capacity(n);
        for b in 0..n {
            let mut ops = std::mem::take(&mut out[b]);
            let mut addrs = std::mem::take(&mut out_addr[b]);
            let nphi = phi_var[b].len().min(ops.len());
            let mut body: Vec<SsaOp> = ops.split_off(nphi);
            let mut insns: Vec<SsaOp> = Vec::with_capacity(ops.len());
            for (i, op) in ops.into_iter().enumerate() {
                let args: Vec<Operand> = r.phi_args[b]
                    .get(i)
                    .map(|a| a.iter().map(|o| o.unwrap_or(Operand::C(0))).collect())
                    .unwrap_or_default();
                insns.push(match op {
                    SsaOp::Phi { dst, .. } => SsaOp::Phi { dst, args },
                    other => other,
                });
            }
            // The undef definitions belong at the very top of the entry block.
            if b == cfg.entry {
                let mut undefs = std::mem::take(&mut r.entry_undefs);
                let mut zeros = vec![0u64; undefs.len()];
                let tail = addrs.split_off(nphi.min(addrs.len()));
                zeros.extend(tail);
                addrs.extend(zeros);
                undefs.append(&mut body);
                body = undefs;
            }
            insns.append(&mut body);
            addrs.resize(insns.len(), cfg.blocks[b].start);
            blocks.push(SsaBlock {
                start: cfg.blocks[b].start,
                insns,
                addrs,
                preds: cfg.blocks[b].preds.clone(),
                succs: cfg.blocks[b].succs.clone(),
            });
        }
        let mut defs = r.defs;
        simplify_trivial_phis(cfg, dom, &mut blocks, &mut defs);
        SsaFn {
            name: name.to_string(),
            entry: cfg.entry,
            blocks,
            defs,
        }
    }

    /// Print the SSA form (`drishti ssa --show`).
    pub fn text(&self) -> String {
        let mut s = String::new();
        for (i, b) in self.blocks.iter().enumerate() {
            s.push_str(&format!(
                "bb{}  {:#x}   preds {:?}  succs {:?}\n",
                i, b.start, b.preds, b.succs
            ));
            for op in &b.insns {
                s.push_str(&format!("    {}\n", self.op_text(op)));
            }
        }
        s
    }

    fn op_text(&self, op: &SsaOp) -> String {
        let v = |o: &Operand| match o {
            Operand::V(v) => self.val_text(*v),
            Operand::C(c) => format!("{c:#x}"),
        };
        let d = |x: &Def| self.val_text(x.v);
        match op {
            SsaOp::Copy { dst, a } => format!("{} = {}", d(dst), v(a)),
            SsaOp::Bin { dst, op, a, b } => format!("{} = {:?}({}, {})", d(dst), op, v(a), v(b)),
            SsaOp::Un { dst, op, a } => format!("{} = {:?}({})", d(dst), op, v(a)),
            SsaOp::Ext { dst, op, a } => format!("{} = {:?}({})", d(dst), op, v(a)),
            SsaOp::Extract { dst, a, lo, hi } => {
                format!("{} = extract({}, {lo}, {hi})", d(dst), v(a))
            }
            SsaOp::Concat { dst, hi, lo, .. } => {
                format!("{} = concat({}, {})", d(dst), v(hi), v(lo))
            }
            SsaOp::Load { dst, addr } => format!("{} = load({})", d(dst), v(addr)),
            SsaOp::Store { addr, a, .. } => format!("store({}, {})", v(addr), v(a)),
            SsaOp::Call { target } => format!("call {target:#x}"),
            SsaOp::CallInd { target } => format!("call *{}", v(target)),
            SsaOp::Branch { target } => {
                if *target == NONE {
                    "goto exit".into()
                } else {
                    format!("goto bb{target}")
                }
            }
            SsaOp::CBranch { cond, target } => format!(
                "if {} goto {}",
                v(cond),
                if *target == NONE {
                    "exit".into()
                } else {
                    format!("bb{target}")
                }
            ),
            SsaOp::Return => "return".into(),
            SsaOp::Undef { dst } => format!("{} = undef", d(dst)),
            SsaOp::Phi { dst, args } => {
                let a: Vec<String> = args.iter().map(v).collect();
                format!("{} = phi({})", d(dst), a.join(", "))
            }
            SsaOp::Intrinsic { name, ins, out } => {
                let a: Vec<String> = ins.iter().map(v).collect();
                match out {
                    Some(o) => format!("{} = {}({})", d(o), name, a.join(", ")),
                    None => format!("{}({})", name, a.join(", ")),
                }
            }
            SsaOp::Opaque { target } => format!("jump *{}", v(target)),
        }
    }

    fn val_text(&self, v: V) -> String {
        match self.defs.get(v as usize).and_then(|d| d.reg) {
            Some(VarKey::Reg(r)) => format!("r{}_{}", r, v),
            Some(VarKey::Temp(t)) => format!("t{}_{}", t, v),
            None => format!("v{v}"),
        }
    }
}

/// Pre-SSA operation: like [`SsaOp`] but with unversioned variables.
enum PreOp {
    Copy {
        dst: VarKey,
        width: Width,
        a: Ref,
    },
    Bin {
        dst: VarKey,
        width: Width,
        op: BinOp,
        a: Ref,
        b: Ref,
    },
    Un {
        dst: VarKey,
        width: Width,
        op: UnOp,
        a: Ref,
    },
    Ext {
        dst: VarKey,
        width: Width,
        op: ExtOp,
        a: Ref,
    },
    Load {
        dst: VarKey,
        width: Width,
        addr: Ref,
    },
    Extract {
        dst: VarKey,
        width: Width,
        a: Ref,
        lo: Width,
        hi: Width,
    },
    Concat {
        dst: VarKey,
        width: Width,
        hi: Ref,
        lo: Ref,
        lo_width: Width,
    },
    Store {
        addr: Ref,
        a: Ref,
        width: Width,
    },
    Call {
        target: u64,
    },
    CallInd {
        target: Ref,
    },
    Branch {
        target: usize,
    },
    CBranch {
        cond: Ref,
        target: usize,
    },
    Return,
    Undef {
        dst: VarKey,
        width: Width,
    },
    Intrinsic {
        name: String,
        ins: Vec<Ref>,
        out: Option<(VarKey, Width)>,
    },
    Opaque {
        target: Ref,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ref {
    V(VarKey),
    C(u64),
}

impl PreOp {
    /// The variables this operation reads.
    fn for_each_use(&self, mut f: impl FnMut(VarKey)) {
        let mut r = |x: &Ref| {
            if let Ref::V(k) = x {
                f(*k);
            }
        };
        match self {
            PreOp::Copy { a, .. }
            | PreOp::Un { a, .. }
            | PreOp::Ext { a, .. }
            | PreOp::Extract { a, .. } => r(a),
            PreOp::Load { addr, .. } => r(addr),
            PreOp::Bin { a, b, .. } => {
                r(a);
                r(b);
            }
            PreOp::Concat { hi, lo, .. } => {
                r(hi);
                r(lo);
            }
            PreOp::Store { addr, a, .. } => {
                r(addr);
                r(a);
            }
            PreOp::CallInd { target } | PreOp::Opaque { target } => r(target),
            PreOp::CBranch { cond, .. } => r(cond),
            PreOp::Intrinsic { ins, .. } => ins.iter().for_each(r),
            PreOp::Call { .. } | PreOp::Branch { .. } | PreOp::Return | PreOp::Undef { .. } => {}
        }
    }

    fn def_key(&self) -> Option<VarKey> {
        match self {
            PreOp::Copy { dst, .. }
            | PreOp::Bin { dst, .. }
            | PreOp::Un { dst, .. }
            | PreOp::Ext { dst, .. }
            | PreOp::Load { dst, .. }
            | PreOp::Extract { dst, .. }
            | PreOp::Concat { dst, .. }
            | PreOp::Undef { dst, .. } => Some(*dst),
            PreOp::Intrinsic { out, .. } => out.map(|(k, _)| k),
            _ => None,
        }
    }
}

fn ref_of(v: &Var) -> Ref {
    match v {
        Var::Reg { id, .. } => Ref::V(VarKey::Reg(id.0)),
        Var::Temp { id, .. } => Ref::V(VarKey::Temp(*id)),
        Var::Const { value, .. } => Ref::C(*value),
        Var::Wide { value, .. } => Ref::C(**value as u64),
    }
}

fn key_of(p: &Place) -> VarKey {
    match p {
        Place::Reg { id, .. } => VarKey::Reg(id.0),
        Place::Temp { id, .. } => VarKey::Temp(*id),
    }
}

fn lower(i: &drishti_ir::Insn, cfg: &Cfg, widths: &mut HashMap<VarKey, Width>) -> Option<PreOp> {
    let mut note = |k: VarKey, w: Width| {
        let e = widths.entry(k).or_insert(w);
        *e = (*e).max(w);
    };
    let tgt = |a: u64| cfg.block_at(a).unwrap_or(NONE);
    Some(match &i.op {
        Op::Copy { dst, a } => {
            note(key_of(dst), dst_width(dst));
            PreOp::Copy {
                dst: key_of(dst),
                width: dst_width(dst),
                a: ref_of(a),
            }
        }
        Op::Bin { dst, op, a, b } => {
            note(key_of(dst), dst_width(dst));
            PreOp::Bin {
                dst: key_of(dst),
                width: dst_width(dst),
                op: *op,
                a: ref_of(a),
                b: ref_of(b),
            }
        }
        Op::Un { dst, op, a } => {
            note(key_of(dst), dst_width(dst));
            PreOp::Un {
                dst: key_of(dst),
                width: dst_width(dst),
                op: *op,
                a: ref_of(a),
            }
        }
        Op::Zext { dst, a } | Op::Sext { dst, a } | Op::Trunc { dst, a } => {
            note(key_of(dst), dst_width(dst));
            let op = match i.op {
                Op::Zext { .. } => ExtOp::Zext,
                Op::Sext { .. } => ExtOp::Sext,
                _ => ExtOp::Trunc,
            };
            PreOp::Ext {
                dst: key_of(dst),
                width: dst_width(dst),
                op,
                a: ref_of(a),
            }
        }
        Op::Load { dst, addr } => {
            note(key_of(dst), dst_width(dst));
            PreOp::Load {
                dst: key_of(dst),
                width: dst_width(dst),
                addr: ref_of(addr),
            }
        }
        Op::Store { addr, a } => PreOp::Store {
            addr: ref_of(addr),
            a: ref_of(a),
            width: a.width(),
        },
        Op::Call { target } => PreOp::Call { target: *target },
        Op::CallInd { target } => PreOp::CallInd {
            target: ref_of(target),
        },
        Op::Branch { target } => PreOp::Branch {
            target: tgt(*target),
        },
        Op::CBranch { cond, target } => PreOp::CBranch {
            cond: ref_of(cond),
            target: tgt(*target),
        },
        Op::Return => PreOp::Return,
        Op::Undef { dst } => {
            note(key_of(dst), dst_width(dst));
            PreOp::Undef {
                dst: key_of(dst),
                width: dst_width(dst),
            }
        }
        Op::Intrinsic(x) => {
            let out = x.out.as_ref().map(|p| {
                note(key_of(p), dst_width(p));
                (key_of(p), dst_width(p))
            });
            PreOp::Intrinsic {
                name: x.name.clone(),
                ins: x.ins.iter().map(ref_of).collect(),
                out,
            }
        }
        Op::Concat { dst, hi, lo } => {
            note(key_of(dst), dst_width(dst));
            PreOp::Concat {
                dst: key_of(dst),
                width: dst_width(dst),
                hi: ref_of(hi),
                lo: ref_of(lo),
                lo_width: lo.width(),
            }
        }
        Op::Extract { dst, a, lo, hi } => {
            note(key_of(dst), dst_width(dst));
            PreOp::Extract {
                dst: key_of(dst),
                width: dst_width(dst),
                a: ref_of(a),
                lo: *lo,
                hi: *hi,
            }
        }
        Op::BranchInd { target } => PreOp::Opaque {
            target: ref_of(target),
        },
    })
}

fn dst_width(p: &Place) -> Width {
    match p {
        Place::Reg { width, .. } | Place::Temp { width, .. } => *width,
    }
}

struct Renamer {
    defs: Vec<DefInfo>,
    widths: HashMap<VarKey, Width>,
    stacks: HashMap<VarKey, Vec<V>>,
    /// The entry-block `undef` value for a variable used before any def.
    undef: HashMap<VarKey, V>,
    entry_undefs: Vec<SsaOp>,
    phi_args: Vec<Vec<Vec<Option<Operand>>>>,
    entry: usize,
}

impl Renamer {
    fn width_of(&self, k: VarKey) -> Width {
        match k {
            VarKey::Reg(id) => drishti_ir::RegId(id).width(),
            VarKey::Temp(_) => self.widths.get(&k).copied().unwrap_or(64),
        }
    }

    fn new_value(
        &mut self,
        block: usize,
        reg: Option<VarKey>,
        width: Width,
        is_phi: bool,
        addr: u64,
    ) -> V {
        let v = self.defs.len() as V;
        self.defs.push(DefInfo {
            block,
            reg,
            width,
            is_phi,
            addr,
        });
        v
    }

    fn push_stack(&mut self, k: VarKey, v: V) {
        self.stacks.entry(k).or_default().push(v);
    }

    /// Leave a block: pop one version for every definition it pushed.
    fn pop(&mut self, keys: &[VarKey]) {
        for k in keys {
            if let Some(st) = self.stacks.get_mut(k) {
                st.pop();
                if st.is_empty() {
                    self.stacks.remove(k);
                }
            }
        }
    }

    /// The current version of a variable, creating the entry `undef` if the
    /// variable has not been defined on this path.
    fn current(&mut self, k: VarKey, entry: usize) -> Operand {
        if let Some(&v) = self.stacks.get(&k).and_then(|s| s.last()) {
            return Operand::V(v);
        }
        if let Some(&v) = self.undef.get(&k) {
            return Operand::V(v);
        }
        let w = self.width_of(k);
        let v = self.new_value(entry, Some(k), w, false, 0);
        self.undef.insert(k, v);
        self.entry_undefs.push(SsaOp::Undef {
            dst: Def { v, width: w },
        });
        Operand::V(v)
    }

    fn use_ref(&mut self, r: Ref, entry: usize) -> Operand {
        match r {
            Ref::C(c) => Operand::C(c),
            Ref::V(k) => self.current(k, entry),
        }
    }

    fn rename(&mut self, op: &PreOp, block: usize, addr: u64) -> SsaOp {
        let entry = self.entry;
        match op {
            PreOp::Copy { dst, width, a } => SsaOp::Copy {
                dst: Def {
                    v: self.new_value(block, Some(*dst), *width, false, addr),
                    width: *width,
                },
                a: self.use_ref(*a, entry),
            },
            PreOp::Bin {
                dst,
                width,
                op,
                a,
                b,
            } => SsaOp::Bin {
                dst: Def {
                    v: self.new_value(block, Some(*dst), *width, false, addr),
                    width: *width,
                },
                op: *op,
                a: self.use_ref(*a, entry),
                b: self.use_ref(*b, entry),
            },
            PreOp::Un { dst, width, op, a } => SsaOp::Un {
                dst: Def {
                    v: self.new_value(block, Some(*dst), *width, false, addr),
                    width: *width,
                },
                op: *op,
                a: self.use_ref(*a, entry),
            },
            PreOp::Ext { dst, width, op, a } => SsaOp::Ext {
                dst: Def {
                    v: self.new_value(block, Some(*dst), *width, false, addr),
                    width: *width,
                },
                op: *op,
                a: self.use_ref(*a, entry),
            },
            PreOp::Load {
                dst,
                width,
                addr: a,
            } => SsaOp::Load {
                dst: Def {
                    v: self.new_value(block, Some(*dst), *width, false, addr),
                    width: *width,
                },
                addr: self.use_ref(*a, entry),
            },
            PreOp::Extract {
                dst,
                width,
                a,
                lo,
                hi,
            } => SsaOp::Extract {
                dst: Def {
                    v: self.new_value(block, Some(*dst), *width, false, addr),
                    width: *width,
                },
                a: self.use_ref(*a, entry),
                lo: *lo,
                hi: *hi,
            },
            PreOp::Concat {
                dst,
                width,
                hi,
                lo,
                lo_width,
            } => SsaOp::Concat {
                dst: Def {
                    v: self.new_value(block, Some(*dst), *width, false, addr),
                    width: *width,
                },
                hi: self.use_ref(*hi, entry),
                lo: self.use_ref(*lo, entry),
                lo_width: *lo_width,
            },
            PreOp::Store { addr, a, width } => SsaOp::Store {
                addr: self.use_ref(*addr, entry),
                a: self.use_ref(*a, entry),
                width: *width,
            },
            PreOp::Call { target } => SsaOp::Call { target: *target },
            PreOp::CallInd { target } => SsaOp::CallInd {
                target: self.use_ref(*target, entry),
            },
            PreOp::Branch { target } => SsaOp::Branch { target: *target },
            PreOp::CBranch { cond, target } => SsaOp::CBranch {
                cond: self.use_ref(*cond, entry),
                target: *target,
            },
            PreOp::Return => SsaOp::Return,
            PreOp::Undef { dst, width } => SsaOp::Undef {
                dst: Def {
                    v: self.new_value(block, Some(*dst), *width, false, addr),
                    width: *width,
                },
            },
            PreOp::Intrinsic { name, ins, out } => {
                let out = out.map(|(k, w)| Def {
                    v: self.new_value(block, Some(k), w, false, addr),
                    width: w,
                });
                let ins = ins.iter().map(|r| self.use_ref(*r, entry)).collect();
                SsaOp::Intrinsic {
                    name: name.clone(),
                    ins,
                    out,
                }
            }
            PreOp::Opaque { target } => SsaOp::Opaque {
                target: self.use_ref(*target, entry),
            },
        }
    }
}

/// A φ that merges a value with itself (a loop-carried variable the body never
/// redefines) says nothing: replace it with the one real operand, when that
/// operand dominates the φ's block. Runs to a fixpoint, then renumbers.
fn simplify_trivial_phis(cfg: &Cfg, dom: &Dom, blocks: &mut [SsaBlock], defs: &mut Vec<DefInfo>) {
    for _ in 0..4 {
        let mut sub: HashMap<V, Operand> = HashMap::default();
        for (bi, b) in blocks.iter().enumerate() {
            for op in &b.insns {
                let SsaOp::Phi { dst, args } = op else {
                    continue;
                };
                let mut distinct: Vec<Operand> = Vec::new();
                for a in args {
                    if *a == Operand::V(dst.v) {
                        continue;
                    }
                    if !distinct.contains(a) {
                        distinct.push(*a);
                    }
                }
                if distinct.len() != 1 {
                    continue; // a real merge
                }
                let r = distinct[0];
                let ok = match r {
                    Operand::C(_) => true,
                    Operand::V(v) => defs
                        .get(v as usize)
                        .is_some_and(|d| d.block == bi || dom.dominates(d.block, bi)),
                };
                if ok {
                    sub.insert(dst.v, r);
                }
            }
        }
        if sub.is_empty() {
            return;
        }
        let resolve = |o: Operand, sub: &HashMap<V, Operand>| -> Operand {
            let mut cur = o;
            for _ in 0..8 {
                match cur {
                    Operand::V(v) => match sub.get(&v) {
                        Some(next) => cur = *next,
                        None => return cur,
                    },
                    Operand::C(_) => return cur,
                }
            }
            cur
        };
        let remap = |o: &mut Operand, sub: &HashMap<V, Operand>| *o = resolve(*o, sub);
        for b in blocks.iter_mut() {
            b.retain_ops(|op| !matches!(op, SsaOp::Phi { dst, .. } if sub.contains_key(&dst.v)));
            for op in b.insns.iter_mut() {
                for o in op.uses_mut() {
                    remap(o, &sub);
                }
            }
        }
        let _ = cfg;
        renumber_ssa(blocks, defs);
    }
}

/// Drop bookkeeping for values with no definition left and renumber the rest.
pub(crate) fn renumber_ssa(blocks: &mut [SsaBlock], defs: &mut Vec<DefInfo>) {
    let n = defs.len();
    let mut has_def = vec![false; n];
    for b in blocks.iter() {
        for op in &b.insns {
            if let Some(d) = op.def()
                && (d.v as usize) < n
            {
                has_def[d.v as usize] = true;
            }
        }
    }
    let mut map: Vec<Option<u32>> = vec![None; n];
    let mut fresh = Vec::with_capacity(n);
    for (v, d) in defs.iter().enumerate() {
        if has_def[v] {
            map[v] = Some(fresh.len() as u32);
            fresh.push(d.clone());
        }
    }
    let fix = |v: &mut u32| {
        if let Some(Some(nv)) = map.get(*v as usize) {
            *v = *nv;
        }
    };
    for b in blocks.iter_mut() {
        for op in b.insns.iter_mut() {
            if let Some(d) = op.def_mut() {
                fix(&mut d.v);
            }
            for o in op.uses_mut() {
                fix_operand(o, &fix);
            }
        }
    }
    *defs = fresh;
}

fn fix_operand(o: &mut Operand, fix: &impl Fn(&mut u32)) {
    if let Operand::V(v) = o {
        fix(v);
    }
}

/// Verify the SSA form. Returns one message per violation (empty = valid).
pub fn verify(f: &SsaFn) -> Vec<String> {
    let mut errs = Vec::new();
    let nv = f.defs.len();
    // Definition sites, recomputed from the blocks (the verifier trusts nothing).
    let mut sites: Vec<Option<(usize, usize)>> = vec![None; nv];
    let mut counts = vec![0u32; nv];
    for (bi, b) in f.blocks.iter().enumerate() {
        for (ii, op) in b.insns.iter().enumerate() {
            if let Some(d) = op.def() {
                let v = d.v as usize;
                if v >= nv {
                    errs.push(format!("bb{bi} #{ii}: value {v} is out of range"));
                    continue;
                }
                counts[v] += 1;
                if sites[v].is_none() {
                    sites[v] = Some((bi, ii));
                }
            }
        }
    }
    for (v, &c) in counts.iter().enumerate() {
        if c == 0 {
            errs.push(format!("value {v} has no definition"));
        } else if c > 1 {
            errs.push(format!("value {v} is defined {c} times"));
        }
    }
    // Uses must be dominated by their definition.
    let mut dom: Option<(Cfg, Dom)> = None;
    let mut get_dom = |f: &SsaFn| -> Option<Dom> {
        // Build a minimal CFG from the SSA blocks to reuse the dominator code.
        let cfg = Cfg {
            entry: f.entry,
            blocks: f
                .blocks
                .iter()
                .map(|b| crate::Bb {
                    start: b.start,
                    end: b.start,
                    insns: Vec::new(),
                    succs: b.succs.clone(),
                    preds: b.preds.clone(),
                })
                .collect(),
        };
        let d = Dom::compute(&cfg);
        dom = Some((cfg, d));
        dom.as_ref().map(|(_, d)| d.clone())
    };
    let d = get_dom(f).unwrap();
    let check = |v: V, block: usize, pos: usize, errs: &mut Vec<String>| {
        let Some((db, di)) = sites.get(v as usize).copied().flatten() else {
            errs.push(format!("bb{block} #{pos}: use of undefined value {v}"));
            return;
        };
        if db == block {
            if di >= pos {
                errs.push(format!(
                    "bb{block} #{pos}: value {v} used before its definition at #{di}"
                ));
            }
        } else if !d.dominates(db, block) {
            errs.push(format!(
                "bb{block} #{pos}: value {v} (defined in bb{db}) does not dominate this use"
            ));
        }
    };
    for (bi, b) in f.blocks.iter().enumerate() {
        for (ii, op) in b.insns.iter().enumerate() {
            if let SsaOp::Phi { args, .. } = op {
                if args.len() != b.preds.len() {
                    errs.push(format!(
                        "bb{bi} #{ii}: φ has {} operands for {} predecessors",
                        args.len(),
                        b.preds.len()
                    ));
                }
                for (i, a) in args.iter().enumerate() {
                    let Some(&p) = b.preds.get(i) else { continue };
                    // A φ operand is read on the edge from `p`: its definition
                    // must dominate `p`.
                    if let Operand::V(v) = a {
                        if Some(*v) == op.def().map(|x| x.v) {
                            // A φ's own value is only available at the end of a
                            // predecessor that its block dominates: an edge
                            // coming back round the loop it heads.
                            if !d.dominates(bi, p) {
                                errs.push(format!(
                                    "bb{bi} #{ii}: φ refers to its own result on the edge from bb{p}"
                                ));
                            }
                            continue;
                        }
                        match sites.get(*v as usize).copied().flatten() {
                            None => errs.push(format!("bb{bi} #{ii}: φ operand {v} undefined")),
                            Some((db, _)) => {
                                // Read on the edge out of `p`: the definition
                                // must dominate `p`, or sit in `p` itself.
                                if db != p && !d.dominates(db, p) {
                                    errs.push(format!(
                                        "bb{bi} #{ii}: φ operand {v} (bb{db}) does not dominate predecessor bb{p}"
                                    ));
                                }
                            }
                        }
                    }
                }
                continue;
            }
            for u in op.uses() {
                if let Operand::V(v) = u {
                    check(v, bi, ii, &mut errs);
                }
            }
        }
    }
    errs
}

/// Fold a binary operation on two constants, masked to `width`.
pub fn fold_bin(op: BinOp, a: u64, b: u64, width: Width) -> Option<u64> {
    use BinOp::*;
    let w = width.clamp(1, 64);
    let m = |x: u64| drishti_ir::mask(u128::from(x), w) as u64;
    let s = |x: u64| drishti_ir::sign_extend(u128::from(x), w);
    Some(match op {
        Add => m(a.wrapping_add(b)),
        Sub => m(a.wrapping_sub(b)),
        Mul => m(a.wrapping_mul(b)),
        And => m(a & b),
        Or => m(a | b),
        Xor => m(a ^ b),
        Shl => m(a.wrapping_shl(b as u32)),
        Lshr => m(a.wrapping_shr(b as u32)),
        Ashr => m((s(a) as u64).wrapping_shr(b as u32)),
        Eq => u64::from(a == b),
        Ne => u64::from(a != b),
        Ult => u64::from(m(a) < m(b)),
        Ule => u64::from(m(a) <= m(b)),
        Slt => u64::from(s(a) < s(b)),
        Sle => u64::from(s(a) <= s(b)),
        Udiv => {
            if b == 0 {
                return None;
            }
            m(a / b)
        }
        Sdiv => {
            if b == 0 {
                return None;
            }
            m((s(a) / s(b)) as u64)
        }
        Urem => {
            if b == 0 {
                return None;
            }
            m(a % b)
        }
        Srem => {
            if b == 0 {
                return None;
            }
            m((s(a) % s(b)) as u64)
        }
        // Carry/overflow helpers depend on widths the IR keeps elsewhere.
        Carry | Scarry | Sborrow => return None,
    })
}

pub fn fold_un(op: UnOp, a: u64, width: Width) -> Option<u64> {
    let w = width.clamp(1, 64);
    let m = |x: u64| drishti_ir::mask(u128::from(x), w) as u64;
    Some(match op {
        UnOp::Neg => m(0u64.wrapping_sub(a)),
        UnOp::Not => m(!a),
        UnOp::Popcount => a.count_ones() as u64,
    })
}
