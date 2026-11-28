//! Type recovery v1 (spec §7.4 item 7, milestone B6): simple constraint
//! propagation over the statements, no subtyping.
//!
//! Evidence, strongest first:
//! 1. **Library prototypes** (`drishti_analysis::sigdb`): an argument passed
//!    to `strlen` is a `char *`, the value `malloc` returns is a `void *`.
//! 2. **Memory use**: a value used as a load/store address is a pointer; the
//!    access width gives the pointee (`*(int *)p` → `int *p`).
//! 3. **Signedness** from comparisons (`<` signed vs unsigned), signed
//!    division / arithmetic shift, and sign extensions.
//! 4. **Width** of the value's definition, narrowed when every use of a
//!    64-bit register only reads its low 32 bits (`int a1`, not `long a1`).
//!
//! Facts flow along copies (`x = y`) in both directions until nothing
//! changes. Stack slots get the same treatment, keyed by their offset.

use crate::ast::Stmt;
use crate::build::{Body, Term};
use crate::expr::E;
use crate::prep::CallInfo;
use drishti_analysis::ssa::ExtOp;
use drishti_ir::{BinOp, Width};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default)]
struct Fact {
    named: Option<String>,
    ptr: bool,
    pointee: Option<Width>,
    signed: i32,
    unsigned: i32,
    /// Narrowest width the value is read at, and whether it is ever read
    /// whole.
    narrow: Option<Width>,
    full: bool,
}

/// A stack slot (a local variable in the frame).
#[derive(Debug, Clone)]
pub struct Slot {
    pub width: Width,
    /// The slot's address is taken (passed to a call, indexed): it is an
    /// array or a structure, declared as a byte array of `size` bytes.
    pub addr_taken: bool,
    pub size: u64,
    pub ty: String,
}

/// Recovered types.
#[derive(Debug, Clone, Default)]
pub struct Types {
    /// C type of each variable (parallel to `Body::vars`).
    pub var: Vec<String>,
    pub slots: BTreeMap<i64, Slot>,
    pub ret: String,
}

impl Types {
    /// The slot containing offset `o`: (slot offset, slot).
    pub fn slot_at(&self, o: i64) -> Option<(i64, &Slot)> {
        let (base, s) = self.slots.range(..=o).next_back()?;
        let size = if s.addr_taken {
            s.size.max(u64::from(s.width / 8))
        } else {
            u64::from(s.width / 8).max(1)
        };
        if o < base.saturating_add(size as i64) {
            Some((*base, s))
        } else {
            None
        }
    }

    pub fn is_pointer(&self, var: u32) -> bool {
        self.var.get(var as usize).is_some_and(|t| t.ends_with('*'))
    }
    pub fn is_unsigned(&self, var: u32) -> bool {
        self.var
            .get(var as usize)
            .is_some_and(|t| t.starts_with('u') || t.ends_with('*'))
    }
    /// Pointee width of a pointer variable (`int *` → 32).
    pub fn pointee(&self, var: u32) -> Option<Width> {
        let t = self.var.get(var as usize)?;
        let base = t.strip_suffix('*')?.trim().trim_start_matches("const ");
        match base {
            "char" | "uchar" => Some(8),
            "short" | "ushort" => Some(16),
            "int" | "uint" => Some(32),
            "long" | "ulong" => Some(64),
            _ => None,
        }
    }
}

/// C integer type for a width.
pub fn int_ty(w: Width, signed: bool) -> &'static str {
    match (w, signed) {
        (1, _) => "bool",
        (8, true) => "char",
        (8, false) => "uchar",
        (16, true) => "short",
        (16, false) => "ushort",
        (32, true) => "int",
        (32, false) => "uint",
        (64, true) => "long",
        (64, false) => "ulong",
        (128, _) => "__int128",
        (_, true) => "long",
        (_, false) => "ulong",
    }
}

fn clean(t: &str) -> String {
    t.trim_start_matches("const ").to_string()
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    Var(u32),
    Slot(i64),
}

struct Infer<'a> {
    body: &'a Body,
    is_string: &'a dyn Fn(u64) -> bool,
    calls: &'a [CallInfo],
    facts: BTreeMap<Key, Fact>,
    copies: Vec<(Key, Key)>,
    slot_width: BTreeMap<i64, Width>,
    addr_taken: BTreeMap<i64, bool>,
}

impl Infer<'_> {
    fn key(&self, e: &E) -> Option<Key> {
        match e {
            E::V(v, _) => {
                let x = *self.body.val_var.get(*v as usize)?;
                (x != crate::build::NO_VAR).then_some(Key::Var(x))
            }
            E::Var(x, _) => Some(Key::Var(*x)),
            E::Mem(a, _) => match **a {
                E::Sp(o) => Some(Key::Slot(o)),
                _ => None,
            },
            _ => None,
        }
    }
    fn fact(&mut self, k: Key) -> &mut Fact {
        self.facts.entry(k).or_default()
    }
    fn named(&mut self, e: &E, ty: &str) {
        match e {
            // A stack address passed where a pointer is expected: the slot
            // holds what the pointer points to.
            E::Sp(o) => {
                self.addr_taken.insert(*o, true);
            }
            _ => {
                if let Some(k) = self.key(e) {
                    let f = self.fact(k);
                    if f.named.is_none() {
                        f.named = Some(clean(ty));
                    }
                }
            }
        }
    }
    fn sign(&mut self, e: &E, signed: bool) {
        let e = match e {
            E::Ext(ExtOp::Trunc, inner, _) => inner,
            other => other,
        };
        if let Some(k) = self.key(e) {
            let f = self.fact(k);
            if signed {
                f.signed += 1;
            } else {
                f.unsigned += 1;
            }
        }
    }
    fn pointer(&mut self, addr: &E, w: Width) {
        match addr {
            E::V(..) | E::Var(..) | E::Mem(..) => {
                if let Some(k) = self.key(addr) {
                    let f = self.fact(k);
                    f.ptr = true;
                    if f.pointee.is_none() {
                        f.pointee = Some(w);
                    }
                }
            }
            E::Bin(BinOp::Add, base, off, _) => {
                if let Some(k) = self.key(base) {
                    let f = self.fact(k);
                    f.ptr = true;
                    // `p + i` with a variable index: an array of the access
                    // width; `p + k` with a constant offset that is a whole
                    // number of elements: a weaker guess of the same.
                    let aligned = match **off {
                        E::C(k, _) => w >= 8 && k % u64::from(w / 8) == 0,
                        _ => true,
                    };
                    if aligned && f.pointee.is_none() {
                        f.pointee = Some(w);
                    }
                }
            }
            E::Sp(o) => {
                let e = self.slot_width.entry(*o).or_insert(w);
                *e = (*e).max(w);
            }
            _ => {}
        }
    }

    fn visit(&mut self, e: &E) {
        match e {
            E::V(..) | E::Var(..) => {
                if let Some(k) = self.key(e) {
                    self.fact(k).full = true;
                }
            }
            E::Ext(ExtOp::Trunc, inner, w) if matches!(**inner, E::V(..) | E::Var(..)) => {
                if let Some(k) = self.key(inner) {
                    let f = self.fact(k);
                    f.narrow = Some(f.narrow.map_or(*w, |n: Width| n.min(*w)));
                }
            }
            E::Ext(op, inner, _) => {
                if *op == ExtOp::Sext {
                    self.sign(inner, true);
                } else if *op == ExtOp::Zext {
                    self.sign(inner, false);
                }
                self.visit(inner);
            }
            E::Sp(o) => {
                self.addr_taken.insert(*o, true);
            }
            E::Mem(a, w) => {
                self.pointer(a, *w);
                if let E::Sp(o) = **a {
                    let s = self.slot_width.entry(o).or_insert(*w);
                    *s = (*s).max(*w);
                    if let Some(k) = self.key(e) {
                        self.fact(k).full = true;
                    }
                } else {
                    self.visit(a);
                }
            }
            E::Bin(op, a, b, _) => {
                match op {
                    BinOp::Slt | BinOp::Sle | BinOp::Sdiv | BinOp::Srem => {
                        self.sign(a, true);
                        self.sign(b, true);
                    }
                    BinOp::Ashr => self.sign(a, true),
                    BinOp::Ult | BinOp::Ule | BinOp::Udiv | BinOp::Urem => {
                        self.sign(a, false);
                        self.sign(b, false);
                    }
                    _ => {}
                }
                // A pointer plus/minus an offset keeps being a pointer: and a
                // stack address with a variable index is an array.
                if let (BinOp::Add, E::Sp(o)) = (op, &**a) {
                    self.addr_taken.insert(*o, true);
                    self.visit(b);
                    return;
                }
                self.visit(a);
                self.visit(b);
            }
            E::Call(k, args, _) => {
                if let Some(p) = self.calls.get(*k as usize).and_then(|c| c.proto.clone()) {
                    for (a, t) in args.iter().zip(p.params.iter()) {
                        self.named(a, t);
                    }
                }
                for a in args {
                    self.visit(a);
                }
            }
            other => {
                for c in other.children() {
                    self.visit(c);
                }
            }
        }
    }

    fn stmts(&mut self, v: &[Stmt]) {
        for s in v {
            match s {
                Stmt::Assign { lhs, rhs, .. } => {
                    if let E::Mem(a, w) = lhs {
                        self.pointer(a, *w);
                        if !matches!(**a, E::Sp(_)) {
                            self.visit(a);
                        }
                    }
                    if let Some(l) = self.key(lhs) {
                        if let Some(r) = self.key(rhs) {
                            self.copies.push((l, r));
                        }
                        if let E::Call(k, _, _) = rhs
                            && let Some(p) =
                                self.calls.get(*k as usize).and_then(|c| c.proto.as_ref())
                            && p.ret != "void"
                        {
                            let t = clean(p.ret);
                            let f = self.fact(l);
                            if f.named.is_none() {
                                f.named = Some(t);
                            }
                        }
                        if matches!(rhs, E::Sp(_)) {
                            self.fact(l).ptr = true;
                        }
                        if let E::C(c, 64) = rhs
                            && (self.is_string)(*c)
                        {
                            let f = self.fact(l);
                            if f.named.is_none() {
                                f.named = Some("char *".into());
                            }
                        }
                    }
                    self.visit(rhs);
                }
                Stmt::Expr { e, .. } => self.visit(e),
                Stmt::If {
                    cond, then, els, ..
                } => {
                    self.visit(cond);
                    self.stmts(then);
                    self.stmts(els);
                }
                Stmt::Loop { body, .. } => self.stmts(body),
                Stmt::While { cond, body, .. } | Stmt::DoWhile { body, cond, .. } => {
                    self.visit(cond);
                    self.stmts(body);
                }
                Stmt::Switch {
                    on, cases, default, ..
                } => {
                    self.visit(on);
                    for c in cases {
                        self.stmts(&c.body);
                    }
                    if let Some(d) = default {
                        self.stmts(d);
                    }
                }
                Stmt::Return { e: Some(e), .. } => self.visit(e),
                _ => {}
            }
        }
    }
}

/// Infer types for a function body.
pub fn infer(body: &Body, calls: &[CallInfo], is_string: &dyn Fn(u64) -> bool) -> Types {
    let mut inf = Infer {
        body,
        is_string,
        calls,
        facts: BTreeMap::new(),
        copies: Vec::new(),
        slot_width: BTreeMap::new(),
        addr_taken: BTreeMap::new(),
    };
    for b in &body.blocks {
        inf.stmts(&b.stmts);
        match &b.term {
            Term::Cond { cond, .. } => inf.visit(cond),
            Term::Ret(Some(e)) => inf.visit(e),
            _ => {}
        }
    }
    // Propagate along copies until stable.
    for _ in 0..4 {
        let mut changed = false;
        for (a, b) in inf.copies.clone() {
            let (fa, fb) = (
                inf.facts.get(&a).cloned().unwrap_or_default(),
                inf.facts.get(&b).cloned().unwrap_or_default(),
            );
            for (dst, src) in [(a, &fb), (b, &fa)] {
                let d = inf.fact(dst);
                if d.named.is_none() && src.named.is_some() {
                    d.named = src.named.clone();
                    changed = true;
                }
                if !d.ptr && src.ptr {
                    d.ptr = true;
                    d.pointee = d.pointee.or(src.pointee);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let ty_of = |f: &Fact, width: Width| -> String {
        if let Some(n) = &f.named {
            return n.clone();
        }
        if f.ptr {
            return match f.pointee {
                Some(8) => "char *",
                Some(16) => "short *",
                Some(32) => "int *",
                Some(64) => "long *",
                _ => "void *",
            }
            .to_string();
        }
        let w = match (f.narrow, f.full) {
            (Some(n), false) => n.min(width),
            _ => width,
        };
        int_ty(w, f.unsigned <= f.signed).to_string()
    };
    let var: Vec<String> = body
        .vars
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let f = inf
                .facts
                .get(&Key::Var(i as u32))
                .cloned()
                .unwrap_or_default();
            ty_of(&f, v.width)
        })
        .collect();
    // Stack slots: sizes from the gap to the next slot.
    let mut offs: Vec<i64> = inf.slot_width.keys().copied().collect();
    offs.extend(inf.addr_taken.keys().copied());
    offs.sort_unstable();
    offs.dedup();
    let mut slots = BTreeMap::new();
    for (i, &o) in offs.iter().enumerate() {
        let w = inf.slot_width.get(&o).copied().unwrap_or(8);
        let taken = inf.addr_taken.get(&o).copied().unwrap_or(false);
        let next = offs
            .get(i + 1)
            .copied()
            .unwrap_or(if o < 0 { 0 } else { o + 8 });
        let size = (next - o).clamp(1, 0x10000) as u64;
        let f = inf.facts.get(&Key::Slot(o)).cloned().unwrap_or_default();
        slots.insert(
            o,
            Slot {
                width: w,
                addr_taken: taken,
                size,
                ty: ty_of(&f, w),
            },
        );
    }
    let ret = match body.ret_width {
        None => "void".to_string(),
        Some(w) => {
            // The returned value's own type when it is a variable.
            let mut t = None;
            for b in &body.blocks {
                if let Term::Ret(Some(e)) = &b.term {
                    if let Some(k) = inf.key(e)
                        && let Some(f) = inf.facts.get(&k)
                    {
                        t = Some(ty_of(f, e.width()));
                    } else if let E::Call(k, _, _) = e
                        && let Some(p) = calls.get(*k as usize).and_then(|c| c.proto.as_ref())
                        && p.ret != "void"
                    {
                        t = Some(clean(p.ret));
                    }
                    if t.is_some() {
                        break;
                    }
                }
            }
            t.unwrap_or_else(|| int_ty(w, true).to_string())
        }
    };
    Types { var, slots, ret }
}
