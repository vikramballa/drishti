//! Expression trees and the simplifier.
//!
//! The lifters spell a comparison the way the hardware does — a subtraction,
//! then four flag bits, then a condition built from the flags — so a
//! `b.lt` arrives as `extract(a - b, 63, 64) != sborrow(a, b)`. The rules
//! here fold that back into `a < b`, on both AArch64 (NZCV) and x86-64
//! (SF/ZF/CF/OF), plus constant folding, stack-address arithmetic (`sp + c`)
//! and the select idiom `(a & -c) | (b & ~-c)` → `c ? a : b`.
//!
//! Every constructor (`bin`, `un`, `ext`, …) simplifies as it builds, so a
//! tree is always in normal form: constants on the right, `x - c` stored as
//! `x + (-c)`, no double negation.

use drishti_analysis::ssa::{ExtOp, fold_bin, fold_un};
use drishti_ir::{BinOp, UnOp, Width, mask, sign_extend};

/// An expression.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum E {
    /// A constant.
    C(u64, Width),
    /// An SSA value, printed as the variable it lives in.
    V(u32, Width),
    /// A variable directly (copy temporaries of the out-of-SSA pass).
    Var(u32, Width),
    /// The address `entry_sp + offset`: a stack slot's address.
    Sp(i64),
    /// A memory load of `width` bits.
    Mem(Box<E>, Width),
    Bin(BinOp, Box<E>, Box<E>, Width),
    Un(UnOp, Box<E>, Width),
    Ext(ExtOp, Box<E>, Width),
    /// Bits `[lo, hi)`.
    Extract(Box<E>, Width, Width),
    /// `(hi << lo_width) | lo`, `width` bits.
    Concat(Box<E>, Box<E>, Width, Width),
    /// `cond ? a : b`.
    Ite(Box<E>, Box<E>, Box<E>, Width),
    /// A direct call: index into the call table, then the arguments.
    Call(u32, Vec<E>, Width),
    /// An indirect call through a pointer.
    CallPtr(Box<E>, Vec<E>, Width),
    /// An operation with no C equivalent.
    Intrin(String, Vec<E>, Width),
    /// A value the code never set (a register clobbered by a call).
    Undef(Width),
}

impl E {
    pub fn width(&self) -> Width {
        match self {
            E::C(_, w)
            | E::V(_, w)
            | E::Var(_, w)
            | E::Mem(_, w)
            | E::Bin(_, _, _, w)
            | E::Un(_, _, w)
            | E::Ext(_, _, w)
            | E::Concat(_, _, _, w)
            | E::Ite(_, _, _, w)
            | E::Call(_, _, w)
            | E::CallPtr(_, _, w)
            | E::Intrin(_, _, w)
            | E::Undef(w) => *w,
            E::Extract(_, lo, hi) => hi.saturating_sub(*lo).max(1),
            E::Sp(_) => 64,
        }
    }

    pub fn is_const(&self) -> bool {
        matches!(self, E::C(..))
    }

    /// Number of nodes.
    pub fn size(&self) -> usize {
        let mut n = 0;
        self.walk(&mut |_| n += 1);
        n
    }

    pub fn depth(&self) -> usize {
        1 + self.children().iter().map(|c| c.depth()).max().unwrap_or(0)
    }

    /// Does evaluating this call something?
    pub fn has_call(&self) -> bool {
        let mut hit = false;
        self.walk(&mut |e| {
            if matches!(e, E::Call(..) | E::CallPtr(..) | E::Intrin(..)) {
                hit = true;
            }
        });
        hit
    }

    /// Does this contain a flag helper (`__sborrow`, `__scarry`, `__carry`)?
    pub fn has_flag_op(&self) -> bool {
        let mut hit = false;
        self.walk(&mut |e| {
            if matches!(e, E::Bin(BinOp::Sborrow | BinOp::Scarry | BinOp::Carry, ..)) {
                hit = true;
            }
        });
        hit
    }

    /// Does evaluating this read memory or call something?
    pub fn has_side_reads(&self) -> bool {
        let mut hit = false;
        self.walk(&mut |e| {
            if matches!(e, E::Mem(..) | E::Call(..) | E::CallPtr(..) | E::Intrin(..)) {
                hit = true;
            }
        });
        hit
    }

    pub fn children(&self) -> Vec<&E> {
        match self {
            E::C(..) | E::V(..) | E::Var(..) | E::Sp(_) | E::Undef(_) => Vec::new(),
            E::Mem(a, _) | E::Un(_, a, _) | E::Ext(_, a, _) | E::Extract(a, _, _) => vec![a],
            E::Bin(_, a, b, _) | E::Concat(a, b, _, _) => vec![a, b],
            E::Ite(c, a, b, _) => vec![c, a, b],
            E::Call(_, args, _) | E::Intrin(_, args, _) => args.iter().collect(),
            E::CallPtr(t, args, _) => {
                let mut v: Vec<&E> = vec![t];
                v.extend(args.iter());
                v
            }
        }
    }

    /// Visit every node, parents first.
    pub fn walk(&self, f: &mut dyn FnMut(&E)) {
        f(self);
        for c in self.children() {
            c.walk(f);
        }
    }
}

fn b(e: E) -> Box<E> {
    Box::new(e)
}

pub fn con(v: u64, w: Width) -> E {
    E::C(mask(u128::from(v), w.min(64)) as u64, w)
}

fn sx(v: u64, w: Width) -> i64 {
    sign_extend(u128::from(v), w.clamp(1, 64)) as i64
}

fn is_cmp(op: BinOp) -> bool {
    use BinOp::*;
    matches!(
        op,
        Eq | Ne | Ult | Ule | Slt | Sle | Carry | Scarry | Sborrow
    )
}

fn commutative(op: BinOp) -> bool {
    use BinOp::*;
    matches!(op, Add | Mul | And | Or | Xor | Eq | Ne | Carry)
}

/// `a - b` in either spelling: `Sub(a, b)` or `Add(a, -c)`.
fn sub_parts(e: &E) -> Option<(E, E)> {
    match e {
        E::Bin(BinOp::Sub, a, x, _) => Some(((**a).clone(), (**x).clone())),
        E::Bin(BinOp::Add, a, x, w) => match **x {
            E::C(c, _) => Some(((**a).clone(), con(0u64.wrapping_sub(c), *w))),
            _ => None,
        },
        _ => None,
    }
}

/// `x <s 0` where `x` is `a - b`: the N/SF flag of a subtraction.
fn sign_of_sub(e: &E) -> Option<(E, E)> {
    match e {
        E::Bin(BinOp::Slt, x, z, _) if matches!(**z, E::C(0, _)) => sub_parts(x),
        _ => None,
    }
}

/// `NOT` of a boolean, pushed through comparisons.
pub fn not1(e: E) -> E {
    use BinOp::*;
    match e {
        E::C(v, 1) => E::C(u64::from(v == 0), 1),
        E::Un(UnOp::Not, a, 1) => *a,
        E::Bin(Eq, a, x, 1) => E::Bin(Ne, a, x, 1),
        E::Bin(Ne, a, x, 1) => E::Bin(Eq, a, x, 1),
        E::Bin(Slt, a, x, 1) => E::Bin(Sle, x, a, 1),
        E::Bin(Sle, a, x, 1) => E::Bin(Slt, x, a, 1),
        E::Bin(Ult, a, x, 1) => E::Bin(Ule, x, a, 1),
        E::Bin(Ule, a, x, 1) => E::Bin(Ult, x, a, 1),
        // De Morgan when both sides are comparisons (it then stays flat).
        E::Bin(And, p, q, 1) if is_cmp_node(&p) && is_cmp_node(&q) => {
            bin(Or, not1(*p), not1(*q), 1)
        }
        E::Bin(Or, p, q, 1) if is_cmp_node(&p) && is_cmp_node(&q) => {
            bin(And, not1(*p), not1(*q), 1)
        }
        other => E::Un(UnOp::Not, b(other), 1),
    }
}

fn is_cmp_node(e: &E) -> bool {
    matches!(e, E::Bin(op, ..) if is_cmp(*op)) || matches!(e, E::Un(UnOp::Not, _, 1))
}

/// A binary operation, simplified.
pub fn bin(op: BinOp, a: E, x: E, w: Width) -> E {
    use BinOp::*;
    // Constant folding (comparisons fold at their operands' width).
    if let (E::C(p, pw), E::C(q, _)) = (&a, &x) {
        let fw = if is_cmp(op) { *pw } else { w };
        if let Some(r) = fold_bin(op, *p, *q, fw) {
            return con(r, w);
        }
    }
    // Constants on the right.
    let (a, x) = if commutative(op) && a.is_const() && !x.is_const() {
        (x, a)
    } else {
        (a, x)
    };
    // `x - c` is stored as `x + (-c)`.
    if op == Sub
        && let E::C(c, cw) = x
    {
        return bin(Add, a, con(0u64.wrapping_sub(c), cw), w);
    }
    match (op, &a, &x) {
        // Stack addresses.
        (Add, E::Sp(o), E::C(c, cw)) => return E::Sp(o.wrapping_add(sx(*c, *cw))),
        // Identities.
        (Add | Or | Xor | Shl | Lshr | Ashr, _, E::C(0, _)) if !is_cmp(op) => return a,
        (Mul, _, E::C(1, _)) => return a,
        (Mul | And, _, E::C(0, _)) => return con(0, w),
        (And, _, E::C(m, _)) if w <= 64 && *m == mask(u128::MAX, w) as u64 => return a,
        (Sborrow | Scarry | Carry, _, E::C(0, _)) => return con(0, 1),
        // Unsigned carry out of `a + c`: set exactly when a >= 2^w - c
        // (AArch64 `cmn x, #c` + `b.hs` / `b.ls`).
        (Carry, _, E::C(c, _)) if a.width() >= 2 && a.width() <= 64 => {
            let aw = a.width();
            let lim = (mask(u128::MAX, aw) as u64)
                .wrapping_sub(*c)
                .wrapping_add(1);
            let lim = mask(u128::from(lim), aw) as u64;
            return bin(Ule, con(lim, aw), a, 1);
        }
        // Otherwise: the sum wrapped around, `a + b < a` (unsigned).
        (Carry, _, _) if !x.is_const() && a.width() == x.width() && !a.has_call() => {
            let aw = a.width();
            return bin(Ult, bin(Add, a.clone(), x.clone(), aw), a.clone(), 1);
        }
        (Ult, _, E::C(0, _)) => return con(0, 1),
        (Ule, E::C(0, _), _) => return con(1, 1),
        _ => {}
    }
    // (x + c1) + c2 → x + (c1 + c2)
    if op == Add
        && let (E::Bin(Add, inner, c1, _), E::C(c2, _)) = (&a, &x)
        && let E::C(c1v, _) = **c1
    {
        return bin(Add, (**inner).clone(), con(c1v.wrapping_add(*c2), w), w);
    }
    // Strength reduction undone: `x + x` → `x * 2`, `x + x * c` → `x * (c + 1)`,
    // and a scaled boolean (`zext(b) * k`, `b ? k : 0`) stays one select.
    if op == Add && w > 1 && !a.has_call() {
        if let (Some((p, k1)), Some((q, k2))) = (bool_scale(&a), bool_scale(&x))
            && p == q
        {
            return ite(p, con(k1.wrapping_add(k2), w), con(0, w), w);
        }
        if a == x {
            return bin(Mul, a, con(2, w), w);
        }
        for (p, q) in [(&a, &x), (&x, &a)] {
            if let E::Bin(Mul, m, c, _) = q
                && **m == *p
                && let E::C(c, _) = **c
            {
                return bin(Mul, p.clone(), con(c.wrapping_add(1), w), w);
            }
        }
    }
    if op == Mul
        && w > 1
        && let (Some(p), E::C(k, _)) = (as_bool(&a), &x)
    {
        return ite(p, con(*k, w), con(0, w), w);
    }
    if a == x && !a.has_call() {
        match op {
            Xor | Sub => return con(0, w),
            And | Or => return a,
            Eq | Ule | Sle => return con(1, 1),
            Ne | Ult | Slt => return con(0, 1),
            _ => {}
        }
    }
    // Comparisons through matching extensions: zext(x) <u c → x <u c,
    // sext(x) <s c → x <s c, ext(x) == ext(y) → x == y.
    if matches!(op, Eq | Ne | Ult | Ule | Slt | Sle) {
        let signed = matches!(op, Slt | Sle);
        let unsigned = matches!(op, Ult | Ule);
        let ok_kind = |k: ExtOp| match k {
            ExtOp::Zext => !signed,
            ExtOp::Sext => !unsigned,
            ExtOp::Trunc => false,
        };
        match (&a, &x) {
            (E::Ext(k1, p, _), E::Ext(k2, q, _))
                if k1 == k2 && ok_kind(*k1) && p.width() == q.width() && p.width() > 1 =>
            {
                return bin(op, (**p).clone(), (**q).clone(), 1);
            }
            (E::Ext(k, p, _), E::C(c, cw)) | (E::C(c, cw), E::Ext(k, p, _))
                if ok_kind(*k) && p.width() > 1 && p.width() < 64 =>
            {
                let iw = p.width();
                let fits = match k {
                    ExtOp::Zext => *c < (1u64 << iw),
                    _ => {
                        let s = sx(*c, *cw);
                        s >= -(1i64 << (iw - 1)) && s < (1i64 << (iw - 1))
                    }
                };
                if fits {
                    let cc = con(*c, iw);
                    return if matches!(a, E::Ext(..)) {
                        bin(op, (**p).clone(), cc, 1)
                    } else {
                        bin(op, cc, (**p).clone(), 1)
                    };
                }
            }
            _ => {}
        }
    }
    match op {
        Eq | Ne => {
            let eq = op == Eq;
            // Booleans: `p == q` is `!(p ^ q)`, `p != q` is `p ^ q`.
            if a.width() == 1 {
                return match (&x, eq) {
                    (E::C(1, _), true) | (E::C(0, _), false) => a,
                    (E::C(0, _), true) | (E::C(1, _), false) => not1(a),
                    _ => {
                        let d = bin(Xor, a, x, 1);
                        if eq { not1(d) } else { d }
                    }
                };
            }
            if let E::C(0, _) = x {
                // (a - b) == 0 → a == b ; (a ^ b) == 0 → a == b
                if let E::Bin(Sub | Xor, p, q, _) = &a {
                    return bin(op, (**p).clone(), (**q).clone(), 1);
                }
                // zext(p) == 0 → !p for a boolean p
                if let E::Ext(ExtOp::Zext, p, _) = &a
                    && p.width() == 1
                {
                    return if eq {
                        not1((**p).clone())
                    } else {
                        (**p).clone()
                    };
                }
            }
            // ext(x) == c → x == c when c fits in x's width
            if let (E::Ext(eop @ (ExtOp::Zext | ExtOp::Sext), inner, _), E::C(c, cw)) = (&a, &x) {
                let iw = inner.width();
                if iw > 1 && iw < 64 {
                    let fits = match eop {
                        ExtOp::Zext => *c < (1u64 << iw),
                        _ => {
                            let s = sx(*c, *cw);
                            s >= -(1i64 << (iw - 1)) && s < (1i64 << (iw - 1))
                        }
                    };
                    if fits {
                        return bin(op, (**inner).clone(), con(*c, iw), 1);
                    }
                }
            }
            // (a + c) == k → a == k - c
            if let (E::Bin(Add, p, c, _), E::C(k, kw)) = (&a, &x)
                && let E::C(cv, _) = **c
            {
                return bin(op, (**p).clone(), con(k.wrapping_sub(cv), *kw), 1);
            }
        }
        Xor if w == 1 => {
            if let E::C(c, _) = x {
                return if c == 0 { a } else { not1(a) };
            }
            // N ^ V after a subtraction: a <s b (AArch64 lt, x86 l).
            for (n, v) in [(&a, &x), (&x, &a)] {
                if let Some((p, q)) = sign_of_sub(n)
                    && let E::Bin(Sborrow, sa, sb, _) = v
                    && **sa == p
                    && **sb == q
                {
                    return bin(Slt, p, q, 1);
                }
                // after an addition: a + b <s 0 with overflow → a <s -b
                if let E::Bin(Slt, s, z, _) = n
                    && matches!(**z, E::C(0, _))
                    && let E::Bin(Add, p, q, _) = &**s
                    && let E::Bin(Scarry, sa, sb, _) = v
                    && sa == p
                    && sb == q
                    && let E::C(qc, qw) = **q
                {
                    return bin(Slt, (**p).clone(), con(0u64.wrapping_sub(qc), qw), 1);
                }
            }
        }
        And if w == 1 => {
            if let E::C(c, _) = x {
                return if c == 0 { con(0, 1) } else { a };
            }
            // (x <= y) && (x != y) → x < y, signed and unsigned.
            for (p, q) in [(&a, &x), (&x, &a)] {
                if let (E::Bin(le @ (Sle | Ule), l, r, _), E::Bin(Ne, n1, n2, _)) = (p, q)
                    && ((same(l, n1) && same(r, n2)) || (same(l, n2) && same(r, n1)))
                {
                    let lt = if *le == Sle { Slt } else { Ult };
                    return bin(lt, (**l).clone(), (**r).clone(), 1);
                }
            }
        }
        Or if w == 1 => {
            if let E::C(c, _) = x {
                return if c == 0 { a } else { con(1, 1) };
            }
            // (x < y) || (x == y) → x <= y
            for (p, q) in [(&a, &x), (&x, &a)] {
                if let (E::Bin(lt @ (Slt | Ult), l, r, _), E::Bin(Eq, n1, n2, _)) = (p, q)
                    && ((same(l, n1) && same(r, n2)) || (same(l, n2) && same(r, n1)))
                {
                    let le = if *lt == Slt { Sle } else { Ule };
                    return bin(le, (**l).clone(), (**r).clone(), 1);
                }
            }
        }
        // select masks: t & -zext(c) → c ? t : 0 ; f & ~-zext(c) → c ? 0 : f
        And => {
            // zext(b) & 1 → zext(b)
            if matches!(x, E::C(1, _)) && as_bool(&a).is_some() {
                return a;
            }
            for (m, t) in [(&a, &x), (&x, &a)] {
                if let Some(c) = neg_zext(m) {
                    return ite(c, t.clone(), con(0, w), w);
                }
                if let E::Un(UnOp::Not, inner, _) = m
                    && let Some(c) = neg_zext(inner)
                {
                    return ite(c, con(0, w), t.clone(), w);
                }
            }
        }
        // (c ? t : 0) | (c ? 0 : f) → c ? t : f
        Or => {
            for (p, q) in [(&a, &x), (&x, &a)] {
                if let (E::Ite(c1, t, z1, _), E::Ite(c2, z2, f, _)) = (p, q)
                    && c1 == c2
                    && matches!(**z1, E::C(0, _))
                    && matches!(**z2, E::C(0, _))
                {
                    return ite((**c1).clone(), (**t).clone(), (**f).clone(), w);
                }
            }
        }
        _ => {}
    }
    E::Bin(op, b(a), b(x), w)
}

/// Equal trees, where constants compare by value whatever width the lifter
/// gave them (`cmp eax, 3` against a 64-bit `3`).
fn same(a: &E, x: &E) -> bool {
    match (a, x) {
        (E::C(p, _), E::C(q, _)) => p == q,
        _ => a == x,
    }
}

/// A boolean widened by zero extension: the boolean.
fn as_bool(e: &E) -> Option<E> {
    let mut cur = e;
    while let E::Ext(ExtOp::Zext, c, _) = cur {
        if c.width() == 1 {
            return Some((**c).clone());
        }
        cur = c;
    }
    None
}

/// `-zext(c)` (all ones when the boolean `c` is set) → `c`.
fn neg_zext(e: &E) -> Option<E> {
    match e {
        // zext(zext(c)) as well (`cset w8; neg w8, w8` then widened), and a
        // boolean negated at full width (x86 `cmov` select masks).
        E::Un(UnOp::Neg, inner, _) if inner.width() == 1 => Some((**inner).clone()),
        E::Un(UnOp::Neg, inner, _) => as_bool(inner),
        _ => None,
    }
}

/// A boolean scaled by a constant: `(b, k)` for `zext(b)`, `zext(b) * k`
/// and `b ? k : 0`.
fn bool_scale(e: &E) -> Option<(E, u64)> {
    match e {
        E::Ext(ExtOp::Zext, ..) => as_bool(e).map(|b| (b, 1)),
        E::Ite(b, k, z, _) => match (&**k, &**z) {
            (E::C(k, _), E::C(0, _)) => Some(((**b).clone(), *k)),
            _ => None,
        },
        E::Bin(BinOp::Mul, x, k, _) => match (as_bool(x), &**k) {
            (Some(b), E::C(k, _)) => Some((b, *k)),
            _ => None,
        },
        _ => None,
    }
}

/// `c ? a : b`, simplified.
pub fn ite(c: E, a: E, x: E, w: Width) -> E {
    match (&c, &a, &x) {
        (E::C(v, _), _, _) => {
            if *v != 0 {
                a
            } else {
                x
            }
        }
        _ if a == x => a,
        (_, E::C(1, _), E::C(0, _)) => ext(ExtOp::Zext, c, w),
        (_, E::C(0, _), E::C(1, _)) => ext(ExtOp::Zext, not1(c), w),
        _ => E::Ite(b(c), b(a), b(x), w),
    }
}

/// A unary operation, simplified.
pub fn un(op: UnOp, a: E, w: Width) -> E {
    if let E::C(v, _) = a
        && let Some(r) = fold_un(op, v, w)
    {
        return con(r, w);
    }
    match (op, &a) {
        (UnOp::Not, _) if w == 1 => not1(a),
        (UnOp::Not, E::Un(UnOp::Not, inner, _)) => (**inner).clone(),
        (UnOp::Neg, E::Un(UnOp::Neg, inner, _)) => (**inner).clone(),
        _ => E::Un(op, b(a), w),
    }
}

/// A width change, simplified.
pub fn ext(op: ExtOp, a: E, w: Width) -> E {
    let aw = a.width();
    if let E::C(v, _) = a {
        return match op {
            ExtOp::Sext => con(sx(v, aw) as u64, w),
            _ => con(v, w),
        };
    }
    match op {
        ExtOp::Trunc => {
            if aw <= w {
                return a;
            }
            match a {
                // trunc(zext/sext(y)) → y or a narrower extension of y
                E::Ext(ExtOp::Zext | ExtOp::Sext, ref y, _) if y.width() == w => (**y).clone(),
                E::Ext(inner @ (ExtOp::Zext | ExtOp::Sext), ref y, _) if y.width() < w => {
                    ext(inner, (**y).clone(), w)
                }
                E::Ext(ExtOp::Trunc, ref y, _) => ext(ExtOp::Trunc, (**y).clone(), w),
                // trunc(concat(hi, lo)) to lo's width → lo
                E::Concat(_, ref lo, lw, _) if lw == w => (**lo).clone(),
                E::Concat(_, ref lo, lw, _) if lw > w => ext(ExtOp::Trunc, (**lo).clone(), w),
                E::Mem(addr, _) => E::Mem(addr, w),
                // The low bits of +, -, *, &, |, ^ only depend on the low
                // bits of the operands: (char)((int)x ^ (int)y) → x ^ y.
                E::Bin(
                    op @ (BinOp::Add
                    | BinOp::Sub
                    | BinOp::Mul
                    | BinOp::And
                    | BinOp::Or
                    | BinOp::Xor),
                    ref x,
                    ref y,
                    _,
                ) if narrowable(x, w) && narrowable(y, w) => bin(
                    op,
                    ext(ExtOp::Trunc, (**x).clone(), w),
                    ext(ExtOp::Trunc, (**y).clone(), w),
                    w,
                ),
                other => E::Ext(ExtOp::Trunc, b(other), w),
            }
        }
        ExtOp::Zext | ExtOp::Sext => {
            if aw >= w {
                return a;
            }
            E::Ext(op, b(a), w)
        }
    }
}

/// A constant, or a value widened from at most `w` bits.
fn narrowable(e: &E, w: Width) -> bool {
    match e {
        E::C(..) => true,
        E::Ext(ExtOp::Zext | ExtOp::Sext, inner, _) => inner.width() <= w,
        _ => false,
    }
}

/// Bits `[lo, hi)` of `a`, simplified.
pub fn extract(a: E, lo: Width, hi: Width) -> E {
    let aw = a.width();
    if let E::C(v, _) = a {
        let v = if lo >= 64 { 0 } else { v >> lo };
        return con(v, hi.saturating_sub(lo));
    }
    // The top bit: the sign.
    if hi == aw && lo + 1 == hi && aw > 1 {
        return bin(BinOp::Slt, a, con(0, aw), 1);
    }
    if lo == 0 {
        return ext(ExtOp::Trunc, a, hi);
    }
    if let E::Concat(ref h, _, lw, _) = a
        && lo == lw
    {
        let hw = h.width();
        if hi - lo == hw {
            return (**h).clone();
        }
    }
    E::Extract(b(a), lo, hi)
}

/// `(hi << lo_width) | lo`, simplified.
pub fn concat(hi: E, lo: E, lw: Width, w: Width) -> E {
    if let E::Extract(ref src, l, h) = hi
        && l == lw
        && h == w
        && src.width() == w
        && let E::Ext(ExtOp::Trunc, ref s2, _) = lo
        && **s2 == **src
    {
        return (**src).clone();
    }
    if let (E::C(h, _), E::C(l, _)) = (&hi, &lo)
        && lw < 64
    {
        return con((h << lw) | l, w);
    }
    // Zero upper bits (`xor eax, eax; sete al`): a zero extension.
    if let E::C(0, _) = hi
        && lo.width() <= lw
    {
        return ext(ExtOp::Zext, lo, w);
    }
    E::Concat(b(hi), b(lo), lw, w)
}

/// Replace every `V(v)` leaf for which `f` returns a tree.
pub fn subst(e: &E, f: &dyn Fn(u32) -> Option<E>) -> E {
    match e {
        E::V(v, _) => f(*v).unwrap_or_else(|| e.clone()),
        E::C(..) | E::Var(..) | E::Sp(_) | E::Undef(_) => e.clone(),
        E::Mem(a, w) => E::Mem(b(subst(a, f)), *w),
        E::Bin(op, a, x, w) => bin(*op, subst(a, f), subst(x, f), *w),
        E::Un(op, a, w) => un(*op, subst(a, f), *w),
        E::Ext(op, a, w) => ext(*op, subst(a, f), *w),
        E::Extract(a, lo, hi) => extract(subst(a, f), *lo, *hi),
        E::Concat(h, l, lw, w) => concat(subst(h, f), subst(l, f), *lw, *w),
        E::Ite(c, a, x, w) => ite(subst(c, f), subst(a, f), subst(x, f), *w),
        E::Call(k, args, w) => E::Call(*k, args.iter().map(|a| subst(a, f)).collect(), *w),
        E::CallPtr(t, args, w) => E::CallPtr(
            b(subst(t, f)),
            args.iter().map(|a| subst(a, f)).collect(),
            *w,
        ),
        E::Intrin(n, args, w) => {
            E::Intrin(n.clone(), args.iter().map(|a| subst(a, f)).collect(), *w)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use BinOp::*;

    fn v(n: u32) -> E {
        E::V(n, 32)
    }

    /// AArch64 `cmp w0, w1; b.lt` → `w0 < w1`.
    #[test]
    fn aarch64_lt() {
        let r = bin(Sub, v(0), v(1), 32);
        let n = extract(r.clone(), 31, 32);
        let vf = bin(Sborrow, v(0), v(1), 1);
        // ge = (N == V); lt = !(N == V)
        let ge = bin(Eq, n, vf, 1);
        assert_eq!(not1(ge.clone()), bin(Slt, v(0), v(1), 1));
        assert_eq!(ge, bin(Sle, v(1), v(0), 1));
        // gt = (N == V) & !Z
        let z = bin(Eq, r, con(0, 32), 1);
        let gt = bin(And, ge.clone(), not1(z.clone()), 1);
        assert_eq!(gt, bin(Slt, v(1), v(0), 1));
        // le = !gt
        assert_eq!(not1(gt), bin(Sle, v(0), v(1), 1));
        assert_eq!(z, bin(Eq, v(0), v(1), 1));
    }

    /// `cmp w0, #5` (an immediate): the subtraction is `w0 + -5`.
    #[test]
    fn aarch64_lt_imm() {
        let r = bin(Sub, v(0), con(5, 32), 32);
        let n = extract(r, 31, 32);
        let vf = bin(Sborrow, v(0), con(5, 32), 1);
        assert_eq!(bin(Xor, n, vf, 1), bin(Slt, v(0), con(5, 32), 1));
    }

    /// x86 `cmp eax, ecx; jle` → `eax <= ecx`.
    #[test]
    fn x86_le() {
        let r = bin(Sub, v(0), v(1), 32);
        let sf = extract(r.clone(), 31, 32);
        let of = bin(Sborrow, v(0), v(1), 1);
        let zf = bin(Eq, r, con(0, 32), 1);
        let le = bin(Or, zf, bin(Xor, sf, of, 1), 1);
        assert_eq!(le, bin(Sle, v(0), v(1), 1));
    }

    /// x86 `test eax, eax; jle` → `eax <= 0`.
    #[test]
    fn x86_test_le() {
        let r = bin(And, v(0), v(0), 32);
        let sf = extract(r.clone(), 31, 32);
        let of = con(0, 1);
        let zf = bin(Eq, r, con(0, 32), 1);
        let le = bin(Or, zf, bin(Xor, sf, of, 1), 1);
        assert_eq!(le, bin(Sle, v(0), con(0, 32), 1));
    }

    /// x86 `cmp x, 3; ja` → `x > 3`; its negation `x <= 3`.
    #[test]
    fn x86_above() {
        let x = E::Mem(Box::new(E::Sp(-0x14)), 32);
        let cf = bin(Ult, x.clone(), con(3, 32), 1);
        let zf = bin(Eq, bin(Sub, x.clone(), con(3, 32), 32), con(0, 32), 1);
        let ja = bin(And, un(UnOp::Not, cf, 1), un(UnOp::Not, zf, 1), 1);
        assert_eq!(ja, bin(Ult, con(3, 32), x.clone(), 1));
        assert_eq!(not1(ja), bin(Ule, x, con(3, 32), 1));
    }

    #[test]
    fn stack_and_select() {
        let a = bin(
            Add,
            bin(Sub, E::Sp(0), con(0x30, 64), 64),
            con(0x1c, 64),
            64,
        );
        assert_eq!(a, E::Sp(-0x14));
        let c = bin(Slt, v(0), v(1), 1);
        let m = un(UnOp::Neg, ext(ExtOp::Zext, c.clone(), 32), 32);
        let sel = bin(
            Or,
            bin(And, con(1, 32), m.clone(), 32),
            bin(And, con(0, 32), un(UnOp::Not, m, 32), 32),
            32,
        );
        assert_eq!(sel, ext(ExtOp::Zext, c, 32));
    }
}
