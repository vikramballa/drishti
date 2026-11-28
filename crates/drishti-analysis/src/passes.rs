//! Dataflow passes on SSA: constant propagation and dead-code elimination.
//!
//! Both rely on the SSA property that every value has exactly one definition,
//! which is why they are short: a value's operands are fixed at its definition.

use crate::ssa::{ExtOp, Operand, SsaFn, SsaOp, fold_bin, fold_un};
use drishti_ir::{BinOp, Width, mask, sign_extend};

fn const_of(o: &Operand, known: &[Option<u64>]) -> Option<u64> {
    match o {
        Operand::C(c) => Some(*c),
        Operand::V(v) => known.get(*v as usize).copied().flatten(),
    }
}

/// Fold what can be folded. Returns how many definitions became constants.
pub fn const_prop(f: &mut SsaFn) -> usize {
    let n = f.defs.len();
    let mut known: Vec<Option<u64>> = vec![None; n];
    // `trunc(x)` per value: x86 `xor eax, eax` reads the old `rax` twice
    // (two truncations of the same value), and `x ^ x` / `x - x` is zero
    // whatever `x` holds.
    let mut trunc_of: Vec<Option<(Operand, Width)>> = vec![None; n];
    for b in &f.blocks {
        for op in &b.insns {
            if let SsaOp::Ext {
                dst,
                op: ExtOp::Trunc,
                a,
            } = op
                && let Some(t) = trunc_of.get_mut(dst.v as usize)
            {
                *t = Some((*a, dst.width));
            }
        }
    }
    let same = |a: &Operand, b: &Operand| -> bool {
        if a == b {
            return matches!(a, Operand::V(_));
        }
        match (a, b) {
            (Operand::V(x), Operand::V(y)) => {
                let tx = trunc_of.get(*x as usize).copied().flatten();
                tx.is_some() && tx == trunc_of.get(*y as usize).copied().flatten()
            }
            _ => false,
        }
    };
    // Fixpoint: a φ becomes constant only once all its operands agree.
    loop {
        let mut changed = false;
        for b in 0..f.blocks.len() {
            for i in 0..f.blocks[b].insns.len() {
                let op = f.blocks[b].insns[i].clone();
                let Some(d) = op.def() else { continue };
                if known[d.v as usize].is_some() {
                    continue;
                }
                let c = match &op {
                    SsaOp::Copy { a, .. } => const_of(a, &known),
                    SsaOp::Bin { dst, op, a, b, .. } => {
                        match (const_of(a, &known), const_of(b, &known)) {
                            (Some(x), Some(y)) => fold_bin(*op, x, y, dst.width),
                            _ if matches!(op, BinOp::Xor | BinOp::Sub) && same(a, b) => Some(0),
                            _ => None,
                        }
                    }
                    SsaOp::Un { dst, op, a } => {
                        const_of(a, &known).and_then(|x| fold_un(*op, x, dst.width))
                    }
                    SsaOp::Ext { dst, op, a } => match (const_of(a, &known), op) {
                        (Some(x), ExtOp::Zext) | (Some(x), ExtOp::Trunc) => {
                            Some(mask(u128::from(x), dst.width) as u64)
                        }
                        (Some(x), ExtOp::Sext) => {
                            let src = match a {
                                Operand::V(v) => {
                                    f.defs.get(*v as usize).map_or(dst.width, |d| d.width)
                                }
                                Operand::C(_) => dst.width,
                            };
                            Some(mask(sign_extend(u128::from(x), src) as u128, dst.width) as u64)
                        }
                        _ => None,
                    },
                    SsaOp::Extract { dst, a, lo, .. } => const_of(a, &known).map(|x| {
                        let x = if *lo >= 64 { 0 } else { x >> lo };
                        mask(u128::from(x), dst.width) as u64
                    }),
                    SsaOp::Concat {
                        dst,
                        hi,
                        lo,
                        lo_width,
                    } => match (const_of(hi, &known), const_of(lo, &known)) {
                        (Some(h), Some(l)) if *lo_width < 64 => {
                            Some(mask(u128::from(h) << lo_width | u128::from(l), dst.width) as u64)
                        }
                        _ => None,
                    },
                    SsaOp::Phi { args, dst, .. } => {
                        let mut it = args.iter().map(|a| const_of(a, &known));
                        match it.next() {
                            Some(Some(first)) if it.all(|c| c == Some(first)) => {
                                Some(mask(u128::from(first), dst.width) as u64)
                            }
                            _ => None,
                        }
                    }
                    _ => None,
                };
                if let Some(c) = c {
                    known[d.v as usize] = Some(c);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
    let mut folded = 0;
    for b in 0..f.blocks.len() {
        for op in f.blocks[b].insns.iter_mut() {
            substitute(op, &known);
            if let Some(d) = op.def()
                && let Some(c) = known[d.v as usize]
                && !matches!(op, SsaOp::Copy { a: Operand::C(x), .. } if *x == c)
            {
                *op = SsaOp::Copy {
                    dst: d,
                    a: Operand::C(c),
                };
                folded += 1;
            }
        }
    }
    folded
}

/// Replace operands whose value is a known constant.
fn substitute(op: &mut SsaOp, known: &[Option<u64>]) {
    let sub = |o: &mut Operand| {
        if let Operand::V(v) = o
            && let Some(c) = known.get(*v as usize).copied().flatten()
        {
            *o = Operand::C(c);
        }
    };
    for o in op.uses_mut() {
        sub(o);
    }
}

/// Remove pure definitions whose value nothing uses. Returns how many went.
pub fn dce(f: &mut SsaFn) -> usize {
    let n = f.defs.len();
    let mut site: Vec<Option<(usize, usize)>> = vec![None; n];
    for (bi, b) in f.blocks.iter().enumerate() {
        for (ii, op) in b.insns.iter().enumerate() {
            if let Some(d) = op.def()
                && (d.v as usize) < n
            {
                site[d.v as usize] = Some((bi, ii));
            }
        }
    }
    let mut live = vec![false; n];
    let mut work: Vec<u32> = Vec::new();
    let mark = |v: u32, live: &mut Vec<bool>, work: &mut Vec<u32>| {
        if (v as usize) < live.len() && !live[v as usize] {
            live[v as usize] = true;
            work.push(v);
        }
    };
    for b in &f.blocks {
        for op in &b.insns {
            if op.has_effect() {
                for u in op.uses() {
                    if let Operand::V(v) = u {
                        mark(v, &mut live, &mut work);
                    }
                }
            }
        }
    }
    while let Some(v) = work.pop() {
        let Some((bi, ii)) = site.get(v as usize).copied().flatten() else {
            continue;
        };
        for u in f.blocks[bi].insns[ii].uses() {
            if let Operand::V(w) = u {
                mark(w, &mut live, &mut work);
            }
        }
    }
    let mut removed = 0;
    for b in f.blocks.iter_mut() {
        b.retain_ops(|op| {
            let keep = match op.def() {
                Some(d) if !op.has_effect() => live[d.v as usize],
                _ => true,
            };
            if !keep {
                removed += 1;
            }
            keep
        });
    }
    if removed > 0 {
        crate::ssa::renumber_ssa(&mut f.blocks, &mut f.defs);
    }
    removed
}

/// `width` of a value's definition (for the printer).
pub fn value_width(f: &SsaFn, v: u32) -> Width {
    f.defs.get(v as usize).map_or(64, |d| d.width)
}

/// Copy propagation: a value that is only a copy of another is replaced by it
/// wherever it is used (the source dominates the copy, so it dominates every
/// use). Dead copies are then dropped by [`dce`]. Returns how many values were
/// redirected.
pub fn copy_prop(f: &mut SsaFn) -> usize {
    let n = f.defs.len();
    let mut sub: Vec<Option<u32>> = vec![None; n];
    for b in &f.blocks {
        for op in &b.insns {
            if let SsaOp::Copy { dst, a } = op
                && let Operand::V(v) = a
                && *v != dst.v
                && (*v as usize) < n
            {
                sub[dst.v as usize] = Some(*v);
            }
        }
    }
    // Resolve chains (a copy of a copy).
    let resolve = |mut v: u32, sub: &[Option<u32>]| -> u32 {
        for _ in 0..16 {
            match sub.get(v as usize).copied().flatten() {
                Some(next) if next != v => v = next,
                _ => break,
            }
        }
        v
    };
    let mut redirected = 0;
    for b in f.blocks.iter_mut() {
        for op in b.insns.iter_mut() {
            let mut hit = false;
            for u in op.uses_mut() {
                if let Operand::V(v) = u {
                    let r = resolve(*v, &sub);
                    if r != *v {
                        *v = r;
                        hit = true;
                    }
                }
            }
            if hit {
                redirected += 1;
            }
        }
    }
    redirected
}
