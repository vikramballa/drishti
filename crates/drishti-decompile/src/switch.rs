//! Switch recovery (milestone B7b): a jump table read back as `switch`.
//!
//! Compilers lower a dense `switch` to a bounds check and a computed jump:
//!
//! ```text
//!   if (x - 5 > 8) goto default;           // the guard
//!   goto *(T + (int)T[x - 5]);              // x86 PIC table
//! ```
//!
//! The builder keeps the jump address as an expression with one unknown, the
//! index variable. For each index value allowed by the guard the expression
//! is evaluated — table entries are read from the image — and the address is
//! matched to a successor block. The result is a case table keyed by the
//! *source* value (the `- 5` the compiler subtracted is undone, a SAILR-style
//! de-optimisation), with the guard's other arm as `default`.
//!
//! Anything that does not fit (more than one unknown, an entry that lands
//! outside the known successors, an unreadable table) leaves the block as it
//! was: a `goto *jump_table` that is still correct, only less readable.

use crate::build::{Body, Term};
use crate::expr::E;
use drishti_analysis::ssa::{ExtOp, SsaFn, fold_bin, fold_un};
use drishti_ir::{BinOp, Width, mask, sign_extend};
use drishti_loader::Image;

/// Most table entries read for one switch.
const MAX_CASES: u64 = 1024;

/// A recovered switch.
#[derive(Debug, Clone)]
pub struct SwitchInfo {
    /// The value switched on (the index variable).
    pub on: E,
    /// The block whose two-way branch is the bounds check (`None` when the
    /// table block is entered unguarded or keeps statements of its own).
    pub guard: Option<usize>,
    /// The block that ends in the computed jump.
    pub table: usize,
    /// `(labels, target block)`, ordered by first label; targets equal to
    /// `default` are left out.
    pub cases: Vec<(Vec<i64>, usize)>,
    /// The out-of-range target (the guard's other arm).
    pub default: Option<usize>,
}

/// Find every jump table in `body` that can be read back.
pub fn recover(body: &mut Body, f: &SsaFn, img: &Image) {
    let mut found = Vec::new();
    for (j, blk) in body.blocks.iter().enumerate() {
        let Term::Indirect {
            target: Some(t),
            succs,
        } = &blk.term
        else {
            continue;
        };
        if let Some(sw) = one(body, f, img, j, t, succs) {
            found.push(sw);
        }
    }
    body.switches = found;
}

fn one(
    body: &Body,
    f: &SsaFn,
    img: &Image,
    j: usize,
    t: &E,
    succs: &[usize],
) -> Option<SwitchInfo> {
    let tl = leaves(t);
    let [x] = tl.as_slice() else {
        return None;
    };
    let x = x.clone();
    if std::env::var("DBGSW").is_ok() {
        eprintln!("SW j={j} x={x:?} preds={:?}", f.blocks[j].preds);
        for &p in &f.blocks[j].preds {
            if let Term::Cond { cond, .. } = &body.blocks[p].term {
                eprintln!("  guard {cond:?} -> {:?}", bound(cond));
            }
            for st in &body.blocks[p].stmts {
                eprintln!("   p stmt {st:?}");
            }
        }
        for st in &body.blocks[j].stmts {
            eprintln!("   j stmt {st:?}");
        }
    }
    let xw = x.width();
    // The guard: the only predecessor ends in `if (g <= N)` with `j` on the
    // in-range side.
    let preds: Vec<usize> = f
        .blocks
        .get(j)?
        .preds
        .iter()
        .copied()
        .filter(|&p| p < body.blocks.len())
        .collect();
    let guard = match preds.as_slice() {
        [p] => match &body.blocks[*p].term {
            Term::Cond { cond, t: bt, f: bf } if *bt == j || *bf == j => {
                bound(cond).and_then(|(g, n, in_when_true)| {
                    let other = if *bt == j { *bf } else { *bt };
                    // `j` must be the in-range arm.
                    let ok = (*bt == j) == in_when_true;
                    let gl = leaves(&g);
                    let [gx] = gl.as_slice() else {
                        return None;
                    };
                    // The table may index a copy of the checked value
                    // (`-O0`: `local_28 = local_1c`): go through the copy.
                    let via = if *gx == x {
                        None
                    } else {
                        Some(copy_of(body, &[*p, j], &x, gx)?)
                    };
                    (ok && other != j).then_some((*p, g.clone(), n, other, gx.clone(), via))
                })
            }
            _ => None,
        },
        _ => None,
    };
    let block_of = |addr: u64| -> Option<usize> {
        succs
            .iter()
            .copied()
            .find(|&s| body.blocks.get(s).is_some_and(|b| b.start == addr))
    };
    let mut table: Vec<(i64, usize)> = Vec::new();
    let mut on = x.clone();
    match &guard {
        Some((_, g, n, _, gx, via)) => {
            if *n >= MAX_CASES {
                return None;
            }
            on = gx.clone();
            let gw = gx.width();
            for k in 0..=*n {
                let gv = invert(g, gx, k)?;
                let xv = match via {
                    Some(h) => eval(h, gx, gv, img)?,
                    None => gv,
                };
                let addr = eval(t, &x, xv, img)?;
                table.push((signed(gv, gw), block_of(addr)?));
            }
        }
        None => {
            for k in 0..MAX_CASES {
                let Some(b) = eval(t, &x, k, img).and_then(block_of) else {
                    break;
                };
                table.push((signed(k, xw), b));
            }
            if table.len() < 2 {
                return None;
            }
        }
    }
    let default = guard.as_ref().map(|g| g.3);
    // Merge the guard into the switch only when the table block has nothing
    // else to say.
    let merged = guard
        .as_ref()
        .filter(|_| body.blocks[j].stmts.is_empty())
        .map(|g| g.0);
    let mut cases: Vec<(Vec<i64>, usize)> = Vec::new();
    for (k, b) in table {
        if Some(b) == default && merged.is_some() {
            continue;
        }
        match cases.iter_mut().find(|c| c.1 == b) {
            Some(c) => c.0.push(k),
            None => cases.push((vec![k], b)),
        }
    }
    for c in cases.iter_mut() {
        c.0.sort_unstable();
    }
    cases.sort_by_key(|c| c.0.first().copied().unwrap_or(0));
    Some(SwitchInfo {
        on,
        guard: merged,
        table: j,
        cases,
        default: if merged.is_some() { default } else { None },
    })
}

/// The unknowns of an expression: variables, and stack slots (`-O0` keeps
/// every variable in one).
fn leaves(e: &E) -> Vec<E> {
    fn go(e: &E, out: &mut Vec<E>) {
        match e {
            E::V(..) | E::Var(..) => {
                if !out.contains(e) {
                    out.push(e.clone());
                }
            }
            E::Mem(a, _) if matches!(**a, E::Sp(_)) => {
                if !out.contains(e) {
                    out.push(e.clone());
                }
            }
            _ => {
                for c in e.children() {
                    go(c, out);
                }
            }
        }
    }
    let mut out = Vec::new();
    go(e, &mut out);
    out
}

/// `x = h(gx)` among the statements of `blocks`: `h`.
fn copy_of(body: &Body, blocks: &[usize], x: &E, gx: &E) -> Option<E> {
    blocks.iter().find_map(|&b| {
        body.blocks
            .get(b)?
            .stmts
            .iter()
            .rev()
            .find_map(|s| match s {
                crate::ast::Stmt::Assign { lhs, rhs, .. } if lhs == x => {
                    matches!(leaves(rhs).as_slice(), [l] if l == gx).then(|| rhs.clone())
                }
                _ => None,
            })
    })
}

fn signed(v: u64, w: Width) -> i64 {
    sign_extend(mask(u128::from(v), w.clamp(1, 64)), w.clamp(1, 64)) as i64
}

/// `cond` as a bounds check: `(g, N, true-means-in-range)` for
/// `g <= N`, `g < N + 1`, `N < g`, `N + 1 <= g`, and their negations.
fn bound(cond: &E) -> Option<(E, u64, bool)> {
    match cond {
        E::Un(drishti_ir::UnOp::Not, a, 1) => bound(a).map(|(g, n, p)| (g, n, !p)),
        E::Bin(BinOp::Eq, a, z, _) if matches!(**z, E::C(0, _)) && a.width() == 1 => {
            bound(a).map(|(g, n, p)| (g, n, !p))
        }
        E::Bin(BinOp::Ne, a, z, _) if matches!(**z, E::C(0, _)) && a.width() == 1 => bound(a),
        E::Bin(BinOp::Ule, g, n, _) => match **n {
            E::C(n, _) => Some(((**g).clone(), n, true)),
            _ => match **g {
                // N + 1 <= g: out of range
                E::C(m, _) if m > 0 => Some(((**n).clone(), m - 1, false)),
                _ => None,
            },
        },
        E::Bin(BinOp::Ult, g, n, _) => match (&**g, &**n) {
            (g, E::C(n, _)) if *n > 0 => Some((g.clone(), n - 1, true)),
            (E::C(m, _), g) => Some((g.clone(), *m, false)),
            _ => None,
        },
        _ => None,
    }
}

/// The value of `x` that makes `g` equal `k`, for `g` built from `x` by
/// extensions and adding constants.
fn invert(g: &E, x: &E, k: u64) -> Option<u64> {
    if g == x {
        return Some(k);
    }
    match g {
        E::Ext(ExtOp::Zext | ExtOp::Trunc | ExtOp::Sext, a, _) => invert(a, x, k),
        E::Bin(BinOp::Add, a, c, w) => match **c {
            E::C(c, _) => invert(a, x, mask(u128::from(k.wrapping_sub(c)), *w) as u64),
            _ => None,
        },
        E::Bin(BinOp::Sub, a, c, w) => match **c {
            E::C(c, _) => invert(a, x, mask(u128::from(k.wrapping_add(c)), *w) as u64),
            _ => None,
        },
        _ => None,
    }
}

/// Evaluate `e` with `x = xv`, reading memory from the image.
fn eval(e: &E, x: &E, xv: u64, img: &Image) -> Option<u64> {
    if e == x {
        return Some(mask(u128::from(xv), x.width().clamp(1, 64)) as u64);
    }
    let m = |v: u64, w: Width| mask(u128::from(v), w.clamp(1, 64)) as u64;
    Some(match e {
        E::C(v, _) => *v,
        E::Mem(a, w) => {
            let addr = eval(a, x, xv, img)?;
            let n = usize::from(*w / 8).clamp(1, 8);
            let b = img.read(addr, n)?;
            if b.len() < n {
                return None;
            }
            let mut v = 0u64;
            for (i, byte) in b.iter().take(n).enumerate() {
                v |= u64::from(*byte) << (8 * i);
            }
            v
        }
        E::Bin(op, a, b, w) => {
            let (ea, eb) = (eval(a, x, xv, img)?, eval(b, x, xv, img)?);
            let cmp = matches!(
                op,
                BinOp::Eq | BinOp::Ne | BinOp::Ult | BinOp::Ule | BinOp::Slt | BinOp::Sle
            );
            fold_bin(*op, ea, eb, if cmp { a.width() } else { *w })?
        }
        E::Un(op, a, w) => fold_un(*op, eval(a, x, xv, img)?, *w)?,
        E::Ext(ExtOp::Sext, a, w) => {
            let aw = a.width().clamp(1, 64);
            m(sign_extend(u128::from(eval(a, x, xv, img)?), aw) as u64, *w)
        }
        E::Ext(_, a, w) => m(eval(a, x, xv, img)?, *w),
        E::Extract(a, lo, hi) => {
            let v = eval(a, x, xv, img)?;
            m(if *lo >= 64 { 0 } else { v >> lo }, hi.saturating_sub(*lo))
        }
        E::Concat(h, l, lw, w) => {
            let (eh, el) = (eval(h, x, xv, img)?, eval(l, x, xv, img)?);
            if *lw >= 64 {
                return None;
            }
            m(eh << lw | m(el, *lw), *w)
        }
        E::Ite(c, a, b, _) => {
            if eval(c, x, xv, img)? != 0 {
                eval(a, x, xv, img)?
            } else {
                eval(b, x, xv, img)?
            }
        }
        _ => return None,
    })
}
