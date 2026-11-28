//! Control-flow structuring: blocks and terminators → `if` / `while` /
//! `do … while` / `break` / `continue`, with `goto` for whatever does not fit.
//!
//! The approach is region-based in the spirit of Phoenix (Schwartz et al.,
//! USENIX Security 2013), simplified to what can be made robust in one pass:
//!
//! * a two-way branch becomes `if (c) { … } else { … }`, each arm running
//!   until the branch's **immediate post-dominator** (the join point), where
//!   the code continues after the `if`;
//! * a reducible natural loop becomes `while (1) { … }`: an edge back to the
//!   header is `continue`, an edge to the chosen exit is `break`, and the
//!   code after the loop starts at that exit;
//! * a block that is reached again after it was printed, or an edge that
//!   leaves the region another way, is a `goto` to a label — so the output is
//!   always complete and correct, only sometimes less pretty.
//!
//! A cleanup pass then turns `while (1) { if (c) break; … }` into
//! `while (!c) { … }`, a loop that ends in its condition into `do … while`,
//! flattens `if (c) { …; return; } else { rest }`, and drops a `goto` to the
//! label right after it.

use crate::ast::{Case, Stmt, ends_in_jump};
use crate::build::{Body, Term};
use crate::expr::{self, E};
use drishti_analysis::ssa::SsaFn;
use drishti_analysis::{Bb, Cfg, Dom, NONE};
use std::collections::HashSet;

/// Nesting deeper than this falls back to `goto` instead of recursing.
const MAX_NEST: usize = 256;

struct LoopInfo {
    header: usize,
    body: Vec<bool>,
    exit: Option<usize>,
    /// Small exit blocks that only set something and jump to `exit`: copied
    /// in front of a `break` instead of being jumped to (a loop with several
    /// exits that meet again — SAILR's "exit duplication").
    copy: Vec<usize>,
}

/// Statements a block may have and still be copied to each loop exit.
const MAX_COPY: usize = 3;

struct G<'a> {
    body: &'a Body,
    idom_kids: Vec<Vec<usize>>,
    npreds: Vec<usize>,
    rpo_num: Vec<usize>,
    ipdom: Vec<usize>,
    /// Loop index by header block.
    loop_at: Vec<Option<usize>>,
    loops: Vec<LoopInfo>,
    /// Switch index by the block that emits it (the guard, or the table
    /// block when the guard could not be merged).
    sw_at: Vec<Option<usize>>,
}

#[derive(Clone)]
struct Ctx {
    follow: Option<usize>,
    outer: Vec<usize>,
    lp: Option<usize>,
    /// Inside a `switch` (of the current loop): `break` would leave the
    /// switch, so leaving the loop needs a `goto`.
    sw: bool,
}

struct St<'a> {
    g: G<'a>,
    visited: Vec<bool>,
    targets: HashSet<usize>,
    depth: usize,
}

/// Structure a function body.
/// `call_targets[i]` is the direct target of call `i` (`E::Call(i, …)`), used
/// to recognise two calls of the same function as the same code. May add
/// blocks to `body` (see [`merge_twin_conditions`]).
pub fn structure(body: &mut Body, f: &SsaFn, dom: &Dom, call_targets: &[Option<u64>]) -> Vec<Stmt> {
    let mut cfg = Cfg {
        entry: f.entry,
        blocks: f
            .blocks
            .iter()
            .map(|b| Bb {
                start: b.start,
                end: b.start,
                insns: Vec::new(),
                succs: b.succs.clone(),
                preds: b.preds.clone(),
            })
            .collect(),
    };
    if merge_twin_conditions(body, &mut cfg, dom) {
        let dom2 = Dom::compute(&cfg);
        structure_cfg(body, &cfg, &dom2, call_targets)
    } else {
        structure_cfg(body, &cfg, dom, call_targets)
    }
}

/// Undo jump threading: two blocks that end in the same test with the same
/// two targets (`if (v6 != 0) goto L; else goto Z;` in both arms of an
/// earlier `if`) get one shared test block, so the earlier `if` has a join
/// point again. Only for siblings in the dominator tree that sit in the same
/// loops. Returns whether anything changed.
fn merge_twin_conditions(body: &mut Body, cfg: &mut Cfg, dom: &Dom) -> bool {
    let n = cfg.blocks.len();
    if n > 4096 {
        return false;
    }
    let guards: HashSet<usize> = body.switches.iter().filter_map(|s| s.guard).collect();
    let in_loops: Vec<Vec<usize>> = {
        let mut v = vec![Vec::new(); n];
        for (i, l) in drishti_analysis::loops(cfg, dom).iter().enumerate() {
            for &b in &l.blocks {
                if let Some(x) = v.get_mut(b) {
                    x.push(i);
                }
            }
            if let Some(x) = v.get_mut(l.header) {
                x.push(usize::MAX); // a header is never merged
            }
        }
        v
    };
    let val_var = &body.val_var;
    let canon = |e: &E| -> E {
        expr::subst(e, &|v| {
            let var = *val_var.get(v as usize)?;
            (var != crate::build::NO_VAR).then_some(E::Var(var, 0))
        })
    };
    // Candidates grouped by (dominator, targets): only blocks in the same
    // group can merge, so expressions are compared (and canonicalised) for
    // real pairs only — no copy of every condition in big functions.
    let mut groups: std::collections::HashMap<(usize, usize, usize), Vec<usize>> =
        std::collections::HashMap::new();
    for b in 0..n {
        if dom.num[b] == NONE || guards.contains(&b) {
            continue;
        }
        if let Term::Cond { t, f, .. } = &body.blocks[b].term
            && t != f
            && *t != b
            && *f != b
            && !in_loops[b].contains(&usize::MAX)
        {
            groups
                .entry((dom.idom[b], (*t).min(*f), (*t).max(*f)))
                .or_default()
                .push(b);
        }
    }
    let mut pairs: Vec<(usize, usize)> = Vec::new();
    let mut keys: Vec<&Vec<usize>> = groups.values().filter(|g| g.len() >= 2).collect();
    keys.sort_unstable();
    for g in keys {
        let mut taken = vec![false; g.len()];
        for i in 0..g.len() {
            if taken[i] {
                continue;
            }
            let x = g[i];
            let Term::Cond {
                cond: cx, t: tx, ..
            } = &body.blocks[x].term
            else {
                continue;
            };
            let cx = canon(cx);
            for j in i + 1..g.len() {
                let y = g[j];
                if taken[j] || in_loops[x] != in_loops[y] {
                    continue;
                }
                let Term::Cond {
                    cond: cy, t: ty, ..
                } = &body.blocks[y].term
                else {
                    continue;
                };
                let same = if tx == ty {
                    cx == canon(cy)
                } else {
                    cx == canon(&expr::not1(cy.clone()))
                };
                if same {
                    taken[i] = true;
                    taken[j] = true;
                    pairs.push((x, y));
                    break;
                }
            }
        }
    }
    let changed = !pairs.is_empty();
    for (x, y) in pairs {
        let Term::Cond { t: tx, f: fx, .. } = body.blocks[x].term else {
            continue;
        };
        // New block c: the shared test.
        let c = body.blocks.len();
        let bx = &body.blocks[x];
        let mut term_at = bx.term_at.clone();
        term_at.extend(body.blocks[y].term_at.iter().copied());
        let start = bx.term_at.first().copied().unwrap_or(bx.start);
        let term = bx.term.clone();
        body.blocks.push(crate::build::BlockOut {
            start,
            stmts: Vec::new(),
            term,
            term_at,
        });
        for b in [x, y] {
            body.blocks[b].term = Term::Jump(c);
            body.blocks[b].term_at = Vec::new();
            cfg.blocks[b].succs = vec![c];
        }
        cfg.blocks.push(Bb {
            start,
            end: start,
            insns: Vec::new(),
            succs: vec![tx, fx],
            preds: vec![x, y],
        });
        for s in [tx, fx] {
            if let Some(bb) = cfg.blocks.get_mut(s) {
                bb.preds.retain(|&p| p != x && p != y);
                bb.preds.push(c);
            }
        }
    }
    changed
}

fn structure_cfg(body: &Body, cfg: &Cfg, dom: &Dom, call_targets: &[Option<u64>]) -> Vec<Stmt> {
    let n = cfg.blocks.len();
    let ipdom = post_dominators(body, cfg, dom);
    let mut loops: Vec<LoopInfo> = Vec::new();
    let mut loop_at = vec![None; n];
    for l in drishti_analysis::loops(cfg, dom) {
        if l.irreducible {
            continue;
        }
        let mut inb = vec![false; n];
        for &b in &l.blocks {
            if let Some(x) = inb.get_mut(b) {
                *x = true;
            }
        }
        // Exit: the header's post-dominator when it leaves the loop,
        // otherwise the first exit target in reverse postorder.
        let mut exits: Vec<usize> = Vec::new();
        for &b in &l.blocks {
            for &s in &cfg.blocks[b].succs {
                if s < n && !inb[s] && !exits.contains(&s) {
                    exits.push(s);
                }
            }
        }
        // Several exits that each run a few statements and meet at one
        // block: that block is the exit, the small ones are copied.
        let land = |e: usize| -> usize {
            match &body.blocks[e].term {
                Term::Jump(s)
                    if body.blocks[e].stmts.len() <= MAX_COPY
                        && *s < n
                        && !inb[*s]
                        && cfg.blocks[e]
                            .preds
                            .iter()
                            .all(|&p| inb.get(p).copied().unwrap_or(false)) =>
                {
                    *s
                }
                _ => e,
            }
        };
        let mut copy = Vec::new();
        let met = exits
            .first()
            .map(|&e| land(e))
            .filter(|&m| exits.len() >= 2 && exits.iter().all(|&e| land(e) == m));
        let p = ipdom[l.header];
        let exit = if let Some(m) = met {
            copy = exits.iter().copied().filter(|&e| e != m).collect();
            Some(m)
        } else if p != NONE && p < n && !inb[p] && exits.contains(&p) {
            Some(p)
        } else {
            exits.into_iter().min_by_key(|&e| dom.num[e])
        };
        loop_at[l.header] = Some(loops.len());
        loops.push(LoopInfo {
            header: l.header,
            body: inb,
            exit,
            copy,
        });
    }
    let mut idom_kids = vec![Vec::new(); n];
    for (b, &d) in dom.idom.iter().enumerate().take(n) {
        if d != NONE && d != b && d < n {
            idom_kids[d].push(b);
        }
    }
    let mut sw_at = vec![None; n];
    for (i, sw) in body.switches.iter().enumerate() {
        if let Some(x) = sw_at.get_mut(sw.guard.unwrap_or(sw.table)) {
            *x = Some(i);
        }
    }
    let npreds = cfg
        .blocks
        .iter()
        .map(|b| b.preds.iter().filter(|&&p| dom.num[p] != NONE).count())
        .collect();
    let mut st = St {
        g: G {
            body,
            idom_kids,
            npreds,
            rpo_num: dom.num.clone(),
            ipdom,
            loop_at,
            loops,
            sw_at,
        },
        visited: vec![false; n],
        targets: HashSet::new(),
        depth: 0,
    };
    let top = Ctx {
        follow: None,
        outer: Vec::new(),
        lp: None,
        sw: false,
    };
    let mut out = st.region(cfg.entry, &top, false);
    // Blocks only reached by a `goto` that nothing printed yet.
    loop {
        let mut pending: Vec<usize> = st
            .targets
            .iter()
            .copied()
            .filter(|&b| b < n && !st.visited[b])
            .collect();
        if pending.is_empty() {
            break;
        }
        pending.sort_unstable_by_key(|&b| cfg.blocks[b].start);
        let b = pending[0];
        let more = st.region(b, &top, false);
        out.extend(more);
    }
    let cx = Tidy {
        ct: call_targets,
        targets: &st.targets,
    };
    tidy(out, &cx)
}

/// Immediate post-dominators (`NONE` where a block cannot reach a return).
fn post_dominators(body: &Body, cfg: &Cfg, dom: &Dom) -> Vec<usize> {
    let n = cfg.blocks.len();
    let vexit = n;
    let mut rev: Vec<Bb> = (0..=n)
        .map(|_| Bb {
            start: 0,
            end: 0,
            insns: Vec::new(),
            succs: Vec::new(),
            preds: Vec::new(),
        })
        .collect();
    for b in 0..n {
        if dom.num[b] == NONE {
            continue;
        }
        for &s in &cfg.blocks[b].succs {
            if s < n {
                rev[s].succs.push(b);
                rev[b].preds.push(s);
            }
        }
        if matches!(body.blocks[b].term, Term::Ret(_)) {
            rev[vexit].succs.push(b);
            rev[b].preds.push(vexit);
        }
    }
    let rcfg = Cfg {
        entry: vexit,
        blocks: rev,
    };
    let rd = Dom::compute(&rcfg);
    (0..n)
        .map(|b| {
            let p = rd.idom[b];
            if p == vexit || p == NONE { NONE } else { p }
        })
        .collect()
}

impl St<'_> {
    fn in_loop(&self, l: usize, b: usize) -> bool {
        self.g.loops[l].body.get(b).copied().unwrap_or(false)
    }

    fn goto(&mut self, out: &mut Vec<Stmt>, b: usize) {
        // A short path to a return is copied instead of jumped to
        // (`local_4 = 1; return local_4;`), as compilers merge them.
        if let Some(t) = self.tail(b) {
            out.extend(t);
            return;
        }
        self.targets.insert(b);
        out.push(Stmt::Goto(b));
    }

    /// The statements of a short chain of blocks ending in a return or a
    /// call that never returns.
    fn tail(&self, b: usize) -> Option<Vec<Stmt>> {
        let mut out = Vec::new();
        let mut cur = b;
        let mut budget = 4usize;
        for _ in 0..3 {
            let blk = self.g.body.blocks.get(cur)?;
            if blk.stmts.len() > budget {
                return None;
            }
            budget -= blk.stmts.len();
            out.extend(blk.stmts.iter().cloned());
            match &blk.term {
                Term::Ret(e) => {
                    out.push(Stmt::Return {
                        e: e.clone(),
                        at: blk.term_at.clone(),
                    });
                    return Some(out);
                }
                Term::Jump(s) => cur = *s,
                // A call that never returns (`usage()`, `__stack_chk_fail()`).
                Term::Exit if !out.is_empty() => {
                    out.push(Stmt::Unreachable);
                    return Some(out);
                }
                _ => return None,
            }
        }
        None
    }

    fn region(&mut self, start: usize, ctx: &Ctx, enter_header: bool) -> Vec<Stmt> {
        let mut out = Vec::new();
        let mut cur = start;
        let mut first = true;
        let n = self.visited.len();
        loop {
            if cur >= n {
                break;
            }
            let entering = first && enter_header;
            first = false;
            if let Some(l) = ctx.lp {
                if cur == self.g.loops[l].header && !entering {
                    out.push(Stmt::Continue);
                    break;
                }
                if !self.in_loop(l, cur) {
                    let body = self.g.body;
                    if self.g.loops[l].copy.contains(&cur)
                        && let Term::Jump(next) = body.blocks[cur].term
                    {
                        out.extend(body.blocks[cur].stmts.iter().cloned());
                        cur = next;
                    }
                    if Some(cur) == self.g.loops[l].exit && !ctx.sw {
                        out.push(Stmt::Break);
                    } else {
                        self.goto(&mut out, cur);
                    }
                    break;
                }
            }
            if !entering {
                if Some(cur) == ctx.follow {
                    break;
                }
                if ctx.outer.contains(&cur) || self.visited[cur] {
                    self.goto(&mut out, cur);
                    break;
                }
                if let Some(l) = self.g.loop_at[cur] {
                    let mut outer = ctx.outer.clone();
                    if let Some(f) = ctx.follow {
                        outer.push(f);
                    }
                    let lctx = Ctx {
                        follow: None,
                        outer,
                        lp: Some(l),
                        sw: false,
                    };
                    let body = self.region(cur, &lctx, true);
                    // A loop nothing `break`s out of only leaves by return or
                    // goto: the code after it is reached (if at all) through
                    // a label, not by falling out of the loop.
                    let falls_out = has_own_break(&body);
                    out.push(Stmt::Loop {
                        body,
                        at: vec![self.g.body.blocks[cur].start],
                    });
                    match self.g.loops[l].exit {
                        Some(e) if falls_out => {
                            cur = e;
                            continue;
                        }
                        _ => break,
                    }
                }
            }
            self.visited[cur] = true;
            let body = self.g.body;
            let blk = &body.blocks[cur];
            out.push(Stmt::Label(cur));
            out.extend(blk.stmts.iter().cloned());
            let at = blk.term_at.clone();
            if let Some(si) = self.g.sw_at[cur]
                && self.depth <= MAX_NEST
            {
                match self.switch(cur, si, ctx, &mut out, at) {
                    Some(next) => {
                        cur = next;
                        continue;
                    }
                    None => break,
                }
            }
            match blk.term.clone() {
                Term::Jump(s) => cur = s,
                Term::Ret(e) => {
                    out.push(Stmt::Return { e, at });
                    break;
                }
                Term::Exit => {
                    out.push(Stmt::Unreachable);
                    break;
                }
                Term::Indirect { succs, .. } => {
                    for s in &succs {
                        self.targets.insert(*s);
                    }
                    out.push(Stmt::GotoTable(succs));
                    break;
                }
                Term::Cond { cond, t, f } => {
                    let fol = self.follow(cur, ctx);
                    let mut outer = ctx.outer.clone();
                    if let Some(x) = ctx.follow
                        && Some(x) != fol
                    {
                        outer.push(x);
                    }
                    if self.depth > MAX_NEST {
                        out.push(Stmt::If {
                            cond,
                            then: vec![Stmt::Goto(t)],
                            els: Vec::new(),
                            at,
                        });
                        self.targets.insert(t);
                        self.goto(&mut out, f);
                        break;
                    }
                    let bctx = Ctx {
                        follow: fol,
                        outer,
                        lp: ctx.lp,
                        sw: ctx.sw,
                    };
                    self.depth += 1;
                    let then = self.region(t, &bctx, false);
                    let els = self.region(f, &bctx, false);
                    self.depth -= 1;
                    out.push(Stmt::If {
                        cond,
                        then,
                        els,
                        at,
                    });
                    match fol {
                        Some(p) => cur = p,
                        None => break,
                    }
                }
            }
        }
        out
    }

    /// Where the code continues after a branch at `cur`: its immediate
    /// post-dominator when the region may go there; otherwise (one arm
    /// leaves the loop or the function) the last block `cur` immediately
    /// dominates that two paths meet at (Cifuentes), else the enclosing join.
    fn follow(&self, cur: usize, ctx: &Ctx) -> Option<usize> {
        let usable = |p: usize| -> bool {
            let out_of_loop = ctx
                .lp
                .is_some_and(|l| !self.in_loop(l, p) || p == self.g.loops[l].header);
            !(out_of_loop || (self.visited[p] && Some(p) != ctx.follow) || ctx.outer.contains(&p))
        };
        self.g
            .ipdom
            .get(cur)
            .copied()
            .filter(|&p| p != NONE && usable(p))
            .or_else(|| {
                self.g
                    .idom_kids
                    .get(cur)
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|&x| self.g.npreds[x] >= 2 && usable(x))
                    .max_by_key(|&x| self.g.rpo_num[x])
            })
            .or(ctx.follow)
    }

    /// Emit the recovered switch at `cur`; returns where the code continues.
    fn switch(
        &mut self,
        cur: usize,
        si: usize,
        ctx: &Ctx,
        out: &mut Vec<Stmt>,
        at: Vec<u64>,
    ) -> Option<usize> {
        let body = self.g.body;
        let sw = &body.switches[si];
        if sw.guard == Some(cur) {
            self.visited[sw.table] = true;
            out.push(Stmt::Label(sw.table));
        }
        let fol = self.follow(cur, ctx);
        let mut outer = ctx.outer.clone();
        if let Some(x) = ctx.follow
            && Some(x) != fol
        {
            outer.push(x);
        }
        let default = sw.default.filter(|&d| Some(d) != fol);
        // Each arm stops at the entry of any other arm (a `goto` there, or a
        // fall-through when it is the next one).
        let entries: Vec<usize> = sw.cases.iter().map(|c| c.1).chain(default).collect();
        let arms: Vec<(Option<Vec<i64>>, usize)> = sw
            .cases
            .iter()
            .map(|(l, b)| (Some(l.clone()), *b))
            .chain(default.map(|d| (None, d)))
            .collect();
        let on = sw.on.clone();
        let mut cases = Vec::new();
        let mut dflt = None;
        self.depth += 1;
        for (i, (labels, b)) in arms.iter().enumerate() {
            let mut o = outer.clone();
            o.extend(entries.iter().copied().filter(|e| e != b));
            let cctx = Ctx {
                follow: fol,
                outer: o,
                lp: ctx.lp,
                sw: true,
            };
            let mut body = if Some(*b) == fol {
                Vec::new()
            } else {
                self.region(*b, &cctx, false)
            };
            let next = arms.get(i + 1).map(|a| a.1);
            if next.is_some() && matches!(body.last(), Some(Stmt::Goto(t)) if Some(*t) == next) {
                body.pop(); // falls through into the next case
            } else if next.is_some() && !ends_in_jump(&body) {
                body.push(Stmt::Break);
            }
            match labels {
                Some(l) => cases.push(Case {
                    labels: l.clone(),
                    body,
                }),
                None => dflt = Some(body),
            }
        }
        self.depth -= 1;
        // A case that leaves the enclosing loop can only say so with a
        // `goto` (`break` would leave the switch): as an `if` chain, it can
        // `break`.
        if let Some(l) = ctx.lp
            && !ctx.sw
            && let Some(exit) = self.g.loops[l].exit
            && cases.iter().any(|c| jumps_to(&c.body, exit))
            && let Some(chain) = as_if_chain(&on, &cases, dflt.as_deref(), exit, &at)
        {
            out.extend(chain);
            return fol;
        }
        out.push(Stmt::Switch {
            on,
            cases,
            default: dflt,
            at,
        });
        fol
    }
}

/// Does `v` (outside nested loops and switches) `goto` block `b`?
fn jumps_to(v: &[Stmt], b: usize) -> bool {
    v.iter().any(|s| match s {
        Stmt::Goto(t) => *t == b,
        Stmt::If { then, els, .. } => jumps_to(then, b) || jumps_to(els, b),
        _ => false,
    })
}

/// `goto exit` → `break`, through nested `if`s; `None` if `v` has a `break`
/// of its own anywhere but at the very end (it would change meaning).
fn goto_to_break(v: &[Stmt], exit: usize, top: bool) -> Option<Vec<Stmt>> {
    let mut out = Vec::with_capacity(v.len());
    for (i, s) in v.iter().enumerate() {
        match s {
            Stmt::Goto(t) if *t == exit => out.push(Stmt::Break),
            Stmt::Break if top && i + 1 == v.len() => {} // the switch's own
            Stmt::Break => return None,
            Stmt::If {
                cond,
                then,
                els,
                at,
            } => out.push(Stmt::If {
                cond: cond.clone(),
                then: goto_to_break(then, exit, false)?,
                els: goto_to_break(els, exit, false)?,
                at: at.clone(),
            }),
            other => out.push(other.clone()),
        }
    }
    Some(out)
}

/// A switch as `if (on == k1 || on == k2) { … } else if …`. Every case must
/// end in a jump (no fall-through).
fn as_if_chain(
    on: &E,
    cases: &[Case],
    default: Option<&[Stmt]>,
    exit: usize,
    at: &[u64],
) -> Option<Vec<Stmt>> {
    if cases.len() > 16 || cases.iter().any(|c| !ends_in_jump(&c.body)) {
        return None;
    }
    let w = on.width().clamp(1, 64);
    let mut els: Vec<Stmt> = match default {
        Some(d) => goto_to_break(d, exit, true)?,
        None => Vec::new(),
    };
    for c in cases.iter().rev() {
        let mut cond: Option<E> = None;
        for &k in &c.labels {
            let t = expr::bin(
                drishti_ir::BinOp::Eq,
                on.clone(),
                expr::con(drishti_ir::mask(u128::from(k as u64), w) as u64, w),
                1,
            );
            cond = Some(match cond {
                None => t,
                Some(p) => expr::bin(drishti_ir::BinOp::Or, p, t, 1),
            });
        }
        els = vec![Stmt::If {
            cond: cond?,
            then: goto_to_break(&c.body, exit, true)?,
            els,
            at: at.to_vec(),
        }];
    }
    Some(els)
}

// ---- cleanup ----------------------------------------------------------------

fn is_label(s: &Stmt) -> bool {
    matches!(s, Stmt::Label(_))
}

/// Does a statement list `continue` its own loop (not a nested one)?
fn has_own_continue(v: &[Stmt]) -> bool {
    v.iter().any(|s| match s {
        Stmt::Continue => true,
        Stmt::If { then, els, .. } => has_own_continue(then) || has_own_continue(els),
        Stmt::Switch { cases, default, .. } => {
            cases.iter().any(|c| has_own_continue(&c.body))
                || default.as_deref().is_some_and(has_own_continue)
        }
        _ => false,
    })
}

/// The same statements, ignoring labels and line-map addresses; two calls of
/// the same function count as the same call.
fn same_code(a: &[Stmt], b: &[Stmt], ct: &[Option<u64>]) -> bool {
    let x: Vec<&Stmt> = a.iter().filter(|s| !is_label(s)).collect();
    let y: Vec<&Stmt> = b.iter().filter(|s| !is_label(s)).collect();
    !x.is_empty()
        && x.len() == y.len()
        && x.iter().zip(&y).all(|(p, q)| match (p, q) {
            (
                Stmt::Assign {
                    lhs: l1, rhs: r1, ..
                },
                Stmt::Assign {
                    lhs: l2, rhs: r2, ..
                },
            ) => same_e(l1, l2, ct) && same_e(r1, r2, ct),
            (Stmt::Expr { e: e1, .. }, Stmt::Expr { e: e2, .. }) => same_e(e1, e2, ct),
            (Stmt::Return { e: e1, .. }, Stmt::Return { e: e2, .. }) => match (e1, e2) {
                (Some(e1), Some(e2)) => same_e(e1, e2, ct),
                (None, None) => true,
                _ => false,
            },
            (
                Stmt::If {
                    cond: c1,
                    then: t1,
                    els: e1,
                    ..
                },
                Stmt::If {
                    cond: c2,
                    then: t2,
                    els: e2,
                    ..
                },
            ) => {
                same_e(c1, c2, ct)
                    && same_code(t1, t2, ct)
                    && ((e1.is_empty() && e2.is_empty()) || same_code(e1, e2, ct))
            }
            (Stmt::If { .. } | Stmt::Loop { .. } | Stmt::While { .. }, _) => false,
            _ => p == q,
        })
}

fn same_e(a: &E, b: &E, ct: &[Option<u64>]) -> bool {
    let all =
        |x: &[E], y: &[E]| x.len() == y.len() && x.iter().zip(y).all(|(p, q)| same_e(p, q, ct));
    match (a, b) {
        (E::Call(i, x, w), E::Call(j, y, v)) => {
            let ti = ct.get(*i as usize).copied().flatten();
            w == v
                && (i == j || (ti.is_some() && ti == ct.get(*j as usize).copied().flatten()))
                && all(x, y)
        }
        (E::Mem(x, w), E::Mem(y, v)) => w == v && same_e(x, y, ct),
        (E::Bin(o, x1, x2, w), E::Bin(p, y1, y2, v)) => {
            o == p && w == v && same_e(x1, y1, ct) && same_e(x2, y2, ct)
        }
        (E::Un(o, x, w), E::Un(p, y, v)) => o == p && w == v && same_e(x, y, ct),
        (E::Ext(o, x, w), E::Ext(p, y, v)) => o == p && w == v && same_e(x, y, ct),
        (E::Extract(x, l1, h1), E::Extract(y, l2, h2)) => l1 == l2 && h1 == h2 && same_e(x, y, ct),
        (E::Concat(x1, x2, l1, w), E::Concat(y1, y2, l2, v)) => {
            l1 == l2 && w == v && same_e(x1, y1, ct) && same_e(x2, y2, ct)
        }
        (E::Ite(c1, x1, x2, w), E::Ite(c2, y1, y2, v)) => {
            w == v && same_e(c1, c2, ct) && same_e(x1, y1, ct) && same_e(x2, y2, ct)
        }
        (E::CallPtr(t1, x, w), E::CallPtr(t2, y, v)) => w == v && same_e(t1, t2, ct) && all(x, y),
        (E::Intrin(n1, x, w), E::Intrin(n2, y, v)) => n1 == n2 && w == v && all(x, y),
        _ => a == b,
    }
}

/// Does a statement list `break` out of its own loop (not a nested loop's
/// or a switch's `break`)?
fn has_own_break(v: &[Stmt]) -> bool {
    v.iter().any(|s| match s {
        Stmt::Break => true,
        Stmt::If { then, els, .. } => has_own_break(then) || has_own_break(els),
        _ => false,
    })
}

/// No call in it (loads are fine: dropping or re-evaluating them at the same
/// point changes nothing).
fn pure(e: &E) -> bool {
    let mut ok = true;
    e.walk(&mut |x| {
        if matches!(x, E::Call(..) | E::CallPtr(..) | E::Intrin(..)) {
            ok = false;
        }
    });
    ok
}

/// Rewrite into nicer shapes, bottom-up.
/// What the cleanup needs to know about the whole function.
pub struct Tidy<'a> {
    /// Direct call targets by call index.
    pub ct: &'a [Option<u64>],
    /// Blocks some `goto` may jump to (their labels must stay put).
    pub targets: &'a HashSet<usize>,
}

pub fn tidy(v: Vec<Stmt>, cx: &Tidy) -> Vec<Stmt> {
    let ct = cx.ct;
    let mut out: Vec<Stmt> = Vec::with_capacity(v.len());
    for s in v {
        match s {
            Stmt::If {
                cond,
                then,
                els,
                at,
            } => {
                let mut then = tidy(then, cx);
                let mut els = tidy(els, cx);
                // Both arms end in the same code: it runs after the `if`
                // (compilers duplicate a shared tail into each arm).
                let mut common: Vec<Stmt> = Vec::new();
                while let (Some(p), Some(q)) = (then.last(), els.last())
                    && !is_label(p)
                    && !is_label(q)
                    && same_code(std::slice::from_ref(p), std::slice::from_ref(q), ct)
                    && (then.len() > 1 || els.len() > 1)
                {
                    els.pop();
                    if let Some(s) = then.pop() {
                        common.insert(0, s);
                    }
                }
                let only_labels = |x: &[Stmt]| x.iter().all(is_label);
                if only_labels(&then) && only_labels(&els) {
                    out.extend(then);
                    out.extend(els);
                    if !pure(&cond) {
                        out.push(Stmt::Expr { e: cond, at });
                    }
                    out.extend(common);
                    continue;
                }
                let (cond, then, els) = if only_labels(&then) {
                    let mut els = els;
                    let mut lead = then;
                    lead.append(&mut els);
                    (expr::not1(cond), lead, Vec::new())
                } else {
                    (cond, then, els)
                };
                if !els.is_empty() && ends_in_jump(&then) {
                    out.push(Stmt::If {
                        cond,
                        then,
                        els: Vec::new(),
                        at,
                    });
                    out.extend(els);
                } else {
                    out.push(Stmt::If {
                        cond,
                        then,
                        els,
                        at,
                    });
                }
                out.extend(common);
            }
            Stmt::Loop { body, at } => {
                let mut body = tidy(body, cx);
                while matches!(body.last(), Some(Stmt::Continue)) {
                    body.pop();
                }
                out.extend(shape_loop(body, at));
            }
            Stmt::While { cond, body, at } => out.push(Stmt::While {
                cond,
                body: tidy(body, cx),
                at,
            }),
            Stmt::DoWhile { body, cond, at } => out.push(Stmt::DoWhile {
                body: tidy(body, cx),
                cond,
                at,
            }),
            Stmt::Switch {
                on,
                cases,
                default,
                at,
            } => out.push(Stmt::Switch {
                on,
                cases: cases
                    .into_iter()
                    .map(|c| Case {
                        labels: c.labels,
                        body: tidy(c.body, cx),
                    })
                    .collect(),
                default: default.map(|d| tidy(d, cx)),
                at,
            }),
            other => out.push(other),
        }
    }
    // `if (a) X; if (b) X;` with X leaving → `if (a || b) X;` (compilers
    // split a `||` into two branches to the same code, then duplicate it).
    // Labels nothing jumps to are only bookkeeping: drop them between two
    // statements so the pair can be seen.
    out.retain(|s| !matches!(s, Stmt::Label(b) if !cx.targets.contains(b)));
    let mut i = 0;
    while i + 1 < out.len() {
        if let (
            Stmt::If {
                cond: c1,
                then: t1,
                els: e1,
                at: a1,
            },
            Stmt::If {
                cond: c2,
                then: t2,
                els: e2,
                at: a2,
            },
        ) = (&out[i], &out[i + 1])
            && e1.is_empty()
            && e2.is_empty()
            && ends_in_jump(t1)
            && same_code(t1, t2, ct)
            && pure(c2)
        {
            let mut at = a1.clone();
            at.extend(a2.iter().copied());
            let merged = Stmt::If {
                cond: expr::bin(drishti_ir::BinOp::Or, c1.clone(), c2.clone(), 1),
                then: t1.clone(),
                els: Vec::new(),
                at,
            };
            out[i] = merged;
            out.remove(i + 1);
            continue;
        }
        i += 1;
    }
    // `goto L; L:` → `L:`
    let mut i = 0;
    while i + 1 < out.len() {
        if let (Stmt::Goto(a), Stmt::Label(b)) = (&out[i], &out[i + 1])
            && a == b
        {
            out.remove(i);
            continue;
        }
        i += 1;
    }
    out
}

/// `while (1)` → `while (c)` / `do … while (c)` where the shape allows.
fn shape_loop(body: Vec<Stmt>, at: Vec<u64>) -> Vec<Stmt> {
    // Leading labels stay in front of the loop.
    let lead = body.iter().take_while(|s| is_label(s)).count();
    let mut body = body;
    let mut rest = body.split_off(lead);
    let labels = body;
    let mut out = labels;
    // while: `if (c) break; …`
    if let Some(Stmt::If {
        cond, then, els, ..
    }) = rest.first()
        && els.is_empty()
        && matches!(then.as_slice(), [Stmt::Break])
    {
        let cond = expr::not1(cond.clone());
        let at2 = match rest.first() {
            Some(Stmt::If { at, .. }) => at.clone(),
            _ => at.clone(),
        };
        rest.remove(0);
        out.push(Stmt::While {
            cond,
            body: rest,
            at: at2,
        });
        return out;
    }
    // do-while: `…; if (c) continue; break;` or `…; if (c) break;`
    let k = rest.len();
    if k >= 2
        && matches!(rest[k - 1], Stmt::Break)
        && let Stmt::If {
            cond, then, els, ..
        } = &rest[k - 2]
        && els.is_empty()
        && matches!(then.as_slice(), [Stmt::Continue])
        && !has_own_continue(&rest[..k - 2])
    {
        let cond = cond.clone();
        let at2 = match &rest[k - 2] {
            Stmt::If { at, .. } => at.clone(),
            _ => at.clone(),
        };
        rest.truncate(k - 2);
        out.push(Stmt::DoWhile {
            body: rest,
            cond,
            at: at2,
        });
        return out;
    }
    if k >= 1
        && let Stmt::If {
            cond, then, els, ..
        } = &rest[k - 1]
        && els.is_empty()
        && matches!(then.as_slice(), [Stmt::Break])
        && !has_own_continue(&rest[..k - 1])
    {
        let cond = expr::not1(cond.clone());
        let at2 = match &rest[k - 1] {
            Stmt::If { at, .. } => at.clone(),
            _ => at.clone(),
        };
        rest.truncate(k - 1);
        out.push(Stmt::DoWhile {
            body: rest,
            cond,
            at: at2,
        });
        return out;
    }
    out.push(Stmt::Loop { body: rest, at });
    out
}
