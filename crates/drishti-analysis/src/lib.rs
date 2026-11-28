//! `drishti-analysis` — the dataflow layer over the lifted IR (spec §7.4,
//! milestone B4): control-flow graph, dominators, natural loops, and SSA.
//!
//! The pass order is the classic one:
//!
//! ```text
//!   Cfg::build      basic blocks + edges, IR lifted per block
//!   Dom::compute    immediate dominators (Cooper–Harvey–Kennedy)
//!   loops           natural loops from the back edges
//!   SsaFn::build    Cytron φ-placement (iterated dominance frontier) + rename
//!   verify          every use is dominated by its single definition
//!   passes          constant propagation, dead-code elimination
//! ```
//!
//! Scope, stated honestly: SSA versions **registers and lifter temporaries**;
//! memory is *not* versioned (no memory SSA), so a `Load` is a use of the
//! address only. Loops are natural loops; on a reducible function the body is
//! exact, and a loop whose body contains a block the header does not dominate
//! is marked `irreducible` rather than silently reported as clean.
#![forbid(unsafe_code)]

use drishti_disasm::analyze::Analysis;
use drishti_ir::{Insn, a64};
use drishti_loader::Image;
use std::collections::{HashMap, HashSet};

pub mod abi;
pub mod fasthash;
pub mod passes;
pub mod sigdb;
pub mod ssa;

/// A basic block: its lifted IR plus predecessor/successor indices.
#[derive(Debug, Clone)]
pub struct Bb {
    pub start: u64,
    pub end: u64,
    pub insns: Vec<Insn>,
    pub succs: Vec<usize>,
    pub preds: Vec<usize>,
}

/// A function's control-flow graph, indexed by block.
#[derive(Debug, Clone)]
pub struct Cfg {
    pub entry: usize,
    pub blocks: Vec<Bb>,
}

impl Cfg {
    /// Build the CFG of the function at `entry`, lifting each block to IR.
    /// `None` for a function the analysis does not know, or an image whose
    /// architecture has no lifter.
    pub fn build(img: &Image, analysis: &Analysis, entry: u64) -> Option<Cfg> {
        if !drishti_disasm::lift::supported(img) {
            return None;
        }
        let blocks = analysis.cfg(img, entry)?;
        let index: HashMap<u64, usize> = blocks
            .iter()
            .enumerate()
            .map(|(i, b)| (b.start, i))
            .collect();
        let entry_ix = *index.get(&entry)?;
        let mut bbs: Vec<Bb> = Vec::with_capacity(blocks.len());
        for b in &blocks {
            let mut insns = Vec::new();
            match img.arch {
                drishti_model::Arch::Aarch64 => {
                    let mut pc = b.start;
                    while pc.checked_add(4).is_some_and(|e| e <= b.end) {
                        let Some(w) = word(img, pc) else { break };
                        a64::lift(w, pc, &mut insns);
                        pc += 4;
                    }
                }
                drishti_model::Arch::X86_64 => {
                    // x86-64 is variable-length: decode from the block's bytes.
                    drishti_disasm::lift::lift_x64_range(img, b.start, b.end, &mut insns);
                }
                _ => return None,
            }
            let mut succs: Vec<usize> = b
                .succs
                .iter()
                .filter_map(|(t, _)| index.get(t).copied())
                .collect();
            succs.dedup();
            bbs.push(Bb {
                start: b.start,
                end: b.end,
                insns,
                succs,
                preds: Vec::new(),
            });
        }
        for i in 0..bbs.len() {
            let succs = bbs[i].succs.clone();
            for t in succs {
                bbs[t].preds.push(i);
            }
        }
        for b in &mut bbs {
            b.preds.sort_unstable();
            b.preds.dedup();
        }
        Some(Cfg {
            entry: entry_ix,
            blocks: bbs,
        })
    }

    /// The block starting at `addr`, if any.
    pub fn block_at(&self, addr: u64) -> Option<usize> {
        self.blocks.iter().position(|b| b.start == addr)
    }
}

fn word(img: &Image, pc: u64) -> Option<u32> {
    let o = usize::try_from(img.va_to_offset(pc)?).ok()?;
    let b = img.bytes().get(o..o.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Marks a block with no immediate dominator (unreachable).
pub const NONE: usize = usize::MAX;

/// Immediate dominators, in reverse postorder (Cooper–Harvey–Kennedy).
#[derive(Debug, Clone)]
pub struct Dom {
    /// `idom[i]`: the immediate dominator of block `i`; `idom[entry] == entry`;
    /// `NONE` for a block unreachable from the entry.
    pub idom: Vec<usize>,
    /// Blocks in reverse postorder.
    pub rpo: Vec<usize>,
    /// Reverse-postorder number of each block (`NONE` if unreachable).
    pub num: Vec<usize>,
}

impl Dom {
    pub fn compute(cfg: &Cfg) -> Dom {
        let n = cfg.blocks.len();
        // Iterative DFS postorder, then reverse it.
        let mut post = Vec::with_capacity(n);
        let mut seen = vec![false; n];
        let mut stack = vec![(cfg.entry, 0usize)];
        seen[cfg.entry] = true;
        while let Some((b, i)) = stack.pop() {
            if i < cfg.blocks[b].succs.len() {
                stack.push((b, i + 1));
                let s = cfg.blocks[b].succs[i];
                if s < n && !seen[s] {
                    seen[s] = true;
                    stack.push((s, 0));
                }
            } else {
                post.push(b);
            }
        }
        let rpo: Vec<usize> = post.into_iter().rev().collect();
        let mut num = vec![NONE; n];
        for (i, &b) in rpo.iter().enumerate() {
            num[b] = i;
        }
        let mut idom = vec![NONE; n];
        idom[cfg.entry] = cfg.entry;
        let mut changed = true;
        while changed {
            changed = false;
            for &b in &rpo {
                if b == cfg.entry {
                    continue;
                }
                let mut new = NONE;
                for &p in &cfg.blocks[b].preds {
                    if num[p] == NONE || idom[p] == NONE {
                        continue;
                    }
                    new = if new == NONE {
                        p
                    } else {
                        intersect(p, new, &idom, &num)
                    };
                }
                if new != NONE && idom[b] != new {
                    idom[b] = new;
                    changed = true;
                }
            }
        }
        Dom { idom, rpo, num }
    }

    /// Does block `a` dominate block `b`?
    pub fn dominates(&self, a: usize, b: usize) -> bool {
        let mut x = b;
        loop {
            if x == a {
                return true;
            }
            let p = self.idom[x];
            if p == x || p == NONE {
                return false;
            }
            x = p;
        }
    }

    /// The dominance frontier of each block (blocks where a definition stops
    /// dominating its uses), sorted.
    pub fn frontier(&self, cfg: &Cfg) -> Vec<Vec<usize>> {
        let mut df = vec![Vec::new(); cfg.blocks.len()];
        for b in 0..cfg.blocks.len() {
            if cfg.blocks[b].preds.len() < 2 || self.idom[b] == NONE {
                continue;
            }
            for &p in &cfg.blocks[b].preds {
                let mut runner = p;
                while runner != NONE && runner != self.idom[b] {
                    if !df[runner].contains(&b) {
                        df[runner].push(b);
                    }
                    runner = self.idom[runner];
                }
            }
        }
        for d in &mut df {
            d.sort_unstable();
        }
        df
    }
}

fn intersect(mut a: usize, mut b: usize, idom: &[usize], num: &[usize]) -> usize {
    while a != b {
        while num[a] > num[b] {
            a = idom[a];
        }
        while num[b] > num[a] {
            b = idom[b];
        }
    }
    a
}

/// A natural loop: one header, its back-edge latches, and the body.
#[derive(Debug, Clone)]
pub struct Loop {
    pub header: usize,
    /// Blocks whose edge back to the header closes the loop.
    pub latches: Vec<usize>,
    /// Header + every block that reaches a latch without passing the header.
    pub blocks: Vec<usize>,
    /// True when the body holds a block the header does not dominate (an
    /// irreducible loop; the body is then a safe over-approximation).
    pub irreducible: bool,
}

/// Natural loops, one per header, sorted by header.
pub fn loops(cfg: &Cfg, dom: &Dom) -> Vec<Loop> {
    let mut by_header: HashMap<usize, Vec<usize>> = HashMap::new();
    for b in 0..cfg.blocks.len() {
        for &s in &cfg.blocks[b].succs {
            // A back edge: the successor dominates the block it comes from.
            if dom.num[b] != NONE && dom.dominates(s, b) {
                by_header.entry(s).or_default().push(b);
            }
        }
    }
    let mut out = Vec::new();
    for (header, mut latches) in by_header {
        latches.sort_unstable();
        latches.dedup();
        let mut set: HashSet<usize> = HashSet::new();
        set.insert(header);
        let mut stack: Vec<usize> = latches.clone();
        while let Some(x) = stack.pop() {
            if x == header {
                continue;
            }
            if set.insert(x) {
                for &p in &cfg.blocks[x].preds {
                    stack.push(p);
                }
            }
        }
        let mut blocks: Vec<usize> = set.into_iter().collect();
        blocks.sort_unstable();
        let irreducible = blocks.iter().any(|&b| !dom.dominates(header, b));
        out.push(Loop {
            header,
            latches,
            blocks,
            irreducible,
        });
    }
    out.sort_unstable_by_key(|l| l.header);
    out
}

/// What the whole pipeline found for one function (used by the CLI and tests).
#[derive(Debug, Clone)]
pub struct Summary {
    pub name: String,
    pub entry: u64,
    pub blocks: usize,
    pub values: usize,
    pub phis: usize,
    pub loops: usize,
    pub irreducible: usize,
    pub folded: usize,
    pub removed: usize,
    /// Verifier complaints (empty means the SSA form checks out).
    pub errors: Vec<String>,
}

/// Run the whole pipeline on one function: CFG → dominators → loops → SSA →
/// verify → constant propagation → dead-code elimination → verify again.
pub fn analyze_function(
    img: &Image,
    analysis: &Analysis,
    entry: u64,
) -> Option<(ssa::SsaFn, Summary)> {
    let cfg = Cfg::build(img, analysis, entry)?;
    let dom = Dom::compute(&cfg);
    let ls = loops(&cfg, &dom);
    let name = analysis
        .function_at(entry)
        .map(|f| f.name.to_string())
        .unwrap_or_default();
    let mut f = ssa::SsaFn::build(&name, &cfg, &dom);
    let errors_before = ssa::verify(&f);
    passes::copy_prop(&mut f);
    let folded = passes::const_prop(&mut f);
    let removed = passes::dce(&mut f);
    let errors = ssa::verify(&f);
    let summary = Summary {
        name,
        entry,
        blocks: cfg.blocks.len(),
        values: f.defs.len(),
        phis: f.phi_count(),
        loops: ls.len(),
        irreducible: ls.iter().filter(|l| l.irreducible).count(),
        folded,
        removed,
        errors: if errors.is_empty() {
            errors_before
        } else {
            errors
        },
    };
    Some((f, summary))
}
