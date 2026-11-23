//! Which branch decides whether a piece of ARM64 code runs.
//!
//! The explain engine walks a function in address order. To say *when* a
//! step happens ("if idle time > 30 s: start a new session"), each address
//! is mapped to the conditional branches it is **control dependent** on: a
//! block depends on the edge `A → S` of a two-way branch `A` when it runs on
//! every path from `S` to the exit but not on every path from `A`. This is
//! the textbook construction from post-dominators (Ferrante, Ottenstein &
//! Warren 1987) on a small per-function control-flow graph, so `else`
//! branches, early returns and nested `if`s all come out right.

use std::collections::HashMap;

/// What an instruction does to control flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// Falls through to the next instruction.
    Next,
    /// Two-way branch: taken to `target`, else the next instruction.
    Cond(u64),
    /// Unconditional jump (in-function or a tail call).
    Jump(u64),
    /// Direct call (`bl`).
    Call(u64),
    /// Leaves the function: return, indirect jump, trap.
    Exit,
}

fn sext(v: u64, bits: u32) -> i64 {
    ((v << (64 - bits)) as i64) >> (64 - bits)
}

/// Decode the control-flow effect of one ARM64 instruction word at `pc`.
pub fn flow(w: u32, pc: u64) -> Flow {
    let rel = |imm: u64, bits: u32| pc.wrapping_add((sext(imm, bits) * 4) as u64);
    if w & 0xff00_0010 == 0x5400_0000 {
        let t = rel(u64::from((w >> 5) & 0x7ffff), 19);
        return if w & 0xf >= 14 {
            Flow::Jump(t)
        } else {
            Flow::Cond(t)
        };
    }
    if w & 0x7e00_0000 == 0x3400_0000 {
        return Flow::Cond(rel(u64::from((w >> 5) & 0x7ffff), 19));
    }
    if w & 0x7e00_0000 == 0x3600_0000 {
        return Flow::Cond(rel(u64::from((w >> 5) & 0x3fff), 14));
    }
    if w & 0xfc00_0000 == 0x1400_0000 {
        return Flow::Jump(rel(u64::from(w & 0x03ff_ffff), 26));
    }
    if w & 0xfc00_0000 == 0x9400_0000 {
        return Flow::Call(rel(u64::from(w & 0x03ff_ffff), 26));
    }
    if w & 0xfe00_0000 == 0xd600_0000 {
        // BR/BLR/RET/ERET and the pointer-authentication forms.
        return if (w >> 21) & 0x7 == 1 {
            Flow::Next
        } else {
            Flow::Exit
        };
    }
    if w & 0xffe0_001f == 0xd420_0000 || w >> 16 == 0 {
        // BRK, UDF
        return Flow::Exit;
    }
    Flow::Next
}

/// Control dependences of one function `[start, end)`.
#[derive(Debug, Default)]
pub struct Deps {
    starts: Vec<u64>,
    /// Per block: (branch address, edge taken?) it depends on.
    deps: Vec<Vec<(u64, bool)>>,
    /// Per block: inside a natural loop.
    in_loop: Vec<bool>,
}

/// Largest function (instructions) analysed.
const MAX_INSNS: u64 = 24_000;
/// Largest number of blocks (keeps the bit sets small).
const MAX_BLOCKS: usize = 4_000;

impl Deps {
    /// Build from instruction words. `word(pc)` reads the code; `noreturn`
    /// says whether a call target never returns.
    pub fn build(
        start: u64,
        end: u64,
        word: &dyn Fn(u64) -> Option<u32>,
        noreturn: &dyn Fn(u64) -> bool,
    ) -> Option<Deps> {
        if end <= start || (end - start) / 4 > MAX_INSNS {
            return None;
        }
        let inside = |t: u64| t >= start && t < end && t.is_multiple_of(4);
        let mut leaders = vec![start];
        let mut pc = start;
        while pc < end {
            let w = word(pc)?;
            match flow(w, pc) {
                Flow::Cond(t) | Flow::Jump(t) => {
                    if inside(t) {
                        leaders.push(t);
                    }
                    leaders.push(pc + 4);
                }
                Flow::Exit => leaders.push(pc + 4),
                Flow::Call(t) if noreturn(t) => leaders.push(pc + 4),
                _ => {}
            }
            pc += 4;
        }
        leaders.retain(|&l| l < end);
        leaders.sort_unstable();
        leaders.dedup();
        let n = leaders.len();
        if n > MAX_BLOCKS {
            return None;
        }
        let exit = n;
        let index = |a: u64| leaders.binary_search(&a).ok();
        // Successors and the branch at the end of each block.
        let mut succ: Vec<Vec<usize>> = vec![Vec::new(); n];
        let mut branch: Vec<Option<(u64, usize, usize)>> = vec![None; n];
        for b in 0..n {
            let last = leaders.get(b + 1).copied().unwrap_or(end) - 4;
            let w = word(last)?;
            let next = if b + 1 < n { b + 1 } else { exit };
            match flow(w, last) {
                Flow::Cond(t) => {
                    let ti = index(t).unwrap_or(exit);
                    succ[b] = vec![ti, next];
                    if ti != next {
                        branch[b] = Some((last, ti, next));
                    }
                }
                Flow::Jump(t) => succ[b].push(index(t).unwrap_or(exit)),
                Flow::Exit => succ[b].push(exit),
                Flow::Call(t) if noreturn(t) => succ[b].push(exit),
                _ => succ[b].push(next),
            }
        }
        // Post-dominator sets, as bit sets over blocks + exit.
        let words = (n + 1).div_ceil(64);
        let full = vec![u64::MAX; words];
        let mut pd: Vec<Vec<u64>> = vec![full; n + 1];
        pd[exit] = vec![0; words];
        pd[exit][exit / 64] |= 1 << (exit % 64);
        let mut changed = true;
        let mut rounds = 0;
        while changed && rounds < 200 {
            changed = false;
            rounds += 1;
            for b in (0..n).rev() {
                let mut acc = vec![u64::MAX; words];
                for &s in &succ[b] {
                    for (x, y) in acc.iter_mut().zip(&pd[s]) {
                        *x &= *y;
                    }
                }
                acc[b / 64] |= 1 << (b % 64);
                if acc != pd[b] {
                    pd[b] = acc;
                    changed = true;
                }
            }
        }
        let count: Vec<u32> = pd
            .iter()
            .map(|s| s.iter().map(|w| w.count_ones()).sum())
            .collect();
        // Immediate post-dominator: the strict post-dominator with the
        // largest post-dominator set (it is post-dominated by all others).
        let ipdom: Vec<Option<usize>> = (0..n)
            .map(|b| {
                let mut best: Option<usize> = None;
                for (wi, &word) in pd[b].iter().enumerate() {
                    let mut m = word;
                    while m != 0 {
                        let bit = m.trailing_zeros() as usize;
                        m &= m - 1;
                        let d = wi * 64 + bit;
                        if d == b || d > n {
                            continue;
                        }
                        if best.is_none_or(|x| count[d] > count[x]) {
                            best = Some(d);
                        }
                    }
                }
                best
            })
            .collect();
        let mut deps: Vec<Vec<(u64, bool)>> = vec![Vec::new(); n];
        for a in 0..n {
            let Some((at, taken, fall)) = branch[a] else {
                continue;
            };
            let stop = ipdom[a];
            for (s, edge) in [(taken, true), (fall, false)] {
                let mut y = s;
                let mut guard = 0;
                while Some(y) != stop && y != exit && guard <= n {
                    if y != a && !deps[y].iter().any(|d| d.0 == at) {
                        deps[y].push((at, edge));
                    }
                    match ipdom[y] {
                        Some(next) => y = next,
                        None => break,
                    }
                    guard += 1;
                }
            }
        }
        for d in &mut deps {
            d.sort_unstable();
        }
        // Natural loops: an edge A → H where H dominates A; the body is
        // every block that reaches A without passing through H.
        let mut preds: Vec<Vec<usize>> = vec![Vec::new(); n];
        for (b, ss) in succ.iter().enumerate() {
            for &s in ss {
                if s < n {
                    preds[s].push(b);
                }
            }
        }
        let words_n = n.div_ceil(64);
        let mut dom: Vec<Vec<u64>> = vec![vec![u64::MAX; words_n]; n];
        dom[0] = vec![0; words_n];
        dom[0][0] = 1;
        let mut changed = true;
        let mut rounds = 0;
        while changed && rounds < 200 {
            changed = false;
            rounds += 1;
            for b in 1..n {
                let mut acc = vec![u64::MAX; words_n];
                for &p in &preds[b] {
                    for (x, y) in acc.iter_mut().zip(&dom[p]) {
                        *x &= *y;
                    }
                }
                acc[b / 64] |= 1 << (b % 64);
                if acc != dom[b] {
                    dom[b] = acc;
                    changed = true;
                }
            }
        }
        let mut reach = vec![false; n];
        let mut stack = vec![0usize];
        while let Some(x) = stack.pop() {
            if x >= n || reach[x] {
                continue;
            }
            reach[x] = true;
            stack.extend(succ[x].iter().copied());
        }
        let mut in_loop = vec![false; n];
        for a in (0..n).filter(|&a| reach[a]) {
            for &h in &succ[a] {
                if h >= n || dom[a][h / 64] & (1 << (h % 64)) == 0 {
                    continue;
                }
                in_loop[h] = true;
                let mut stack = vec![a];
                let mut seen = vec![false; n];
                seen[h] = true;
                while let Some(x) = stack.pop() {
                    if seen[x] {
                        continue;
                    }
                    seen[x] = true;
                    in_loop[x] = true;
                    stack.extend(preds[x].iter().copied().filter(|&p| !seen[p] && reach[p]));
                }
            }
        }
        Some(Deps {
            starts: leaders,
            deps,
            in_loop,
        })
    }

    fn block(&self, pc: u64) -> Option<usize> {
        self.starts.partition_point(|&s| s <= pc).checked_sub(1)
    }

    fn block_deps(&self, pc: u64) -> &[(u64, bool)] {
        self.block(pc)
            .and_then(|b| self.deps.get(b))
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// Branches (address, taken?) that decide whether `pc` runs — directly
    /// or through an enclosing condition — outermost first, and whether it
    /// sits inside a loop.
    pub fn at(&self, pc: u64) -> (Vec<(u64, bool)>, bool) {
        let mut out: Vec<(u64, bool)> = Vec::new();
        let mut todo: Vec<(u64, bool)> = self.block_deps(pc).to_vec();
        while let Some(d) = todo.pop() {
            if out.iter().any(|o| o.0 == d.0) || out.len() >= 16 {
                continue;
            }
            out.push(d);
            todo.extend_from_slice(self.block_deps(d.0));
        }
        out.sort_unstable();
        let in_loop = self
            .block(pc)
            .and_then(|b| self.in_loop.get(b))
            .copied()
            .unwrap_or(false);
        (out, in_loop)
    }

    /// Every branch address with its dependants (for tests and tools).
    pub fn all(&self) -> HashMap<u64, Vec<(u64, bool)>> {
        self.starts
            .iter()
            .zip(&self.deps)
            .map(|(s, d)| (*s, d.clone()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build(code: &[u32]) -> Deps {
        let base = 0x1000u64;
        let w = |pc: u64| code.get(((pc - base) / 4) as usize).copied();
        Deps::build(base, base + 4 * code.len() as u64, &w, &|_| false).unwrap_or_default()
    }

    // Encoders for the few instructions the tests need.
    fn bcond(cond: u32, delta: i32) -> u32 {
        0x5400_0000 | (((delta / 4) as u32 & 0x7ffff) << 5) | cond
    }
    fn b(delta: i32) -> u32 {
        0x1400_0000 | ((delta / 4) as u32 & 0x03ff_ffff)
    }
    const NOP: u32 = 0xd503_201f;
    const RET: u32 = 0xd65f_03c0;

    #[test]
    fn flow_kinds() {
        assert_eq!(flow(RET, 0), Flow::Exit);
        assert_eq!(flow(0xd63f_0100, 0), Flow::Next); // blr x8
        assert_eq!(flow(0xd61f_0100, 0), Flow::Exit); // br x8
        assert_eq!(flow(bcond(0xc, 8), 0x10), Flow::Cond(0x18));
        assert_eq!(flow(b(-8), 0x10), Flow::Jump(0x8));
        assert_eq!(flow(0x9400_0002, 0x10), Flow::Call(0x18));
        assert_eq!(flow(NOP, 0), Flow::Next);
    }

    #[test]
    fn if_then() {
        // 0: b.le +12 → 12 ; 4,8: then ; 12: join ; 16: ret
        let d = build(&[bcond(0xd, 12), NOP, NOP, NOP, RET]);
        assert_eq!(d.at(0x1004).0, &[(0x1000, false)]);
        assert_eq!(d.at(0x1008).0, &[(0x1000, false)]);
        assert!(d.at(0x100c).0.is_empty());
        assert!(d.at(0x1000).0.is_empty());
    }

    #[test]
    fn if_else() {
        // 0: b.eq else(16) ; 4: then ; 8: b join(20) ; 12: nop(dead pad) ;
        // 16: else ; 20: join ; 24: ret
        let d = build(&[bcond(0, 16), NOP, b(12), NOP, NOP, NOP, RET]);
        assert_eq!(d.at(0x1004).0, &[(0x1000, false)]);
        assert_eq!(d.at(0x1010).0, &[(0x1000, true)]);
        assert!(d.at(0x1014).0.is_empty());
    }

    #[test]
    fn nested_and_early_return() {
        // 0: b.ne ret(20) ; 4: b.ge skip(16) ; 8,12: inner ; 16: nop ;
        // 20: ret
        let d = build(&[bcond(1, 20), bcond(0xa, 12), NOP, NOP, NOP, RET]);
        assert_eq!(d.at(0x1004).0, &[(0x1000, false)]);
        assert_eq!(d.at(0x1008).0, &[(0x1000, false), (0x1004, false)]);
        assert_eq!(d.at(0x1010).0, &[(0x1000, false)]);
        assert!(d.at(0x1014).0.is_empty());
    }

    #[test]
    fn backward_jump_to_shared_code_is_not_a_loop() {
        // 0: b.eq 16 ; 4: nop ; 8: ret ; 12: nop(dead) ; 16: nop ; 20: b 8
        let d = build(&[bcond(0, 16), NOP, RET, NOP, NOP, b(-12)]);
        assert!(!d.at(0x1010).1);
        assert!(!d.at(0x1008).1);
    }

    #[test]
    fn loops_are_marked() {
        // 0: nop ; 4: nop ; 8: b.ne 4 (back) ; 12: ret
        let d = build(&[NOP, NOP, bcond(1, -4), RET]);
        assert!(d.at(0x1004).1);
        assert!(!d.at(0x100c).1);
    }
}
