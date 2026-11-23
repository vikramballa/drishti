//! "Who uses this?" for ARM64 images without a full analysis: one linear
//! pass over the code that reports every instruction referring to a set of
//! addresses — direct calls and jumps (`bl`/`b`), and data references built
//! from `adrp` + `add`/`ldr`/`str` pairs, `adr` and literal loads.
//!
//! That is how compiled Objective-C reaches its metadata: an instance
//! variable is read through its offset variable in `__objc_ivar`
//! (`adrp x8, …; ldrsw x8, [x8, #…]`), a message is sent with a selector
//! reference from `__objc_selrefs`, a block literal stores its code pointer.
//! So the sites that refer to an ivar's offset variable are exactly the
//! functions that touch that variable, whatever the binary's size, in about
//! a second for a 100 MB app — no whole-program analysis needed.

use crate::condeps::{Flow, flow};
use drishti_loader::Image;
use std::collections::{HashMap, HashSet};

/// How an instruction refers to a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum RefKind {
    Call,
    Jump,
    Data,
}

/// Sites per target, in address order.
pub type Sites = HashMap<u64, Vec<(u64, RefKind)>>;

fn sext(v: u64, bits: u32) -> i64 {
    ((v << (64 - bits)) as i64) >> (64 - bits)
}

/// Every reference to any of `targets` in the image's code. At most
/// `cap` sites are kept per target (the count in `counts` is complete).
pub fn scan(img: &Image, targets: &HashSet<u64>, cap: usize) -> (Sites, HashMap<u64, u32>) {
    let mut sites: Sites = HashMap::new();
    let mut counts: HashMap<u64, u32> = HashMap::new();
    if targets.is_empty() || img.encrypted {
        return (sites, counts);
    }
    let mut hit = |t: u64, site: u64, k: RefKind| {
        if targets.contains(&t) {
            *counts.entry(t).or_default() += 1;
            let v = sites.entry(t).or_default();
            if v.len() < cap {
                v.push((site, k));
            }
        }
    };
    let bytes = img.bytes();
    for c in &img.code {
        let (Some(o), len) = (img.va_to_offset(c.start), c.end.saturating_sub(c.start)) else {
            continue;
        };
        let Ok(o) = usize::try_from(o) else { continue };
        let Some(code) = bytes.get(o..o.saturating_add(len as usize)) else {
            continue;
        };
        // Register → (address it holds, came straight from `adrp`).
        let mut base: [Option<(u64, bool)>; 32] = [None; 32];
        for (i, ch) in code.as_chunks::<4>().0.iter().enumerate() {
            let w = u32::from_le_bytes(*ch);
            let pc = c.start + 4 * i as u64;
            let rd = (w & 31) as usize;
            let rn = ((w >> 5) & 31) as usize;
            if w & 0x9f00_0000 == 0x9000_0000 {
                // ADRP
                let imm = (u64::from((w >> 5) & 0x7ffff) << 2) | u64::from((w >> 29) & 3);
                let page = (pc & !0xfff).wrapping_add((sext(imm, 21) << 12) as u64);
                base[rd] = Some((page, true));
                continue;
            }
            if w & 0x9f00_0000 == 0x1000_0000 {
                // ADR
                let imm = (u64::from((w >> 5) & 0x7ffff) << 2) | u64::from((w >> 29) & 3);
                hit(pc.wrapping_add(sext(imm, 21) as u64), pc, RefKind::Data);
                base[rd] = None;
                continue;
            }
            if w & 0xff00_0000 == 0x9100_0000 {
                // ADD (immediate, 64-bit)
                let mut imm = u64::from((w >> 10) & 0xfff);
                if (w >> 22) & 1 == 1 {
                    imm <<= 12;
                }
                match base[rn] {
                    Some((b, _)) if rn != 31 => {
                        let a = b.wrapping_add(imm);
                        hit(a, pc, RefKind::Data);
                        base[rd] = Some((a, false));
                    }
                    _ => base[rd] = None,
                }
                continue;
            }
            if w & 0x3b00_0000 == 0x3900_0000 {
                // LDR/STR (unsigned immediate), integer and SIMD/FP
                let size = w >> 30;
                let v = (w >> 26) & 1;
                let opc = (w >> 22) & 3;
                let scale = if v == 1 && size == 0 && opc >= 2 {
                    4
                } else {
                    size
                };
                if let Some((b, true)) = base[rn] {
                    let a = b.wrapping_add(u64::from((w >> 10) & 0xfff) << scale);
                    hit(a, pc, RefKind::Data);
                }
                // Loads overwrite the register; stores do not.
                if v == 0 && opc != 0 {
                    base[rd] = None;
                }
                continue;
            }
            if w & 0x3b00_0000 == 0x1800_0000 {
                // LDR (literal)
                let a = pc.wrapping_add((sext(u64::from((w >> 5) & 0x7ffff), 19) * 4) as u64);
                hit(a, pc, RefKind::Data);
                if (w >> 26) & 1 == 0 {
                    base[rd] = None;
                }
                continue;
            }
            match flow(w, pc) {
                Flow::Call(t) => {
                    hit(t, pc, RefKind::Call);
                    // Calls clobber the caller-saved registers.
                    for r in base.iter_mut().take(19) {
                        *r = None;
                    }
                }
                Flow::Jump(t) => hit(t, pc, RefKind::Jump),
                Flow::Exit => base = [None; 32],
                Flow::Cond(_) => {}
                Flow::Next => base[rd] = None,
            }
        }
    }
    (sites, counts)
}

fn word(img: &Image, pc: u64) -> Option<u32> {
    let o = usize::try_from(img.va_to_offset(pc)?).ok()?;
    let b = img.bytes().get(o..o.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Ends straight-line code: return, jump, trap, padding, or a call that
/// never returns.
fn ends_code(img: &Image, w: u32, pc: u64) -> bool {
    w == 0
        || w == 0xd503_201f
        || matches!(flow(w, pc), Flow::Exit | Flow::Jump(_))
        || matches!(flow(w, pc), Flow::Call(t) if crate::explain::is_noreturn_target(img, t))
}

/// The start of the function containing `site`: from the image's function
/// table, else the nearest known start (`starts`, sorted) whose sweep
/// reaches `site`, else — walking back — the earliest instruction that
/// follows the end of straight-line code and still reaches `site` (the one
/// before it belongs to the previous function, whose code stops short).
pub fn function_start(img: &Image, site: u64, starts: &[u64]) -> Option<u64> {
    let i = img.function_ranges.partition_point(|&(s, _)| s <= site);
    if let Some(&(s, e)) = i.checked_sub(1).and_then(|j| img.function_ranges.get(j))
        && site < e
    {
        return Some(s);
    }
    let known = |a: u64| starts.binary_search(&a).is_ok();
    let reaches = |s: u64| crate::explain::sweep_end(img, s, &known) > site;
    let k = starts.partition_point(|&s| s <= site);
    let floor = k
        .checked_sub(1)
        .and_then(|j| starts.get(j))
        .copied()
        .unwrap_or(0);
    if floor != 0 && site - floor < 0x10000 && reaches(floor) {
        return Some(floor);
    }
    // Never walk out of the code section holding the site.
    let lo = img
        .code
        .iter()
        .find(|c| site >= c.start && site < c.end)
        .map_or(site, |c| c.start)
        .max(floor);
    let mut best = None;
    let mut pc = site;
    for _ in 0..16384 {
        if pc <= lo {
            if pc == lo && floor < lo && reaches(lo) {
                best = Some(lo);
            }
            break;
        }
        let Some(prev) = word(img, pc - 4) else { break };
        if ends_code(img, prev, pc - 4) && word(img, pc).is_some_and(|w| w != 0) {
            if reaches(pc) {
                best = Some(pc);
            } else {
                break;
            }
        }
        pc -= 4;
    }
    best
}
