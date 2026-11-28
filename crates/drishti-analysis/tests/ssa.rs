//! SSA / dataflow tests: synthetic CFGs pin the algorithms down, and the
//! corpus check is the milestone's acceptance test — the verifier must pass on
//! every function.

mod common;

use common::{TempDir, build, have_clang, load, run};
use drishti_analysis::{Cfg, Dom, NONE, analyze_function, loops, ssa};
use drishti_ir::{Insn, Op, Place, RegId, Var};
use std::path::PathBuf;

fn x0() -> RegId {
    drishti_ir::Arch::Aarch64.reg("x0").expect("x0")
}

fn copy(addr: u64, val: u64) -> Insn {
    Insn::new(
        addr,
        Op::Copy {
            dst: Place::reg(x0()),
            a: Var::con(u128::from(val), 64),
        },
    )
}

fn add(addr: u64) -> Insn {
    Insn::new(
        addr,
        Op::Bin {
            dst: Place::reg(x0()),
            op: drishti_ir::BinOp::Add,
            a: Var::reg(x0()),
            b: Var::con(1, 64),
        },
    )
}

fn cond_branch(addr: u64, target: u64) -> Insn {
    Insn::new(
        addr,
        Op::CBranch {
            cond: Var::con(1, 1),
            target,
        },
    )
}

fn ret(addr: u64) -> Insn {
    Insn::new(addr, Op::Return)
}

fn bb(start: u64, insns: Vec<Insn>, succs: Vec<usize>) -> drishti_analysis::Bb {
    drishti_analysis::Bb {
        start,
        end: start + 4 * insns.len() as u64,
        insns,
        succs,
        preds: Vec::new(),
    }
}

/// A diamond: bb0 → {bb1, bb2} → bb3.
fn diamond() -> Cfg {
    let mut blocks = vec![
        bb(
            0x1000,
            vec![copy(0x1000, 1), cond_branch(0x1004, 0x1010)],
            vec![1, 2],
        ),
        bb(0x1010, vec![copy(0x1010, 2)], vec![3]),
        bb(0x1020, vec![copy(0x1020, 3)], vec![3]),
        bb(0x1030, vec![ret(0x1030)], vec![]),
    ];
    for i in 0..blocks.len() {
        let succs = blocks[i].succs.clone();
        for t in succs {
            blocks[t].preds.push(i);
        }
    }
    Cfg { entry: 0, blocks }
}

/// A counted loop: bb0 → bb1 → (bb1 | bb2).
fn count_loop() -> Cfg {
    let mut blocks = vec![
        bb(0x2000, vec![copy(0x2000, 0)], vec![1]),
        bb(
            0x2010,
            vec![add(0x2010), cond_branch(0x2014, 0x2010)],
            vec![1, 2],
        ),
        bb(0x2020, vec![ret(0x2020)], vec![]),
    ];
    for i in 0..blocks.len() {
        let succs = blocks[i].succs.clone();
        for t in succs {
            blocks[t].preds.push(i);
        }
    }
    Cfg { entry: 0, blocks }
}

#[test]
fn dominators_on_a_diamond() {
    let cfg = diamond();
    let dom = Dom::compute(&cfg);
    assert_eq!(dom.idom[0], 0, "the entry dominates itself");
    assert_eq!(dom.idom[1], 0);
    assert_eq!(dom.idom[2], 0);
    assert_eq!(dom.idom[3], 0, "the join is dominated by the entry");
    assert!(dom.dominates(0, 3));
    assert!(
        !dom.dominates(1, 3),
        "a branch arm does not dominate the join"
    );
    assert_eq!(dom.frontier(&cfg)[1], vec![3], "bb1's frontier is the join");
    assert!(loops(&cfg, &dom).is_empty(), "a diamond has no loop");
}

#[test]
fn dominators_and_loop_on_a_counted_loop() {
    let cfg = count_loop();
    let dom = Dom::compute(&cfg);
    assert_eq!(dom.idom[0], 0);
    assert_eq!(dom.idom[1], 0);
    assert_eq!(dom.idom[2], 1, "the exit is dominated by the header");
    let ls = loops(&cfg, &dom);
    assert_eq!(ls.len(), 1, "one loop");
    assert_eq!(ls[0].header, 1);
    assert_eq!(ls[0].latches, vec![1], "the back edge closes on the header");
    assert_eq!(ls[0].blocks, vec![1], "the body is the header itself");
    assert!(!ls[0].irreducible);
}

#[test]
fn diamond_gets_a_phi_and_verifies() {
    let cfg = diamond();
    let dom = Dom::compute(&cfg);
    let f = ssa::SsaFn::build("diamond", &cfg, &dom);
    let phis: Vec<_> = f.blocks[3].insns.iter().filter(|i| i.is_phi()).collect();
    assert_eq!(phis.len(), 1, "x0 merges at the join: one φ");
    match phis[0] {
        ssa::SsaOp::Phi { args, .. } => assert_eq!(args.len(), 2, "one operand per predecessor"),
        other => panic!("expected a φ, got {other:?}"),
    }
    assert_eq!(ssa::verify(&f), Vec::<String>::new(), "the form is valid");
    // Both arms are constants, so the φ folds to a constant only if they agree;
    // here 2 ≠ 3, so it must stay a φ.
    let mut f = f;
    let folded = drishti_analysis::passes::const_prop(&mut f);
    assert_eq!(folded, 0, "disagreeing arms must not fold");
    assert_eq!(ssa::verify(&f), Vec::<String>::new());
}

#[test]
fn loop_header_gets_a_phi_and_verifies() {
    let cfg = count_loop();
    let dom = Dom::compute(&cfg);
    let f = ssa::SsaFn::build("loop", &cfg, &dom);
    assert!(
        f.blocks[1].insns.iter().any(|i| i.is_phi()),
        "loop header φ"
    );
    assert_eq!(ssa::verify(&f), Vec::<String>::new());
}

#[test]
fn agreeing_arms_fold_and_dead_code_goes() {
    // bb0 → {bb1, bb2} → bb3, both arms define the same constant.
    let mut blocks = vec![
        bb(
            0x3000,
            vec![copy(0x3000, 7), cond_branch(0x3004, 0x3010)],
            vec![1, 2],
        ),
        bb(0x3010, vec![copy(0x3010, 5)], vec![3]),
        bb(0x3020, vec![copy(0x3020, 5)], vec![3]),
        bb(0x3030, vec![copy(0x3030, 0), ret(0x3034)], vec![]),
    ];
    for i in 0..blocks.len() {
        let succs = blocks[i].succs.clone();
        for t in succs {
            blocks[t].preds.push(i);
        }
    }
    let cfg = Cfg { entry: 0, blocks };
    let dom = Dom::compute(&cfg);
    let mut f = ssa::SsaFn::build("fold", &cfg, &dom);
    let folded = drishti_analysis::passes::const_prop(&mut f);
    assert!(folded >= 1, "the φ of two 5s becomes the constant 5");
    let removed = drishti_analysis::passes::dce(&mut f);
    assert!(removed >= 1, "the unused constant in bb3 is dropped");
    assert_eq!(
        ssa::verify(&f),
        Vec::<String>::new(),
        "passes keep it valid"
    );
}

/// A program with the shapes that stress SSA: nested branches, a counted
/// loop, a `while`, a `switch`, and a call.
const SHAPES: &str = r#"
#include <stdlib.h>
#include <string.h>
static int classify(int n) {
    if (n < 0) return -1;
    if (n == 0) return 0;
    return n % 3;
}
int run(int n, const char *s) {
    int acc = 0;
    for (int i = 0; i < n; i++) {
        if (i % 2 == 0) acc += classify(i);
        else acc -= i;
    }
    int k = 0;
    while (k < n) { k += 2; acc ^= k; }
    switch (acc & 3) {
        case 0: acc += (int)strlen(s); break;
        case 1: acc *= 3; break;
        default: acc -= 7; break;
    }
    return acc;
}
int main(int argc, char **argv) {
    (void)argv;
    return run(argc, "hello") & 0x7f;
}
"#;

/// The milestone's acceptance test: the verifier passes on every function of
/// the corpus (prebuilt arm64 binaries when present) and of a purpose-built
/// program with loops and branches, after both passes.
#[test]
fn verifier_passes_on_the_whole_corpus() {
    let mut inputs: Vec<PathBuf> = Vec::new();
    let out = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../corpus/out");
    if let Ok(rd) = std::fs::read_dir(&out) {
        let mut v: Vec<PathBuf> = rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| {
                let n = p
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned();
                p.is_file() && n.contains("arm64") && !n.ends_with(".dSYM")
            })
            .collect();
        v.sort();
        inputs.extend(v);
    }
    let corpus_found = !inputs.is_empty();
    let dir = TempDir::new("shapes");
    if have_clang() {
        let f = dir.0.join("shapes.c");
        std::fs::write(&f, SHAPES).expect("write shapes.c");
        for opt in ["-O0", "-O1", "-O2"] {
            let o = dir.0.join(format!("shapes{opt}"));
            if build(&f, &o, opt, "arm64") {
                inputs.push(o);
            }
        }
    }
    if inputs.is_empty() {
        // Linux without an AArch64 cross toolchain: nothing to check here
        // (the macOS CI job builds the corpus).
        assert!(
            std::env::var_os("DRISHTI_REQUIRE_CORPUS").is_none(),
            "no corpus binaries and no clang"
        );
        eprintln!("skipping: no AArch64 corpus binaries (run `make corpus`)");
        return;
    }

    let mut functions = 0usize;
    let mut phis = 0usize;
    let mut with_loops = 0usize;
    let mut failures: Vec<String> = Vec::new();
    for path in &inputs {
        let img = load(path);
        if img.arch != drishti_model::Arch::Aarch64 {
            continue;
        }
        let analysis = run(&img);
        for func in &analysis.functions {
            if func.is_thunk || func.insns == 0 || func.insns > 6000 {
                continue;
            }
            let Some((_, s)) = analyze_function(&img, &analysis, func.entry) else {
                continue;
            };
            functions += 1;
            phis += s.phis;
            if s.loops > 0 {
                with_loops += 1;
            }
            for e in &s.errors {
                failures.push(format!("{} {}: {e}", path.display(), func.name));
            }
        }
    }
    eprintln!("checked {functions} functions, {phis} φ nodes, {with_loops} with loops");
    // The whole corpus has hundreds of functions; the purpose-built program
    // alone a handful per optimisation level.
    let floor = if corpus_found { 100 } else { 10 };
    assert!(functions > floor, "checked only {functions} functions");
    assert!(
        phis > 0,
        "no φ was ever placed: {functions} functions checked"
    );
    assert!(
        with_loops > 0,
        "no loop was found: {functions} functions checked"
    );
    assert!(
        failures.is_empty(),
        "{} verifier complaint(s), first few:\n{}",
        failures.len(),
        failures
            .iter()
            .take(10)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn entry_block_is_the_dominator_root() {
    let cfg = diamond();
    let dom = Dom::compute(&cfg);
    assert_eq!(dom.idom[cfg.entry], cfg.entry);
    for b in 0..cfg.blocks.len() {
        assert!(
            dom.dominates(cfg.entry, b),
            "the entry dominates everything"
        );
        assert!(dom.num[b] != NONE, "every block is reachable");
    }
}

/// Regression (2026-11-23): leaving a dominator-tree child must pop only the
/// versions *that child* pushed. The renamer used to pop as many entries as
/// the child defined from *every* variable's stack, so a sibling saw an older
/// version — still dominating, so the verifier stayed quiet, but the wrong
/// value. Here bb1 defines x1 only; bb2 must still read bb0's x0.
#[test]
fn rename_pops_only_what_a_block_pushed() {
    let a64 = drishti_ir::Arch::Aarch64;
    let x1 = a64.reg("x1").expect("x1");
    let x2 = a64.reg("x2").expect("x2");
    let mut blocks = vec![
        bb(
            0x3000,
            vec![copy(0x3000, 7), cond_branch(0x3004, 0x3020)],
            vec![1, 2],
        ),
        bb(
            0x3010,
            vec![Insn::new(
                0x3010,
                Op::Copy {
                    dst: Place::reg(x1),
                    a: Var::con(9, 64),
                },
            )],
            vec![3],
        ),
        bb(
            0x3020,
            vec![Insn::new(
                0x3020,
                Op::Copy {
                    dst: Place::reg(x2),
                    a: Var::reg(x0()),
                },
            )],
            vec![3],
        ),
        bb(0x3030, vec![ret(0x3030)], vec![]),
    ];
    for i in 0..blocks.len() {
        let succs = blocks[i].succs.clone();
        for t in succs {
            blocks[t].preds.push(i);
        }
    }
    let cfg = Cfg { entry: 0, blocks };
    let dom = Dom::compute(&cfg);
    let f = ssa::SsaFn::build("t", &cfg, &dom);
    assert!(ssa::verify(&f).is_empty());
    // The value bb0 gave x0.
    let x0_def = f.blocks[0]
        .insns
        .iter()
        .find_map(|op| match op {
            ssa::SsaOp::Copy {
                dst,
                a: ssa::Operand::C(7),
            } => Some(dst.v),
            _ => None,
        })
        .expect("x0 = 7 in bb0");
    let read = f.blocks[2]
        .insns
        .iter()
        .find_map(|op| match op {
            ssa::SsaOp::Copy { a, .. } => Some(*a),
            _ => None,
        })
        .expect("x2 = x0 in bb2");
    assert_eq!(
        read,
        ssa::Operand::V(x0_def),
        "bb2 must read bb0's x0\n{}",
        f.text()
    );
    // Every op keeps its machine address.
    for b in &f.blocks {
        assert_eq!(b.insns.len(), b.addrs.len());
    }
}
