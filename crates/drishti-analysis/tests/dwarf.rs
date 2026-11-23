//! B5 acceptance: recovered signatures and stack frames, measured against
//! ground truth the compiler wrote — DWARF debug info for parameters, and the
//! unwind tables (compact unwind / `.eh_frame` / `.pdata`) for frames.
//!
//! Every corpus program (`corpus/src/*.c`) is built at -O0/-O1/-O2/-O3/-Os for
//! each architecture the host can target, with `-g`. A `dwarfdump` /
//! `llvm-dwarfdump` reads the parameters of every concrete function.
//!
//! **What "match" means.** A parameter is an *incoming argument* when DWARF
//! says where it lives **at the function's entry address**: a single
//! location expression (e.g. `DW_OP_fbreg -20` at -O0), a location list
//! with a range that starts at `DW_AT_low_pc`, or an `DW_OP_entry_value`
//! (the value it had on entry). A parameter with `DW_AT_const_value`, no
//! location, or a location list that only begins later in the body was
//! specialised away by the optimiser — clang constant-propagates into
//! `static` functions, so `open_conn(host, "443")` writes `"443"` into
//! `rsi` *inside* `open_conn` and `port` is never passed. No binary-level
//! tool can see such a parameter, so the expected count is the leading
//! parameters up to the last incoming one. The raw declared count is
//! reported next to it.
//!
//! Skips when clang or a DWARF dumper is missing.

mod common;

use common::{TempDir, build, corpus_dir, have_clang, load, run};
use drishti_analysis::abi::AbiCtx;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

fn archs() -> &'static [&'static str] {
    if cfg!(target_os = "macos") {
        &["arm64", "x86_64"]
    } else {
        &["native"]
    }
}

fn dwarfdump() -> Option<String> {
    let mut cands = vec!["dwarfdump".to_string(), "llvm-dwarfdump".to_string()];
    for v in (14..=22).rev() {
        cands.push(format!("llvm-dwarfdump-{v}"));
    }
    cands.into_iter().find(|c| {
        Command::new(c)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    })
}

/// One concrete function from DWARF.
#[derive(Debug)]
struct Truth {
    name: String,
    /// All formal parameters.
    declared: usize,
    /// Leading parameters up to the last one that has a location.
    live: usize,
}

/// Parse `dwarfdump --debug-info` text: subprograms with a `DW_AT_low_pc`,
/// and their direct `DW_TAG_formal_parameter` children.
fn parse_dwarf(text: &str) -> HashMap<u64, Truth> {
    // (depth, tag, attribute text) per DIE.
    let mut dies: Vec<(usize, String, String)> = Vec::new();
    for line in text.lines() {
        let t = line.trim_start();
        if t.starts_with("0x")
            && let Some((_, rest)) = line.split_once(": ")
        {
            let depth = rest.len() - rest.trim_start().len();
            let tag = rest.trim().to_string();
            dies.push((depth, tag, String::new()));
        } else if let Some(d) = dies.last_mut() {
            d.2.push_str(t);
            d.2.push('\n');
        }
    }
    let mut out = HashMap::new();
    for (i, (depth, tag, attrs)) in dies.iter().enumerate() {
        if !tag.starts_with("DW_TAG_subprogram") {
            continue;
        }
        let Some(lo) = attr(attrs, "DW_AT_low_pc").and_then(|v| {
            let v = v.trim_start_matches('(').trim_end_matches(')');
            u64::from_str_radix(v.trim_start_matches("0x"), 16).ok()
        }) else {
            continue;
        };
        let name = attr(attrs, "DW_AT_name")
            .or_else(|| attr(attrs, "DW_AT_abstract_origin"))
            .unwrap_or_default()
            .to_string();
        let entry = format!("[0x{lo:016x},");
        let (mut declared, mut live) = (0usize, 0usize);
        for (d2, t2, a2) in dies.iter().skip(i + 1) {
            if *d2 <= *depth {
                break;
            }
            if *d2 == depth + 2 && t2.starts_with("DW_TAG_formal_parameter") {
                declared += 1;
                if incoming(a2, &entry) {
                    live = declared;
                }
            }
        }
        out.insert(
            lo,
            Truth {
                name,
                declared,
                live,
            },
        );
    }
    out
}

/// The parameter has a location at the function's entry (see module docs).
fn incoming(attrs: &str, entry: &str) -> bool {
    let Some(loc) = attr(attrs, "DW_AT_location") else {
        return false;
    };
    // `(0x000000bc: ` opens a location list; anything else is one expression.
    let is_list = loc.starts_with("(0x") && loc.trim_end().ends_with(':');
    if !is_list {
        return true;
    }
    attrs
        .lines()
        .skip_while(|l| !l.starts_with("DW_AT_location"))
        .skip(1)
        .take_while(|l| l.starts_with('['))
        .any(|l| l.starts_with(entry) || l.contains("DW_OP_entry_value"))
}

fn attr<'a>(attrs: &'a str, key: &str) -> Option<&'a str> {
    attrs
        .lines()
        .find_map(|l| l.strip_prefix(key))
        .map(str::trim)
}

#[derive(Default, Debug)]
struct Tally {
    total: usize,
    live_ok: usize,
    raw_ok: usize,
    misses: Vec<String>,
    unwind_checked: usize,
    unwind_agree: usize,
    unwind_misses: Vec<String>,
}

fn measure(dd: &str, src: &Path, arch: &str, opt: &str, dir: &TempDir, t: &mut Tally) {
    let stem = src.file_stem().map(|s| s.to_string_lossy().into_owned());
    let out = dir
        .0
        .join(format!("{}-{arch}{opt}", stem.unwrap_or_default()));
    if !build(src, &out, opt, arch) {
        eprintln!("skip: clang cannot build {} for {arch}", src.display());
        return;
    }
    let dsym = PathBuf::from(format!("{}.dSYM", out.display()));
    let dbg = if dsym.exists() { dsym } else { out.clone() };
    let Ok(o) = Command::new(dd).arg("--debug-info").arg(&dbg).output() else {
        return;
    };
    let truth = parse_dwarf(&String::from_utf8_lossy(&o.stdout));
    let img = load(&out);
    let a = run(&img);
    let Some(mut ctx) = AbiCtx::new(&img, &a) else {
        return;
    };
    for f in &a.functions {
        let Some(tr) = truth.get(&f.entry) else {
            continue;
        };
        let Some((_, frame, sig)) = ctx.analyze(f.entry) else {
            continue;
        };
        t.total += 1;
        if sig.params == tr.live {
            t.live_ok += 1;
        } else {
            t.misses.push(format!(
                "{arch}{opt} {}: recovered {}, DWARF live {} (declared {})",
                tr.name, sig.params, tr.live, tr.declared
            ));
        }
        if sig.params == tr.declared {
            t.raw_ok += 1;
        }
        if let Some(ok) = frame.agrees {
            t.unwind_checked += 1;
            if ok {
                t.unwind_agree += 1;
            } else {
                t.unwind_misses.push(format!(
                    "{arch}{opt} {}: IR size {:#x} slots {:?} vs {:?}",
                    tr.name, frame.size, frame.slots, frame.unwind
                ));
            }
        }
    }
}

#[test]
fn signatures_and_frames_match_the_compilers_ground_truth() {
    if !have_clang() {
        eprintln!("skip: no clang");
        return;
    }
    let Some(dd) = dwarfdump() else {
        eprintln!("skip: no dwarfdump / llvm-dwarfdump");
        return;
    };
    let dir = TempDir::new("dwarf");
    let mut srcs: Vec<PathBuf> = std::fs::read_dir(corpus_dir())
        .map(|r| {
            r.filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.extension().is_some_and(|x| x == "c"))
                .collect()
        })
        .unwrap_or_default();
    srcs.sort();
    for &arch in archs() {
        let mut t = Tally::default();
        for src in &srcs {
            for opt in ["-O0", "-O1", "-O2", "-O3", "-Os"] {
                measure(&dd, src, arch, opt, &dir, &mut t);
            }
        }
        if t.total == 0 {
            continue;
        }
        for m in &t.misses {
            eprintln!("  sig miss  {m}");
        }
        for m in &t.unwind_misses {
            eprintln!("  frame miss {m}");
        }
        eprintln!(
            "{arch}: signatures {}/{} = {}% vs DWARF live params ({}% vs declared); \
             frames {}/{} agree with the unwind table",
            t.live_ok,
            t.total,
            t.live_ok * 100 / t.total,
            t.raw_ok * 100 / t.total,
            t.unwind_agree,
            t.unwind_checked
        );
        // B5 acceptance: ≥ 80% of corpus signatures match DWARF.
        assert!(
            t.live_ok * 100 >= t.total * 80,
            "{arch}: only {}/{} signatures match DWARF",
            t.live_ok,
            t.total
        );
        // The unwind table and the IR prologue walk describe the same frame.
        assert!(t.unwind_checked > 0, "{arch}: no unwind entries checked");
        assert!(
            t.unwind_agree * 100 >= t.unwind_checked * 90,
            "{arch}: frames agree with unwind for only {}/{}",
            t.unwind_agree,
            t.unwind_checked
        );
    }
}
