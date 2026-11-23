//! B5: stack-frame and integer-signature recovery, checked against the
//! ground truth in `corpus/src/netclient.c` (the corpus binary's own source).
//!
//! Skips when clang is missing or cannot target the architecture.

mod common;

use common::{TempDir, build, corpus_dir, have_clang, load, run};
use drishti_analysis::abi::{Abi, analyze_abi};

/// `(symbol, argument count)` straight from `corpus/src/netclient.c`.
const EXPECT: &[(&str, usize)] = &[
    ("_main", 2),       // main(int argc, char **argv)
    ("_parse_port", 1), // parse_port(const char *s)
    ("_open_conn", 2),  // open_conn(const char *host, const char *port)
    ("_must", 2),       // must(int v, const char *what)
    ("_send_all", 3),   // send_all(int fd, const char *buf, size_t n)
    ("_mix", 2),        // mix(const char *s, size_t n)
    ("_run_helper", 1), // run_helper(const char *path)
    ("_usage", 1),      // usage(const char *argv0)
    ("_fatal", 1),      // fatal(const char *m)
];

/// Recover every known function's signature and report the match rate.
fn recovered(arch: &str, want_abi: Abi) -> (usize, usize) {
    if !have_clang() {
        eprintln!("skip: no clang");
        return (0, 0);
    }
    let dir = TempDir::new(&format!("frames-{arch}"));
    let out = dir.0.join("netclient");
    if !build(&corpus_dir().join("netclient.c"), &out, "-O2", arch) {
        eprintln!("skip: clang cannot target {arch}");
        return (0, 0);
    }
    let img = load(&out);
    assert_eq!(Abi::of(&img), Some(want_abi), "ABI for {arch}");
    let a = run(&img);

    let (mut ok, mut total) = (0usize, 0usize);
    for f in &a.functions {
        let Some((_, _, sig)) = analyze_abi(&img, &a, f.entry) else {
            continue;
        };
        let Some((_, want)) = EXPECT.iter().find(|(n, _)| **n == *f.name) else {
            continue;
        };
        total += 1;
        if sig.params == *want {
            ok += 1;
        } else {
            eprintln!(
                "{arch}: {} recovered {} params, source has {want}",
                f.name, sig.params
            );
        }
    }
    (ok, total)
}

#[test]
fn aarch64_signatures_match_the_source() {
    let (ok, total) = recovered("arm64", Abi::Aapcs64);
    if total == 0 {
        return;
    }
    assert!(
        total >= EXPECT.len(),
        "found {total} of {} known functions",
        EXPECT.len()
    );
    // Against the *declared* source counts this stays below 100%: at -O2 clang
    // specialises `static` functions (`open_conn(host, "443")` loses `port`).
    // The B5 acceptance measurement is against DWARF entry locations, in
    // `tests/dwarf.rs` (100% arm64 / 98% x86-64). Guard this level too.
    assert!(
        ok * 100 / total >= 75,
        "AAPCS64: only {ok}/{total} signatures recovered"
    );
}

#[test]
fn x86_64_signatures_match_the_source() {
    let (ok, total) = recovered("x86_64", Abi::SysVAmd64);
    if total == 0 {
        return;
    }
    assert!(
        total >= EXPECT.len(),
        "found {total} of {} known functions",
        EXPECT.len()
    );
    assert!(
        ok * 100 / total >= 75,
        "SysV AMD64: only {ok}/{total} signatures recovered"
    );
}
