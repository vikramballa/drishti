//! Milestone B10 regression: every function the core decompiler prints for
//! the corpus is C a compiler accepts (`cc -fsyntax-only`), with only the
//! short type names (`uint`, `ulong`, …) predeclared. Globals come with their
//! own `extern` declarations, intrinsics are valid identifiers, flag helpers
//! are folded away.
//!
//! The full recompile-and-run comparison against Ghidra and angr is
//! `bench/decompilers.py` (it runs the result; this test only compiles).
//! Skips when the corpus (`make corpus`) or a C compiler is missing.

use drishti_disasm::{Options, analyze};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::AtomicBool;

const PRELUDE: &str = r#"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>
typedef unsigned char uchar;
typedef unsigned short ushort;
typedef unsigned int uint;
typedef unsigned long ulong;
extern unsigned long __stack_chk_guard;
void __stack_chk_fail(void);
extern char **environ;
"#;

const FLAGS: &[&str] = &[
    "-fsyntax-only",
    "-std=gnu11",
    "-w",
    "-Wno-error=implicit-function-declaration",
    "-Wno-error=int-conversion",
    "-Wno-error=incompatible-pointer-types",
    "-Wno-error=implicit-int",
    "-Wno-error=return-type",
    "-x",
    "c",
];

fn have_cc() -> bool {
    Command::new("cc").arg("--version").output().is_ok()
}

#[test]
fn corpus_output_compiles() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/out");
    if !dir.join("switches-arm64-O0").exists() || !have_cc() {
        eprintln!("skipping: corpus or cc missing");
        return;
    }
    let tmp = std::env::temp_dir().join(format!("drishti-recompile-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).expect("temp dir");
    let mut checked = 0usize;
    let mut failures = Vec::new();
    for prog in ["switches", "netclient"] {
        for arch in ["arm64", "x86_64"] {
            for opt in ["O0", "O1", "O2", "O3", "Os"] {
                let name = format!("{prog}-{arch}-{opt}");
                let p = dir.join(&name);
                if !p.exists() {
                    continue;
                }
                let img = drishti_loader::load_image(drishti_loader::open(&p).expect("open"), None)
                    .expect("load");
                let a = analyze(&img, &Options::default(), &|_| {}, &AtomicBool::new(false))
                    .expect("analyze");
                let mut d = drishti_decompile::Decompiler::new(&img, &a).expect("arch");
                // One translation unit per function (as a decompiler user
                // would paste it), all checked by one compiler run. `main`
                // is renamed: C has rules for its parameter types.
                let mut files = Vec::new();
                for f in &a.functions {
                    if f.is_thunk || f.insns == 0 || img.import_at(f.entry).is_some() {
                        continue;
                    }
                    let Ok(o) = d.function(f.entry) else { continue };
                    let code = o.code.replace(" main(", " main_(");
                    let c = tmp.join(format!("{name}-{:x}.c", f.entry));
                    std::fs::write(&c, format!("{PRELUDE}\n{code}")).expect("write");
                    files.push(c);
                    checked += 1;
                }
                let out = Command::new("cc")
                    .args(FLAGS)
                    .args(&files)
                    .output()
                    .expect("run cc");
                if !out.status.success() {
                    let err = String::from_utf8_lossy(&out.stderr);
                    let first: Vec<&str> = err
                        .lines()
                        .filter(|l| l.contains("error"))
                        .take(3)
                        .collect();
                    failures.push(format!("{name}: {}", first.join(" | ")));
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
    eprintln!("{checked} functions compiled");
    assert!(checked > 100, "too few functions checked: {checked}");
    assert!(
        failures.is_empty(),
        "output that does not compile:\n{}",
        failures.join("\n")
    );
}
