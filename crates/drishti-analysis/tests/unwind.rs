//! B5: the IR prologue walk and the compiler's unwind tables describe the same
//! frame, for every unwind format: `.eh_frame` CFI (ELF x86-64 and AArch64)
//! and `.pdata` (PE x64). Mach-O compact unwind is covered by `tests/dwarf.rs`.
//!
//! The samples are freestanding C (no libc headers needed), cross-built with
//! clang and the Rust toolchain's `rust-lld` (or a system lld). Skips when
//! either is missing.

mod common;

use common::{TempDir, have_clang, load, run};
use drishti_analysis::abi::AbiCtx;
use drishti_loader::unwind::UnwindSource;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Leaf functions, a function that keeps five values across calls (all
/// callee-saved registers in use), and one with a 512-byte stack buffer.
const SRC: &str = r#"
__attribute__((noinline)) long leaf(long a, long b) { return a * 3 + b; }
__attribute__((noinline)) long sink(volatile char *p, long n) {
    long s = 0; for (long i = 0; i < n; i++) s += p[i]; return s; }
__attribute__((noinline)) long many(long a, long b, long c, long d, long e) {
    long x = leaf(a, b); long y = leaf(c, d); long z = leaf(e, x); long w = leaf(y, z);
    return x + y + z + w + a + b + c + d + e; }
__attribute__((noinline)) long buf(long n) {
    volatile char b[512];
    for (long i = 0; i < 512; i++) b[i] = (char)(i ^ n);
    return sink(b, 512) + many(n, n + 1, n + 2, n + 3, n + 4); }
void ENTRY(void) { buf(7); for (;;) {} }
"#;

fn lld() -> Option<PathBuf> {
    let sysroot = Command::new("rustc")
        .args(["--print", "sysroot"])
        .output()
        .ok()?;
    let vv = Command::new("rustc").arg("-vV").output().ok()?;
    let host = String::from_utf8_lossy(&vv.stdout)
        .lines()
        .find_map(|l| l.strip_prefix("host: ").map(str::to_string))?;
    let p = PathBuf::from(String::from_utf8_lossy(&sysroot.stdout).trim())
        .join("lib/rustlib")
        .join(host)
        .join("bin/rust-lld");
    p.exists().then_some(p)
}

fn ok(c: &mut Command) -> bool {
    c.status().map(|s| s.success()).unwrap_or(false)
}

/// Build one sample: `elf` = (clang triple, entry) linked with `-flavor gnu`,
/// otherwise a PE linked with `-flavor link`.
fn build(dir: &Path, lld: &Path, triple: &str, opt: &str) -> Option<PathBuf> {
    let src = dir.join("f.c");
    std::fs::write(&src, SRC).ok()?;
    let pe = triple.contains("windows");
    let obj = dir.join(format!("{triple}{opt}.o"));
    let entry = if pe { "mainCRTStartup" } else { "_start" };
    if !ok(Command::new("clang")
        .args([
            "-target",
            triple,
            opt,
            "-ffreestanding",
            "-fno-stack-protector",
        ])
        .args(["-funwind-tables", "-fasynchronous-unwind-tables"])
        .arg(format!("-DENTRY={entry}"))
        .arg("-c")
        .arg(&src)
        .arg("-o")
        .arg(&obj))
    {
        return None;
    }
    let out = dir.join(format!("{triple}{opt}.bin"));
    let linked = if pe {
        ok(Command::new(lld)
            .args(["-flavor", "link", "/nologo", "/nodefaultlib"])
            .args(["/entry:mainCRTStartup", "/subsystem:console"])
            .arg(format!("/out:{}", out.display()))
            .arg(&obj))
    } else {
        ok(Command::new(lld)
            .args(["-flavor", "gnu", "--eh-frame-hdr", "-e", "_start", "-o"])
            .arg(&out)
            .arg(&obj))
    };
    linked.then_some(out)
}

#[test]
fn ir_frames_match_eh_frame_and_pdata() {
    if !have_clang() {
        eprintln!("skip: no clang");
        return;
    }
    let Some(lld) = lld() else {
        eprintln!("skip: no rust-lld");
        return;
    };
    let dir = TempDir::new("unwind");
    let cases = [
        ("x86_64-linux-gnu", UnwindSource::EhFrame),
        ("aarch64-linux-gnu", UnwindSource::EhFrame),
        ("x86_64-pc-windows-msvc", UnwindSource::Pdata),
    ];
    let mut built = 0;
    for (triple, want) in cases {
        for opt in ["-O0", "-O1", "-O2"] {
            let Some(path) = build(&dir.0, &lld, triple, opt) else {
                eprintln!("skip: cannot build {triple}");
                continue;
            };
            built += 1;
            let img = load(&path);
            let a = run(&img);
            let mut ctx = AbiCtx::new(&img, &a).expect("lifted arch");
            let (mut checked, mut bad) = (0, Vec::new());
            for f in &a.functions {
                let Some((_, frame, _)) = ctx.analyze(f.entry) else {
                    continue;
                };
                let Some(u) = &frame.unwind else { continue };
                assert_eq!(
                    u.source, want,
                    "{triple}: {} read from {:?}",
                    f.name, u.source
                );
                checked += 1;
                if frame.agrees != Some(true) {
                    bad.push(format!(
                        "{} IR size {:#x} {:?} vs {:?}",
                        f.name, frame.size, frame.slots, u
                    ));
                }
            }
            eprintln!(
                "{triple}{opt}: {}/{checked} frames agree",
                checked - bad.len()
            );
            assert!(checked >= 3, "{triple}{opt}: only {checked} unwind entries");
            assert!(bad.is_empty(), "{triple}{opt}: {bad:#?}");
        }
    }
    if built == 0 {
        eprintln!("skip: no target could be built");
    }
}
