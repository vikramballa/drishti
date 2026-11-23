//! Value-level taint tests: the same bytes, from a source call into a
//! dangerous call, inside one function.
mod common;

use common::{TempDir, archs, build, have_clang, load, run};
use std::path::PathBuf;

/// Same flow at every optimisation level, on every architecture the host can
/// build (arm64 + x86_64 on macOS; the native one elsewhere): the taint
/// interpreter runs on both lifters' IR through the image's calling convention.
#[test]
fn proves_read_into_system_at_every_opt_level() {
    if !have_clang() {
        eprintln!("skip: clang not available");
        return;
    }
    let dir = TempDir::new("taint-opt");
    let mut checked = Vec::new();
    for &arch in archs() {
        for opt in ["-O0", "-O1", "-O2", "-Os"] {
            let Some(path) = build_opt(&dir, "taintopt", SAME_FN, arch, opt) else {
                continue;
            };
            let img = load(&path);
            let analysis = run(&img);
            let Some(entry) = analysis
                .functions
                .iter()
                .find(|f| f.name.contains("main"))
                .map(|f| f.entry)
            else {
                continue;
            };
            let flows = drishti_disasm::taint::function_flows(&img, &analysis, entry);
            assert!(
                flows
                    .iter()
                    .any(|f| f.source_api == "read" && f.sink_api == "system" && f.arg == 0),
                "expected read → system on {arch} {opt}; got {flows:?}"
            );
            checked.push(format!("{arch}{opt}"));
        }
    }
    assert!(!checked.is_empty(), "no architecture was built");
}

/// Reads untrusted input into a stack buffer and runs that exact buffer with
/// `system`, all in `main`: the value really flows from `read` to `system`.
const SAME_FN: &str = r#"
#include <stdlib.h>
#include <unistd.h>
int main(void) {
    char buf[256];
    long n = read(0, buf, sizeof buf - 1);
    if (n <= 0) return 1;
    buf[n] = 0;
    system(buf);
    return 0;
}
"#;

fn build_src(dir: &TempDir, name: &str, src: &str, arch: &str) -> Option<PathBuf> {
    build_opt(dir, name, src, arch, "-O0")
}

fn build_opt(dir: &TempDir, name: &str, src: &str, arch: &str, opt: &str) -> Option<PathBuf> {
    let f = dir.0.join(format!("{name}.c"));
    std::fs::write(&f, src).ok()?;
    let out = dir.0.join(format!("{name}-{arch}{opt}"));
    build(&f, &out, opt, arch).then_some(out)
}

#[test]
fn proves_read_into_system_in_one_function() {
    if !have_clang() {
        eprintln!("skip: clang not available");
        return;
    }
    let dir = TempDir::new("taint");
    let mut checked = 0;
    for &arch in archs() {
        let Some(path) = build_src(&dir, "taintfix", SAME_FN, arch) else {
            continue;
        };
        let img = load(&path);
        let analysis = run(&img);
        let entry = analysis
            .functions
            .iter()
            .find(|f| f.name.contains("main"))
            .map(|f| f.entry);
        let Some(entry) = entry else {
            continue; // symbols stripped: nothing to pin the test to
        };
        let flows = drishti_disasm::taint::function_flows(&img, &analysis, entry);
        checked += 1;
        assert!(
            flows
                .iter()
                .any(|f| f.source_api == "read" && f.sink_api == "system" && f.arg == 0),
            "expected read → system on {arch}; got {flows:?}"
        );
    }
    assert!(checked > 0, "no architecture was built");
}

#[test]
fn scan_reports_the_flow_and_says_what_it_does_not_prove() {
    if !have_clang() {
        eprintln!("skip: clang not available");
        return;
    }
    let dir = TempDir::new("taint-scan");
    let mut checked = 0;
    for &arch in archs() {
        let Some(path) = build_src(&dir, "taintscan", SAME_FN, arch) else {
            continue;
        };
        let img = load(&path);
        let analysis = run(&img);
        let report =
            drishti_disasm::taint::scan(&img, &analysis, 500, std::time::Duration::from_secs(10));
        checked += 1;
        assert!(
            report.flows.iter().any(|f| f.sink_api == "system"),
            "scan found no system flow on {arch}: {:?}",
            report.flows
        );
        assert!(report.note.contains("single function"), "honest scope note");
    }
    assert!(checked > 0, "no architecture was built");
}

/// Reads untrusted input in `main` and runs it with `system` in a separate,
/// non-inlined function: the value crosses a call boundary.
const CROSS_FN: &str = r#"
#include <stdlib.h>
#include <unistd.h>
__attribute__((noinline)) void run_it(const char *cmd) { system(cmd); }
int main(void) {
    char buf[256];
    long n = read(0, buf, sizeof buf - 1);
    if (n <= 0) return 1;
    buf[n] = 0;
    run_it(buf);
    return 0;
}
"#;

#[test]
fn follows_input_across_a_call_boundary() {
    if !have_clang() {
        eprintln!("skip: clang not available");
        return;
    }
    let dir = TempDir::new("taint-inter");
    let mut checked = 0;
    for &arch in archs() {
        // -O0 calls `run_it`; -O2 turns `system(cmd)` into a tail jump.
        for opt in ["-O0", "-O2"] {
            let Some(path) = build_opt(&dir, "taintinter", CROSS_FN, arch, opt) else {
                continue;
            };
            let img = load(&path);
            let analysis = run(&img);
            let report = drishti_disasm::taint::interprocedural(
                &img,
                &analysis,
                500,
                std::time::Duration::from_secs(15),
            );
            checked += 1;
            let flow = report
                .flows
                .iter()
                .find(|f| f.source_api == "read" && f.sink_api == "system");
            let flow = flow.unwrap_or_else(|| {
                panic!(
                    "no read → system across a call on {arch} {opt}: {:?}",
                    report.flows
                )
            });
            assert_eq!(flow.arg, 0, "system's command is argument 1");
            assert!(
                flow.func.contains("run_it"),
                "the sink is in run_it on {arch} {opt}, got {}",
                flow.func
            );
            assert!(
                flow.source_func.contains("main"),
                "the source is in main on {arch} {opt}, got {}",
                flow.source_func
            );
        }
    }
    assert!(checked > 0, "no architecture was built");
}

/// A Windows x64 program: `ReadFile` fills a stack buffer through `rdx`
/// (Win64 argument 2), and the buffer reaches `system` through a one-jump
/// import thunk (`jmp [IAT]`). Proves the Win64 convention, `call [rip+slot]`
/// import calls and thunk resolution. Cross-built with clang + lld-link (the
/// Rust toolchain's `rust-lld`); skipped when either is missing.
const PE_SRC: &str = r#"
typedef void *HANDLE; typedef unsigned long DWORD; typedef int BOOL;
__declspec(dllimport) HANDLE __stdcall GetStdHandle(DWORD);
__declspec(dllimport) BOOL __stdcall ReadFile(HANDLE, void *, DWORD, DWORD *, void *);
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) int system(const char *);
__declspec(noinline) static void run_it(const char *c) { system(c); }
void mainCRTStartup(void) {
    char buf[256]; DWORD n = 0;
    ReadFile(GetStdHandle((DWORD)-10), buf, 255, &n, 0);
    buf[n < 256 ? n : 255] = 0;
    run_it(buf);
    ExitProcess(0);
}
"#;

fn lld_link() -> Option<(String, Vec<String>)> {
    use std::process::Command;
    if Command::new("lld-link").arg("--version").output().is_ok() {
        return Some(("lld-link".into(), vec![]));
    }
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
    p.exists().then(|| {
        (
            p.display().to_string(),
            vec!["-flavor".into(), "link".into()],
        )
    })
}

fn build_pe(dir: &TempDir, opt: &str) -> Option<PathBuf> {
    use std::process::Command;
    let (lld, pre) = lld_link()?;
    let d = &dir.0;
    std::fs::write(d.join("p.c"), PE_SRC).ok()?;
    std::fs::write(
        d.join("k.def"),
        "LIBRARY KERNEL32.dll\nEXPORTS\n  GetStdHandle\n  ReadFile\n  ExitProcess\n",
    )
    .ok()?;
    std::fs::write(d.join("m.def"), "LIBRARY MSVCRT.dll\nEXPORTS\n  system\n").ok()?;
    let ok = |c: &mut Command| c.status().map(|s| s.success()).unwrap_or(false);
    for (def, lib) in [("k.def", "k.lib"), ("m.def", "m.lib")] {
        if !ok(Command::new(&lld).args(&pre).current_dir(d).args([
            "/lib",
            "/nologo",
            &format!("/def:{def}"),
            "/machine:x64",
            &format!("/out:{lib}"),
        ])) {
            return None;
        }
    }
    if !ok(Command::new("clang").current_dir(d).args([
        "-target",
        "x86_64-pc-windows-msvc",
        opt,
        "-fno-stack-protector",
        "-c",
        "p.c",
        "-o",
        "p.obj",
    ])) {
        return None;
    }
    let out = format!("p{opt}.exe");
    ok(Command::new(&lld).args(&pre).current_dir(d).args([
        "/nologo",
        "/nodefaultlib",
        "/entry:mainCRTStartup",
        "/subsystem:console",
        &format!("/out:{out}"),
        "p.obj",
        "k.lib",
        "m.lib",
    ]))
    .then(|| d.join(out))
}

#[test]
fn proves_readfile_into_system_on_windows_x64() {
    if !have_clang() {
        eprintln!("skip: clang not available");
        return;
    }
    let dir = TempDir::new("taint-pe");
    let mut checked = 0;
    for opt in ["-O0", "-O2"] {
        let Some(path) = build_pe(&dir, opt) else {
            eprintln!("skip: no lld-link / rust-lld or Windows target");
            return;
        };
        let img = load(&path);
        assert_eq!(img.format, drishti_model::Format::Pe);
        let analysis = run(&img);
        let report = drishti_disasm::taint::interprocedural(
            &img,
            &analysis,
            500,
            std::time::Duration::from_secs(15),
        );
        assert!(
            report
                .flows
                .iter()
                .any(|f| f.source_api == "ReadFile" && f.sink_api == "system" && f.arg == 0),
            "expected ReadFile → system on PE x64 {opt}; got {:?}",
            report.flows
        );
        checked += 1;
    }
    assert!(checked > 0);
}
