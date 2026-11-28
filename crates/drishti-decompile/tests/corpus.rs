//! Milestone B7 acceptance: the core decompiler produces output for ≥ 95% of
//! corpus functions at -O0 without crashing — and, measured the same way,
//! at every other optimisation level and on both architectures (stripped
//! copies included). Also pins a few outputs that must read like the source.
//!
//! The corpus is built by `make corpus` (`corpus/build.sh`); the tests skip
//! when it is missing, unless `DRISHTI_REQUIRE_CORPUS=1`.

use drishti_disasm::{Options, analyze};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/out")
}

fn have(p: &Path) -> bool {
    if p.exists() {
        return true;
    }
    assert!(
        std::env::var_os("DRISHTI_REQUIRE_CORPUS").is_none(),
        "corpus binary {} missing (run `make corpus`)",
        p.display()
    );
    eprintln!("skipping: {} missing (run `make corpus`)", p.display());
    false
}

struct Tally {
    total: usize,
    ok: usize,
    gotos: usize,
    lines: usize,
    failures: Vec<String>,
}

fn run_file(p: &Path) -> Tally {
    let img =
        drishti_loader::load_image(drishti_loader::open(p).expect("open"), None).expect("load");
    let a = analyze(&img, &Options::default(), &|_| {}, &AtomicBool::new(false)).expect("analyze");
    let mut d = drishti_decompile::Decompiler::new(&img, &a).expect("supported arch");
    let mut t = Tally {
        total: 0,
        ok: 0,
        gotos: 0,
        lines: 0,
        failures: Vec::new(),
    };
    for f in &a.functions {
        if f.is_thunk || f.insns == 0 || img.import_at(f.entry).is_some() {
            continue;
        }
        t.total += 1;
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| d.function(f.entry)));
        match r {
            Ok(Ok(o)) => {
                assert!(o.code.contains('{') && o.code.trim_end().ends_with('}'));
                t.ok += 1;
                t.gotos += o.metrics.gotos;
                t.lines += o.metrics.lines;
            }
            Ok(Err(e)) => t.failures.push(format!("{} {:#x}: {e}", f.name, f.entry)),
            Err(_) => t.failures.push(format!("{} {:#x}: PANIC", f.name, f.entry)),
        }
    }
    t
}

#[test]
fn whole_corpus_decompiles() {
    let dir = corpus();
    if !have(&dir.join("switches-arm64-O0")) {
        return;
    }
    let mut o0 = (0usize, 0usize);
    let mut all = (0usize, 0usize);
    let mut panics = Vec::new();
    for prog in ["netclient", "switches"] {
        for arch in ["arm64", "x86_64"] {
            for opt in ["O0", "O1", "O2", "O3", "Os"] {
                for suffix in ["", ".stripped"] {
                    let p = dir.join(format!("{prog}-{arch}-{opt}{suffix}"));
                    if !p.exists() {
                        continue;
                    }
                    let t = run_file(&p);
                    eprintln!(
                        "{:<34} {:>3}/{:<3} ok   {:>3} gotos  {:>5} lines",
                        p.file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default(),
                        t.ok,
                        t.total,
                        t.gotos,
                        t.lines
                    );
                    for f in &t.failures {
                        eprintln!("    {f}");
                        if f.ends_with("PANIC") {
                            panics.push(f.clone());
                        }
                    }
                    // Structuring v2 (SAILR-style de-optimisations, switch
                    // recovery): at most two gotos per corpus binary.
                    assert!(t.gotos <= 2, "{}: {} gotos (bound 2)", p.display(), t.gotos);
                    if opt == "O0" {
                        o0.0 += t.ok;
                        o0.1 += t.total;
                    }
                    all.0 += t.ok;
                    all.1 += t.total;
                }
            }
        }
    }
    eprintln!("-O0: {}/{}   all: {}/{}", o0.0, o0.1, all.0, all.1);
    assert!(panics.is_empty(), "panics: {panics:?}");
    assert!(o0.1 > 0);
    assert!(
        o0.0 * 100 >= o0.1 * 95,
        "-O0 success {}/{} below 95%",
        o0.0,
        o0.1
    );
    assert!(
        all.0 * 100 >= all.1 * 95,
        "overall success {}/{} below 95%",
        all.0,
        all.1
    );
}

fn decompile(file: &str, name: &str) -> Option<String> {
    let p = corpus().join(file);
    if !have(&p) {
        return None;
    }
    let img =
        drishti_loader::load_image(drishti_loader::open(&p).expect("open"), None).expect("load");
    let a = analyze(&img, &Options::default(), &|_| {}, &AtomicBool::new(false)).expect("analyze");
    let f = a
        .functions
        .iter()
        .find(|f| f.name.trim_start_matches('_') == name)
        .unwrap_or_else(|| panic!("{name} not found in {file}"));
    let o = drishti_decompile::decompile(&img, &a, f.entry).expect("decompiles");
    eprintln!("{}", o.code);
    Some(o.code)
}

/// `decrypt(char *s, size_t n, char k) { for (i = 0; i < n; i++) s[i] ^= k; }`
#[test]
fn decrypt_reads_like_the_source() {
    for file in ["switches-arm64-O0", "switches-x86_64-O0"] {
        let Some(c) = decompile(file, "decrypt") else {
            return;
        };
        assert!(
            c.contains("void decrypt(char *a1"),
            "{file}: signature\n{c}"
        );
        assert!(c.contains("while ("), "{file}: loop\n{c}");
        assert!(c.contains("] ^= "), "{file}: xor-assign\n{c}");
        assert!(c.contains("++;"), "{file}: increment\n{c}");
        assert!(!c.contains("goto"), "{file}: no goto\n{c}");
    }
}

/// Flags fold back into comparisons, calls get their arguments and string
/// literals, library calls are typed from the signature database (B6).
#[test]
fn main_calls_and_types() {
    for file in ["switches-arm64-O0", "switches-x86_64-O0"] {
        let Some(c) = decompile(file, "main") else {
            return;
        };
        assert!(c.contains("int main(int a1"), "{file}: signature\n{c}");
        assert!(
            c.contains("\"too many args\""),
            "{file}: string literal\n{c}"
        );
        assert!(c.contains("> 5)"), "{file}: argc > 5\n{c}");
        assert!(
            c.contains("printf(\"%d %d %d %d %s %d %s\\n\""),
            "{file}: printf\n{c}"
        );
        assert!(c.contains("fib(0xa)"), "{file}: fib(10)\n{c}");
        assert!(!c.contains("__sborrow"), "{file}: flags left over\n{c}");
    }
}

/// `strlen(char *)`-style typing at call sites: the argument a function hands
/// to a `const char *` parameter is a `char *`.
#[test]
fn signature_database_types_arguments() {
    let Some(c) = decompile("netclient-arm64-O0", "main") else {
        return;
    };
    assert!(c.contains("char *"), "{c}");
}

#[test]
fn optimised_code_has_no_flag_helpers() {
    for file in ["switches-arm64-O2", "switches-x86_64-O2"] {
        let Some(c) = decompile(file, "state_machine") else {
            return;
        };
        assert!(
            !c.contains("__sborrow") && !c.contains("__scarry"),
            "{file}\n{c}"
        );
        assert!(c.contains("0x47") || c.contains("'G'"), "{file}\n{c}");
    }
}

/// Jump tables come back as `switch` (B7b): x86 -O0 indexes through a stack
/// copy of the variable, -O2 through a register; both keep the source's case
/// values and the bounds check disappears into the switch.
#[test]
fn jump_tables_become_switches() {
    for file in ["switches-x86_64-O0", "switches-x86_64-O2"] {
        let Some(c) = decompile(file, "state_machine") else {
            return;
        };
        assert!(c.contains("switch ("), "{file}: switch\n{c}");
        for k in ["case 0:", "case 1:", "case 2:", "case 3:"] {
            assert!(c.contains(k), "{file}: {k}\n{c}");
        }
        assert!(!c.contains("goto"), "{file}: no goto\n{c}");
        assert!(!c.contains("jump_table"), "{file}: table left\n{c}");
    }
    // `st = (*s == 'E') ? 2 : 0` survives `sete; add eax, eax`.
    let Some(c) = decompile("switches-x86_64-O2", "state_machine") else {
        return;
    };
    assert!(c.contains("== 0x45 ? 2 : 0"), "{c}");
}

/// `if (*s < '0' || *s > '9') usage(…)`: the two branches the compiler made
/// of the `||` (each with its own copy of the no-return call) merge back.
#[test]
fn duplicated_no_return_tails_merge() {
    for file in ["netclient-x86_64-O0", "netclient-arm64-O0"] {
        let Some(c) = decompile(file, "parse_port") else {
            return;
        };
        assert!(c.contains(" || "), "{file}: merged condition\n{c}");
        assert_eq!(c.matches("usage(").count(), 1, "{file}\n{c}");
        assert!(!c.contains("goto"), "{file}\n{c}");
    }
}

/// Both arms ending in the same stack-protector check: the check is hoisted
/// after the `if` once.
#[test]
fn shared_arm_tails_are_hoisted() {
    let Some(c) = decompile("netclient-arm64-O3", "run_helper") else {
        return;
    };
    assert_eq!(c.matches("__stack_chk_fail()").count(), 1, "{c}");
    assert!(!c.contains("goto"), "{c}");
}

/// The same function prints the same text every time (φ placement used to
/// follow hash order, so variable numbering changed from run to run).
#[test]
fn output_is_deterministic() {
    for file in ["switches-arm64-O2", "netclient-x86_64-O1"] {
        let p = corpus().join(file);
        if !have(&p) {
            return;
        }
        let img = drishti_loader::load_image(drishti_loader::open(&p).expect("open"), None)
            .expect("load");
        let a =
            analyze(&img, &Options::default(), &|_| {}, &AtomicBool::new(false)).expect("analyze");
        let all = |a: &drishti_disasm::Analysis| -> Vec<String> {
            let mut d = drishti_decompile::Decompiler::new(&img, a).expect("arch");
            a.functions
                .iter()
                .filter(|f| !f.is_thunk && f.insns > 0)
                .filter_map(|f| d.function(f.entry).ok().map(|o| o.code))
                .collect()
        };
        let first = all(&a);
        for _ in 0..3 {
            assert_eq!(all(&a), first, "{file}: output changed between runs");
        }
    }
}

/// B8: the whole Objective-C program, decompiled from a **stripped** build,
/// reads with method names, message sends and Cocoa literals — on both
/// architectures (AArch64 `__objc_stubs`, x86-64 `objc_msgSend` through the
/// GOT) and both optimisation levels.
#[test]
fn objective_c_reads_like_the_source() {
    for arch in ["arm64", "x86_64"] {
        for opt in ["O0", "O2"] {
            let p = corpus().join(format!("greeter-{arch}-{opt}.stripped"));
            if !p.exists() {
                // macOS-only sample; skipped elsewhere.
                eprintln!("skipping: {} missing", p.display());
                continue;
            }
            let img = drishti_loader::load_image(drishti_loader::open(&p).expect("open"), None)
                .expect("load");
            let a = analyze(&img, &Options::default(), &|_| {}, &AtomicBool::new(false))
                .expect("analyze");
            let mut d = drishti_decompile::Decompiler::new(&img, &a).expect("arch");
            let mut all = String::new();
            for f in &a.functions {
                if f.is_thunk || f.insns == 0 || img.import_at(f.entry).is_some() {
                    continue;
                }
                if let Ok(o) = d.function(f.entry) {
                    all.push_str(&o.code);
                }
            }
            let tag = format!("{arch}-{opt}");
            for want in [
                // Method names and prototypes from the runtime metadata.
                "// -[Greeter greetTimes:into:]",
                "void Greeter_greetTimes_into(id self, SEL _cmd, long a3, id a4)",
                "// +[Greeter greeterWithName:]",
                // (the linker merges the category into the class)
                "// -[Greeter shout]",
                // Message sends, including the class receivers.
                "greetingForHour:",
                "[Greeter greeterWithName:@\"Drishti\"]",
                "[NSMutableArray array]",
                "stringWithFormat:",
                "addObject:",
                "uppercaseString",
                "@selector(shout)",
                "@\"Good morning, %@\"",
            ] {
                assert!(all.contains(want), "{tag}: missing `{want}` in\n{all}");
            }
            // Runtime calls get their prototypes' arity, also through a GOT
            // slot (`adrp x8; ldr x8, [x8, #off]; blr x8`).
            assert!(
                !all.contains("objc_release(local_30, "),
                "{tag}: objc_release arity"
            );
            if opt == "O2" {
                assert!(
                    all.contains("[self greetingForHour:"),
                    "{tag}: self receiver"
                );
                assert!(
                    all.contains("[NSString stringWithFormat:"),
                    "{tag}: class receiver"
                );
                assert!(all.contains("uppercaseString]"), "{tag}: send");
                // No raw sends left in optimised code.
                assert!(
                    !all.contains("__undefined()"),
                    "{tag}: clobbered selector register"
                );
                // x86-64 -O2 hoists a loop's selector into a stack slot
                // (`local_40 = @selector(addObject:)`), which stays a C call.
                if arch == "arm64" {
                    assert!(
                        !all.contains("objc_msgSend("),
                        "{tag}: a send left as a C call"
                    );
                }
            }
        }
    }
}
