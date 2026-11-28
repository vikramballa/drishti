//! P7.1 acceptance: corpus functions, emulated from the compiled binaries,
//! return what their C source (`corpus/src/*.c`) computes — on AArch64 and
//! x86-64, unoptimised and optimised. The input is never run natively; the
//! expected values come from the source's logic, re-stated here.
//!
//! The corpus is built by `make corpus`; the tests skip when it is missing,
//! unless `DRISHTI_REQUIRE_CORPUS=1`.

use drishti_disasm::{Options, analyze};
use drishti_emu::{Arg, Emu, Limits, Status};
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
    eprintln!("skipping: {} missing", p.display());
    false
}

/// `mix()` from netclient.c.
fn mix(s: &[u8]) -> u32 {
    const K256: [u32; 16] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174,
    ];
    let mut h: u32 = 0x6a09e667;
    for (i, &c) in s.iter().enumerate() {
        h = h.rotate_left(5) ^ K256[i % 16].wrapping_add(u32::from(c));
    }
    h
}

fn each(
    prog: &str,
    mut f: impl FnMut(&str, &mut dyn FnMut(&str, &[Arg]) -> Option<drishti_emu::Outcome>),
) {
    for arch in ["arm64", "x86_64"] {
        for opt in ["O0", "O2"] {
            let p = corpus().join(format!("{prog}-{arch}-{opt}"));
            if !have(&p) {
                continue;
            }
            let img = drishti_loader::load_image(drishti_loader::open(&p).expect("open"), None)
                .expect("load");
            let a = analyze(&img, &Options::default(), &|_| {}, &AtomicBool::new(false))
                .expect("analyze");
            let mut emu = Emu::new(&img, Some(&a)).expect("arch");
            let tag = format!("{prog}-{arch}-{opt}");
            let mut run = |name: &str, args: &[Arg]| {
                let f = a
                    .functions
                    .iter()
                    .find(|f| f.name.trim_start_matches('_') == name)?;
                Some(emu.call(f.entry, args, &Limits::default()))
            };
            f(&tag, &mut run);
        }
    }
}

fn ret(o: &drishti_emu::Outcome) -> u64 {
    assert_eq!(o.status, Status::Returned, "{o:?}");
    o.ret.expect("return value")
}

#[test]
fn netclient_functions_compute_what_the_source_says() {
    let mut seen = 0;
    each("netclient", |tag, run| {
        for (s, want) in [
            ("443", 443),
            ("8080", 8080),
            ("0", 443),
            ("70000", 443),
            ("", 443),
        ] {
            if let Some(o) = run("parse_port", &[Arg::Str(s.into())]) {
                assert_eq!(ret(&o) as u32, want, "{tag}: parse_port({s:?}) {o:?}");
                seen += 1;
            }
        }
        // A non-digit: usage() → fatal() → exit(3), with the message printed.
        if let Some(o) = run("parse_port", &[Arg::Str("80a".into())]) {
            assert_eq!(
                o.status,
                Status::Exited {
                    code: Some(3),
                    via: "exit".into()
                },
                "{tag}: {o:?}"
            );
            assert!(
                o.output.contains("usage: netclient"),
                "{tag}: {:?}",
                o.output
            );
            assert!(o.output.contains("bad arguments"), "{tag}: {:?}", o.output);
        }
        for s in [
            "",
            "a",
            "hello world",
            "drishti emulator, longer than sixteen bytes",
        ] {
            if let Some(o) = run("mix", &[Arg::Str(s.into()), Arg::Int(s.len() as u64)]) {
                assert_eq!(ret(&o) as u32, mix(s.as_bytes()), "{tag}: mix({s:?})");
                seen += 1;
            }
        }
    });
    if corpus().join("netclient-arm64-O0").exists() {
        assert!(seen >= 30, "too few functions found: {seen}");
    }
}

#[test]
fn switches_functions_compute_what_the_source_says() {
    let dense = |x: i64| -> i64 {
        match x {
            0 => 11,
            1 => 23,
            2 => 37,
            3 => 41,
            4 => 53,
            5 => 67,
            6 => 71,
            7 => 89,
            8 => 97,
            _ => -1,
        }
    };
    let sparse = |x: i64| -> i64 {
        match x {
            3 => 1,
            100 => 2,
            1000 => 3,
            77777 => 4,
            _ => 0,
        }
    };
    each("switches", |tag, run| {
        for x in -2i64..11 {
            if let Some(o) = run("dense", &[Arg::Int(x as u64)]) {
                assert_eq!(ret(&o) as i32 as i64, dense(x), "{tag}: dense({x})");
            }
        }
        for x in [0i64, 3, 4, 100, 1000, 77777, 77778] {
            if let Some(o) = run("sparse", &[Arg::Int(x as u64)]) {
                assert_eq!(ret(&o) as i32 as i64, sparse(x), "{tag}: sparse({x})");
            }
        }
        // `case 3: return 1` inside the loop, `return st == 3` after it; a
        // mismatch resets the state to 0 (so "GGET" never reaches 3).
        for (s, want) in [
            ("GET", 1),
            ("xGETy", 1),
            ("GETX", 1),
            ("GE", 0),
            ("GGET!", 0),
            ("", 0),
        ] {
            if let Some(o) = run("state_machine", &[Arg::Str(s.into())]) {
                assert_eq!(ret(&o) as i32, want, "{tag}: state_machine({s:?})");
            }
        }
        if let Some(o) = run("fib", &[Arg::Int(15)]) {
            assert_eq!(ret(&o) as i32, 610, "{tag}: fib(15) (recursion)");
        }
    });
}

#[test]
fn limits_and_faults_are_reported() {
    let p = corpus().join("switches-arm64-O0");
    if !have(&p) {
        return;
    }
    let img =
        drishti_loader::load_image(drishti_loader::open(&p).expect("open"), None).expect("load");
    let a = analyze(&img, &Options::default(), &|_| {}, &AtomicBool::new(false)).expect("analyze");
    let mut emu = Emu::new(&img, Some(&a)).expect("arch");
    let fib = a
        .functions
        .iter()
        .find(|f| &*f.name == "_fib")
        .expect("fib")
        .entry;
    let tight = Limits {
        max_insns: 500,
        ..Limits::default()
    };
    assert_eq!(
        emu.call(fib, &[Arg::Int(25)], &tight).status,
        Status::InsnLimit
    );
    // A wild pointer faults instead of reading zeros.
    let sm = a
        .functions
        .iter()
        .find(|f| &*f.name == "_state_machine")
        .expect("state_machine")
        .entry;
    let o = emu.call(sm, &[Arg::Int(0x10)], &Limits::default());
    assert!(matches!(o.status, Status::Fault { .. }), "{o:?}");
}

/// Every function of every corpus binary, with hostile arguments (wild
/// pointers, all-ones, empty strings): the emulator reports a status, it
/// never panics.
#[test]
fn hostile_arguments_never_panic() {
    let dir = corpus();
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && !p.to_string_lossy().contains(".dSYM"))
        .collect();
    files.sort();
    let limits = Limits {
        max_insns: 20_000,
        ..Limits::default()
    };
    let mut runs = 0;
    for p in files {
        let Ok(blob) = drishti_loader::open(&p) else {
            continue;
        };
        let Ok(img) = drishti_loader::load_image(blob, None) else {
            continue;
        };
        let Ok(a) = analyze(&img, &Options::default(), &|_| {}, &AtomicBool::new(false)) else {
            continue;
        };
        let Some(mut emu) = Emu::new(&img, Some(&a)) else {
            continue;
        };
        for f in a.functions.iter().filter(|f| !f.is_thunk) {
            for args in [
                vec![Arg::Int(u64::MAX); 6],
                vec![Arg::Int(0x1000); 6],
                vec![Arg::Str(String::new()); 6],
                vec![Arg::Int(1), Arg::Str("x".into()), Arg::Buffer(8)],
            ] {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    emu.call(f.entry, &args, &limits)
                }));
                assert!(r.is_ok(), "{}: {} panicked", p.display(), f.name);
                runs += 1;
            }
        }
    }
    eprintln!("{runs} hostile runs, no panic");
}
