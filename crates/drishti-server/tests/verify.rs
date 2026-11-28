//! P7.2: every structured claim type is verified *and* refuted on corpus
//! functions whose truth is known from `corpus/src/*.c`. Skips when the
//! corpus is not built (`make corpus`) unless `DRISHTI_REQUIRE_CORPUS=1`.

use drishti_disasm::{Options, analyze};
use drishti_server::verify::{Ctx, Verdict};
use serde_json::json;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

fn corpus() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/out")
}

fn with(file: &str, f: impl FnOnce(&Ctx)) {
    let p = corpus().join(file);
    if !p.exists() {
        assert!(
            std::env::var_os("DRISHTI_REQUIRE_CORPUS").is_none(),
            "{} missing (run `make corpus`)",
            p.display()
        );
        eprintln!("skipping: {} missing", p.display());
        return;
    }
    let blob = drishti_loader::open(&p).expect("open");
    let img = drishti_loader::load_image(blob.clone(), None).expect("load");
    let a = analyze(&img, &Options::default(), &|_| {}, &AtomicBool::new(false)).expect("analyze");
    let mut strings = drishti_loader::strings(&blob, Some(&img), 4, 300_000);
    strings.sort_by_key(|s| s.addr);
    let renames = HashMap::new();
    let ctx = Ctx {
        img: &img,
        analysis: &a,
        strings: &strings,
        renames: &renames,
    };
    f(&ctx);
}

fn verdict(ctx: &Ctx, c: serde_json::Value) -> (Verdict, String) {
    let r = ctx.check(&c);
    eprintln!("{c} → {:?}: {}", r.status, r.reason);
    (r.status, r.reason)
}

#[test]
fn every_claim_type_is_checked_both_ways() {
    for file in [
        "netclient-arm64-O0",
        "netclient-x86_64-O0",
        "netclient-arm64-O2",
        "netclient-x86_64-O2",
    ] {
        with(file, |ctx| {
            use Verdict::*;
            // usage(): fprintf(stderr, "usage: %s host [port]\n", argv0); fatal(…)
            let c = |v| verdict(ctx, v).0;
            assert_eq!(
                c(json!({"type": "calls_import", "function": "usage", "import": "fprintf"})),
                Verified,
                "{file}"
            );
            assert_eq!(
                c(json!({"type": "calls_import", "function": "usage", "import": "socket"})),
                Refuted,
                "{file}"
            );
            assert_eq!(
                c(json!({"type": "calls_function", "function": "usage", "target": "fatal"})),
                Verified,
                "{file}"
            );
            assert_eq!(
                c(json!({"type": "calls_function", "function": "usage", "target": "mix"})),
                Refuted,
                "{file}"
            );
            // A target named by its address.
            if let Some(fa) = ctx
                .analysis
                .functions
                .iter()
                .find(|f| f.name.trim_start_matches('_') == "fatal")
                .map(|f| format!("{:#x}", f.entry))
            {
                assert_eq!(
                    c(json!({"type": "calls_function", "function": "usage", "target": fa})),
                    Verified,
                    "{file}"
                );
            }
            assert_eq!(
                c(
                    json!({"type": "references_string", "function": "usage", "value": "host [port]"})
                ),
                Verified,
                "{file}"
            );
            assert_eq!(
                c(json!({"type": "references_string", "function": "usage", "value": "password"})),
                Refuted,
                "{file}"
            );
            // parse_port returns its digits' value, 443 only when out of range.
            assert_eq!(
                c(json!({"type": "returns_constant", "function": "parse_port", "value": 443})),
                Refuted,
                "{file}"
            );
            // A function that does not exist is refuted outright.
            assert_eq!(
                c(json!({"type": "calls_import", "function": "no_such_fn", "import": "x"})),
                Refuted,
                "{file}"
            );
            // Free text is shown, never verified.
            assert_eq!(
                c(
                    json!({"type": "loops_over", "function": "mix", "description": "the input bytes"})
                ),
                Unverified,
                "{file}"
            );
        });
    }
}

#[test]
fn returns_constant_and_field_offsets() {
    with("switches-arm64-O0", |ctx| {
        use Verdict::*;
        let c = |v| verdict(ctx, v).0;
        // dense(x) is a lookup: not constant.
        assert_eq!(
            c(json!({"type": "returns_constant", "function": "dense", "value": 11})),
            Refuted
        );
        // add(a, b) / mul(a, b) are not constant either.
        assert_eq!(
            c(json!({"type": "returns_constant", "function": "add", "value": 0})),
            Refuted
        );
        // init_conn(c, h, p): strncpy(c->host, h, 31); c->port = p; c->fd = -1
        // with struct conn { char host[32]; unsigned short port; int fd; }.
        let fo = |off: u64, size: u64| {
            c(
                json!({"type": "field_offset", "function": "init_conn", "param": 0, "offset": off, "size": size, "struct": "conn"}),
            )
        };
        assert_eq!(fo(32, 2), Verified, "port at 32");
        assert_eq!(fo(36, 4), Verified, "fd at 36");
        assert_eq!(fo(32, 4), Refuted, "port is 2 bytes");
        assert_eq!(fo(40, 4), Unverified, "nothing at 40");
    });
}
