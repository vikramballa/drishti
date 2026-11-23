//! Shared helpers for the analysis tests: compile a program with clang and
//! analyse it (tests skip when clang is missing).
#![allow(dead_code)]

use drishti_disasm::{Analysis, Options, analyze};
use drishti_loader::Image;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;

pub fn have_clang() -> bool {
    Command::new("clang")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

pub fn corpus_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../corpus/src")
}

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> TempDir {
        let d = std::env::temp_dir().join(format!("drishti-an-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).expect("create temp dir");
        TempDir(d)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Compile `src` → `out` with debug info.
pub fn build(src: &Path, out: &Path, opt: &str, arch: &str) -> bool {
    let target: Vec<&str> = if arch == "native" {
        vec![]
    } else {
        vec!["-arch", arch]
    };
    Command::new("clang")
        .args(["-g", opt])
        .args(&target)
        .arg("-o")
        .arg(out)
        .arg(src)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

pub fn load(p: &Path) -> Image {
    drishti_loader::load_image(drishti_loader::open(p).expect("open"), None).expect("load")
}

pub fn run(img: &Image) -> Analysis {
    analyze(img, &Options::default(), &|_| {}, &AtomicBool::new(false)).expect("analyze")
}
