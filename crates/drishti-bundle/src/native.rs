//! APK native libraries (spec Phase 4 / C6).
//!
//! An Android app can ship machine code in `lib/<abi>/lib*.so`. They are the
//! only part of an APK that Drishti's native engines (disassembly, IR, Ghidra,
//! the lifter) can act on, so they are extracted — safely, via
//! [`crate::archive`] — hashed, and classified, to be offered as child
//! binaries a person can open and decompile.
//!
//! Nothing here executes the code; it is read and identified only.

use crate::BundleError;
use crate::archive::{self, Limits};
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// One native library inside an APK.
#[derive(Debug, Clone, serde::Serialize)]
pub struct NativeLib {
    /// Archive path, e.g. `lib/arm64-v8a/libnative.so`.
    pub path: String,
    /// SHA-256 of the extracted bytes (content-addressed: the same library in
    /// two APKs hashes the same).
    pub sha256: String,
    pub size: u64,
    /// Android ABI taken from the `lib/<abi>/` directory, when present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abi: Option<String>,
    /// Detected CPU architecture, e.g. `aarch64`.
    pub arch: String,
    /// Detected container format, e.g. `elf`.
    pub format: String,
    /// Where the bytes were written (inside Drishti's work dir). Exposed so
    /// the UI can open it with `POST /binaries/open`.
    pub file: PathBuf,
}

/// True for a native shared object entry inside an APK.
fn is_native_lib(name: &str) -> bool {
    name.starts_with("lib/")
        && name.ends_with(".so")
        && !name.ends_with(".so.sym")
        && !name.ends_with(".so.debug")
}

/// The Android ABI from a `lib/<abi>/...` path.
fn abi_of(name: &str) -> Option<String> {
    let rest = name.strip_prefix("lib/")?;
    let abi = rest.split('/').next()?;
    (!abi.is_empty()).then(|| abi.to_string())
}

/// Extract every `lib/**/*.so` from an APK into `out`, hash and classify each.
///
/// The archive is untrusted: it is bounded by [`Limits`] (per-entry, ratio and
/// total caps) and every path is checked by [`archive::safe_relative_path`], so
/// a malicious APK cannot escape `out` or exhaust memory. Returns one entry per
/// library, in archive order; a library that is not a recognisable native image
/// is still listed (with `format: "unknown"`).
pub fn extract_native_libs(apk: &Path, out: &Path) -> Result<Vec<NativeLib>, BundleError> {
    let bytes = std::fs::read(apk)?;
    extract_native_libs_from(&bytes, out)
}

/// As [`extract_native_libs`] but from bytes already in memory.
pub fn extract_native_libs_from(bytes: &[u8], out: &Path) -> Result<Vec<NativeLib>, BundleError> {
    let written = archive::extract_zip(bytes, out, Limits::default(), is_native_lib)
        .map_err(|e| BundleError::NotABundle(format!("native lib extraction: {e}")))?;
    let mut libs = Vec::with_capacity(written.len());
    for w in written {
        let b = std::fs::read(&w.file)?;
        let (arch, format) = classify(&b);
        libs.push(NativeLib {
            abi: abi_of(&w.path),
            path: w.path,
            sha256: drishti_loader::util::sha256_hex(&b),
            size: b.len() as u64,
            arch,
            format,
            file: w.file,
        });
    }
    Ok(libs)
}

/// `(arch, format)` for a library's bytes, lower-case, or `unknown` when it is
/// not a native image Drishti can load.
fn classify(bytes: &[u8]) -> (String, String) {
    let det = drishti_loader::detect::detect(bytes);
    match drishti_loader::load_image(
        Arc::new(drishti_loader::Blob::from_vec(bytes.to_vec())),
        None,
    ) {
        Ok(img) => (
            format!("{:?}", img.arch).to_lowercase(),
            format!("{:?}", img.format).to_lowercase(),
        ),
        Err(_) => ("unknown".into(), format!("{:?}", det.format).to_lowercase()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    const ELF: &[u8] = include_bytes!(
        "../../drishti-disasm/tests/fixtures/netclient-linux-x86_64-O2.stripped.bin"
    );

    fn apk(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            let o = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
            for (n, b) in entries {
                z.start_file(*n, o).expect("zip");
                z.write_all(b).expect("zip");
            }
            z.finish().expect("zip");
        }
        buf.into_inner()
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("drishti-native-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("tmp");
        d
    }

    #[test]
    fn extracts_and_classifies_native_libs() {
        let dir = tmp("ok");
        let zip = apk(&[
            ("AndroidManifest.xml", b"<xml/>"),
            ("classes.dex", b"dex\n035"),
            ("lib/arm64-v8a/libnative.so", ELF),
            ("lib/x86_64/libnative.so", ELF),
        ]);
        let libs = extract_native_libs_from(&zip, &dir).expect("extract");
        assert_eq!(libs.len(), 2, "only .so entries under lib/ are native libs");
        assert_eq!(libs[0].abi.as_deref(), Some("arm64-v8a"));
        assert_eq!(libs[0].arch, "x86_64");
        assert_eq!(libs[0].format, "elf");
        assert_eq!(libs[0].size, ELF.len() as u64);
        // Content-addressed: same bytes, same hash.
        assert_eq!(libs[0].sha256, libs[1].sha256);
        assert_eq!(libs[0].sha256, drishti_loader::util::sha256_hex(ELF));
        assert!(libs[0].file.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn traversal_in_apk_is_refused() {
        let dir = tmp("trav");
        let zip = apk(&[("lib/../../evil.so", b"\x7fELF")]);
        // The unsafe entry is not extracted (the archive layer refuses it).
        let r = extract_native_libs_from(&zip, &dir);
        assert!(r.is_err() || r.unwrap().is_empty());
        assert!(!dir.parent().unwrap().join("evil.so").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
