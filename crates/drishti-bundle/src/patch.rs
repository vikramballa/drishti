//! Phase E: byte-level patching of a Mach-O, on a copy.
//!
//! This edits machine code, not source: you supply a virtual address (from
//! `drishti classes` / `drishti decompile` / `drishti disasm`) and the
//! replacement bytes, and they are written at the matching file offset. For a
//! universal binary the chosen slice's offset is added, so the right slice is
//! patched.
//!
//! Patching invalidates the code signature, so the caller re-signs the copy
//! afterwards. This is gated at the CLI to apps you own or are authorized to
//! modify — it is a reverse-engineering tool, not a way to tamper with other
//! people's shipped apps.

use crate::BundleError;
use drishti_model::Arch;
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct PatchResult {
    /// Absolute byte offset in the file that was written.
    pub file_offset: u64,
    pub old: Vec<u8>,
    pub new: Vec<u8>,
    pub path: PathBuf,
}

/// Map a virtual address to its absolute file offset in `macho` (adding the
/// slice offset for a universal binary), without writing anything.
pub fn file_offset_of(macho: &Path, arch: Option<Arch>, vaddr: u64) -> Result<u64, BundleError> {
    let blob = drishti_loader::open(macho).map_err(|e| BundleError::Patch(e.to_string()))?;
    let img = drishti_loader::load_image(blob, arch)
        .map_err(|e| BundleError::Patch(format!("loading {}: {e}", macho.display())))?;
    let within = img.va_to_offset(vaddr).ok_or_else(|| {
        BundleError::Patch(format!(
            "address {vaddr:#x} is not in any mapped, file-backed segment"
        ))
    })?;
    Ok(img.slice_offset as u64 + within)
}

/// Write `new_bytes` at the file offset for `vaddr` in the Mach-O at `macho`.
/// Edits the file in place, so call it on a *copy*. Returns the old bytes.
pub fn patch_at(
    macho: &Path,
    arch: Option<Arch>,
    vaddr: u64,
    new_bytes: &[u8],
) -> Result<PatchResult, BundleError> {
    if new_bytes.is_empty() {
        return Err(BundleError::Patch("no replacement bytes given".into()));
    }
    let off = file_offset_of(macho, arch, vaddr)?;

    // Read the old bytes, then overwrite, via a single read-write handle.
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(macho)?;
    let len = new_bytes.len();
    let mut old = vec![0u8; len];
    f.seek(SeekFrom::Start(off))?;
    std::io::Read::read_exact(&mut f, &mut old)?;
    f.seek(SeekFrom::Start(off))?;
    f.write_all(new_bytes)?;
    f.flush()?;
    Ok(PatchResult {
        file_offset: off,
        old,
        new: new_bytes.to_vec(),
        path: macho.to_path_buf(),
    })
}

/// Parse a hex byte string like `1f2003d5` or `1f 20 03 d5` into bytes.
pub fn parse_hex(s: &str) -> Result<Vec<u8>, BundleError> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.is_empty()
        || !clean.len().is_multiple_of(2)
        || !clean.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err(BundleError::Patch(format!(
            "bad hex bytes {s:?} (want an even number of hex digits)"
        )));
    }
    Ok((0..clean.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
        .collect())
}

/// Recursively copy a directory tree (for duplicating a `.app` before patching).
pub fn copy_tree(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let ft = entry.file_type()?;
        let to = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_tree(&entry.path(), &to)?;
        } else if ft.is_symlink() {
            let target = std::fs::read_link(entry.path())?;
            #[cfg(unix)]
            std::os::unix::fs::symlink(&target, &to).ok();
        } else {
            std::fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_parsing() {
        assert_eq!(parse_hex("1f2003d5").unwrap(), vec![0x1f, 0x20, 0x03, 0xd5]);
        assert_eq!(
            parse_hex("1f 20 03 d5").unwrap(),
            vec![0x1f, 0x20, 0x03, 0xd5]
        );
        assert!(parse_hex("abc").is_err());
        assert!(parse_hex("zz").is_err());
        assert!(parse_hex("").is_err());
    }
}
