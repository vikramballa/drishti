//! Archive safety (spec §8.4).
//!
//! Drishti opens archives from untrusted sources, so extraction is defensive:
//!
//! - **Zip bombs** are stopped by three independent caps — a per-entry size
//!   limit, a compression-*ratio* limit (uncompressed / compressed), and a
//!   total-bytes budget for the whole archive — and the byte count is enforced
//!   while streaming, so a header that lies about its size cannot get past it.
//! - **Path traversal** is rejected up front: an entry whose name is absolute,
//!   contains a `..` component, has a driven-letter/backslash prefix, or is not
//!   plain UTF-8 relative components is refused, never sanitised into something
//!   that still escapes the output root.
//! - **Symlinks** and other non-regular entries are skipped, so an archive
//!   cannot make Drishti read or overwrite a file outside its work directory.
//!
//! Nothing here executes anything; every read is bounds-checked and capped.

use std::io::{Cursor, Read};
use std::path::{Component, Path, PathBuf};

/// Caps that make a hostile archive fail fast instead of exhausting the
/// machine. Defaults are generous for real apps but small enough that a bomb
/// hits a limit within a second.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Largest single entry that will be written, in bytes.
    pub max_entry_bytes: u64,
    /// Total bytes written across all entries, in bytes.
    pub max_total_bytes: u64,
    /// Largest uncompressed/compressed ratio allowed for one entry.
    pub max_ratio: u64,
    /// Most entries that will be considered.
    pub max_entries: usize,
    /// Longest accepted entry path, in bytes (a real one is far shorter).
    pub max_path_len: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_entry_bytes: 256 << 20, // 256 MB per file
            max_total_bytes: 1 << 30,   // 1 GB per archive
            max_ratio: 200,             // 200:1 — deflate rarely beats ~1000:1 for zeros
            max_entries: 100_000,
            max_path_len: 4096,
        }
    }
}

/// One file that was written out of an archive.
#[derive(Debug, Clone)]
pub struct Written {
    /// Sanitised path relative to the destination root.
    pub path: String,
    /// Bytes written.
    pub size: u64,
    /// Absolute path on disk.
    pub file: PathBuf,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ArchiveError {
    #[error("archive has too many entries")]
    TooManyEntries,
    #[error("archive entry is too large")]
    EntryTooLarge,
    #[error("archive total size limit exceeded")]
    TooLarge,
    #[error("archive entry has a suspicious compression ratio")]
    CompressionRatio,
    #[error("archive entry has an unsafe path: {0}")]
    UnsafePath(String),
    #[error("archive is unreadable")]
    Unreadable,
    #[error("io: {0}")]
    Io(String),
}

/// Reject a path that would escape the extraction root.
///
/// Returns the safe relative path, or an error. Nothing is "cleaned": a
/// suspicious entry is refused, because a sanitiser that rewrites `../../x`
/// into `x` still hides an attack and can collide with a real file.
pub fn safe_relative_path(name: &str) -> Result<PathBuf, ArchiveError> {
    if name.is_empty() || name.len() > Limits::default().max_path_len {
        return Err(ArchiveError::UnsafePath(name.into()));
    }
    // Backslashes are a Windows separator and never legitimate in a zip name.
    if name.contains('\\') || name.contains('\0') {
        return Err(ArchiveError::UnsafePath(name.into()));
    }
    // Absolute (POSIX) or drive-rooted (Windows) names.
    if name.starts_with('/') {
        return Err(ArchiveError::UnsafePath(name.into()));
    }
    let lower = name.to_ascii_lowercase();
    if lower.len() >= 2 && lower.as_bytes()[1] == b':' {
        return Err(ArchiveError::UnsafePath(name.into()));
    }
    let mut out = PathBuf::new();
    for part in name.split('/') {
        match part {
            "" | "." => continue, // "a//b", "./a" — harmless separators
            ".." => return Err(ArchiveError::UnsafePath(name.into())),
            p => {
                let comp = Path::new(p);
                // Reject components the OS would treat specially.
                if comp
                    .components()
                    .any(|c| !matches!(c, Component::Normal(_)))
                {
                    return Err(ArchiveError::UnsafePath(name.into()));
                }
                out.push(p);
            }
        }
    }
    if out.as_os_str().is_empty() {
        return Err(ArchiveError::UnsafePath(name.into()));
    }
    Ok(out)
}

/// Extract a zip into `dest`, enforcing [`Limits`].
///
/// `want` decides which entries to write (e.g. only `*.so`); it is called with
/// the *raw* entry name so the caller can match the archive layout, and the
/// name is still checked by [`safe_relative_path`] before anything is written.
/// Directories and symlinks are always skipped. On any limit breach the call
/// returns the error and leaves whatever was already written (the caller
/// removes `dest`).
pub fn extract_zip<F: Fn(&str) -> bool>(
    bytes: &[u8],
    dest: &Path,
    limits: Limits,
    want: F,
) -> Result<Vec<Written>, ArchiveError> {
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| ArchiveError::Unreadable)?;
    let mut written = Vec::new();
    let mut total: u64 = 0;
    if zip.len() > limits.max_entries {
        return Err(ArchiveError::TooManyEntries);
    }
    for i in 0..zip.len() {
        let mut e = zip.by_index(i).map_err(|_| ArchiveError::Unreadable)?;
        if e.is_dir() {
            continue;
        }
        // Symlinks (and any other non-regular file) are never followed.
        if let Some(mode) = e.unix_mode()
            && mode & 0o170_000 != 0o100_000
            && mode & 0o170_000 != 0
        {
            continue;
        }
        let name = e.name().map_err(|_| ArchiveError::Unreadable)?.to_string();
        if !want(&name) {
            continue;
        }
        let rel = safe_relative_path(&name)?;
        // Size declared in the header, then the real count while streaming.
        if e.size() > limits.max_entry_bytes {
            return Err(ArchiveError::EntryTooLarge);
        }
        let comp = e.compressed_size().max(1);
        if e.size() / comp > limits.max_ratio {
            return Err(ArchiveError::CompressionRatio);
        }
        let file = dest.join(&rel);
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ArchiveError::Io(e.to_string()))?;
        }
        let mut out = std::fs::File::create(&file).map_err(|e| ArchiveError::Io(e.to_string()))?;
        // Stream with caps: a lying header cannot write past the budget.
        let mut buf = [0u8; 64 << 10];
        let mut entry_bytes: u64 = 0;
        loop {
            let n = e.read(&mut buf).map_err(|_| ArchiveError::Unreadable)?;
            if n == 0 {
                break;
            }
            entry_bytes += n as u64;
            total += n as u64;
            if entry_bytes > limits.max_entry_bytes || total > limits.max_total_bytes {
                return Err(if entry_bytes > limits.max_entry_bytes {
                    ArchiveError::EntryTooLarge
                } else {
                    ArchiveError::TooLarge
                });
            }
            use std::io::Write;
            out.write_all(&buf[..n])
                .map_err(|e| ArchiveError::Io(e.to_string()))?;
        }
        written.push(Written {
            path: rel.to_string_lossy().into_owned(),
            size: entry_bytes,
            file,
        });
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use zip::CompressionMethod;
    use zip::write::SimpleFileOptions;

    fn make_zip(entries: &[(&str, &[u8], CompressionMethod)]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            for (name, data, method) in entries {
                let o = SimpleFileOptions::default().compression_method(*method);
                z.start_file(*name, o).expect("zip");
                z.write_all(data).expect("zip");
            }
            z.finish().expect("zip");
        }
        buf.into_inner()
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "drishti-arch-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("tmp");
        d
    }

    #[test]
    fn safe_paths() {
        assert!(safe_relative_path("lib/arm64-v8a/libfoo.so").is_ok());
        assert!(safe_relative_path("./a/./b").is_ok());
        assert_eq!(
            safe_relative_path("../etc/passwd").unwrap_err(),
            ArchiveError::UnsafePath("../etc/passwd".into())
        );
        assert!(safe_relative_path("/etc/passwd").is_err());
        assert!(safe_relative_path("C:/windows/x").is_err());
        assert!(safe_relative_path("..\\..\\x").is_err());
        assert!(safe_relative_path("a/../../b").is_err());
        assert!(safe_relative_path("").is_err());
    }

    #[test]
    fn extracts_wanted_entries() {
        let dir = tmp("ok");
        let zip = make_zip(&[
            (
                "lib/arm64-v8a/libx.so",
                b"\x7fELFxxxx",
                CompressionMethod::Stored,
            ),
            ("classes.dex", b"dex\n035", CompressionMethod::Stored),
        ]);
        let got = extract_zip(&zip, &dir, Limits::default(), |n| n.ends_with(".so")).expect("zip");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].path, "lib/arm64-v8a/libx.so");
        assert_eq!(std::fs::read(&got[0].file).unwrap(), b"\x7fELFxxxx");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_path_traversal() {
        let dir = tmp("trav");
        let zip = make_zip(&[("../../evil.so", b"\x7fELF", CompressionMethod::Stored)]);
        let err = extract_zip(&zip, &dir, Limits::default(), |_| true).unwrap_err();
        assert!(matches!(err, ArchiveError::UnsafePath(_)));
        // Nothing was written outside the root.
        assert!(!dir.parent().unwrap().join("evil.so").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_zip_bomb_by_ratio() {
        let dir = tmp("bomb");
        // 8 MB of zeros deflates to a few KB — ratio far above the cap.
        let big = vec![0u8; 8 << 20];
        let zip = make_zip(&[("bomb.bin", &big, CompressionMethod::Deflated)]);
        let limits = Limits {
            max_ratio: 50,
            ..Limits::default()
        };
        let err = extract_zip(&zip, &dir, limits, |_| true).unwrap_err();
        assert_eq!(err, ArchiveError::CompressionRatio);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_zip_bomb_by_total_size() {
        let dir = tmp("total");
        let payload = vec![7u8; 512 * 1024];
        let zip = make_zip(&[
            ("a.bin", &payload, CompressionMethod::Stored),
            ("b.bin", &payload, CompressionMethod::Stored),
            ("c.bin", &payload, CompressionMethod::Stored),
        ]);
        let limits = Limits {
            max_total_bytes: 700 * 1024,
            max_entry_bytes: u64::MAX,
            max_ratio: u64::MAX,
            ..Limits::default()
        };
        let err = extract_zip(&zip, &dir, limits, |_| true).unwrap_err();
        assert_eq!(err, ArchiveError::TooLarge);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn skips_symlinks() {
        let dir = tmp("symlink");
        let mut buf = Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            // A symlink entry (S_IFLNK set in the external attributes).
            let o = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            z.add_symlink("link", "/etc/passwd", o).expect("zip");
            // A normal file that must still be extracted.
            let o2 = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            z.start_file("real.so", o2).expect("zip");
            z.write_all(b"\x7fELF").expect("zip");
            z.finish().expect("zip");
        }
        let got = extract_zip(&buf.into_inner(), &dir, Limits::default(), |_| true).expect("zip");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].path, "real.so");
        assert!(!dir.join("link").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
