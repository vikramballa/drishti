//! Hermes bytecode (React Native) — read an `index.android.bundle` / `.hbc`.
//!
//! A large share of modern mobile apps ship their logic as **Hermes bytecode**
//! (HBC): React Native apps compile every JavaScript module into one
//! `index.android.bundle` (Android) or `main.jsbundle` (iOS), and the runtime
//! is a bytecode interpreter. Inside a stripped, R8-obfuscated or App
//! Store-encrypted app those bundles are often the *only* human-readable
//! surface left: the string table keeps analytics event names, feature flags,
//! remote-config keys, URLs and the identifiers of every function and property.
//!
//! This module reads the parts of the format that carry that evidence:
//!
//!   * the **string table** — every string in the bundle, each marked
//!     identifier (a name the code uses) or literal (text, an event name, a
//!     URL, a config key), decoded as UTF-8 or UTF-16;
//!   * the **function table** — name, parameter count, bytecode size and code
//!     offset, on Hermes versions whose function-header layout is known (see
//!     [`read`]; the same names also appear in the string table, so they are
//!     never lost);
//!   * the **CommonJS module table** — the module names of a Metro bundle
//!     (`node_modules/…`), when the file carries them;
//!   * header facts: bytecode version, source hash, counts, string storage size.
//!
//! Format reference: `facebook/hermes`, `include/hermes/BCGen/HBC/` —
//! `BytecodeFileFormat.h` (header, string table, function headers),
//! `StringKind.h` (identifier/string run-length encoding) and
//! `BytecodeDataProvider.cpp` (segment order).
//!
//! Two details are version-sensitive and are therefore *detected*, not
//! assumed: the size of a small function header (16 bytes up to about Hermes
//! for RN 0.72, 12 bytes later) and where the string table begins. Both are
//! found by validating candidate layouts against the header's own counts, so a
//! layout this reader has never seen yields fewer results, never wrong ones.
//!
//! Malformed input yields fewer results, never a panic. Nothing is executed.

use crate::util::le32;

/// "Hermes" in ancient Greek, UTF-16BE, truncated to 8 bytes
/// (`hbc::MAGIC`). Read little-endian, it is the first 8 bytes of the file.
pub const MAGIC: u64 = 0x1F19_03C1_03BC_1FC6;

/// Bytes in `BytecodeFileHeader` (32-byte aligned; verified against files
/// produced by Hermes for React Native 0.70 and 0.88).
const HEADER_SIZE: usize = 128;
/// Most strings kept in one scan.
const MAX_STRINGS: usize = 1_500_000;
/// Most functions kept in one scan.
const MAX_FUNCTIONS: usize = 1_500_000;
/// A single string longer than this is truncated (a bundle's string table can
/// hold whole source files).
const MAX_STRING: usize = 8192;
/// Candidate string-table offsets examined when the known layouts do not fit.
const MAX_PROBE: usize = 4096;

/// One string in the bundle's string table.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HermesString {
    pub value: String,
    /// The code uses this string *as a name* (a function, property, variable
    /// or module name) rather than as data.
    pub identifier: bool,
    /// Stored as UTF-16 (it contained a non-ASCII character).
    pub utf16: bool,
}

/// One function in the bundle.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HermesFunction {
    /// Function name, when the file's layout is one this reader decodes.
    pub name: Option<String>,
    /// Declared parameter count.
    pub params: u32,
    /// Register slots the function needs.
    pub frame_size: u32,
    /// Bytes of bytecode.
    pub bytecode_size: u32,
    /// Offset of the function's bytecode in the file.
    pub offset: u32,
}

/// A Metro/CommonJS module and the function that implements it.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HermesModule {
    pub name: String,
    /// Index into [`HermesFile::functions`].
    pub function: u32,
}

/// Everything read from one Hermes bytecode file.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HermesFile {
    /// Bytecode format version (Hermes 0.11 ships 84, current RN ships 99).
    pub version: u32,
    /// SHA-1 of the JavaScript source, hex.
    pub source_hash: String,
    /// File length the header declares.
    pub file_length: u32,
    pub function_count: u32,
    pub string_count: u32,
    /// How many of the strings are identifiers.
    pub identifier_count: u32,
    /// Index of the top-level (`global`) function.
    pub global_code_index: u32,
    pub overflow_string_count: u32,
    /// Bytes of raw string storage.
    pub string_storage_size: u32,
    /// The string table. When a filter was given ([`scan`]) this holds only
    /// the strings that passed it; [`HermesFile::strings_filtered`] says so.
    pub strings: Vec<HermesString>,
    /// How many strings the table actually has (regardless of the filter).
    pub strings_seen: u32,
    pub strings_filtered: bool,
    /// Functions, when the function-header layout was recognised.
    pub functions: Vec<HermesFunction>,
    /// False when the function table could not be decoded for this version —
    /// the function names are still in [`HermesFile::strings`] as identifiers.
    pub functions_named: bool,
    /// Metro module names, when the file carries them.
    pub modules: Vec<HermesModule>,
    /// How many modules the header declares (0 when not locatable).
    pub module_count: u32,
    /// Honest notes about what was not read.
    pub notes: Vec<String>,
}

/// Is this the start of a Hermes bytecode file?
pub fn matches(b: &[u8]) -> bool {
    b.len() >= 8 && u64::from_le_bytes(b[..8].try_into().unwrap_or([0; 8])) == MAGIC
}

/// Read the file, keeping every string.
pub fn read(b: &[u8]) -> Result<HermesFile, String> {
    read_with(b, &mut |_| true)
}

/// Read the file, keeping only the strings `keep` accepts (the caller usually
/// filters by keyword so a 30 MB bundle does not have to be materialised).
/// Counts, functions and modules are unaffected.
pub fn scan(b: &[u8], keep: &mut dyn FnMut(&str) -> bool) -> Result<HermesFile, String> {
    read_with(b, keep)
}

/// Largest bundle read out of an archive.
pub const MAX_ARCHIVE_BUNDLE: u64 = 256 << 20;

/// Read the bundle at `path`: the file itself when its magic is Hermes, or the
/// first Hermes bundle inside a zip (an `.apk`'s `assets/index.android.bundle`,
/// an `.ipa`'s `main.jsbundle`). A React Native bundle is found by magic, never
/// by name alone, because `.bundle` folders are usually localisation data.
pub fn read_file(path: &std::path::Path) -> Result<HermesFile, String> {
    use std::io::Read;
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if matches(&bytes) {
        return read(&bytes);
    }
    if bytes.starts_with(b"PK\x03\x04") {
        let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
        let mut z = zip::ZipArchive::new(f).map_err(|e| e.to_string())?;
        let names: Vec<String> = z.file_names().flatten().map(|n| n.into_owned()).collect();
        for n in names {
            let lower = n.to_ascii_lowercase();
            if !(lower.ends_with(".bundle")
                || lower.ends_with(".jsbundle")
                || lower.ends_with(".hbc"))
            {
                continue;
            }
            let Ok(mut e) = z.by_name(&n) else { continue };
            if e.size() > MAX_ARCHIVE_BUNDLE {
                continue;
            }
            let mut b = Vec::with_capacity(e.size().min(1 << 20) as usize);
            if e.read_to_end(&mut b).is_err() {
                continue;
            }
            if matches(&b) {
                return read(&b).map_err(|e| format!("{n} in {}: {e}", path.display()));
            }
        }
        return Err(format!(
            "no React Native (Hermes) bundle inside {}",
            path.display()
        ));
    }
    Err(format!(
        "{} is not Hermes bytecode (React Native's index.android.bundle, \
         main.jsbundle or .hbc)",
        path.display()
    ))
}

struct Header {
    version: u32,
    file_length: u32,
    global_code_index: u32,
    function_count: u32,
    string_kind_count: u32,
    identifier_count: u32,
    string_count: u32,
    overflow_string_count: u32,
    string_storage_size: u32,
}

fn header(b: &[u8]) -> Result<Header, String> {
    if b.len() < HEADER_SIZE {
        return Err(format!(
            "too small for a Hermes header ({} bytes, need {HEADER_SIZE})",
            b.len()
        ));
    }
    if !matches(b) {
        return Err("not a Hermes bytecode file".into());
    }
    let h = Header {
        version: le32(b, 8).unwrap_or(0),
        file_length: le32(b, 32).unwrap_or(0),
        global_code_index: le32(b, 36).unwrap_or(0),
        function_count: le32(b, 40).unwrap_or(0),
        string_kind_count: le32(b, 44).unwrap_or(0),
        identifier_count: le32(b, 48).unwrap_or(0),
        string_count: le32(b, 52).unwrap_or(0),
        overflow_string_count: le32(b, 56).unwrap_or(0),
        string_storage_size: le32(b, 60).unwrap_or(0),
    };
    if h.function_count == 0 {
        return Err("the file declares no functions".into());
    }
    if (h.file_length as usize) > b.len() {
        return Err(format!(
            "truncated: the header says {} bytes, the file is {}",
            h.file_length,
            b.len()
        ));
    }
    Ok(h)
}

/// Where the string-kind, string and storage tables begin.
#[derive(Clone, Copy)]
struct Tables {
    kinds: usize,
    table: usize,
    overflow: usize,
    storage: usize,
}

/// The string-kind run-length encoding: one `u32` per entry, top bit kind, low
/// bits a repeat count. Requiring the counts to sum to `string_count` is what
/// pins the table position, so it is checked before any string is decoded.
fn kinds_ok(b: &[u8], at: usize, entries: u32, string_count: u32) -> bool {
    let mut total: u32 = 0;
    for i in 0..entries {
        let Some(w) = le32(b, at + 4 * i as usize) else {
            return false;
        };
        if w & 0x7fff_ffff == 0 {
            return false; // a run of zero strings is never emitted
        }
        total = total.saturating_add(w & 0x7fff_ffff);
        if total > string_count {
            return false;
        }
    }
    total == string_count
}

/// Decode one string-table entry. `None` when the entry does not fit the
/// storage blob or is not valid text.
fn string_at(b: &[u8], t: &Tables, size: u32, i: u32) -> Option<(String, bool)> {
    let w = le32(b, t.table.checked_add(4 * i as usize)?)?;
    let utf16 = w & 1 != 0;
    let mut offset = ((w >> 1) & 0x7f_ffff) as usize;
    let mut len = ((w >> 24) & 0xff) as usize;
    if len == 0xff {
        // Overflow entry: `offset` indexes the overflow table.
        let o = t.overflow.checked_add(offset.checked_mul(8)?)?;
        offset = le32(b, o)? as usize;
        len = le32(b, o + 4)? as usize;
    }
    // For UTF-16 the stored length counts code units, not bytes.
    let bytes = if utf16 { len.checked_mul(2)? } else { len };
    if bytes == 0 || offset.checked_add(bytes)? > size as usize {
        return None;
    }
    let raw = b.get(t.storage + offset..t.storage + offset + bytes)?;
    let mut s = if utf16 {
        let units: Vec<u16> = raw
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16(&units).ok()?
    } else {
        std::str::from_utf8(raw).ok()?.to_string()
    };
    if s.len() > MAX_STRING {
        s.truncate(MAX_STRING);
    }
    Some((s, utf16))
}

/// Validate a candidate table position: the kinds describe exactly
/// `string_count` strings and every entry decodes.
fn tables_at(b: &[u8], h: &Header, table: usize) -> Option<Tables> {
    if table < HEADER_SIZE || !table.is_multiple_of(4) {
        return None;
    }
    // The order after the file header is: function headers, string kinds,
    // identifier hashes, small string table, overflow table, string storage.
    let kinds = table.checked_sub(4 * (h.string_kind_count + h.identifier_count) as usize)?;
    if kinds < HEADER_SIZE {
        return None;
    }
    let overflow = table.checked_add(4 * h.string_count as usize)?;
    let storage = overflow.checked_add(8 * h.overflow_string_count as usize)?;
    if storage.checked_add(h.string_storage_size as usize)? > b.len() {
        return None;
    }
    if !kinds_ok(b, kinds, h.string_kind_count, h.string_count) {
        return None;
    }
    let t = Tables {
        kinds,
        table,
        overflow,
        storage,
    };
    // Every string must decode — the strongest signal that this is the table.
    for i in 0..h.string_count {
        string_at(b, &t, h.string_storage_size, i)?;
    }
    Some(t)
}

/// Find the string table and say whether the named (legacy) function layout
/// applies. Small function headers are 16 bytes up to about Hermes for RN 0.72
/// and 12 bytes after that; both positions are exact, so only two are tried.
/// If neither fits (a future layout) a bounded probe follows.
fn locate(b: &[u8], h: &Header) -> Option<(Tables, bool)> {
    // The counts are 4-aligned, so no padding sits between the segments.
    for (stride, legacy) in [(16usize, true), (12, false)] {
        let table = HEADER_SIZE
            + stride * h.function_count as usize
            + 4 * (h.string_kind_count + h.identifier_count) as usize;
        if let Some(t) = tables_at(b, h, table) {
            return Some((t, legacy));
        }
    }
    let end = b
        .len()
        .min(HEADER_SIZE + 64 * h.function_count as usize + 4096);
    let mut probes = 0usize;
    let mut p = HEADER_SIZE;
    while p + 4 <= end && probes < MAX_PROBE {
        if let Some(t) = tables_at(b, h, p) {
            return Some((t, false));
        }
        p += 4;
        probes += 1;
    }
    None
}

/// Identifier flags, one per string, from the run-length encoding.
fn kind_flags(b: &[u8], t: &Tables, h: &Header) -> Vec<bool> {
    let mut out = Vec::with_capacity(h.string_count.min(MAX_STRINGS as u32) as usize);
    for i in 0..h.string_kind_count {
        let Some(w) = le32(b, t.kinds + 4 * i as usize) else {
            break;
        };
        let identifier = w & 0x8000_0000 != 0;
        for _ in 0..(w & 0x7fff_ffff) {
            if out.len() as u32 >= h.string_count {
                break;
            }
            out.push(identifier);
        }
    }
    out
}

/// Function headers, on the versions whose layout is known: `offset:25 |
/// paramCount:7`, `bytecodeSize:15 | functionName:17`, `infoOffset:25 |
/// frameSize:7`, then environment size, the two cache indexes and the flags
/// byte. An entry whose `overflowed` flag is set points at a full 16-byte
/// `FunctionHeader` elsewhere.
///
/// Accepted only when *every* entry makes sense and the names are distinct, so
/// a version whose layout differs produces no functions rather than wrong ones.
fn functions(b: &[u8], h: &Header, strings: &[HermesString]) -> Option<Vec<HermesFunction>> {
    if h.function_count as usize > MAX_FUNCTIONS {
        return None;
    }
    let mut out = Vec::with_capacity(h.function_count as usize);
    let mut ids: Vec<u32> = Vec::with_capacity(h.function_count as usize);
    for i in 0..h.function_count as usize {
        let at = HEADER_SIZE + 16 * i;
        let (w0, w1, w2) = (le32(b, at)?, le32(b, at + 4)?, le32(b, at + 8)?);
        let flags = *b.get(at + 15)?;
        let mut offset = w0 & 0x01ff_ffff;
        let mut params = (w0 >> 25) & 0x7f;
        let mut size = w1 & 0x7fff;
        let mut name = (w1 >> 15) & 0x1ffff;
        let mut frame = (w2 >> 25) & 0x7f;
        if flags & 0x20 != 0 {
            // Overflowed: the small entry holds `(infoOffset << 16) | offset`
            // of a full header.
            let large = (((w2 & 0x01ff_ffff) as usize) << 16) | (w0 & 0xffff) as usize;
            offset = le32(b, large)? & 0x01ff_ffff;
            params = le32(b, large)?.wrapping_shr(25) & 0x7f;
            size = le32(b, large + 4)? & 0x7fff;
            name = le32(b, large + 4)?.wrapping_shr(15) & 0x1ffff;
            frame = le32(b, large + 8)?.wrapping_shr(25) & 0x7f;
        }
        if name >= h.string_count || size == 0 {
            return None;
        }
        if offset as usize + size as usize > h.file_length as usize {
            return None;
        }
        ids.push(name);
        out.push(HermesFunction {
            name: None,
            params,
            frame_size: frame,
            bytecode_size: size,
            offset,
        });
    }
    let names: Vec<String> = ids
        .iter()
        .map(|&id| string_of(b, h, strings, id))
        .collect::<Option<Vec<_>>>()?;
    let distinct = names.iter().collect::<std::collections::HashSet<_>>().len();
    if names.iter().any(String::is_empty) || (h.function_count > 1 && distinct < 2) {
        return None;
    }
    for (f, name) in out.iter_mut().zip(names) {
        f.name = Some(name);
    }
    Some(out)
}

/// A string-table entry by index: from the decoded table when it is complete,
/// otherwise read straight from the file (the table may have been filtered).
fn string_of(b: &[u8], h: &Header, strings: &[HermesString], id: u32) -> Option<String> {
    if strings.len() as u32 == h.string_count {
        return strings.get(id as usize).map(|s| s.value.clone());
    }
    let (t, _) = locate(b, h)?;
    string_at(b, &t, h.string_storage_size, id).map(|(s, _)| s)
}

/// The CommonJS module table (`{filename id → function index}`), for bundles
/// Metro built with module names. Its position depends on the sizes of the
/// literal buffers that precede it, which live in the header tail; the result
/// is accepted only when every pair makes sense.
fn modules(
    b: &[u8],
    h: &Header,
    t: &Tables,
    strings: &[HermesString],
) -> Option<Vec<HermesModule>> {
    let count = le32(b, 96)?;
    if count == 0 || count > MAX_FUNCTIONS as u32 || count > h.function_count {
        return None;
    }
    let mut p = t.storage + h.string_storage_size as usize;
    let mut skip = |bytes: u32| -> Option<()> {
        p = (p + 3) & !3;
        p = p.checked_add(bytes as usize)?;
        Some(())
    };
    skip(le32(b, 80)?)?; // array literal buffer
    skip(le32(b, 84)?)?; // object key buffer
    skip(le32(b, 88)?)?; // object value buffer
    skip(8u32.checked_mul(le32(b, 64)?)?)?; // bigint table
    skip(le32(b, 68)?)?; // bigint storage
    skip(8u32.checked_mul(le32(b, 72)?)?)?; // regexp table
    skip(le32(b, 76)?)?; // regexp storage
    p = (p + 3) & !3;
    if p.checked_add(8 * count as usize)? > b.len() {
        return None;
    }
    let mut out = Vec::with_capacity(count as usize);
    for i in 0..count as usize {
        let name_id = le32(b, p + 8 * i)?;
        let function = le32(b, p + 8 * i + 4)?;
        if name_id >= h.string_count || function >= h.function_count {
            return None;
        }
        let name = string_of(b, h, strings, name_id)?;
        if name.is_empty() {
            return None;
        }
        out.push(HermesModule { name, function });
    }
    Some(out)
}

fn read_with(b: &[u8], keep: &mut dyn FnMut(&str) -> bool) -> Result<HermesFile, String> {
    let h = header(b)?;
    let Some((t, legacy)) = locate(b, &h) else {
        return Err(
            "the string table could not be located (an unknown Hermes layout); nothing was read"
                .into(),
        );
    };
    let flags = kind_flags(b, &t, &h);
    let cap = h.string_count.min(MAX_STRINGS as u32);
    let mut strings = Vec::new();
    let mut filtered = false;
    for i in 0..cap {
        let Some((value, utf16)) = string_at(b, &t, h.string_storage_size, i) else {
            continue;
        };
        if !keep(&value) {
            filtered = true;
            continue;
        }
        strings.push(HermesString {
            value,
            identifier: flags.get(i as usize).copied().unwrap_or(false),
            utf16,
        });
    }
    let mut notes = Vec::new();
    if h.string_count > cap {
        notes.push(format!(
            "only the first {cap} of {} strings were read",
            h.string_count
        ));
    }
    let funcs = legacy.then(|| functions(b, &h, &strings)).flatten();
    if funcs.is_none() {
        notes.push(
            "this Hermes version stores function headers in a layout this reader does not \
             decode; the function and property names are still listed among the strings"
                .into(),
        );
    }
    let mods = modules(b, &h, &t, &strings).unwrap_or_default();
    let src = b.get(12..32).unwrap_or_default();
    let source_hash = src.iter().map(|x| format!("{x:02x}")).collect();
    let functions_named = funcs
        .as_ref()
        .is_some_and(|f| !f.is_empty() && f.iter().all(|f| f.name.is_some()));
    Ok(HermesFile {
        version: h.version,
        source_hash,
        file_length: h.file_length,
        function_count: h.function_count,
        string_count: h.string_count,
        identifier_count: h.identifier_count,
        global_code_index: h.global_code_index,
        overflow_string_count: h.overflow_string_count,
        string_storage_size: h.string_storage_size,
        strings,
        strings_seen: h.string_count,
        strings_filtered: filtered,
        functions: funcs.unwrap_or_default(),
        functions_named,
        module_count: mods.len() as u32,
        modules: mods,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/tests/fixtures/hermes/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap_or_else(|e| panic!("fixture {name}: {e}"))
    }

    #[test]
    fn magic_is_recognised() {
        assert_eq!(
            &MAGIC.to_le_bytes(),
            &[0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f]
        );
        assert!(matches(&fixture("engagement-v84.hbc")));
        assert!(!matches(b"\x7fELF"));
        assert!(!matches(&[]));
    }

    /// The whole string table of the React Native 0.70-era bundle, exactly as
    /// `hermesc -dump-bytecode` prints it.
    #[test]
    fn reads_every_string_of_a_v84_bundle() {
        let f = read(&fixture("engagement-v84.hbc")).expect("read");
        assert_eq!(f.version, 84);
        assert_eq!(f.function_count, 8);
        assert_eq!(f.string_count, 24);
        assert_eq!(f.identifier_count, 19);
        assert_eq!(f.strings.len(), 24);
        let values: Vec<&str> = f.strings.iter().map(|s| s.value.as_str()).collect();
        for want in [
            "reels_watch_time_ms",
            "reel_view_duration",
            "https://graph.instagram.com/v1/events",
            "sendAnalyticsEvent",
            "fetch",
        ] {
            assert!(values.contains(&want), "missing {want:?}");
        }
        // The kinds run-length encoding marks the last 19 as identifiers.
        assert_eq!(f.strings.iter().filter(|s| s.identifier).count(), 19);
        assert!(f.strings.iter().all(|s| !s.utf16));
    }

    /// A bundle from current Hermes (version 99): same string table, a
    /// different function-header layout.
    #[test]
    fn reads_a_modern_bundle() {
        let f = read(&fixture("engagement-v99.hbc")).expect("read");
        assert_eq!(f.version, 99);
        assert_eq!(f.string_count, 24);
        assert_eq!(f.identifier_count, 19);
        let values: Vec<&str> = f.strings.iter().map(|s| s.value.as_str()).collect();
        assert!(values.contains(&"reels_watch_time_ms"));
        assert!(values.contains(&"https://graph.instagram.com/v1/events"));
        // The layout is not decoded, so no functions — but never a wrong one.
        assert!(f.functions.is_empty());
        assert!(!f.functions_named);
        assert!(f.notes.iter().any(|n| n.contains("function headers")));
    }

    /// Function names, parameter counts and bytecode extents on the version
    /// whose layout is known; cross-checked against `hermesc -dump-bytecode`.
    #[test]
    fn names_the_functions_of_a_v84_bundle() {
        let f = read(&fixture("engagement-v84.hbc")).expect("read");
        assert!(f.functions_named);
        let names: Vec<&str> = f
            .functions
            .iter()
            .filter_map(|f| f.name.as_deref())
            .collect();
        assert_eq!(
            names,
            [
                "global",
                "measureWatchTime",
                "logEvent",
                "sendAnalyticsEvent",
                "nextReelAutoplay",
                "prefetchNextItem",
                "autoplayVideo",
                "batteryTelemetry",
            ]
        );
        let g = &f.functions[0];
        assert_eq!(g.params, 1);
        assert_eq!(g.bytecode_size, 169);
        assert_eq!(f.functions[2].params, 3);
        assert!(f.functions.iter().all(|f| f.bytecode_size > 0));
        let len = f.file_length as usize;
        assert!(
            f.functions
                .iter()
                .all(|f| f.offset as usize + f.bytecode_size as usize <= len)
        );
    }

    /// UTF-16 strings (a non-ASCII character) decode, surrogate pairs included.
    #[test]
    fn decodes_utf16_strings() {
        let f = read(&fixture("strings-v99.hbc")).expect("read");
        let s = |v: &str| f.strings.iter().find(|s| s.value == v);
        assert!(s("café_watch_time").is_some(), "utf16 without surrogate");
        assert!(s("reel_🎬_time").is_some(), "utf16 surrogate pair");
        assert!(s("日本 watch time").is_some(), "utf16 CJK");
        assert!(s("café_watch_time").unwrap().utf16);
        assert!(s("global").is_some() && !s("global").unwrap().utf16);
    }

    /// A filter keeps matching strings and still reports the real counts.
    #[test]
    fn filters_strings_and_keeps_the_counts() {
        let mut kept = Vec::new();
        let f = scan(&fixture("engagement-v99.hbc"), &mut |s| {
            if s.contains("watch") {
                kept.push(s.to_string());
            }
            s.contains("watch")
        })
        .expect("scan");
        assert_eq!(
            f.string_count, 24,
            "the count is the table's, not the filter's"
        );
        assert!(f.strings.len() < 24);
        assert!(f.strings_filtered);
        assert!(f.strings.iter().all(|s| s.value.contains("watch")));
        assert_eq!(
            f.strings
                .iter()
                .map(|s| s.value.as_str())
                .collect::<Vec<_>>(),
            kept
        );
    }

    /// Truncation, corruption and random input must not panic and must not
    /// invent a string table.
    #[test]
    fn hostile_input_is_safe() {
        let good = fixture("engagement-v84.hbc");
        for cut in [0, 1, 8, 100, 127, 200, 1295] {
            let _ = read(&good[..cut.min(good.len())]);
        }
        // A header that claims a huge file length is refused.
        let mut b = good.clone();
        b[32..36].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(read(&b).is_err());
        // A shattered header: still no panic, no bogus strings.
        for seed in 0..64u64 {
            let mut b = good.clone();
            let mut x = seed.wrapping_mul(2654435761).wrapping_add(1);
            for _ in 0..48 {
                x = x.wrapping_mul(1103515245).wrapping_add(12345);
                let i = (x as usize) % b.len();
                b[i] = (x >> 16) as u8;
            }
            let _ = read(&b);
        }
        // Version 0 (a format this reader has never seen) still gives no panic.
        let mut b = good.clone();
        b[8] = 0;
        let _ = read(&b);
    }

    #[test]
    fn reports_the_source_hash_and_counts() {
        let f = read(&fixture("engagement-v84.hbc")).expect("read");
        assert_eq!(f.source_hash, "397d564bddd6b53857809c25a71c096ba677aa29");
        assert_eq!(f.global_code_index, 0);
        assert_eq!(f.overflow_string_count, 0);
        assert_eq!(f.string_storage_size, 242);
        assert_eq!(f.strings_seen, 24);
        assert!(!f.strings_filtered);
    }

    /// `read_file` finds a bundle inside an archive by its magic, not by name,
    /// and refuses a file that is not bytecode with a useful message.
    #[test]
    fn reads_a_bundle_out_of_an_archive() {
        use std::io::Write;
        let bundle = fixture("engagement-v84.hbc");
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            let o = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            z.start_file("assets/index.android.bundle", o).expect("zip");
            z.write_all(&bundle).expect("zip");
            z.start_file("assets/splash.png", o).expect("zip");
            z.write_all(b"\x89PNG not bytecode").expect("zip");
            z.finish().expect("zip");
        }
        let dir = std::env::temp_dir().join(format!("drishti-hbc-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmp");
        let apk = dir.join("app.apk");
        std::fs::write(&apk, buf.into_inner()).expect("write");
        let f = read_file(&apk).expect("read from archive");
        assert_eq!(f.version, 84);
        assert!(f.functions_named);
        assert_eq!(f.string_count, 24);

        // A zip with nothing Hermes in it says so.
        let empty = dir.join("empty.apk");
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            z.start_file(
                "assets/logo.bundle",
                zip::write::SimpleFileOptions::default(),
            )
            .expect("zip");
            z.write_all(b"not bytecode").expect("zip");
            z.finish().expect("zip");
        }
        std::fs::write(&empty, buf.into_inner()).expect("write");
        assert!(read_file(&empty).unwrap_err().contains("no React Native"));

        let plain = dir.join("notes.txt");
        std::fs::write(&plain, b"hello").expect("write");
        assert!(
            read_file(&plain)
                .unwrap_err()
                .contains("not Hermes bytecode")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The overflow string table: when a string's length does not fit the 8-bit
    /// field (`0xFF` marker), `offset` indexes a second table with full `u32`
    /// offset/length. Built by hand because no small real bundle has one (a real
    /// 113 KB `hermesc` bundle with two 300+ byte strings is checked by hand in
    /// the fixture README).
    #[test]
    fn reads_a_string_from_the_overflow_table() {
        const BODY: usize = 300;
        let total = 160 + BODY;
        let mut b = vec![0u8; total];
        b[0..8].copy_from_slice(&MAGIC.to_le_bytes());
        b[8..12].copy_from_slice(&99u32.to_le_bytes());
        let put =
            |b: &mut Vec<u8>, at: usize, v: u32| b[at..at + 4].copy_from_slice(&v.to_le_bytes());
        put(&mut b, 32, total as u32); // fileLength
        put(&mut b, 40, 1); // functionCount
        put(&mut b, 44, 1); // stringKindCount
        put(&mut b, 48, 0); // identifierCount
        put(&mut b, 52, 1); // stringCount
        put(&mut b, 56, 1); // overflowStringCount
        put(&mut b, 60, BODY as u32); // stringStorageSize
        // One 16-byte function header: offset 200, 4 bytes of bytecode, name 0.
        put(&mut b, 128, 200);
        put(&mut b, 132, 4);
        // String kinds: one run of one plain string.
        put(&mut b, 144, 1);
        // Small string table: UTF-8, length 0xFF → overflow entry 0.
        put(&mut b, 148, 0xff00_0000);
        // Overflow table: offset 0, length 300.
        put(&mut b, 152, 0);
        put(&mut b, 156, BODY as u32);
        b[160..total].fill(b'A');

        let f = read(&b).expect("overflow string");
        assert_eq!(f.string_count, 1);
        assert_eq!(f.overflow_string_count, 1);
        assert_eq!(f.strings.len(), 1);
        assert_eq!(f.strings[0].value.len(), BODY);
        assert!(f.strings[0].value.bytes().all(|c| c == b'A'));
        assert!(!f.strings[0].identifier);

        // An overflow entry pointing outside the storage blob is refused
        // instead of yielding a truncated string.
        let mut bad = b.clone();
        put(&mut bad, 156, (BODY as u32) + 1);
        assert!(read(&bad).is_err());
    }
}
