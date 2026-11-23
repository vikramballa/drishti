//! Drishti bundle shredder (Phase A/B of the app-shredder path).
//!
//! Takes a whole application — a macOS/iOS `.app` directory or an `.ipa`
//! archive — and produces a structured [`BundleReport`]: identity, the main
//! Mach-O executable, embedded frameworks, app extensions, the third-party
//! SDKs it is built from, the platform capabilities it can use, and its URL
//! schemes. Each Mach-O it finds is handed to `drishti-loader`, so the whole
//! native engine lights up underneath.
//!
//! Nothing here executes the app. Archive entries are bounds-checked and
//! path-traversal entries are listed but never written to disk.
#![deny(unsafe_code)]

pub mod appmap;
pub mod archive;
pub mod attention;
pub mod axml;
pub mod libs;
pub mod native;
pub mod patch;
pub mod plist;
pub mod sdk;
pub mod sources;
pub mod vet;

use drishti_model::{Arch, Format, Platform};
use plist::Plist;
use sdk::{Capability, Sdk};
use serde::Serialize;
use std::io::{Cursor, Read};
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum BundleError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// The path is neither an app bundle directory nor a readable archive.
    #[error("not an app bundle: {0}")]
    NotABundle(String),
    /// A bundle was found but its Info.plist could not be read/parsed.
    #[error("no readable Info.plist in bundle")]
    NoInfoPlist,
    /// A patch operation failed (bad address, unreadable Mach-O, …).
    #[error("patch: {0}")]
    Patch(String),
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum BundleKind {
    MacApp,
    IosApp,
    Ipa,
    Apk,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct Executable {
    pub name: String,
    pub size: u64,
    pub format: Format,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub archs: Vec<Arch>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_stripped: Option<bool>,
    /// Count of linked libraries the Mach-O loader reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub linked_libraries: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Framework {
    pub name: String,
    /// Bundled inside the app (true) vs. referenced system framework (false).
    pub embedded: bool,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct BundleReport {
    pub source: String,
    pub kind: BundleKind,
    pub platform: Platform,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_os: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub executable: Option<Executable>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub frameworks: Vec<Framework>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sdks: Vec<Sdk>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<Capability>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub url_schemes: Vec<String>,
    /// Android manifest permissions (`uses-permission`), for APKs.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    pub resource_count: usize,
    pub total_size: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// The main Mach-O executable path for a `.app` bundle directory (macOS or
/// iOS layout), or the path itself when it is already a file. Returns `None`
/// for archives (.ipa): their executable must be extracted first. This is the
/// bridge from a shredded bundle to the code-reading engines (classes,
/// decompile).
pub fn main_executable(path: &Path) -> Option<PathBuf> {
    if path.is_file() {
        return Some(path.to_path_buf());
    }
    if !path.is_dir() {
        return None;
    }
    let (base, mac) = if path.join("Contents/Info.plist").is_file() {
        (path.join("Contents"), true)
    } else if path.join("Info.plist").is_file() {
        (path.to_path_buf(), false)
    } else {
        return None;
    };
    let info = Plist::parse(&std::fs::read(base.join("Info.plist")).ok()?)?;
    let exe = info.get_str("CFBundleExecutable")?;
    let p = if mac {
        base.join("MacOS").join(exe)
    } else {
        base.join(exe)
    };
    p.is_file().then_some(p)
}

/// Analyze any app bundle: a `.app` directory or an `.ipa`/zip archive.
pub fn analyze(path: &Path) -> Result<BundleReport, BundleError> {
    if path.is_dir() {
        analyze_dir(path)
    } else {
        let bytes = std::fs::read(path)?;
        match drishti_loader::detect(&bytes).format {
            Format::Apk => analyze_apk(path, &bytes),
            Format::Ipa | Format::Zip => analyze_archive(path, &bytes),
            _ => Err(BundleError::NotABundle(format!(
                "{} is a file, not an .app directory or .ipa archive",
                path.display()
            ))),
        }
    }
}

// ---- directory (.app) ----------------------------------------------------

fn analyze_dir(app: &Path) -> Result<BundleReport, BundleError> {
    // macOS layout keeps everything under Contents/; iOS extracted layout is flat.
    let (base, kind, platform) = if app.join("Contents/Info.plist").is_file() {
        (app.join("Contents"), BundleKind::MacApp, Platform::Macos)
    } else if app.join("Info.plist").is_file() {
        (app.to_path_buf(), BundleKind::IosApp, Platform::Ios)
    } else {
        return Err(BundleError::NotABundle(format!(
            "{} has no Info.plist",
            app.display()
        )));
    };

    let info_bytes = std::fs::read(base.join("Info.plist"))?;
    let info = Plist::parse(&info_bytes).ok_or(BundleError::NoInfoPlist)?;
    let mut warnings = Vec::new();

    let mut report = BundleReport {
        source: app.display().to_string(),
        kind,
        platform,
        bundle_id: info.get_str("CFBundleIdentifier").map(str::to_string),
        name: info
            .get_str("CFBundleDisplayName")
            .or_else(|| info.get_str("CFBundleName"))
            .map(str::to_string),
        version: info
            .get_str("CFBundleShortVersionString")
            .map(str::to_string),
        build: info.get_str("CFBundleVersion").map(str::to_string),
        min_os: min_os(&info),
        executable: None,
        frameworks: Vec::new(),
        extensions: Vec::new(),
        sdks: Vec::new(),
        capabilities: sdk::capabilities_from_info(&info),
        url_schemes: url_schemes(&info),
        permissions: Vec::new(),
        resource_count: 0,
        total_size: 0,
        warnings: Vec::new(),
    };

    // Main executable. macOS: Contents/MacOS/<exe>; iOS: <base>/<exe>.
    let mut sdk_names: Vec<String> = Vec::new();
    if let Some(exe_name) = info.get_str("CFBundleExecutable") {
        let exe_path = if kind == BundleKind::MacApp {
            base.join("MacOS").join(exe_name)
        } else {
            base.join(exe_name)
        };
        if exe_path.is_file() {
            report.executable = Some(analyze_executable(&exe_path, exe_name, &mut sdk_names));
        } else {
            warnings.push(format!("executable {exe_name} not found at expected path"));
        }
    }

    // Embedded frameworks / dylibs.
    let fw_dir = base.join("Frameworks");
    if fw_dir.is_dir() {
        for entry in read_dir_sorted(&fw_dir) {
            let name = file_name(&entry);
            let size = framework_size(&entry);
            sdk_names.push(name.clone());
            report.frameworks.push(Framework {
                name,
                embedded: true,
                size,
            });
        }
    }

    // App extensions (.appex).
    let plugins = base.join("PlugIns");
    if plugins.is_dir() {
        for entry in read_dir_sorted(&plugins) {
            if entry.extension().and_then(|e| e.to_str()) == Some("appex") {
                report.extensions.push(file_name(&entry));
            }
        }
    }

    report.sdks = sdk::detect_sdks(&sdk_names);
    let (count, size) = walk_count(app);
    report.resource_count = count;
    report.total_size = size;
    report.warnings = warnings;
    Ok(report)
}

/// Open a Mach-O with the loader to recover arch(es), strip state, link count.
fn analyze_executable(path: &Path, name: &str, sdk_names: &mut Vec<String>) -> Executable {
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let mut exe = Executable {
        name: name.to_string(),
        size,
        format: Format::Unknown,
        archs: Vec::new(),
        is_stripped: None,
        linked_libraries: None,
    };
    let Ok(blob) = drishti_loader::open(path) else {
        return exe;
    };
    let bytes: &[u8] = blob.as_ref().as_ref();
    exe.format = drishti_loader::detect(bytes).format;
    exe.archs = match exe.format {
        Format::MachoFat => drishti_loader::fat_slices(bytes)
            .into_iter()
            .map(|s| s.arch)
            .collect(),
        _ => Vec::new(),
    };
    if let Ok(img) = drishti_loader::load_image(blob.clone(), None) {
        if exe.archs.is_empty() {
            exe.archs.push(img.arch);
        }
        exe.is_stripped = Some(img.is_stripped);
        exe.linked_libraries = Some(img.libraries.len());
        // The main binary's own link table also feeds SDK detection
        // (statically linked SDKs show up here, not as separate frameworks).
        for lib in &img.libraries {
            sdk_names.push(lib.clone());
        }
    }
    exe
}

// ---- archive (.ipa / zip) ------------------------------------------------

fn analyze_archive(path: &Path, bytes: &[u8]) -> Result<BundleReport, BundleError> {
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| BundleError::NotABundle(format!("unreadable archive: {e}")))?;

    // Locate "Payload/<Name>.app/" — the iOS bundle root inside the ipa.
    let mut app_prefix: Option<String> = None;
    let mut names: Vec<(String, u64)> = Vec::new();
    for i in 0..zip.len() {
        let Ok(f) = zip.by_index(i) else { continue };
        let Ok(n) = f.name().map(|n| n.to_string()) else {
            continue;
        };
        names.push((n.clone(), f.size()));
        if app_prefix.is_none()
            && let Some(idx) = n.find(".app/")
        {
            app_prefix = Some(n[..idx + ".app/".len()].to_string());
        }
    }
    let Some(prefix) = app_prefix else {
        return Err(BundleError::NotABundle(
            "archive has no Payload/*.app (not an ipa)".into(),
        ));
    };

    let total_size: u64 = names.iter().map(|(_, s)| *s).sum();
    let resource_count = names
        .iter()
        .filter(|(n, _)| n.starts_with(&prefix) && !n.ends_with('/'))
        .count();

    // Read + parse the bundle Info.plist from inside the archive.
    let info_bytes =
        read_zip_entry(&mut zip, &format!("{prefix}Info.plist")).ok_or(BundleError::NoInfoPlist)?;
    let info = Plist::parse(&info_bytes).ok_or(BundleError::NoInfoPlist)?;

    let mut report = BundleReport {
        source: path.display().to_string(),
        kind: BundleKind::Ipa,
        platform: Platform::Ios,
        bundle_id: info.get_str("CFBundleIdentifier").map(str::to_string),
        name: info
            .get_str("CFBundleDisplayName")
            .or_else(|| info.get_str("CFBundleName"))
            .map(str::to_string),
        version: info
            .get_str("CFBundleShortVersionString")
            .map(str::to_string),
        build: info.get_str("CFBundleVersion").map(str::to_string),
        min_os: min_os(&info),
        executable: None,
        frameworks: Vec::new(),
        extensions: Vec::new(),
        sdks: Vec::new(),
        capabilities: sdk::capabilities_from_info(&info),
        url_schemes: url_schemes(&info),
        permissions: Vec::new(),
        resource_count,
        total_size,
        warnings: Vec::new(),
    };
    let mut warnings = Vec::new();
    let mut sdk_names: Vec<String> = Vec::new();

    // Main executable: detect format/arch from its header bytes in the zip.
    if let Some(exe_name) = info.get_str("CFBundleExecutable") {
        let exe_path = format!("{prefix}{exe_name}");
        let exe_size = names
            .iter()
            .find(|(n, _)| n == &exe_path)
            .map(|(_, s)| *s)
            .unwrap_or(0);
        if let Some(head) = read_zip_entry_capped(&mut zip, &exe_path, 1 << 20) {
            let format = drishti_loader::detect(&head).format;
            let archs = if format == Format::MachoFat {
                drishti_loader::fat_slices(&head)
                    .into_iter()
                    .map(|s| s.arch)
                    .collect()
            } else {
                Vec::new()
            };
            report.executable = Some(Executable {
                name: exe_name.to_string(),
                size: exe_size,
                format,
                archs,
                is_stripped: None, // needs full extraction; noted below
                linked_libraries: None,
            });
            warnings.push(
                "ipa executable analyzed from header only; run `drishti functions` on an \
                 extracted copy for strip state and functions"
                    .into(),
            );
        }
    }

    // Frameworks and extensions are top-level entries under the bundle.
    let fw_prefix = format!("{prefix}Frameworks/");
    let plug_prefix = format!("{prefix}PlugIns/");
    let mut seen_fw = std::collections::BTreeSet::new();
    let mut seen_ext = std::collections::BTreeSet::new();
    for (n, size) in &names {
        if let Some(rest) = n.strip_prefix(&fw_prefix)
            && let Some(top) = rest.split('/').next()
            && !top.is_empty()
            && seen_fw.insert(top.to_string())
        {
            sdk_names.push(top.to_string());
            report.frameworks.push(Framework {
                name: top.to_string(),
                embedded: true,
                size: *size,
            });
        } else if let Some(rest) = n.strip_prefix(&plug_prefix)
            && let Some(top) = rest.split('/').next()
            && top.ends_with(".appex")
            && seen_ext.insert(top.to_string())
        {
            report.extensions.push(top.to_string());
        }
    }

    report.sdks = sdk::detect_sdks(&sdk_names);
    report.warnings = warnings;
    Ok(report)
}

// ---- Android APK ---------------------------------------------------------

/// Shred an APK: identity and permissions from the manifest, the dex count,
/// and the native libraries as the code Drishti can analyse. The archive is
/// untrusted, so only listed entry names are read and no entry is written.
fn analyze_apk(path: &Path, bytes: &[u8]) -> Result<BundleReport, BundleError> {
    let mut zip = zip::ZipArchive::new(Cursor::new(bytes))
        .map_err(|e| BundleError::NotABundle(format!("unreadable archive: {e}")))?;
    let mut names: Vec<(String, u64)> = Vec::new();
    for i in 0..zip.len() {
        let Ok(f) = zip.by_index(i) else { continue };
        let Ok(n) = f.name().map(|n| n.to_string()) else {
            continue;
        };
        names.push((n, f.size()));
    }
    let manifest_bytes = read_zip_entry_capped(&mut zip, "AndroidManifest.xml", 1 << 24)
        .ok_or_else(|| BundleError::NotABundle("no AndroidManifest.xml in this archive".into()))?;
    // Real APKs carry binary AXML; a plain-text manifest (hand-built or
    // mislabelled archives) is a fallback so both give the same report.
    let elems = axml::parse(&manifest_bytes).unwrap_or_default();
    let text = if elems.is_empty() {
        text_manifest(&manifest_bytes)
    } else {
        None
    };
    let manifest = elems.iter().find(|e| e.name == "manifest");
    let mut permissions: Vec<String> = elems
        .iter()
        .filter(|e| e.name == "uses-permission")
        .filter_map(|e| e.attr("name"))
        .map(str::to_string)
        .collect();
    let mut schemes: Vec<String> = Vec::new();
    for e in elems.iter().filter(|e| e.name == "data") {
        if let Some(s) = e.attr("scheme")
            && !schemes.iter().any(|x| x == s)
        {
            schemes.push(s.to_string());
        }
    }
    if let Some(t) = &text {
        permissions = t.permissions.clone();
        schemes = t.schemes.clone();
    }
    let attr = |name: &str| -> Option<String> {
        manifest
            .and_then(|m| m.attr(name))
            .map(str::to_string)
            .or_else(|| text.as_ref().and_then(|t| t.attr(name)))
    };
    let dex_count = names
        .iter()
        .filter(|(n, _)| n.starts_with("classes") && n.ends_with(".dex") && !n.contains('/'))
        .count();
    let mut frameworks: Vec<Framework> = Vec::new();
    let mut main: Option<Executable> = None;
    for (n, size) in &names {
        if !(n.starts_with("lib/") && n.ends_with(".so")) {
            continue;
        }
        let abi = n.strip_prefix("lib/").and_then(|r| r.split('/').next());
        frameworks.push(Framework {
            name: format!(
                "{}{}",
                abi.map(|a| format!("{a}/")).unwrap_or_default(),
                n.rsplit('/').next().unwrap_or(n)
            ),
            embedded: true,
            size: *size,
        });
        // The largest 64-bit library is the natural "main" executable to open.
        if main.as_ref().is_none_or(|m| *size > m.size) {
            let head = read_zip_entry_capped(&mut zip, n, 1 << 20);
            let format = head
                .as_deref()
                .map(|b| drishti_loader::detect(b).format)
                .unwrap_or(Format::Unknown);
            main = Some(Executable {
                name: n.rsplit('/').next().unwrap_or(n).to_string(),
                size: *size,
                format,
                archs: Vec::new(),
                is_stripped: None,
                linked_libraries: None,
            });
        }
    }
    let total_size: u64 = names.iter().map(|(_, s)| *s).sum();
    let mut warnings = Vec::new();
    if dex_count > 0 {
        warnings.push(format!(
            "Android code: {dex_count} dex file(s). Open the app in Drishti to browse the Java sources."
        ));
    }
    Ok(BundleReport {
        source: path.display().to_string(),
        kind: BundleKind::Apk,
        platform: Platform::Android,
        bundle_id: attr("package"),
        name: attr("label"),
        version: attr("versionName"),
        build: attr("versionCode"),
        min_os: attr("minSdkVersion"),
        executable: main,
        frameworks,
        extensions: Vec::new(),
        sdks: Vec::new(),
        capabilities: Vec::new(),
        url_schemes: schemes,
        permissions,
        resource_count: names.iter().filter(|(n, _)| !n.ends_with('/')).count(),
        total_size,
        warnings,
    })
}

/// A plain-text Android manifest, reduced to the fields the report needs.
struct TextManifest {
    attrs: Vec<(String, String)>,
    permissions: Vec<String>,
    schemes: Vec<String>,
}

impl TextManifest {
    fn attr(&self, name: &str) -> Option<String> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.clone())
    }
}

/// Pull the attributes out of a tag's text: `name="value"`.
fn tag_attrs(seg: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = seg;
    while let Some(i) = rest.find('=') {
        let key = rest[..i]
            .trim()
            .rsplit(|c: char| c.is_whitespace() || c == '<')
            .next()
            .unwrap_or("")
            .trim();
        // Drop the `android:` / `xmlns:` namespace prefix so callers can match
        // plain attribute names.
        let key = key.rsplit(':').next().unwrap_or(key);
        let after = &rest[i + 1..];
        if let Some(q) = after.chars().next().filter(|c| *c == '"' || *c == '\'') {
            let end = after[1..].find(q).map(|e| e + 1);
            if let Some(e) = end {
                out.push((key.to_string(), after[1..e].to_string()));
                rest = &after[e + 1..];
                continue;
            }
        }
        rest = after;
    }
    out
}

/// Best-effort parse of a plain-text manifest. Returns `None` when the bytes
/// are not XML text (the binary case is handled by `axml::parse`).
fn text_manifest(b: &[u8]) -> Option<TextManifest> {
    let s = std::str::from_utf8(b).ok()?;
    if !s.contains("<manifest") {
        return None;
    }
    let mut attrs = Vec::new();
    let mut permissions = Vec::new();
    let mut schemes = Vec::new();
    for seg in s.split('<') {
        if seg.starts_with("manifest") {
            attrs = tag_attrs(seg);
        } else if seg.starts_with("application") {
            // The display label lives on <application>, not <manifest>.
            if !attrs.iter().any(|(k, _)| k == "label")
                && let Some((k, v)) = tag_attrs(seg).into_iter().find(|(k, _)| k == "label")
            {
                attrs.push((k, v));
            }
        } else if seg.starts_with("uses-permission") {
            if let Some((_, v)) = tag_attrs(seg).into_iter().find(|(k, _)| k == "name") {
                permissions.push(v);
            }
        } else if seg.starts_with("data")
            && let Some((_, v)) = tag_attrs(seg).into_iter().find(|(k, _)| k == "scheme")
            && !schemes.contains(&v)
        {
            schemes.push(v);
        }
    }
    Some(TextManifest {
        attrs,
        permissions,
        schemes,
    })
}

// ---- shared helpers ------------------------------------------------------

fn min_os(info: &Plist) -> Option<String> {
    info.get_str("MinimumOSVersion")
        .or_else(|| info.get_str("LSMinimumSystemVersion"))
        .map(str::to_string)
}

fn url_schemes(info: &Plist) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(types) = info.get("CFBundleURLTypes").and_then(Plist::as_array) {
        for t in types {
            if let Some(schemes) = t.get("CFBundleURLSchemes").and_then(Plist::as_array) {
                for s in schemes {
                    if let Some(s) = s.as_str() {
                        out.push(s.to_string());
                    }
                }
            }
        }
    }
    out
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn read_dir_sorted(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    v.sort();
    v
}

/// Size of a framework's Mach-O (its inner binary), or the dylib's own size.
fn framework_size(entry: &Path) -> u64 {
    if entry.is_file() {
        return std::fs::metadata(entry).map(|m| m.len()).unwrap_or(0);
    }
    // X.framework/X, or X.framework/Versions/A/X
    let stem = entry.file_stem().map(|s| s.to_os_string());
    if let Some(stem) = stem {
        for cand in [entry.join(&stem), entry.join("Versions/A").join(&stem)] {
            if let Ok(m) = std::fs::metadata(&cand) {
                return m.len();
            }
        }
    }
    0
}

/// Count files and sum their sizes under a directory (bounded).
fn walk_count(root: &Path) -> (usize, u64) {
    let mut count = 0usize;
    let mut size = 0u64;
    let mut stack = vec![root.to_path_buf()];
    const LIMIT: usize = 500_000;
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            match entry.file_type() {
                Ok(t) if t.is_dir() => stack.push(p),
                Ok(t) if t.is_file() => {
                    count += 1;
                    size += entry.metadata().map(|m| m.len()).unwrap_or(0);
                    if count >= LIMIT {
                        return (count, size);
                    }
                }
                _ => {}
            }
        }
    }
    (count, size)
}

fn read_zip_entry<R: Read + std::io::Seek>(
    zip: &mut zip::ZipArchive<R>,
    name: &str,
) -> Option<Vec<u8>> {
    read_zip_entry_capped(zip, name, usize::MAX)
}

fn read_zip_entry_capped<R: Read + std::io::Seek>(
    zip: &mut zip::ZipArchive<R>,
    name: &str,
    cap: usize,
) -> Option<Vec<u8>> {
    let f = zip.by_name(name).ok()?;
    let mut buf = Vec::new();
    f.take(cap as u64).read_to_end(&mut buf).ok()?;
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_plain_file() {
        let dir = std::env::temp_dir().join("drishti-bundle-test-plain");
        let _ = std::fs::write(&dir, b"not a bundle");
        let err = analyze(&dir).unwrap_err();
        assert!(matches!(err, BundleError::NotABundle(_)));
        let _ = std::fs::remove_file(&dir);
    }
}
