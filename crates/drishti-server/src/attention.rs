//! Attention map (server side): find the code in an app that implements
//! engagement mechanics and attention measurement, then explain what a chosen
//! function calculates.
//!
//! - `GET /binaries/{sha}/attention` scans the app the file belongs to (main
//!   executable + embedded frameworks of a `.app`, the code inside an `.ipa`,
//!   or the DEX/native code of an Android `.apk`/`.xapk`) in the background
//!   and caches the report (`drishti_bundle::attention`).
//! - `GET /binaries/{sha}/attention/explain` explains one function: native
//!   ARM64 code through `drishti_disasm::explain` (named with the class
//!   metadata saved during the scan), Java through JADX `--single-class`.
//! - `GET /binaries/{sha}/attention/class` lists one class's methods and
//!   instance variables.
//!
//! External engines (radare2, JADX) run only through `tools::run` (sandbox).
//! Nothing from the app is executed.

use crate::api::{R, bad, not_found, valid_sha};
use crate::state::Shared;
use crate::tools::{self, classes};
use axum::Json;
use axum::extract::{Path as AxPath, Query, State};
use drishti_bundle::attention::{Collector, Evidence, FileRef, Kind, Report, text_runs};
use drishti_disasm::explain::{self, Hints};
use drishti_model::{Arch, Format};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};

/// Bump when the report shape or catalogue changes (invalidates caches).
pub const VERSION: &str = "attention-4";
/// Classes with more members than this are too general to count all their
/// members as evidence of the mechanic their name matches.
const MAX_MEMBERS: usize = 80;
/// Most frameworks scanned in one app, and their total size.
const MAX_FRAMEWORKS: usize = 48;
const MAX_TOTAL: u64 = 4 << 30;
/// Largest single zip entry (DEX, nested APK, .so) read into memory.
const MAX_ENTRY: u64 = 512 << 20;

/// A code file to scan.
#[derive(Debug, Clone)]
struct Target {
    abs: PathBuf,
    rel: String,
    kind: &'static str,
    size: u64,
}

fn file_size(p: &Path) -> u64 {
    std::fs::metadata(p).map(|m| m.len()).unwrap_or(0)
}

/// The `.app` folder a file is inside.
pub(crate) fn app_root(p: &Path) -> Option<PathBuf> {
    p.ancestors()
        .find(|a| {
            a.extension().and_then(|e| e.to_str()) == Some("app")
                && (a.join("Contents/Info.plist").is_file() || a.join("Info.plist").is_file())
        })
        .map(Path::to_path_buf)
}

/// Executable of a `.framework` folder (follows `Versions/Current`).
fn framework_exe(fw: &Path) -> Option<PathBuf> {
    let stem = fw.file_stem()?.to_str()?;
    [fw.join(stem), fw.join("Versions/Current").join(stem)]
        .into_iter()
        .find(|p| p.is_file())
        .and_then(|p| std::fs::canonicalize(p).ok())
}

/// React Native bundles inside an app folder — iOS keeps the JavaScript in
/// `main.jsbundle` (a `.bundle` or `.hbc` is also seen). A `.bundle` folder is
/// usually localisation data, so the magic bytes decide, not the name.
pub(crate) fn hermes_in_dir(root: &Path, depth: u8) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir(root) else {
        return out;
    };
    let mut items: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    items.sort();
    for p in items {
        if out.len() >= 8 {
            break;
        }
        if p.is_dir() {
            if depth > 0 {
                out.extend(hermes_in_dir(&p, depth - 1));
            }
            continue;
        }
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !(name.ends_with(".jsbundle") || name.ends_with(".bundle") || name.ends_with(".hbc")) {
            continue;
        }
        // Only the magic matters; two `.bundle` folders in an app are not
        // bytecode, and a 30 MB bundle must not be read just to check.
        let mut head = [0u8; 8];
        let ok = std::fs::File::open(&p)
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut head))
            .is_ok();
        if ok && drishti_loader::hermes::matches(&head) {
            out.push(p);
        }
    }
    out
}

/// Mach-O files of an app: the main executable, then embedded frameworks
/// and dylibs.
fn app_targets(input: &Path) -> Vec<Target> {
    let mut out = Vec::new();
    let root = app_root(input);
    let main = root
        .as_deref()
        .and_then(drishti_bundle::main_executable)
        .unwrap_or_else(|| input.to_path_buf());
    let rel = |p: &Path| -> String {
        root.as_deref()
            .and_then(|r| p.strip_prefix(r).ok())
            .map(|r| r.display().to_string())
            .unwrap_or_else(|| {
                p.file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            })
    };
    out.push(Target {
        rel: rel(&main),
        size: file_size(&main),
        abs: main.clone(),
        kind: "macho",
    });
    if main != input && input.is_file() {
        // The opened file itself (e.g. a framework) comes first.
        out.insert(
            0,
            Target {
                rel: rel(input),
                size: file_size(input),
                abs: input.to_path_buf(),
                kind: "macho",
            },
        );
    }
    let Some(root) = root.as_deref() else {
        return out;
    };
    let mut total: u64 = out.iter().map(|t| t.size).sum();
    for dir in [root.join("Contents/Frameworks"), root.join("Frameworks")] {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut items: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        items.sort();
        for p in items {
            if out.len() > MAX_FRAMEWORKS {
                break;
            }
            let exe = match p.extension().and_then(|e| e.to_str()) {
                Some("framework") => framework_exe(&p),
                Some("dylib") if p.is_file() => Some(p.clone()),
                _ => None,
            };
            let Some(exe) = exe else { continue };
            if out.iter().any(|t| t.abs == exe) {
                continue;
            }
            let size = file_size(&exe);
            if total + size > MAX_TOTAL {
                break;
            }
            total += size;
            out.push(Target {
                rel: rel(&p).trim_end_matches('/').to_string(),
                abs: exe,
                kind: "macho",
                size,
            });
        }
    }
    // React Native: iOS keeps the JavaScript bundle in the app (main.jsbundle).
    for p in hermes_in_dir(root, 2) {
        if out.iter().any(|t| t.abs == p) {
            continue;
        }
        let size = file_size(&p);
        if total + size > MAX_TOTAL {
            break;
        }
        total += size;
        out.push(Target {
            rel: rel(&p),
            abs: p,
            kind: "hermes",
            size,
        });
    }
    out
}

/// Extract the main executable and framework executables of an `.ipa` into
/// `dir` (the code must be on disk for the class dump).
fn ipa_targets(ipa: &Path, dir: &Path) -> Result<Vec<Target>, String> {
    let f = std::fs::File::open(ipa).map_err(|e| e.to_string())?;
    let mut z = zip::ZipArchive::new(f).map_err(|e| e.to_string())?;
    let names: Vec<String> = z.file_names().flatten().map(|n| n.into_owned()).collect();
    let re_main =
        regex::Regex::new(r"^Payload/([^/]+)\.app/([^/]+)$").map_err(|e| e.to_string())?;
    let re_fw = regex::Regex::new(r"^Payload/[^/]+\.app/Frameworks/([^/]+)\.framework/([^/]+)$")
        .map_err(|e| e.to_string())?;
    // React Native bundles inside the app (`main.jsbundle`, a `.bundle`, `.hbc`).
    let re_bundle =
        regex::Regex::new(r"^Payload/[^/]+\.app/(?:[^/]+/)*[^/]+\.(?:jsbundle|bundle|hbc)$")
            .map_err(|e| e.to_string())?;
    let mut picks: Vec<(String, String)> = Vec::new();
    let mut bundles: Vec<(String, String)> = Vec::new();
    for n in &names {
        if let Some(c) = re_main.captures(n)
            && c[1] == c[2]
        {
            picks.insert(0, (n.clone(), c[1].to_string()));
        } else if let Some(c) = re_fw.captures(n)
            && c[1] == c[2]
        {
            picks.push((n.clone(), format!("Frameworks/{}.framework", &c[1])));
        } else if re_bundle.is_match(n) {
            bundles.push((n.clone(), n.trim_start_matches("Payload/").to_string()));
        }
    }
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut total = 0u64;
    for (i, (entry, rel)) in picks.into_iter().take(MAX_FRAMEWORKS).enumerate() {
        let Ok(mut e) = z.by_name(&entry) else {
            continue;
        };
        if e.size() > MAX_ENTRY || total + e.size() > MAX_TOTAL {
            continue;
        }
        total += e.size();
        let dst = dir.join(format!("{i}.bin"));
        let mut w = std::fs::File::create(&dst).map_err(|e| e.to_string())?;
        std::io::copy(&mut e, &mut w).map_err(|e| e.to_string())?;
        out.push(Target {
            size: file_size(&dst),
            abs: dst,
            rel,
            kind: "macho",
        });
    }
    if out.is_empty() {
        return Err("no app executable found in this .ipa".into());
    }
    // The JavaScript bundle, when it is Hermes bytecode (a `.bundle` folder or
    // an asset is not).
    for (i, (entry, rel)) in bundles.into_iter().take(4).enumerate() {
        let Ok(mut e) = z.by_name(&entry) else {
            continue;
        };
        if e.size() > MAX_ENTRY || total + e.size() > MAX_TOTAL {
            continue;
        }
        total += e.size();
        let dst = dir.join(format!("b{i}.bundle"));
        let mut w = std::fs::File::create(&dst).map_err(|e| e.to_string())?;
        std::io::copy(&mut e, &mut w).map_err(|e| e.to_string())?;
        let mut head = [0u8; 8];
        let ok = std::fs::File::open(&dst)
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut head))
            .is_ok();
        let size = file_size(&dst);
        if ok && drishti_loader::hermes::matches(&head) {
            out.push(Target {
                size,
                abs: dst,
                rel,
                kind: "hermes",
            });
        } else {
            let _ = std::fs::remove_file(&dst);
        }
    }
    Ok(out)
}

fn targets(input: &Path, format: Format, work: &Path) -> Result<Vec<Target>, String> {
    let name = input
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let ext = input
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    match format {
        Format::Macho | Format::MachoFat => Ok(app_targets(input)),
        Format::Ipa => ipa_targets(input, &work.join("ipa")),
        Format::Apk | Format::Jar => Ok(vec![Target {
            abs: input.to_path_buf(),
            rel: name,
            kind: "apk",
            size: file_size(input),
        }]),
        Format::Zip if matches!(ext.as_str(), "xapk" | "apkm" | "apks") => Ok(vec![Target {
            abs: input.to_path_buf(),
            rel: name,
            kind: "apk",
            size: file_size(input),
        }]),
        Format::Zip if ext == "ipa" => ipa_targets(input, &work.join("ipa")),
        Format::Dex => Ok(vec![Target {
            abs: input.to_path_buf(),
            rel: name,
            kind: "dex",
            size: file_size(input),
        }]),
        Format::Hermes => Ok(vec![Target {
            abs: input.to_path_buf(),
            rel: name,
            kind: "hermes",
            size: file_size(input),
        }]),
        Format::Elf => Ok(vec![Target {
            abs: input.to_path_buf(),
            rel: name,
            kind: "elf",
            size: file_size(input),
        }]),
        other => Err(format!(
            "the attention map reads apps: a Mac/iPhone app (.app, .ipa, Mach-O) or an Android app (.apk, .xapk, .dex, or a React Native bundle); this file is {other:?}"
        )),
    }
}

// ---- native (Mach-O) ---------------------------------------------------------

/// One saved field: (name, kind, byte offset, declared type, address of
/// its `__objc_ivar` offset variable or 0).
pub(crate) type SavedField = (String, String, Option<u64>, Option<String>, u64);

/// Method/ivar/field names saved per Mach-O for later explanations.
#[derive(Debug, Default, serde::Serialize, Deserialize)]
pub(crate) struct SavedHints {
    /// (address, "Class selector")
    pub(crate) m: Vec<(u64, String)>,
    /// (ivar offset-variable address, ivar name)
    pub(crate) i: Vec<(u64, String)>,
    /// class → fields
    pub(crate) c: HashMap<String, Vec<SavedField>>,
}

fn hints_path(work: &Path, idx: u32) -> PathBuf {
    work.join(format!("f{idx}.hints.json"))
}

fn feed_classes(col: &mut Collector, idx: u32, dump: &classes::ClassDump) -> SavedHints {
    let mut h = SavedHints::default();
    for c in &dump.classes {
        col.scanned.classes += 1;
        col.add(Evidence::new(Kind::Class, c.name.clone(), idx));
        // A class named for a mechanic: all its members are its code.
        let cm = if c.methods.len() + c.fields.len() <= MAX_MEMBERS {
            col.class_mechanics(Kind::Class, &c.name, idx)
        } else {
            Vec::new()
        };
        for m in &c.methods {
            col.scanned.methods += 1;
            if m.addr != 0 {
                h.m.push((m.addr, format!("{} {}", c.name, m.name)));
            }
            let mut e = Evidence::new(Kind::Method, m.name.clone(), idx).owner(c.name.clone());
            if m.addr != 0 {
                e = e.addr(m.addr);
            }
            if m.name != ".cxx_destruct" && m.name != "dealloc" && m.name != ".cxx_construct" {
                col.add_member(e, &cm);
            }
        }
        let mut fs = Vec::new();
        for f in &c.fields {
            col.scanned.fields += 1;
            if f.addr != 0 && f.kind == "var" {
                h.i.push((f.addr, f.name.clone()));
            }
            fs.push((
                f.name.clone(),
                f.kind.clone(),
                f.offset,
                f.ty.clone(),
                f.addr,
            ));
            col.add_member(
                Evidence::new(Kind::Field, f.name.clone(), idx)
                    .owner(c.name.clone())
                    .ty(f.ty.clone()),
                &cm,
            );
        }
        col.keep_class(drishti_bundle::appmap::ClassIn {
            file: idx,
            name: c.name.clone(),
            methods: c.methods.iter().map(|m| (m.name.clone(), m.addr)).collect(),
            fields: c
                .fields
                .iter()
                .map(|f| (f.name.clone(), f.ty.clone()))
                .collect(),
            java: false,
            superclass: c.super_name.clone(),
        });
        if !fs.is_empty() {
            h.c.insert(c.name.clone(), fs);
        }
    }
    h
}

/// Count how often the code uses each method and instance variable found
/// as evidence in file `idx` (for ranking: used code first).
fn attach_uses(col: &mut Collector, idx: u32, img: &drishti_loader::Image, h: &SavedHints) {
    let names = drishti_loader::objc::Names::new(img);
    // Evidence → (ivar offset variable | selector + implementation).
    let mut offvar: HashMap<(String, String), u64> = HashMap::new();
    for (cls, fs) in &h.c {
        for f in fs {
            if f.4 != 0 {
                offvar.insert((cls.clone(), f.0.clone()), f.4);
            }
        }
    }
    let (mut ivars, mut sels, mut imps) =
        (Vec::new(), std::collections::HashSet::new(), Vec::new());
    for e in col.evidence_mut(idx) {
        let owner = e.owner.clone().unwrap_or_default();
        match e.kind {
            Kind::Field => {
                if let Some(a) = offvar.get(&(owner, e.name.clone())) {
                    ivars.push(*a);
                } else {
                    // A property: its getter is the use.
                    sels.insert(e.name.clone());
                }
            }
            Kind::Method => {
                sels.insert(e.name.clone());
                if let Some(a) = e.addr {
                    imps.push(a);
                }
            }
            _ => {}
        }
    }
    if ivars.is_empty() && sels.is_empty() {
        return;
    }
    let counts = crate::uses::count_uses(img, &names, &ivars, &sels, &imps);
    // A selector implemented by many classes (`init`, `count`) is sent to
    // all of them: its count says nothing about this class.
    let mut implementers: HashMap<&str, u32> = HashMap::new();
    for (_, n) in &h.m {
        if let Some((_, sel)) = n.split_once(' ') {
            *implementers.entry(sel).or_default() += 1;
        }
    }
    let specific = |sel: &str| implementers.get(sel).copied().unwrap_or(0) <= 2;
    for e in col.evidence_mut(idx) {
        let owner = e.owner.clone().unwrap_or_default();
        e.uses = match e.kind {
            // Ivars of classes with a fixed layout are reached at a constant
            // offset, without their offset variable: 0 means "not counted".
            Kind::Field => match offvar.get(&(owner, e.name.clone())) {
                Some(a) => counts.ivars.get(a).copied().filter(|&n| n > 0),
                None if specific(&e.name) => counts.selectors.get(&e.name).copied(),
                None => None,
            },
            Kind::Method => {
                let direct = e
                    .addr
                    .and_then(|a| counts.imps.get(&a))
                    .copied()
                    .unwrap_or(0);
                if specific(&e.name) {
                    let by_sel = counts.selectors.get(&e.name).copied().unwrap_or(0);
                    Some(by_sel + direct)
                } else {
                    (direct > 0).then_some(direct)
                }
            }
            _ => None,
        };
    }
}

/// Text in a Mach-O's string sections (event names, keys, Swift field names).
fn feed_macho_strings(col: &mut Collector, idx: u32, img: &drishti_loader::Image) {
    let bytes = img.bytes();
    for s in &img.sections {
        let sect = s.name.rsplit(',').next().unwrap_or("");
        if !matches!(
            sect,
            "__cstring" | "__swift5_reflstr" | "__oslogstring" | "__const_cstr"
        ) || s.file_size == 0
        {
            continue;
        }
        let (o, n) = (s.file_offset as usize, s.file_size as usize);
        let Some(b) = bytes.get(o..o.saturating_add(n)) else {
            continue;
        };
        let mut found = Vec::new();
        text_runs(b, |t| {
            if !col.matcher().matches(t).is_empty() {
                found.push(t.to_string());
            }
            col.scanned.strings += 1;
        });
        for t in found {
            col.add(Evidence::new(Kind::String, t, idx));
        }
    }
}

/// Encrypted?, and the image for strings (arm64 slice preferred).
fn open_macho(p: &Path) -> Result<drishti_loader::Image, String> {
    let blob = drishti_loader::open(p).map_err(|e| e.to_string())?;
    drishti_loader::load_image(blob.clone(), Some(Arch::Aarch64))
        .or_else(|_| drishti_loader::load_image(blob, None))
        .map_err(|e| e.to_string())
}

// ---- Android -----------------------------------------------------------------

fn feed_dex(col: &mut Collector, idx: u32, b: &[u8]) {
    let m = drishti_bundle::attention::Matcher::new();
    let scan = drishti_loader::dex::scan(b, &mut |s| !m.matches(s).is_empty());
    for c in &scan.classes {
        col.scanned.classes += 1;
        col.add(Evidence::new(Kind::JavaClass, c.name.clone(), idx));
        let cm = if c.methods.len() + c.fields.len() <= MAX_MEMBERS {
            col.class_mechanics(Kind::JavaClass, &c.name, idx)
        } else {
            Vec::new()
        };
        for (i, mname) in c.methods.iter().enumerate() {
            col.scanned.methods += 1;
            if mname.starts_with('<') {
                continue;
            }
            let mut e = Evidence::new(Kind::JavaMethod, mname.clone(), idx).owner(c.name.clone());
            e.uses = c.method_uses.get(i).copied();
            col.add_member(e, &cm);
        }
        for (i, f) in c.fields.iter().enumerate() {
            col.scanned.fields += 1;
            let mut e = Evidence::new(Kind::JavaField, f.clone(), idx).owner(c.name.clone());
            e.uses = c.field_uses.get(i).copied();
            col.add_member(e, &cm);
        }
        col.keep_class(drishti_bundle::appmap::ClassIn {
            file: idx,
            name: c.name.clone(),
            methods: c.methods.iter().map(|m| (m.clone(), 0)).collect(),
            fields: c.fields.iter().map(|f| (f.clone(), None)).collect(),
            java: true,
            superclass: None,
        });
    }
    for u in scan.string_uses {
        col.scanned.strings += 1;
        col.add(
            Evidence::new(Kind::JavaString, u.string, idx)
                .owner(u.class)
                .method(u.method),
        );
    }
}

fn feed_so(col: &mut Collector, idx: u32, b: &[u8]) {
    let mut found = Vec::new();
    text_runs(b, |t| {
        if !col.matcher().matches(t).is_empty() {
            found.push(t.to_string());
        }
        col.scanned.strings += 1;
    });
    for t in found {
        col.add(Evidence::new(Kind::String, t, idx));
    }
}

/// A React Native bundle (Hermes bytecode): its string table holds the app's
/// analytics event names, remote-config keys, URLs, and the identifiers of
/// every function, property and module the JavaScript uses. On a stripped or
/// obfuscated native app this bundle is often the only readable surface left,
/// so it is fed like any other app text.
fn feed_hermes(col: &mut Collector, idx: u32, b: &[u8]) {
    let m = drishti_bundle::attention::Matcher::new();
    let f = match drishti_loader::hermes::scan(b, &mut |s| !m.matches(s).is_empty()) {
        Ok(f) => f,
        Err(e) => {
            col.files[idx as usize].note = Some(format!("Hermes bytecode could not be read: {e}"));
            return;
        }
    };
    let path = col.files[idx as usize].path.clone();
    for s in &f.strings {
        col.scanned.strings += 1;
        col.add(Evidence::new(Kind::String, s.value.clone(), idx));
    }
    col.files[idx as usize].note = Some(format!(
        "Hermes bytecode v{} · {} strings ({} identifiers) of {} · {} functions",
        f.version,
        f.strings.len(),
        f.strings.iter().filter(|s| s.identifier).count(),
        f.string_count,
        f.function_count
    ));
    for note in &f.notes {
        col.notes.push(format!("{path}: {note}."));
    }
}

/// Screens, services, receivers and providers declared in an Android
/// manifest — the ways the system starts an app.
fn manifest_components(col: &mut Collector, b: &[u8]) {
    let Some(m) = drishti_bundle::axml::parse(b) else {
        return;
    };
    let pkg = m
        .first()
        .and_then(|e| e.attr("package"))
        .unwrap_or("")
        .to_string();
    let full = |n: &str| -> String {
        if n.starts_with('.') {
            format!("{pkg}{n}")
        } else if !n.contains('.') && !pkg.is_empty() {
            format!("{pkg}.{n}")
        } else {
            n.to_string()
        }
    };
    for (i, e) in m.iter().enumerate() {
        let kind = match e.name.as_str() {
            "application" | "activity" | "activity-alias" | "service" | "receiver" | "provider" => {
                if e.name == "activity-alias" {
                    "activity"
                } else {
                    e.name.as_str()
                }
            }
            _ => continue,
        };
        let Some(name) = e.attr("name").or(e.attr("targetActivity")) else {
            continue;
        };
        let launcher = m[i + 1..]
            .iter()
            .take_while(|c| c.depth > e.depth)
            .any(|c| {
                c.name == "category" && c.attr("name") == Some("android.intent.category.LAUNCHER")
            });
        if col.components.len() < 2000 {
            col.components
                .push((kind.to_string(), full(name), launcher));
        }
    }
    // The launcher screen first.
    col.components.sort_by_key(|c| (c.0 != "application", !c.2));
}

/// Scan an APK (or an `.xapk`/`.apkm` bundle of split APKs).
fn scan_apk(col: &mut Collector, apk_idx: u32, path: &Path, depth: u8) -> Result<(), String> {
    let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut z = zip::ZipArchive::new(f).map_err(|e| e.to_string())?;
    scan_zip(col, apk_idx, &mut z, "", depth)
}

fn scan_zip<Rd: std::io::Read + std::io::Seek>(
    col: &mut Collector,
    apk_idx: u32,
    z: &mut zip::ZipArchive<Rd>,
    prefix: &str,
    depth: u8,
) -> Result<(), String> {
    let names: Vec<String> = z.file_names().flatten().map(|n| n.into_owned()).collect();
    let mut any = false;
    let mut packed_dex = false;
    for n in names {
        let lower = n.to_ascii_lowercase();
        let is_dex = lower.ends_with(".dex");
        let is_so = lower.ends_with(".so")
            && (lower.contains("arm64") || lower.contains("lib/"))
            && !lower.contains("armeabi-v7a")
            && !lower.contains("x86");
        let is_apk = lower.ends_with(".apk") && depth == 0;
        // A React Native bundle (`assets/index.android.bundle`).
        let is_hermes =
            lower.ends_with(".bundle") || lower.ends_with(".jsbundle") || lower.ends_with(".hbc");
        if n == "AndroidManifest.xml" && col.components.is_empty() {
            if let Ok(mut e) = z.by_name(&n) {
                let mut b = Vec::new();
                if e.size() < (16 << 20) && e.read_to_end(&mut b).is_ok() {
                    manifest_components(col, &b);
                }
            }
            continue;
        }
        if lower.contains("secondary-program-dex")
            || lower.ends_with(".dex.jar.xzs")
            || lower.ends_with(".spk.zst")
        {
            packed_dex = true;
        }
        if !(is_dex || is_so || is_apk || is_hermes) {
            continue;
        }
        let Ok(mut e) = z.by_name(&n) else { continue };
        if e.size() > MAX_ENTRY {
            continue;
        }
        let mut b = Vec::with_capacity(e.size() as usize);
        if e.read_to_end(&mut b).is_err() {
            continue;
        }
        drop(e);
        let rel = format!("{prefix}{n}");
        if is_apk {
            let mut inner =
                zip::ZipArchive::new(std::io::Cursor::new(b)).map_err(|e| e.to_string())?;
            scan_zip(col, apk_idx, &mut inner, &format!("{rel}!/"), depth + 1)?;
            any = true;
            continue;
        }
        // A `.bundle` entry is only a Hermes bundle when its magic says so;
        // anything else is treated as raw text like a `.so`.
        let hermes = is_hermes && drishti_loader::hermes::matches(&b);
        let idx = col.file(FileRef {
            path: rel,
            kind: if hermes {
                "hermes"
            } else if is_dex {
                "dex"
            } else {
                "elf"
            }
            .into(),
            size: b.len() as u64,
            note: None,
        });
        if hermes {
            feed_hermes(col, idx, &b);
        } else if is_dex {
            feed_dex(col, idx, &b);
        } else {
            feed_so(col, idx, &b);
        }
        any = true;
    }
    let _ = apk_idx;
    if packed_dex {
        col.notes.push("Part of this app's Java code is shipped compressed in a custom format (Meta \"superpack\"/secondary dex) that is unpacked on the device; only the standard DEX files were read.".into());
    }
    if !any && depth == 0 {
        return Err("no DEX code found in this archive".into());
    }
    Ok(())
}

// ---- scan --------------------------------------------------------------------

/// The app's name for the verdict: its `.app` folder, else the file name.
fn app_display_name(input: &Path) -> String {
    app_root(input)
        .as_deref()
        .unwrap_or(input)
        .file_stem()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Paths of scanned files, kept next to the report (not sent to clients).
#[derive(Debug, Default, serde::Serialize, Deserialize)]
struct Private {
    /// For each report file index: (absolute path of the file on disk,
    /// kind, zip entry inside it if any).
    files: Vec<(String, String, Option<String>)>,
    work: String,
}

pub async fn scan(st: &Shared, sha: &str, input: &Path, format: Format) -> Result<Value, String> {
    let work = tools::work_dir(st, "attention", sha);
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let (i2, w2) = (input.to_path_buf(), work.clone());
    let tg = tokio::task::spawn_blocking(move || targets(&i2, format, &w2))
        .await
        .map_err(|e| e.to_string())??;
    let mut col = Collector::new();
    col.set_app_name(app_display_name(input));
    let mut private = Private {
        work: work.display().to_string(),
        ..Default::default()
    };
    for t in tg {
        match t.kind {
            "macho" => {
                let idx = col.file(FileRef {
                    path: t.rel.clone(),
                    kind: "macho".into(),
                    size: t.size,
                    note: None,
                });
                private
                    .files
                    .push((t.abs.display().to_string(), "macho".into(), None));
                let p2 = t.abs.clone();
                let img = tokio::task::spawn_blocking(move || open_macho(&p2))
                    .await
                    .map_err(|e| e.to_string())?;
                let mut img = match img {
                    Ok(i) => i,
                    Err(e) => {
                        col.files[idx as usize].note = Some(format!("could not be read: {e}"));
                        continue;
                    }
                };
                if img.encrypted {
                    col.files[idx as usize].note = Some("App Store–encrypted: its code, class names and text are scrambled on disk and only decrypt on the device".into());
                    col.notes.push(format!(
                        "{} is App Store (FairPlay) encrypted, so its code cannot be read here. Use a decrypted copy from a device you own, or the Android version (.apk), whose code is not encrypted.",
                        t.rel
                    ));
                    continue;
                }
                let arch = (img.arch == Arch::Aarch64).then_some(Arch::Aarch64);
                match classes::dump(st, &t.abs, arch).await {
                    Ok(dump) => {
                        let h = feed_classes(&mut col, idx, &dump);
                        drop(dump);
                        let hp = hints_path(&work, idx);
                        let _ = std::fs::write(&hp, serde_json::to_vec(&h).unwrap_or_default());
                        if img.arch == Arch::Aarch64 {
                            let (c2, img2) = (col, img);
                            let (c3, img3) = tokio::task::spawn_blocking(move || {
                                let mut c = c2;
                                attach_uses(&mut c, idx, &img2, &h);
                                (c, img2)
                            })
                            .await
                            .map_err(|e| e.to_string())?;
                            col = c3;
                            img = img3;
                        }
                    }
                    Err(e) => {
                        col.files[idx as usize].note = Some(format!("class list unavailable: {e}"));
                    }
                }
                let (mut c2, img2) = (col, img);
                col = tokio::task::spawn_blocking(move || {
                    feed_macho_strings(&mut c2, idx, &img2);
                    c2
                })
                .await
                .map_err(|e| e.to_string())?;
            }
            "apk" | "dex" | "elf" | "hermes" => {
                let (abs, kind) = (t.abs.clone(), t.kind);
                let before = col.files.len();
                let (c2, r) = tokio::task::spawn_blocking(move || {
                    let mut c = col;
                    let r = match kind {
                        "apk" => scan_apk(&mut c, 0, &abs, 0),
                        _ => {
                            let data = std::fs::read(&abs).map_err(|e| e.to_string());
                            data.map(|b| {
                                let idx = c.file(FileRef {
                                    path: abs
                                        .file_name()
                                        .map(|n| n.to_string_lossy().into_owned())
                                        .unwrap_or_default(),
                                    kind: kind.into(),
                                    size: b.len() as u64,
                                    note: None,
                                });
                                if kind == "dex" {
                                    feed_dex(&mut c, idx, &b);
                                } else if kind == "hermes" {
                                    feed_hermes(&mut c, idx, &b);
                                } else {
                                    feed_so(&mut c, idx, &b);
                                }
                            })
                        }
                    };
                    (c, r)
                })
                .await
                .map_err(|e| e.to_string())?;
                col = c2;
                r?;
                for f in &col.files[before..] {
                    let entry = (t.kind == "apk").then(|| f.path.clone());
                    private
                        .files
                        .push((t.abs.display().to_string(), f.kind.clone(), entry));
                }
            }
            _ => {}
        }
    }
    let map = col.app_map();
    let report: Report = col.finish();
    let v = json!({"report": report, "map": map, "private": private});
    Ok(v)
}

fn result_file(st: &Shared, sha: &str) -> PathBuf {
    tools::result_path(st, "attention", sha, VERSION)
}

pub(crate) fn input_of(st: &Shared, sha: &str) -> PathBuf {
    st.binary_location(sha).unwrap_or_else(|| st.blob_path(sha))
}

#[derive(Deserialize)]
pub struct GetQ {
    #[serde(default)]
    refresh: Option<u8>,
}

/// `GET /binaries/{sha}/attention[?refresh=1]`
pub async fn get(
    State(st): State<Shared>,
    AxPath(sha): AxPath<String>,
    Query(q): Query<GetQ>,
) -> R<Json<Value>> {
    valid_sha(&sha)?;
    let s = crate::api::session(&st, &sha).await?;
    let rp = result_file(&st, &sha);
    let refresh = q.refresh.unwrap_or(0) == 1;
    let key = format!("attention:{sha}");
    let t = tools::task(&key);
    let busy = t
        .as_ref()
        .is_some_and(|t| t.status == "running" || t.status == "queued");
    if !refresh
        && !busy
        && let Some(v) = tools::load_result(&rp)
    {
        return Ok(Json(json!({"status": "done", "report": v["report"]})));
    }
    if let Some(t) = &t {
        if busy {
            return Ok(Json(
                json!({"status": t.status, "seconds": t.started.elapsed().as_secs()}),
            ));
        }
        if t.status == "failed" && !refresh {
            return Ok(Json(json!({"status": "failed", "error": t.error})));
        }
    }
    let input = input_of(&st, &sha);
    let format = s.info.format;
    let st2 = st.clone();
    let sha2 = sha.clone();
    tools::spawn_task(&st, key, true, async move {
        let v = scan(&st2, &sha2, &input, format).await?;
        tools::store_result(&rp, &v);
        Ok(())
    });
    Ok(Json(json!({"status": "queued", "seconds": 0})))
}

/// `GET /binaries/{sha}/understand[?refresh=1]` — the app map: the whole
/// app explained (areas, classes, functions in plain words, entry points).
/// Same background scan and cache as the attention map. The class index is
/// left out (search it with `/understand/classes`).
pub async fn understand(
    State(st): State<Shared>,
    AxPath(sha): AxPath<String>,
    Query(q): Query<GetQ>,
) -> R<Json<Value>> {
    let Json(v) = get(State(st.clone()), AxPath(sha.clone()), Query(q)).await?;
    if v["status"] != "done" {
        return Ok(Json(v));
    }
    let mut map = tools::load_result(&result_file(&st, &sha))
        .map(|mut r| r["map"].take())
        .unwrap_or(Value::Null);
    if map.is_null() {
        return Ok(Json(
            json!({"status": "failed", "error": "run the scan again (Rescan)"}),
        ));
    }
    let n = map["index"].as_array().map(Vec::len).unwrap_or(0);
    map["index"] = Value::Null;
    Ok(Json(json!({
        "status": "done",
        "map": map,
        "indexed": n,
        "files": v["report"]["files"],
    })))
}

#[derive(Deserialize)]
pub struct ClassesQ {
    #[serde(default)]
    q: String,
    #[serde(default)]
    area: Option<i32>,
    #[serde(default)]
    limit: Option<usize>,
}

/// `GET /binaries/{sha}/understand/classes?q=&area=` — search every class of
/// the app's own code; each with a plain summary of what it is.
pub async fn understand_classes(
    State(st): State<Shared>,
    AxPath(sha): AxPath<String>,
    Query(q): Query<ClassesQ>,
) -> R<Json<Value>> {
    valid_sha(&sha)?;
    let v = tools::load_result(&result_file(&st, &sha))
        .ok_or_else(|| not_found("open App explained first"))?;
    let map: drishti_bundle::appmap::AppMap = serde_json::from_value(v["map"].clone())
        .map_err(|e| bad(format!("bad cached map: {e}")))?;
    let limit = q.limit.unwrap_or(200).min(2000);
    let rows: Vec<Value> = drishti_bundle::appmap::search(&map, &q.q, q.area, limit)
        .into_iter()
        .map(|r| {
            json!({"name": r.0, "area": r.1, "role": r.2, "methods": r.3, "fields": r.4, "file": r.5,
                   "area_title": map.areas.get(r.1.max(0) as usize).filter(|_| r.1 >= 0).map(|a| a.title.clone())})
        })
        .collect();
    Ok(Json(json!({"classes": rows, "total": map.index.len()})))
}

#[derive(Deserialize)]
pub struct PseudoQ {
    file: u32,
    addr: String,
}

/// `GET /binaries/{sha}/attention/pseudo?file=&addr=` — pseudo-code of one
/// native function in any code file of the app (radare2, sandboxed).
pub async fn pseudo_ep(
    State(st): State<Shared>,
    AxPath(sha): AxPath<String>,
    Query(q): Query<PseudoQ>,
) -> R<Json<Value>> {
    valid_sha(&sha)?;
    let (_, p) = load_private(&st, &sha)?;
    let (path, kind, _) = p
        .files
        .get(q.file as usize)
        .cloned()
        .ok_or_else(|| bad("no such file"))?;
    if kind != "macho" {
        return Err(bad(
            "pseudo-code is for native functions; Java methods show their source in Explain",
        ));
    }
    let addr = parse_addr(&q.addr).ok_or_else(|| bad("addr required"))?;
    let path = PathBuf::from(path);
    let arch = {
        let p2 = path.clone();
        tokio::task::spawn_blocking(move || open_macho(&p2).map(|i| i.arch))
            .await?
            .ok()
            .filter(|a| *a == Arch::Aarch64)
    };
    let code = tools::decompile::radare2_path(&st, &path, arch, addr)
        .await
        .map_err(bad)?;
    Ok(Json(
        json!({"addr": format!("{addr:#x}"), "engine": "radare2", "code": code}),
    ))
}

fn load_private(st: &Shared, sha: &str) -> R<(Value, Private)> {
    let v = tools::load_result(&result_file(st, sha))
        .ok_or_else(|| not_found("run the attention map first"))?;
    let p: Private = serde_json::from_value(v["private"].clone())
        .map_err(|e| bad(format!("bad cached result: {e}")))?;
    Ok((v, p))
}

/// Hints for explaining `addr` in a scanned Mach-O.
fn load_hints(work: &Path, idx: u32, addr: u64) -> (Hints, Option<String>) {
    let saved: SavedHints = std::fs::read(hints_path(work, idx))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    let mut h = Hints {
        methods: saved.m.into_iter().collect(),
        ivars: saved.i.into_iter().collect(),
        ..Default::default()
    };
    for (cls, fs) in &saved.c {
        let mut offs = HashMap::new();
        for (name, kind, off, ty, _) in fs {
            if let (Some(o), "var") = (off, kind.as_str()) {
                offs.insert(*o, name.clone());
            }
            if let Some(t) = ty.as_deref().and_then(objc_type_class) {
                h.field_types.insert(format!("{cls}.{name}"), t);
            }
        }
        if !offs.is_empty() {
            h.class_fields.insert(cls.clone(), offs);
        }
    }
    let start = h.methods.get(&addr).cloned();
    if let Some(n) = &start {
        h.is_method = true;
        let cls = n.split(' ').next().unwrap_or("");
        let base = cls.split('(').next().unwrap_or(cls);
        h.self_class = Some(base.to_string());
        for key in [cls, base] {
            if let Some(m) = h.class_fields.get(key) {
                for (o, name) in m {
                    h.self_fields.insert(*o, name.clone());
                }
            }
        }
    }
    (h, start)
}

/// `@"WATimeSpentSessionSummaryEvent"` → `WATimeSpentSessionSummaryEvent`
/// (protocol qualifiers dropped).
pub(crate) fn objc_type_class(t: &str) -> Option<String> {
    let inner = t.strip_prefix("@\"")?.strip_suffix('"')?;
    let name = inner.split('<').next().unwrap_or(inner).trim();
    (!name.is_empty()).then(|| name.to_string())
}

/// Explain the ARM64 function at `addr` in a Mach-O, with names from the
/// saved class metadata (if any).
pub fn explain_native(
    path: &Path,
    hints: &Hints,
    addr: u64,
) -> Result<explain::Explanation, String> {
    let img = open_macho(path)?;
    let names = drishti_loader::objc::Names::new(&img);
    explain::explain(&img, &names, hints, addr, None)
}

/// Java method source + explanation from an Android app.
pub async fn explain_java(
    st: &Shared,
    path: &Path,
    class: &str,
    method: &str,
) -> Result<(explain::Explanation, String), String> {
    let src = tools::source::jadx_class(st, path, class).await?;
    // JADX writes the class with its inner classes; find the method.
    let (line, body) = explain::java_method(&src, method).ok_or_else(|| {
        format!("method {method} was not found in the decompiled {class} (it may be inlined, synthetic or renamed)")
    })?;
    let e = explain::explain_java(&format!("{class}.{method}"), &body, line);
    Ok((e, body))
}

#[derive(Deserialize)]
pub struct ExplainQ {
    file: u32,
    #[serde(default)]
    addr: Option<String>,
    #[serde(default)]
    class: Option<String>,
    #[serde(default)]
    method: Option<String>,
}

fn parse_addr(s: &str) -> Option<u64> {
    let t = s.trim();
    match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => t.parse().ok(),
    }
}

/// `GET /binaries/{sha}/attention/explain?file=N&addr=0x…` (native) or
/// `?file=N&class=com.x.Y&method=z` (Java).
pub async fn explain_ep(
    State(st): State<Shared>,
    AxPath(sha): AxPath<String>,
    Query(q): Query<ExplainQ>,
) -> R<Json<Value>> {
    valid_sha(&sha)?;
    let (_, p) = load_private(&st, &sha)?;
    let (path, kind, entry) = p
        .files
        .get(q.file as usize)
        .cloned()
        .ok_or_else(|| bad("no such file"))?;
    let path = PathBuf::from(path);
    if kind == "macho" {
        let addr = q
            .addr
            .as_deref()
            .and_then(parse_addr)
            .ok_or_else(|| bad("addr required"))?;
        let work = PathBuf::from(&p.work);
        let in_session = q.file == 0 && st.binary_location(&sha).is_some_and(|l| l == path);
        let v = tokio::task::spawn_blocking(move || -> Result<Value, String> {
            let (h, name) = load_hints(&work, q.file, addr);
            let mut e = explain_native(&path, &h, addr)?;
            if e.name.is_none() {
                e.name = name;
            }
            Ok(json!({"kind": "native", "explanation": e, "in_session": in_session}))
        })
        .await?
        .map_err(bad)?;
        return Ok(Json(v));
    }
    let class = q.class.as_deref().ok_or_else(|| bad("class required"))?;
    let method = q.method.as_deref().ok_or_else(|| bad("method required"))?;
    // For split-APK bundles, decompile the APK that holds the class.
    let target = match entry.as_deref().and_then(|e| e.split_once("!/")) {
        Some((inner, _)) => extract_inner(&p, &path, inner)?,
        None => path,
    };
    let (e, src) = explain_java(&st, &target, class, method)
        .await
        .map_err(bad)?;
    Ok(Json(
        json!({"kind": "java", "explanation": e, "source": src}),
    ))
}

/// An inner APK of an `.xapk`/`.apkm`, extracted once into the work folder.
fn extract_inner(p: &Private, outer: &Path, inner: &str) -> R<PathBuf> {
    let safe: String = inner
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let dst = PathBuf::from(&p.work).join("inner").join(safe);
    if dst.is_file() {
        return Ok(dst);
    }
    let f = std::fs::File::open(outer)?;
    let mut z = zip::ZipArchive::new(f).map_err(|e| bad(e.to_string()))?;
    let mut e = z
        .by_name(inner)
        .map_err(|_| not_found("inner APK not found"))?;
    if e.size() > MAX_ENTRY {
        return Err(bad("inner APK too large"));
    }
    if let Some(d) = dst.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut w = std::fs::File::create(&dst)?;
    std::io::copy(&mut e, &mut w)?;
    Ok(dst)
}

#[derive(Deserialize)]
pub struct ClassQ {
    file: u32,
    name: String,
}

/// `GET /binaries/{sha}/attention/class?file=N&name=Class` — the methods
/// and instance variables of one class.
pub async fn class_ep(
    State(st): State<Shared>,
    AxPath(sha): AxPath<String>,
    Query(q): Query<ClassQ>,
) -> R<Json<Value>> {
    valid_sha(&sha)?;
    let (_, p) = load_private(&st, &sha)?;
    let (path, kind, entry) = p
        .files
        .get(q.file as usize)
        .cloned()
        .ok_or_else(|| bad("no such file"))?;
    let work = PathBuf::from(&p.work);
    let name = q.name.clone();
    let file = q.file;
    let v = tokio::task::spawn_blocking(move || -> Result<Value, String> {
        if kind == "macho" {
            let saved: SavedHints = std::fs::read(hints_path(&work, file))
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            let prefix = format!("{name} ");
            let mut methods: Vec<Value> = saved
                .m
                .iter()
                .filter(|(_, n)| n.starts_with(&prefix))
                .map(|(a, n)| json!({"name": &n[prefix.len()..], "addr": format!("{a:#x}")}))
                .collect();
            methods.sort_by(|a, b| a["addr"].as_str().cmp(&b["addr"].as_str()));
            let fields: Vec<Value> = saved
                .c
                .get(&name)
                .map(|fs| {
                    fs.iter()
                        .map(|(n, k, o, t, _)| json!({"name": n, "kind": k, "offset": o, "type": t}))
                        .collect()
                })
                .unwrap_or_default();
            return Ok(json!({"name": name, "methods": methods, "fields": fields}));
        }
        // DEX: re-read the file and find the class.
        let bytes = read_dex_entry(Path::new(&path), entry.as_deref())?;
        let scan = drishti_loader::dex::scan(&bytes, &mut |_| false);
        let c = scan
            .classes
            .into_iter()
            .find(|c| c.name == name)
            .ok_or("class not found")?;
        Ok(json!({"name": c.name, "methods": c.methods.iter().map(|m| json!({"name": m})).collect::<Vec<_>>(),
                  "fields": c.fields.iter().map(|f| json!({"name": f, "kind": "field"})).collect::<Vec<_>>()}))
    })
    .await?
    .map_err(bad)?;
    Ok(Json(v))
}

/// Bytes of a DEX file: the file itself, or `entry` inside an APK (possibly
/// `inner.apk!/classes.dex`).
fn read_dex_entry(path: &Path, entry: Option<&str>) -> Result<Vec<u8>, String> {
    let Some(entry) = entry else {
        return std::fs::read(path).map_err(|e| e.to_string());
    };
    let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut z = zip::ZipArchive::new(f).map_err(|e| e.to_string())?;
    let read = |z: &mut zip::ZipArchive<_>, n: &str| -> Result<Vec<u8>, String> {
        let mut e = z.by_name(n).map_err(|e| e.to_string())?;
        if e.size() > MAX_ENTRY {
            return Err("entry too large".into());
        }
        let mut b = Vec::new();
        e.read_to_end(&mut b).map_err(|e| e.to_string())?;
        Ok(b)
    };
    match entry.split_once("!/") {
        Some((inner, rest)) => {
            let b = read(&mut z, inner)?;
            let mut z2 =
                zip::ZipArchive::new(std::io::Cursor::new(b)).map_err(|e| e.to_string())?;
            let mut e = z2.by_name(rest).map_err(|e| e.to_string())?;
            let mut out = Vec::new();
            e.read_to_end(&mut out).map_err(|e| e.to_string())?;
            Ok(out)
        }
        None => read(&mut z, entry),
    }
}

// ---- who uses this -------------------------------------------------------------

#[derive(Deserialize)]
pub struct UsesQ {
    file: u32,
    name: String,
}

/// `GET /binaries/{sha}/attention/uses?file=N&name=…` — every function that
/// reads/changes a variable or calls a method, with what it does there.
/// Native names: `Class._ivar`, `Class.selector`, `-[Class sel]`, `0x…`;
/// Java: `com.x.Class.member`.
pub async fn uses_ep(
    State(st): State<Shared>,
    AxPath(sha): AxPath<String>,
    Query(q): Query<UsesQ>,
) -> R<Json<Value>> {
    valid_sha(&sha)?;
    let (_, p) = load_private(&st, &sha)?;
    let (path, kind, _) = p
        .files
        .get(q.file as usize)
        .cloned()
        .ok_or_else(|| bad("no such file"))?;
    let work = PathBuf::from(&p.work);
    let v = tokio::task::spawn_blocking(move || -> Result<Value, String> {
        if kind == "macho" {
            let saved: SavedHints = std::fs::read(hints_path(&work, q.file))
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or_default();
            let t = crate::uses::resolve(&saved, &q.name)?;
            let img = open_macho(Path::new(&path))?;
            return Ok(crate::uses::find_uses(&img, &saved, &t));
        }
        // Java: every DEX file of the same app can call into the class.
        let mut dexes = Vec::new();
        for (fp, k, entry) in &p.files {
            if k == "dex" && *fp == path {
                dexes.push(read_dex_entry(Path::new(fp), entry.as_deref())?);
            }
        }
        Ok(java_uses(&dexes, &q.name))
    })
    .await?
    .map_err(bad)?;
    Ok(Json(v))
}

/// Who uses `com.x.Class.member` across the given DEX files.
fn java_uses(dexes: &[Vec<u8>], name: &str) -> Value {
    let Some((class, member)) = name.rsplit_once('.') else {
        return json!({"error": "give the member as com.example.Class.member"});
    };
    let mut users: Vec<(String, String, Vec<&'static str>)> = Vec::new();
    for b in dexes {
        for r in drishti_loader::dex::refs_to(b, class, member, 400) {
            match users.iter_mut().find(|u| u.0 == r.class && u.1 == r.method) {
                Some(u) if !u.2.contains(&r.access) => u.2.push(r.access),
                Some(_) => {}
                None => users.push((r.class, r.method, vec![r.access])),
            }
        }
    }
    users.sort_by_key(|u| (!u.2.contains(&"write"), u.0.clone(), u.1.clone()));
    let count = |a: &str| users.iter().filter(|u| u.2.contains(&a)).count();
    let summary = if count("call") > 0 && count("read") + count("write") == 0 {
        format!(
            "Called from {} method{}.",
            users.len(),
            if users.len() == 1 { "" } else { "s" }
        )
    } else {
        format!(
            "{} method{} touch it: {} change it, {} read it.",
            users.len(),
            if users.len() == 1 { "" } else { "s" },
            count("write"),
            count("read")
        )
    };
    let mut notes = Vec::new();
    if users.is_empty() {
        notes.push("No use was found in the app's DEX code (it may be used only through reflection, or from compressed code that is unpacked on the device).".to_string());
    }
    json!({
        "target": {"kind": "java", "label": name},
        "summary": summary,
        "functions": users.len(),
        "users": users.iter().map(|(c, m, a)| json!({"class": c, "method": m, "name": format!("{c}.{m}"), "access": a})).collect::<Vec<_>>(),
        "notes": notes,
    })
}

/// Every DEX file in an `.apk`/`.xapk`/`.apkm` (or the file itself).
fn each_dex(path: &Path) -> Result<Vec<Vec<u8>>, String> {
    let mut out = Vec::new();
    let head = tools::read_capped(path, 4);
    if head.starts_with(b"dex\n") {
        out.push(std::fs::read(path).map_err(|e| e.to_string())?);
        return Ok(out);
    }
    fn walk<Rd: std::io::Read + std::io::Seek>(
        z: &mut zip::ZipArchive<Rd>,
        depth: u8,
        out: &mut Vec<Vec<u8>>,
    ) {
        let names: Vec<String> = z.file_names().flatten().map(|n| n.into_owned()).collect();
        for n in names {
            let lower = n.to_ascii_lowercase();
            let (dex, apk) = (
                lower.ends_with(".dex"),
                lower.ends_with(".apk") && depth == 0,
            );
            if !(dex || apk) {
                continue;
            }
            let Ok(mut e) = z.by_name(&n) else { continue };
            if e.size() > MAX_ENTRY {
                continue;
            }
            let mut b = Vec::new();
            if e.read_to_end(&mut b).is_err() {
                continue;
            }
            drop(e);
            if apk {
                if let Ok(mut inner) = zip::ZipArchive::new(std::io::Cursor::new(b)) {
                    walk(&mut inner, depth + 1, out);
                }
            } else {
                out.push(b);
            }
        }
    }
    let f = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut z = zip::ZipArchive::new(f).map_err(|e| e.to_string())?;
    walk(&mut z, 0, &mut out);
    if out.is_empty() {
        return Err("no DEX code found".into());
    }
    Ok(out)
}

/// `drishti uses PATH NAME`: who uses a variable or method, without a
/// server session.
pub async fn uses_path(st: &Shared, path: &Path, name: &str) -> Result<Value, String> {
    let file = app_file(path)?;
    let format = detect_format(&file);
    if matches!(format, Format::Zip | Format::Apk | Format::Dex)
        || file.extension().is_some_and(|e| {
            e.eq_ignore_ascii_case("apk")
                || e.eq_ignore_ascii_case("xapk")
                || e.eq_ignore_ascii_case("apkm")
        })
    {
        let (f2, n2) = (file.clone(), name.to_string());
        return tokio::task::spawn_blocking(move || Ok(java_uses(&each_dex(&f2)?, &n2)))
            .await
            .map_err(|e| e.to_string())?;
    }
    let saved = match classes::dump(st, &file, Some(Arch::Aarch64)).await {
        Ok(d) => feed_classes(&mut Collector::new(), 0, &d),
        Err(_) => SavedHints::default(),
    };
    let name = name.to_string();
    tokio::task::spawn_blocking(move || {
        let t = crate::uses::resolve(&saved, &name)?;
        let img = open_macho(&file)?;
        Ok(crate::uses::find_uses(&img, &saved, &t))
    })
    .await
    .map_err(|e| e.to_string())?
}

// ---- CLI ---------------------------------------------------------------------

fn app_file(path: &Path) -> Result<PathBuf, String> {
    let path = &std::fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if path.is_dir() {
        drishti_bundle::main_executable(path)
            .ok_or_else(|| "no app executable found in this folder".to_string())
    } else {
        Ok(path.to_path_buf())
    }
}

fn detect_format(file: &Path) -> Format {
    let head = tools::read_capped(file, 1 << 16);
    let format = drishti_loader::detect(&head).format;
    let ipa = file
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("ipa"));
    if format == Format::Zip && ipa {
        Format::Ipa
    } else {
        format
    }
}

/// Scan an app at `path` (a `.app` folder, Mach-O, `.ipa`, `.apk`/`.xapk`,
/// `.dex`) without a server session; returns the report JSON.
/// The app map of an app on disk (CLI).
pub async fn understand_path(st: &Shared, path: &Path) -> Result<Value, String> {
    let file = app_file(path)?;
    let format = detect_format(&file);
    let key = crate::util::short_hash(file.display().to_string().as_bytes());
    let mut v = scan(st, &format!("cli-{key}"), &file, format).await?;
    Ok(json!({"map": v["map"].take(), "files": v["report"]["files"].take()}))
}

pub async fn scan_path(st: &Shared, path: &Path) -> Result<Value, String> {
    let file = app_file(path)?;
    let format = detect_format(&file);
    let key = crate::util::short_hash(file.display().to_string().as_bytes());
    let v = scan(st, &format!("cli-{key}"), &file, format).await?;
    Ok(v["report"].clone())
}

/// Explain the ARM64 function at `addr` of a Mach-O (or an app's main
/// executable), naming methods and ivars from a fresh class dump.
pub async fn explain_path(
    st: &Shared,
    path: &Path,
    addr: u64,
) -> Result<explain::Explanation, String> {
    let file = app_file(path)?;
    let saved = match classes::dump(st, &file, Some(Arch::Aarch64)).await {
        Ok(d) => feed_classes(&mut Collector::new(), 0, &d),
        Err(_) => SavedHints::default(),
    };
    let dir = tools::work_dir(st, "attention", "cli-explain");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let _ = std::fs::write(
        hints_path(&dir, 0),
        serde_json::to_vec(&saved).unwrap_or_default(),
    );
    drop(saved);
    tokio::task::spawn_blocking(move || {
        let (h, name) = load_hints(&dir, 0, addr);
        let mut e = explain_native(&file, &h, addr)?;
        if e.name.is_none() {
            e.name = name;
        }
        Ok(e)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[cfg(test)]
mod hermes_tests {
    use super::*;
    use std::io::Write;

    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/../drishti-loader/tests/fixtures/hermes/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap_or_else(|e| panic!("fixture {name}: {e}"))
    }

    /// A React Native APK keeps its JavaScript in `assets/index.android.bundle`
    /// as Hermes bytecode. The attention map must read that bundle and treat its
    /// strings as evidence — this is the case no native scanner can see.
    #[test]
    fn reads_a_hermes_bundle_inside_an_apk() {
        let bundle = fixture("engagement-v99.hbc");
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            let o = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            z.start_file("assets/index.android.bundle", o).expect("zip");
            z.write_all(&bundle).expect("zip");
            z.start_file("assets/logo.png", o).expect("zip");
            z.write_all(b"\x89PNG\r\n\x1a\n not bytecode").expect("zip");
            z.finish().expect("zip");
        }
        let dir = std::env::temp_dir().join(format!("drishti-hermes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmp");
        let apk = dir.join("rn.apk");
        std::fs::write(&apk, buf.into_inner()).expect("write");
        let mut col = Collector::new();
        scan_apk(&mut col, 0, &apk, 0).expect("scan apk");
        let _ = std::fs::remove_dir_all(&dir);

        // The bundle is on the file list as its own kind, with a version note.
        let f = col
            .files
            .iter()
            .find(|f| f.kind == "hermes")
            .expect("a hermes file entry");
        assert!(
            f.path.ends_with("assets/index.android.bundle"),
            "{}",
            f.path
        );
        assert!(
            f.note.as_deref().unwrap_or("").contains("v99"),
            "note: {:?}",
            f.note
        );
        // ... and its strings are the evidence, exactly as for native code.
        let names: Vec<&str> = col.evidence_mut(0).map(|e| e.name.as_str()).collect();
        for want in [
            "reels_watch_time_ms",
            "reel_view_duration",
            "nextReelAutoplay",
        ] {
            assert!(names.contains(&want), "missing {want:?} in {names:?}");
        }
        // The picture ends up with a watch-time mechanic behind it.
        let r = col.finish();
        let ids: Vec<&str> = r
            .groups
            .iter()
            .flat_map(|g| g.mechanics.iter().map(|m| m.mechanic.id))
            .collect();
        assert!(ids.contains(&"watch_time"), "mechanics: {ids:?}");
        assert!(r.files.iter().any(|f| f.kind == "hermes"));
    }

    /// A `.bundle` entry that is *not* Hermes (a macOS `.bundle` of localisation
    /// data, an image) must not be read as bytecode.
    #[test]
    fn a_non_hermes_bundle_entry_is_not_read_as_bytecode() {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            let o = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            z.start_file("assets/strings.bundle", o).expect("zip");
            z.write_all(b"not bytecode at all").expect("zip");
            z.finish().expect("zip");
        }
        assert!(!col_has_hermes(&buf.into_inner()));
    }

    fn col_has_hermes(apk: &[u8]) -> bool {
        let dir = std::env::temp_dir().join(format!("drishti-hermes-neg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmp");
        let p = dir.join("x.apk");
        std::fs::write(&p, apk).expect("write");
        let mut col = Collector::new();
        let _ = scan_apk(&mut col, 0, &p, 0);
        let _ = std::fs::remove_dir_all(&dir);
        col.files.iter().any(|f| f.kind == "hermes")
    }
}
