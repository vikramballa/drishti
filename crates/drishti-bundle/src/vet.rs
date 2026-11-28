//! **App vetting**: a security and privacy review of a whole app (`.app`,
//! `.ipa`, Mach-O, `.apk`/`.xapk`) of the kind organisations run before
//! allowing an app on their devices (NIST SP 800-163 "app vetting").
//!
//! Every finding is mapped to an OWASP MASVS v2 control (statements quoted
//! from the official `OWASP_MASVS.yaml`), carries the evidence that
//! produced it (a key in Info.plist, an imported function, an entitlement,
//! a string), and says how to fix it. Nothing is executed; the app's files
//! are only read.
//!
//! Alongside the findings the report holds:
//! - a **software bill of materials** ([`Component`]s, exportable as
//!   CycloneDX 1.5 with [`cyclonedx`]): embedded frameworks/dylibs/`.so`
//!   files with versions and SHA-256, and libraries linked in statically,
//!   recognised by their class names;
//! - Apple **privacy-manifest compliance**: required-reason API categories
//!   the code uses vs those declared in `PrivacyInfo.xcprivacy` (the check
//!   behind App Store rejection ITMS-91053);
//! - the network **endpoints** found in the code;
//! - an integrity block: input SHA-256, tool and rules version, UTC time and
//!   the SHA-256 of the report itself ([`seal`] / [`verify`]), so a report
//!   kept as evidence can be shown to be unchanged.
//!
//! A [`Policy`] turns a report into pass/fail for CI pipelines and device
//! fleets.

use crate::axml;
use crate::libs;
use crate::plist::Plist;
use drishti_loader::{Blob, Image, insights, util::sha256_hex};
use drishti_model::Arch;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Bump when checks change (it is part of every report).
pub const RULES_VERSION: &str = "vet-1";
/// Largest single file read from an archive.
const MAX_ENTRY: u64 = 1 << 31;
/// Most DEX bytes read from an APK.
const MAX_DEX_TOTAL: u64 = 1 << 30;
/// Most strings read from a Mach-O.
const MAX_STRINGS: usize = 400_000;

/// OWASP MASVS v2 controls (statements verbatim).
pub const MASVS: &[(&str, &str)] = &[
    ("MASVS-STORAGE-1", "The app securely stores sensitive data."),
    (
        "MASVS-STORAGE-2",
        "The app prevents leakage of sensitive data.",
    ),
    (
        "MASVS-CRYPTO-1",
        "The app employs current strong cryptography and uses it according to industry best practices.",
    ),
    (
        "MASVS-CRYPTO-2",
        "The app performs key management according to industry best practices.",
    ),
    (
        "MASVS-AUTH-1",
        "The app uses secure authentication and authorization protocols and follows the relevant best practices.",
    ),
    (
        "MASVS-AUTH-2",
        "The app performs local authentication securely according to the platform best practices.",
    ),
    (
        "MASVS-AUTH-3",
        "The app secures sensitive operations with additional authentication.",
    ),
    (
        "MASVS-NETWORK-1",
        "The app secures all network traffic according to the current best practices.",
    ),
    (
        "MASVS-NETWORK-2",
        "The app performs identity pinning for all remote endpoints under the developer's control.",
    ),
    ("MASVS-PLATFORM-1", "The app uses IPC mechanisms securely."),
    ("MASVS-PLATFORM-2", "The app uses WebViews securely."),
    (
        "MASVS-PLATFORM-3",
        "The app uses the user interface securely.",
    ),
    (
        "MASVS-CODE-1",
        "The app requires an up-to-date platform version.",
    ),
    (
        "MASVS-CODE-2",
        "The app has a mechanism for enforcing app updates.",
    ),
    (
        "MASVS-CODE-3",
        "The app only uses software components without known vulnerabilities.",
    ),
    (
        "MASVS-CODE-4",
        "The app validates and sanitizes all untrusted inputs.",
    ),
    (
        "MASVS-RESILIENCE-1",
        "The app validates the integrity of the platform.",
    ),
    (
        "MASVS-RESILIENCE-2",
        "The app implements anti-tampering mechanisms.",
    ),
    (
        "MASVS-RESILIENCE-3",
        "The app implements anti-static analysis mechanisms.",
    ),
    (
        "MASVS-RESILIENCE-4",
        "The app implements anti-dynamic analysis techniques.",
    ),
    (
        "MASVS-PRIVACY-1",
        "The app minimizes access to sensitive data and resources.",
    ),
    (
        "MASVS-PRIVACY-2",
        "The app prevents identification of the user.",
    ),
    (
        "MASVS-PRIVACY-3",
        "The app is transparent about data collection and usage.",
    ),
    (
        "MASVS-PRIVACY-4",
        "The app offers user control over their data.",
    ),
];

/// Severity, most serious first.
pub const SEVERITIES: &[&str] = &["high", "medium", "low", "info", "pass"];

fn sev_rank(s: &str) -> usize {
    SEVERITIES.iter().position(|x| *x == s).unwrap_or(4)
}

/// One check result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Finding {
    /// Stable id (`ATS-ARBITRARY-LOADS`), for policies and waivers.
    pub id: String,
    pub title: String,
    /// `high`, `medium`, `low`, `info` or `pass`.
    pub severity: String,
    /// OWASP MASVS v2 control.
    pub masvs: String,
    /// What was found, in plain words.
    pub detail: String,
    /// The exact things that produced it (keys, symbols, strings).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<String>,
    /// How to fix it (empty for passes and information).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fix: String,
}

/// A software component inside the app (SBOM entry).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Component {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// `framework`, `library`, `native-library` or `static-library`.
    pub kind: String,
    /// Bundle id or package.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Where it was found (path, or "N classes named …").
    pub evidence: String,
    /// What it does, when it is a known library.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    /// Analytics, attribution, ads, campaigns or experiments.
    #[serde(default)]
    pub tracking: bool,
}

/// Required-reason API use vs declaration (Apple).
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct PrivacyManifest {
    /// `PrivacyInfo.xcprivacy` files in the app (paths).
    pub files: Vec<String>,
    /// The app's own manifest declares tracking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tracking: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tracking_domains: Vec<String>,
    /// Category → reasons, as declared by the app's own manifest.
    pub declared: BTreeMap<String, Vec<String>>,
    /// Category → symbols that show the main executable uses it.
    pub used: BTreeMap<String, Vec<String>>,
    /// Used but not declared.
    pub missing: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct AppId {
    pub name: String,
    /// `ios`, `macos`, `android` or `unknown`.
    pub platform: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer: Option<String>,
}

/// Integrity and provenance of a report.
#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Meta {
    pub tool: String,
    pub tool_version: String,
    pub rules: String,
    /// UTC, RFC 3339.
    pub generated: String,
    /// File name of the input.
    pub input: String,
    /// SHA-256 of the input file (for a `.app` folder: of its main executable).
    pub input_sha256: String,
    pub input_size: u64,
    /// SHA-256 of this report with this field empty (see [`seal`]).
    #[serde(default)]
    pub report_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct Summary {
    /// 0–100: 100 minus weighted findings.
    pub score: u32,
    /// A–F.
    pub grade: String,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub passed: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct VetReport {
    pub meta: Meta,
    pub app: AppId,
    pub summary: Summary,
    /// Most serious first.
    pub findings: Vec<Finding>,
    pub components: Vec<Component>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub privacy_manifest: Option<PrivacyManifest>,
    /// Permissions the app asks for (Android) or declares a reason for
    /// (Apple usage descriptions), with the stated reason when there is one.
    pub permissions: Vec<(String, String)>,
    /// Hosts the code talks to (from URLs in its text), sorted.
    pub endpoints: Vec<String>,
    /// What this review can and cannot show.
    pub notes: Vec<String>,
}

// ---- small helpers -------------------------------------------------------

fn f(id: &str, sev: &str, masvs: &str, title: &str, detail: impl Into<String>) -> Finding {
    Finding {
        id: id.into(),
        title: title.into(),
        severity: sev.into(),
        masvs: masvs.into(),
        detail: detail.into(),
        evidence: Vec::new(),
        fix: String::new(),
    }
}

impl Finding {
    fn ev(mut self, e: impl IntoIterator<Item = String>) -> Self {
        self.evidence.extend(e);
        self.evidence.truncate(25);
        self
    }
    fn fix(mut self, s: &str) -> Self {
        self.fix = s.into();
        self
    }
}

/// UTC now as RFC 3339 (no external crate).
pub fn utc_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    rfc3339(secs)
}

fn rfc3339(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil-from-days (H. Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Show a secret without leaking it: first 6 and last 2 characters.
fn mask(s: &str) -> String {
    let c: Vec<char> = s.chars().collect();
    if c.len() <= 10 {
        return "…".into();
    }
    format!(
        "{}…{} ({} chars)",
        c[..6].iter().collect::<String>(),
        c[c.len() - 2..].iter().collect::<String>(),
        c.len()
    )
}

/// A run of characters from `set` right after `prefix` in `s`, if at least
/// `min` long.
fn token_after<'a>(
    s: &'a str,
    prefix: &str,
    min: usize,
    ok: impl Fn(char) -> bool,
) -> Option<&'a str> {
    let i = s.find(prefix)?;
    let rest = &s[i + prefix.len()..];
    let n = rest.find(|c: char| !ok(c)).unwrap_or(rest.len());
    (n >= min).then(|| &s[i..i + prefix.len() + n])
}

/// Looks machine-generated: letters and digits mixed, not a word.
fn random_like(t: &str) -> bool {
    let body: String = t.chars().filter(|c| c.is_ascii_alphanumeric()).collect();
    let digits = body.chars().filter(char::is_ascii_digit).count();
    let upper = body.chars().filter(char::is_ascii_uppercase).count();
    let lower = body.chars().filter(char::is_ascii_lowercase).count();
    digits >= 2 && (upper + lower) >= 4 && !(upper == 0 && digits * 4 < body.len())
}

/// Secrets in a piece of text: (kind, severity, masked value).
fn secrets_in(s: &str) -> Vec<(&'static str, &'static str, String)> {
    let mut out = Vec::new();
    if s.len() > 4096 {
        return out;
    }
    let up = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit();
    let alnum = |c: char| c.is_ascii_alphanumeric();
    let key = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    for p in ["AKIA", "ASIA"] {
        if let Some(t) = token_after(s, p, 16, up)
            && t.len() == 20
            && t[4..].chars().any(|c| c.is_ascii_digit())
        {
            out.push(("AWS access key id", "high", mask(t)));
        }
    }
    if let Some(t) = token_after(s, "AIza", 35, key)
        && t.len() == 39
    {
        out.push(("Google API key", "info", mask(t)));
    }
    for p in ["sk_live_", "rk_live_"] {
        if let Some(t) = token_after(s, p, 20, alnum)
            && random_like(&t[p.len()..])
        {
            out.push(("Stripe live secret key", "high", mask(t)));
        }
    }
    for (p, n) in [
        ("ghp_", 36),
        ("gho_", 36),
        ("ghs_", 36),
        ("ghu_", 36),
        ("ghr_", 36),
        ("github_pat_", 82),
    ] {
        if let Some(t) = token_after(s, p, n, key)
            && t.len() == p.len() + n
            && random_like(&t[p.len()..])
        {
            out.push(("GitHub token", "high", mask(t)));
        }
    }
    for p in ["xoxb-", "xoxp-", "xoxa-", "xoxs-"] {
        if let Some(t) = token_after(s, p, 20, key)
            && random_like(&t[p.len()..])
        {
            out.push(("Slack token", "high", mask(t)));
        }
    }
    if s.contains("hooks.slack.com/services/") {
        out.push(("Slack webhook URL", "medium", mask(s)));
    }
    // The key itself, not just the PEM markers TLS code uses for parsing.
    if s.contains("-----BEGIN")
        && s.contains("PRIVATE KEY-----")
        && s.len() > 200
        && s.split("-----")
            .nth(2)
            .is_some_and(|body| body.trim().len() > 100)
    {
        out.push((
            "Private key",
            "high",
            "-----BEGIN … PRIVATE KEY-----".into(),
        ));
    }
    out
}

/// URLs that are XML namespaces, DTDs or examples, not network traffic.
fn benign_http(url: &str) -> bool {
    let host = url
        .trim_start_matches("http://")
        .split(['/', ':', '?'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    benign_host(&host)
}

/// Hosts that are namespaces, documentation, revocation or placeholders.
fn benign_host(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    host.is_empty()
        || host == "localhost"
        || host.starts_with("127.")
        || host.starts_with("10.")
        || host.starts_with("192.168.")
        || host.starts_with("0.0.0.0")
        || host
            .split('.')
            .any(|l| l == "example" || l == "test" || l == "invalid")
        || host.contains('%')
        || [
            "www.w3.org",
            "w3.org",
            "ns.adobe.com",
            "purl.org",
            "www.apple.com",
            "apple.com",
            "schemas.android.com",
            "schemas.openxmlformats.org",
            "schemas.microsoft.com",
            "json-schema.org",
            "xml.org",
            "www.xmlpull.org",
            "xmlpull.org",
            "java.sun.com",
            "xml.apache.org",
            "www.slf4j.org",
            "iptc.org",
            "cipa.jp",
            "www.opengis.net",
            "www.adobe.com",
            "ocsp.apple.com",
            "crl.apple.com",
            "ocsp.digicert.com",
            "crl3.digicert.com",
            "crl4.digicert.com",
            "ocsp.pki.goog",
            "crl.pki.goog",
            "www.google.com",
            "www.ietf.org",
            "tools.ietf.org",
            "ns.useplus.org",
            "www.npes.org",
            "www.aiim.org",
        ]
        .contains(&host.as_str())
        || host.starts_with("ocsp.")
        || host.starts_with("crl.")
}

fn host_of(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let host = rest
        .split(['/', ':', '?', '#', '"', ' ', '\''])
        .next()?
        .trim_end_matches('.')
        .to_ascii_lowercase();
    (host.contains('.')
        && host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'))
    .then_some(host)
}

// ---- inputs ----------------------------------------------------------------

/// The pieces of an app the checks read.
#[derive(Default)]
struct Input {
    platform: &'static str,
    name: String,
    info: Option<Plist>,
    /// (path inside the app, executable).
    main: Option<(String, Arc<Blob>)>,
    /// (path, PrivacyInfo.xcprivacy)
    manifests: Vec<(String, Plist)>,
    components: Vec<Component>,
    android: Option<Android>,
    input_sha256: String,
    input_size: u64,
    notes: Vec<String>,
    /// From the App Store (iOS: always for an .ipa; macOS: has a receipt).
    app_store: bool,
}

#[derive(Default)]
struct Android {
    manifest: Vec<axml::Elem>,
    dex: Vec<Vec<u8>>,
    /// Signature files under META-INF.
    signatures: Vec<String>,
}

fn read_plist(p: &Path) -> Option<Plist> {
    Plist::parse(&std::fs::read(p).ok()?)
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn framework_component(
    name: &str,
    rel: String,
    info: Option<&Plist>,
    exe: Option<&[u8]>,
) -> Component {
    let stem = name.split('.').next().unwrap_or(name);
    let lib = libs::by_file(&rel).map(libs::get);
    Component {
        name: stem.to_string(),
        version: info
            .and_then(|i| {
                i.get_str("CFBundleShortVersionString")
                    .or(i.get_str("CFBundleVersion"))
            })
            .map(str::to_string),
        kind: if name.ends_with(".framework") {
            "framework"
        } else if name.ends_with(".so") {
            "native-library"
        } else {
            "library"
        }
        .into(),
        id: info
            .and_then(|i| i.get_str("CFBundleIdentifier"))
            .map(str::to_string),
        sha256: exe.map(sha256_hex),
        evidence: rel,
        purpose: lib.map(|l| l.purpose.to_string()),
        tracking: lib.is_some_and(|l| !l.counts_for.is_empty()),
    }
}

/// Walk `root` for privacy manifests (bounded).
fn find_manifests(root: &Path, base: &Path, out: &mut Vec<(String, Plist)>) {
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    let mut seen = 0usize;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            seen += 1;
            if seen > 50_000 || out.len() > 200 {
                return;
            }
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() && depth < 10 {
                stack.push((p, depth + 1));
            } else if p.file_name().is_some_and(|n| n == "PrivacyInfo.xcprivacy")
                && let Some(pl) = read_plist(&p)
            {
                let rel = p.strip_prefix(base).unwrap_or(&p).display().to_string();
                out.push((rel, pl));
            }
        }
    }
}

fn load_app_dir(app: &Path) -> Result<Input, String> {
    let mac = app.join("Contents/Info.plist").is_file();
    let base = if mac {
        app.join("Contents")
    } else {
        app.to_path_buf()
    };
    let info = read_plist(&base.join("Info.plist"));
    let mut inp = Input {
        platform: if mac { "macos" } else { "ios" },
        name: app
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default(),
        info,
        ..Default::default()
    };
    if let Some(exe) = crate::main_executable(app) {
        let blob = drishti_loader::open(&exe).map_err(|e| e.to_string())?;
        inp.input_sha256 = sha256_hex((*blob).as_ref());
        inp.input_size = (*blob).as_ref().len() as u64;
        let rel = exe.strip_prefix(app).unwrap_or(&exe).display().to_string();
        inp.main = Some((rel, blob));
    }
    for dir in [base.join("Frameworks")] {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut items: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        items.sort();
        for p in items.into_iter().take(500) {
            let name = file_name(&p);
            let rel = p.strip_prefix(app).unwrap_or(&p).display().to_string();
            if name.ends_with(".framework") {
                let stem = name.trim_end_matches(".framework");
                let exe = [p.join(stem), p.join("Versions/Current").join(stem)]
                    .into_iter()
                    .find(|x| x.is_file())
                    .and_then(|x| std::fs::read(x).ok());
                let info = read_plist(&p.join("Info.plist"))
                    .or_else(|| read_plist(&p.join("Resources/Info.plist")))
                    .or_else(|| read_plist(&p.join("Versions/Current/Resources/Info.plist")));
                inp.components.push(framework_component(
                    &name,
                    rel,
                    info.as_ref(),
                    exe.as_deref(),
                ));
            } else if name.ends_with(".dylib") && p.is_file() {
                let exe = std::fs::read(&p).ok();
                inp.components
                    .push(framework_component(&name, rel, None, exe.as_deref()));
            }
        }
    }
    inp.app_store = !mac || base.join("_MASReceipt/receipt").is_file();
    let mut m = Vec::new();
    find_manifests(&base, app, &mut m);
    m.sort_by(|a, b| a.0.cmp(&b.0));
    inp.manifests = m;
    Ok(inp)
}

fn zip_read<R: std::io::Read + std::io::Seek>(
    z: &mut zip::ZipArchive<R>,
    name: &str,
    cap: u64,
) -> Option<Vec<u8>> {
    let mut e = z.by_name(name).ok()?;
    if e.size() > cap {
        return None;
    }
    let mut v = Vec::with_capacity(e.size() as usize);
    e.read_to_end(&mut v).ok()?;
    Some(v)
}

fn load_ipa(path: &Path, bytes: Vec<u8>) -> Result<Input, String> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|e| e.to_string())?;
    let names: Vec<String> = z.file_names().flatten().map(|n| n.into_owned()).collect();
    let prefix = names
        .iter()
        .find_map(|n| {
            let i = n.find(".app/")?;
            n.starts_with("Payload/").then(|| n[..i + 5].to_string())
        })
        .ok_or("no Payload/*.app inside this archive")?;
    let info =
        zip_read(&mut z, &format!("{prefix}Info.plist"), 1 << 24).and_then(|b| Plist::parse(&b));
    let mut inp = Input {
        platform: "ios",
        app_store: true,
        name: prefix
            .trim_start_matches("Payload/")
            .trim_end_matches(".app/")
            .to_string(),
        ..Default::default()
    };
    if let Some(exe) = info.as_ref().and_then(|i| i.get_str("CFBundleExecutable")) {
        let rel = format!("{prefix}{exe}");
        if let Some(b) = zip_read(&mut z, &rel, MAX_ENTRY) {
            inp.main = Some((rel, Arc::new(Blob::from_vec(b))));
        }
    }
    inp.info = info;
    let fw = format!("{prefix}Frameworks/");
    let mut fws: BTreeSet<String> = BTreeSet::new();
    for n in &names {
        if let Some(rest) = n.strip_prefix(&fw)
            && let Some(top) = rest.split('/').next()
            && (top.ends_with(".framework") || top.ends_with(".dylib"))
        {
            fws.insert(top.to_string());
        }
        if n.ends_with("PrivacyInfo.xcprivacy")
            && inp.manifests.len() < 200
            && let Some(p) = zip_read(&mut z, n, 1 << 22).and_then(|b| Plist::parse(&b))
        {
            inp.manifests
                .push((n.trim_start_matches("Payload/").to_string(), p));
        }
    }
    for name in fws.into_iter().take(500) {
        let rel = format!("{fw}{name}");
        let (exe, info) = if let Some(stem) = name.strip_suffix(".framework") {
            (
                zip_read(&mut z, &format!("{rel}/{stem}"), MAX_ENTRY),
                zip_read(&mut z, &format!("{rel}/Info.plist"), 1 << 22)
                    .and_then(|b| Plist::parse(&b)),
            )
        } else {
            (zip_read(&mut z, &rel, MAX_ENTRY), None)
        };
        inp.components.push(framework_component(
            &name,
            rel.trim_start_matches("Payload/").to_string(),
            info.as_ref(),
            exe.as_deref(),
        ));
    }
    inp.notes.push(format!("Read from {}.", file_name(path)));
    Ok(inp)
}

fn load_apk(bytes: &[u8], depth: u8) -> Result<Input, String> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(bytes)).map_err(|e| e.to_string())?;
    let names: Vec<String> = z.file_names().flatten().map(|n| n.into_owned()).collect();
    if !names.iter().any(|n| n == "AndroidManifest.xml") {
        // A bundle of split APKs (.xapk/.apkm/.apks): read the base APK.
        if depth == 0
            && let Some(base) = names
                .iter()
                .filter(|n| n.ends_with(".apk"))
                .max_by_key(|n| {
                    (
                        n.contains("base") as u8,
                        z.by_name(n).map(|e| e.size()).unwrap_or(0),
                    )
                })
                .cloned()
            && let Some(b) = zip_read(&mut z, &base, MAX_ENTRY)
        {
            let mut inp = load_apk(&b, 1)?;
            inp.notes.push(format!(
                "This is a bundle of split APKs; {base} was reviewed (other splits hold resources and native code for specific devices)."
            ));
            return Ok(inp);
        }
        return Err("no AndroidManifest.xml in this archive".into());
    }
    let manifest = zip_read(&mut z, "AndroidManifest.xml", 1 << 24)
        .and_then(|b| axml::parse(&b))
        .unwrap_or_default();
    let mut a = Android {
        manifest,
        ..Default::default()
    };
    let mut inp = Input {
        platform: "android",
        ..Default::default()
    };
    let mut total = 0u64;
    for n in &names {
        if n.starts_with("classes") && n.ends_with(".dex") && !n.contains('/') {
            let size = z.by_name(n).map(|e| e.size()).unwrap_or(0);
            if total + size > MAX_DEX_TOTAL {
                inp.notes.push(format!("{n} not read (DEX size limit)."));
                continue;
            }
            total += size;
            if let Some(b) = zip_read(&mut z, n, MAX_ENTRY) {
                a.dex.push(b);
            }
        } else if n.starts_with("META-INF/")
            && [".RSA", ".DSA", ".EC", ".SF"]
                .iter()
                .any(|e| n.ends_with(e))
        {
            a.signatures.push(n.clone());
        } else if n.starts_with("lib/") && n.ends_with(".so") {
            let abi_ok = n.contains("arm64-v8a") || !names.iter().any(|x| x.contains("arm64-v8a"));
            if abi_ok {
                let b = zip_read(&mut z, n, MAX_ENTRY);
                let fname = n.rsplit('/').next().unwrap_or(n);
                inp.components
                    .push(framework_component(fname, n.clone(), None, b.as_deref()));
            }
        }
    }
    inp.android = Some(a);
    Ok(inp)
}

fn load(path: &Path) -> Result<Input, String> {
    if path.is_dir() {
        return load_app_dir(path);
    }
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let sha = sha256_hex(&bytes);
    let size = bytes.len() as u64;
    let fmt = drishti_loader::detect(&bytes).format;
    use drishti_model::Format;
    let mut inp = match fmt {
        Format::Apk | Format::Jar => load_apk(&bytes, 0)?,
        Format::Ipa => load_ipa(path, bytes)?,
        Format::Zip => {
            let names: Vec<String> = zip::ZipArchive::new(std::io::Cursor::new(&bytes))
                .map(|z| z.file_names().flatten().map(|n| n.into_owned()).collect())
                .unwrap_or_default();
            if names.iter().any(|n| n.starts_with("Payload/")) {
                load_ipa(path, bytes)?
            } else {
                load_apk(&bytes, 0)?
            }
        }
        Format::Macho | Format::MachoFat => {
            let blob = Arc::new(Blob::from_vec(bytes));
            Input {
                platform: "unknown",
                main: Some((file_name(path), blob)),
                ..Default::default()
            }
        }
        other => {
            return Err(format!(
                "app vetting reads apps: .app, .ipa, Mach-O, .apk/.xapk (this is {other:?})"
            ));
        }
    };
    if inp.name.is_empty() {
        inp.name = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
    }
    inp.input_sha256 = sha;
    inp.input_size = size;
    Ok(inp)
}

// ---- Apple checks ------------------------------------------------------------

/// Apple required-reason API categories and the symbols / selectors that
/// show their use (Apple: "Describing use of required reason API").
const REQUIRED_REASON: &[(&str, &[&str], &[&str])] = &[
    (
        "NSPrivacyAccessedAPICategoryFileTimestamp",
        &[
            "stat",
            "fstat",
            "fstatat",
            "lstat",
            "getattrlist",
            "fgetattrlist",
            "getattrlistat",
            "getattrlistbulk",
            "NSFileCreationDate",
            "NSFileModificationDate",
            "NSURLContentModificationDateKey",
            "NSURLCreationDateKey",
            "NSURLContentAccessDateKey",
            "NSURLAttributeModificationDateKey",
        ],
        &["creationDate", "modificationDate", "fileModificationDate"],
    ),
    (
        "NSPrivacyAccessedAPICategorySystemBootTime",
        &["mach_absolute_time"],
        &["systemUptime"],
    ),
    (
        "NSPrivacyAccessedAPICategoryDiskSpace",
        &[
            "statfs",
            "statvfs",
            "fstatfs",
            "fstatvfs",
            "NSFileSystemFreeSize",
            "NSFileSystemSize",
            "NSURLVolumeAvailableCapacityKey",
            "NSURLVolumeAvailableCapacityForImportantUsageKey",
            "NSURLVolumeAvailableCapacityForOpportunisticUsageKey",
            "NSURLVolumeTotalCapacityKey",
        ],
        &[],
    ),
    (
        "NSPrivacyAccessedAPICategoryActiveKeyboards",
        &[],
        &["activeInputModes"],
    ),
    (
        "NSPrivacyAccessedAPICategoryUserDefaults",
        &["OBJC_CLASS_$_NSUserDefaults"],
        &["standardUserDefaults"],
    ),
];

/// Selectors worth knowing about (collected from `__objc_methname`).
const SELECTORS: &[&str] = &[
    "systemUptime",
    "activeInputModes",
    "standardUserDefaults",
    "creationDate",
    "modificationDate",
    "fileModificationDate",
    "advertisingIdentifier",
    "evaluatePolicy:localizedReason:reply:",
    "addScriptMessageHandler:name:",
    "requestTrackingAuthorizationWithCompletionHandler:",
    "setAllowsArbitraryLoads:",
];

/// Imported symbol names, normalised (`_stat$INODE64` → `stat`).
fn import_names(img: &Image) -> HashSet<String> {
    img.imports
        .iter()
        .map(|i| {
            let n = i.name.trim_start_matches('_');
            if n.starts_with("OBJC_CLASS_$_") {
                n.to_string()
            } else {
                n.split('$').next().unwrap_or(n).to_string()
            }
        })
        .collect()
}

fn section_strings(img: &Image, sect: &str, mut f: impl FnMut(&str)) {
    let b = img.bytes();
    for s in &img.sections {
        if s.name.rsplit(',').next() != Some(sect) || s.file_size == 0 {
            continue;
        }
        let (o, n) = (s.file_offset as usize, s.file_size as usize);
        let Some(data) = b.get(o..o.saturating_add(n)) else {
            continue;
        };
        for part in data.split(|&c| c == 0) {
            if !part.is_empty()
                && let Ok(t) = std::str::from_utf8(part)
            {
                f(t);
            }
        }
    }
}

struct Native {
    imports: HashSet<String>,
    selectors: HashSet<String>,
    /// Classes defined in the binary (Swift names demangled).
    classes: Vec<String>,
    strings: Vec<String>,
    checks: Vec<insights::Check>,
    signing: Option<insights::Signing>,
    encrypted: bool,
    platform: drishti_model::Platform,
    /// Executable size in bytes.
    size: usize,
}

fn read_native(blob: Arc<Blob>) -> Result<Native, String> {
    let img = drishti_loader::load_image(blob.clone(), Some(Arch::Aarch64))
        .or_else(|_| drishti_loader::load_image(blob.clone(), None))
        .map_err(|e| e.to_string())?;
    let imports = import_names(&img);
    let mut selectors = HashSet::new();
    section_strings(&img, "__objc_methname", |t| {
        if SELECTORS.contains(&t) {
            selectors.insert(t.to_string());
        }
    });
    let mut classes = Vec::new();
    section_strings(&img, "__objc_classname", |t| {
        if classes.len() < 500_000 {
            classes.push(drishti_loader::objc::swift_class_name(t));
        }
    });
    let strings: Vec<String> = drishti_loader::strings(&blob, Some(&img), 6, MAX_STRINGS)
        .into_iter()
        .map(|s| s.value)
        .collect();
    let (checks, signing) = insights::hardening(&img);
    Ok(Native {
        imports,
        selectors,
        classes,
        strings,
        checks,
        signing,
        encrypted: img.encrypted,
        platform: img.platform,
        size: (*blob).as_ref().len(),
    })
}

fn bool_key(p: Option<&Plist>, key: &str) -> Option<bool> {
    p?.get(key)?.as_bool()
}

fn ats_checks(info: &Plist, ios: bool, out: &mut Vec<Finding>) {
    let ats = info.get("NSAppTransportSecurity");
    // A web browser (registered to open http/https links) must load any site.
    let browser = info
        .get("CFBundleURLTypes")
        .and_then(Plist::as_array)
        .unwrap_or(&[])
        .iter()
        .flat_map(|t| {
            t.get("CFBundleURLSchemes")
                .and_then(Plist::as_array)
                .unwrap_or(&[])
        })
        .any(|s| matches!(s.as_str(), Some("http") | Some("https")));
    let fix = "Remove the exception and serve the content over HTTPS (TLS 1.2+); if a host truly cannot, scope an exception to that one domain.";
    if bool_key(ats, "NSAllowsArbitraryLoads") == Some(true) && browser {
        out.push(
            f(
                "ATS-ARBITRARY-LOADS",
                "info",
                "MASVS-NETWORK-1",
                "App Transport Security is off (web browser)",
                "Expected for a web browser, which must open any site the user asks for; the browser's own HTTPS indicators protect the user.",
            )
            .ev(["Info.plist › NSAppTransportSecurity › NSAllowsArbitraryLoads = true".to_string(), "registered for http/https links".to_string()]),
        );
    } else if bool_key(ats, "NSAllowsArbitraryLoads") == Some(true) {
        out.push(
            f(
                "ATS-ARBITRARY-LOADS",
                if ios { "high" } else { "medium" },
                "MASVS-NETWORK-1",
                "App Transport Security is switched off",
                "NSAllowsArbitraryLoads = true lets the app send and receive data over unencrypted HTTP to any server.",
            )
            .ev(["Info.plist › NSAppTransportSecurity › NSAllowsArbitraryLoads = true".to_string()])
            .fix(fix),
        );
    } else {
        out.push(f(
            "ATS-ARBITRARY-LOADS",
            "pass",
            "MASVS-NETWORK-1",
            "App Transport Security is on",
            "Connections must use HTTPS unless a domain is exempted.",
        ));
    }
    if bool_key(ats, "NSAllowsArbitraryLoadsInWebContent") == Some(true) {
        out.push(
            f(
                "ATS-WEB-CONTENT",
                "low",
                "MASVS-NETWORK-1",
                "Web views may load unencrypted pages",
                "NSAllowsArbitraryLoadsInWebContent = true.",
            )
            .ev([
                "Info.plist › NSAppTransportSecurity › NSAllowsArbitraryLoadsInWebContent = true"
                    .to_string(),
            ])
            .fix(fix),
        );
    }
    if let Some(ex) = ats.and_then(|a| a.get("NSExceptionDomains")) {
        let mut weak = Vec::new();
        for d in ex.keys() {
            let e = ex.get(d);
            if bool_key(e, "NSExceptionAllowsInsecureHTTPLoads") == Some(true)
                || bool_key(e, "NSTemporaryExceptionAllowsInsecureHTTPLoads") == Some(true)
            {
                if benign_host(d) || d.chars().all(|c| c.is_ascii_digit() || c == '.') {
                    continue;
                }
                let sub = bool_key(e, "NSIncludesSubdomains") == Some(true);
                weak.push(format!("{d}{}", if sub { " (and subdomains)" } else { "" }));
            }
        }
        if !weak.is_empty() {
            out.push(
                f(
                    "ATS-INSECURE-DOMAINS",
                    "medium",
                    "MASVS-NETWORK-1",
                    "Unencrypted HTTP allowed for some domains",
                    format!("{} domain(s) are exempt from HTTPS.", weak.len()),
                )
                .ev(weak)
                .fix(fix),
            );
        }
    }
}

fn apple_checks(
    inp: &Input,
    nat: Option<&Native>,
    out: &mut Vec<Finding>,
    perms: &mut Vec<(String, String)>,
    pm: &mut Option<PrivacyManifest>,
) {
    let ios = inp.platform == "ios";
    let info = inp.info.as_ref();
    if let Some(info) = info {
        ats_checks(info, ios, out);
        // Custom URL schemes: input from other apps and web pages.
        let mut schemes = Vec::new();
        for t in info
            .get("CFBundleURLTypes")
            .and_then(Plist::as_array)
            .unwrap_or(&[])
        {
            for s in t
                .get("CFBundleURLSchemes")
                .and_then(Plist::as_array)
                .unwrap_or(&[])
            {
                if let Some(s) = s.as_str() {
                    schemes.push(format!("{s}://"));
                }
            }
        }
        if !schemes.is_empty() {
            out.push(
                f(
                    "URL-SCHEMES",
                    "info",
                    "MASVS-PLATFORM-1",
                    "Opens custom links",
                    "Any web page or app can open these links with parameters of its choosing; each handler must validate them.",
                )
                .ev(schemes),
            );
        }
        if bool_key(Some(info), "UIFileSharingEnabled") == Some(true) {
            out.push(
                f(
                    "FILE-SHARING",
                    "low",
                    "MASVS-STORAGE-2",
                    "App documents are visible in Finder / Files",
                    "UIFileSharingEnabled = true exposes the Documents folder to anyone with the unlocked device and a cable.",
                )
                .ev(["Info.plist › UIFileSharingEnabled = true".to_string()])
                .fix("Keep sensitive files out of Documents, or turn file sharing off."),
            );
        }
        // Usage descriptions = permissions the app may ask for.
        for k in info.keys() {
            if k.starts_with("NS") && k.ends_with("UsageDescription") {
                let reason = info.get_str(k).unwrap_or("").to_string();
                perms.push((
                    k.trim_start_matches("NS")
                        .trim_end_matches("UsageDescription")
                        .to_string(),
                    reason,
                ));
            }
        }
        let min = info
            .get_str("MinimumOSVersion")
            .or(info.get_str("LSMinimumSystemVersion"));
        if let Some(v) = min {
            let major: u32 = v
                .split('.')
                .next()
                .and_then(|m| m.parse().ok())
                .unwrap_or(0);
            let (floor, name) = if ios { (15, "iOS") } else { (11, "macOS") };
            if major > 0 && major < floor {
                out.push(
                    f(
                        "MIN-OS",
                        "low",
                        "MASVS-CODE-1",
                        "Runs on old, unpatched OS versions",
                        format!("Minimum {name} {v}; versions before {floor} no longer get security updates."),
                    )
                    .ev([format!("Info.plist › minimum OS = {v}")])
                    .fix("Raise the minimum OS version."),
                );
            } else if major > 0 {
                out.push(f(
                    "MIN-OS",
                    "pass",
                    "MASVS-CODE-1",
                    "Requires a supported OS",
                    format!("Minimum {name} {v}."),
                ));
            }
        }
    }
    let Some(n) = nat else {
        return;
    };
    if n.encrypted {
        out.push(f(
            "ENCRYPTED",
            "info",
            "MASVS-RESILIENCE-3",
            "Code is App Store–encrypted",
            "The executable's code is encrypted (FairPlay); checks that read code and text are limited. Review a decrypted copy for a complete result.",
        ));
    }
    // Binary protections (MASTG: "Make Sure That Free Security Features Are Activated" → MASVS-CODE-4).
    for c in &n.checks {
        let (id, sev) = match c.name {
            "PIE / ASLR" => ("PIE", "medium"),
            "Stack execution" => ("STACK-EXEC", "medium"),
            "Stack canary" => ("STACK-CANARY", "low"),
            "ARC" => ("ARC", "low"),
            _ => continue,
        };
        let mut s = if c.status == "good" { "pass" } else { sev };
        // A tiny launcher executable (Chrome, Electron) keeps its code in
        // frameworks: missing canary references there say nothing.
        if s == "low" && c.name == "Stack canary" && n.size < 1 << 20 {
            s = "info";
        }
        let mut x = f(id, s, "MASVS-CODE-4", c.name, c.detail.clone());
        if s != "pass" {
            x = x.fix("Rebuild with the compiler's default protections (-fpie, -fstack-protector-strong, ARC).");
        }
        out.push(x);
    }
    // Signing and entitlements.
    let ents: BTreeMap<String, String> = n
        .signing
        .as_ref()
        .map(|s| s.entitlements.iter().cloned().collect())
        .unwrap_or_default();
    let ent_true = |k: &str| ents.get(k).is_some_and(|v| v == "true");
    if let Some(s) = &n.signing {
        if !s.signed {
            out.push(
                f("UNSIGNED", "high", "MASVS-RESILIENCE-2", "Not code-signed", "The executable has no code signature, so the system cannot tell whether it was modified.")
                    .fix("Sign with a Developer ID or distribution certificate."),
            );
        } else if s.adhoc {
            out.push(
                f("ADHOC-SIGNED", "medium", "MASVS-RESILIENCE-2", "Signed ad hoc only", "An ad-hoc signature names no developer; anyone could have produced or modified this build.")
                    .fix("Sign with a Developer ID or distribution certificate."),
            );
        } else {
            out.push(f(
                "SIGNED",
                "pass",
                "MASVS-RESILIENCE-2",
                "Signed by a developer",
                format!(
                    "Team {}",
                    s.team_id.clone().unwrap_or_else(|| "unknown".into())
                ),
            ));
        }
        let apple_own = s.team_id.is_none()
            && s.identifier
                .as_deref()
                .is_some_and(|i| i.starts_with("com.apple."));
        if inp.platform == "macos" && s.signed && !s.adhoc && !inp.app_store && !apple_own {
            if s.hardened_runtime {
                out.push(f(
                    "HARDENED-RUNTIME",
                    "pass",
                    "MASVS-RESILIENCE-2",
                    "Hardened runtime on",
                    "Blocks code injection and debugger attachment by default.",
                ));
            } else {
                out.push(
                    f(
                        "HARDENED-RUNTIME",
                        "medium",
                        "MASVS-RESILIENCE-2",
                        "Hardened runtime off",
                        "Other processes can inject code into this app or attach a debugger.",
                    )
                    .fix("Enable the hardened runtime (required for notarization)."),
                );
            }
        }
    }
    if ent_true("get-task-allow") || ent_true("com.apple.security.get-task-allow") {
        out.push(
            f(
                "DEBUGGABLE",
                "high",
                "MASVS-RESILIENCE-4",
                "Debug build: any process may attach a debugger",
                "The get-task-allow entitlement is set, as in development builds.",
            )
            .ev(["entitlement get-task-allow = true".to_string()])
            .fix("Ship a release build signed for distribution."),
        );
    } else if n.signing.as_ref().is_some_and(|s| s.signed) {
        out.push(f(
            "DEBUGGABLE",
            "pass",
            "MASVS-RESILIENCE-4",
            "Not a debug build",
            "get-task-allow is not set.",
        ));
    }
    let risky = [
        (
            "com.apple.security.cs.disable-library-validation",
            "medium",
            "Loads libraries signed by anyone (enables code injection).",
        ),
        (
            "com.apple.security.cs.allow-dyld-environment-variables",
            "medium",
            "Honours DYLD_* variables (enables code injection).",
        ),
        (
            "com.apple.security.cs.allow-unsigned-executable-memory",
            "medium",
            "May run unsigned code generated in memory.",
        ),
        (
            "com.apple.security.cs.disable-executable-page-protection",
            "high",
            "Turns off executable memory protection entirely.",
        ),
        (
            "com.apple.security.cs.allow-jit",
            "low",
            "May generate code at run time (JIT).",
        ),
        (
            "com.apple.security.cs.debugger",
            "low",
            "May attach to other processes as a debugger.",
        ),
    ];
    for (k, sev, why) in risky {
        if ent_true(k) {
            out.push(
                f(
                    &format!(
                        "ENT-{}",
                        k.rsplit('.').next().unwrap_or(k).to_ascii_uppercase()
                    ),
                    sev,
                    "MASVS-RESILIENCE-2",
                    "Weakening entitlement",
                    why,
                )
                .ev([format!("entitlement {k} = true")])
                .fix("Remove the exception unless the app genuinely needs it, and document why."),
            );
        }
    }
    if inp.platform == "macos" && n.signing.as_ref().is_some_and(|s| s.signed) {
        if ent_true("com.apple.security.app-sandbox") {
            out.push(f("APP-SANDBOX", "pass", "MASVS-PRIVACY-1", "Runs in the App Sandbox", "Access to files, devices and the network is limited to what its entitlements grant."));
        } else {
            out.push(f("APP-SANDBOX", "info", "MASVS-PRIVACY-1", "Not sandboxed", "The app can read and change anything the user can. Common outside the Mac App Store, but it widens the damage of any flaw."));
        }
    }
    let has = |s: &str| n.imports.contains(s);
    let sel = |s: &str| n.selectors.contains(s);
    // Weak crypto and randomness.
    let weak_hash: Vec<String> = ["CC_MD5", "CC_MD4", "CC_MD2", "CC_SHA1"]
        .into_iter()
        .filter(|s| has(s))
        .map(|s| format!("imports {s}"))
        .collect();
    if !weak_hash.is_empty() {
        out.push(
            f("WEAK-HASH", "low", "MASVS-CRYPTO-1", "Uses broken hash functions", "MD5/SHA-1 are fine for checksums but must not protect passwords, signatures or integrity.")
                .ev(weak_hash)
                .fix("Use SHA-256 or better (CryptoKit) wherever security depends on the hash."),
        );
    }
    let weak_rand: Vec<String> = ["rand", "srand", "random", "srandom", "drand48"]
        .into_iter()
        .filter(|s| has(s))
        .map(|s| format!("imports {s}"))
        .collect();
    if !weak_rand.is_empty() {
        out.push(
            f(
                "WEAK-RANDOM",
                "low",
                "MASVS-CRYPTO-1",
                "Uses a predictable random generator",
                "rand()/random() are predictable; keys, tokens and nonces need a secure generator.",
            )
            .ev(weak_rand)
            .fix("Use SecRandomCopyBytes or arc4random_buf for anything security-related."),
        );
    }
    let banned: Vec<String> = ["gets", "strcpy", "strcat", "sprintf", "vsprintf"]
        .into_iter()
        .filter(|s| has(s))
        .map(|s| format!("imports {s}"))
        .collect();
    if !banned.is_empty() {
        let sev = if has("gets") { "high" } else { "low" };
        out.push(
            f(
                "UNSAFE-C",
                sev,
                "MASVS-CODE-4",
                "Calls unbounded C string functions",
                "These copy without a length limit; with untrusted input they overflow memory.",
            )
            .ev(banned)
            .fix("Use the bounded forms (strlcpy, strlcat, snprintf) or Swift strings."),
        );
    }
    if has("OBJC_CLASS_$_UIWebView") {
        out.push(
            f("UIWEBVIEW", "medium", "MASVS-PLATFORM-2", "Uses the deprecated UIWebView", "UIWebView cannot disable JavaScript per page or isolate content, and Apple rejects new apps that use it.")
                .ev(["references class UIWebView".to_string()])
                .fix("Move to WKWebView."),
        );
    }
    if sel("addScriptMessageHandler:name:") {
        out.push(
            f("JS-BRIDGE", "info", "MASVS-PLATFORM-2", "Web pages can call native code", "WKWebView script message handlers expose native functions to JavaScript; only trusted pages should be loaded.")
                .ev(["selector addScriptMessageHandler:name:".to_string()]),
        );
    }
    // Local authentication without the Keychain (event-based biometrics).
    if sel("evaluatePolicy:localizedReason:reply:") {
        if has("SecAccessControlCreateWithFlags") {
            out.push(f(
                "BIOMETRIC",
                "pass",
                "MASVS-AUTH-2",
                "Biometrics tied to the Keychain",
                "Face ID/Touch ID guards a Keychain item (SecAccessControlCreateWithFlags).",
            ));
        } else {
            out.push(
                f("BIOMETRIC", "low", "MASVS-AUTH-2", "Biometric check is only a yes/no event", "LAContext.evaluatePolicy is used without a Keychain access control, so a hooked process can skip the check.")
                    .ev(["selector evaluatePolicy:localizedReason:reply:".to_string()])
                    .fix("Protect the secret with a Keychain item created with SecAccessControlCreateWithFlags(.biometryCurrentSet)."),
            );
        }
    }
    // Tracking identifiers.
    let idfa = has("OBJC_CLASS_$_ASIdentifierManager") || sel("advertisingIdentifier");
    if idfa {
        let att = has("OBJC_CLASS_$_ATTrackingManager")
            || sel("requestTrackingAuthorizationWithCompletionHandler:");
        let declared = info
            .and_then(|i| i.get_str("NSUserTrackingUsageDescription"))
            .is_some();
        if ios && !(att && declared) {
            out.push(
                f("IDFA-NO-ATT", "medium", "MASVS-PRIVACY-2", "Reads the advertising ID without the tracking prompt", "The code can read the IDFA, but the App Tracking Transparency request or its explanation is missing.")
                    .ev(["references ASIdentifierManager / advertisingIdentifier".to_string()])
                    .fix("Ask with ATTrackingManager and declare NSUserTrackingUsageDescription, or remove IDFA access."),
            );
        } else {
            out.push(f("IDFA", "info", "MASVS-PRIVACY-2", "Can read the advertising ID", "The code references the IDFA (ASIdentifierManager); tracking must be declared and asked for."));
        }
    }
    // Anti-debugging and jailbreak detection (information).
    let s_has = |needles: &[&str]| -> Vec<String> {
        let mut v: Vec<String> = n
            .strings
            .iter()
            .filter(|s| needles.iter().any(|x| s.contains(x)))
            .take(5)
            .cloned()
            .collect();
        v.dedup();
        v
    };
    if ios {
        let jb = s_has(&[
            "/Applications/Cydia.app",
            "cydia://",
            "/usr/sbin/sshd",
            "/etc/apt",
            "/private/var/lib/apt",
            "Sileo.app",
            "/bin/bash",
        ]);
        out.push(if jb.is_empty() {
            f("JAILBREAK-DETECTION", "info", "MASVS-RESILIENCE-1", "No jailbreak detection found", "Typical jailbreak paths are not referenced. Needed only for apps that handle high-value data.")
        } else {
            f("JAILBREAK-DETECTION", "pass", "MASVS-RESILIENCE-1", "Checks for jailbreaks", "References paths that only exist on jailbroken devices.").ev(jb)
        });
    }
    let dbg = has("ptrace") || n.strings.iter().any(|s| s == "PT_DENY_ATTACH");
    out.push(if dbg {
        f(
            "ANTI-DEBUG",
            "pass",
            "MASVS-RESILIENCE-4",
            "Resists debuggers",
            "Imports ptrace (PT_DENY_ATTACH).",
        )
        .ev(["imports ptrace".to_string()])
    } else {
        f(
            "ANTI-DEBUG",
            "info",
            "MASVS-RESILIENCE-4",
            "No anti-debugging found",
            "No ptrace/PT_DENY_ATTACH. Needed only for apps that must resist analysis.",
        )
    });
    // Certificate pinning.
    let pin_classes: Vec<String> = n
        .classes
        .iter()
        .filter(|c| c.contains("TrustKit") || c.contains("Pinning") || c.contains("Pinner"))
        .take(5)
        .cloned()
        .collect();
    let pin_strings = s_has(&[
        "pinnedCertificates",
        "SSLPinningMode",
        "kTSKPublicKeyHashes",
        "publicKeyHashes",
        "pinnedPublicKeys",
    ]);
    out.push(if pin_classes.is_empty() && pin_strings.is_empty() {
        f("PINNING", "info", "MASVS-NETWORK-2", "No certificate pinning found", "Connections trust any certificate the device trusts. Pinning matters for apps whose servers an attacker could impersonate with a rogue CA.")
    } else {
        f("PINNING", "pass", "MASVS-NETWORK-2", "Pins server certificates", "Pinning code or configuration is present.").ev(pin_classes.into_iter().chain(pin_strings))
    });
    // Privacy manifest (required-reason APIs).
    let mut used: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (cat, syms, sels) in REQUIRED_REASON {
        let mut ev: Vec<String> = syms
            .iter()
            .filter(|s| has(s))
            .map(|s| format!("imports {s}"))
            .collect();
        ev.extend(
            sels.iter()
                .filter(|s| sel(s))
                .map(|s| format!("selector {s}")),
        );
        if !ev.is_empty() {
            used.insert(cat.to_string(), ev);
        }
    }
    // The app's own manifest (top level), and every manifest in the app:
    // libraries linked in ship theirs in resource bundles, and Apple
    // combines them all.
    let own = inp
        .manifests
        .iter()
        .filter(|(p, _)| {
            let depth = p.matches('/').count();
            !p.contains(".framework/") && !p.contains(".bundle/") && depth <= 2
        })
        .map(|(_, pl)| pl)
        .next();
    let mut declared: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut declared_by: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (path, pl) in &inp.manifests {
        let framework = path.contains(".framework/");
        for t in pl
            .get("NSPrivacyAccessedAPITypes")
            .and_then(Plist::as_array)
            .unwrap_or(&[])
        {
            if let Some(cat) = t.get_str("NSPrivacyAccessedAPIType") {
                // An embedded framework's manifest covers the framework's own
                // binary, not the main executable.
                if framework {
                    continue;
                }
                let e = declared.entry(cat.to_string()).or_default();
                for r in t
                    .get("NSPrivacyAccessedAPITypeReasons")
                    .and_then(Plist::as_array)
                    .unwrap_or(&[])
                    .iter()
                    .filter_map(|r| r.as_str())
                {
                    if !e.iter().any(|x| x == r) {
                        e.push(r.to_string());
                    }
                }
                declared_by
                    .entry(cat.to_string())
                    .or_default()
                    .push(path.clone());
            }
        }
    }
    let missing: Vec<String> = used
        .keys()
        .filter(|k| !declared.contains_key(*k))
        .cloned()
        .collect();
    let tracking = own
        .and_then(|p| p.get("NSPrivacyTracking"))
        .and_then(Plist::as_bool);
    let tracking_domains: Vec<String> = own
        .and_then(|p| p.get("NSPrivacyTrackingDomains"))
        .and_then(Plist::as_array)
        .unwrap_or(&[])
        .iter()
        .filter_map(|d| d.as_str().map(str::to_string))
        .collect();
    if inp.platform == "ios" || inp.platform == "macos" {
        // Apple enforces manifests on App Store uploads (ITMS-91053).
        let (sev, scope) = if inp.app_store {
            (
                if ios { "medium" } else { "low" },
                "Apple rejects App Store uploads (ITMS-91053) whose code uses required-reason APIs that no privacy manifest in the app declares.",
            )
        } else {
            (
                "info",
                "This copy is distributed outside the Mac App Store, where Apple does not require a manifest; it matters if the app is submitted to the store.",
            )
        };
        if !missing.is_empty() {
            out.push(
                f(
                    if own.is_none() { "PRIVACY-MANIFEST" } else { "PRIVACY-MANIFEST-MISSING-API" },
                    sev,
                    "MASVS-PRIVACY-3",
                    if own.is_none() { "No privacy manifest for APIs the app uses" } else { "Privacy manifest leaves out APIs the code uses" },
                    format!("{} required-reason API categor{} used by the main executable but declared by no manifest in the app. {scope}", missing.len(), if missing.len() == 1 { "y is" } else { "ies are" }),
                )
                .ev(missing.iter().map(|m| format!("{}: {}", m.trim_start_matches("NSPrivacyAccessedAPICategory"), used.get(m).map(|v| v.join(", ")).unwrap_or_default())))
                .fix("Declare these categories with approved reasons in the app's PrivacyInfo.xcprivacy."),
            );
        } else if !used.is_empty() {
            out.push(
                f(
                    "PRIVACY-MANIFEST",
                    "pass",
                    "MASVS-PRIVACY-3",
                    "Required-reason APIs are declared",
                    format!(
                        "All {} categor{} the code uses are declared{}.",
                        used.len(),
                        if used.len() == 1 { "y" } else { "ies" },
                        if own.is_none() {
                            " (by the libraries' manifests; the app has none of its own)"
                        } else {
                            ""
                        }
                    ),
                )
                .ev(declared_by
                    .iter()
                    .filter(|(c, _)| used.contains_key(*c))
                    .map(|(c, f)| {
                        format!(
                            "{} ← {}",
                            c.trim_start_matches("NSPrivacyAccessedAPICategory"),
                            f.first().cloned().unwrap_or_default()
                        )
                    })),
            );
        }
        *pm = Some(PrivacyManifest {
            files: inp.manifests.iter().map(|(p, _)| p.clone()).collect(),
            tracking,
            tracking_domains,
            declared,
            used,
            missing,
        });
    }
}

// ---- Android checks ----------------------------------------------------------

/// Permissions that need a strong reason (Google Play restricts most).
const SENSITIVE_PERMS: &[&str] = &[
    "READ_SMS",
    "RECEIVE_SMS",
    "SEND_SMS",
    "READ_CALL_LOG",
    "WRITE_CALL_LOG",
    "PROCESS_OUTGOING_CALLS",
    "QUERY_ALL_PACKAGES",
    "REQUEST_INSTALL_PACKAGES",
    "SYSTEM_ALERT_WINDOW",
    "MANAGE_EXTERNAL_STORAGE",
    "ACCESS_BACKGROUND_LOCATION",
    "READ_CONTACTS",
    "RECORD_AUDIO",
    "CAMERA",
    "ACCESS_FINE_LOCATION",
    "BODY_SENSORS",
    "READ_PHONE_STATE",
    "PACKAGE_USAGE_STATS",
    "BIND_ACCESSIBILITY_SERVICE",
    "BIND_DEVICE_ADMIN",
    "READ_MEDIA_IMAGES",
    "READ_EXTERNAL_STORAGE",
];

fn android_checks(
    inp: &Input,
    a: &Android,
    out: &mut Vec<Finding>,
    perms: &mut Vec<(String, String)>,
    strings: &mut Vec<String>,
    classes: &mut Vec<String>,
    app: &mut AppId,
) {
    let m = &a.manifest;
    let root = m.first();
    if let Some(r) = root {
        app.bundle_id = r.attr("package").map(str::to_string);
        app.version = r.attr("versionName").map(str::to_string);
    }
    let sdk = m.iter().find(|e| e.name == "uses-sdk");
    let min_sdk: Option<u32> = sdk
        .and_then(|e| e.attr("minSdkVersion"))
        .and_then(|v| v.parse().ok());
    let target: u32 = sdk
        .and_then(|e| e.attr("targetSdkVersion"))
        .and_then(|v| v.parse().ok())
        .or(min_sdk)
        .unwrap_or(1);
    if let Some(ms) = min_sdk {
        app.min_os = Some(format!("Android API {ms}"));
        if ms < 24 {
            out.push(
                f(
                    "MIN-SDK",
                    "low",
                    "MASVS-CODE-1",
                    "Runs on old, unpatched Android versions",
                    format!("minSdkVersion {ms} (Android 7.0 is API 24)."),
                )
                .ev([format!("AndroidManifest › uses-sdk › minSdkVersion = {ms}")])
                .fix("Raise minSdkVersion."),
            );
        } else {
            out.push(f(
                "MIN-SDK",
                "pass",
                "MASVS-CODE-1",
                "Requires a supported Android version",
                format!("minSdkVersion {ms}."),
            ));
        }
    }
    let appl = m.iter().find(|e| e.name == "application");
    if appl.and_then(|e| e.flag("debuggable")) == Some(true) {
        out.push(
            f("DEBUGGABLE", "high", "MASVS-RESILIENCE-4", "Debuggable build", "android:debuggable=\"true\": anyone with a USB cable can attach a debugger and read the app's data.")
                .ev(["AndroidManifest › application › debuggable = true".to_string()])
                .fix("Ship a release build (debuggable is false by default)."),
        );
    } else {
        out.push(f(
            "DEBUGGABLE",
            "pass",
            "MASVS-RESILIENCE-4",
            "Not debuggable",
            "android:debuggable is not set.",
        ));
    }
    match appl.and_then(|e| e.flag("allowBackup")) {
        Some(false) => out.push(f("ALLOW-BACKUP", "pass", "MASVS-STORAGE-2", "App data is not backed up", "android:allowBackup=\"false\".")),
        v => out.push(
            f("ALLOW-BACKUP", "low", "MASVS-STORAGE-2", "App data can be copied off the device by backup", if v == Some(true) { "android:allowBackup=\"true\"." } else { "android:allowBackup is not set (it defaults to true)." })
                .ev([format!("AndroidManifest › application › allowBackup = {}", v.map(|b| b.to_string()).unwrap_or_else(|| "(default true)".into()))])
                .fix("Set allowBackup=\"false\", or exclude sensitive files with dataExtractionRules / fullBackupContent."),
        ),
    }
    let nsc = appl.and_then(|e| e.attr("networkSecurityConfig")).is_some();
    match appl.and_then(|e| e.flag("usesCleartextTraffic")) {
        Some(true) => out.push(
            f("CLEARTEXT", "medium", "MASVS-NETWORK-1", "Unencrypted HTTP allowed", "android:usesCleartextTraffic=\"true\".")
                .ev(["AndroidManifest › application › usesCleartextTraffic = true".to_string()])
                .fix("Set usesCleartextTraffic=\"false\" and use HTTPS; allow exceptions per domain in a network security config."),
        ),
        None if target < 28 && !nsc => out.push(
            f("CLEARTEXT", "low", "MASVS-NETWORK-1", "Unencrypted HTTP allowed by default", format!("targetSdkVersion {target} (< 28) permits cleartext traffic unless turned off."))
                .fix("Target API 28+ or set usesCleartextTraffic=\"false\"."),
        ),
        _ => out.push(f("CLEARTEXT", "pass", "MASVS-NETWORK-1", "Cleartext traffic off", if nsc { "Governed by a network security config." } else { "Off by default for this target SDK." })),
    }
    // Permissions.
    let mut sensitive = Vec::new();
    for e in m
        .iter()
        .filter(|e| e.name == "uses-permission" || e.name == "uses-permission-sdk-23")
    {
        if let Some(p) = e.attr("name") {
            perms.push((p.to_string(), String::new()));
            let short = p.rsplit('.').next().unwrap_or(p);
            if SENSITIVE_PERMS.contains(&short) {
                sensitive.push(p.to_string());
            }
        }
    }
    for e in m.iter().filter(|e| e.name == "service") {
        if e.attr("permission")
            .is_some_and(|p| p.ends_with("BIND_ACCESSIBILITY_SERVICE"))
        {
            sensitive.push(format!(
                "accessibility service {}",
                e.attr("name").unwrap_or("?")
            ));
        }
    }
    if !sensitive.is_empty() {
        out.push(
            f("SENSITIVE-PERMISSIONS", "low", "MASVS-PRIVACY-1", "Asks for sensitive permissions", format!("{} permission(s) give access to messages, calls, location, other apps or the screen; each needs a clear purpose.", sensitive.len()))
                .ev(sensitive)
                .fix("Remove permissions the app does not need; prefer the narrower alternatives (photo picker, approximate location)."),
        );
    }
    // Exported components without a permission.
    let mut exported = Vec::new();
    let mut providers = Vec::new();
    for (i, e) in m.iter().enumerate() {
        if !matches!(
            e.name.as_str(),
            "activity" | "activity-alias" | "service" | "receiver" | "provider"
        ) {
            continue;
        }
        let has_filter = m[i + 1..]
            .iter()
            .take_while(|c| c.depth > e.depth)
            .any(|c| c.name == "intent-filter");
        let exp = match e.flag("exported") {
            Some(v) => v,
            None => has_filter && target < 31,
        };
        let launcher = m[i + 1..]
            .iter()
            .take_while(|c| c.depth > e.depth)
            .any(|c| {
                c.name == "category" && c.attr("name") == Some("android.intent.category.LAUNCHER")
            });
        if exp && e.attr("permission").is_none() && !launcher {
            let n = format!("{} {}", e.name, e.attr("name").unwrap_or("?"));
            if e.name == "provider" {
                providers.push(n);
            } else {
                exported.push(n);
            }
        }
    }
    if !providers.is_empty() {
        out.push(
            f("EXPORTED-PROVIDER", "medium", "MASVS-PLATFORM-1", "Data providers open to other apps", "Exported content providers without a permission can be queried by any installed app.")
                .ev(providers)
                .fix("Set exported=\"false\" or protect them with a signature-level permission."),
        );
    }
    if !exported.is_empty() {
        out.push(
            f("EXPORTED-COMPONENTS", "low", "MASVS-PLATFORM-1", "Components other apps can start", format!("{} activities/services/receivers accept intents from any app; each must validate what it receives.", exported.len()))
                .ev(exported)
                .fix("Set exported=\"false\" where not needed; require a permission otherwise."),
        );
    }
    if a.signatures.iter().all(|s| s.ends_with(".SF")) {
        out.push(f(
            "APK-SIGNATURE",
            "info",
            "MASVS-RESILIENCE-2",
            "No v1 signature block",
            "No META-INF certificate file; the APK may use only v2+/v3 signing (not checked here).",
        ));
    } else {
        out.push(
            f(
                "APK-SIGNATURE",
                "pass",
                "MASVS-RESILIENCE-2",
                "APK is signed",
                "META-INF holds a signing certificate.",
            )
            .ev(a.signatures.iter().take(3).cloned()),
        );
    }
    // Code: string literals and called framework methods.
    let keep_str = |s: &str| {
        s.contains("http://")
            || s.contains("https://")
            || s.contains("/ECB")
            || s == "AES"
            || s.starts_with("DES")
            || s == "RC4"
            || s == "ARCFOUR"
            || s == "MD5"
            || s == "SHA1"
            || s == "SHA-1"
            || s.contains("PRIVATE KEY")
            || ["AKIA", "AIza", "sk_live_", "ghp_", "xox", "hooks.slack.com"]
                .iter()
                .any(|p| s.contains(p))
            || [
                "/system/xbin/su",
                "/system/app/Superuser.apk",
                "com.topjohnwu.magisk",
                "test-keys",
                "/sbin/su",
            ]
            .iter()
            .any(|p| s.contains(p))
    };
    const CALLS: &[(&str, &str)] = &[
        ("android.webkit.WebSettings", "setJavaScriptEnabled"),
        ("android.webkit.WebSettings", "setAllowFileAccess"),
        (
            "android.webkit.WebSettings",
            "setAllowUniversalAccessFromFileURLs",
        ),
        (
            "android.webkit.WebSettings",
            "setAllowFileAccessFromFileURLs",
        ),
        ("android.webkit.WebView", "addJavascriptInterface"),
        ("android.webkit.WebView", "setWebContentsDebuggingEnabled"),
        ("java.util.Random", "<init>"),
        ("android.util.Log", "d"),
        ("android.util.Log", "v"),
        (
            "com.google.android.gms.ads.identifier.AdvertisingIdClient",
            "getAdvertisingIdInfo",
        ),
        ("okhttp3.CertificatePinner", "<init>"),
        ("okhttp3.CertificatePinner$Builder", "add"),
        ("android.webkit.SslErrorHandler", "proceed"),
        (
            "javax.net.ssl.HttpsURLConnection",
            "setDefaultHostnameVerifier",
        ),
        (
            "org.apache.http.conn.ssl.SSLSocketFactory",
            "setHostnameVerifier",
        ),
        (
            "android.hardware.biometrics.BiometricPrompt",
            "authenticate",
        ),
        ("androidx.biometric.BiometricPrompt", "authenticate"),
        (
            "com.google.android.play.core.integrity.IntegrityManager",
            "requestIntegrityToken",
        ),
        ("com.google.android.gms.safetynet.SafetyNetClient", "attest"),
    ];
    let mut called: BTreeSet<String> = BTreeSet::new();
    let mut trust_managers = Vec::new();
    for b in &a.dex {
        let scan = drishti_loader::dex::scan(b, &mut |s| keep_str(s));
        for c in &scan.classes {
            if classes.len() < 2_000_000 {
                classes.push(c.name.clone());
            }
            if libs::by_java(&c.name).is_none()
                && c.methods.iter().any(|m| m == "checkServerTrusted")
                && trust_managers.len() < 10
            {
                trust_managers.push(c.name.clone());
            }
        }
        for u in scan.string_uses {
            if strings.len() < 200_000 {
                strings.push(u.string);
            }
        }
        for (c, n) in drishti_loader::dex::method_refs(b, &mut |c, n| {
            CALLS.iter().any(|(cc, nn)| *cc == c && *nn == n)
        }) {
            called.insert(format!("{c}.{n}"));
        }
    }
    let call = |c: &str, n: &str| called.contains(&format!("{c}.{n}"));
    let crypto: Vec<String> = strings
        .iter()
        .filter(|s| {
            s.contains("/ECB")
                || *s == "AES"
                || s.starts_with("DES")
                || *s == "RC4"
                || *s == "ARCFOUR"
        })
        .map(|s| format!("Cipher \"{s}\""))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !crypto.is_empty() {
        out.push(
            f("WEAK-CIPHER", "medium", "MASVS-CRYPTO-1", "Weak cipher or mode", "ECB mode (also the default for a bare \"AES\"), DES and RC4 leak patterns or are broken.")
                .ev(crypto)
                .fix("Use AES/GCM/NoPadding with a random IV."),
        );
    }
    let hashes: Vec<String> = strings
        .iter()
        .filter(|s| *s == "MD5" || *s == "SHA1" || *s == "SHA-1")
        .map(|s| format!("MessageDigest \"{s}\""))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if !hashes.is_empty() {
        out.push(
            f("WEAK-HASH", "low", "MASVS-CRYPTO-1", "Uses broken hash functions", "MD5/SHA-1 are fine for checksums but must not protect passwords, signatures or integrity.")
                .ev(hashes)
                .fix("Use SHA-256 or better wherever security depends on the hash."),
        );
    }
    if call("java.util.Random", "<init>") {
        out.push(
            f(
                "WEAK-RANDOM",
                "info",
                "MASVS-CRYPTO-1",
                "Uses java.util.Random",
                "Predictable; fine for UI, never for keys or tokens.",
            )
            .ev(["new java.util.Random()".to_string()])
            .fix("Use java.security.SecureRandom for anything security-related."),
        );
    }
    if call("android.webkit.WebView", "addJavascriptInterface") {
        out.push(
            f("JS-BRIDGE", "medium", "MASVS-PLATFORM-2", "Web pages can call Java code", "addJavascriptInterface exposes Java methods to every page the WebView loads.")
                .ev(["calls WebView.addJavascriptInterface".to_string()])
                .fix("Load only trusted HTTPS content in WebViews with a bridge, and expose the minimum."),
        );
    }
    let file_access: Vec<String> = [
        "setAllowUniversalAccessFromFileURLs",
        "setAllowFileAccessFromFileURLs",
    ]
    .into_iter()
    .filter(|n| call("android.webkit.WebSettings", n))
    .map(|n| format!("calls WebSettings.{n}"))
    .collect();
    if !file_access.is_empty() {
        out.push(
            f(
                "WEBVIEW-FILE-ACCESS",
                "medium",
                "MASVS-PLATFORM-2",
                "WebView file access across origins",
                "Pages loaded from files may read other files or any website.",
            )
            .ev(file_access)
            .fix("Leave these settings off (the default)."),
        );
    }
    if call("android.webkit.WebView", "setWebContentsDebuggingEnabled") {
        out.push(f("WEBVIEW-DEBUG", "low", "MASVS-RESILIENCE-4", "WebView debugging can be switched on", "setWebContentsDebuggingEnabled is called; make sure it is false in release builds.").ev(["calls WebView.setWebContentsDebuggingEnabled".to_string()]));
    }
    if call("android.webkit.SslErrorHandler", "proceed") {
        out.push(
            f("SSL-ERROR-PROCEED", "high", "MASVS-NETWORK-1", "WebView ignores certificate errors", "SslErrorHandler.proceed() continues loading after a TLS error, allowing interception.")
                .ev(["calls SslErrorHandler.proceed".to_string()])
                .fix("Call handler.cancel() on SSL errors."),
        );
    }
    if !trust_managers.is_empty() {
        out.push(
            f("CUSTOM-TRUSTMANAGER", "medium", "MASVS-NETWORK-1", "Custom certificate validation", "The app implements its own X509TrustManager; a common mistake is one that accepts every certificate.")
                .ev(trust_managers)
                .fix("Use the platform's default validation; for pinning use a network security config or OkHttp CertificatePinner."),
        );
    }
    if strings
        .iter()
        .any(|s| s.contains("ALLOW_ALL_HOSTNAME_VERIFIER"))
    {
        out.push(
            f(
                "HOSTNAME-VERIFIER",
                "high",
                "MASVS-NETWORK-1",
                "Accepts any server name",
                "ALLOW_ALL_HOSTNAME_VERIFIER disables hostname checks.",
            )
            .fix("Use the default hostname verifier."),
        );
    }
    let debug_logs = call("android.util.Log", "d") || call("android.util.Log", "v");
    if debug_logs {
        out.push(f("DEBUG-LOGS", "info", "MASVS-STORAGE-2", "Writes debug logs", "Log.d / Log.v calls are present; make sure they do not log personal data or tokens in release builds.").ev(["calls android.util.Log.d/v".to_string()]));
    }
    let pinned = call("okhttp3.CertificatePinner", "<init>")
        || call("okhttp3.CertificatePinner$Builder", "add");
    out.push(if pinned {
        f(
            "PINNING",
            "pass",
            "MASVS-NETWORK-2",
            "Pins server certificates",
            "Uses OkHttp CertificatePinner.",
        )
    } else {
        f(
            "PINNING",
            "info",
            "MASVS-NETWORK-2",
            "No certificate pinning found in code",
            "No OkHttp CertificatePinner (a network security config may still pin; not read here).",
        )
    });
    let root: Vec<String> = strings
        .iter()
        .filter(|s| {
            [
                "/system/xbin/su",
                "/system/app/Superuser.apk",
                "com.topjohnwu.magisk",
                "test-keys",
                "/sbin/su",
            ]
            .iter()
            .any(|p| s.contains(p))
        })
        .take(5)
        .cloned()
        .collect();
    let integrity = call(
        "com.google.android.play.core.integrity.IntegrityManager",
        "requestIntegrityToken",
    ) || call("com.google.android.gms.safetynet.SafetyNetClient", "attest");
    out.push(if root.is_empty() && !integrity {
        f(
            "ROOT-DETECTION",
            "info",
            "MASVS-RESILIENCE-1",
            "No root detection or integrity check found",
            "Needed only for apps that handle high-value data.",
        )
    } else {
        let mut e = root;
        if integrity {
            e.push("calls Play Integrity / SafetyNet".into());
        }
        f(
            "ROOT-DETECTION",
            "pass",
            "MASVS-RESILIENCE-1",
            "Checks device integrity",
            "Looks for root or asks Google for a device attestation.",
        )
        .ev(e)
    });
    if call(
        "com.google.android.gms.ads.identifier.AdvertisingIdClient",
        "getAdvertisingIdInfo",
    ) {
        out.push(f("ADVERTISING-ID", "info", "MASVS-PRIVACY-2", "Reads the advertising ID", "AdvertisingIdClient.getAdvertisingIdInfo identifies the device across apps; must be disclosed in the Data safety form.").ev(["calls AdvertisingIdClient.getAdvertisingIdInfo".to_string()]));
    }
    if call("androidx.biometric.BiometricPrompt", "authenticate")
        || call(
            "android.hardware.biometrics.BiometricPrompt",
            "authenticate",
        )
    {
        out.push(f("BIOMETRIC", "info", "MASVS-AUTH-2", "Uses biometric login", "BiometricPrompt is called; it should unlock a Keystore key (CryptoObject), not just return success."));
    }
    let _ = inp;
}

// ---- shared checks -----------------------------------------------------------

fn text_checks(strings: &[String], out: &mut Vec<Finding>, endpoints: &mut BTreeSet<String>) {
    let mut secrets: BTreeMap<(&str, &str), BTreeSet<String>> = BTreeMap::new();
    let mut cleartext: BTreeSet<String> = BTreeSet::new();
    for s in strings {
        for (kind, sev, v) in secrets_in(s) {
            secrets.entry((kind, sev)).or_default().insert(v);
        }
        let mut rest = s.as_str();
        while let Some(i) = rest.find("://") {
            let start = rest[..i]
                .rfind(|c: char| !c.is_ascii_alphanumeric())
                .map(|p| p + 1)
                .unwrap_or(0);
            let scheme = &rest[start..i];
            let url = &rest[start..];
            if (scheme == "http" || scheme == "https")
                && let Some(h) = host_of(url)
            {
                if endpoints.len() < 500
                    && !benign_host(&h)
                    && !h.chars().all(|c| c.is_ascii_digit() || c == '.')
                {
                    endpoints.insert(h.clone());
                }
                if scheme == "http" && !benign_http(url) && cleartext.len() < 200 {
                    cleartext.insert(h);
                }
            }
            rest = &rest[i + 3..];
        }
    }
    for ((kind, sev), vals) in secrets {
        let fix = if sev == "info" {
            "Client keys ship with every app; make sure this one is restricted (by app id and API) in the provider's console."
        } else {
            "Revoke the key now, move the secret to a server, and issue the app short-lived tokens instead."
        };
        let detail = if sev == "info" {
            format!(
                "{} {kind}(s) in the app. These are meant to be public but must be restricted.",
                vals.len()
            )
        } else {
            format!(
                "{} {kind}(s) are embedded in the app; anyone who downloads it can extract and use them.",
                vals.len()
            )
        };
        out.push(
            f(
                &format!("SECRET-{}", kind.to_ascii_uppercase().replace(' ', "-")),
                sev,
                "MASVS-CRYPTO-2",
                &format!("Hard-coded {kind}"),
                detail,
            )
            .ev(vals)
            .fix(fix),
        );
    }
    if !cleartext.is_empty() {
        out.push(
            f("CLEARTEXT-URLS", "low", "MASVS-NETWORK-1", "Plain-HTTP addresses in the code", format!("{} host(s) are referenced over unencrypted http://. Whether they are used depends on the code path and transport settings.", cleartext.len()))
                .ev(cleartext)
                .fix("Use https:// for every endpoint."),
        );
    }
}

fn static_libraries(classes: &[String], java: bool, comps: &mut Vec<Component>) {
    let mut counts: BTreeMap<u16, usize> = BTreeMap::new();
    for c in classes {
        let l = if java {
            libs::by_java(c)
        } else {
            libs::by_class(c)
        };
        if let Some(l) = l {
            *counts.entry(l).or_default() += 1;
        }
    }
    for (l, n) in counts {
        let lib = libs::get(l);
        if comps.iter().any(|c| {
            c.purpose.as_deref() == Some(lib.purpose) && c.name.eq_ignore_ascii_case(lib.name)
        }) {
            continue;
        }
        comps.push(Component {
            name: lib.name.to_string(),
            version: None,
            kind: "static-library".into(),
            id: None,
            sha256: None,
            evidence: format!(
                "{n} class{} inside the app's code",
                if n == 1 { "" } else { "es" }
            ),
            purpose: Some(lib.purpose.to_string()),
            tracking: !lib.counts_for.is_empty(),
        });
    }
}

fn score(findings: &[Finding]) -> Summary {
    let mut s = Summary::default();
    let mut penalty = 0u32;
    for x in findings {
        match x.severity.as_str() {
            "high" => {
                s.high += 1;
                penalty += 15;
            }
            "medium" => {
                s.medium += 1;
                penalty += 7;
            }
            "low" => {
                s.low += 1;
                penalty += 2;
            }
            "info" => s.info += 1,
            _ => s.passed += 1,
        }
    }
    s.score = 100u32.saturating_sub(penalty);
    s.grade = match s.score {
        90.. => "A",
        80..=89 => "B",
        65..=79 => "C",
        50..=64 => "D",
        _ => "F",
    }
    .into();
    s
}

/// Review an app. `path`: `.app` folder, `.ipa`, Mach-O, `.apk`/`.xapk`.
pub fn vet(path: &Path) -> Result<VetReport, String> {
    let inp = load(path)?;
    let mut findings = Vec::new();
    let mut perms = Vec::new();
    let mut pm = None;
    let mut endpoints = BTreeSet::new();
    let mut components = inp.components.clone();
    let mut notes = inp.notes.clone();
    let mut app = AppId {
        name: inp.name.clone(),
        platform: inp.platform.to_string(),
        ..Default::default()
    };
    if let Some(info) = &inp.info {
        app.bundle_id = info.get_str("CFBundleIdentifier").map(str::to_string);
        app.version = info
            .get_str("CFBundleShortVersionString")
            .map(str::to_string);
        app.min_os = info
            .get_str("MinimumOSVersion")
            .or(info.get_str("LSMinimumSystemVersion"))
            .map(str::to_string);
        if let Some(n) = info
            .get_str("CFBundleDisplayName")
            .or(info.get_str("CFBundleName"))
        {
            app.name = n.to_string();
        }
    }
    // Invisible direction marks some apps put in their names.
    app.name = app
        .name
        .chars()
        .filter(|c| {
            !matches!(
                c,
                '\u{200e}' | '\u{200f}' | '\u{feff}' | '\u{202a}'..='\u{202e}'
            )
        })
        .collect::<String>()
        .trim()
        .to_string();
    if app.name.is_empty() {
        app.name = inp.name.clone();
    }
    if let Some(a) = &inp.android {
        let mut strings = Vec::new();
        let mut classes = Vec::new();
        android_checks(
            &inp,
            a,
            &mut findings,
            &mut perms,
            &mut strings,
            &mut classes,
            &mut app,
        );
        text_checks(&strings, &mut findings, &mut endpoints);
        static_libraries(&classes, true, &mut components);
        notes.push(format!("{} DEX file(s) and the binary AndroidManifest.xml were read; resources (network security config, layouts) were not.", a.dex.len()));
    } else {
        let nat = match &inp.main {
            Some((_, blob)) => match read_native(blob.clone()) {
                Ok(n) => Some(n),
                Err(e) => {
                    notes.push(format!("The main executable could not be read: {e}"));
                    None
                }
            },
            None => None,
        };
        let mut inp2_platform = inp.platform;
        if let Some(n) = &nat
            && inp.platform == "unknown"
        {
            inp2_platform = match n.platform {
                drishti_model::Platform::Ios => "ios",
                drishti_model::Platform::Macos => "macos",
                _ => "unknown",
            };
            app.platform = inp2_platform.to_string();
        }
        let view = Input {
            platform: inp2_platform,
            app_store: inp.app_store,
            name: inp.name.clone(),
            info: inp.info.clone(),
            main: None,
            manifests: inp.manifests.clone(),
            ..Default::default()
        };
        apple_checks(&view, nat.as_ref(), &mut findings, &mut perms, &mut pm);
        if let Some(n) = &nat {
            app.signer = n.signing.as_ref().and_then(|s| s.team_id.clone());
            text_checks(&n.strings, &mut findings, &mut endpoints);
            static_libraries(&n.classes, false, &mut components);
        }
        if inp.info.is_none() {
            notes.push("Only the executable was given, so Info.plist settings (App Transport Security, permissions, URL schemes) and the privacy manifest were not checked. Review the whole .app or .ipa for those.".into());
        }
    }
    // Trackers and engagement libraries (privacy).
    let trackers: Vec<String> = components
        .iter()
        .filter(|c| c.tracking)
        .map(|c| format!("{} — {}", c.name, c.purpose.clone().unwrap_or_default()))
        .collect();
    if !trackers.is_empty() {
        let mut x = f("TRACKING-SDKS", "info", "MASVS-PRIVACY-2", "Analytics, advertising or marketing SDKs inside", format!("{} third-party SDK(s) collect usage data or identifiers; they must be disclosed in the store privacy label.", trackers.len())).ev(trackers);
        if let Some(p) = &pm
            && p.tracking != Some(true)
            && components.iter().any(|c| {
                c.tracking
                    && c.purpose
                        .as_deref()
                        .is_some_and(|p| p.contains("ad") || p.contains("attribution"))
            })
        {
            x.severity = "low".into();
            x.detail.push_str(" The privacy manifest does not declare tracking although an advertising/attribution SDK is present — check.");
            x.fix = "Declare NSPrivacyTracking and the tracking domains, or confirm the SDK is configured not to track.".into();
        }
        findings.push(x);
    }
    let versioned = components.iter().filter(|c| c.version.is_some()).count();
    findings.push(f(
        "COMPONENTS",
        "info",
        "MASVS-CODE-3",
        "Software components inventoried",
        format!("{} component(s), {versioned} with a version. Export the SBOM (CycloneDX) and match it against a vulnerability feed; that lookup needs network data and is not done offline.", components.len()),
    ));
    findings.sort_by(|a, b| {
        sev_rank(&a.severity)
            .cmp(&sev_rank(&b.severity))
            .then(a.id.cmp(&b.id))
    });
    let summary = score(&findings);
    notes.push("Static review: nothing was run. A finding means the app contains the setting or code; a pass means the check found nothing wrong, not that the app is safe.".into());
    let mut r = VetReport {
        meta: Meta {
            tool: "Drishti".into(),
            tool_version: env!("CARGO_PKG_VERSION").into(),
            rules: RULES_VERSION.into(),
            generated: utc_now(),
            input: file_name(path),
            input_sha256: inp.input_sha256.clone(),
            input_size: inp.input_size,
            report_sha256: String::new(),
        },
        app,
        summary,
        findings,
        components,
        privacy_manifest: pm,
        permissions: perms,
        endpoints: endpoints.into_iter().collect(),
        notes,
    };
    seal(&mut r);
    Ok(r)
}

// ---- integrity -------------------------------------------------------------

fn digest(r: &VetReport) -> String {
    let mut c = r.clone();
    c.meta.report_sha256 = String::new();
    sha256_hex(&serde_json::to_vec(&c).unwrap_or_default())
}

/// Fill in `meta.report_sha256`.
pub fn seal(r: &mut VetReport) {
    r.meta.report_sha256 = digest(r);
}

/// Is a saved report unchanged since it was produced?
pub fn verify(r: &VetReport) -> bool {
    !r.meta.report_sha256.is_empty() && digest(r) == r.meta.report_sha256
}

// ---- policy ----------------------------------------------------------------

/// Organisation rules applied to a report (JSON file).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Policy {
    pub name: String,
    /// Fail on any finding at or above this severity (`high`, `medium`, `low`).
    pub fail_on: Option<String>,
    /// Fail when the score is below this.
    pub min_score: Option<u32>,
    /// Finding ids that always fail.
    pub deny_findings: Vec<String>,
    /// Finding ids that never fail (accepted risks).
    pub waive_findings: Vec<String>,
    /// Component names (case-insensitive) that may not be present.
    pub deny_components: Vec<String>,
    /// Fail if any analytics/ads/marketing SDK is present.
    pub deny_tracking_sdks: bool,
    /// Permission names (or their last part, e.g. `READ_SMS`, `Location`) that fail.
    pub deny_permissions: Vec<String>,
    /// Hosts (or suffixes like `.ru`) the code may not reference.
    pub deny_endpoints: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicyResult {
    pub policy: String,
    pub passed: bool,
    pub reasons: Vec<String>,
}

pub fn apply(p: &Policy, r: &VetReport) -> PolicyResult {
    let mut reasons = Vec::new();
    let waived = |id: &str| p.waive_findings.iter().any(|w| w == id);
    if let Some(level) = &p.fail_on {
        let lim = sev_rank(level);
        for x in &r.findings {
            if sev_rank(&x.severity) <= lim && sev_rank(&x.severity) <= 2 && !waived(&x.id) {
                reasons.push(format!("{} finding {}: {}", x.severity, x.id, x.title));
            }
        }
    }
    for x in &r.findings {
        if p.deny_findings.contains(&x.id)
            && x.severity != "pass"
            && !waived(&x.id)
            && !reasons.iter().any(|r| r.contains(&x.id))
        {
            reasons.push(format!("denied finding {}: {}", x.id, x.title));
        }
    }
    if let Some(min) = p.min_score
        && r.summary.score < min
    {
        reasons.push(format!("score {} is below {min}", r.summary.score));
    }
    for c in &r.components {
        if p.deny_components
            .iter()
            .any(|d| d.eq_ignore_ascii_case(&c.name))
        {
            reasons.push(format!("denied component {} ({})", c.name, c.evidence));
        }
        if p.deny_tracking_sdks && c.tracking {
            reasons.push(format!(
                "tracking SDK {} ({})",
                c.name,
                c.purpose.clone().unwrap_or_default()
            ));
        }
    }
    for (perm, _) in &r.permissions {
        let short = perm.rsplit('.').next().unwrap_or(perm);
        if p.deny_permissions
            .iter()
            .any(|d| d.eq_ignore_ascii_case(perm) || d.eq_ignore_ascii_case(short))
        {
            reasons.push(format!("denied permission {perm}"));
        }
    }
    for h in &r.endpoints {
        if p.deny_endpoints
            .iter()
            .any(|d| h == d || (d.starts_with('.') && h.ends_with(d.as_str())))
        {
            reasons.push(format!("denied endpoint {h}"));
        }
    }
    PolicyResult {
        policy: if p.name.is_empty() {
            "policy".into()
        } else {
            p.name.clone()
        },
        passed: reasons.is_empty(),
        reasons,
    }
}

// ---- exports -----------------------------------------------------------------

/// CycloneDX 1.5 JSON SBOM from a report.
pub fn cyclonedx(r: &VetReport) -> serde_json::Value {
    use serde_json::json;
    let h = r.meta.input_sha256.as_bytes();
    // Name-based UUID from the input hash and time (stable per report).
    let seed = sha256_hex(format!("{}{}", r.meta.input_sha256, r.meta.generated).as_bytes());
    let u = &seed[..32];
    let uuid = format!(
        "{}-{}-5{}-a{}-{}",
        &u[0..8],
        &u[8..12],
        &u[13..16],
        &u[17..20],
        &u[20..32]
    );
    let _ = h;
    let comps: Vec<serde_json::Value> = r
        .components
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let mut o = json!({
                "type": if c.kind == "framework" { "framework" } else { "library" },
                "bom-ref": format!("c{i}"),
                "name": c.name,
                "properties": [
                    {"name": "drishti:kind", "value": c.kind},
                    {"name": "drishti:evidence", "value": c.evidence},
                    {"name": "drishti:tracking", "value": c.tracking.to_string()},
                ],
            });
            if let Some(v) = &c.version {
                o["version"] = json!(v);
            }
            if let Some(s) = &c.sha256 {
                o["hashes"] = json!([{"alg": "SHA-256", "content": s}]);
            }
            if let Some(p) = &c.purpose {
                o["description"] = json!(p);
            }
            if let Some(id) = &c.id {
                o["group"] = json!(id);
            }
            o
        })
        .collect();
    let refs: Vec<String> = (0..r.components.len()).map(|i| format!("c{i}")).collect();
    let mut app = json!({
        "type": "application",
        "bom-ref": "app",
        "name": r.app.name,
        "hashes": [{"alg": "SHA-256", "content": r.meta.input_sha256}],
        "properties": [{"name": "drishti:platform", "value": r.app.platform}],
    });
    if let Some(v) = &r.app.version {
        app["version"] = json!(v);
    }
    if let Some(b) = &r.app.bundle_id {
        app["group"] = json!(b);
    }
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": format!("urn:uuid:{uuid}"),
        "version": 1,
        "metadata": {
            "timestamp": r.meta.generated,
            "tools": {"components": [{"type": "application", "name": "drishti", "version": r.meta.tool_version}]},
            "component": app,
        },
        "components": comps,
        "dependencies": [{"ref": "app", "dependsOn": refs}],
    })
}

/// A Markdown report (for sharing, printing and evidence files).
pub fn markdown(r: &VetReport, policy: Option<&PolicyResult>) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    let a = &r.app;
    let _ = writeln!(s, "# App security & privacy review: {}\n", a.name);
    let _ = writeln!(
        s,
        "**Score {} / 100 (grade {})** — {} high, {} medium, {} low, {} informational, {} passed.\n",
        r.summary.score,
        r.summary.grade,
        r.summary.high,
        r.summary.medium,
        r.summary.low,
        r.summary.info,
        r.summary.passed
    );
    if let Some(p) = policy {
        let _ = writeln!(
            s,
            "**Policy \"{}\": {}**\n",
            p.policy,
            if p.passed { "PASSED" } else { "FAILED" }
        );
        for x in &p.reasons {
            let _ = writeln!(s, "- {x}");
        }
        if !p.reasons.is_empty() {
            s.push('\n');
        }
    }
    let _ = writeln!(s, "| | |\n|---|---|");
    let _ = writeln!(s, "| Platform | {} |", a.platform);
    for (k, v) in [
        ("Bundle / package", &a.bundle_id),
        ("Version", &a.version),
        ("Minimum OS", &a.min_os),
        ("Signer (team)", &a.signer),
    ] {
        if let Some(v) = v {
            let _ = writeln!(s, "| {k} | `{v}` |");
        }
    }
    let _ = writeln!(
        s,
        "| Input | `{}` ({} bytes) |",
        r.meta.input, r.meta.input_size
    );
    let _ = writeln!(s, "| Input SHA-256 | `{}` |", r.meta.input_sha256);
    let _ = writeln!(
        s,
        "| Generated | {} by {} {} (rules {}) |",
        r.meta.generated, r.meta.tool, r.meta.tool_version, r.meta.rules
    );
    let _ = writeln!(s, "| Report SHA-256 | `{}` |\n", r.meta.report_sha256);
    let _ = writeln!(s, "## Findings\n");
    for x in r.findings.iter().filter(|x| x.severity != "pass") {
        let _ = writeln!(
            s,
            "### [{}] {} — `{}`\n",
            x.severity.to_uppercase(),
            x.title,
            x.id
        );
        let stmt = MASVS
            .iter()
            .find(|(id, _)| *id == x.masvs)
            .map(|(_, t)| *t)
            .unwrap_or("");
        let _ = writeln!(s, "*{}: {}*\n\n{}\n", x.masvs, stmt, x.detail);
        for e in &x.evidence {
            let _ = writeln!(s, "- `{}`", e.replace('`', "'"));
        }
        if !x.evidence.is_empty() {
            s.push('\n');
        }
        if !x.fix.is_empty() {
            let _ = writeln!(s, "**Fix:** {}\n", x.fix);
        }
    }
    let _ = writeln!(s, "## Passed checks\n");
    for x in r.findings.iter().filter(|x| x.severity == "pass") {
        let _ = writeln!(s, "- {} ({}) — {}", x.title, x.masvs, x.detail);
    }
    if let Some(pm) = &r.privacy_manifest {
        let _ = writeln!(s, "\n## Privacy manifest\n");
        let _ = writeln!(
            s,
            "Files: {}\n",
            if pm.files.is_empty() {
                "none".into()
            } else {
                pm.files.join(", ")
            }
        );
        let _ = writeln!(
            s,
            "| Required-reason API | Used by the code | Declared |\n|---|---|---|"
        );
        let cats: BTreeSet<&String> = pm.used.keys().chain(pm.declared.keys()).collect();
        for c in cats {
            let _ = writeln!(
                s,
                "| {} | {} | {} |",
                c.trim_start_matches("NSPrivacyAccessedAPICategory"),
                pm.used
                    .get(c)
                    .map(|v| v.join(", "))
                    .unwrap_or_else(|| "—".into()),
                pm.declared
                    .get(c)
                    .map(|v| if v.is_empty() {
                        "yes".into()
                    } else {
                        v.join(", ")
                    })
                    .unwrap_or_else(|| "**no**".into())
            );
        }
    }
    let _ = writeln!(s, "\n## Components ({})\n", r.components.len());
    let _ = writeln!(
        s,
        "| Component | Version | Kind | Purpose | Evidence |\n|---|---|---|---|---|"
    );
    for c in &r.components {
        let _ = writeln!(
            s,
            "| {}{} | {} | {} | {} | {} |",
            c.name,
            if c.tracking { " ⚑" } else { "" },
            c.version.as_deref().unwrap_or("—"),
            c.kind,
            c.purpose.as_deref().unwrap_or(""),
            c.evidence
        );
    }
    if !r.permissions.is_empty() {
        let _ = writeln!(s, "\n## Permissions\n");
        for (p, why) in &r.permissions {
            if why.is_empty() {
                let _ = writeln!(s, "- {p}");
            } else {
                let _ = writeln!(s, "- {p} — \"{why}\"");
            }
        }
    }
    if !r.endpoints.is_empty() {
        let _ = writeln!(
            s,
            "\n## Network endpoints referenced ({})\n",
            r.endpoints.len()
        );
        let _ = writeln!(
            s,
            "{}",
            r.endpoints
                .iter()
                .map(|e| format!("`{e}`"))
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    let _ = writeln!(s, "\n## Notes\n");
    for n in &r.notes {
        let _ = writeln!(s, "- {n}");
    }
    s
}

/// Apps inside a folder (for fleet reviews): `.app`, `.ipa`, `.apk`, `.xapk`.
pub fn find_apps(dir: &Path, max: usize) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![(dir.to_path_buf(), 0usize)];
    while let Some((d, depth)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        let mut items: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
        items.sort();
        for p in items {
            if out.len() >= max {
                return out;
            }
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if p.is_dir() {
                if ext == "app" {
                    out.push(p);
                } else if depth < 2 && !p.is_symlink() {
                    stack.push((p, depth + 1));
                }
            } else if matches!(ext.as_str(), "ipa" | "apk" | "xapk" | "apkm" | "apks") {
                out.push(p);
            }
        }
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn time_format() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_763_650_000), "2025-11-20T14:46:40Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
    }

    #[test]
    fn secrets_are_found_and_masked() {
        // Fake, made-up fixtures, split so no key-shaped literal sits in the
        // source (secret scanners would flag the file otherwise).
        let v = secrets_in(&format!("key={}{};", "AK", "IAIOSFODNN7EXAMPLE"));
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].0, "AWS access key id");
        assert!(!v[0].2.contains("IOSFODNN7EXAMP"));
        assert!(secrets_in("AKIA is a prefix").is_empty());
        assert!(secrets_in("-----BEGIN RSA PRIVATE KEY-----").is_empty());
        let pem = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----",
            "MIIEpAIBAAKCAQEA7x".repeat(10)
        );
        assert_eq!(secrets_in(&pem)[0].1, "high");
        assert!(secrets_in("gho_ghostty_terminal_settings_value_xx").is_empty());
        assert_eq!(
            secrets_in(&format!(
                "{}{}",
                "gh", "p_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3z5A"
            ))[0]
                .0,
            "GitHub token"
        );
        assert_eq!(
            secrets_in(&format!(
                "{}{}",
                "AI", "zaSyA1234567890abcdefghijklmnopqrstuv"
            ))[0]
                .1,
            "info"
        );
    }

    #[test]
    fn cleartext_urls_ignore_namespaces() {
        let mut out = Vec::new();
        let mut eps = BTreeSet::new();
        text_checks(
            &[
                "http://www.w3.org/2000/svg".into(),
                "http://api.tracker-example.net/v1/collect".into(),
                "https://api.vendor-cloud.net/x".into(),
                "see http://localhost:8080".into(),
            ],
            &mut out,
            &mut eps,
        );
        let c = out
            .iter()
            .find(|x| x.id == "CLEARTEXT-URLS")
            .expect("cleartext");
        assert_eq!(c.evidence, ["api.tracker-example.net"]);
        assert!(eps.contains("api.vendor-cloud.net"));
        assert!(!eps.contains("localhost"));
    }

    #[test]
    fn seal_and_verify() {
        let mut r = VetReport::default();
        r.app.name = "X".into();
        seal(&mut r);
        assert!(verify(&r));
        r.summary.score = 1;
        assert!(!verify(&r));
    }

    #[test]
    fn policy() {
        let mut r = VetReport::default();
        r.findings.push(f(
            "ATS-ARBITRARY-LOADS",
            "high",
            "MASVS-NETWORK-1",
            "t",
            "d",
        ));
        r.findings
            .push(f("PINNING", "info", "MASVS-NETWORK-2", "t", "d"));
        r.components.push(Component {
            name: "AppsFlyer".into(),
            version: None,
            kind: "static-library".into(),
            id: None,
            sha256: None,
            evidence: "e".into(),
            purpose: None,
            tracking: true,
        });
        r.permissions
            .push(("android.permission.READ_SMS".into(), String::new()));
        let p = Policy {
            fail_on: Some("high".into()),
            deny_tracking_sdks: true,
            deny_permissions: vec!["READ_SMS".into()],
            ..Default::default()
        };
        let res = apply(&p, &r);
        assert!(!res.passed);
        assert_eq!(res.reasons.len(), 3, "{:?}", res.reasons);
        let waive = Policy {
            fail_on: Some("high".into()),
            waive_findings: vec!["ATS-ARBITRARY-LOADS".into()],
            ..Default::default()
        };
        assert!(apply(&waive, &r).passed);
    }

    /// A whole APK: binary manifest with risky settings + the real DEX fixture.
    #[test]
    fn android_apk_end_to_end() {
        use crate::axml::build::{Ev, V, doc};
        use std::io::Write;
        let manifest = doc(&[
            Ev::Start(
                "manifest",
                vec![
                    ("package", V::S("com.example.feed")),
                    ("versionName", V::S("1.2")),
                ],
            ),
            Ev::Start(
                "uses-sdk",
                vec![("minSdkVersion", V::I(21)), ("targetSdkVersion", V::I(34))],
            ),
            Ev::End,
            Ev::Start(
                "uses-permission",
                vec![("name", V::S("android.permission.READ_SMS"))],
            ),
            Ev::End,
            Ev::Start(
                "uses-permission",
                vec![("name", V::S("android.permission.INTERNET"))],
            ),
            Ev::End,
            Ev::Start(
                "application",
                vec![
                    ("debuggable", V::B(true)),
                    ("usesCleartextTraffic", V::B(true)),
                ],
            ),
            Ev::Start(
                "provider",
                vec![
                    ("name", V::S("com.example.feed.Files")),
                    ("exported", V::B(true)),
                ],
            ),
            Ev::End,
            Ev::Start(
                "activity",
                vec![
                    ("name", V::S("com.example.feed.Main")),
                    ("exported", V::B(true)),
                ],
            ),
            Ev::Start("intent-filter", vec![]),
            Ev::Start(
                "category",
                vec![("name", V::S("android.intent.category.LAUNCHER"))],
            ),
            Ev::End,
            Ev::End,
            Ev::End,
            Ev::Start("receiver", vec![("name", V::S("com.example.feed.Push"))]),
            Ev::Start("intent-filter", vec![]),
            Ev::End,
            Ev::End,
            Ev::End,
            Ev::End,
        ]);
        let dex = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../drishti-loader/tests/fixtures/attention.dex"
        ))
        .expect("dex fixture");
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut z = zip::ZipWriter::new(&mut buf);
            let o = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Stored);
            for (n, b) in [
                ("AndroidManifest.xml", manifest.as_slice()),
                ("classes.dex", dex.as_slice()),
                ("META-INF/CERT.RSA", b"x".as_slice()),
            ] {
                z.start_file(n, o).expect("zip");
                z.write_all(b).expect("zip");
            }
            z.finish().expect("zip");
        }
        let dir = std::env::temp_dir().join(format!("drishti-vet-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("tmp");
        let apk = dir.join("feed.apk");
        std::fs::write(&apk, buf.into_inner()).expect("write");
        let r = vet(&apk).expect("vet");
        let _ = std::fs::remove_dir_all(&dir);
        let sev = |id: &str| {
            r.findings
                .iter()
                .find(|x| x.id == id)
                .map(|x| x.severity.clone())
                .unwrap_or_default()
        };
        assert_eq!(r.app.platform, "android");
        assert_eq!(r.app.bundle_id.as_deref(), Some("com.example.feed"));
        assert_eq!(sev("DEBUGGABLE"), "high");
        assert_eq!(sev("CLEARTEXT"), "medium");
        assert_eq!(sev("ALLOW-BACKUP"), "low");
        assert_eq!(sev("MIN-SDK"), "low");
        assert_eq!(sev("EXPORTED-PROVIDER"), "medium");
        assert_eq!(sev("SENSITIVE-PERMISSIONS"), "low");
        // The launcher activity is meant to be opened; the receiver is
        // not exported (targetSdk 34 and no explicit flag).
        assert!(r.findings.iter().all(|x| x.id != "EXPORTED-COMPONENTS"));
        assert!(r.permissions.iter().any(|(p, _)| p.ends_with("READ_SMS")));
        let pol = Policy {
            deny_permissions: vec!["READ_SMS".into()],
            ..Default::default()
        };
        assert!(!apply(&pol, &r).passed);
        assert!(verify(&r));
    }

    #[test]
    fn cyclonedx_shape() {
        let mut r = VetReport::default();
        r.app.name = "X".into();
        r.meta.input_sha256 = "ab".into();
        r.components.push(Component {
            name: "WebRTC".into(),
            version: Some("1.0".into()),
            kind: "framework".into(),
            id: None,
            sha256: Some("cd".into()),
            evidence: "Frameworks/WebRTC.framework".into(),
            purpose: None,
            tracking: false,
        });
        let j = cyclonedx(&r);
        assert_eq!(j["bomFormat"], "CycloneDX");
        assert_eq!(j["specVersion"], "1.5");
        assert_eq!(j["components"][0]["version"], "1.0");
        assert_eq!(j["components"][0]["hashes"][0]["alg"], "SHA-256");
        assert!(
            j["serialNumber"]
                .as_str()
                .is_some_and(|s| s.starts_with("urn:uuid:") && s.len() == 45)
        );
    }
}
