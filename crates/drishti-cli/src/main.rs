//! `drishti` — command-line interface (spec §7.16).

mod mcp;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use drishti_disasm::{Options, analyze};
use drishti_loader::{Image, load_image, open};
use drishti_model::{Addr, Arch};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::time::Instant;

#[derive(Parser)]
#[command(
    name = "drishti",
    version,
    about = "Drishti — fast, local reverse-engineering toolkit"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// File triage: format, arch, hashes, sections, findings.
    Info {
        file: PathBuf,
        #[arg(long)]
        json: bool,
        /// Fat Mach-O slice (x86_64, aarch64).
        #[arg(long)]
        arch: Option<String>,
    },
    /// Extract ASCII + UTF-16LE strings.
    Strings {
        file: PathBuf,
        #[arg(long, default_value_t = 4)]
        min: usize,
        #[arg(long)]
        json: bool,
        #[arg(long, default_value_t = 1_000_000)]
        limit: usize,
    },
    /// Disassemble instructions at an address (default: entry point).
    Disasm {
        file: PathBuf,
        #[arg(long)]
        addr: Option<String>,
        #[arg(long, default_value_t = 40)]
        count: usize,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Discover functions with the core engine.
    Functions {
        file: PathBuf,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long)]
        no_gap_scan: bool,
    },
    /// Lift to the Drishti IR (AArch64): one function's IR, or `--coverage`
    /// for the share of all instructions with full semantics.
    Lift {
        file: PathBuf,
        /// Function address (hex); omit with --coverage.
        addr: Option<String>,
        #[arg(long)]
        coverage: bool,
        /// Load test: lift every function through a cache of this many MB
        /// and report the most it ever held.
        #[arg(long)]
        cache_mb: Option<usize>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        arch: Option<String>,
    },
    /// Full core analysis; writes the normalized schema JSON.
    Analyze {
        file: PathBuf,
        /// Output file (default: stdout).
        #[arg(long, short)]
        out: Option<PathBuf>,
        #[arg(long)]
        arch: Option<String>,
        /// Include per-block instruction address lists (larger output).
        #[arg(long)]
        insns: bool,
    },
    /// Engine worker contract (spec §7.7): writes DIR/normalized.json.
    Worker {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "{}")]
        options: String,
    },
    /// Compare discovered function starts against symbols (benchmark).
    Bench {
        /// Binary with symbols (ground truth).
        file: PathBuf,
        /// Analyse this stripped copy instead (same layout).
        #[arg(long)]
        stripped: Option<PathBuf>,
        #[arg(long)]
        arch: Option<String>,
        /// Ignore loader seeds (entry point only).
        #[arg(long)]
        no_hints: bool,
    },
    /// Compare two versions of a binary: matched, changed, added, removed functions.
    Diff {
        old: PathBuf,
        new: PathBuf,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Search a file: text (UTF-8/UTF-16), YARA-style hex, regex over bytes,
    /// numbers, or instruction patterns (`--mode insn "mov edi, *; call *malloc"`).
    Search {
        file: PathBuf,
        query: String,
        /// text | hex | regex | number | insn
        #[arg(long, short, default_value = "text")]
        mode: String,
        /// Case-sensitive match (text, regex, insn).
        #[arg(long)]
        case: bool,
        /// Text encodings: utf8,utf16le,utf16be (default utf8,utf16le).
        #[arg(long)]
        enc: Option<String>,
        /// Number width in bits: 8, 16, 32, 64 (default: every width it fits).
        #[arg(long)]
        width: Option<u32>,
        /// Number byte order: file, le, be, both.
        #[arg(long, default_value = "file")]
        endian: String,
        /// all, code, data, or a section name (__cstring, .rdata...).
        #[arg(long, default_value = "all")]
        scope: String,
        /// Instruction mode: each `;`-separated part is a regex.
        #[arg(long)]
        regex: bool,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Where a document came from and whether it is safe: PDF metadata,
    /// edit history, signatures, risky features, plus macOS download origin.
    Doc {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Start the API server + web UI.
    Serve {
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        #[arg(long, default_value_t = 7878)]
        port: u16,
        /// Data directory (blobs, results, database).
        #[arg(long)]
        data: Option<PathBuf>,
        /// Where external engines run: `sandbox` (a sandboxed subprocess,
        /// the default) or `docker` (Ghidra and angr inside the hardened
        /// worker images from `make docker-worker`; also
        /// `DRISHTI_TOOLS_BACKEND=docker`).
        #[arg(long)]
        tools: Option<String>,
    },
    /// Run an MCP server on stdio so AI agents (e.g. Claude Code) can use Drishti.
    Mcp {
        #[arg(long)]
        data: Option<PathBuf>,
        /// Serve MCP over HTTP on 127.0.0.1:PORT (`POST /mcp`) instead of
        /// stdio. `DRISHTI_TOKEN` (if set) is required as a bearer token.
        #[arg(long)]
        http: Option<u16>,
    },
    /// Shred an app bundle: unpack a .app directory or .ipa, show its
    /// executable, embedded frameworks, app extensions, third-party SDKs,
    /// capabilities and URL schemes.
    App {
        /// Path to a .app directory or an .ipa archive.
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Android native libraries: the machine code an APK ships in
    /// `lib/<abi>/*.so`. Extracts them safely (bounded, path-checked), hashes
    /// and identifies each; with `--out DIR` they are written out so they can
    /// be opened with `drishti disasm`/`decompile`.
    Natives {
        /// An .apk / .xapk / .zip containing `lib/<abi>/*.so`.
        path: PathBuf,
        /// Write the libraries into this directory (default: the temp dir).
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Dump an app's Objective-C / Swift classes and methods (via radare2).
    /// Method names survive stripping, so `--filter chat` or `--filter store`
    /// finds the code behind a feature; each method shows its address for
    /// `drishti decompile`.
    Classes {
        /// A .app bundle directory or a Mach-O file.
        path: PathBuf,
        /// Only classes/methods whose name contains this (case-insensitive).
        #[arg(long, short)]
        filter: Option<String>,
        /// Also print every method (otherwise only a per-class count unless filtered).
        #[arg(long)]
        methods: bool,
        #[arg(long)]
        arch: Option<String>,
        #[arg(long, default_value_t = 60)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Decompile one function to C. The default engine is Drishti's own
    /// decompiler (`core`: AArch64 / x86-64, Mach-O / ELF / PE, in-process);
    /// `--engine r2` uses radare2 instead (Ghidra-quality with r2ghidra).
    /// Get an address from `drishti functions` or `drishti classes`.
    /// Emulate one function with given arguments on Drishti's IR
    /// interpreter (never natively): returned value, calls made, output,
    /// or why it stopped. Strings are passed as pointers to a copy.
    Emulate {
        /// A binary, or a .app bundle directory (its main executable).
        path: PathBuf,
        /// Function name (`parse_port`) or address (`0x100000a54`).
        func: String,
        /// Arguments: integers (`443`, `0x1f`, `-1`) or quoted strings
        /// (`'"8080"'`).
        args: Vec<String>,
        #[arg(long)]
        arch: Option<String>,
        /// Instruction budget (default 10,000,000).
        #[arg(long)]
        max_insns: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    Decompile {
        /// A binary, or a .app bundle directory (its main executable).
        path: PathBuf,
        /// Function address (0x1002f73bc) or name (main, _main). Omit with
        /// `--all`.
        #[arg(default_value = "")]
        addr: String,
        #[arg(long)]
        arch: Option<String>,
        /// Decompile every function (core engine) and print a summary:
        /// success rate, gotos, lines, time — or the code with `--show`.
        #[arg(long)]
        all: bool,
        /// With `--all`: stop after this many functions.
        #[arg(long, default_value_t = usize::MAX)]
        limit: usize,
        /// With `--all`: print every function's code too.
        #[arg(long)]
        show: bool,
        /// `core` (default) or `r2`.
        #[arg(long, default_value = "core")]
        engine: String,
        /// Print the result as JSON (code, line_map, variables, metrics).
        #[arg(long)]
        json: bool,
        /// Show the line → address map after the code.
        #[arg(long)]
        lines: bool,
    },
    /// Attention map: find the code that implements engagement mechanics
    /// (endless feed, autoplay, prefetch, notifications, badges, streaks) and
    /// that measures your attention (time spent, watch time, impressions,
    /// scroll signals), plus remote experiments and ranking. Works on a .app,
    /// Mach-O, .ipa, .apk/.xapk or .dex. Each finding names the class, method
    /// or variable; explain one with `drishti explain`.
    Attention {
        /// A .app folder, Mach-O, .ipa, .apk/.xapk/.apkm or .dex.
        path: PathBuf,
        /// Only mechanics whose id or title contains this (e.g. watch, autoplay).
        #[arg(long, short)]
        only: Option<String>,
        /// Evidence items shown per mechanic.
        #[arg(long, default_value_t = 8)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// What can this app learn about your device? Every privacy-relevant input
    /// it can reach — battery & charging, screen, motion, clipboard, location,
    /// contacts, photos, the advertising ID, other apps, network/SIM details —
    /// each marked declared (plist/permission) and reachable in code, with the
    /// names behind it. A source reachable but not declared is the flag.
    Data {
        /// A .app folder, Mach-O, .ipa, .apk/.xapk/.apkm or .dex.
        path: PathBuf,
        /// Only this group (device-state, identity, sensors, personal-data,
        /// app-context) or a source id (battery, location, …).
        #[arg(long, short)]
        only: Option<String>,
        /// Evidence samples shown per source.
        #[arg(long, default_value_t = 6)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Read a React Native **Hermes bytecode** bundle: the bytecode version,
    /// source hash, the string table (analytics event names, config keys, URLs
    /// and every function, property and module name the JavaScript uses), the
    /// function table and the Metro module names. Works on the bundle itself
    /// (`index.android.bundle`, `main.jsbundle`, `.hbc`), on an app folder, or
    /// on an archive that contains one (.apk/.xapk, .ipa).
    Hermes {
        /// A bundle, or an app/archive that contains one.
        path: PathBuf,
        /// List the strings (they are counted but not listed otherwise).
        #[arg(long)]
        strings: bool,
        /// Most strings listed.
        #[arg(long, default_value_t = 80)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// The limits and weights an app's code compares against and scales by, in
    /// plain words — the "knobs" behind ranking, timers and thresholds. Each
    /// rule names the function it lives in; `drishti explain` any address.
    Rules {
        /// A Mach-O (or a .app's main executable), ARM64.
        file: PathBuf,
        /// Most functions walked.
        #[arg(long, default_value_t = 4000)]
        limit: usize,
        /// Only rules whose kind, function or text contains this (threshold,
        /// weight, ratio, percent, comparison, or a function name).
        #[arg(long, short)]
        only: Option<String>,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        arch: Option<String>,
    },
    /// Prove that untrusted input reaches a dangerous call: interpret the
    /// lifted IR (AArch64 or x86-64) and follow the value from a source
    /// (read/recv/ReadFile/getenv/…) into a risky API, across calls, naming
    /// the exact argument that carries the bytes.
    Taint {
        /// A Mach-O, ELF or PE (or a .app's main executable), ARM64 or x86-64.
        file: PathBuf,
        /// Only flows whose function, source or sink contains this.
        #[arg(long, short)]
        only: Option<String>,
        /// Most functions to interpret.
        #[arg(long, default_value_t = 4000)]
        limit: usize,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        arch: Option<String>,
    },
    /// Build SSA for each function (spec §7.4 / milestone B4): dominators,
    /// natural loops, φ placement, constant propagation and dead-code
    /// elimination, with a verifier that checks every use is dominated by its
    /// one definition. ARM64.
    Ssa {
        /// A Mach-O (or a .app's main executable), ARM64.
        file: PathBuf,
        /// Only functions whose name contains this.
        #[arg(long, short)]
        only: Option<String>,
        /// Most functions to build.
        #[arg(long, default_value_t = 3000)]
        limit: usize,
        /// Print the SSA form of the matching functions.
        #[arg(long)]
        show: bool,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        arch: Option<String>,
    },
    /// Recover stack frames and integer signatures (spec §7.4 / milestone B5):
    /// frame size, callee-saved spills, argument count and return register,
    /// from the lifted IR — ARM64 and x86-64. The parameter count is what the
    /// code proves (a register read before it is written), never a guess from
    /// a name.
    Frames {
        /// A Mach-O/ELF/PE (or a .app's main executable).
        file: PathBuf,
        /// Only functions whose name contains this.
        #[arg(long, short)]
        only: Option<String>,
        /// Most functions to recover.
        #[arg(long, default_value_t = 400)]
        limit: usize,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        arch: Option<String>,
    },
    /// The whole app explained: its feature areas, each class's role and key
    /// functions in plain words, how it starts, and what libraries it is built
    /// on. Then `drishti explain` any function it lists.
    Understand {
        /// A .app folder, Mach-O, .ipa, .apk/.xapk or .dex.
        path: PathBuf,
        /// Only this area (id or title, e.g. auth, connection).
        #[arg(long, short)]
        area: Option<String>,
        /// Classes shown per area.
        #[arg(long, default_value_t = 6)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Security & privacy review of an app (.app, .ipa, Mach-O, .apk/.xapk),
    /// mapped to OWASP MASVS v2: transport security, weak crypto, hard-coded
    /// secrets, debug builds, entitlements, exported components, WebViews,
    /// trackers, privacy manifest vs code, plus a component inventory (SBOM).
    /// Give a folder to review every app in it. Exit code 2 when a --policy fails.
    Vet {
        /// An app, or a folder of apps (.app/.ipa/.apk/.xapk) to review them all.
        path: PathBuf,
        /// Organisation policy (JSON): fail_on, min_score, deny_findings,
        /// waive_findings, deny_components, deny_tracking_sdks,
        /// deny_permissions, deny_endpoints.
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Print the report as JSON.
        #[arg(long)]
        json: bool,
        /// Print the report as Markdown (for sharing / evidence files).
        #[arg(long)]
        md: bool,
        /// Write report.json, report.md and sbom.cdx.json for each app here.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Check that a saved report.json is unchanged (integrity digest).
        #[arg(long)]
        verify: bool,
    },
    /// Software bill of materials (CycloneDX 1.5 JSON) of an app: embedded
    /// frameworks, libraries and .so files with versions and SHA-256, and
    /// libraries linked in statically (recognised by their class names).
    Sbom {
        path: PathBuf,
        /// Write to this file instead of standard output.
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
    /// What does this function calculate? Walks one ARM64 function (a Mach-O or
    /// an app's main executable) and explains in plain words what it reads,
    /// works out, compares and stores — or, with --java, one Java method of an
    /// Android app (via JADX).
    Explain {
        /// A .app folder or Mach-O (native), or a .apk/.dex (with --java).
        path: PathBuf,
        /// Function address (native), e.g. 0x1016f7eec.
        addr: Option<String>,
        /// Java method as CLASS.METHOD, e.g. com.example.Feed.onScroll.
        #[arg(long)]
        java: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Who uses a variable or method: every function that reads or changes
    /// an instance variable (or calls a method), and what it does there.
    /// NAME: Class._ivar, Class.selector, -[Class sel], 0xADDR (native) or
    /// com.example.Class.member (Android).
    Uses {
        /// A .app folder, Mach-O, .apk/.xapk or .dex.
        path: PathBuf,
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Decompile an Android/Java app (.apk, .dex, .jar, .class) back to Java
    /// source with JADX, and report the tree (package, permissions, file count).
    Source {
        /// Path to a .apk / .dex / .jar / .class file.
        path: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Patch machine-code bytes in an app, on a copy (Phase E). Writes the
    /// bytes at the file offset for --at, then re-signs so it will run.
    /// GATED: pass --i-own-this to confirm you own or are authorized to modify
    /// this app. Drishti patches only your own / authorized apps.
    Patch {
        /// A .app bundle directory or a Mach-O file (your own / authorized).
        path: PathBuf,
        /// Virtual address to patch, e.g. 0x1002f73bc.
        #[arg(long)]
        at: String,
        /// Replacement bytes as hex, e.g. "1f2003d5" (an AArch64 NOP).
        #[arg(long)]
        bytes: String,
        #[arg(long)]
        arch: Option<String>,
        /// Output copy (default: <name>-patched beside the input).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Re-sign the patched copy so the OS will run it.
        #[arg(long)]
        sign: bool,
        /// Signing identity for --sign ("-" = ad-hoc, the default).
        #[arg(long, default_value = "-")]
        identity: String,
        /// Confirm you own or are authorized to modify this app.
        #[arg(long = "i-own-this")]
        i_own_this: bool,
    },
    /// Print the normalized JSON Schema.
    Schema,
    /// List engines and their availability.
    Engines,
}

/// Counting allocator: `DRISHTI_MEMSTAT=1` prints peak heap use. Used to
/// keep the memory budget honest on large binaries.
mod memstat {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    // Signed: frees of blocks allocated before counting was switched on
    // may take it below zero.
    pub static CUR: AtomicIsize = AtomicIsize::new(0);
    pub static PEAK: AtomicIsize = AtomicIsize::new(0);
    /// Off unless `DRISHTI_MEMSTAT` is set: shared counters updated on every
    /// allocation make multi-threaded work (the server, parallel search)
    /// several times slower through cache-line contention.
    pub static ON: AtomicBool = AtomicBool::new(false);
    fn add(n: usize) {
        let c = CUR.fetch_add(n as isize, Ordering::Relaxed) + n as isize;
        if c > PEAK.load(Ordering::Relaxed) {
            PEAK.fetch_max(c, Ordering::Relaxed);
        }
    }
    pub struct Counting;
    // SAFETY: forwards to the system allocator unchanged; only counts bytes.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let p = unsafe { System.alloc(l) };
            if !p.is_null() && ON.load(Ordering::Relaxed) {
                add(l.size());
            }
            p
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { System.dealloc(p, l) };
            if ON.load(Ordering::Relaxed) {
                CUR.fetch_sub(l.size() as isize, Ordering::Relaxed);
            }
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            let q = unsafe { System.realloc(p, l, n) };
            if !q.is_null() && ON.load(Ordering::Relaxed) {
                if n > l.size() {
                    add(n - l.size());
                } else {
                    CUR.fetch_sub((l.size() - n) as isize, Ordering::Relaxed);
                }
            }
            q
        }
    }
    /// Physical footprint of this process (what Activity Monitor shows).
    /// The heap counter alone misses allocator slack and the transient
    /// old + new copy of a moved `realloc`.
    #[cfg(target_os = "macos")]
    fn footprint_mb() -> Option<u64> {
        // rusage_info_v0: 16-byte uuid followed by 10 u64 counters;
        // ri_phys_footprint is the 8th counter.
        #[repr(C)]
        struct RusageInfoV0 {
            uuid: [u8; 16],
            v: [u64; 10],
        }
        unsafe extern "C" {
            fn proc_pid_rusage(pid: i32, flavor: i32, buf: *mut RusageInfoV0) -> i32;
        }
        let mut r = RusageInfoV0 {
            uuid: [0; 16],
            v: [0; 10],
        };
        // SAFETY: libproc fills a caller-owned rusage_info_v0 (flavor 0).
        let rc = unsafe { proc_pid_rusage(std::process::id() as i32, 0, &mut r) };
        (rc == 0).then_some(r.v[7] >> 20)
    }
    #[cfg(not(target_os = "macos"))]
    fn footprint_mb() -> Option<u64> {
        None
    }

    pub fn report(stage: &str) {
        if std::env::var_os("DRISHTI_MEMSTAT").is_some() {
            let fp = footprint_mb()
                .map(|m| format!(", footprint {m} MB"))
                .unwrap_or_default();
            eprintln!(
                "[mem] {stage}: current {} MB, peak {} MB{fp}",
                CUR.load(Ordering::Relaxed).max(0) >> 20,
                PEAK.load(Ordering::Relaxed) >> 20
            );
        }
    }
}

#[global_allocator]
static ALLOC: memstat::Counting = memstat::Counting;

fn parse_arch(s: &Option<String>) -> Result<Option<Arch>> {
    Ok(match s.as_deref() {
        None => None,
        Some("x86_64" | "x64" | "amd64") => Some(Arch::X86_64),
        Some("aarch64" | "arm64" | "arm64e") => Some(Arch::Aarch64),
        Some("x86" | "i386") => Some(Arch::X86),
        Some(o) => bail!("unknown arch {o}"),
    })
}

fn file_name(p: &Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default()
}

fn load(
    p: &Path,
    arch: &Option<String>,
) -> Result<(std::sync::Arc<drishti_loader::Blob>, Option<Image>)> {
    let blob = open(p).with_context(|| format!("opening {}", p.display()))?;
    let img = match load_image(blob.clone(), parse_arch(arch)?) {
        Ok(i) => Some(i),
        Err(drishti_loader::LoadError::Unsupported(_)) => None,
        Err(e) => return Err(e.into()),
    };
    Ok((blob, img))
}

/// Display name of every symbol, by address.
fn symbol_names(img: &Image) -> std::collections::HashMap<u64, String> {
    img.symbols
        .iter()
        .map(|s| (s.addr.0, s.display_name().to_string()))
        .collect()
}

fn now_rfc3339() -> String {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    drishti_server::util::rfc3339(d.as_secs())
}

fn main() -> Result<()> {
    if std::env::var_os("DRISHTI_MEMSTAT").is_some() {
        memstat::ON.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    let cli = Cli::parse();
    let no_cancel = AtomicBool::new(false);
    match cli.cmd {
        Cmd::Doc { file, json } => {
            let blob = open(&file)?;
            let bytes: &[u8] = blob.as_ref().as_ref();
            let report = (drishti_loader::detect(bytes).format == drishti_model::Format::Pdf)
                .then(|| drishti_loader::pdf::analyze(bytes));
            let origin = drishti_server::origin::file_origin(&file);
            if json {
                let v = serde_json::json!({"document": report, "origin": origin});
                println!("{}", serde_json::to_string_pretty(&v)?);
                return Ok(());
            }
            if let Some(o) = &origin {
                println!("Downloaded");
                for w in &o.where_from {
                    println!("  from      {w}");
                }
                if let Some(a) = &o.downloaded_by {
                    println!("  by        {a}");
                }
                if let Some(t) = &o.downloaded_at {
                    println!("  at        {t}");
                }
            }
            let Some(r) = report else {
                if origin.is_none() {
                    println!("Not a PDF, and no download origin recorded.");
                }
                return Ok(());
            };
            println!(
                "PDF {} · {} page(s) · {} revision(s){}{}",
                r.version.as_deref().unwrap_or("?"),
                r.pages.map(|p| p.to_string()).unwrap_or("?".into()),
                r.revisions,
                r.page_size
                    .as_deref()
                    .map(|s| format!(" · {s}"))
                    .unwrap_or_default(),
                if r.encrypted { " · encrypted" } else { "" }
            );
            println!("\nSafety: {}", r.verdict);
            for f in &r.features {
                println!(
                    "  [{:?}] {} ×{}: {}",
                    f.severity, f.name, f.count, f.explanation
                );
            }
            println!("\nWhere it came from");
            for c in &r.clues {
                println!("  ({:?}) {}", c.confidence, c.text);
            }
            println!("\nMetadata");
            for m in &r.metadata {
                println!("  {:<26} {}  [{}]", m.key, m.value, m.source);
            }
            for h in &r.history {
                println!(
                    "  history: {} {} {}",
                    h.when.as_deref().unwrap_or(""),
                    h.action,
                    h.software.as_deref().unwrap_or("")
                );
            }
            if !r.links.is_empty() {
                println!("\nLinks ({})", r.links.len());
                for l in r.links.iter().take(20) {
                    println!("  {l}");
                }
            }
            for w in &r.warnings {
                println!("warning: {w}");
            }
        }
        Cmd::Info { file, json, arch } => {
            let (blob, img) = load(&file, &arch)?;
            let fi = drishti_loader::file_info(&blob, &file_name(&file), img.as_ref());
            if json {
                let findings = img
                    .as_ref()
                    .map(drishti_loader::triage::findings)
                    .unwrap_or_default();
                let v = serde_json::json!({"file": fi, "sections": img.as_ref().map(|i| &i.sections), "findings": findings,
                    "imports": img.as_ref().map(|i| i.imports.len()), "exports": img.as_ref().map(|i| i.exports.len())});
                println!("{}", serde_json::to_string_pretty(&v)?);
                return Ok(());
            }
            println!("File      {}", fi.file_name);
            println!("Size      {} bytes", fi.size);
            println!("SHA-256   {}", fi.sha256);
            println!("MD5       {}", fi.md5);
            println!("Format    {:?}", fi.format);
            println!(
                "Arch      {:?} {}",
                fi.arch,
                fi.bits.map(|b| format!("{b}-bit")).unwrap_or_default()
            );
            println!("Platform  {:?}", fi.platform);
            if let Some(e) = fi.entry_point {
                println!("Entry     {e}");
            }
            println!("Entropy   {:.3}", fi.entropy);
            if let Some(s) = fi.is_stripped {
                println!("Stripped  {s}");
            }
            if let Some(p) = fi.is_packed_suspected {
                println!("Packed?   {p}");
            }
            if !fi.compiler_hints.is_empty() {
                println!("Hints     {}", fi.compiler_hints.join(", "));
            }
            if let Some(img) = &img {
                println!(
                    "Imports   {}  Exports {}  Symbols {}  Libraries {}",
                    img.imports.len(),
                    img.exports.len(),
                    img.symbols.len(),
                    img.libraries.len()
                );
                println!("\nSections:");
                for s in &img.sections {
                    println!(
                        "  {:<28} {:>18} {:>10} {} {:.2}",
                        s.name,
                        s.vaddr.to_string(),
                        s.vsize,
                        s.perms,
                        s.entropy
                    );
                }
                let f = drishti_loader::triage::findings(img);
                if !f.is_empty() {
                    println!("\nFindings:");
                    for x in f {
                        println!("  [{:?}] {} — {}", x.severity, x.title, x.detail);
                    }
                }
                for w in &img.warnings {
                    println!("warning: {w}");
                }
            }
            if !fi.children.is_empty() {
                println!("\nChildren ({}):", fi.children.len());
                for c in fi.children.iter().take(50) {
                    println!("  {:?} {:>10} {}", c.format, c.size, c.path);
                }
            }
        }
        Cmd::Strings {
            file,
            min,
            json,
            limit,
        } => {
            let (blob, img) = load(&file, &None)?;
            let s = drishti_loader::strings(&blob, img.as_ref(), min, limit);
            if json {
                println!("{}", serde_json::to_string(&s)?);
            } else {
                use std::io::Write;
                let mut out = std::io::BufWriter::new(std::io::stdout().lock());
                for x in s {
                    let _ = writeln!(out, "{} {:?} {}", x.addr, x.encoding, x.value);
                }
            }
        }
        Cmd::Disasm {
            file,
            addr,
            count,
            arch,
            json,
        } => {
            let (_blob, img) = load(&file, &arch)?;
            let img = img.context("not a native binary")?;
            let a = match addr {
                Some(s) => Addr::parse(&s).context("bad address")?.0,
                None => img
                    .entry
                    .or(img.code.first().map(|c| c.start))
                    .context("no entry point")?,
            };
            let syms = symbol_names(&img);
            let namer = |t: u64| {
                syms.get(&t)
                    .cloned()
                    .or_else(|| img.import_at(t).map(|s| s.display_name().to_string()))
            };
            let ins = drishti_disasm::disasm(&img, a, count, &namer);
            if json {
                println!("{}", serde_json::to_string_pretty(&ins)?);
            } else {
                for i in ins {
                    let c = i.comment.map(|c| format!("  ; {c}")).unwrap_or_default();
                    println!(
                        "{:>14}  {:<20} {:<8} {}{}",
                        i.addr.to_string(),
                        i.bytes,
                        i.mnemonic,
                        i.operands,
                        c
                    );
                }
            }
        }
        Cmd::Lift {
            file,
            addr,
            coverage,
            cache_mb,
            json,
            arch,
        } => {
            let (_blob, img) = load(&file, &arch)?;
            let img = img.context("not a native binary")?;
            if !drishti_disasm::lift::supported(&img) {
                anyhow::bail!("no lifter for {:?} yet (AArch64 and x86-64 only)", img.arch);
            }
            let t = Instant::now();
            let a = analyze(&img, &Options::default(), &|_| {}, &no_cancel)?;
            let analysed_ms = t.elapsed().as_millis();
            memstat::report("analysed");
            if let Some(mb) = cache_mb {
                let t = Instant::now();
                let mut c: drishti_disasm::lift::LiftCache =
                    drishti_disasm::lift::LiftCache::new(mb << 20);
                let (mut peak, mut ops, mut over) = (0usize, 0usize, 0u64);
                // Twice over, so the second pass is all evictions and hits.
                for _ in 0..2 {
                    for f in &a.functions {
                        if let Some(l) = c.get_or_lift(f.entry, &img, &a, f.entry) {
                            ops += l.insns.len();
                        }
                        peak = peak.max(c.used_bytes());
                        if c.used_bytes() > c.cap_bytes() {
                            over += 1;
                        }
                    }
                }
                memstat::report("lifted through cache");
                println!(
                    "cache cap {} MB: peak held {:.1} MB, {} functions cached at the end, {} IR ops produced, over-cap events {over}, {} ms",
                    mb,
                    peak as f64 / 1048576.0,
                    c.len(),
                    ops,
                    t.elapsed().as_millis()
                );
                return Ok(());
            }
            if coverage {
                let t = Instant::now();
                let cov = drishti_disasm::lift::coverage(&img, &a).context("no lifter")?;
                memstat::report("lifted");
                if json {
                    println!("{}", serde_json::to_string_pretty(&cov)?);
                } else {
                    println!(
                        "{:.2}% lifted: {} of {} instructions in {} functions (analysis {} ms, lifting {} ms)",
                        cov.percent(),
                        cov.lifted,
                        cov.instructions,
                        cov.functions,
                        analysed_ms,
                        t.elapsed().as_millis()
                    );
                    println!("unlifted by class:");
                    for (k, v) in &cov.by_class {
                        let ex: Vec<String> = cov
                            .samples
                            .get(k)
                            .map(|s| s.iter().map(|(a, w)| format!("{w:08x}@{a:x}")).collect())
                            .unwrap_or_default();
                        println!(
                            "  {k:<18} {v:>10}  {:>5.2}%  e.g. {}",
                            100.0 * *v as f64 / cov.instructions.max(1) as f64,
                            ex.join(" ")
                        );
                    }
                    println!("most common unlifted:");
                    for (m, n) in &cov.top_unlifted {
                        println!("  {m:<18} {n:>10}");
                    }
                }
            } else {
                let at = addr
                    .as_deref()
                    .and_then(Addr::parse)
                    .context("pass a function address or --coverage")?;
                let entry = a.function_containing(at.0).map_or(at.0, |f| f.entry);
                let f = drishti_disasm::lift::lift_function(&img, &a, entry)
                    .context("no function at that address")?;
                if json {
                    println!("{}", serde_json::to_string(&f.insns)?);
                } else {
                    print!("{}", drishti_ir::render(&f.insns));
                    eprintln!(
                        "{} of {} instructions lifted, {} IR ops",
                        f.lifted,
                        f.machine,
                        f.insns.len()
                    );
                }
            }
        }
        Cmd::Functions {
            file,
            json,
            arch,
            no_gap_scan,
        } => {
            let (_blob, img) = load(&file, &arch)?;
            let img = img.context("not a native binary")?;
            let t = Instant::now();
            let opts = Options {
                gap_scan: !no_gap_scan,
                ..Default::default()
            };
            memstat::report("loaded");
            let a = analyze(
                &img,
                &opts,
                &|p| {
                    if p.phase != "functions" {
                        memstat::report(p.phase)
                    }
                },
                &no_cancel,
            )?;
            memstat::report("analysed");
            if json {
                let v: Vec<_> = a
                    .functions
                    .iter()
                    .map(|f| {
                        drishti_disasm::to_model(&img, &a, f, drishti_disasm::ENGINE_VERSION, false)
                    })
                    .collect();
                println!("{}", serde_json::to_string(&v)?);
            } else {
                for f in &a.functions {
                    println!(
                        "{:>14}  {:>8}  {:>5} blk  {}{}{}",
                        Addr(f.entry).to_string(),
                        f.size,
                        f.nblocks,
                        f.name,
                        if f.is_thunk { "  [thunk]" } else { "" },
                        if f.noreturn { "  [noreturn]" } else { "" }
                    );
                }
                eprintln!(
                    "{} functions ({} seeds), {} instructions, {} jump tables, {} via gap scan, {} xrefs in {:.2?}",
                    a.functions.len(),
                    a.stats.seeds,
                    a.stats.instructions,
                    a.stats.jump_tables,
                    a.stats.gap_functions,
                    a.xrefs.len(),
                    t.elapsed()
                );
            }
        }
        Cmd::Analyze {
            file,
            out,
            arch,
            insns,
        } => {
            let started = now_rfc3339();
            let t = Instant::now();
            let (blob, img) = load(&file, &arch)?;
            let mut errors = Vec::new();
            let analysis = match &img {
                Some(i) => match analyze(i, &Options::default(), &|_| {}, &no_cancel) {
                    Ok(a) => Some(a),
                    Err(e) => {
                        errors.push(drishti_model::ErrorEntry {
                            code: "analysis".into(),
                            message: e.to_string(),
                        });
                        None
                    }
                },
                None => None,
            };
            let strings = drishti_loader::strings(&blob, img.as_ref(), 4, 200_000);
            let res = drishti_disasm::normalize::build(drishti_disasm::normalize::Inputs {
                blob: &blob,
                file_name: &file_name(&file),
                image: img.as_ref(),
                analysis: analysis.as_ref(),
                strings,
                options_hash: "default".into(),
                started_at: started,
                duration_ms: t.elapsed().as_millis() as u64,
                errors,
                with_insns: insns,
            });
            match out {
                Some(p) => {
                    let f = std::io::BufWriter::new(std::fs::File::create(&p)?);
                    serde_json::to_writer(f, &res)?;
                    eprintln!(
                        "wrote {} ({} functions) in {:.2?}",
                        p.display(),
                        res.functions.len(),
                        t.elapsed()
                    );
                }
                None => println!("{}", serde_json::to_string(&res)?),
            }
        }
        Cmd::Worker {
            input,
            out,
            options,
        } => {
            let opts: serde_json::Value =
                serde_json::from_str(&options).context("--options must be JSON")?;
            std::fs::create_dir_all(&out)?;
            let arch = opts
                .get("arch")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            let started = now_rfc3339();
            let t = Instant::now();
            let (blob, img) = load(&input, &arch)?;
            let analysis = img
                .as_ref()
                .and_then(|i| analyze(i, &Options::default(), &|_| {}, &no_cancel).ok());
            let strings = drishti_loader::strings(&blob, img.as_ref(), 4, 200_000);
            let res = drishti_disasm::normalize::build(drishti_disasm::normalize::Inputs {
                blob: &blob,
                file_name: &file_name(&input),
                image: img.as_ref(),
                analysis: analysis.as_ref(),
                strings,
                options_hash: drishti_server::util::short_hash(options.as_bytes()),
                started_at: started,
                duration_ms: t.elapsed().as_millis() as u64,
                errors: vec![],
                with_insns: true,
            });
            let f = std::io::BufWriter::new(std::fs::File::create(out.join("normalized.json"))?);
            serde_json::to_writer(f, &res)?;
        }
        Cmd::Bench {
            file,
            stripped,
            arch,
            no_hints,
        } => {
            let (_b, truth_img) = load(&file, &arch)?;
            let truth_img = truth_img.context("not native")?;
            let truth: std::collections::BTreeSet<u64> = truth_img
                .symbols
                .iter()
                .filter(|s| {
                    s.kind == drishti_model::SymbolKind::Function
                        && truth_img.is_code(s.addr.0)
                        && truth_img.code_range(s.addr.0).is_none_or(|c| !c.is_stub)
                })
                .map(|s| s.addr.0)
                .collect();
            let target = stripped.unwrap_or(file);
            let (_b2, img) = load(&target, &arch)?;
            let img = img.context("not native")?;
            let a = analyze(
                &img,
                &Options {
                    use_hints: !no_hints,
                    ..Default::default()
                },
                &|_| {},
                &no_cancel,
            )?;
            println!(
                "jump tables: {}, gap-scan functions: {}",
                a.stats.jump_tables, a.stats.gap_functions
            );
            let found: std::collections::BTreeSet<u64> = a
                .functions
                .iter()
                .filter(|f| img.code_range(f.entry).is_none_or(|c| !c.is_stub))
                .map(|f| f.entry)
                .collect();
            let tp = found.intersection(&truth).count() as f64;
            let p = if found.is_empty() {
                0.0
            } else {
                tp / found.len() as f64
            };
            let r = if truth.is_empty() {
                0.0
            } else {
                tp / truth.len() as f64
            };
            println!(
                "truth={} found={} tp={} precision={:.2}% recall={:.2}%",
                truth.len(),
                found.len(),
                tp,
                p * 100.0,
                r * 100.0
            );
            for m in truth.difference(&found).take(10) {
                println!(
                    "  missed {:#x} {}",
                    m,
                    truth_img
                        .symbols
                        .iter()
                        .find(|s| s.addr.0 == *m)
                        .map(|s| s.name.as_str())
                        .unwrap_or("")
                );
            }
        }
        Cmd::Search {
            file,
            query,
            mode,
            case,
            enc,
            width,
            endian,
            scope,
            regex,
            arch,
            limit,
            json,
        } => {
            use drishti_disasm::search::{self as eng, ByteQuery, Enc, InsnPattern, Limits, Order};
            let t = Instant::now();
            let (blob, img) = load(&file, &arch)?;
            let lim = |n| Limits::new(n, std::time::Duration::from_secs(60));
            if matches!(mode.as_str(), "insn" | "code" | "instructions") {
                let img = img.context("instruction search needs a native binary")?;
                let pat = InsnPattern::compile(&query, regex, case).map_err(anyhow::Error::msg)?;
                let a = analyze(&img, &Options::default(), &|_| {}, &no_cancel)?;
                let syms = symbol_names(&img);
                let namer = |x: u64| {
                    a.function_at(x)
                        .map(|f| f.name.to_string())
                        .or_else(|| syms.get(&x).cloned())
                        .or_else(|| img.import_at(x).map(|s| s.display_name().to_string()))
                };
                let out = eng::search_insns(&img, &a, &namer, &pat, None, lim(20_000));
                if json {
                    let hits: Vec<_> = out
                        .hits
                        .iter()
                        .take(limit)
                        .map(|h| serde_json::json!({"va": Addr(h.addr), "function": Addr(h.function), "lines": h.lines}))
                        .collect();
                    println!(
                        "{}",
                        serde_json::json!({"total": out.total, "capped": out.capped, "partial": out.timed_out, "hits": hits})
                    );
                } else {
                    for h in out.hits.iter().take(limit) {
                        let f = a
                            .function_at(h.function)
                            .map(|f| f.name.to_string())
                            .unwrap_or_default();
                        println!("{}  {:<28} {}", Addr(h.addr), f, h.lines.join(" | "));
                    }
                    eprintln!(
                        "{}{} matches · {} functions, {} instructions · {:.2?}",
                        out.total,
                        if out.capped || out.timed_out { "+" } else { "" },
                        out.functions_scanned,
                        out.instructions_scanned,
                        t.elapsed()
                    );
                }
                return Ok(());
            }
            let m = eng::Mode::parse(&mode).with_context(|| {
                format!("unknown mode `{mode}` (text, hex, regex, number, insn)")
            })?;
            let mut q = ByteQuery::new(m, query);
            q.case_sensitive = case;
            if let Some(e) = enc {
                q.encodings = Enc::parse_list(&e).map_err(anyhow::Error::msg)?;
            }
            q.width = match width {
                None => None,
                Some(w) => Some(
                    eng::width_bytes(u64::from(w))
                        .with_context(|| format!("--width {w} must be 8, 16, 32 or 64"))?,
                ),
            };
            q.endian = match endian.as_str() {
                "le" | "little" => Some(Order::Little),
                "be" | "big" => Some(Order::Big),
                "both" => None,
                _ if img
                    .as_ref()
                    .is_some_and(|i| i.endian == drishti_model::Endian::Big) =>
                {
                    Some(Order::Big)
                }
                _ => Some(Order::Little),
            };
            let c = eng::compile(&q).map_err(anyhow::Error::msg)?;
            let data = blob.as_ref().as_ref();
            let ranges = eng::scope_ranges(data.len(), img.as_ref(), &eng::Scope::parse(&scope))
                .map_err(anyhow::Error::msg)?;
            let out = eng::scan(data, &ranges, &c, lim(1_000_000));
            let va_of = |off: usize| {
                let im = img.as_ref()?;
                im.offset_to_va(off.checked_sub(im.slice_offset)? as u64)
            };
            if json {
                let hits: Vec<_> = out
                    .hits
                    .iter()
                    .take(limit)
                    .map(|h| {
                        serde_json::json!({"offset": h.offset, "len": h.len, "va": va_of(h.offset).map(Addr),
                            "label": h.label, "text": eng::match_text(data, h)})
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::json!({"total": out.total, "capped": out.capped, "partial": out.timed_out, "hits": hits})
                );
            } else {
                for h in out.hits.iter().take(limit) {
                    let va = va_of(h.offset);
                    let sect = va
                        .and_then(|v| img.as_ref()?.section_name(v))
                        .unwrap_or("-");
                    println!(
                        "{:#010x}  {:>18}  {:<16} {:<9} {:?}",
                        h.offset,
                        va.map(|v| Addr(v).to_string())
                            .unwrap_or_else(|| "-".into()),
                        sect,
                        h.label,
                        eng::match_text(data, h)
                            .chars()
                            .take(100)
                            .collect::<String>()
                    );
                }
                eprintln!(
                    "{}{} matches in {} bytes · {:.2?}",
                    out.total,
                    if out.capped || out.timed_out { "+" } else { "" },
                    ranges.iter().map(|r| r.1 - r.0).sum::<usize>(),
                    t.elapsed()
                );
            }
        }
        Cmd::Diff {
            old,
            new,
            arch,
            json,
        } => {
            let t = Instant::now();
            let (_b1, i1) = load(&old, &arch)?;
            let i1 = i1.context("old file is not a native binary")?;
            let a1 = analyze(&i1, &Options::default(), &|_| {}, &no_cancel)?;
            let (_b2, i2) = load(&new, &arch)?;
            let i2 = i2.context("new file is not a native binary")?;
            let a2 = analyze(&i2, &Options::default(), &|_| {}, &no_cancel)?;
            let ta = t.elapsed();
            memstat::report("analysed both");
            let d = drishti_disasm::diff::diff(&i1, &a1, &i2, &a2);
            memstat::report("diffed");
            if json {
                println!("{}", serde_json::to_string(&d)?);
            } else {
                let show = |title: &str, v: &[drishti_disasm::diff::DiffFn]| {
                    println!("{title} ({}):", v.len());
                    for f in v.iter().take(50) {
                        let at = |a: Option<Addr>| a.map(|a| a.to_string()).unwrap_or("-".into());
                        println!(
                            "  {:>14} → {:<14} {:>7} → {:<7} {}",
                            at(f.old),
                            at(f.new),
                            f.old_size,
                            f.new_size,
                            f.name
                        );
                    }
                };
                show("changed", &d.changed);
                show("added", &d.added);
                show("removed", &d.removed);
            }
            eprintln!(
                "{} → {} functions: {} unchanged, {} changed, {} added, {} removed{} (analysis {:.2?}, diff {:.2?})",
                a1.functions.len(),
                a2.functions.len(),
                d.unchanged,
                d.changed.len(),
                d.added.len(),
                d.removed.len(),
                if d.truncated {
                    " (lists truncated)"
                } else {
                    ""
                },
                ta,
                t.elapsed() - ta
            );
        }
        Cmd::Serve {
            host,
            port,
            data,
            tools,
        } => {
            match tools.as_deref() {
                None => {}
                Some("docker") => drishti_server::tools::docker::select(true),
                Some("sandbox") => drishti_server::tools::docker::select(false),
                Some(o) => anyhow::bail!("--tools must be `sandbox` or `docker`, not `{o}`"),
            }
            let data = data.unwrap_or_else(drishti_server::default_data_dir);
            drishti_server::run(drishti_server::Config {
                host,
                port,
                data_dir: data,
            })?;
        }
        Cmd::Mcp { data, http } => {
            let d = data.unwrap_or_else(drishti_server::default_data_dir);
            match http {
                Some(port) => mcp::run_http(&d, port)?,
                None => mcp::run(&d)?,
            }
        }
        Cmd::App { path, json } => {
            let report = drishti_bundle::analyze(&path)
                .with_context(|| format!("shredding {}", path.display()))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                print_bundle(&report);
            }
        }
        Cmd::Natives { path, out, json } => {
            let dir = out.unwrap_or_else(|| {
                std::env::temp_dir().join(format!("drishti-natives-{}", std::process::id()))
            });
            let libs = drishti_bundle::native::extract_native_libs(&path, &dir)
                .with_context(|| format!("reading native libraries from {}", path.display()))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&libs)?);
            } else if libs.is_empty() {
                println!("No native libraries (lib/<abi>/*.so) in {}", path.display());
            } else {
                for l in &libs {
                    println!(
                        "{:<44} {:>9} KB  {:<12} {:<10} {}",
                        l.path,
                        l.size / 1024,
                        l.abi.clone().unwrap_or_else(|| "-".into()),
                        l.arch,
                        &l.sha256[..16.min(l.sha256.len())]
                    );
                }
                println!(
                    "\nExtracted {} library(ies) to {}",
                    libs.len(),
                    dir.display()
                );
                println!(
                    "Analyse one with: drishti disasm <file>   (or `drishti decompile <file> <addr>`)"
                );
            }
        }
        Cmd::Classes {
            path,
            filter,
            methods,
            arch,
            limit,
            json,
        } => {
            let exe = drishti_bundle::main_executable(&path).ok_or_else(|| {
                anyhow::anyhow!(
                    "no Mach-O found at {} (for an .ipa, extract the app first)",
                    path.display()
                )
            })?;
            let dump = drishti_server::classes_cli(
                &drishti_server::default_data_dir(),
                &exe,
                parse_arch(&arch)?,
            )?;
            print_classes(&dump, filter.as_deref(), methods, limit, json)?;
        }
        Cmd::Emulate {
            path,
            func,
            args,
            arch,
            max_insns,
            json,
        } => {
            let exe = if path.is_dir() {
                drishti_bundle::main_executable(&path)
                    .ok_or_else(|| anyhow::anyhow!("no executable found in {}", path.display()))?
            } else {
                path.clone()
            };
            let (_blob, img) = load(&exe, &arch)?;
            let img = img.context("not a native binary")?;
            let a = analyze(&img, &Options::default(), &|_| {}, &no_cancel)?;
            let want = func.trim_start_matches('_');
            let by_name = a
                .functions
                .iter()
                .find(|f| f.name.trim_start_matches('_') == want)
                .map(|f| f.entry);
            let entry = match (func.starts_with("0x"), by_name, Addr::parse(&func)) {
                (false, Some(e), _) => e,
                (_, _, Some(x)) => x.0,
                _ => bail!("no function named {func}"),
            };
            let parsed: Vec<drishti_emu::Arg> = args
                .iter()
                .map(|x| {
                    drishti_emu::Arg::parse(x)
                        .ok_or_else(|| anyhow::anyhow!("bad argument {x} (a number or \"text\")"))
                })
                .collect::<Result<_>>()?;
            let mut emu = drishti_emu::Emu::new(&img, Some(&a))
                .context("no emulator for this architecture (AArch64 and x86-64 only)")?;
            let mut limits = drishti_emu::Limits::default();
            if let Some(n) = max_insns {
                limits.max_insns = n;
            }
            let o = emu.call(entry, &parsed, &limits);
            if json {
                println!("{}", serde_json::to_string_pretty(&o)?);
            } else {
                match (&o.status, o.ret) {
                    (drishti_emu::Status::Returned, Some(r)) => {
                        println!("returned {r} ({r:#x}, as int {})", r as i32)
                    }
                    (st, _) => println!("stopped: {}", serde_json::to_string(st)?),
                }
                println!("{} instructions, {} ms", o.insns, o.duration_ms);
                for c in o.calls.iter().take(20) {
                    let args: Vec<String> = c.args.iter().map(|v| format!("{v:#x}")).collect();
                    println!("  call {} ({})", c.name, args.join(", "));
                }
                if !o.output.is_empty() {
                    println!("output:\n{}", o.output.trim_end());
                }
            }
        }
        Cmd::Decompile {
            path,
            addr,
            arch,
            engine,
            json,
            lines,
            all,
            limit,
            show,
        } if engine == "core" => {
            let exe = if path.is_dir() {
                drishti_bundle::main_executable(&path)
                    .ok_or_else(|| anyhow::anyhow!("no executable found in {}", path.display()))?
            } else {
                path.clone()
            };
            let (_blob, img) = load(&exe, &arch)?;
            let img = img.context("not a native binary")?;
            let a = analyze(&img, &Options::default(), &|_| {}, &no_cancel)?;
            if all {
                let mut d = drishti_decompile::Decompiler::new(&img, &a)
                    .context("no lifter for this architecture (AArch64 and x86-64 only)")?;
                let started = Instant::now();
                let (mut total, mut ok, mut gotos, mut lines, mut panics) =
                    (0usize, 0usize, 0usize, 0usize, 0usize);
                let mut errors: Vec<String> = Vec::new();
                let mut slow: Vec<(f64, u64, u32)> = Vec::new();
                for f in &a.functions {
                    if f.is_thunk || f.insns == 0 || img.import_at(f.entry).is_some() {
                        continue;
                    }
                    if total >= limit {
                        break;
                    }
                    total += 1;
                    let t0 = Instant::now();
                    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        d.function(f.entry)
                    }));
                    let dt = t0.elapsed().as_secs_f64();
                    slow.push((dt, f.entry, f.insns));
                    if slow.len() > 64 {
                        slow.sort_by(|a, b| b.0.total_cmp(&a.0));
                        slow.truncate(8);
                    }
                    match r {
                        Ok(Ok(o)) => {
                            ok += 1;
                            gotos += o.metrics.gotos;
                            lines += o.metrics.lines;
                            if show {
                                println!("{}", o.code);
                            }
                        }
                        Ok(Err(e)) => errors.push(e),
                        Err(_) => {
                            panics += 1;
                            errors.push(format!("{} {:#x}: panic", f.name, f.entry));
                        }
                    }
                }
                let secs = started.elapsed().as_secs_f64();
                let summary = serde_json::json!({
                    "functions": total, "decompiled": ok, "failed": total - ok, "panics": panics,
                    "gotos": gotos, "lines": lines, "seconds": secs,
                    "errors": errors.iter().take(20).collect::<Vec<_>>(),
                });
                if json {
                    println!("{}", serde_json::to_string_pretty(&summary)?);
                } else {
                    eprintln!(
                        "{ok}/{total} functions decompiled ({:.1}%), {panics} panics, {gotos} gotos, {lines} lines, {secs:.1}s",
                        if total > 0 {
                            ok as f64 * 100.0 / total as f64
                        } else {
                            100.0
                        }
                    );
                    for e in errors.iter().take(10) {
                        eprintln!("  {e}");
                    }
                    slow.sort_by(|a, b| b.0.total_cmp(&a.0));
                    for (t, e, n) in slow.iter().take(5) {
                        eprintln!("  slowest: {e:#x} ({n} insns) {:.0} ms", t * 1000.0);
                    }
                }
                return Ok(());
            }
            // A name first (`add` is also valid hex), then an address.
            let want = addr.trim_start_matches('_');
            let by_name = a
                .functions
                .iter()
                .find(|f| f.name.trim_start_matches('_') == want)
                .map(|f| f.entry);
            let entry = match (addr.starts_with("0x"), by_name, Addr::parse(&addr)) {
                (false, Some(e), _) => e,
                (_, _, Some(x)) => x.0,
                _ => bail!("no function named {addr}"),
            };
            let out =
                drishti_decompile::decompile(&img, &a, entry).map_err(|e| anyhow::anyhow!(e))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                print!("{}", out.code);
                for w in &out.warnings {
                    eprintln!("warning: {w}");
                }
                if lines {
                    println!();
                    for (l, addrs) in &out.line_map {
                        let s: Vec<String> = addrs.iter().map(|x| format!("{x:#x}")).collect();
                        println!("// line {l}: {}", s.join(" "));
                    }
                }
            }
        }
        Cmd::Decompile {
            path, addr, arch, ..
        } => {
            let exe = drishti_bundle::main_executable(&path).ok_or_else(|| {
                anyhow::anyhow!(
                    "no Mach-O found at {} (for an .ipa, extract the app first)",
                    path.display()
                )
            })?;
            let a = Addr::parse(&addr).context("bad address")?.0;
            let code = drishti_server::decompile_cli(
                &drishti_server::default_data_dir(),
                &exe,
                parse_arch(&arch)?,
                a,
            )?;
            print!("{code}");
        }
        Cmd::Data {
            path,
            only,
            limit,
            json,
        } => {
            let r = drishti_bundle::sources::inventory(&path).map_err(|e| anyhow::anyhow!(e))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                print_data(&r, only.as_deref(), limit);
            }
        }
        Cmd::Hermes {
            path,
            strings,
            limit,
            json,
        } => {
            let r = drishti_loader::hermes::read_file(&path).map_err(|e| anyhow::anyhow!(e))?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                print_hermes(&r, strings, limit);
            }
        }
        Cmd::Rules {
            file,
            limit,
            only,
            json,
            arch,
        } => {
            let (_blob, img) = load(&file, &arch)?;
            let img = img.context("not a native binary")?;
            let a = analyze(&img, &Options::default(), &|_| {}, &no_cancel)?;
            let names = drishti_loader::objc::Names::new(&img);
            let mut r = drishti_disasm::rules::extract(
                &img,
                &a,
                &names,
                limit,
                std::time::Duration::from_secs(20),
            );
            if let Some(o) = only.as_deref() {
                let o = o.to_ascii_lowercase();
                r.rules.retain(|x| {
                    x.kind.contains(&o)
                        || x.func.to_ascii_lowercase().contains(&o)
                        || x.what.to_ascii_lowercase().contains(&o)
                });
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                print_rules(&r);
            }
        }
        Cmd::Taint {
            file,
            only,
            limit,
            json,
            arch,
        } => {
            let (_blob, img) = load(&file, &arch)?;
            let img = img.context("not a native binary")?;
            let a = analyze(&img, &Options::default(), &|_| {}, &no_cancel)?;
            let mut r = drishti_disasm::taint::interprocedural(
                &img,
                &a,
                limit,
                std::time::Duration::from_secs(20),
            );
            if let Some(o) = only.as_deref() {
                let o = o.to_ascii_lowercase();
                r.flows.retain(|f| {
                    f.func.to_ascii_lowercase().contains(&o)
                        || f.source_api.to_ascii_lowercase().contains(&o)
                        || f.sink_api.to_ascii_lowercase().contains(&o)
                });
            }
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                print_taint(&r);
            }
        }
        Cmd::Ssa {
            file,
            only,
            limit,
            show,
            json,
            arch,
        } => {
            let (_blob, img) = load(&file, &arch)?;
            let img = img.context("not a native binary")?;
            let a = analyze(&img, &Options::default(), &|_| {}, &no_cancel)?;
            let want = only.as_deref().map(|s| s.to_ascii_lowercase());
            let mut rows = Vec::new();
            let mut shown = 0usize;
            let mut scanned = 0usize;
            let mut problems = 0usize;
            let started = std::time::Instant::now();
            for f in &a.functions {
                if f.is_thunk || f.insns == 0 || f.insns > 6000 {
                    continue;
                }
                if let Some(w) = want.as_deref()
                    && !f.name.to_ascii_lowercase().contains(w)
                {
                    continue;
                }
                if scanned >= limit || started.elapsed() > std::time::Duration::from_secs(25) {
                    break;
                }
                scanned += 1;
                let Some((ssa_fn, sum)) = drishti_analysis::analyze_function(&img, &a, f.entry)
                else {
                    continue;
                };
                problems += sum.errors.len();
                if json {
                    rows.push(serde_json::json!({
                        "name": sum.name,
                        "entry": sum.entry,
                        "blocks": sum.blocks,
                        "values": sum.values,
                        "phis": sum.phis,
                        "loops": sum.loops,
                        "irreducible": sum.irreducible,
                        "folded": sum.folded,
                        "removed": sum.removed,
                        "errors": sum.errors,
                    }));
                } else {
                    println!(
                        "{:<28} {:#012x}  {:>4} blocks  {:>5} values  {:>3} φ  {:>3} loops  folded {:>4}  removed {:>4}{}",
                        sum.name,
                        sum.entry,
                        sum.blocks,
                        sum.values,
                        sum.phis,
                        sum.loops,
                        sum.folded,
                        sum.removed,
                        if sum.errors.is_empty() {
                            String::new()
                        } else {
                            format!("  ⚠ {}", sum.errors.len())
                        }
                    );
                    for e in &sum.errors {
                        println!("      ! {e}");
                    }
                    if show {
                        shown += 1;
                        println!("{}", ssa_fn.text());
                    }
                }
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "functions": rows,
                        "functions_scanned": scanned,
                        "verifier_problems": problems,
                    }))?
                );
            } else {
                println!(
                    "\nSSA — {} function(s), {} verifier problem(s){}",
                    scanned,
                    problems,
                    if shown > 0 {
                        ""
                    } else {
                        "  (--show prints the form)"
                    }
                );
            }
        }
        Cmd::Frames {
            file,
            only,
            limit,
            json,
            arch,
        } => {
            let (_blob, img) = load(&file, &arch)?;
            let img = img.context("not a native binary")?;
            let abi = drishti_analysis::abi::Abi::of(&img)
                .context("no calling convention for this architecture")?;
            let a = analyze(&img, &Options::default(), &|_| {}, &no_cancel)?;
            let want = only.as_deref().map(|s| s.to_ascii_lowercase());
            let mut rows = Vec::new();
            let mut scanned = 0usize;
            let (mut checked, mut agree) = (0usize, 0usize);
            let mut ctx = drishti_analysis::abi::AbiCtx::new(&img, &a)
                .context("no calling convention for this architecture")?;
            for f in &a.functions {
                if f.is_thunk || f.insns == 0 || f.insns > 6000 {
                    continue;
                }
                if let Some(w) = want.as_deref()
                    && !f.name.to_ascii_lowercase().contains(w)
                {
                    continue;
                }
                if scanned >= limit {
                    break;
                }
                let Some((_, frame, sig)) = ctx.analyze(f.entry) else {
                    continue;
                };
                scanned += 1;
                if let Some(ok) = frame.agrees {
                    checked += 1;
                    agree += usize::from(ok);
                }
                let unwind_json = frame.unwind.as_ref().map(|u| {
                    serde_json::json!({
                        "source": u.source.name(),
                        "size": u.size,
                        "uses_fp": u.uses_fp,
                        "saved": u.saved.iter().map(|(r, o)| serde_json::json!({"reg": r, "offset": o})).collect::<Vec<_>>(),
                    })
                });
                if json {
                    rows.push(serde_json::json!({
                        "name": f.name,
                        "entry": f.entry,
                        "frame_size": frame.size,
                        "uses_fp": frame.uses_fp,
                        "saves_fp": frame.saves_fp,
                        "saves_lr": frame.saves_lr,
                        "saved": frame.saved,
                        "slots": frame.slots.iter().map(|(r, o)| serde_json::json!({"reg": r, "offset": o})).collect::<Vec<_>>(),
                        "shrink_wrapped": frame.shrink_wrapped,
                        "unwind": unwind_json,
                        "unwind_agrees": frame.agrees,
                        "params": sig.params,
                        "param_regs": sig.param_regs,
                        "returns": sig.returns,
                    }));
                } else {
                    let check = match (&frame.unwind, frame.agrees) {
                        (Some(u), Some(true)) => format!("  = {}", u.source.name()),
                        (Some(u), _) => format!("  ≠ {} {:?}", u.source.name(), u.saved),
                        _ => String::new(),
                    };
                    let slots: Vec<String> = frame
                        .slots
                        .iter()
                        .map(|(r, o)| format!("{r}@{o}"))
                        .collect();
                    println!(
                        "{:<28} {:#012x}  frame {:#5x}  {}  params {} [{}]  ret {}  saves {}{}{}",
                        f.name,
                        f.entry,
                        frame.size,
                        if frame.uses_fp { "fp" } else { "--" },
                        sig.params,
                        sig.param_regs.join(","),
                        if sig.returns { "yes" } else { "?" },
                        if slots.is_empty() {
                            "-".to_string()
                        } else {
                            slots.join(" ")
                        },
                        if frame.shrink_wrapped {
                            " (shrink-wrapped)"
                        } else {
                            ""
                        },
                        check
                    );
                }
            }
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "abi": abi.name(),
                        "functions": rows,
                        "functions_scanned": scanned,
                        "unwind_checked": checked,
                        "unwind_agree": agree,
                    }))?
                );
            } else {
                println!(
                    "\nFrames — {} function(s), ABI {}; {}/{} frames agree with the unwind table",
                    scanned,
                    abi.name(),
                    agree,
                    checked
                );
            }
        }
        Cmd::Understand {
            path,
            area,
            limit,
            json,
        } => {
            let v = drishti_server::understand_cli(&drishti_server::default_data_dir(), &path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v["map"])?);
            } else {
                print_understand(&v, area.as_deref(), limit);
            }
        }
        Cmd::Vet {
            path,
            policy,
            json,
            md,
            out,
            verify,
        } => {
            use drishti_bundle::vet;
            if verify {
                let r: vet::VetReport = serde_json::from_slice(
                    &std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?,
                )
                .context("not a Drishti vet report.json")?;
                if vet::verify(&r) {
                    println!(
                        "✓ unchanged — report {} for {} (input SHA-256 {}), generated {}",
                        r.meta.report_sha256, r.app.name, r.meta.input_sha256, r.meta.generated
                    );
                } else {
                    println!("✗ MODIFIED — the report's content no longer matches its digest");
                    std::process::exit(3);
                }
                return Ok(());
            }
            let pol: Option<vet::Policy> = match &policy {
                Some(p) => Some(
                    serde_json::from_slice(
                        &std::fs::read(p).with_context(|| format!("reading {}", p.display()))?,
                    )
                    .with_context(|| format!("policy {} is not valid JSON", p.display()))?,
                ),
                None => None,
            };
            let is_app = path.is_file()
                || path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("app"));
            let apps = if is_app {
                vec![path.clone()]
            } else {
                vet::find_apps(&path, 1000)
            };
            if apps.is_empty() {
                anyhow::bail!(
                    "no apps (.app, .ipa, .apk, .xapk) found in {}",
                    path.display()
                );
            }
            let batch = apps.len() > 1;
            let mut failed = 0usize;
            let mut rows = Vec::new();
            for a in &apps {
                let r = match vet::vet(a) {
                    Ok(r) => r,
                    Err(e) => {
                        eprintln!("{}: {e}", a.display());
                        rows.push(format!("{}\t-\t-\t-\t-\terror: {e}", a.display()));
                        continue;
                    }
                };
                let pr = pol.as_ref().map(|p| vet::apply(p, &r));
                if pr.as_ref().is_some_and(|p| !p.passed) {
                    failed += 1;
                }
                if let Some(dir) = &out {
                    let sub = if batch {
                        dir.join(sanitize(&r.app.name))
                    } else {
                        dir.clone()
                    };
                    std::fs::create_dir_all(&sub)?;
                    std::fs::write(sub.join("report.json"), serde_json::to_vec_pretty(&r)?)?;
                    std::fs::write(sub.join("report.md"), vet::markdown(&r, pr.as_ref()))?;
                    std::fs::write(
                        sub.join("sbom.cdx.json"),
                        serde_json::to_vec_pretty(&vet::cyclonedx(&r))?,
                    )?;
                    if let Some(p) = &pr {
                        std::fs::write(sub.join("policy.json"), serde_json::to_vec_pretty(p)?)?;
                    }
                }
                if batch {
                    rows.push(format!(
                        "{}\t{}\t{} ({})\t{}/{}/{}\t{}\t{}",
                        r.app.name,
                        r.app.platform,
                        r.summary.score,
                        r.summary.grade,
                        r.summary.high,
                        r.summary.medium,
                        r.summary.low,
                        r.components.iter().filter(|c| c.tracking).count(),
                        pr.as_ref()
                            .map(|p| if p.passed {
                                "pass".to_string()
                            } else {
                                format!("FAIL ({})", p.reasons.len())
                            })
                            .unwrap_or_else(|| "-".into())
                    ));
                } else if json {
                    let mut v = serde_json::to_value(&r)?;
                    if let Some(p) = &pr {
                        v["policy"] = serde_json::to_value(p)?;
                    }
                    println!("{}", serde_json::to_string_pretty(&v)?);
                } else if md {
                    print!("{}", vet::markdown(&r, pr.as_ref()));
                } else {
                    print_vet(&r, pr.as_ref());
                }
            }
            if batch {
                println!("app\tplatform\tscore\thigh/med/low\ttrackers\tpolicy");
                for r in rows {
                    println!("{r}");
                }
            }
            if let Some(d) = &out {
                eprintln!("reports written to {}", d.display());
            }
            if failed > 0 {
                eprintln!("{failed} app(s) failed the policy");
                std::process::exit(2);
            }
        }
        Cmd::Sbom { path, output } => {
            let r = drishti_bundle::vet::vet(&path).map_err(|e| anyhow::anyhow!(e))?;
            let j = serde_json::to_string_pretty(&drishti_bundle::vet::cyclonedx(&r))?;
            match output {
                Some(o) => {
                    std::fs::write(&o, j)?;
                    eprintln!("{} components → {}", r.components.len(), o.display());
                }
                None => println!("{j}"),
            }
        }
        Cmd::Attention {
            path,
            only,
            limit,
            json,
        } => {
            let r = drishti_server::attention_cli(&drishti_server::default_data_dir(), &path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                print_attention(&r, only.as_deref(), limit);
            }
        }
        Cmd::Explain {
            path,
            addr,
            java,
            json,
        } => {
            let dd = drishti_server::default_data_dir();
            if let Some(j) = java {
                let (class, method) = j
                    .rsplit_once('.')
                    .ok_or_else(|| anyhow::anyhow!("--java wants CLASS.METHOD"))?;
                let (e, src) = drishti_server::explain_java_cli(&dd, &path, class, method)?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(
                            &serde_json::json!({"explanation": e, "source": src})
                        )?
                    );
                } else {
                    println!("{src}");
                    print_explanation(&e, false);
                }
            } else {
                let a = addr.ok_or_else(|| {
                    anyhow::anyhow!("give a function address (or --java CLASS.METHOD)")
                })?;
                let a = Addr::parse(&a).context("bad address")?.0;
                let e = drishti_server::explain_cli(&dd, &path, a)?;
                if json {
                    println!("{}", serde_json::to_string_pretty(&e)?);
                } else {
                    print_explanation(&e, true);
                }
            }
        }
        Cmd::Uses { path, name, json } => {
            let v = drishti_server::uses_cli(&drishti_server::default_data_dir(), &path, &name)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&v)?);
            } else {
                print_uses(&v);
            }
        }
        Cmd::Source { path, json } => {
            let s = drishti_server::source_cli(&drishti_server::default_data_dir(), &path)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&s)?);
            } else {
                println!(
                    "Recovered {} Java file{} ({} files total){} [{} ms]",
                    s.java_files,
                    if s.java_files == 1 { "" } else { "s" },
                    s.files,
                    s.package
                        .as_deref()
                        .map(|p| format!(", package {p}"))
                        .unwrap_or_default(),
                    s.duration_ms
                );
                if !s.permissions.is_empty() {
                    println!("Permissions ({}):", s.permissions.len());
                    for p in &s.permissions {
                        println!("  • {p}");
                    }
                }
                println!("Source tree: {}", s.out_dir);
            }
        }
        Cmd::Patch {
            path,
            at,
            bytes,
            arch,
            out,
            sign,
            identity,
            i_own_this,
        } => {
            if !i_own_this {
                bail!(
                    "refusing to patch: pass --i-own-this to confirm you own or are authorized \
                     to modify this app. Drishti patches only your own / authorized apps, not \
                     other people's shipped software."
                );
            }
            let addr = Addr::parse(&at).context("bad --at address")?.0;
            let patch_bytes = drishti_bundle::patch::parse_hex(&bytes)?;
            let out = out.unwrap_or_else(|| default_patched_path(&path));
            if path.is_dir() {
                drishti_bundle::patch::copy_tree(&path, &out)
                    .with_context(|| format!("copying {} to {}", path.display(), out.display()))?;
            } else {
                if let Some(parent) = out.parent() {
                    std::fs::create_dir_all(parent).ok();
                }
                std::fs::copy(&path, &out)
                    .with_context(|| format!("copying {} to {}", path.display(), out.display()))?;
            }
            let macho = drishti_bundle::main_executable(&out)
                .ok_or_else(|| anyhow::anyhow!("no Mach-O in copied app {}", out.display()))?;
            let res =
                drishti_bundle::patch::patch_at(&macho, parse_arch(&arch)?, addr, &patch_bytes)?;
            println!(
                "Patched {} byte(s) at {:#x} (file offset {:#x}) in {}",
                res.new.len(),
                addr,
                res.file_offset,
                macho.display()
            );
            println!("  old: {}", hex_bytes(&res.old));
            println!("  new: {}", hex_bytes(&res.new));
            println!("Copy: {}", out.display());
            if sign {
                let o = std::process::Command::new("codesign")
                    .args(["-f", "-s", &identity])
                    .arg(&out)
                    .output();
                match o {
                    Ok(o) if o.status.success() => {
                        println!("Re-signed with identity {identity:?}.")
                    }
                    Ok(o) => println!(
                        "⚠ codesign failed: {}",
                        String::from_utf8_lossy(&o.stderr).trim()
                    ),
                    Err(e) => println!("⚠ could not run codesign: {e}"),
                }
            } else {
                println!("Note: not re-signed; the OS may refuse to run it. Re-run with --sign.");
            }
        }
        Cmd::Schema => println!(
            "{}",
            serde_json::to_string_pretty(&drishti_model::json_schema())?
        ),
        Cmd::Engines => {
            for e in drishti_server::engines::detect() {
                println!(
                    "{:<10} {:<10} {}",
                    e.name,
                    if e.available { "available" } else { "missing" },
                    if e.available {
                        e.version.or(e.path).unwrap_or_default()
                    } else {
                        format!("install: {}", e.install)
                    }
                );
            }
        }
    }
    Ok(())
}

fn hex_bytes(b: &[u8]) -> String {
    b.iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `<name>-patched.<ext>` (or `<name>-patched.app`) beside the input.
fn default_patched_path(p: &Path) -> PathBuf {
    let parent = p.parent().unwrap_or(Path::new("."));
    let stem = p
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "app".into());
    let ext = p.extension().map(|e| e.to_string_lossy().into_owned());
    let name = match ext {
        Some(e) => format!("{stem}-patched.{e}"),
        None => format!("{stem}-patched"),
    };
    parent.join(name)
}

fn human_size(bytes: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

fn print_classes(
    dump: &drishti_server::tools::classes::ClassDump,
    filter: Option<&str>,
    methods: bool,
    limit: usize,
    json: bool,
) -> Result<()> {
    use drishti_server::tools::classes::Class;
    let selected: Vec<Class> = match filter {
        Some(f) => dump.matching(f),
        None => dump.classes.clone(),
    };
    if json {
        let v = serde_json::json!({
            "class_count": dump.class_count,
            "method_count": dump.method_count,
            "engine": dump.engine,
            "duration_ms": dump.duration_ms,
            "matched": selected.len(),
            "classes": selected,
        });
        println!("{}", serde_json::to_string_pretty(&v)?);
        return Ok(());
    }

    println!(
        "{} classes, {} methods  [{}, {} ms]",
        dump.class_count, dump.method_count, dump.engine, dump.duration_ms
    );
    if let Some(f) = filter {
        let nmeth: usize = selected.iter().map(|c| c.methods.len()).sum();
        println!(
            "{} classes / {} methods match \"{f}\":\n",
            selected.len(),
            nmeth
        );
    }
    // With a filter, always show the matching methods (that's the point).
    let show_methods = methods || filter.is_some();
    for c in selected.iter().take(limit) {
        let sup = c
            .super_name
            .as_deref()
            .map(|s| format!(" : {s}"))
            .unwrap_or_default();
        println!(
            "{} [{}]{sup}  ({} methods)",
            c.name,
            c.lang,
            c.methods.len()
        );
        if show_methods {
            for m in &c.methods {
                println!("    {:#011x}  {}", m.addr, m.name);
            }
        }
    }
    if selected.len() > limit {
        println!("\n… {} more (raise --limit)", selected.len() - limit);
    }
    if filter.is_some() {
        println!("\nTip: drishti decompile {{file}} <address> — read one method's code.");
    }
    Ok(())
}

fn print_bundle(r: &drishti_bundle::BundleReport) {
    println!(
        "{}  [{:?} · {:?}]",
        r.name.as_deref().unwrap_or("(unnamed)"),
        r.kind,
        r.platform
    );
    if let Some(id) = &r.bundle_id {
        println!("  id        {id}");
    }
    match (&r.version, &r.build) {
        (Some(v), Some(b)) => println!("  version   {v} ({b})"),
        (Some(v), None) => println!("  version   {v}"),
        _ => {}
    }
    if let Some(m) = &r.min_os {
        println!("  min OS    {m}");
    }
    println!(
        "  size      {} across {} files",
        human_size(r.total_size),
        r.resource_count
    );

    if let Some(e) = &r.executable {
        let archs: Vec<String> = e
            .archs
            .iter()
            .map(|a| format!("{a:?}").to_lowercase())
            .collect();
        print!(
            "\nExecutable: {} ({}, {}",
            e.name,
            format!("{:?}", e.format).to_lowercase(),
            human_size(e.size)
        );
        if !archs.is_empty() {
            print!(", {}", archs.join("+"));
        }
        match e.is_stripped {
            Some(true) => print!(", stripped"),
            Some(false) => print!(", has symbols"),
            None => {}
        }
        if let Some(n) = e.linked_libraries {
            print!(", {n} linked libs");
        }
        println!(")");
    }

    if !r.sdks.is_empty() {
        println!("\nThird-party SDKs ({}):", r.sdks.len());
        for s in &r.sdks {
            println!("  • {:<24} {:<18} ({})", s.name, s.category, s.evidence);
        }
    }

    if !r.capabilities.is_empty() {
        println!("\nCapabilities ({}):", r.capabilities.len());
        for c in &r.capabilities {
            println!("  • {:<22} [{}] {}", c.name, c.source, c.detail);
        }
    }

    if !r.frameworks.is_empty() {
        println!("\nEmbedded frameworks ({}):", r.frameworks.len());
        for f in &r.frameworks {
            println!("  • {:<40} {}", f.name, human_size(f.size));
        }
    }

    if !r.extensions.is_empty() {
        println!("\nApp extensions ({}):", r.extensions.len());
        for e in &r.extensions {
            println!("  • {e}");
        }
    }

    if !r.permissions.is_empty() {
        println!("\nPermissions ({}):", r.permissions.len());
        for p in &r.permissions {
            println!("  • {p}");
        }
    }

    if !r.url_schemes.is_empty() {
        println!("\nURL schemes: {}", r.url_schemes.join(", "));
    }

    for w in &r.warnings {
        println!("\n⚠ {w}");
    }
}

fn print_taint(r: &drishti_disasm::taint::TaintReport) {
    println!(
        "Value-flow taint — {} proven flow(s) in {} function(s) of {} read{}",
        r.flows.len(),
        r.functions_with_flow,
        r.functions_scanned,
        if r.truncated { " (partial)" } else { "" }
    );
    let mut last = "";
    for f in &r.flows {
        if f.func.as_str() != last {
            println!("\n{}  ({:#x})", f.func, f.entry);
            last = f.func.as_str();
        }
        let src = if f.source_func == f.func {
            f.source_api.clone()
        } else {
            format!("{} in {}", f.source_api, f.source_func)
        };
        println!("  • {} (arg {}) ← {}", f.sink_api, f.arg + 1, src);
        println!(
            "      source {:#x} → sink {:#x}",
            f.source_addr, f.sink_addr
        );
    }
    println!("\n{}", r.note);
}

fn print_rules(r: &drishti_disasm::rules::RulesReport) {
    println!(
        "Rules & thresholds — {} rule(s) in {} function(s){}",
        r.rules.len(),
        r.functions_scanned,
        if r.truncated { " (partial)" } else { "" }
    );
    if r.functions_skipped > 0 {
        println!("  ({} very large function(s) skipped)", r.functions_skipped);
    }
    if !r.counts.is_empty() {
        let s: Vec<String> = r.counts.iter().map(|(k, n)| format!("{n} {k}")).collect();
        println!("  {}", s.join(" · "));
    }
    let mut last = "";
    for x in &r.rules {
        if x.func.as_str() != last {
            println!("\n{}  ({:#x})", x.func, x.entry);
            last = x.func.as_str();
        }
        let lim = x
            .limit
            .as_deref()
            .map(|l| format!(" [{l}]"))
            .unwrap_or_default();
        match &x.when {
            Some(w) => println!("  • {}{}\n      when {w}", x.what, lim),
            None => println!("  • {}{}", x.what, lim),
        }
        println!("      {}", x.code);
    }
    println!("\n{}", r.note);
}

/// Plain-language rendering of a Hermes bytecode report.
fn print_hermes(f: &drishti_loader::hermes::HermesFile, strings: bool, limit: usize) {
    println!("React Native · Hermes bytecode v{}", f.version);
    println!(
        "  source hash {}  ·  {} functions  ·  {} strings ({} identifiers)  ·  {} bytes of string data",
        f.source_hash, f.function_count, f.string_count, f.identifier_count, f.string_storage_size
    );
    if f.functions_named {
        println!("\nFunctions ({}):", f.functions.len());
        for (i, fun) in f.functions.iter().take(limit).enumerate() {
            let name = fun.name.as_deref().unwrap_or("?");
            println!(
                "  #{i:<4} {name} ({} params, {} bytes of bytecode at +{:#x})",
                fun.params, fun.bytecode_size, fun.offset
            );
        }
        if f.functions.len() > limit {
            println!("  … {} more", f.functions.len() - limit);
        }
    } else {
        println!(
            "\nFunctions: {} (this Hermes version's function headers are not decoded; the \
             names are in the string list below)",
            f.function_count
        );
    }
    if !f.modules.is_empty() {
        println!("\nMetro modules ({}):", f.modules.len());
        for m in f.modules.iter().take(limit) {
            println!("  {} → function #{}", m.name, m.function);
        }
    }
    if strings {
        println!(
            "\nStrings ({} shown of {}):",
            f.strings.len().min(limit),
            f.string_count
        );
        for s in f.strings.iter().take(limit) {
            println!("  {}{}", if s.identifier { "# " } else { "  " }, s.value);
        }
        if f.strings.len() > limit {
            println!("  … {} more", f.strings.len() - limit);
        }
    } else {
        println!(
            "\nStrings: {} stored; run with --strings to list them",
            f.string_count
        );
    }
    for n in &f.notes {
        println!("\nNote: {n}");
    }
}

fn print_data(r: &drishti_bundle::sources::Report, only: Option<&str>, limit: usize) {
    use drishti_bundle::sources::GROUPS;
    println!("{}  [{}]", r.app, r.platform);
    println!("  {}", r.source);
    let reachable = r.sources.iter().filter(|s| s.reachable).count();
    let declared = r.sources.iter().filter(|s| s.declared).count();
    println!(
        "  {reachable} source{} reachable in code · {declared} declared",
        if reachable == 1 { "" } else { "s" }
    );
    if !r.undeclared.is_empty() {
        println!(
            "\n  ⚠ reachable in code but not declared (where a declaration is expected): {}",
            r.undeclared.join(", ")
        );
    }
    if !r.declared_unused.is_empty() {
        println!(
            "  · declared but no matching code (dead capability): {}",
            r.declared_unused.join(", ")
        );
    }
    let want = only.map(|s| s.to_ascii_lowercase());
    let keeps = |id: &str, title: &str, group: &str, group_title: &str| -> bool {
        let Some(w) = &want else { return true };
        id.to_ascii_lowercase().contains(w)
            || title.to_ascii_lowercase().contains(w)
            || group.to_ascii_lowercase().contains(w)
            || group_title.to_ascii_lowercase().contains(w)
    };
    let mut shown = 0usize;
    for g in GROUPS {
        let items: Vec<_> = r
            .sources
            .iter()
            .filter(|s| s.group == g.id && keeps(&s.id, &s.title, &s.group, g.title))
            .collect();
        if items.is_empty() {
            continue;
        }
        shown += items.len();
        println!("\n{}:", g.title);
        for s in items {
            let mut tags = Vec::new();
            if s.requires_declaration {
                tags.push(if s.declared {
                    "declared"
                } else {
                    "not declared"
                });
            }
            if s.reachable {
                tags.push("in code");
            }
            if s.can_leave_device {
                tags.push("can leave the device");
            }
            let mark = if s.undeclared() { "⚠" } else { "•" };
            println!(
                "  {mark} {:<28} [{}]  {}",
                s.title,
                tags.join(", "),
                if s.reachable {
                    format!("{} hit(s)", s.hits)
                } else {
                    String::new()
                }
            );
            println!("      {}", s.what);
            if s.undeclared() {
                println!("      why it matters: {}", s.risk);
            }
            for e in s.evidence.iter().take(limit) {
                println!("      · {:<10} {}", e.kind, e.text);
            }
        }
    }
    if want.is_some() && shown == 0 {
        println!("\n(no source matched --only {})", only.unwrap_or(""));
    }
    println!("\n{}", r.note);
    for n in &r.notes {
        println!("note: {n}");
    }
}

fn print_understand(v: &serde_json::Value, only: Option<&str>, limit: usize) {
    use serde_json::Value;
    let s = |x: &Value| x.as_str().unwrap_or("").to_string();
    let m = &v["map"];
    for line in m["story"].as_array().into_iter().flatten() {
        println!("{}", s(line));
    }
    let entries = m["entries"].as_array().cloned().unwrap_or_default();
    if !entries.is_empty() && only.is_none() {
        println!("\n== How the system calls into it");
        for e in entries.iter().take(12) {
            let at = e["addr"]
                .as_u64()
                .map(|a| format!("  @ {a:#x}"))
                .unwrap_or_default();
            let meth = s(&e["method"]);
            println!(
                "  [{}] {}{}{at}\n      {}",
                s(&e["kind"]),
                s(&e["class"]),
                if meth.is_empty() {
                    String::new()
                } else {
                    format!(" {meth}")
                },
                s(&e["plain"])
            );
        }
    }
    for a in m["areas"].as_array().into_iter().flatten() {
        if let Some(o) = only {
            let o = o.to_lowercase();
            if !s(&a["id"]).contains(&o) && !s(&a["title"]).to_lowercase().contains(&o) {
                continue;
            }
        }
        println!(
            "\n== {} — {} classes, {} functions\n   {}",
            s(&a["title"]),
            a["classes"],
            a["functions"],
            s(&a["blurb"])
        );
        for c in a["top"].as_array().into_iter().flatten().take(limit) {
            println!(
                "   ▸ {} [{}]  {}",
                s(&c["name"]),
                s(&c["role"]),
                s(&c["summary"])
            );
            let holds: Vec<String> = c["holds"].as_array().into_iter().flatten().map(s).collect();
            if !holds.is_empty() {
                println!("       keeps: {}", holds.join(", "));
            }
            for f in c["key"].as_array().into_iter().flatten().take(4) {
                let at = f["addr"]
                    .as_u64()
                    .map(|a| format!("  @ {a:#x}"))
                    .unwrap_or_default();
                println!("       · {} — {}{at}", s(&f["name"]), s(&f["plain"]));
            }
        }
    }
    let libs = m["libraries"].as_array().cloned().unwrap_or_default();
    if !libs.is_empty() && only.is_none() {
        println!("\n== Libraries");
        for l in libs.iter().take(15) {
            println!("   {} — {} ({} classes)", s(&l[0]), s(&l[1]), l[2]);
        }
    }
    for n in m["notes"].as_array().into_iter().flatten() {
        println!("note: {}", s(n));
    }
    println!(
        "\nExplain a function: drishti explain <path> <address>   ·   who calls it: drishti uses <path> \"Class method\""
    );
}

fn sanitize(s: &str) -> String {
    let t: String = s
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if t.is_empty() { "app".into() } else { t }
}

fn print_vet(r: &drishti_bundle::vet::VetReport, p: Option<&drishti_bundle::vet::PolicyResult>) {
    let a = &r.app;
    println!(
        "{} ({}{}{})",
        a.name,
        a.platform,
        a.version
            .as_deref()
            .map(|v| format!(" {v}"))
            .unwrap_or_default(),
        a.bundle_id
            .as_deref()
            .map(|b| format!(", {b}"))
            .unwrap_or_default()
    );
    println!(
        "Score {}/100 (grade {}): {} high, {} medium, {} low, {} info, {} passed\n",
        r.summary.score,
        r.summary.grade,
        r.summary.high,
        r.summary.medium,
        r.summary.low,
        r.summary.info,
        r.summary.passed
    );
    if let Some(p) = p {
        println!(
            "Policy \"{}\": {}",
            p.policy,
            if p.passed { "PASSED" } else { "FAILED" }
        );
        for x in &p.reasons {
            println!("  ✗ {x}");
        }
        println!();
    }
    for x in r.findings.iter().filter(|x| x.severity != "pass") {
        let mark = match x.severity.as_str() {
            "high" => "■ HIGH  ",
            "medium" => "■ MEDIUM",
            "low" => "■ LOW   ",
            _ => "· info  ",
        };
        println!("{mark} {} [{}] {}", x.title, x.masvs, x.id);
        println!("           {}", x.detail);
        for e in x.evidence.iter().take(6) {
            println!("           - {e}");
        }
        if x.evidence.len() > 6 {
            println!("           … {} more", x.evidence.len() - 6);
        }
        if !x.fix.is_empty() {
            println!("           Fix: {}", x.fix);
        }
    }
    let passed: Vec<&str> = r
        .findings
        .iter()
        .filter(|x| x.severity == "pass")
        .map(|x| x.title.as_str())
        .collect();
    if !passed.is_empty() {
        println!("\n✓ Passed: {}", passed.join("; "));
    }
    if let Some(pm) = &r.privacy_manifest {
        println!(
            "\nPrivacy manifest: {} file(s); code uses {} required-reason categor{}, {} undeclared{}",
            pm.files.len(),
            pm.used.len(),
            if pm.used.len() == 1 { "y" } else { "ies" },
            pm.missing.len(),
            if pm.missing.is_empty() {
                String::new()
            } else {
                format!(
                    " ({})",
                    pm.missing
                        .iter()
                        .map(|m| m.trim_start_matches("NSPrivacyAccessedAPICategory"))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            }
        );
    }
    println!("\nComponents ({}):", r.components.len());
    for c in r.components.iter().take(40) {
        println!(
            "  {}{} {} [{}]{}",
            if c.tracking { "⚑ " } else { "  " },
            c.name,
            c.version.as_deref().unwrap_or(""),
            c.kind,
            c.purpose
                .as_deref()
                .map(|p| format!(" — {p}"))
                .unwrap_or_default()
        );
    }
    if !r.endpoints.is_empty() {
        println!(
            "\nEndpoints ({}): {}{}",
            r.endpoints.len(),
            r.endpoints
                .iter()
                .take(25)
                .cloned()
                .collect::<Vec<_>>()
                .join(", "),
            if r.endpoints.len() > 25 { ", …" } else { "" }
        );
    }
    println!(
        "\nInput SHA-256 {}  ·  report SHA-256 {}  ·  {} {} rules {}  ·  {}",
        r.meta.input_sha256,
        r.meta.report_sha256,
        r.meta.tool,
        r.meta.tool_version,
        r.meta.rules,
        r.meta.generated
    );
    for n in &r.notes {
        println!("note: {n}");
    }
    println!(
        "\nExport: drishti vet <app> --out DIR  (report.json, report.md, sbom.cdx.json)  ·  drishti sbom <app>"
    );
}

fn print_attention(r: &serde_json::Value, only: Option<&str>, limit: usize) {
    use serde_json::Value;
    let s = |v: &Value| v.as_str().unwrap_or("").to_string();
    let v = &r["verdict"];
    let badge = match v["level"].as_str() {
        Some("high") => "■■■",
        Some("some") => "■■□",
        Some("low") => "■□□",
        _ => "□□□",
    };
    println!("{badge} {}\n    {}", s(&v["title"]), s(&v["summary"]));
    for p in v["points"].as_array().into_iter().flatten() {
        println!("    · {}", s(p));
    }
    println!();
    let files = r["files"].as_array().cloned().unwrap_or_default();
    for g in r["groups"].as_array().into_iter().flatten() {
        let mechs: Vec<&Value> = g["mechanics"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|m| {
                only.is_none_or(|o| {
                    let o = o.to_lowercase();
                    s(&m["id"]).contains(&o) || s(&m["title"]).to_lowercase().contains(&o)
                })
            })
            .collect();
        if mechs.is_empty() {
            continue;
        }
        println!("== {} — {}", s(&g["title"]), s(&g["blurb"]));
        for m in mechs {
            let n = m["count"].as_u64().unwrap_or(0);
            println!(
                "\n  {} — {} ({n} place{}{})",
                s(&m["title"]),
                s(&m["confidence"]),
                if n == 1 { "" } else { "s" },
                if m["common"] == true {
                    ", common in most apps"
                } else {
                    ""
                }
            );
            println!("    What: {}", s(&m["what"]));
            println!("    Why:  {}", s(&m["why"]));
            for e in m["evidence"].as_array().into_iter().flatten().take(limit) {
                let kind = s(&e["kind"]).replace('_', " ");
                let mut line = format!("      - [{kind}] ");
                if let Some(o) = e["owner"].as_str() {
                    line.push_str(o);
                    line.push(if e["kind"] == "java_string" { ' ' } else { '.' });
                }
                if e["kind"] == "java_string" {
                    line = format!(
                        "      - [string] \"{}\" used in {}.{}",
                        s(&e["name"]),
                        s(&e["owner"]),
                        s(&e["method"])
                    );
                } else {
                    line.push_str(&s(&e["name"]));
                }
                if let Some(a) = e["addr"].as_u64() {
                    line.push_str(&format!("  @ {a:#x}"));
                }
                if let Some(t) = e["ty"].as_str() {
                    line.push_str(&format!("  : {t}"));
                }
                if let Some(ms) = e["measures"].as_str() {
                    line.push_str(&format!("  ({ms})"));
                }
                match e["uses"].as_u64() {
                    Some(0) => line.push_str("  [no direct use in code]"),
                    Some(1) => line.push_str("  [used in 1 place]"),
                    Some(n) => line.push_str(&format!("  [used in {n} places]")),
                    None => {}
                }
                if let Some(l) = e["lib"].as_str() {
                    line.push_str(&format!("  via {l}"));
                } else if let Some(f) = e["file"].as_u64().and_then(|i| files.get(i as usize))
                    && e["file"].as_u64() != Some(0)
                {
                    line.push_str(&format!("  in {}", s(&f["path"])));
                }
                if e["weak"] == true {
                    line.push_str("  (ambiguous word, counted for its context)");
                }
                println!("{line}");
            }
            if let Some(f) = m["filtered"].as_u64().filter(|&f| f > 0) {
                let ex: Vec<String> = m["filtered_examples"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(s)
                    .collect();
                println!(
                    "      ({f} look-alike name{} in the app's own code not counted, e.g. {})",
                    if f == 1 { "" } else { "s" },
                    ex.join(", ")
                );
            }
        }
        println!();
    }
    let weak: Vec<&Value> = r["weak"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|m| {
            only.is_none_or(|o| {
                let o = o.to_lowercase();
                s(&m["id"]).contains(&o) || s(&m["title"]).to_lowercase().contains(&o)
            })
        })
        .collect();
    if !weak.is_empty() {
        println!("== Weak hints — too little evidence to count");
        for m in weak {
            let names: Vec<String> = m["evidence"]
                .as_array()
                .into_iter()
                .flatten()
                .take(4)
                .map(|e| s(&e["name"]))
                .collect();
            println!("  {}: {}", s(&m["title"]), names.join(", "));
        }
        println!();
    }
    let libs = r["libraries"].as_array().cloned().unwrap_or_default();
    if !libs.is_empty() {
        println!("== Libraries inside the app");
        for l in &libs {
            let role = if l["engagement"] == true {
                "built for engagement — counted"
            } else {
                "not about engagement"
            };
            let mut line = format!("  {} — {} [{role}]", s(&l["name"]), s(&l["purpose"]));
            if let Some(n) = l["ignored"].as_u64().filter(|&n| n > 0) {
                let ex: Vec<String> = l["examples"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .take(3)
                    .map(|e| format!("{} (looked like {})", s(&e[0]), s(&e[1]).to_lowercase()))
                    .collect();
                line.push_str(&format!(
                    "\n      {n} look-alike name{} set aside, e.g. {}",
                    if n == 1 { "" } else { "s" },
                    ex.join("; ")
                ));
            }
            println!("{line}");
        }
        println!();
    }
    for f in &files {
        if let Some(n) = f["note"].as_str() {
            println!("note: {}: {n}", s(&f["path"]));
        }
    }
    for n in r["notes"].as_array().into_iter().flatten() {
        println!("note: {}", s(n));
    }
    println!(
        "\nExplain a method: drishti explain <path> <address>   (Android: --java CLASS.METHOD)\nWho uses it:      drishti uses <path> Class.member   (e.g. Class._ivar, -[Class sel], com.x.Class.field)"
    );
}

fn print_uses(v: &serde_json::Value) {
    let s = |x: &serde_json::Value| x.as_str().unwrap_or("").to_string();
    if let Some(e) = v.get("error") {
        println!("{}", s(e));
        return;
    }
    println!("{}", s(&v["target"]["label"]));
    if let Some(t) = v["target"]["type"].as_str() {
        println!("type {t}");
    }
    println!("{}\n", s(&v["summary"]));
    for u in v["users"].as_array().into_iter().flatten() {
        let access: Vec<String> = u["access"]
            .as_array()
            .into_iter()
            .flatten()
            .map(s)
            .collect();
        let name = u["name"]
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| format!("sub_{}", s(&u["addr"]).trim_start_matches("0x")));
        let addr = u["addr"]
            .as_str()
            .map(|a| format!("  @ {a}"))
            .unwrap_or_default();
        println!(
            "■ {name}{addr}  [{}]",
            if access.is_empty() {
                "uses".to_string()
            } else {
                access.join(", ")
            }
        );
        if let Some(p) = u["parent"].as_str() {
            println!("    ({p})");
        }
        for l in u["lines"].as_array().into_iter().flatten() {
            let when = l["when"]
                .as_str()
                .map(|w| format!("{w}: "))
                .unwrap_or_default();
            println!("    {:<6} {when}{}", s(&l["access"]), s(&l["code"]));
        }
    }
    for n in v["notes"].as_array().into_iter().flatten() {
        println!("\nnote: {}", s(n));
    }
}

fn print_explanation(e: &drishti_disasm::explain::Explanation, native: bool) {
    if let Some(n) = &e.name {
        println!("{n}");
    }
    if native {
        println!("{:#x} · {} instructions\n", e.entry, e.instructions);
    }
    println!("{}\n", e.one_line);
    println!("Step by step:");
    for s in &e.summary {
        println!("  • {s}");
    }
    let list = |t: &str, v: &[String]| {
        if !v.is_empty() {
            println!("\n{t}: {}", v.join(", "));
        }
    };
    list("Reads", &e.reads);
    list("Changes", &e.writes);
    list("Numbers used", &e.numbers);
    list("Text used", &e.strings);
    if !e.steps.is_empty() {
        println!("\nWalk-through:");
        let mut cur: Option<&str> = None;
        for s in &e.steps {
            let w = s.when.as_deref();
            if w != cur {
                if let Some(w) = w {
                    println!("  ── {w}:");
                }
                cur = w;
            }
            let ind = if w.is_some() { "   " } else { "" };
            if native {
                println!(
                    "  {ind}{:#x}  {:8} {}",
                    s.addr,
                    s.kind,
                    s.code
                        .replace("&OBJC_CLASS_$_", "")
                        .replace("OBJC_CLASS_$_", "")
                );
            } else {
                println!("  {ind}line {:<5} {:8} {}", s.addr, s.kind, s.code);
            }
        }
    }
    for n in &e.notes {
        println!("\nnote: {n}");
    }
}
