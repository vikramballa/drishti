//! Readable C-like code for one function, from Drishti's own decompiler
//! (`engine=core`, in-process), Ghidra (headless), angr or radare2, on demand. Results are cached per (file, engine, version,
//! address). Ghidra keeps one project per file, so only the first request
//! pays for the import (a few seconds for small programs, a few minutes
//! for very large apps); later functions take a few seconds each.

use super::{
    RunSpec, def, input_link, locate, result_path, run, spawn_task, task, tools_dir, version,
};
use crate::api::{R, bad, not_found, valid_sha};
use crate::state::{Session, Shared};
use axum::Json;
use axum::extract::{Query, State};
use drishti_model::{Addr, Arch, Format};
use serde::Deserialize;
use serde_json::{Value, json};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

const SCRIPTS: [(&str, &str); 2] = [
    (
        "DrishtiDecompile.java",
        include_str!("../../scripts/DrishtiDecompile.java"),
    ),
    (
        "DrishtiFunctions.java",
        include_str!("../../scripts/DrishtiFunctions.java"),
    ),
];
/// Above this size Ghidra imports without auto-analysis (which would take
/// a very long time and several GB on large apps) and builds only the
/// requested functions.
pub(super) const FULL_ANALYSIS_MAX: u64 = 12 << 20;

#[derive(Deserialize)]
pub struct DecompQ {
    pub addr: String,
    #[serde(default)]
    pub engine: Option<String>,
}

fn script_dir(st: &Shared) -> Result<PathBuf, String> {
    let d = tools_dir(st).join("scripts");
    std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
    let mut changed = false;
    for (name, src) in SCRIPTS {
        let p = d.join(name);
        if std::fs::read_to_string(&p).ok().as_deref() != Some(src) {
            std::fs::write(&p, src).map_err(|e| e.to_string())?;
            changed = true;
        }
    }
    // Ghidra compiles scripts into a per-bundle cache keyed by nothing but the
    // script directory, and keeps serving the old compiled class after the
    // source changes — the run then dies with `ClassNotFoundException: <name>
    // not found by <bundle>`. When a script is rewritten, drop the compiled
    // bundles so the next run compiles the new source.
    if changed {
        let home = st.data_dir.join("tools").join("home");
        if let Ok(gh) = std::fs::read_dir(home.join("Library/ghidra")) {
            for e in gh.flatten() {
                let _ = std::fs::remove_dir_all(e.path().join("osgi/compiled-bundles"));
            }
        }
    }
    Ok(d)
}

fn result_file(st: &Shared, engine: &str, sha: &str, ver: &str, addr: u64) -> PathBuf {
    let base = result_path(st, &format!("decomp-{engine}"), sha, ver);
    base.with_file_name(format!(
        "{}-{addr:x}.json",
        base.file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default()
    ))
}

/// `GET /binaries/{sha}/decompile?addr=&engine=ghidra|radare2`
/// Returns the cached result, or starts the work and reports progress.
pub async fn decompile(
    State(st): State<Shared>,
    axum::extract::Path(sha): axum::extract::Path<String>,
    Query(q): Query<DecompQ>,
) -> R<Json<Value>> {
    valid_sha(&sha)?;
    let addr = Addr::parse(&q.addr)
        .map(|a| a.0)
        .ok_or_else(|| bad("invalid address"))?;
    let s = crate::api::session(&st, &sha).await?;
    if !s.info.format.is_native() || s.image.is_none() {
        return Err(bad("decompiling works on programs (machine code) only"));
    }
    // App Store (FairPlay) encrypted code is ciphertext on disk: any
    // disassembly or decompilation of it is noise. Refuse with a clear
    // explanation instead of handing the engine scrambled bytes and showing
    // the garbage as if it were real code. The small loader stub outside the
    // encrypted range (page 0) is still readable, so only block addresses we
    // know fall inside it (or, if the range is unknown, all of them).
    if s.info.encrypted {
        let in_encrypted = s
            .image
            .as_deref()
            .and_then(|i| i.encrypted_range)
            .map(|(a, b)| addr >= a && addr < b)
            .unwrap_or(true);
        if in_encrypted {
            return Ok(Json(json!({
                "status": "encrypted",
                "addr": Addr(addr),
                "message": "This app is App Store (FairPlay) encrypted: its code is \
                    ciphertext on disk and only decrypts on-device, so there is no real \
                    machine code to decompile here — any output would be noise. What you \
                    can still read without decrypting: the class and method names, strings, \
                    and the list of frameworks/SDKs it links. To get decompilable code you \
                    need a decrypted dump of the binary, made on a device you own (e.g. with \
                    a tool like frida-ios-dump), then analyse that dump instead."
            })));
        }
    }
    // Drishti's own decompiler runs in-process: nothing to install, no
    // sandboxed tool, a few milliseconds per function, so no task or cache.
    if q.engine.as_deref() == Some("core") {
        return Ok(Json(core(s, addr).await));
    }
    // Default: Ghidra when installed, else radare2. angr is opt-in: it is a
    // Python engine, so it starts slower and is used when asked for.
    let engine: &'static str = match q.engine.as_deref() {
        Some("ghidra") => "ghidra",
        Some("radare2") => "radare2",
        Some("angr") => "angr",
        Some(_) => return Err(bad("engine must be core, ghidra, radare2 or angr")),
        None if def("ghidra").and_then(locate).is_some() => "ghidra",
        None => "radare2",
    };
    let t = def(engine).ok_or_else(|| not_found("unknown engine"))?;
    let Some(bin) = locate(t) else {
        return Ok(Json(
            json!({"status": "missing", "engine": engine, "install": t.install,
                               "message": format!("{} is not installed. Install it with: {}", t.name, t.install)}),
        ));
    };
    if engine == "ghidra" && super::java_home().is_none() {
        return Ok(Json(
            json!({"status": "missing", "engine": engine, "install": "brew install openjdk@25",
                               "message": "Ghidra needs Java 25. Install it with: brew install openjdk@25"}),
        ));
    }
    let ver = version(t, &bin).await.unwrap_or_default();
    let rf = result_file(&st, engine, &sha, &ver, addr);
    if let Some(v) = super::load_result(&rf) {
        return Ok(Json(v));
    }
    let key = format!("decomp-{engine}:{sha}:{addr:x}");
    if let Some(tk) = task(&key) {
        match tk.status {
            "queued" | "running" => {
                return Ok(Json(
                    json!({"status": tk.status, "engine": engine, "elapsed_s": tk.started.elapsed().as_secs(),
                                       "first_time": engine == "ghidra" && !ghidra_imported(&st, &sha)}),
                ));
            }
            "failed" => {
                // Report once, then allow a retry.
                if let Ok(mut m) = super::tasks().lock() {
                    m.remove(&key);
                }
                return Ok(Json(
                    json!({"status": "failed", "engine": engine, "message": tk.error}),
                ));
            }
            _ => {}
        }
    }
    let (st2, sha2) = (st.clone(), sha.clone());
    let first = engine == "ghidra" && !ghidra_imported(&st, &sha);
    spawn_task(&st, key, t.heavy, async move {
        let input = st2.binary_location(&sha2).ok_or("file not found")?;
        let v = match engine {
            "ghidra" => ghidra(&st2, &bin, &input, &s, addr).await?,
            "angr" => {
                // angr gets the same fat-slice treatment as the other engines.
                let work = super::tools_dir(&st2)
                    .join("tmp")
                    .join(format!("angr-{}", crate::util::new_id()));
                std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
                let slice = fat_slice(&work, &s)?;
                let base = s.image.as_deref().map(|i| i.image_base).unwrap_or(0);
                let r = super::angr::decompile(
                    &st2,
                    slice.as_deref().unwrap_or(&input),
                    base,
                    addr,
                    Duration::from_secs(t.timeout_s),
                )
                .await;
                let _ = std::fs::remove_dir_all(&work);
                r?
            }
            _ => radare2(&st2, &bin, &input, &s, addr).await?,
        };
        let mut v = v;
        v["status"] = json!("done");
        v["engine"] = json!(engine);
        v["version"] = json!(ver);
        v["addr"] = json!(Addr(addr));
        super::store_result(&rf, &v);
        Ok(())
    });
    Ok(Json(
        json!({"status": "queued", "engine": engine, "first_time": first}),
    ))
}

/// `engine=core`: Drishti's decompiler (`drishti-decompile`) on the session's
/// own image and analysis, on a blocking thread.
async fn core(s: Arc<Session>, addr: u64) -> Value {
    let r = tokio::task::spawn_blocking(move || -> Result<Value, String> {
        let img = s.image.as_deref().ok_or("no image")?;
        let a = s
            .analysis
            .as_ref()
            .ok_or("the file has not been analysed")?;
        let entry = a
            .function_at(addr)
            .or_else(|| a.function_containing(addr))
            .map(|f| f.entry)
            .ok_or_else(|| format!("no function at {addr:#x}"))?;
        let t0 = std::time::Instant::now();
        let o = drishti_decompile::decompile(img, a, entry)?;
        let m = drishti_decompile::to_model(&o);
        Ok(json!({
            "status": "done", "engine": "core", "version": env!("CARGO_PKG_VERSION"),
            "addr": Addr(entry), "name": o.name, "signature": o.signature,
            "code": m.code, "line_map": m.line_map, "variables": m.variables,
            "warnings": m.warnings, "metrics": o.metrics,
            "duration_ms": t0.elapsed().as_millis() as u64, "quality": "drishti",
        }))
    })
    .await;
    match r {
        Ok(Ok(v)) => v,
        Ok(Err(e)) => json!({"status": "failed", "engine": "core", "message": e}),
        Err(e) => json!({"status": "failed", "engine": "core", "message": e.to_string()}),
    }
}

fn ghidra_imported(_st: &Shared, sha: &str) -> bool {
    ghidra_project_dir(sha).join("imported").is_file()
}

/// The analysed slice of a universal binary, written once to
/// `work/slice.bin`; `None` for other files. External tools get this file
/// instead of the universal one: Ghidra would import the first slice, and
/// radare2's `-a/-b` can't tell two slices of the same architecture apart
/// (`/bin/ls` has both `arm64e` and `arm64e.x1`).
pub(super) fn fat_slice(work: &Path, s: &Session) -> Result<Option<PathBuf>, String> {
    if s.info.format != Format::MachoFat {
        return Ok(None);
    }
    let img = s.image.as_deref().ok_or("no image")?;
    let out = work.join("slice.bin");
    if !out.is_file() {
        let bytes = img.blob.as_ref().as_ref();
        let end = img
            .slice_offset
            .checked_add(img.slice_len)
            .ok_or("bad slice")?;
        let slice = bytes.get(img.slice_offset..end).ok_or("bad slice")?;
        std::fs::create_dir_all(work).map_err(|e| e.to_string())?;
        std::fs::write(&out, slice).map_err(|e| e.to_string())?;
    }
    Ok(Some(out))
}

/// A dot-free base directory for a whole Ghidra job (project under `proj/`,
/// imported slice, output, marker). Ghidra's headless analyzer rejects any
/// project or import path with a component starting with '.', which rules out
/// the data dir `~/.drishti`; the system temp dir has no such component and the
/// sandbox already permits writing there.
fn ghidra_project_dir(sha: &str) -> PathBuf {
    std::env::temp_dir().join("drishti-ghidra").join(sha)
}

/// Ghidra input: the analysed slice of a universal binary, else the file.
fn ghidra_input(work: &Path, input: &Path, s: &Session) -> Result<PathBuf, String> {
    Ok(match fat_slice(work, s)? {
        Some(p) => p,
        None => input_link(work, input, s.info.format),
    })
}

/// A Drishti Ghidra script run: script file, its output file name (in the
/// work folder), arguments after `<out.json> <image-base>`, and the time
/// limit once the file is imported.
pub(super) struct GhidraJob {
    pub script: &'static str,
    pub out_name: String,
    pub args: Vec<OsString>,
    pub timeout: Duration,
}

/// Run one of the Drishti Ghidra scripts against the file's Ghidra project,
/// importing it first if needed (full auto-analysis for files up to
/// [`FULL_ANALYSIS_MAX`]). The script writes JSON to `out`, which is
/// returned parsed. `timeout` applies once the file is imported.
pub(super) async fn ghidra_script(
    st: &Shared,
    bin: &Path,
    input: &Path,
    s: &Arc<Session>,
    job: GhidraJob,
) -> Result<(Value, u64), String> {
    let GhidraJob {
        script,
        out_name,
        args: script_args,
        timeout,
    } = job;
    let t = def("ghidra").ok_or("ghidra unknown")?;
    // Ghidra's headless analyzer refuses any project OR import path that has a
    // component starting with '.', and Drishti's data dir is `~/.drishti`. Run
    // the whole Ghidra job (project, imported slice, output, marker) from a
    // dot-free temp base; the sandbox already permits writing under temp.
    let work = ghidra_project_dir(&s.sha);
    let scripts = script_dir(st)?;
    let img = s.image.as_deref().ok_or("no image")?;
    let image_base = format!("{:x}", img.image_base);

    // Run at most twice. A stale or mismatched project — an old marker, a
    // program Ghidra stored under a different name, or a wiped/corrupt project
    // — heals itself: we throw the whole job directory away and re-import once
    // from scratch, rather than failing with a cryptic "program file(s) not
    // found".
    let mut tried_fresh = false;
    loop {
        let proj = work.join("proj");
        std::fs::create_dir_all(&proj).map_err(|e| e.to_string())?;
        let out = work.join(&out_name);
        let _ = std::fs::remove_file(&out);
        let marker = work.join("imported");
        let first = !marker.is_file();

        let mut args: Vec<OsString> = vec![proj.clone().into(), "drishti".into()];
        let prog_name;
        if first {
            let inp = ghidra_input(&work, input, s)?;
            // Ghidra names the imported program after the file it actually
            // reads. `ghidra_input` is often a symlink (non-fat input) and
            // Ghidra follows it, naming the program after the *target's*
            // basename — so resolve the link to record the real name. If we
            // recorded the symlink's own name ("input.bin") instead, the next
            // `-process` could not find the program.
            prog_name = std::fs::canonicalize(&inp)
                .ok()
                .as_deref()
                .and_then(Path::file_name)
                .or_else(|| inp.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            args.push("-import".into());
            args.push(inp.into());
            if s.info.size > FULL_ANALYSIS_MAX {
                args.push("-noanalysis".into());
            }
        } else {
            prog_name = std::fs::read_to_string(&marker)
                .map_err(|e| e.to_string())?
                .trim()
                .to_string();
            args.extend([
                "-process".into(),
                prog_name.clone().into(),
                "-noanalysis".into(),
                "-readOnly".into(),
            ]);
        }
        args.extend([
            "-scriptPath".into(),
            scripts.clone().into_os_string(),
            "-postScript".into(),
            script.into(),
            out.clone().into_os_string(),
            image_base.clone().into(),
        ]);
        args.extend(script_args.clone());
        args.extend(["-max-cpu".into(), "2".into()]);
        let o = run(
            st,
            RunSpec {
                tool: t,
                bin: bin.to_path_buf(),
                args,
                work: work.clone(),
                extra_writable: Vec::new(),
                env: vec![("GHIDRA_MAXMEM".into(), "2G".into())],
                timeout: if first {
                    Duration::from_secs(t.timeout_s)
                } else {
                    timeout
                },
                stdout_cap: 256 << 10,
            },
        )
        .await?;
        if o.timed_out {
            return Err(if first {
                "Ghidra took too long to load this file. Very large apps can take longer than 15 minutes; try radare2 instead.".into()
            } else {
                "Ghidra took too long on this request.".into()
            });
        }
        match std::fs::read(&out)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        {
            Some(v) => {
                let _ = std::fs::remove_file(&out);
                if first {
                    std::fs::write(&marker, &prog_name).map_err(|e| e.to_string())?;
                }
                return Ok((v, o.duration_ms));
            }
            None => {
                let log = String::from_utf8_lossy(&o.stdout);
                // The project we tried to reuse no longer holds the program we
                // recorded (renamed, wiped, or corrupt). Rebuild it once.
                // Either the project no longer holds the program we recorded,
                // or an earlier import half-finished and left the program in
                // the project without the marker that says so. Both heal the
                // same way: wipe the job directory and import once from clean.
                let stale = (!first
                    && (log.contains("program file(s) not found")
                        || log.contains("Requested project program")
                        || log.contains("No program")))
                    || log.contains("already exists")
                    || log.contains("Import failed");
                if stale && !tried_fresh {
                    tried_fresh = true;
                    let _ = std::fs::remove_dir_all(&work);
                    continue;
                }
                let why = log
                    .lines()
                    .rev()
                    .find(|l| l.contains("ERROR") || l.contains("Exception"))
                    .unwrap_or("no output");
                return Err(format!(
                    "Ghidra failed: {}",
                    why.chars().take(300).collect::<String>()
                ));
            }
        }
    }
}

async fn ghidra(
    st: &Shared,
    bin: &Path,
    input: &Path,
    s: &Arc<Session>,
    addr: u64,
) -> Result<Value, String> {
    let job = GhidraJob {
        script: "DrishtiDecompile.java",
        out_name: format!("out-{addr:x}.json"),
        args: vec![format!("{addr:x}").into()],
        timeout: Duration::from_secs(240),
    };
    let (v, ms) = ghidra_script(st, bin, input, s, job).await?;
    let f = v["functions"].get(0).cloned().unwrap_or(Value::Null);
    if let Some(e) = f["error"].as_str() {
        return Err(format!("Ghidra: {e}"));
    }
    Ok(
        json!({"name": f["name"], "signature": f["signature"], "code": tidy(f["code"].as_str().unwrap_or("")),
              "line_map": f.get("line_map").cloned().unwrap_or(Value::Array(Vec::new())),
              "duration_ms": ms, "full_analysis": s.info.size <= FULL_ANALYSIS_MAX}),
    )
}

/// Decompile one function at `addr` straight from a file path (no ingested
/// Session), for `drishti decompile`. radare2 only: pseudo-C via `pdc`, or
/// Ghidra-quality `pdg` when the r2ghidra plugin is installed. `arch` picks
/// the slice of a universal binary.
pub async fn radare2_path(
    st: &Shared,
    input: &Path,
    arch: Option<Arch>,
    addr: u64,
) -> Result<String, String> {
    let t = def("radare2").ok_or("radare2 is not a known tool")?;
    let bin = locate(t).ok_or("radare2 is not installed (brew install radare2)")?;
    let work = tools_dir(st)
        .join("tmp")
        .join(format!("r2-{}", crate::util::new_id()));
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let slice = super::classes::sliced_input(input, arch, &work)?;
    let pdg = super::runners::r2ghidra_available().await;
    let args: Vec<OsString> = vec![
        "-q".into(),
        "-2".into(),
        "-e".into(),
        "scr.color=0".into(),
        "-e".into(),
        "bin.relocs.apply=true".into(),
        "-e".into(),
        "scr.interactive=false".into(),
        "-c".into(),
        format!("s {addr:#x}; af; {}", if pdg { "pdg" } else { "pdc" }).into(),
        slice.into_os_string(),
    ];
    let o = run(
        st,
        RunSpec {
            tool: t,
            bin,
            args,
            work: work.clone(),
            extra_writable: Vec::new(),
            env: vec![("R2_NOPLUGINS".into(), if pdg { "0" } else { "1" }.into())],
            timeout: Duration::from_secs(t.timeout_s),
            stdout_cap: 2 << 20,
        },
    )
    .await;
    let _ = std::fs::remove_dir_all(&work);
    let o = o?;
    if o.timed_out {
        return Err("radare2 took too long on this function".into());
    }
    let code = String::from_utf8_lossy(&o.stdout).into_owned();
    if code.trim().is_empty() {
        return Err(format!(
            "radare2 produced no output (no function at {addr:#x}?){}",
            if o.stderr.is_empty() {
                String::new()
            } else {
                format!(": {}", o.stderr.chars().take(200).collect::<String>())
            }
        ));
    }
    Ok(code)
}

async fn radare2(
    st: &Shared,
    bin: &Path,
    input: &Path,
    s: &Arc<Session>,
    addr: u64,
) -> Result<Value, String> {
    let t = def("radare2").ok_or("radare2 unknown")?;
    let work = super::tools_dir(st)
        .join("tmp")
        .join(format!("r2-{}", crate::util::new_id()));
    let pdg = super::runners::r2ghidra_available().await;
    let mut args: Vec<OsString> = vec![
        "-q".into(),
        "-2".into(),
        "-e".into(),
        "scr.color=0".into(),
        "-e".into(),
        "bin.relocs.apply=true".into(),
        "-e".into(),
        "scr.interactive=false".into(),
    ];
    args.push("-c".into());
    args.push(format!("s {addr:#x}; af; {}", if pdg { "pdg" } else { "pdc" }).into());
    let slice = fat_slice(&work, s)?;
    args.push(slice.as_deref().unwrap_or(input).as_os_str().to_owned());
    let o = run(
        st,
        RunSpec {
            tool: t,
            bin: bin.to_path_buf(),
            args,
            work: work.clone(),
            extra_writable: Vec::new(),
            env: vec![("R2_NOPLUGINS".into(), if pdg { "0" } else { "1" }.into())],
            timeout: Duration::from_secs(t.timeout_s),
            stdout_cap: 2 << 20,
        },
    )
    .await;
    let _ = std::fs::remove_dir_all(&work);
    let o = o?;
    if o.timed_out {
        return Err("radare2 took too long on this function".into());
    }
    let code = String::from_utf8_lossy(&o.stdout).into_owned();
    if code.trim().is_empty() {
        return Err(format!(
            "radare2 produced no output{}",
            if o.stderr.is_empty() {
                String::new()
            } else {
                format!(": {}", o.stderr.chars().take(200).collect::<String>())
            }
        ));
    }
    Ok(
        json!({"code": tidy(&code), "duration_ms": o.duration_ms, "quality": if pdg { "r2ghidra" } else { "basic" }}),
    )
}

/// Tidy decompiler output without changing line numbering.
///
/// `line_map` indexes source lines, so collapsing or dropping blank lines in
/// the middle would silently point every later line at the wrong address.
/// Only trailing whitespace and trailing blank lines are removed, which leaves
/// every earlier line number intact.
fn tidy(c: &str) -> String {
    let mut lines: Vec<&str> = c.lines().map(str::trim_end).collect();
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    let mut s = lines.join("\n");
    s.push('\n');
    s
}

/// Decompiled code already cached for a function (any engine/version):
/// (engine name, code). Used to give the AI better context.
pub async fn cached_code(st: &Shared, sha: &str, addr: u64) -> Option<(String, String)> {
    let dir = tools_dir(st).join("results");
    let suffix = format!("-{addr:x}.json");
    let rd = std::fs::read_dir(&dir).ok()?;
    let mut hits: Vec<(String, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            let eng = if n.starts_with(&format!("decomp-ghidra-{sha}-")) {
                "Ghidra"
            } else if n.starts_with(&format!("decomp-radare2-{sha}-")) {
                "radare2"
            } else {
                return None;
            };
            n.ends_with(&suffix).then(|| (eng.to_string(), e.path()))
        })
        .collect();
    hits.sort_by_key(|h| h.0 != "Ghidra");
    let (eng, p) = hits.into_iter().next()?;
    let v = super::load_result(&p)?;
    Some((eng, v["code"].as_str()?.to_string()))
}
