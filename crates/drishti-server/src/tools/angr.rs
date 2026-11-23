//! angr adapter: a second decompiler used to check Ghidra's output.
//!
//! angr is Python, so the "tool" is a Python interpreter plus the script in
//! `scripts/drishti_angr.py`. The interpreter is looked up once
//! ([`python`]); the script is written into the tools folder and run under the
//! same sandbox as every other external tool (no network, writes only in the
//! work folder).
//!
//! The adapter is optional: when angr is not installed the engine simply does
//! not take part in a comparison, and the reason is reported rather than
//! hidden.

use super::{RunSpec, def, run, tools_dir};
use crate::state::Shared;
use serde_json::Value;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The worker script, embedded so a single binary carries it.
pub const SCRIPT: &str = include_str!("../../scripts/drishti_angr.py");

/// The interpreter that has angr installed.
///
/// Order: `DRISHTI_ANGR_PYTHON` (explicit), the venv Drishti creates
/// (`<data>/tools/angr-venv`), then a system `python3` — but only when the
/// venv marker is absent *and* the user asked for a system interpreter. We do
/// not guess: a system python without angr would make the engine look
/// available and then fail at every call.
pub fn python() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("DRISHTI_ANGR_PYTHON").map(PathBuf::from)
        && p.is_file()
    {
        return Some(p);
    }
    let data = std::env::var_os("DRISHTI_DATA_DIR")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".drishti")));
    if let Some(d) = data {
        let p = d.join("tools/angr-venv/bin/python");
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

/// True when an interpreter with angr is present (a path check only).
pub fn installed() -> bool {
    python().is_some()
}

/// Write the worker script into the tools folder and return its path.
pub fn script(st: &Shared) -> Result<PathBuf, String> {
    let dir = tools_dir(st).join("scripts");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let p = dir.join("drishti_angr.py");
    if std::fs::read_to_string(&p).ok().as_deref() != Some(SCRIPT) {
        std::fs::write(&p, SCRIPT).map_err(|e| e.to_string())?;
    }
    Ok(p)
}

/// angr's whole function list, for the engine comparison (§7.8).
///
/// Runs the same worker script in `--list` mode; the addresses are shifted back
/// to Drishti's address space by the script.
pub async fn functions(
    st: &Shared,
    input: &Path,
    base: u64,
    timeout: Duration,
) -> Result<drishti_disasm::compare::EngineList, String> {
    let py = python().ok_or_else(|| {
        "angr is not installed (install it from Settings → Engines, or `pip install angr`)"
            .to_string()
    })?;
    let t = def("angr").ok_or("angr is not a known tool")?;
    let script_path = script(st)?;
    let work = tools_dir(st)
        .join("tmp")
        .join(format!("angrlist-{}", crate::util::new_id()));
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let out = work.join("list.json");
    let args: Vec<OsString> = vec![
        script_path.into_os_string(),
        "--binary".into(),
        input.as_os_str().to_owned(),
        "--base".into(),
        format!("{base:#x}").into(),
        "--out".into(),
        out.as_os_str().to_owned(),
        "--list".into(),
    ];
    let res = run(
        st,
        RunSpec {
            tool: t,
            bin: py,
            args,
            work: work.clone(),
            extra_writable: Vec::new(),
            env: Vec::new(),
            timeout,
            stdout_cap: 64 << 10,
        },
    )
    .await;
    let parsed = match res {
        Ok(o) if !o.timed_out => std::fs::read_to_string(&out)
            .ok()
            .and_then(|s| serde_json::from_str::<Value>(&s).ok()),
        Ok(_) => None,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&work);
            return Err(e);
        }
    };
    let _ = std::fs::remove_dir_all(&work);
    let v = parsed.ok_or_else(|| "angr produced no function list".to_string())?;
    let mut functions = Vec::new();
    for f in v["functions"].as_array().into_iter().flatten() {
        let Some(entry) = f["addr"]
            .as_str()
            .and_then(|s| u64::from_str_radix(s, 16).ok())
        else {
            continue;
        };
        functions.push(drishti_disasm::compare::EngineFn {
            entry,
            size: f["size"].as_u64().unwrap_or(0),
            blocks: f["blocks"].as_u64().unwrap_or(0).min(u64::from(u32::MAX)) as u32,
            calls: f["calls"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|c| c.as_str().and_then(|s| u64::from_str_radix(s, 16).ok()))
                .collect(),
            name: f["name"].as_str().map(str::to_string),
        });
    }
    Ok(drishti_disasm::compare::EngineList {
        engine: "angr".into(),
        functions,
    })
}

/// Decompile one function with angr.
///
/// `base` is the image base Drishti reports for the file; the script shifts
/// addresses when angr maps the binary somewhere else. Returns the same JSON
/// shape the Ghidra adapter produces (`code`, `line_map`, `duration_ms`).
pub async fn decompile(
    st: &Shared,
    input: &Path,
    base: u64,
    addr: u64,
    timeout: Duration,
) -> Result<Value, String> {
    let py = python().ok_or_else(|| {
        "angr is not installed (install it from Settings → Tools, or set DRISHTI_ANGR_PYTHON)"
            .to_string()
    })?;
    let t = def("angr").ok_or("angr is not a known tool")?;
    let script_path = script(st)?;
    let work = tools_dir(st)
        .join("tmp")
        .join(format!("angr-{}", crate::util::new_id()));
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    let out = work.join("out.json");
    let args: Vec<OsString> = vec![
        script_path.into_os_string(),
        "--binary".into(),
        input.as_os_str().to_owned(),
        "--base".into(),
        format!("{base:#x}").into(),
        "--out".into(),
        out.as_os_str().to_owned(),
        "--addr".into(),
        format!("{addr:#x}").into(),
    ];
    let o = run(
        st,
        RunSpec {
            tool: t,
            bin: py,
            args,
            work: work.clone(),
            extra_writable: Vec::new(),
            env: vec![
                ("PYTHONDONTWRITEBYTECODE".into(), "1".into()),
                ("PYTHONUNBUFFERED".into(), "1".into()),
            ],
            timeout,
            stdout_cap: 64 << 10,
        },
    )
    .await;
    let o = match o {
        Ok(o) => o,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&work);
            return Err(e);
        }
    };
    if o.timed_out {
        let _ = std::fs::remove_dir_all(&work);
        return Err("angr took too long on this function".into());
    }
    let parsed = std::fs::read_to_string(&out)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok());
    let _ = std::fs::remove_dir_all(&work);
    let v = parsed.ok_or_else(|| {
        let why = o
            .stderr
            .lines()
            .rev()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("no output");
        format!(
            "angr produced no result: {}",
            why.chars().take(200).collect::<String>()
        )
    })?;
    let f = v
        .get("functions")
        .and_then(|f| f.as_array())
        .and_then(|f| f.first())
        .ok_or("angr returned no function")?;
    if let Some(e) = f.get("error").and_then(|e| e.as_str()) {
        return Err(e.to_string());
    }
    Ok(serde_json::json!({
        "code": f.get("code").cloned().unwrap_or(Value::Null),
        "line_map": f.get("line_map").cloned().unwrap_or(Value::Array(Vec::new())),
        "name": f.get("name").cloned().unwrap_or(Value::Null),
        "duration_ms": o.duration_ms,
        "quality": "angr",
        "engine_version": v.get("version").cloned().unwrap_or(Value::Null),
    }))
}
