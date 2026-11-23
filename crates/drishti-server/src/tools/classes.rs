//! Objective-C / Swift class dump via radare2 (`ic`).
//!
//! This is the key to *reading* a shipping app: even though the binary is
//! stripped, Objective-C and Swift method names survive, because the runtimes
//! need them at run time. Each method also carries its address, so a class
//! dump is the entry point for decompiling a specific feature's code — find
//! the class/method whose name mentions "chat" or "storage", then decompile
//! at that address.
//!
//! radare2 is run in the sandbox like every other external tool. For a
//! universal binary we feed it the one architecture slice (radare2's `-a/-b`
//! can't tell two same-arch slices apart), extracted with `drishti-loader`.

use super::{RunSpec, def, locate, run, work_dir};
use crate::state::Shared;
use drishti_model::{Arch, Format};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Method {
    pub name: String,
    pub addr: u64,
    pub lang: String,
}

/// An instance variable or property. `offset` is its byte offset in the
/// object; `addr` (Objective-C ivars) the address of its offset variable in
/// `__objc_ivar`, which compiled code loads to reach the ivar.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Field {
    pub name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub addr: u64,
    #[serde(default, skip_serializing_if = "Option::is_none", rename = "type")]
    pub ty: Option<String>,
}

fn is_zero(v: &u64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Class {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub super_name: Option<String>,
    pub lang: String,
    pub methods: Vec<Method>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClassDump {
    pub classes: Vec<Class>,
    pub class_count: usize,
    pub method_count: usize,
    pub engine: String,
    pub duration_ms: u64,
}

impl ClassDump {
    /// Classes/methods whose name contains `needle` (case-insensitive). A
    /// class whose own name matches keeps all its methods; otherwise only the
    /// matching methods are kept. This is the "find the chat / file-storage
    /// code" query.
    pub fn matching(&self, needle: &str) -> Vec<Class> {
        let n = needle.to_lowercase();
        let mut out = Vec::new();
        for c in &self.classes {
            if c.name.to_lowercase().contains(&n) {
                out.push(c.clone());
                continue;
            }
            let methods: Vec<Method> = c
                .methods
                .iter()
                .filter(|m| m.name.to_lowercase().contains(&n))
                .cloned()
                .collect();
            if !methods.is_empty() {
                out.push(Class {
                    name: c.name.clone(),
                    super_name: c.super_name.clone(),
                    lang: c.lang.clone(),
                    methods,
                    fields: Vec::new(),
                });
            }
        }
        out
    }
}

/// The single-architecture file radare2 should read: the chosen slice of a
/// universal Mach-O (default: host arch), or the file itself otherwise.
pub(crate) fn sliced_input(
    input: &Path,
    want: Option<Arch>,
    work: &Path,
) -> Result<std::path::PathBuf, String> {
    let blob = drishti_loader::open(input).map_err(|e| e.to_string())?;
    let bytes: &[u8] = blob.as_ref().as_ref();
    if drishti_loader::detect(bytes).format != Format::MachoFat {
        return Ok(input.to_path_buf());
    }
    let img = drishti_loader::load_image(blob.clone(), want).map_err(|e| e.to_string())?;
    let end = img
        .slice_offset
        .checked_add(img.slice_len)
        .ok_or("bad slice")?;
    let slice = bytes.get(img.slice_offset..end).ok_or("bad slice")?;
    let out = work.join("slice.bin");
    std::fs::write(&out, slice).map_err(|e| e.to_string())?;
    Ok(out)
}

/// Dump Objective-C / Swift classes and methods from a Mach-O. `arch` selects
/// the slice of a universal binary (default: host).
pub async fn dump(st: &Shared, input: &Path, arch: Option<Arch>) -> Result<ClassDump, String> {
    let t = def("radare2").ok_or("radare2 is not a known tool")?;
    let bin = locate(t).ok_or("radare2 is not installed (brew install radare2)")?;

    let blob = drishti_loader::open(input).map_err(|e| e.to_string())?;
    let sha = drishti_loader::util::sha256_hex(blob.as_ref().as_ref());
    // A finished dump is kept per file and slice (radare2 takes seconds on
    // a large app; explain/uses queries need it every time).
    let cache = work_dir(st, "classes-cache", &sha).join(format!("{arch:?}.json"));
    if let Some(d) = std::fs::read(&cache)
        .ok()
        .and_then(|b| serde_json::from_slice::<ClassDump>(&b).ok())
    {
        return Ok(d);
    }
    let work = work_dir(st, "classes", &sha);
    let _ = std::fs::remove_dir_all(&work);
    std::fs::create_dir_all(&work).map_err(|e| e.to_string())?;
    drop(blob);

    let file = sliced_input(input, arch, &work)?;
    let args = vec![
        "-e".into(),
        "scr.color=0".into(),
        "-qc".into(),
        "icj".into(),
        file.into_os_string(),
    ];
    let spec = RunSpec {
        tool: t,
        bin,
        args,
        work: work.clone(),
        extra_writable: Vec::new(),
        env: Vec::new(),
        timeout: Duration::from_secs(t.timeout_s),
        // The class JSON of a large app is tens of MB; don't truncate it.
        stdout_cap: 256 << 20,
    };
    let o = run(st, spec).await?;
    if o.timed_out {
        return Err("radare2 took too long listing classes".into());
    }
    let parsed: Vec<Value> = serde_json::from_slice(&o.stdout).map_err(|e| {
        format!(
            "radare2 class output was not valid JSON ({e}); stderr: {}",
            o.stderr.trim().chars().take(200).collect::<String>()
        )
    })?;

    let mut classes = Vec::with_capacity(parsed.len());
    let mut method_count = 0;
    for c in &parsed {
        let name = c
            .get("classname")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if name.is_empty() {
            continue;
        }
        // radare2 ≥ 6 reports `super` as an array; older versions as a string.
        let super_name = c
            .get("super")
            .and_then(|v| match v {
                Value::Array(a) => a.first().and_then(Value::as_str),
                v => v.as_str(),
            })
            .filter(|s| !s.is_empty())
            .map(|s| s.trim_start_matches("_OBJC_CLASS_$_").to_string());
        let lang = c
            .get("lang")
            .and_then(Value::as_str)
            .unwrap_or("objc")
            .to_string();
        let mut methods = Vec::new();
        if let Some(ms) = c.get("methods").and_then(Value::as_array) {
            for m in ms {
                let mname = m.get("name").and_then(Value::as_str).unwrap_or("");
                if mname.is_empty() {
                    continue;
                }
                methods.push(Method {
                    name: mname.to_string(),
                    addr: m.get("addr").and_then(Value::as_u64).unwrap_or(0),
                    lang: m
                        .get("lang")
                        .and_then(Value::as_str)
                        .unwrap_or(lang.as_str())
                        .to_string(),
                });
            }
        }
        method_count += methods.len();
        let mut fields = Vec::new();
        if let Some(fs) = c.get("fields").and_then(Value::as_array) {
            for f in fs {
                let fname = f.get("name").and_then(Value::as_str).unwrap_or("");
                if fname.is_empty() || fname == "isa" {
                    continue;
                }
                let kind = f
                    .get("kind")
                    .and_then(Value::as_str)
                    .unwrap_or("var")
                    .to_string();
                fields.push(Field {
                    name: fname.to_string(),
                    offset: f
                        .get("offset")
                        .and_then(Value::as_u64)
                        .filter(|_| kind == "var"),
                    addr: f.get("addr").and_then(Value::as_u64).unwrap_or(0),
                    ty: f
                        .get("type")
                        .and_then(Value::as_str)
                        .filter(|t| !t.is_empty())
                        .map(str::to_string),
                    kind,
                });
            }
        }
        classes.push(Class {
            name,
            super_name,
            lang,
            methods,
            fields,
        });
    }
    classes.sort_by(|a, b| a.name.cmp(&b.name));
    let d = ClassDump {
        class_count: classes.len(),
        method_count,
        classes,
        engine: "radare2".into(),
        duration_ms: o.duration_ms,
    };
    if let Some(dir) = cache.parent()
        && std::fs::create_dir_all(dir).is_ok()
        && let Ok(b) = serde_json::to_vec(&d)
    {
        let tmp = cache.with_extension("tmp");
        if std::fs::write(&tmp, b).is_ok() {
            let _ = std::fs::rename(&tmp, &cache);
        }
    }
    Ok(d)
}
