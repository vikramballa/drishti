//! AI tasks (spec §7.10, P7.4): `name_function`, `name_variables`,
//! `summarize_function`, `explain_selection`, `suggest_types`,
//! `triage_report`.
//!
//! * **Prompts** live in `crates/drishti-server/prompts/*.md`, each with a
//!   version header; the hash of the exact prompt text is recorded with every
//!   run and is part of the cache key.
//! * **Context**: Drishti's own decompilation (always) plus any other
//!   engine's cached output for the same function, labelled by engine; the
//!   callees, imports and strings the function uses; whole-file facts for the
//!   triage report.
//! * **Output** is one JSON object per task, validated against the task's
//!   shape (one retry with the validation error); every output carries
//!   `claims`, which the verifier (`verify.rs`) checks.
//! * **Cache** by (prompt hash, input hash, model): a repeated run costs no
//!   tokens. Usage and cost are recorded per run (`llm::record`).
//! * `name_function` also files the proposed name as an AI annotation —
//!   pending until accepted, auto-accepted only when the setting
//!   `ai.auto_accept_verified` is on and no claim was refuted while at least
//!   one was verified.

use crate::api::{R, bad, session, valid_sha};
use crate::state::Shared;
use crate::verify::{Checked, Ctx, Verdict};
use axum::Json;
use axum::extract::{Path, State};
use drishti_model::Addr;
use serde::Deserialize;
use serde_json::{Value, json};

const COMMON: &str = include_str!("../prompts/_common.md");

/// (task, prompt text).
const TASKS: &[(&str, &str)] = &[
    ("name_function", include_str!("../prompts/name_function.md")),
    (
        "name_variables",
        include_str!("../prompts/name_variables.md"),
    ),
    (
        "summarize_function",
        include_str!("../prompts/summarize_function.md"),
    ),
    (
        "explain_selection",
        include_str!("../prompts/explain_selection.md"),
    ),
    ("suggest_types", include_str!("../prompts/suggest_types.md")),
    ("triage_report", include_str!("../prompts/triage_report.md")),
];

/// The prompt's version header (`<!-- version: N -->`).
fn version_of(p: &str) -> u32 {
    p.lines()
        .next()
        .and_then(|l| l.trim().strip_prefix("<!-- version:"))
        .and_then(|r| r.trim().trim_end_matches("-->").trim().parse().ok())
        .unwrap_or(0)
}

fn strip_header(p: &str) -> &str {
    match p.split_once('\n') {
        Some((h, rest)) if h.starts_with("<!--") => rest.trim(),
        _ => p.trim(),
    }
}

pub fn prompt(task: &str) -> Option<(String, u32, String)> {
    let (_, p) = TASKS.iter().find(|(t, _)| *t == task)?;
    let text = format!("{}\n\n{}", strip_header(COMMON), strip_header(p));
    let hash = crate::util::short_hash(text.as_bytes());
    Some((text, version_of(p) * 100 + version_of(COMMON), hash))
}

pub fn names() -> Vec<&'static str> {
    TASKS.iter().map(|(t, _)| *t).collect()
}

// ---------------------------------------------------------------- validation

/// The first complete JSON object in `text` (models sometimes add prose or
/// code fences despite the instructions).
pub fn extract_json(text: &str) -> Option<Value> {
    let t = text.trim();
    if let Ok(v) = serde_json::from_str::<Value>(t)
        && v.is_object()
    {
        return Some(v);
    }
    let start = t.find('{')?;
    let mut depth = 0i32;
    let mut in_str = false;
    let mut esc = false;
    for (i, c) in t[start..].char_indices() {
        if in_str {
            match c {
                '\\' if !esc => esc = true,
                '"' if !esc => in_str = false,
                _ => esc = false,
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return serde_json::from_str(&t[start..start + i + 1]).ok();
                }
            }
            _ => {}
        }
    }
    None
}

fn ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Check an output against its task's shape. Returns a short reason when it
/// does not fit (fed back to the model once).
pub fn validate(task: &str, v: &Value) -> Result<(), String> {
    let str_field = |k: &str| -> Result<&str, String> {
        v[k].as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| format!("\"{k}\" must be a non-empty string"))
    };
    if !v["claims"].is_array() {
        return Err("\"claims\" must be an array".into());
    }
    match task {
        "name_function" => {
            let n = str_field("name")?;
            if !ident(n) {
                return Err(format!("\"name\" must be a C identifier, got {n:?}"));
            }
            str_field("rationale")?;
        }
        "name_variables" => {
            let m = v["names"]
                .as_object()
                .ok_or("\"names\" must be an object")?;
            for (k, x) in m {
                let x = x.as_str().ok_or("each new name must be a string")?;
                if !ident(k) || !ident(x) {
                    return Err(format!("{k:?} → {x:?}: names must be C identifiers"));
                }
            }
        }
        "summarize_function" => {
            str_field("summary")?;
        }
        "explain_selection" => {
            str_field("explanation")?;
        }
        "suggest_types" => {
            let a = v["structs"]
                .as_array()
                .ok_or("\"structs\" must be an array")?;
            for s in a {
                if !s["name"].as_str().is_some_and(ident) {
                    return Err("each struct needs a C identifier \"name\"".into());
                }
                for f in s["fields"]
                    .as_array()
                    .ok_or("each struct needs \"fields\"")?
                {
                    if !f["name"].as_str().is_some_and(ident)
                        || f["offset"].as_u64().is_none()
                        || f["size"].as_u64().is_none_or(|x| x == 0 || x > 4096)
                    {
                        return Err("each field needs \"name\", \"offset\" and \"size\"".into());
                    }
                }
            }
        }
        "triage_report" => {
            str_field("what_it_does")?;
            if !v["capabilities"].is_array() {
                return Err("\"capabilities\" must be an array".into());
            }
        }
        _ => return Err("unknown task".into()),
    }
    Ok(())
}

// ---------------------------------------------------------------- context

/// The user message for one task: the function (all engines' code), its
/// calls, imports and strings — or the whole file's facts.
async fn context(
    st: &Shared,
    sha: &str,
    task: &str,
    addr: Option<u64>,
    selection: Option<&str>,
) -> R<String> {
    if task == "triage_report" {
        let facts = crate::ai::build_facts(st, sha, None).await?;
        return Ok(format!("FACTS about the file:\n{facts}"));
    }
    let addr = addr.ok_or_else(|| bad("this task needs a function address"))?;
    let s = session(st, sha).await?;
    let renames = st.renames(sha);
    let s2 = s.clone();
    let (entry, core, facts) = tokio::task::spawn_blocking(move || -> Result<_, String> {
        let img = s2.image.as_deref().ok_or("not a native binary")?;
        let a = s2
            .analysis
            .as_ref()
            .ok_or("the file has not been analysed")?;
        let f = a
            .function_at(addr)
            .or_else(|| a.function_containing(addr))
            .ok_or("no function at that address")?;
        let name = |t: u64| -> String {
            renames
                .get(&t)
                .cloned()
                .or_else(|| img.import_at(t).map(|s| s.display_name().to_string()))
                .or_else(|| a.function_at(t).map(|x| x.name.to_string()))
                .unwrap_or_else(|| format!("sub_{t:x}"))
        };
        let mut facts = format!(
            "FUNCTION {:#x}, currently named {}\n",
            f.entry,
            name(f.entry)
        );
        let calls: Vec<String> = f
            .calls
            .iter()
            .take(40)
            .map(|t| format!("{} ({t:#x})", name(*t)))
            .collect();
        if !calls.is_empty() {
            facts += &format!("CALLS: {}\n", calls.join(", "));
        }
        facts += &format!("CALLED BY {} function(s)\n", f.called_by.len());
        let mut strs: Vec<String> = Vec::new();
        for &(lo, hi) in f.ranges.iter() {
            for x in a.xrefs_from(lo, hi) {
                if let Ok(i) = s2.strings.binary_search_by_key(&x.to, |s| s.addr.0)
                    && strs.len() < 30
                {
                    let v = &s2.strings[i].value;
                    let v: String = v.chars().take(120).collect();
                    if !strs.contains(&v) {
                        strs.push(v);
                    }
                }
            }
        }
        if !strs.is_empty() {
            facts += &format!(
                "STRINGS USED: {}\n",
                serde_json::to_string(&strs).unwrap_or_default()
            );
        }
        let core = drishti_decompile::decompile(img, a, f.entry)
            .map(|o| o.code)
            .ok();
        Ok((f.entry, core, facts))
    })
    .await
    .map_err(|e| bad(e.to_string()))?
    .map_err(bad)?;
    let mut out = facts;
    let numbered = |c: &str| -> String {
        c.lines()
            .enumerate()
            .map(|(i, l)| format!("{:>4}  {l}", i + 1))
            .collect::<Vec<_>>()
            .join("\n")
    };
    if let Some(c) = &core {
        out += &format!(
            "\nDECOMPILED BY DRISHTI (line numbers added):\n{}\n",
            clip(&numbered(c), 12_000)
        );
    }
    if let Some((eng, code)) = crate::tools::decompile::cached_code(st, sha, entry).await {
        out += &format!("\nDECOMPILED BY {eng}:\n{}\n", clip(&code, 8_000));
    }
    if task == "explain_selection" {
        let sel = selection
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| bad("explain_selection needs \"selection\": the lines to explain"))?;
        out += &format!("\nSELECTED LINES:\n{}\n", clip(sel, 4_000));
    }
    out += &format!("\nUse \"{entry:#x}\" as the function in claims about this function.\n");
    Ok(out)
}

fn clip(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut e = max;
    while !s.is_char_boundary(e) {
        e -= 1;
    }
    format!("{}\n… (truncated)", &s[..e])
}

// ---------------------------------------------------------------- run

#[derive(Deserialize)]
pub struct TaskReq {
    pub task: String,
    pub addr: Option<Addr>,
    /// For `explain_selection`: the lines to explain.
    pub selection: Option<String>,
    /// Ignore the cache.
    #[serde(default)]
    pub fresh: bool,
}

/// `POST /binaries/{sha}/ai/task`.
pub async fn post(
    State(st): State<Shared>,
    Path(sha): Path<String>,
    Json(req): Json<TaskReq>,
) -> R<Json<Value>> {
    valid_sha(&sha)?;
    run(&st, &sha, &req).await.map(Json)
}

pub async fn run(st: &Shared, sha: &str, req: &TaskReq) -> R<Value> {
    let (system, version, phash) = prompt(&req.task).ok_or_else(|| {
        bad(format!(
            "unknown task {}; one of {}",
            req.task,
            names().join(", ")
        ))
    })?;
    let route = crate::llm::provider(st, sha)
        .await
        .map_err(|e| crate::api::ApiError(axum::http::StatusCode::SERVICE_UNAVAILABLE, e))?;
    let model = match &route {
        crate::ai::Route::Local { model, .. } | crate::ai::Route::Cloud { model, .. } => {
            model.clone()
        }
    };
    let input = context(
        st,
        sha,
        &req.task,
        req.addr.map(|a| a.0),
        req.selection.as_deref(),
    )
    .await?;
    let key = crate::util::short_hash(format!("{phash}\0{model}\0{input}").as_bytes());

    let cached: Option<Value> = if req.fresh {
        None
    } else {
        st.db.lock().ok().and_then(|db| {
            db.query_row("SELECT value FROM ai_cache WHERE key = ?1", [&key], |r| {
                r.get::<_, String>(0)
            })
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
        })
    };
    let (output, usage) = match cached {
        Some(v) => {
            let c = crate::llm::Completion {
                text: String::new(),
                model: model.clone(),
                provider: v["provider"].as_str().unwrap_or("").to_string(),
                location: "local",
                input_tokens: 0,
                output_tokens: 0,
                cost_usd: Some(0.0),
            };
            crate::llm::record(st, &req.task, &c, true);
            (
                v["output"].clone(),
                json!({"cached": true, "input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0, "provider": c.provider, "model": model}),
            )
        }
        None => {
            let mut total_in = 0u64;
            let mut total_out = 0u64;
            let mut cost: Option<f64> = Some(0.0);
            let mut user = input.clone();
            let mut last_err = String::new();
            let mut got: Option<(Value, String, &'static str)> = None;
            for attempt in 0..2 {
                let c = crate::llm::complete(st, &route, &system, &user, true, 1500)
                    .await
                    .map_err(|e| crate::api::ApiError(axum::http::StatusCode::BAD_GATEWAY, e))?;
                crate::llm::record(st, &req.task, &c, false);
                total_in += c.input_tokens;
                total_out += c.output_tokens;
                cost = match (cost, c.cost_usd) {
                    (Some(a), Some(b)) => Some(a + b),
                    _ => None,
                };
                match extract_json(&c.text)
                    .ok_or_else(|| "the answer was not a JSON object".to_string())
                {
                    Ok(v) => match validate(&req.task, &v) {
                        Ok(()) => {
                            got = Some((v, c.provider.clone(), c.location));
                            break;
                        }
                        Err(e) => last_err = e,
                    },
                    Err(e) => last_err = e,
                }
                if attempt == 0 {
                    user = format!(
                        "{input}\n\nYour previous answer was rejected: {last_err}. Reply with the JSON object only, in exactly the requested shape."
                    );
                }
            }
            let Some((v, provider, location)) = got else {
                return Err(crate::api::ApiError(
                    axum::http::StatusCode::BAD_GATEWAY,
                    format!(
                        "the model's answer did not fit the {} format twice ({last_err})",
                        req.task
                    ),
                ));
            };
            if let Ok(db) = st.db.lock() {
                let _ = db.execute(
                    "INSERT OR REPLACE INTO ai_cache (key, task, model, prompt_hash, value, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    rusqlite::params![key, req.task, model, phash,
                        json!({"output": v, "provider": provider}).to_string(), crate::util::now()],
                );
            }
            (
                v,
                json!({"cached": false, "input_tokens": total_in, "output_tokens": total_out, "cost_usd": cost, "provider": provider, "location": location, "model": model}),
            )
        }
    };

    // Verify the claims (and, for suggested types, each proposed field).
    let mut claims: Vec<Value> = output["claims"].as_array().cloned().unwrap_or_default();
    claims.truncate(16);
    if req.task == "suggest_types" {
        for s in output["structs"].as_array().into_iter().flatten() {
            for f in s["fields"].as_array().into_iter().flatten() {
                claims.push(json!({"type": "field_offset", "function": req.addr.map(|a| format!("{:#x}", a.0)),
                    "param": s["param"], "offset": f["offset"], "size": f["size"],
                    "struct": s["name"], "field": f["name"]}));
            }
        }
    }
    // The same claim twice (a model listing a field it also put in a
    // struct) is checked and shown once.
    let key = |c: &Value| -> String {
        let n = |k: &str| {
            c[k].as_u64()
                .map_or_else(|| c[k].to_string(), |x| x.to_string())
        };
        format!(
            "{}|{}|{}|{}|{}|{}|{}",
            c["type"],
            c["function"],
            c["import"],
            c["target"],
            c["value"],
            n("offset"),
            n("size")
        )
    };
    let mut seen = std::collections::HashSet::new();
    claims.retain(|c| seen.insert(key(c)));
    let checked = verify_all(st, sha, claims).await;
    let verified = checked
        .iter()
        .filter(|c| c.status == Verdict::Verified)
        .count();
    let refuted = checked
        .iter()
        .filter(|c| c.status == Verdict::Refuted)
        .count();

    let mut annotation = Value::Null;
    if req.task == "name_function"
        && let (Some(a), Some(name)) = (req.addr, output["name"].as_str())
    {
        let auto = crate::ai::setting_str(st, "ai.auto_accept_verified").as_deref() == Some("true");
        let status = if refuted > 0 {
            "refuted"
        } else if auto && verified > 0 {
            "accepted"
        } else if verified > 0 {
            "verified"
        } else {
            "unverified"
        };
        annotation = file_suggestion(st, sha, a.0, name, status);
    }
    Ok(json!({
        "task": req.task, "prompt_version": version, "prompt_hash": phash,
        "output": output, "claims": checked,
        "verified": verified, "refuted": refuted,
        "usage": usage, "annotation": annotation,
    }))
}

async fn verify_all(st: &Shared, sha: &str, claims: Vec<Value>) -> Vec<Checked> {
    let Ok(s) = session(st, sha).await else {
        return Vec::new();
    };
    let renames = st.renames(sha);
    tokio::task::spawn_blocking(move || {
        let (Some(img), Some(a)) = (s.image.as_deref(), s.analysis.as_ref()) else {
            return Vec::new();
        };
        let ctx = Ctx {
            img,
            analysis: a,
            strings: &s.strings,
            renames: &renames,
        };
        claims.iter().map(|c| ctx.check(c)).collect()
    })
    .await
    .unwrap_or_default()
}

/// File an AI name suggestion as an annotation (one pending AI rename per
/// function: a newer suggestion replaces an older pending one).
fn file_suggestion(st: &Shared, sha: &str, addr: u64, name: &str, status: &str) -> Value {
    let Ok(db) = st.db.lock() else {
        return Value::Null;
    };
    let _ = db.execute(
        "DELETE FROM annotations WHERE sha256=?1 AND addr=?2 AND kind='rename_function' AND author='ai' AND ai_status != 'accepted'",
        rusqlite::params![sha, addr as i64],
    );
    let id = crate::util::new_id();
    let now = crate::util::now();
    let ok = db.execute(
        "INSERT INTO annotations (id, sha256, addr, kind, value, scope, author, ai_status, created_at, updated_at) VALUES (?1,?2,?3,'rename_function',?4,NULL,'ai',?5,?6,?6)",
        rusqlite::params![id, sha, addr as i64, name, status, now],
    );
    if ok.is_err() {
        return Value::Null;
    }
    json!({"id": id, "addr": Addr(addr), "value": name, "ai_status": status})
}

/// `GET /ai/usage`: totals for Settings.
pub async fn usage(State(st): State<Shared>) -> Json<Value> {
    Json(crate::llm::totals(&st))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompts_have_versions_and_hashes() {
        for t in names() {
            let (text, v, h) = prompt(t).expect("prompt");
            assert!(v >= 101, "{t} version {v}");
            assert_eq!(h.len(), 16);
            assert!(text.contains("claims"), "{t}");
            assert!(!text.contains("<!--"), "{t}: header stripped");
        }
    }

    #[test]
    fn json_is_found_and_validated() {
        let v = extract_json(
            "Sure! ```json\n{\"name\": \"parse_port\", \"rationale\": \"x\", \"claims\": []}\n```",
        )
        .unwrap();
        assert!(validate("name_function", &v).is_ok());
        let bad = json!({"name": "parse port", "rationale": "x", "claims": []});
        assert!(validate("name_function", &bad).is_err());
        assert!(validate("name_function", &json!({"name": "a"})).is_err());
        let nv = json!({"names": {"a1": "host", "v2": "9x"}, "claims": []});
        assert!(validate("name_variables", &nv).is_err());
        let st = json!({"structs": [{"name": "conn", "param": 0, "fields": [{"name": "port", "offset": 32, "size": 2, "type": "ushort"}]}], "claims": []});
        assert!(validate("suggest_types", &st).is_ok());
        assert!(extract_json("no json here").is_none());
        assert_eq!(extract_json("{\"a\": \"}\"} tail").unwrap()["a"], "}");
    }
}
