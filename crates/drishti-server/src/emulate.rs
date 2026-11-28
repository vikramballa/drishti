//! `POST /binaries/{sha}/emulate` (P7.1): run one function on the IR
//! interpreter with given arguments (`drishti-emu`; never natively).

use crate::api::{R, bad, session, valid_sha};
use crate::state::Shared;
use axum::Json;
use axum::extract::{Path, State};
use drishti_model::Addr;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
pub struct EmulateReq {
    pub addr: Addr,
    /// Integers, or strings: `"\"text\""` (quoted) is passed as a pointer
    /// to a copy; `"0x1f"` / `"-1"` are numbers.
    #[serde(default)]
    pub args: Vec<Value>,
    pub max_insns: Option<u64>,
}

/// Arguments from JSON: numbers as integers, strings through
/// [`drishti_emu::Arg::parse`].
pub fn parse_args(v: &[Value]) -> Result<Vec<drishti_emu::Arg>, String> {
    v.iter()
        .take(16)
        .map(|x| match x {
            Value::Number(n) => n
                .as_i64()
                .map(|i| drishti_emu::Arg::Int(i as u64))
                .or_else(|| n.as_u64().map(drishti_emu::Arg::Int))
                .ok_or_else(|| format!("bad number {n}")),
            Value::String(t) => {
                drishti_emu::Arg::parse(t).ok_or_else(|| format!("bad argument {t}"))
            }
            _ => Err("arguments are numbers or strings".into()),
        })
        .collect()
}

pub async fn post(
    State(st): State<Shared>,
    Path(sha): Path<String>,
    Json(req): Json<EmulateReq>,
) -> R<Json<Value>> {
    valid_sha(&sha)?;
    let args = parse_args(&req.args).map_err(bad)?;
    let s = session(&st, &sha).await?;
    let out = tokio::task::spawn_blocking(move || -> Result<Value, String> {
        let img = s.image.as_deref().ok_or("not a native binary")?;
        let a = s
            .analysis
            .as_ref()
            .ok_or("the file has not been analysed")?;
        let entry = a
            .function_at(req.addr.0)
            .or_else(|| a.function_containing(req.addr.0))
            .map_or(req.addr.0, |f| f.entry);
        let mut emu = drishti_emu::Emu::new(img, Some(a))
            .ok_or("no emulator for this architecture (AArch64 and x86-64)")?;
        let mut limits = drishti_emu::Limits::default();
        if let Some(n) = req.max_insns {
            limits.max_insns = n.min(limits.max_insns);
        }
        let o = emu.call(entry, &args, &limits);
        Ok(json!({"entry": Addr(entry), "outcome": o}))
    })
    .await
    .map_err(|e| bad(e.to_string()))?
    .map_err(bad)?;
    Ok(Json(out))
}
