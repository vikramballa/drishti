//! Value-flow taint over HTTP (`drishti_disasm::taint`): proof that untrusted
//! input reaches a dangerous call inside one function, with the argument.
//!
//! - `GET /binaries/{sha}/taint[?limit=N]` → report JSON

use crate::api::{R, analysed};
use crate::state::Shared;
use axum::Json;
use axum::extract::{Path as AxPath, Query, State};
use drishti_disasm::taint::{self, TaintReport};
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
pub struct GetQ {
    #[serde(default)]
    limit: Option<usize>,
}

/// `GET /binaries/{sha}/taint`
pub async fn get(
    State(st): State<Shared>,
    AxPath(sha): AxPath<String>,
    Query(q): Query<GetQ>,
) -> R<Json<Value>> {
    let s = analysed(&st, &sha).await?;
    let cap = q.limit.unwrap_or(taint::MAX_FUNCTIONS);
    let report = tokio::task::spawn_blocking(move || -> Result<TaintReport, String> {
        let img = s
            .image
            .as_ref()
            .ok_or("this file has no machine code to read")?;
        let a = s
            .analysis
            .as_ref()
            .ok_or("analysis is still running; try again in a moment")?;
        Ok(taint::interprocedural(
            img,
            a,
            cap,
            std::time::Duration::from_secs(6),
        ))
    })
    .await
    .map_err(|e| crate::api::bad(e.to_string()))??;
    Ok(Json(json!({ "report": report })))
}
