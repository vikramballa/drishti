//! Rules & thresholds over HTTP (`drishti_disasm::rules`): the limits and
//! weights the app's own code compares against and scales by, in plain words,
//! each tied to the function it lives in.
//!
//! - `GET /binaries/{sha}/rules[?limit=N]` → report JSON

use crate::api::{R, analysed};
use crate::state::Shared;
use axum::Json;
use axum::extract::{Path as AxPath, Query, State};
use drishti_disasm::rules::{self, RulesReport};
use drishti_loader::objc::Names;
use serde::Deserialize;
use serde_json::{Value, json};

#[derive(Deserialize)]
pub struct GetQ {
    #[serde(default)]
    limit: Option<usize>,
}

/// `GET /binaries/{sha}/rules`
pub async fn get(
    State(st): State<Shared>,
    AxPath(sha): AxPath<String>,
    Query(q): Query<GetQ>,
) -> R<Json<Value>> {
    let s = analysed(&st, &sha).await?;
    let cap = q.limit.unwrap_or(rules::MAX_FUNCTIONS);
    let report = tokio::task::spawn_blocking(move || -> Result<RulesReport, String> {
        let img = s
            .image
            .as_ref()
            .ok_or("this file has no machine code to read")?;
        let a = s
            .analysis
            .as_ref()
            .ok_or("analysis is still running; try again in a moment")?;
        let names = Names::new(img);
        Ok(rules::extract(
            img,
            a,
            &names,
            cap,
            std::time::Duration::from_secs(6),
        ))
    })
    .await
    .map_err(|e| crate::api::bad(e.to_string()))??;
    Ok(Json(json!({ "report": report })))
}
