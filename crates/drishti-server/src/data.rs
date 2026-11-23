//! Data-collection inventory over HTTP (`drishti_bundle::sources`): what the
//! app a file belongs to can learn about the device (battery & charging,
//! screen, sensors, personal data, identifiers, other apps), each source
//! marked declared and/or reachable in code.
//!
//! - `GET /binaries/{sha}/data[?refresh=1]` → report JSON

use crate::api::{R, bad, valid_sha};
use crate::state::Shared;
use crate::tools;
use axum::Json;
use axum::extract::{Path as AxPath, Query, State};
use drishti_bundle::sources::{self, Report};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;

/// Bump when the catalogue or report shape changes (invalidates caches).
pub const INVENTORY_REV: &str = "data-1";

/// The app to inspect for a file: its `.app` folder when it is inside one.
fn target(st: &Shared, sha: &str) -> PathBuf {
    let input = crate::attention::input_of(st, sha);
    crate::attention::app_root(&input).unwrap_or(input)
}

async fn report(st: &Shared, sha: &str, refresh: bool) -> R<Report> {
    let rp = tools::result_path(st, "data", sha, INVENTORY_REV);
    if !refresh
        && let Some(v) = tools::load_result(&rp)
        && let Ok(r) = serde_json::from_value::<Report>(v)
    {
        return Ok(r);
    }
    let p = target(st, sha);
    let r = tokio::task::spawn_blocking(move || sources::inventory(&p))
        .await
        .map_err(|e| bad(e.to_string()))?
        .map_err(bad)?;
    tools::store_result(&rp, &serde_json::to_value(&r).unwrap_or(Value::Null));
    Ok(r)
}

#[derive(Deserialize)]
pub struct GetQ {
    #[serde(default)]
    refresh: Option<u8>,
}

/// `GET /binaries/{sha}/data`
pub async fn get(
    State(st): State<Shared>,
    AxPath(sha): AxPath<String>,
    Query(q): Query<GetQ>,
) -> R<Json<Value>> {
    valid_sha(&sha)?;
    crate::api::session(&st, &sha).await?;
    let r = report(&st, &sha, q.refresh == Some(1)).await?;
    Ok(Json(json!({
        "report": r,
        "groups": sources::GROUPS.iter().map(|g| json!({"id": g.id, "title": g.title})).collect::<Vec<_>>(),
    })))
}
