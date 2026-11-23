//! App vetting over HTTP (`drishti_bundle::vet`): the security & privacy
//! review of the app a file belongs to, its CycloneDX SBOM and a Markdown
//! report. Results are cached per file and rules version.
//!
//! - `GET /binaries/{sha}/vet[?refresh=1]` → report JSON
//! - `POST /binaries/{sha}/vet/policy` (body: policy JSON) → pass/fail
//! - `GET /binaries/{sha}/vet.md` → Markdown (download)
//! - `GET /binaries/{sha}/sbom.cdx.json` → CycloneDX 1.5 (download)

use crate::api::{R, bad, valid_sha};
use crate::state::Shared;
use crate::tools;
use axum::Json;
use axum::extract::{Path as AxPath, Query, State};
use axum::http::header;
use axum::response::{IntoResponse, Response};
use drishti_bundle::vet::{self, Policy, VetReport};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::PathBuf;

/// The app to review for a file: its `.app` folder when it is inside one.
fn target(st: &Shared, sha: &str) -> PathBuf {
    let input = crate::attention::input_of(st, sha);
    crate::attention::app_root(&input).unwrap_or(input)
}

async fn report(st: &Shared, sha: &str, refresh: bool) -> R<VetReport> {
    let rp = tools::result_path(st, "vet", sha, vet::RULES_VERSION);
    if !refresh
        && let Some(v) = tools::load_result(&rp)
        && let Ok(r) = serde_json::from_value::<VetReport>(v)
    {
        return Ok(r);
    }
    let p = target(st, sha);
    let r = tokio::task::spawn_blocking(move || vet::vet(&p))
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

/// `GET /binaries/{sha}/vet`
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
        "integrity_ok": vet::verify(&r),
        "masvs": vet::MASVS.iter().map(|(id, t)| json!({"id": id, "statement": t})).collect::<Vec<_>>(),
    })))
}

/// `POST /binaries/{sha}/vet/policy`
pub async fn policy(
    State(st): State<Shared>,
    AxPath(sha): AxPath<String>,
    Json(p): Json<Policy>,
) -> R<Json<Value>> {
    valid_sha(&sha)?;
    crate::api::session(&st, &sha).await?;
    let r = report(&st, &sha, false).await?;
    Ok(Json(json!(vet::apply(&p, &r))))
}

fn download(name: &str, ctype: &str, body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, ctype.to_string()),
            (
                header::CONTENT_DISPOSITION,
                format!(
                    "attachment; filename=\"{}\"",
                    name.replace(['"', '/', '\\', '\n', '\r'], "_")
                ),
            ),
        ],
        body,
    )
        .into_response()
}

/// `GET /binaries/{sha}/vet.md`
pub async fn markdown(State(st): State<Shared>, AxPath(sha): AxPath<String>) -> R<Response> {
    valid_sha(&sha)?;
    crate::api::session(&st, &sha).await?;
    let r = report(&st, &sha, false).await?;
    Ok(download(
        &format!("{}-security-review.md", r.app.name),
        "text/markdown; charset=utf-8",
        vet::markdown(&r, None),
    ))
}

/// `GET /binaries/{sha}/sbom.cdx.json`
pub async fn sbom(State(st): State<Shared>, AxPath(sha): AxPath<String>) -> R<Response> {
    valid_sha(&sha)?;
    crate::api::session(&st, &sha).await?;
    let r = report(&st, &sha, false).await?;
    Ok(download(
        &format!("{}.cdx.json", r.app.name),
        "application/vnd.cyclonedx+json",
        serde_json::to_string_pretty(&vet::cyclonedx(&r)).unwrap_or_default(),
    ))
}
