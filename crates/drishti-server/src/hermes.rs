//! React Native (Hermes bytecode) over HTTP: read the string table, function
//! table and Metro module names of a JavaScript bundle
//! (`drishti_loader::hermes`).
//!
//! - `GET /binaries/{sha}/hermes[?strings=1&limit=N]` → report JSON
//!
//! The file itself may be the bundle (`.bundle`, `.jsbundle`, `.hbc`), or an
//! app/archive that contains one: an `.apk`'s `assets/index.android.bundle`,
//! a `.ipa`/`.app`'s `main.jsbundle`.

use crate::api::{R, bad, valid_sha};
use crate::state::Shared;
use axum::Json;
use axum::extract::{Path as AxPath, Query, State};
use drishti_loader::hermes::{self, HermesFile};
use serde::Deserialize;
use serde_json::{Value, json};
use std::path::Path;

/// Most strings returned when the caller asks for them.
const MAX_STRINGS: usize = 4000;

fn read_for(input: &Path, strings: bool, limit: usize) -> Result<HermesFile, String> {
    // An app folder keeps the bundle inside it (iOS `main.jsbundle`).
    let target = crate::attention::app_root(input)
        .and_then(|root| crate::attention::hermes_in_dir(&root, 2).into_iter().next())
        .unwrap_or_else(|| input.to_path_buf());
    if strings {
        return hermes::read_file(&target);
    }
    // Without `strings=1` only the facts and the counts are returned, so a
    // 30 MB bundle is not materialised into a long list.
    let bytes = std::fs::read(&target).map_err(|e| format!("{}: {e}", target.display()))?;
    let mut f = hermes::scan(&bytes, &mut |_| false)?;
    f.strings.truncate(limit.min(1));
    f.notes
        .push("the string table was counted but not listed; ask again with `?strings=1`".into());
    Ok(f)
}

#[derive(Deserialize)]
pub struct GetQ {
    #[serde(default)]
    strings: Option<u8>,
    #[serde(default)]
    limit: Option<usize>,
}

/// `GET /binaries/{sha}/hermes`
pub async fn get(
    State(st): State<Shared>,
    AxPath(sha): AxPath<String>,
    Query(q): Query<GetQ>,
) -> R<Json<Value>> {
    valid_sha(&sha)?;
    crate::api::session(&st, &sha).await?;
    let input = crate::attention::input_of(&st, &sha);
    let strings = q.strings == Some(1);
    let cap = q.limit.unwrap_or(MAX_STRINGS).min(MAX_STRINGS);
    let f = tokio::task::spawn_blocking(move || read_for(&input, strings, cap))
        .await
        .map_err(|e| bad(e.to_string()))?
        .map_err(bad)?;
    let identifiers = f.strings.iter().filter(|s| s.identifier).count();
    Ok(Json(json!({
        "report": f,
        "identifiers_listed": identifiers,
    })))
}
