//! Drishti API server: REST + WebSocket, job scheduler, storage, and the
//! embedded web UI — all in one small process (spec §7.12, §7.13).
#![forbid(unsafe_code)]

pub mod ai;
pub mod api;
pub mod attention;
pub mod bundle;
pub mod claims;
pub mod data;
pub mod emulate;
pub mod engines;
pub mod extra;
pub mod hermes;
pub mod llm;
pub mod lookup;
pub mod mac;
pub mod net;
pub mod origin;
pub mod plain;
pub mod rules;
pub mod search;
pub mod secrets;
pub mod state;
pub mod taint;
pub mod tasks;
pub mod tools;
pub mod uses;
pub mod util;
pub mod verify;
pub mod vet;

use axum::Router;
use axum::extract::{DefaultBodyLimit, Request, State};
use axum::http::{StatusCode, Uri, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use state::{AppState, Shared};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub struct Config {
    pub host: String,
    pub port: u16,
    pub data_dir: PathBuf,
}

/// `~/.drishti` (or `$DRISHTI_DATA`).
pub fn default_data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("DRISHTI_DATA") {
        return PathBuf::from(d);
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".drishti")
}

#[derive(rust_embed::RustEmbed)]
#[folder = "../../web/dist"]
struct Assets;

async fn static_files(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    let path = if path.is_empty() { "index.html" } else { path };
    let (file, name) = match Assets::get(path) {
        Some(f) => (f, path),
        // SPA fallback
        None => match Assets::get("index.html") {
            Some(f) => (f, "index.html"),
            None => return (StatusCode::NOT_FOUND, "UI not built").into_response(),
        },
    };
    let mime = mime_guess::from_path(name).first_or_octet_stream();
    let cache = if name.starts_with("assets/") {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    (
        [
            (header::CONTENT_TYPE, mime.as_ref().to_string()),
            (header::CACHE_CONTROL, cache.to_string()),
        ],
        file.data.into_owned(),
    )
        .into_response()
}

/// Server mode (non-loopback bind) requires `DRISHTI_TOKEN`; requests must
/// send `Authorization: Bearer <token>` (or `?token=` for WebSockets).
async fn auth(State(st): State<Shared>, req: Request, next: Next) -> Response {
    if let Some(tok) = &st.token {
        let hdr = req
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "));
        let qtok = req
            .uri()
            .query()
            .and_then(|q| q.split('&').find_map(|kv| kv.strip_prefix("token=")));
        if hdr != Some(tok.as_str()) && qtok != Some(tok.as_str()) {
            return (StatusCode::UNAUTHORIZED, "missing or invalid token").into_response();
        }
    }
    next.run(req).await
}

pub fn router(st: Shared) -> Router {
    use api::*;
    let v1 = Router::new()
        .route("/health", get(health))
        .route("/engines", get(engines))
        .route("/openapi.json", get(openapi))
        .route(
            "/binaries",
            get(list_binaries)
                .post(upload)
                .layer(DefaultBodyLimit::disable()),
        )
        .route("/binaries/open", post(open_path))
        .route("/binaries/{sha}", get(get_binary))
        .route("/binaries/{sha}/bytes", get(bytes))
        .route("/binaries/{sha}/strings", get(strings))
        .route("/binaries/{sha}/functions", get(functions))
        .route("/binaries/{sha}/functions/{addr}", get(function_detail))
        .route("/binaries/{sha}/functions/{addr}/ir", get(api::function_ir))
        .route("/binaries/{sha}/disasm", get(disasm))
        .route("/binaries/{sha}/xrefs", get(xrefs))
        .route("/binaries/{sha}/callgraph", get(callgraph))
        .route("/binaries/{sha}/resolve", get(resolve))
        .route(
            "/binaries/{sha}/annotations",
            get(list_annotations).post(add_annotation),
        )
        .route(
            "/binaries/{sha}/annotations/{id}",
            patch(patch_annotation).delete(delete_annotation),
        )
        .route("/binaries/{sha}/symbols", get(t_symbols))
        .route("/binaries/{sha}/imports", get(t_imports))
        .route("/binaries/{sha}/exports", get(t_exports))
        .route("/jobs", post(create_job))
        .route("/jobs/{id}", get(get_job).delete(cancel_job))
        .route("/jobs/{id}/events", get(ws_job))
        .route("/events", get(ws_all))
        .route("/settings", get(get_settings).put(put_settings))
        .route("/binaries/{sha}/insights", get(extra::insights))
        .route("/binaries/{sha}/search", get(search::search))
        .route("/search", get(search::search_all))
        .route("/binaries/{sha}/diff", get(extra::diff))
        .route("/binaries/{sha}/report.md", get(extra::report))
        .route("/local/apps", get(extra::local_apps))
        .route("/ai/status", get(ai::status))
        .route("/binaries/{sha}/ai/ask", post(ai::ask))
        .route("/binaries/{sha}/ai/facts", get(ai::facts))
        .route("/binaries/{sha}/ai/claims", post(ai::claims))
        .route("/binaries/{sha}/emulate", post(emulate::post))
        .route("/binaries/{sha}/verify", post(verify::post))
        .route("/binaries/{sha}/ai/task", post(tasks::post))
        .route("/ai/usage", get(tasks::usage))
        .route("/ai/cloud/{id}/models", get(ai::cloud_models_ep))
        .route("/secrets", get(secrets_get))
        .route(
            "/secrets/{id}",
            axum::routing::put(secrets_put).delete(secrets_delete),
        )
        .route("/tools", get(tools::list))
        .route("/tools/{id}/setup", post(tools::setup))
        .route("/binaries/{sha}/tools", get(tools::for_binary))
        .route("/binaries/{sha}/tools/{id}", post(tools::run_on))
        .route(
            "/binaries/{sha}/decompile",
            get(tools::decompile::decompile),
        )
        .route("/binaries/{sha}/compare", get(tools::compare::compare))
        .route("/binaries/{sha}/source", get(tools::source::browse))
        .route("/binaries/{sha}/natives", get(tools::source::natives))
        .route("/binaries/{sha}/lookups", get(lookup::list))
        .route("/binaries/{sha}/lookups/{id}", post(lookup::run))
        .route("/binaries/{sha}/trust", get(extra::trust))
        .route("/binaries/{sha}/vulns", get(extra::vulns))
        .route("/binaries/{sha}/vet", get(vet::get))
        .route("/binaries/{sha}/vet/policy", post(vet::policy))
        .route("/binaries/{sha}/vet.md", get(vet::markdown))
        .route("/binaries/{sha}/sbom.cdx.json", get(vet::sbom))
        .route("/binaries/{sha}/understand", get(attention::understand))
        .route(
            "/binaries/{sha}/understand/classes",
            get(attention::understand_classes),
        )
        .route(
            "/binaries/{sha}/attention/pseudo",
            get(attention::pseudo_ep),
        )
        .route("/binaries/{sha}/attention", get(attention::get))
        .route("/binaries/{sha}/data", get(data::get))
        .route("/binaries/{sha}/rules", get(rules::get))
        .route("/binaries/{sha}/hermes", get(hermes::get))
        .route("/binaries/{sha}/taint", get(taint::get))
        .route(
            "/binaries/{sha}/attention/explain",
            get(attention::explain_ep),
        )
        .route("/binaries/{sha}/attention/class", get(attention::class_ep))
        .route("/binaries/{sha}/attention/uses", get(attention::uses_ep))
        .route("/binaries/{sha}/nl-query", post(extra::nl_query))
        .route("/local/startup", get(mac::startup))
        .route("/local/scan-apps", get(mac::scan_apps))
        .route_layer(middleware::from_fn_with_state(st.clone(), auth));
    Router::new()
        .nest("/api/v1", v1)
        .fallback(static_files)
        .with_state(st)
}

async fn secrets_get(State(st): State<Shared>) -> axum::Json<serde_json::Value> {
    axum::Json(secrets::status(&st))
}

#[derive(serde::Deserialize)]
struct SecretBody {
    value: String,
}

async fn secrets_put(
    State(st): State<Shared>,
    axum::extract::Path(id): axum::extract::Path<String>,
    axum::Json(b): axum::Json<SecretBody>,
) -> Response {
    match secrets::set(&st, &id, Some(&b.value)) {
        Ok(()) => axum::Json(secrets::status(&st)).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

async fn secrets_delete(
    State(st): State<Shared>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    match secrets::set(&st, &id, None) {
        Ok(()) => axum::Json(secrets::status(&st)).into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": e})),
        )
            .into_response(),
    }
}

/// Poll in-place files (local mode) and re-analyse when they change — so
/// rebuilding a binary updates the UI live.
async fn watch_files(st: Shared) {
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    loop {
        tick.tick().await;
        let items: Vec<(String, PathBuf, i64)> = st
            .watched
            .lock()
            .map(|w| {
                w.iter()
                    .map(|(k, (p, m))| (k.clone(), p.clone(), *m))
                    .collect()
            })
            .unwrap_or_default();
        for (sha, path, mtime) in items {
            let Ok(meta) = tokio::fs::metadata(&path).await else {
                continue;
            };
            let m = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64)
                .unwrap_or(0);
            if m == mtime {
                continue;
            }
            // Wait for writers (linkers) to finish.
            tokio::time::sleep(Duration::from_millis(500)).await;
            if let Ok(mut w) = st.watched.lock() {
                w.remove(&sha);
            }
            match api::open_local(&st, path.clone(), true).await {
                Ok(v) => {
                    let new_sha = v
                        .get("binary_id")
                        .and_then(|s| s.as_str())
                        .unwrap_or("")
                        .to_string();
                    st.emit(state::Event {
                        kind: "binary_changed",
                        job_id: v.get("job_id").and_then(|s| s.as_str()).map(str::to_string),
                        sha256: Some(new_sha),
                        status: None,
                        phase: None,
                        functions: None,
                        instructions: None,
                        message: Some(format!("{}|{}", sha, path.display())),
                    });
                }
                Err(_) => tracing::warn!("re-analysis of {} failed", path.display()),
            }
        }
    }
}

pub fn run(cfg: Config) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()))
        .with_target(false)
        .init();
    // Small runtime: 2 async workers; analysis runs on a bounded blocking pool.
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()?;
    rt.block_on(serve(cfg))
}

/// A small runtime for one-shot CLI tool runs (`drishti classes`, etc.).
fn cli_runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    Ok(tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()?)
}

/// CLI entry: Objective-C / Swift class dump of a Mach-O (via radare2),
/// blocking. `arch` selects the slice of a universal binary.
pub fn classes_cli(
    data_dir: &std::path::Path,
    input: &std::path::Path,
    arch: Option<drishti_model::Arch>,
) -> anyhow::Result<tools::classes::ClassDump> {
    let st = state::cli_state(data_dir)?;
    cli_runtime()?
        .block_on(tools::classes::dump(&st, input, arch))
        .map_err(|e| anyhow::anyhow!(e))
}

/// CLI entry: decompile one function at `addr` from a Mach-O (via radare2),
/// blocking. `arch` selects the slice of a universal binary.
pub fn decompile_cli(
    data_dir: &std::path::Path,
    input: &std::path::Path,
    arch: Option<drishti_model::Arch>,
    addr: u64,
) -> anyhow::Result<String> {
    let st = state::cli_state(data_dir)?;
    cli_runtime()?
        .block_on(tools::decompile::radare2_path(&st, input, arch, addr))
        .map_err(|e| anyhow::anyhow!(e))
}

/// CLI entry: decompile an Android/Java app (.apk/.dex/.jar/.class) back to
/// Java source via JADX, blocking.
pub fn source_cli(
    data_dir: &std::path::Path,
    input: &std::path::Path,
) -> anyhow::Result<tools::source::JadxSummary> {
    let st = state::cli_state(data_dir)?;
    cli_runtime()?
        .block_on(tools::source::jadx_path(&st, input))
        .map_err(|e| anyhow::anyhow!(e))
}

/// CLI entry: the attention map of an app (blocking).
pub fn attention_cli(
    data_dir: &std::path::Path,
    input: &std::path::Path,
) -> anyhow::Result<serde_json::Value> {
    let st = state::cli_state(data_dir)?;
    cli_runtime()?
        .block_on(attention::scan_path(&st, input))
        .map_err(|e| anyhow::anyhow!(e))
}

/// CLI entry: the app map — the whole app explained (blocking).
pub fn understand_cli(
    data_dir: &std::path::Path,
    input: &std::path::Path,
) -> anyhow::Result<serde_json::Value> {
    let st = state::cli_state(data_dir)?;
    cli_runtime()?
        .block_on(attention::understand_path(&st, input))
        .map_err(|e| anyhow::anyhow!(e))
}

/// CLI entry: every function that uses a variable or method (blocking).
pub fn uses_cli(
    data_dir: &std::path::Path,
    input: &std::path::Path,
    name: &str,
) -> anyhow::Result<serde_json::Value> {
    let st = state::cli_state(data_dir)?;
    cli_runtime()?
        .block_on(attention::uses_path(&st, input, name))
        .map_err(|e| anyhow::anyhow!(e))
}

/// CLI entry: explain what the ARM64 function at `addr` calculates (blocking).
pub fn explain_cli(
    data_dir: &std::path::Path,
    input: &std::path::Path,
    addr: u64,
) -> anyhow::Result<drishti_disasm::explain::Explanation> {
    let st = state::cli_state(data_dir)?;
    cli_runtime()?
        .block_on(attention::explain_path(&st, input, addr))
        .map_err(|e| anyhow::anyhow!(e))
}

/// CLI entry: explain a Java method of an Android app (blocking). Returns the
/// explanation and the method's source.
pub fn explain_java_cli(
    data_dir: &std::path::Path,
    input: &std::path::Path,
    class: &str,
    method: &str,
) -> anyhow::Result<(drishti_disasm::explain::Explanation, String)> {
    let st = state::cli_state(data_dir)?;
    cli_runtime()?
        .block_on(attention::explain_java(&st, input, class, method))
        .map_err(|e| anyhow::anyhow!(e))
}

/// Open `input` in a CLI state and wait for its analysis; returns the sha.
async fn open_analysed(st: &state::Shared, input: &std::path::Path) -> anyhow::Result<String> {
    let v = api::open_local(st, input.to_path_buf(), true)
        .await
        .map_err(|e| anyhow::anyhow!(e.1))?;
    let sha = v["binary_id"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("open failed"))?
        .to_string();
    let t0 = std::time::Instant::now();
    loop {
        if let Ok(s) = api::session(st, &sha).await
            && s.analysis.is_some()
        {
            return Ok(sha);
        }
        if t0.elapsed() > std::time::Duration::from_secs(600) {
            anyhow::bail!("analysis did not finish in 10 minutes");
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
}

/// CLI/MCP entry: run one AI task (P7.4) on a file (blocking).
pub fn ai_task_cli(
    data_dir: &std::path::Path,
    input: &std::path::Path,
    task: &str,
    addr: Option<u64>,
    selection: Option<String>,
) -> anyhow::Result<serde_json::Value> {
    let st = state::cli_state(data_dir)?;
    cli_runtime()?.block_on(async {
        let sha = open_analysed(&st, input).await?;
        let req = tasks::TaskReq {
            task: task.to_string(),
            addr: addr.map(drishti_model::Addr),
            selection,
            fresh: false,
        };
        tasks::run(&st, &sha, &req)
            .await
            .map_err(|e| anyhow::anyhow!(e.1))
    })
}

/// CLI/MCP entry: one function's code from every decompiler — Drishti's own
/// and each installed external engine (Ghidra, angr, radare2), waiting up to
/// `wait` for engines that run as background tasks — with simple agreement
/// metrics against Drishti's output.
pub fn compare_cli(
    data_dir: &std::path::Path,
    input: &std::path::Path,
    addr: u64,
    wait: std::time::Duration,
) -> anyhow::Result<serde_json::Value> {
    use axum::extract::{Path, Query, State};
    let st = state::cli_state(data_dir)?;
    cli_runtime()?.block_on(async {
        let sha = open_analysed(&st, input).await?;
        let mut out = serde_json::Map::new();
        let t0 = std::time::Instant::now();
        for engine in ["core", "ghidra", "angr", "radare2"] {
            let v = loop {
                let q = tools::decompile::DecompQ {
                    addr: format!("{addr:#x}"),
                    engine: Some(engine.into()),
                };
                let r = tools::decompile::decompile(State(st.clone()), Path(sha.clone()), Query(q))
                    .await
                    .map(|j| j.0)
                    .unwrap_or_else(|e| serde_json::json!({"status": "failed", "message": e.1}));
                let running = matches!(r["status"].as_str(), Some("queued" | "running"));
                if !running || t0.elapsed() > wait {
                    break r;
                }
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            };
            out.insert(engine.to_string(), v);
        }
        // Agreement: which called names each engine's code mentions.
        let names = |code: &str| -> std::collections::BTreeSet<String> {
            let mut s = std::collections::BTreeSet::new();
            let b = code.as_bytes();
            let mut i = 0;
            while i < b.len() {
                if b[i].is_ascii_alphabetic() || b[i] == b'_' {
                    let st = i;
                    while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                        i += 1;
                    }
                    if b.get(i) == Some(&b'(') {
                        let n = code[st..i].trim_start_matches('_').to_string();
                        if !["if", "while", "for", "switch", "return", "sizeof"].contains(&n.as_str()) {
                            s.insert(n);
                        }
                    }
                } else {
                    i += 1;
                }
            }
            s
        };
        let core_calls = out
            .get("core")
            .and_then(|v| v["code"].as_str())
            .map(names)
            .unwrap_or_default();
        let mut summary = Vec::new();
        for (engine, v) in &out {
            let Some(code) = v["code"].as_str() else {
                summary.push(serde_json::json!({"engine": engine, "status": v["status"], "message": v["message"]}));
                continue;
            };
            let calls = names(code);
            let inter = calls.intersection(&core_calls).count();
            let uni = calls.union(&core_calls).count().max(1);
            summary.push(serde_json::json!({
                "engine": engine, "status": v["status"],
                "lines": code.lines().count(),
                "gotos": code.matches("goto ").count(),
                "calls": calls,
                "call_agreement_with_core": inter as f64 / uni as f64,
            }));
        }
        Ok(serde_json::json!({"addr": format!("{addr:#x}"), "summary": summary, "engines": out}))
    })
}

pub async fn serve(cfg: Config) -> anyhow::Result<()> {
    std::fs::create_dir_all(cfg.data_dir.join("blobs"))?;
    let ip: IpAddr = cfg.host.parse().unwrap_or(IpAddr::from([127, 0, 0, 1]));
    let local_mode = ip.is_loopback();
    let token = std::env::var("DRISHTI_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());
    if !local_mode && token.is_none() {
        anyhow::bail!("server mode (binding {ip}) requires DRISHTI_TOKEN to be set");
    }
    let db = state::open_db(&cfg.data_dir.join("drishti.db"))?;
    let (tx, _) = tokio::sync::broadcast::channel(512);
    let slots = std::thread::available_parallelism()
        .map(|n| n.get().clamp(1, 4) / 2)
        .unwrap_or(1)
        .max(1);
    let st: Shared = Arc::new(AppState {
        data_dir: cfg.data_dir.clone(),
        local_mode,
        token,
        upload_limit: std::env::var("DRISHTI_UPLOAD_LIMIT")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(512 * 1024 * 1024),
        db: Mutex::new(db),
        sessions: Mutex::new(Vec::new()),
        session_loads: Mutex::new(HashMap::new()),
        jobs: Mutex::new(HashMap::new()),
        events: tx,
        analysis_slots: tokio::sync::Semaphore::new(slots),
        watched: Mutex::new(HashMap::new()),
        lift_cache: Mutex::new(drishti_disasm::lift::LiftCache::new(
            state::lift_cache_bytes(),
        )),
    });
    // Mark jobs interrupted by a previous shutdown.
    if let Ok(db) = st.db.lock() {
        let _ = db.execute(
            "UPDATE jobs SET status='interrupted' WHERE status IN ('queued','running')",
            [],
        );
    }
    if local_mode {
        tokio::spawn(watch_files(st.clone()));
    }
    let app = router(st);
    let addr = SocketAddr::new(ip, cfg.port);
    let listener = tokio::net::TcpListener::bind(addr).await?;
    println!(
        "Drishti listening on http://{addr}  (data: {})",
        cfg.data_dir.display()
    );
    axum::serve(listener, app)
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await?;
    Ok(())
}
