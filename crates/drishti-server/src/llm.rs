//! Provider abstraction for AI *tasks* (spec §7.10, P7.3): one
//! non-streaming completion call, the same for every provider, with token
//! usage and cost.
//!
//! * **Local** — Ollama (`/api/chat`) or any OpenAI-compatible server
//!   (`/v1/chat/completions`: llama.cpp, vLLM, LM Studio) on the address in
//!   Settings → AI.
//! * **Cloud** — Anthropic (Messages API) and the OpenAI-compatible clouds in
//!   `ai::CLOUDS`, with the person's own key (sent through curl's stdin,
//!   never on a command line — `net.rs`).
//! * **Null** — AI turned off (`ai.enabled = false`) or nothing reachable:
//!   every task reports "AI is off" and every non-AI feature is unaffected.
//!
//! Which provider a file may use is decided by `ai::route` (private files
//! never go to a cloud). Usage is recorded per run in `ai_usage`; cost comes
//! from a per-model price table (dollars per million tokens), local models
//! cost nothing, unknown cloud models are recorded with tokens and no cost.

use crate::ai::{self, Route};
use crate::state::Shared;
use serde::Serialize;
use serde_json::{Value, json};
use std::time::Duration;

/// Longest a task completion may take.
const TASK_SECS: u64 = 300;

/// What a completion returned.
#[derive(Debug, Clone, Serialize)]
pub struct Completion {
    pub text: String,
    pub model: String,
    /// `ollama`, `openai-compatible`, or the cloud id (`anthropic`, …).
    pub provider: String,
    /// `local`, `remote` (a non-loopback local-protocol server) or `cloud`.
    pub location: &'static str,
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cost_usd: Option<f64>,
}

/// The provider a task on file `sha` would use, or why there is none.
pub async fn provider(st: &Shared, sha: &str) -> Result<Route, String> {
    ai::route(st, sha).await.map_err(|e| e.1)
}

/// Dollars per million (input, output) tokens. A setting
/// `ai.price.<model>` = `"in,out"` overrides the built-in table (prices of
/// the Claude models as published; other clouds are configured by the user).
pub fn price(st: &Shared, model: &str) -> Option<(f64, f64)> {
    if let Some(p) = ai::setting_str(st, &format!("ai.price.{model}"))
        && let Some((a, b)) = p.split_once(',')
        && let (Ok(a), Ok(b)) = (a.trim().parse(), b.trim().parse())
    {
        return Some((a, b));
    }
    let m = model.rsplit('/').next().unwrap_or(model);
    Some(match m {
        "claude-opus-5-5" => (4.0, 20.0),
        "claude-sonnet-5-5" => (2.0, 10.0),
        "claude-haiku-5-5" => (0.10, 0.50),
        "claude-fable-5-2" => (8.0, 40.0),
        "claude-opus-5" | "claude-opus-4-8" | "claude-opus-4-7" | "claude-opus-4-6" => (5.0, 25.0),
        "claude-sonnet-5" => (2.0, 10.0),
        "claude-sonnet-4-6" => (3.0, 15.0),
        "claude-haiku-4-5" => (1.0, 5.0),
        _ => return None,
    })
}

/// One completion. `json` asks the provider for a JSON object where it can
/// enforce one (Ollama `format`, OpenAI `response_format`); the caller
/// still validates.
pub async fn complete(
    st: &Shared,
    route: &Route,
    system: &str,
    user: &str,
    json_out: bool,
    max_tokens: u32,
) -> Result<Completion, String> {
    match route {
        Route::Local { cfg, model } => {
            let ollama = cfg.provider == "ollama";
            let messages = json!([
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ]);
            let (path, mut body) = if ollama {
                (
                    "/api/chat",
                    json!({"model": model, "messages": messages, "stream": false, "keep_alive": "15m",
                           "think": false,
                           "options": {"temperature": 0.1, "num_ctx": 12288, "num_predict": max_tokens}}),
                )
            } else {
                (
                    "/v1/chat/completions",
                    json!({"model": model, "messages": messages, "stream": false,
                           "temperature": 0.1, "max_tokens": max_tokens}),
                )
            };
            if json_out {
                if ollama {
                    body["format"] = json!("json");
                } else {
                    body["response_format"] = json!({"type": "json_object"});
                }
            }
            let resp = tokio::time::timeout(
                Duration::from_secs(TASK_SECS),
                ai::send(&cfg.url, "POST", path, Some(body)),
            )
            .await
            .map_err(|_| "the AI server took too long".to_string())??;
            let status = resp.status();
            let b = ai::read_all(resp, 4 << 20).await;
            let v: Value = serde_json::from_slice(&b).map_err(|_| {
                format!(
                    "AI server answered {status} with something that is not JSON: {}",
                    String::from_utf8_lossy(&b)
                        .chars()
                        .take(200)
                        .collect::<String>()
                )
            })?;
            if !status.is_success() {
                let msg = v["error"]
                    .as_str()
                    .or_else(|| v["error"]["message"].as_str())
                    .unwrap_or("error");
                return Err(format!("AI server error ({status}): {msg}"));
            }
            let (text, inp, out) = if ollama {
                (
                    v["message"]["content"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                    v["prompt_eval_count"].as_u64().unwrap_or(0),
                    v["eval_count"].as_u64().unwrap_or(0),
                )
            } else {
                (
                    v["choices"][0]["message"]["content"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                    v["usage"]["prompt_tokens"].as_u64().unwrap_or(0),
                    v["usage"]["completion_tokens"].as_u64().unwrap_or(0),
                )
            };
            let local = ai::is_loopback(&cfg.url) && !ai::is_cloud_model(model);
            let cost = if local {
                Some(0.0)
            } else {
                price(st, model).map(|(a, b)| (inp as f64 * a + out as f64 * b) / 1e6)
            };
            Ok(Completion {
                text: strip_think(&text),
                model: model.clone(),
                provider: if ollama {
                    "ollama"
                } else {
                    "openai-compatible"
                }
                .into(),
                location: if local { "local" } else { "remote" },
                input_tokens: inp,
                output_tokens: out,
                cost_usd: cost,
            })
        }
        Route::Cloud { c, model, key } => {
            let req = if c.anthropic {
                // No `temperature`: newer API versions reject sampling
                // parameters; the model's defaults are used.
                crate::net::HttpReq::post(
                    c.url,
                    "application/json",
                    json!({"model": model, "max_tokens": max_tokens, "system": system,
                           "messages": [{"role": "user", "content": user}]})
                    .to_string(),
                )
                .header(format!("x-api-key: {key}"))
                .header("anthropic-version: 2023-06-01")
            } else {
                let mut body = json!({"model": model, "temperature": 0.1, "max_tokens": max_tokens,
                    "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]});
                if json_out {
                    body["response_format"] = json!({"type": "json_object"});
                }
                let mut r = crate::net::HttpReq::post(c.url, "application/json", body.to_string())
                    .header(format!("Authorization: Bearer {key}"));
                if c.id == "openrouter" {
                    r = r.header("X-Title: Drishti");
                }
                r
            };
            let req = crate::net::HttpReq {
                timeout: Duration::from_secs(TASK_SECS),
                ..req
            };
            let (status, b) = crate::net::fetch(req, 4 << 20)
                .await
                .map_err(|e| format!("{}: {e}", c.name))?;
            if !(200..300).contains(&status) {
                return Err(ai::cloud_http_error(c, status, &b));
            }
            let v: Value = serde_json::from_slice(&b)
                .map_err(|_| format!("{} answered with something that is not JSON", c.name))?;
            let (text, inp, out) = if c.anthropic {
                if v["stop_reason"] == "refusal" {
                    return Err(format!("{} declined this request.", c.name));
                }
                let text: String = v["content"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter(|b| b["type"] == "text")
                            .filter_map(|b| b["text"].as_str())
                            .collect::<Vec<_>>()
                            .join("")
                    })
                    .unwrap_or_default();
                (
                    text,
                    v["usage"]["input_tokens"].as_u64().unwrap_or(0),
                    v["usage"]["output_tokens"].as_u64().unwrap_or(0),
                )
            } else {
                (
                    v["choices"][0]["message"]["content"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                    v["usage"]["prompt_tokens"].as_u64().unwrap_or(0),
                    v["usage"]["completion_tokens"].as_u64().unwrap_or(0),
                )
            };
            Ok(Completion {
                text: strip_think(&text),
                model: model.clone(),
                provider: c.id.to_string(),
                location: "cloud",
                input_tokens: inp,
                output_tokens: out,
                cost_usd: price(st, model).map(|(a, b)| (inp as f64 * a + out as f64 * b) / 1e6),
            })
        }
    }
}

/// Reasoning models wrap their thinking in `<think>…</think>`; tasks want
/// the answer only.
fn strip_think(s: &str) -> String {
    match (s.find("<think>"), s.find("</think>")) {
        (Some(a), Some(b)) if b > a => format!("{}{}", &s[..a], &s[b + 8..]).trim().to_string(),
        _ => s.trim().to_string(),
    }
}

/// Record one run's usage (a cache hit is recorded with `cached = 1`).
pub fn record(st: &Shared, task: &str, c: &Completion, cached: bool) {
    if let Ok(db) = st.db.lock() {
        let _ = db.execute(
            "INSERT INTO ai_usage (task, model, provider, input_tokens, output_tokens, cost_usd, cached, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                task,
                c.model,
                c.provider,
                if cached { 0 } else { c.input_tokens as i64 },
                if cached { 0 } else { c.output_tokens as i64 },
                if cached { Some(0.0) } else { c.cost_usd },
                cached as i64,
                crate::util::now()
            ],
        );
    }
}

/// Totals for Settings: runs, tokens and dollars, overall and per model.
pub fn totals(st: &Shared) -> Value {
    let Ok(db) = st.db.lock() else {
        return json!({});
    };
    let mut per = Vec::new();
    if let Ok(mut q) = db.prepare(
        "SELECT model, provider, COUNT(*), SUM(cached), SUM(input_tokens), SUM(output_tokens),
                SUM(cost_usd), SUM(cost_usd IS NULL AND cached = 0)
         FROM ai_usage GROUP BY model, provider ORDER BY SUM(input_tokens + output_tokens) DESC",
    ) && let Ok(rows) = q.query_map([], |r| {
        Ok(json!({
            "model": r.get::<_, String>(0)?,
            "provider": r.get::<_, String>(1)?,
            "runs": r.get::<_, i64>(2)?,
            "cached": r.get::<_, i64>(3)?,
            "input_tokens": r.get::<_, i64>(4)?,
            "output_tokens": r.get::<_, i64>(5)?,
            "cost_usd": r.get::<_, Option<f64>>(6)?,
            "unpriced_runs": r.get::<_, i64>(7)?,
        }))
    }) {
        per.extend(rows.flatten());
    }
    let sum = |k: &str| per.iter().filter_map(|v| v[k].as_f64()).sum::<f64>();
    json!({
        "runs": sum("runs"), "cached": sum("cached"),
        "input_tokens": sum("input_tokens"), "output_tokens": sum("output_tokens"),
        "cost_usd": sum("cost_usd"), "by_model": per,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thinking_is_stripped() {
        assert_eq!(strip_think("<think>hmm</think>\n{\"a\":1}"), "{\"a\":1}");
        assert_eq!(strip_think(" plain "), "plain");
    }
}
