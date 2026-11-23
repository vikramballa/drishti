//! **Rules, thresholds and weights** — the numbers an app compares against and
//! scales by, pulled out of the code in plain words.
//!
//! The attention map finds the engagement mechanics; this finds the *knobs*:
//! the limit a value is checked against ("if watch time is more than 30"),
//! the weight a score is multiplied by, the ratio that decides a ranking.
//! It walks every function with the same symbolic interpreter `explain` uses
//! and keeps the comparison and scaling steps, each tied to the function and
//! address it lives in, so a claim can be checked.
//!
//! Limits come from the instructions, so this is what the *client* applies. A
//! value a server sends at runtime is not visible here — the report says so.

use crate::analyze::Analysis;
use crate::explain::{self, Hints};
use drishti_loader::Image;
use drishti_loader::objc::Names;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Most functions walked in one report.
pub const MAX_FUNCTIONS: usize = 4000;
/// Most rules kept (the walk stops collecting past this).
pub const MAX_RULES: usize = 2000;
/// Functions larger than this many instructions are skipped: their symbolic
/// walk is slow and they are usually compiler-generated bulk, not one rule.
pub const MAX_FUNC_INSNS: u32 = 6000;

/// One rule: a comparison against a limit, or a scaling step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    /// `threshold`, `weight`, `ratio`, `percent` or `comparison`.
    pub kind: String,
    /// The constant compared against or scaled by, when there is one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<String>,
    /// The step in plain words.
    pub what: String,
    /// The condition it runs under, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub when: Option<String>,
    /// The step as code (`compare(x, 30)`).
    pub code: String,
    /// The function it lives in.
    pub func: String,
    /// The function's entry address.
    pub entry: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesReport {
    pub rules: Vec<Rule>,
    /// How many rules of each kind, most common first.
    pub counts: Vec<(String, usize)>,
    pub functions_scanned: usize,
    /// Functions skipped for being very large (their rules are not listed).
    pub functions_skipped: usize,
    /// The walk stopped before covering every function (cap or time budget).
    pub truncated: bool,
    pub note: String,
}

fn numbers(code: &str) -> Vec<String> {
    let b = code.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() {
            let start = i;
            if b[i] == b'0' && i + 1 < b.len() && (b[i + 1] | 0x20) == b'x' {
                i += 2;
                while i < b.len() && b[i].is_ascii_hexdigit() {
                    i += 1;
                }
            } else {
                while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
                    i += 1;
                }
            }
            out.push(code[start..i].to_string());
        } else {
            i += 1;
        }
    }
    out
}

fn kind_of(step_kind: &str, tags: &[&str]) -> Option<&'static str> {
    if tags.contains(&"threshold") {
        Some("threshold")
    } else if tags.contains(&"weight") {
        Some("weight")
    } else if tags.contains(&"ratio") {
        Some("ratio")
    } else if tags.contains(&"percent") {
        Some("percent")
    } else if step_kind == "compare" {
        Some("comparison")
    } else {
        None
    }
}

fn rank(kind: &str) -> usize {
    match kind {
        "threshold" => 0,
        "weight" => 1,
        "ratio" => 2,
        "percent" => 3,
        _ => 4,
    }
}

/// Pull the rules out of the functions of `analysis`, in address order.
///
/// `names` resolves symbols for the explanations; `Hints::default()` is fine
/// when no class metadata is available. The walk stops at `cap` functions, at
/// [`MAX_RULES`] rules, or when `budget` runs out, and says so in
/// [`RulesReport::truncated`]. Functions over [`MAX_FUNC_INSNS`] instructions
/// are skipped and counted.
pub fn extract(
    img: &Image,
    analysis: &Analysis,
    names: &Names,
    cap: usize,
    budget: std::time::Duration,
) -> RulesReport {
    let cap = cap.clamp(1, MAX_FUNCTIONS);
    let start = std::time::Instant::now();
    let hints = Hints::default();
    let mut rules: Vec<Rule> = Vec::new();
    let mut seen: BTreeSet<(u64, String)> = BTreeSet::new();
    let mut scanned = 0usize;
    let mut skipped = 0usize;
    let mut truncated = false;
    for f in analysis.functions.iter() {
        if f.is_thunk || f.insns == 0 {
            continue;
        }
        if f.insns > MAX_FUNC_INSNS {
            skipped += 1;
            continue;
        }
        if scanned >= cap || start.elapsed() >= budget || rules.len() >= MAX_RULES {
            truncated = true;
            break;
        }
        scanned += 1;
        let Ok(exp) = explain::explain(img, names, &hints, f.entry, Some(analysis)) else {
            continue;
        };
        let func = exp.name.clone().unwrap_or_else(|| f.name.to_string());
        for s in &exp.steps {
            let Some(kind) = kind_of(s.kind, &s.tags) else {
                continue;
            };
            if !seen.insert((f.entry, s.code.clone())) {
                continue;
            }
            let nums = numbers(&s.code);
            rules.push(Rule {
                kind: kind.to_string(),
                limit: nums.last().cloned(),
                what: s.plain.clone(),
                when: s.when.clone(),
                code: s.code.clone(),
                func: func.clone(),
                entry: f.entry,
            });
            if rules.len() >= MAX_RULES {
                break;
            }
        }
    }
    rules.sort_by(|a, b| {
        rank(&a.kind)
            .cmp(&rank(&b.kind))
            .then(a.func.cmp(&b.func))
            .then(a.entry.cmp(&b.entry))
    });
    let mut counts: Vec<(String, usize)> = Vec::new();
    for r in &rules {
        match counts.iter_mut().find(|(k, _)| *k == r.kind) {
            Some((_, n)) => *n += 1,
            None => counts.push((r.kind.clone(), 1)),
        }
    }
    counts.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    RulesReport {
        note: "These are the limits and weights the app's own code applies, read from the instructions. A value the server sends at runtime is not visible here; use `drishti explain` on a listed function to see how a rule is used.".into(),
        rules,
        counts,
        functions_scanned: scanned,
        functions_skipped: skipped,
        truncated,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_finds_decimals_hex_and_skips_names() {
        assert_eq!(numbers("compare(self._t, 30)"), vec!["30"]);
        assert_eq!(numbers("compare(x, 0x1e)"), vec!["0x1e"]);
        assert_eq!(numbers("compare(a, b)"), Vec::<String>::new());
        assert_eq!(numbers("multiples(score, 0.4)"), vec!["0.4"]);
    }

    #[test]
    fn kind_priority_prefers_threshold() {
        assert_eq!(
            kind_of("compare", &["threshold", "time"]),
            Some("threshold")
        );
        assert_eq!(kind_of("compute", &["weight"]), Some("weight"));
        assert_eq!(kind_of("compare", &[]), Some("comparison"));
        assert_eq!(kind_of("write", &["counter"]), None);
    }
}
