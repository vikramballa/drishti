//! The claim verifier (spec §7.10, P7.2). An AI answer's structured claims
//! are checked against the analysis, never taken on trust:
//!
//! | claim | checked by |
//! |---|---|
//! | `calls_import`, `calls_function` | the function's call targets |
//! | `references_string` | string cross-references inside the function |
//! | `returns_constant` | emulating the function from several argument states (`drishti-emu`) |
//! | `field_offset` | emulating with a buffer as the pointer argument and recording the offsets read/written |
//! | anything else | `unverified`, shown but clearly marked |
//!
//! Verdicts: **verified** (the evidence agrees), **refuted** (the evidence
//! contradicts it — never auto-applied), **unverified** (nothing decides).

use drishti_disasm::analyze::Analysis;
use drishti_loader::Image;
use drishti_model::StringRef;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

/// One structured claim (the JSON every AI task output carries).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Claim {
    CallsImport {
        function: String,
        import: String,
    },
    CallsFunction {
        function: String,
        target: String,
    },
    ReferencesString {
        function: String,
        value: String,
    },
    ReturnsConstant {
        function: String,
        value: i64,
    },
    FieldOffset {
        function: String,
        /// The pointer argument (0-based); all pointer-sized arguments when
        /// absent.
        #[serde(default)]
        param: Option<usize>,
        offset: u64,
        #[serde(default)]
        size: Option<u64>,
        #[serde(default, rename = "struct")]
        strukt: Option<String>,
        #[serde(default)]
        field: Option<String>,
    },
    /// Free text (`loops_over`, …): shown, never verified.
    #[serde(other)]
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Verified,
    Refuted,
    Unverified,
}

#[derive(Debug, Clone, Serialize)]
pub struct Checked {
    pub claim: Value,
    pub status: Verdict,
    pub reason: String,
}

/// What the verifier reads.
pub struct Ctx<'a> {
    pub img: &'a Image,
    pub analysis: &'a Analysis,
    pub strings: &'a [StringRef],
    /// User/AI renames: address → name.
    pub renames: &'a HashMap<u64, String>,
}

/// Import names compare without the Mach-O underscore, version or
/// `$NOCANCEL` tails, case-insensitively.
fn norm(n: &str) -> String {
    let t = n.trim().trim_start_matches('_');
    t.split(['$', '@']).next().unwrap_or(t).to_ascii_lowercase()
}

impl Ctx<'_> {
    /// A function by address (`0x…`), current name, or original name.
    fn function(&self, f: &str) -> Option<u64> {
        let t = f.trim();
        if let Some(h) = t.strip_prefix("0x")
            && let Ok(a) = u64::from_str_radix(h, 16)
        {
            return self
                .analysis
                .function_at(a)
                .or_else(|| self.analysis.function_containing(a))
                .map(|x| x.entry);
        }
        let n = norm(t);
        if let Some((a, _)) = self.renames.iter().find(|(_, v)| norm(v) == n) {
            return Some(*a);
        }
        self.analysis
            .functions
            .iter()
            .find(|x| norm(&x.name) == n)
            .map(|x| x.entry)
    }

    /// Display name of a call target: import, analysed function, rename.
    fn target_names(&self, t: u64) -> Vec<String> {
        let mut v = Vec::new();
        if let Some(s) = self.img.import_at(t) {
            v.push(norm(s.display_name()));
        }
        if let Some(f) = self.analysis.function_at(t) {
            v.push(norm(&f.name));
        }
        if let Some(r) = self.renames.get(&t) {
            v.push(norm(r));
        }
        v
    }

    pub fn check(&self, raw: &Value) -> Checked {
        let claim: Claim = match serde_json::from_value(raw.clone()) {
            Ok(c) => c,
            Err(e) => {
                return Checked {
                    claim: raw.clone(),
                    status: Verdict::Unverified,
                    reason: format!("not a claim this checker reads: {e}"),
                };
            }
        };
        let (status, reason) = self.verdict(&claim);
        Checked {
            claim: raw.clone(),
            status,
            reason,
        }
    }

    fn verdict(&self, c: &Claim) -> (Verdict, String) {
        use Verdict::*;
        let func = match c {
            Claim::Other => {
                return (
                    Unverified,
                    "A description, not something the analysis can check.".into(),
                );
            }
            Claim::CallsImport { function, .. }
            | Claim::CallsFunction { function, .. }
            | Claim::ReferencesString { function, .. }
            | Claim::ReturnsConstant { function, .. }
            | Claim::FieldOffset { function, .. } => function,
        };
        let Some(entry) = self.function(func) else {
            return (
                Refuted,
                format!("There is no function {func} in this file."),
            );
        };
        let Some(f) = self.analysis.function_at(entry) else {
            return (Unverified, "The function was not analysed.".into());
        };
        match c {
            Claim::CallsImport { import, .. } | Claim::CallsFunction { target: import, .. } => {
                let want = norm(import);
                // A target given by address matches that call target, not
                // just a name.
                let by_addr = import
                    .trim()
                    .strip_prefix("0x")
                    .and_then(|h| u64::from_str_radix(h, 16).ok());
                let hit = f.calls.iter().find(|t| {
                    by_addr.is_some_and(|a| **t == a) || self.target_names(**t).contains(&want)
                });
                match hit {
                    Some(t) => (Verified, format!("{} calls {import} ({t:#x}).", f.name)),
                    None => {
                        let n = f.calls.len();
                        (
                            Refuted,
                            format!("{} makes {n} direct call(s); none is {import}.", f.name),
                        )
                    }
                }
            }
            Claim::ReferencesString { value, .. } => {
                // Strings this function's instructions point at (the
                // analysis' xref table; `strings` is sorted by address).
                let mut refs: Vec<&StringRef> = Vec::new();
                for &(lo, hi) in f.ranges.iter() {
                    for x in self.analysis.xrefs_from(lo, hi) {
                        if let Ok(i) = self.strings.binary_search_by_key(&x.to, |s| s.addr.0)
                            && !refs.iter().any(|r| r.addr.0 == x.to)
                        {
                            refs.push(&self.strings[i]);
                        }
                    }
                }
                match refs.iter().find(|s| s.value.contains(value.as_str())) {
                    Some(s) => (
                        Verified,
                        format!(
                            "{} references \"{}\" at {:#x}.",
                            f.name,
                            clip(&s.value),
                            s.addr.0
                        ),
                    ),
                    None if refs.is_empty() => (
                        Unverified,
                        format!("{} has no string references the analysis can see.", f.name),
                    ),
                    None => (
                        Refuted,
                        format!(
                            "{} references {} string(s); none contains \"{}\".",
                            f.name,
                            refs.len(),
                            clip(value)
                        ),
                    ),
                }
            }
            Claim::ReturnsConstant { value, .. } => self.returns_constant(entry, &f.name, *value),
            Claim::FieldOffset {
                param,
                offset,
                size,
                ..
            } => self.field_offset(entry, &f.name, *param, *offset, *size),
            Claim::Other => unreachable!(),
        }
    }

    /// Emulate from several argument states; every completed run must
    /// return the claimed value.
    fn returns_constant(&self, entry: u64, name: &str, value: i64) -> (Verdict, String) {
        use drishti_emu::{Arg, Limits, Status};
        let Some(mut emu) = drishti_emu::Emu::new(self.img, Some(self.analysis)) else {
            return (
                Verdict::Unverified,
                "No emulator for this architecture.".into(),
            );
        };
        let nparams = drishti_analysis::abi::analyze_abi(self.img, self.analysis, entry)
            .map_or(4, |(_, _, s)| s.params)
            .min(6);
        let limits = Limits {
            max_insns: 2_000_000,
            ..Limits::default()
        };
        let states: Vec<Vec<Arg>> = vec![
            vec![Arg::Int(0); nparams],
            (0..nparams).map(|i| Arg::Int(i as u64 + 1)).collect(),
            (0..nparams)
                .map(|i| Arg::Int(0x7f + 13 * i as u64))
                .collect(),
            vec![Arg::Int(u64::MAX); nparams],
            vec![Arg::Str("drishti".into()); nparams],
            vec![Arg::Buffer(256); nparams],
            (0..nparams)
                .map(|i| Arg::Int((i as u64 + 3) * 1000))
                .collect(),
            vec![Arg::Str("".into()); nparams],
            // Inputs code commonly parses: digits, a request line, a path.
            vec![Arg::Str("8080".into()); nparams],
            vec![Arg::Str("1".into()); nparams],
            vec![Arg::Str("GET /index.html".into()); nparams],
            (0..nparams).map(|i| Arg::Int(2 + i as u64)).collect(),
        ];
        let mut done = 0;
        let mut stops: Vec<String> = Vec::new();
        for args in &states {
            let o = emu.call(entry, args, &limits);
            match (&o.status, o.ret) {
                (Status::Returned, Some(r)) => {
                    done += 1;
                    let same = r == value as u64 || (r as u32) == (value as u32);
                    if !same {
                        return (
                            Verdict::Refuted,
                            format!(
                                "Emulated with arguments {}: {name} returned {} ({r:#x}), not {value}.",
                                show_args(args),
                                r as i64
                            ),
                        );
                    }
                }
                (st, _) => stops.push(stop_reason(st)),
            }
        }
        if done >= 2 {
            (
                Verdict::Verified,
                format!(
                    "{done} of {} emulated runs returned {value}; none returned anything else.",
                    states.len()
                ),
            )
        } else {
            stops.dedup();
            (
                Verdict::Unverified,
                format!(
                    "Emulation could not finish enough runs ({done} returned): {}.",
                    stops.join("; ")
                ),
            )
        }
    }

    /// Emulate with a zeroed buffer as the pointer argument(s) and look for
    /// an access at the claimed offset.
    fn field_offset(
        &self,
        entry: u64,
        name: &str,
        param: Option<usize>,
        offset: u64,
        size: Option<u64>,
    ) -> (Verdict, String) {
        use drishti_emu::{Arg, Limits, Status};
        let Some(mut emu) = drishti_emu::Emu::new(self.img, Some(self.analysis)) else {
            return (
                Verdict::Unverified,
                "No emulator for this architecture.".into(),
            );
        };
        let nparams = drishti_analysis::abi::analyze_abi(self.img, self.analysis, entry)
            .map_or(4, |(_, _, s)| s.params)
            .clamp(1, 6);
        let args: Vec<Arg> = (0..nparams)
            .map(|i| {
                // The claimed argument gets a large zeroed buffer; the others
                // small readable ones, so a string or pointer argument does
                // not fault before the fields are reached.
                if param.is_none_or(|p| p == i) {
                    Arg::Buffer(4096)
                } else {
                    Arg::Buffer(64)
                }
            })
            .collect();
        let limits = Limits {
            max_insns: 2_000_000,
            ..Limits::default()
        };
        let o = emu.call(entry, &args, &limits);
        let at: Vec<_> = o
            .arg_accesses
            .iter()
            .filter(|a| param.is_none_or(|p| p == a.arg) && a.offset == offset)
            .collect();
        let finished = matches!(o.status, Status::Returned);
        match (
            at.iter().find(|a| size.is_none_or(|s| s == a.size)),
            at.first(),
        ) {
            (Some(a), _) => (
                Verdict::Verified,
                format!(
                    "Emulated: {name} {} {} byte(s) at offset {offset:#x} of argument {}.",
                    if a.write { "writes" } else { "reads" },
                    a.size,
                    a.arg + 1
                ),
            ),
            (None, Some(a)) => (
                Verdict::Refuted,
                format!(
                    "Emulated: {name} accesses offset {offset:#x} as {} byte(s), not {}.",
                    a.size,
                    size.unwrap_or(0)
                ),
            ),
            (None, None) => {
                let seen: Vec<String> = o
                    .arg_accesses
                    .iter()
                    .take(8)
                    .map(|a| format!("{:#x}/{}", a.offset, a.size))
                    .collect();
                (
                    Verdict::Unverified,
                    format!(
                        "Not observed on the path emulated ({}){}.",
                        if finished {
                            "the function returned".to_string()
                        } else {
                            stop_reason(&o.status)
                        },
                        if seen.is_empty() {
                            String::new()
                        } else {
                            format!("; offsets seen: {}", seen.join(", "))
                        }
                    ),
                )
            }
        }
    }
}

fn stop_reason(s: &drishti_emu::Status) -> String {
    use drishti_emu::Status::*;
    match s {
        Returned => "returned".into(),
        Exited { via, .. } => format!("it exits via {via}"),
        UnknownImport { name, .. } => format!("it calls {name}, which the emulator does not model"),
        Unsupported { what, .. } => format!("an instruction the IR does not model ({what})"),
        Fault { addr, .. } => format!("it touches unmapped memory ({addr:#x})"),
        InsnLimit => "instruction limit".into(),
        MemLimit => "memory limit".into(),
        Timeout => "time limit".into(),
    }
}

fn show_args(a: &[drishti_emu::Arg]) -> String {
    let v: Vec<String> = a
        .iter()
        .map(|x| match x {
            drishti_emu::Arg::Int(v) => format!("{}", *v as i64),
            drishti_emu::Arg::Str(s) => format!("\"{s}\""),
            drishti_emu::Arg::Bytes(b) => format!("<{} bytes>", b.len()),
            drishti_emu::Arg::Buffer(n) => format!("<buffer {n}>"),
        })
        .collect();
    format!("({})", v.join(", "))
}

fn clip(s: &str) -> String {
    if s.chars().count() > 60 {
        format!("{}…", s.chars().take(60).collect::<String>())
    } else {
        s.to_string()
    }
}

// ---------------------------------------------------------------- HTTP

use crate::api::{R, bad, session, valid_sha};
use crate::state::Shared;
use axum::Json;
use axum::extract::{Path, State};

#[derive(Deserialize)]
pub struct VerifyReq {
    pub claims: Vec<Value>,
}

/// `POST /binaries/{sha}/verify {claims: [...]}` → each with its verdict.
pub async fn post(
    State(st): State<Shared>,
    Path(sha): Path<String>,
    Json(req): Json<VerifyReq>,
) -> R<Json<Value>> {
    valid_sha(&sha)?;
    if req.claims.len() > 64 {
        return Err(bad("at most 64 claims at a time"));
    }
    let s = session(&st, &sha).await?;
    let renames = st.renames(&sha);
    let out = tokio::task::spawn_blocking(move || -> Result<Vec<Checked>, String> {
        let img = s.image.as_deref().ok_or("not a native binary")?;
        let a = s
            .analysis
            .as_ref()
            .ok_or("the file has not been analysed")?;
        let ctx = Ctx {
            img,
            analysis: a,
            strings: &s.strings,
            renames: &renames,
        };
        Ok(req.claims.iter().map(|c| ctx.check(c)).collect())
    })
    .await
    .map_err(|e| bad(e.to_string()))?
    .map_err(bad)?;
    Ok(Json(serde_json::json!({ "claims": out })))
}
