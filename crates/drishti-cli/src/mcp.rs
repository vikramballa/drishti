//! MCP server over stdio (`drishti mcp`): lets LLM agents such as Claude
//! Code inspect binaries with the core engine. JSON-RPC 2.0, one message
//! per line. Runs fully in-process; nothing is executed or uploaded.

use anyhow::{Context, Result, anyhow};
use drishti_disasm::{Analysis, Options, analyze};
use drishti_loader::{Blob, Image};
use drishti_model::{Addr, StringRef};
use serde_json::{Value, json};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

struct Loaded {
    blob: Arc<Blob>,
    img: Image,
    analysis: Analysis,
    strings: Vec<StringRef>,
    sha: String,
    name: String,
}

struct Server {
    data_dir: PathBuf,
    cache: Vec<(String, Loaded)>,
}

fn tool(name: &str, desc: &str, props: Value, required: &[&str]) -> Value {
    json!({"name": name, "description": desc, "inputSchema": {"type": "object", "properties": props, "required": required}})
}

fn tools() -> Value {
    let path = json!({"type": "string", "description": "Absolute path to the binary (or a macOS .app bundle)"});
    let addr = json!({"type": "string", "description": "Virtual address in hex, e.g. 0x100003f20"});
    json!([
        tool(
            "document_report",
            "Where a file came from and whether it is safe, for any file (not just programs): for PDFs the producing software, device, author, dates and time zone, edit history, revisions, signatures (signer and issuer), links, attachments and risky features (scripts, auto-actions, launches); for files on this Mac also the download URL, app and time recorded by macOS.",
            json!({"path": {"type": "string", "description": "Absolute path to the file"}}),
            &["path"]
        ),
        tool(
            "open_binary",
            "Load and analyse a binary. Returns a plain-language summary, file facts, security hardening, detected behaviours and findings. Call this first.",
            json!({"path": path}),
            &["path"]
        ),
        tool(
            "list_functions",
            "List functions (name, address, size, blocks, callers). The filter is a query: bare words match the name or address; `calls:malloc`, `callers:main`, `str:password`, `refs:kSecClass`, `name:/^sub_/`, `size>200`, `blocks>=10`, `callers=0`, `complexity>20`, `is:thunk|leaf|unreferenced|recursive|named|renamed|noreturn`, `section:__text`; `-term` negates; terms are ANDed.",
            json!({"path": path, "filter": {"type": "string", "description": "Query, e.g. `calls:SecItemCopyMatching -is:thunk size>100`"}, "sort": {"type": "string", "enum": ["addr", "size", "callers", "complexity"]}, "limit": {"type": "integer", "default": 100}}),
            &["path"]
        ),
        tool(
            "function",
            "Full disassembly of the function at (or containing) an address, grouped by basic block, with callers, callees and referenced strings.",
            json!({"path": path, "addr": addr}),
            &["path", "addr"]
        ),
        tool(
            "decompile",
            "C pseudocode for the function at (or containing) an address, from Drishti's own decompiler (in-process; no Ghidra/Java/Python needed): recovered types and prototype, if/while/switch structure, string literals, library-call names. Also returns metrics (lines, gotos, casts). `name` may be given instead of `addr`.",
            json!({"path": path, "addr": addr, "name": {"type": "string", "description": "Function name, e.g. main"}}),
            &["path"]
        ),
        tool(
            "file_info",
            "Format, architecture, entry point, sections (with permissions and entropy), import/export/symbol counts, whether it is stripped, and the number of functions found.",
            json!({"path": path}),
            &["path"]
        ),
        tool(
            "xrefs_from",
            "What the code at an address (or the whole function containing it, with `function: true`) refers to: call targets, jumps, data and string addresses.",
            json!({"path": path, "addr": addr, "function": {"type": "boolean", "default": true}}),
            &["path", "addr"]
        ),
        tool(
            "compare_engines",
            "One function decompiled by every engine — Drishti's own and each installed external engine (Ghidra, angr, radare2) — with lines, gotos, the calls each mentions and their agreement with Drishti's output. External engines run sandboxed; waits up to `wait_s` (default 120) for them.",
            json!({"path": path, "addr": addr, "wait_s": {"type": "integer", "default": 120}}),
            &["path", "addr"]
        ),
        tool(
            "verify_claim",
            "Check structured claims against the program: calls_import / calls_function (call targets), references_string (string xrefs), returns_constant (by emulating from several argument states), field_offset (by emulating with a buffer argument). Each comes back verified, refuted or unverified with the evidence.",
            json!({"path": path, "claims": {"type": "array", "items": {"type": "object"}, "description": "e.g. {\"type\": \"calls_import\", \"function\": \"0x100003f20\", \"import\": \"connect\"}"}}),
            &["path", "claims"]
        ),
        tool(
            "ai_task",
            "Ask the configured AI model (Settings → AI; local Ollama by default) for one of: name_function, name_variables, summarize_function, explain_selection (give `selection`), suggest_types, triage_report. The answer comes with its claims already verified; a proposed function name is filed as a pending AI annotation. Cached by (prompt, input, model).",
            json!({"path": path, "task": {"type": "string"}, "addr": addr, "selection": {"type": "string"}}),
            &["path", "task"]
        ),
        tool(
            "emulate",
            "Run one function on Drishti's IR interpreter (never natively) with the given arguments and report what it returns, the calls it makes (C-library imports are modelled; an unmodelled import stops the run and is named) and what it prints. Arguments: integers (443, \"0x1f\", -1) or strings (\"\\\"8080\\\"\" — a quoted string is passed as a pointer to a copy). Limits: max_insns (default 10,000,000), 256 MB, 30 s.",
            json!({"path": path, "addr": addr, "name": {"type": "string", "description": "Function name, e.g. parse_port"},
                   "args": {"type": "array", "items": {"type": ["string", "integer"]}},
                   "max_insns": {"type": "integer"}}),
            &["path"]
        ),
        tool(
            "disassemble",
            "Disassemble `count` instructions starting at an address.",
            json!({"path": path, "addr": addr, "count": {"type": "integer", "default": 40}}),
            &["path", "addr"]
        ),
        tool(
            "xrefs_to",
            "Code locations that reference an address (function, import, string or data).",
            json!({"path": path, "addr": addr}),
            &["path", "addr"]
        ),
        tool(
            "strings",
            "Strings in the binary with the functions that reference them.",
            json!({"path": path, "filter": {"type": "string"}, "limit": {"type": "integer", "default": 100}}),
            &["path"]
        ),
        tool(
            "imports",
            "Imported functions with library and capability.",
            json!({"path": path, "filter": {"type": "string"}}),
            &["path"]
        ),
        tool(
            "search_bytes",
            "Search the raw file. Modes: `text` (case-insensitive, UTF-8 and UTF-16LE by default), `hex` (YARA-style: `48 8b ?? 05`, nibbles `4?`, jumps `[2-4]`, alternatives `( 90 | cc )`, not-byte `~00`), `regex` (over raw bytes: `.` is any byte, `\\x00` a byte), `number` (`0xdeadbeef`, `-1`, `3.14`: every width that fits, file byte order). Returns offset, address, section, kind and the matched text.",
            json!({"path": path,
                "mode": {"type": "string", "enum": ["text", "hex", "regex", "number"], "default": "text"},
                "query": {"type": "string"},
                "case_sensitive": {"type": "boolean", "default": false},
                "encodings": {"type": "string", "description": "text mode: comma list of utf8, utf16le, utf16be"},
                "width": {"type": "integer", "enum": [8, 16, 32, 64], "description": "number mode: only this width"},
                "endian": {"type": "string", "enum": ["file", "le", "be", "both"]},
                "scope": {"type": "string", "description": "all (default), code, data, or a section name such as __cstring or .rdata"},
                "limit": {"type": "integer", "default": 100},
                "hex": {"type": "string", "description": "shorthand for mode=hex"},
                "text": {"type": "string", "description": "shorthand for mode=text"}}),
            &["path"]
        ),
        tool(
            "search_code",
            "Find instruction patterns in the disassembly of every function (or one). `*` matches anything; `;` separates consecutive instructions, e.g. `mov edi, *; call *malloc` or `xor *, 0x5a`. Lines include resolved call targets, so `call *SecItemCopyMatching` works. Set regex=true for regular expressions per instruction.",
            json!({"path": path, "pattern": {"type": "string"},
                "regex": {"type": "boolean", "default": false},
                "case_sensitive": {"type": "boolean", "default": false},
                "addr": {"type": "string", "description": "only the function containing this address"},
                "limit": {"type": "integer", "default": 100}}),
            &["path", "pattern"]
        ),
        tool(
            "triage",
            "Autonomous triage briefing: one executive summary combining the file verdict, what it can do (behaviours), indicators (URLs/IPs/paths), security hardening and the count of potential weak spots. Run this to orient before anything else.",
            json!({"path": path}),
            &["path"]
        ),
        tool(
            "find_vulns",
            "Static vulnerability audit (reachability): finds where untrusted input (recv/read/fread/getenv/…) can reach a dangerous operation (system/exec/strcpy/sprintf/memcpy/format strings/dlopen) through the call graph. Each result has a confidence level and a call path. Reachability only — it does not prove exploitability.",
            json!({"path": path, "min_confidence": {"type": "string", "enum": ["low", "medium", "high"], "default": "low"}, "limit": {"type": "integer", "default": 100}}),
            &["path"]
        ),
        tool(
            "attention_map",
            "Attention map of an app (.app, Mach-O, .ipa, .apk/.xapk, .dex): finds the classes, functions, variables and text that implement engagement mechanics (endless feed, autoplay, prefetching the next item, pull-to-refresh, notifications, badges, streaks, disappearing content, social feedback) and attention measurement (time spent, watch time, on-screen impressions, scroll signals, behaviour logging), plus remote experiments and ranking. Starts with a verdict (none/low/some/high) from core mechanics; each mechanic has a confidence (clear/likely/weak); ambiguous words count only next to content words, and names inside libraries not about engagement (WebRTC, Sparkle, Firebase sign-in…) are set aside and listed. Each item has a class/method and (native) an address for explain_function.",
            json!({"path": {"type": "string", "description": "Absolute path to the app (.app folder, Mach-O, .ipa, .apk, .xapk, .dex)"}, "only": {"type": "string", "description": "Only mechanics whose id/title contains this, e.g. watch, autoplay, time_spent"}, "limit": {"type": "integer", "default": 15, "description": "Evidence items per mechanic"}}),
            &["path"]
        ),
        tool(
            "data_inventory",
            "What can this app learn about your device? Every privacy-relevant input its code can reach — battery & charging state, screen, motion, clipboard, location, contacts, photos, camera, microphone, Bluetooth, the advertising ID, hardware identifiers, installed apps, usage stats, network & SIM details — each marked declared (an Info.plist usage key or Android permission) and reachable (an API import, Objective-C selector, class, string literal or Dalvik method reference names it), with the names behind it. A source reachable in code but not declared, where the platform expects a declaration, is the flag. Evidence is by name: it means the code can read the signal, not that it is switched on or sent anywhere.",
            json!({"path": {"type": "string", "description": "Absolute path to the app (.app folder, Mach-O, .ipa, .apk, .xapk, .dex)"}, "only": {"type": "string", "description": "Only a group (device-state, identity, sensors, personal-data, app-context) or a source id (battery, location, …)"}}),
            &["path"]
        ),
        tool(
            "hermes_bundle",
            "Read a React Native Hermes bytecode bundle (index.android.bundle, main.jsbundle, .hbc): the bytecode version, source hash, and the full string table — analytics event names, remote-config keys, URLs, and every function, property and module identifier the JavaScript uses, each marked as an identifier or a literal. On a stripped, R8-obfuscated or App Store-encrypted app this bundle is often the only readable surface left. Works on the bundle itself, or on a file that contains one (.app, .ipa, .apk/.xapk, .zip) since the bundle is found by its magic bytes. Nothing is executed.",
            json!({"path": {"type": "string", "description": "Absolute path to the bundle, or an app/archive containing one (.app, .ipa, .apk, .xapk, .zip, .bundle, .jsbundle, .hbc)"}}),
            &["path"]
        ),
        tool(
            "rules_table",
            "The limits and weights an app's own code compares against and scales by, in plain words — the numbers behind ranking, timers and gates (e.g. 'if watch time is more than 30', 'score * 0.4'). Each rule names the function it lives in and its address. Reads ARM64 machine code (a Mach-O or a .app's main executable). A value the server sends at runtime is not visible here.",
            json!({"path": {"type": "string", "description": "Absolute path to the app (.app folder or Mach-O)"}, "only": {"type": "string", "description": "Keep rules whose kind, function or text contains this"}}),
            &["path"]
        ),
        tool(
            "taint_flows",
            "Prove that untrusted input reaches a dangerous call: interpret the lifted IR (AArch64 or x86-64, using the file's calling convention: AAPCS64, System V or Windows x64) of every function that calls a risky API (system, strcpy, memcpy, dlopen, ...) and follow the value from a source (read, recv, getenv, ...) into it, naming the exact argument that carries the bytes, both addresses, and the function each call is in. The value is followed across calls too: an argument carries into the callee's parameter and a return value back to the caller. A flow through an indirect call (objc_msgSend, a function pointer) stops there. ARM64 and x86-64 machine code (Mach-O, ELF, PE); calls through import thunks and IAT slots are resolved.",
            json!({"path": {"type": "string", "description": "Absolute path to the app (.app folder or Mach-O)"}, "only": {"type": "string", "description": "Keep flows whose function, source or sink contains this"}}),
            &["path"]
        ),
        tool(
            "ssa_form",
            "The dataflow behind a function, as SSA (single-assignment form): for each ARM64 function it computes dominators, natural loops, φ nodes where values merge, then runs constant propagation and dead-code elimination — and verifies that every use is dominated by its single definition. Reports per-function block/value/φ/loop counts, what the passes folded or removed, and any verifier complaint. Use it to check the analysis is sound on a binary.",
            json!({"path": {"type": "string", "description": "Absolute path to the app (.app folder or Mach-O)"}, "only": {"type": "string", "description": "Keep functions whose name contains this"}, "show": {"type": "boolean", "description": "Also return the SSA form of the matching functions"}, "limit": {"type": "integer", "description": "Most functions to build (default 300)"}}),
            &["path"]
        ),
        tool(
            "vet_app",
            "Security & privacy review of an app (.app folder, .ipa, Mach-O, .apk/.xapk) mapped to OWASP MASVS v2: App Transport Security / cleartext traffic, weak crypto and randomness, hard-coded secrets (masked), debug builds, risky entitlements, hardened runtime, exported Android components, WebView bridges, biometric checks, advertising ID and trackers, Apple privacy manifest vs the required-reason APIs the code uses. Returns score/grade, findings with evidence and fixes, components (SBOM), permissions, endpoints, and an integrity digest. Optional `policy` (JSON object: fail_on, min_score, deny_findings, waive_findings, deny_components, deny_tracking_sdks, deny_permissions, deny_endpoints) gives pass/fail.",
            json!({"path": {"type": "string", "description": "Absolute path to the app"}, "policy": {"type": "object", "description": "Optional organisation policy"}, "format": {"type": "string", "enum": ["json", "markdown"], "default": "markdown"}}),
            &["path"]
        ),
        tool(
            "sbom",
            "Software bill of materials of an app as CycloneDX 1.5 JSON: embedded frameworks/dylibs/.so files with versions and SHA-256, and libraries linked in statically (recognised by class names), each with its purpose and whether it tracks users.",
            json!({"path": {"type": "string", "description": "Absolute path to the app"}}),
            &["path"]
        ),
        tool(
            "explain_function",
            "What does this function calculate? Walks one ARM64 function (by address, in a Mach-O or an app's main executable) or one Java method of an Android app (java = 'com.pkg.Class.method') and explains in plain words what it reads, works out (e.g. elapsed time = now − lastActivityTime), compares against which limits, stores and reports — with a step-by-step walk-through tied to addresses/lines. Inner functions and blocks it hands work to are followed.",
            json!({"path": path, "addr": addr, "java": {"type": "string", "description": "Java method as CLASS.METHOD (Android apps)"}}),
            &["path"]
        ),
        tool(
            "find_uses",
            "Who uses this? Every function in an app that reads or changes a variable, or calls a method — each with the steps where it does so, in plain words and under which condition (e.g. 'If `now - self._lastActivityTime` is more than 30: self._currentSessionStartTime = now'). Native names: Class._ivar, Class.property, -[Class selector], 0xADDR; Android: com.pkg.Class.member. Blocks and inner functions are attributed to the method that creates them.",
            json!({"path": path, "name": {"type": "string", "description": "Variable or method, e.g. WATimeSpentMonitor._lastActivityTime or com.example.Feed.mWatchTimeMs"}}),
            &["path", "name"]
        ),
        tool(
            "nl_query",
            "Ask for functions in plain English (e.g. 'functions that process JSON and write to disk', 'large functions that run shell commands'). Translates to Drishti's function-query language, shows the query it used, and returns the matches.",
            json!({"path": path, "question": {"type": "string"}, "limit": {"type": "integer", "default": 100}}),
            &["path", "question"]
        ),
        tool(
            "rename",
            "Rename a function (saved as a user annotation, visible in the Drishti UI).",
            json!({"path": path, "addr": addr, "name": {"type": "string"}}),
            &["path", "addr", "name"]
        ),
        tool(
            "comment",
            "Attach a comment to an address.",
            json!({"path": path, "addr": addr, "text": {"type": "string"}}),
            &["path", "addr", "text"]
        ),
    ])
}

fn resolve(p: &str) -> PathBuf {
    let path = PathBuf::from(p);
    if path.is_dir() {
        if let Some(stem) = path.file_stem() {
            let c = path.join("Contents/MacOS").join(stem);
            if c.is_file() {
                return c;
            }
        }
        if let Ok(mut rd) = std::fs::read_dir(path.join("Contents/MacOS"))
            && let Some(Ok(e)) = rd.next()
        {
            return e.path();
        }
    }
    path
}

impl Server {
    fn load(&mut self, path: &str) -> Result<&Loaded> {
        if let Some(i) = self.cache.iter().position(|(p, _)| p == path) {
            let e = self.cache.remove(i);
            self.cache.insert(0, e);
            return Ok(&self.cache[0].1);
        }
        let real = resolve(path);
        let blob = drishti_loader::open(&real)
            .with_context(|| format!("cannot open {}", real.display()))?;
        let img = drishti_loader::load_image(blob.clone(), None).map_err(|e| anyhow!("{e}"))?;
        let sha = drishti_loader::util::sha256_hex(blob.as_ref().as_ref());
        // Shared with the server: a binary analysed once (by either) reopens instantly.
        let cache = self.data_dir.join("cache").join(format!(
            "{}.bin",
            drishti_disasm::cache::cache_key(&sha, &Options::default())
        ));
        let analysis = match drishti_disasm::cache::load(&cache) {
            Some(a) => a,
            None => {
                let a = analyze(&img, &Options::default(), &|_| {}, &AtomicBool::new(false))
                    .map_err(|e| anyhow!("{e}"))?;
                let _ = drishti_disasm::cache::store(&cache, &a);
                a
            }
        };
        let mut strings = drishti_loader::strings(&blob, Some(&img), 4, 300_000);
        strings.sort_by_key(|s| s.addr);
        let name = real
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.cache.insert(
            0,
            (
                path.to_string(),
                Loaded {
                    blob,
                    img,
                    analysis,
                    strings,
                    sha,
                    name,
                },
            ),
        );
        self.cache.truncate(2);
        Ok(&self.cache[0].1)
    }

    fn call(&mut self, name: &str, a: &Value) -> Result<String> {
        let path = a
            .get("path")
            .and_then(Value::as_str)
            .context("missing `path`")?
            .to_string();
        if name == "document_report" {
            let p = std::path::Path::new(&path);
            let blob = drishti_loader::open(p)?;
            let bytes: &[u8] = blob.as_ref().as_ref();
            let doc = (drishti_loader::detect(bytes).format == drishti_model::Format::Pdf)
                .then(|| drishti_loader::pdf::analyze(bytes));
            let origin = drishti_server::origin::file_origin(p);
            return Ok(serde_json::to_string_pretty(
                &json!({"document": doc, "origin": origin, "format": drishti_loader::detect(bytes).format}),
            )?);
        }
        if name == "ssa_form" {
            let l = self.load(&path)?;
            let only = a.get("only").and_then(Value::as_str).map(str::to_lowercase);
            let show = a.get("show").and_then(Value::as_bool).unwrap_or(false);
            let limit = a.get("limit").and_then(Value::as_u64).unwrap_or(300) as usize;
            let mut out = String::new();
            let (mut scanned, mut problems) = (0usize, 0usize);
            for f in &l.analysis.functions {
                if f.is_thunk || f.insns == 0 || f.insns > 6000 {
                    continue;
                }
                if only
                    .as_ref()
                    .is_some_and(|o| !f.name.to_lowercase().contains(o.as_str()))
                {
                    continue;
                }
                if scanned >= limit {
                    break;
                }
                scanned += 1;
                let Some((sf, s)) =
                    drishti_analysis::analyze_function(&l.img, &l.analysis, f.entry)
                else {
                    continue;
                };
                problems += s.errors.len();
                out += &format!(
                    "{} {:#x}: {} blocks, {} values, {} φ, {} loops, folded {}, removed {}\n",
                    s.name, s.entry, s.blocks, s.values, s.phis, s.loops, s.folded, s.removed
                );
                for e in &s.errors {
                    out += &format!("  ! {e}\n");
                }
                if show {
                    out += &sf.text();
                }
            }
            out += &format!("\n{scanned} function(s), {problems} verifier problem(s).\n");
            return Ok(out);
        }
        if name == "vet_app" || name == "sbom" {
            use drishti_bundle::vet;
            let r = vet::vet(std::path::Path::new(&path)).map_err(|e| anyhow::anyhow!(e))?;
            if name == "sbom" {
                return Ok(serde_json::to_string_pretty(&vet::cyclonedx(&r))?);
            }
            let pr = match a.get("policy") {
                Some(p) if p.is_object() => Some(vet::apply(
                    &serde_json::from_value::<vet::Policy>(p.clone()).context("invalid policy")?,
                    &r,
                )),
                _ => None,
            };
            if a.get("format").and_then(Value::as_str) == Some("json") {
                let mut v = serde_json::to_value(&r)?;
                if let Some(p) = &pr {
                    v["policy"] = serde_json::to_value(p)?;
                }
                return Ok(serde_json::to_string_pretty(&v)?);
            }
            return Ok(vet::markdown(&r, pr.as_ref()));
        }
        if name == "attention_map" {
            let r = drishti_server::attention_cli(&self.data_dir, std::path::Path::new(&path))?;
            let only = a.get("only").and_then(Value::as_str).map(str::to_lowercase);
            let lim = a
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(15)
                .min(200) as usize;
            let mut out = format!("{}\n", r["headline"].as_str().unwrap_or(""));
            for p in r["verdict"]["points"].as_array().into_iter().flatten() {
                out += &format!("- {}\n", p.as_str().unwrap_or(""));
            }
            for g in r["groups"].as_array().into_iter().flatten() {
                for m in g["mechanics"].as_array().into_iter().flatten() {
                    let id = m["id"].as_str().unwrap_or("");
                    let title = m["title"].as_str().unwrap_or("");
                    if only.as_ref().is_some_and(|o| {
                        !id.contains(o.as_str()) && !title.to_lowercase().contains(o.as_str())
                    }) {
                        continue;
                    }
                    out += &format!(
                        "\n## {title} [{id}] — {}, {} places ({})\n{}\nWhy: {}\n",
                        m["confidence"].as_str().unwrap_or(""),
                        m["count"],
                        g["title"].as_str().unwrap_or(""),
                        m["what"].as_str().unwrap_or(""),
                        m["why"].as_str().unwrap_or("")
                    );
                    for e in m["evidence"].as_array().into_iter().flatten().take(lim) {
                        let mut line = format!("  - {}: ", e["kind"].as_str().unwrap_or(""));
                        if let Some(o) = e["owner"].as_str() {
                            line += &format!("{o} :: ");
                        }
                        line += e["name"].as_str().unwrap_or("");
                        if let Some(mm) = e["method"].as_str() {
                            line += &format!(" (used in {mm})");
                        }
                        if let Some(ad) = e["addr"].as_u64() {
                            line += &format!(" @ {ad:#x}");
                        }
                        if let Some(f) = e["file"].as_u64().filter(|f| *f > 0)
                            && let Some(fp) = r["files"][f as usize]["path"].as_str()
                        {
                            line += &format!(" [{fp}]");
                        }
                        out += &line;
                        out += "\n";
                    }
                }
            }
            for f in r["files"].as_array().into_iter().flatten() {
                if let Some(n) = f["note"].as_str() {
                    out += &format!("\nnote: {}: {n}", f["path"].as_str().unwrap_or(""));
                }
            }
            for n in r["notes"].as_array().into_iter().flatten() {
                out += &format!("\nnote: {}", n.as_str().unwrap_or(""));
            }
            return Ok(out);
        }
        if name == "data_inventory" {
            let r = drishti_bundle::sources::inventory(std::path::Path::new(&path))
                .map_err(|e| anyhow!(e))?;
            let reachable = r.sources.iter().filter(|s| s.reachable).count();
            let declared = r.sources.iter().filter(|s| s.declared).count();
            let mut out = format!(
                "{} [{}] - {} source(s) reachable in code, {} declared\n",
                r.app, r.platform, reachable, declared
            );
            if !r.undeclared.is_empty() {
                out += &format!(
                    "! reachable in code but not declared (where a declaration is expected): {}\n",
                    r.undeclared.join(", ")
                );
            }
            if !r.declared_unused.is_empty() {
                out += &format!(
                    "- declared but no matching code: {}\n",
                    r.declared_unused.join(", ")
                );
            }
            for s in &r.sources {
                let mark = if s.undeclared() { "!" } else { "-" };
                let state = match (s.declared, s.reachable) {
                    (true, true) => format!("declared, in code ({} hit(s))", s.hits),
                    (true, false) => "declared, no matching code".to_string(),
                    (false, true) => format!("in code ({} hit(s)), not declared", s.hits),
                    (false, false) => String::new(),
                };
                out += &format!(
                    "{mark} {} [{}] - {state}\n    {}\n",
                    s.title, s.group, s.what
                );
                for e in s.evidence.iter().take(6) {
                    out += &format!("    . {}: {}\n", e.kind, e.text);
                }
            }
            out += &format!("\n{}", r.note);
            for n in &r.notes {
                out += &format!("\nnote: {n}");
            }
            return Ok(out);
        }
        if name == "hermes_bundle" {
            let f = drishti_loader::hermes::read_file(std::path::Path::new(&path))
                .map_err(|e| anyhow!(e))?;
            let mut out = format!(
                "React Native, Hermes bytecode v{}: {} function(s), {} string(s) ({} identifiers), source hash {}\n",
                f.version, f.function_count, f.string_count, f.identifier_count, f.source_hash
            );
            for s in f.strings.iter().take(200) {
                out += &format!("{} {}\n", if s.identifier { "#" } else { "-" }, s.value);
            }
            if f.functions_named {
                out += "\nfunctions: ";
                let names: Vec<String> = f
                    .functions
                    .iter()
                    .filter_map(|f| f.name.clone())
                    .take(60)
                    .collect();
                out += &format!("{}\n", names.join(", "));
            }
            if !f.modules.is_empty() {
                out += "\nmodules: ";
                let m: Vec<String> = f.modules.iter().map(|m| m.name.clone()).take(40).collect();
                out += &format!("{}\n", m.join(", "));
            }
            if f.strings.len() > 200 {
                out += &format!("… {} more strings\n", f.strings.len() - 200);
            }
            for n in &f.notes {
                out += &format!("note: {n}\n");
            }
            return Ok(out);
        }
        if name == "rules_table" {
            let l = self.load(&path)?;
            let only = a.get("only").and_then(Value::as_str).map(str::to_lowercase);
            let names = drishti_loader::objc::Names::new(&l.img);
            let r = drishti_disasm::rules::extract(
                &l.img,
                &l.analysis,
                &names,
                drishti_disasm::rules::MAX_FUNCTIONS,
                std::time::Duration::from_secs(6),
            );
            let mut out = format!(
                "{} rule(s) in {} function(s){}\n",
                r.rules.len(),
                r.functions_scanned,
                if r.truncated { " (partial)" } else { "" }
            );
            if !r.counts.is_empty() {
                let c: Vec<String> = r.counts.iter().map(|(k, n)| format!("{n} {k}")).collect();
                out += &format!("{}\n", c.join(" · "));
            }
            for x in &r.rules {
                if only.as_ref().is_some_and(|o| {
                    !x.kind.contains(o.as_str())
                        && !x.func.to_lowercase().contains(o.as_str())
                        && !x.what.to_lowercase().contains(o.as_str())
                }) {
                    continue;
                }
                let lim = x
                    .limit
                    .as_deref()
                    .map(|l| format!(" [{l}]"))
                    .unwrap_or_default();
                out += &format!("- {}{} ({}, {:#x})\n", x.what, lim, x.func, x.entry);
                out += &format!("    {}\n", x.code);
            }
            out += &format!("\n{}", r.note);
            return Ok(out);
        }
        if name == "taint_flows" {
            let l = self.load(&path)?;
            let only = a.get("only").and_then(Value::as_str).map(str::to_lowercase);
            let r = drishti_disasm::taint::interprocedural(
                &l.img,
                &l.analysis,
                drishti_disasm::taint::MAX_FUNCTIONS,
                std::time::Duration::from_secs(6),
            );
            let mut out = format!(
                "{} proven flow(s) in {} function(s) of {} read{}\n",
                r.flows.len(),
                r.functions_with_flow,
                r.functions_scanned,
                if r.truncated { " (partial)" } else { "" }
            );
            for f in &r.flows {
                if only.as_ref().is_some_and(|o| {
                    !f.func.to_lowercase().contains(o.as_str())
                        && !f.source_api.to_lowercase().contains(o.as_str())
                        && !f.sink_api.to_lowercase().contains(o.as_str())
                }) {
                    continue;
                }
                out += &format!(
                    "- {} (arg {}) <- {} in {} ({:#x}); source {:#x} -> sink {:#x}\n",
                    f.sink_api,
                    f.arg + 1,
                    f.source_api,
                    f.source_func,
                    f.entry,
                    f.source_addr,
                    f.sink_addr
                );
            }
            out += &format!("\n{}", r.note);
            return Ok(out);
        }
        if name == "find_uses" {
            let n = a
                .get("name")
                .and_then(Value::as_str)
                .context("give `name` (Class._ivar, -[Class sel], com.x.Class.member)")?;
            let v = drishti_server::uses_cli(&self.data_dir, std::path::Path::new(&path), n)?;
            return Ok(serde_json::to_string_pretty(&v)?);
        }
        if name == "explain_function" {
            let p = std::path::Path::new(&path);
            if let Some(j) = a.get("java").and_then(Value::as_str) {
                let (class, method) = j.rsplit_once('.').context("java wants CLASS.METHOD")?;
                let (e, src) = drishti_server::explain_java_cli(&self.data_dir, p, class, method)?;
                return Ok(serde_json::to_string_pretty(
                    &json!({"explanation": e, "source": src}),
                )?);
            }
            let ad = a
                .get("addr")
                .and_then(Value::as_str)
                .and_then(Addr::parse)
                .context("give `addr` (native) or `java` (Android)")?
                .0;
            let e = drishti_server::explain_cli(&self.data_dir, p, ad)?;
            return Ok(serde_json::to_string_pretty(&e)?);
        }
        let data_dir = self.data_dir.clone();
        let opt_addr = a
            .get("addr")
            .and_then(Value::as_str)
            .and_then(Addr::parse)
            .map(|x| x.0);
        if name == "compare_engines" {
            let at = opt_addr.context("missing or invalid `addr`")?;
            let wait = a
                .get("wait_s")
                .and_then(Value::as_u64)
                .unwrap_or(120)
                .min(900);
            let v = drishti_server::compare_cli(
                &data_dir,
                &resolve(&path),
                at,
                std::time::Duration::from_secs(wait),
            )?;
            return Ok(serde_json::to_string_pretty(&v)?);
        }
        if name == "ai_task" {
            let task = a
                .get("task")
                .and_then(Value::as_str)
                .context("missing `task`")?;
            let sel = a
                .get("selection")
                .and_then(Value::as_str)
                .map(str::to_string);
            let v = drishti_server::ai_task_cli(&data_dir, &resolve(&path), task, opt_addr, sel)?;
            return Ok(serde_json::to_string_pretty(&v)?);
        }
        let addr = || -> Result<u64> {
            a.get("addr")
                .and_then(Value::as_str)
                .and_then(Addr::parse)
                .map(|x| x.0)
                .context("missing or invalid `addr`")
        };
        let filter = a
            .get("filter")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_lowercase();
        let limit = a
            .get("limit")
            .and_then(Value::as_u64)
            .unwrap_or(100)
            .min(2000) as usize;
        let l = self.load(&path)?;
        let renames = drishti_server::state::renames_offline(&data_dir, &l.sha);
        let fname = |e: u64| {
            renames
                .get(&e)
                .cloned()
                .or_else(|| l.analysis.function_at(e).map(|f| f.name.to_string()))
        };
        let namer = |t: u64| -> Option<String> {
            fname(t)
                .or_else(|| l.img.import_at(t).map(|s| s.display_name().to_string()))
                .or_else(|| {
                    l.strings
                        .binary_search_by_key(&Addr(t), |s| s.addr)
                        .ok()
                        .map(|i| {
                            format!(
                                "{:?}",
                                l.strings[i].value.chars().take(60).collect::<String>()
                            )
                        })
                })
        };
        let line = |i: &drishti_model::Instruction| {
            format!(
                "{}  {:<8} {}{}",
                i.addr,
                i.mnemonic,
                i.operands,
                i.comment
                    .as_ref()
                    .map(|c| format!("  ; {c}"))
                    .unwrap_or_default()
            )
        };
        Ok(match name {
            "open_binary" => {
                let info = drishti_loader::file_info(&l.blob, &l.name, Some(&l.img));
                let (hard, sig) = drishti_loader::insights::hardening(&l.img);
                let beh = drishti_disasm::insights::behaviors(&l.img, Some(&l.analysis));
                let summary = drishti_disasm::insights::summary(
                    &info,
                    Some(&l.img),
                    sig.as_ref(),
                    &beh,
                    Some(l.analysis.functions.len()),
                );
                let mut findings = drishti_loader::triage::findings(&l.img);
                findings.extend(drishti_loader::insights::crypto_constants(&l.img));
                let iocs = drishti_loader::insights::iocs(&l.strings);
                serde_json::to_string_pretty(&json!({
                    "summary": summary, "sha256": l.sha, "format": info.format, "arch": info.arch, "platform": info.platform,
                    "entry_point": info.entry_point, "functions": l.analysis.functions.len(), "imports": l.img.imports.len(), "strings": l.strings.len(),
                    "libraries": l.img.libraries.iter().take(40).collect::<Vec<_>>(),
                    "hardening": hard, "signing": sig,
                    "behaviors": beh.iter().map(|b| json!({"name": b.name, "severity": b.severity, "apis": b.apis, "functions": b.functions.iter().take(8).collect::<Vec<_>>()})).collect::<Vec<_>>(),
                    "findings": findings.iter().map(|f| json!({"title": f.title, "addrs": f.addrs})).collect::<Vec<_>>(),
                    "indicators": iocs.iter().take(60).map(|i| format!("{}: {}", i.kind, i.value)).collect::<Vec<_>>(),
                }))?
            }
            "list_functions" => {
                let fq = drishti_disasm::search::FnQuery::parse(
                    a.get("filter").and_then(Value::as_str).unwrap_or(""),
                )
                .map_err(|e| anyhow!(e))?;
                let is_renamed = |e: u64| renames.contains_key(&e);
                let cx = drishti_disasm::search::FnCtx {
                    analysis: &l.analysis,
                    image: Some(&l.img),
                    strings: &l.strings,
                    name_of: &namer,
                    is_renamed: &is_renamed,
                };
                let mut v: Vec<_> = l
                    .analysis
                    .functions
                    .iter()
                    .filter(|f| {
                        fq.is_empty() || fq.matches(f, &fname(f.entry).unwrap_or_default(), &cx)
                    })
                    .collect();
                match a.get("sort").and_then(Value::as_str) {
                    Some("size") => v.sort_by_key(|f| std::cmp::Reverse(f.size)),
                    Some("callers") => v.sort_by_key(|f| std::cmp::Reverse(f.called_by.len())),
                    Some("complexity") => v.sort_by_key(|f| std::cmp::Reverse(f.cyclomatic())),
                    _ => {}
                }
                let total = v.len();
                let mut s = format!(
                    "{total} functions{}\naddress  size  blocks  callers  name\n",
                    if total > limit {
                        format!(" (showing {limit})")
                    } else {
                        String::new()
                    }
                );
                for f in v.into_iter().take(limit) {
                    s += &format!(
                        "{}  {}  {}  {}  {}{}\n",
                        Addr(f.entry),
                        f.size,
                        f.nblocks,
                        f.called_by.len(),
                        fname(f.entry).unwrap_or_default(),
                        if f.is_thunk { " [import thunk]" } else { "" }
                    );
                }
                s
            }
            "function" => {
                let at = addr()?;
                let f = l
                    .analysis
                    .function_at(at)
                    .or_else(|| l.analysis.function_containing(at))
                    .context("no function at that address")?;
                let cfg = l.analysis.cfg(&l.img, f.entry).unwrap_or_default();
                let mut s = format!(
                    "function {} at {} — {} bytes, {} blocks, cyclomatic complexity {}\n",
                    fname(f.entry).unwrap_or_default(),
                    Addr(f.entry),
                    f.size,
                    cfg.len(),
                    f.cyclomatic()
                );
                s += &format!(
                    "callers: {}\n",
                    f.called_by
                        .iter()
                        .take(30)
                        .map(|&c| namer(c).unwrap_or_else(|| Addr(c).to_string()))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                s += &format!(
                    "calls: {}\n\n",
                    f.calls
                        .iter()
                        .take(60)
                        .map(|&c| namer(c).unwrap_or_else(|| Addr(c).to_string()))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                let mut budget = 3000usize;
                for b in &cfg {
                    s += &format!("block {}:\n", Addr(b.start));
                    let n = (b.insns as usize).min(budget);
                    budget -= n;
                    for i in drishti_disasm::disasm(&l.img, b.start, n, &namer)
                        .iter()
                        .filter(|i| i.addr.0 < b.end)
                    {
                        s += &format!("  {}\n", line(i));
                    }
                    if !b.succs.is_empty() {
                        s += &format!(
                            "  -> {}\n",
                            b.succs
                                .iter()
                                .map(|(t, k)| format!("{k:?} {}", Addr(*t)))
                                .collect::<Vec<_>>()
                                .join(", ")
                        );
                    }
                    if budget == 0 {
                        s += "… truncated (function too large)\n";
                        break;
                    }
                }
                s
            }
            "decompile" => {
                let entry = match a.get("name").and_then(Value::as_str) {
                    Some(n) if a.get("addr").is_none() => {
                        let n = n.trim_start_matches('_');
                        l.analysis
                            .functions
                            .iter()
                            .find(|f| f.name.trim_start_matches('_') == n)
                            .map(|f| f.entry)
                            .with_context(|| format!("no function named {n}"))?
                    }
                    _ => {
                        let at = addr()?;
                        l.analysis
                            .function_at(at)
                            .or_else(|| l.analysis.function_containing(at))
                            .context("no function at that address")?
                            .entry
                    }
                };
                let o = drishti_decompile::decompile(&l.img, &l.analysis, entry)
                    .map_err(|e| anyhow!(e))?;
                let mut s = o.code.clone();
                s += &format!(
                    "\n// {} lines, {} gotos, {} casts, {} variables, {} blocks\n",
                    o.metrics.lines,
                    o.metrics.gotos,
                    o.metrics.casts,
                    o.metrics.variables,
                    o.metrics.blocks
                );
                for w in &o.warnings {
                    s += &format!("// warning: {w}\n");
                }
                s
            }
            "file_info" => {
                let img = &l.img;
                let sections: Vec<Value> = img
                    .sections
                    .iter()
                    .map(|s| json!({"name": s.name, "addr": Addr(s.vaddr.0), "size": s.vsize, "perms": s.perms, "entropy": s.entropy}))
                    .collect();
                serde_json::to_string_pretty(&json!({
                    "file": l.name, "sha256": l.sha, "size": l.blob.as_ref().as_ref().len(),
                    "format": img.format, "arch": img.arch, "bits": img.bits, "platform": img.platform,
                    "entry_point": img.entry.map(Addr), "image_base": Addr(img.image_base),
                    "stripped": img.is_stripped,
                    "imports": img.imports.len(), "exports": img.exports.len(), "symbols": img.symbols.len(),
                    "functions": l.analysis.functions.len(), "strings": l.strings.len(),
                    "sections": sections,
                }))?
            }
            "xrefs_from" => {
                let at = addr()?;
                let whole = a.get("function").and_then(Value::as_bool).unwrap_or(true);
                let ranges: Vec<(u64, u64)> = match l
                    .analysis
                    .function_containing(at)
                    .or_else(|| l.analysis.function_at(at))
                {
                    Some(f) if whole => f.ranges.to_vec(),
                    _ => vec![(at, at + 16)],
                };
                let mut s = String::new();
                let mut n = 0;
                for (lo, hi) in ranges {
                    for x in l.analysis.xrefs_from(lo, hi) {
                        n += 1;
                        if n > 400 {
                            continue;
                        }
                        let what = namer(x.to)
                            .or_else(|| {
                                l.strings
                                    .binary_search_by_key(&x.to, |s| s.addr.0)
                                    .ok()
                                    .map(|i| {
                                        format!(
                                            "\"{}\"",
                                            l.strings[i].value.chars().take(80).collect::<String>()
                                        )
                                    })
                            })
                            .unwrap_or_default();
                        s += &format!("{} → {}  {:?}  {what}\n", Addr(x.from), Addr(x.to), x.kind);
                    }
                }
                format!("{n} reference(s) from {}\n{s}", Addr(at))
            }
            "verify_claim" => {
                let claims = a
                    .get("claims")
                    .and_then(Value::as_array)
                    .context("`claims` must be an array")?;
                let renames = drishti_server::state::renames_offline(&data_dir, &l.sha);
                let ctx = drishti_server::verify::Ctx {
                    img: &l.img,
                    analysis: &l.analysis,
                    strings: &l.strings,
                    renames: &renames,
                };
                let out: Vec<_> = claims.iter().take(64).map(|c| ctx.check(c)).collect();
                serde_json::to_string_pretty(&out)?
            }
            "emulate" => {
                let entry = match a.get("name").and_then(Value::as_str) {
                    Some(n) if a.get("addr").is_none() => {
                        let n = n.trim_start_matches('_');
                        l.analysis
                            .functions
                            .iter()
                            .find(|f| f.name.trim_start_matches('_') == n)
                            .map(|f| f.entry)
                            .with_context(|| format!("no function named {n}"))?
                    }
                    _ => addr()?,
                };
                let args: Vec<drishti_emu::Arg> = a
                    .get("args")
                    .and_then(Value::as_array)
                    .map(|v| {
                        v.iter()
                            .map(|x| match x {
                                Value::Number(n) => n
                                    .as_i64()
                                    .map(|i| drishti_emu::Arg::Int(i as u64))
                                    .or_else(|| n.as_u64().map(drishti_emu::Arg::Int))
                                    .context("bad number"),
                                Value::String(t) => {
                                    drishti_emu::Arg::parse(t).context("bad argument")
                                }
                                _ => Err(anyhow!("arguments are numbers or strings")),
                            })
                            .collect::<Result<Vec<_>>>()
                    })
                    .transpose()?
                    .unwrap_or_default();
                let mut limits = drishti_emu::Limits::default();
                if let Some(n) = a.get("max_insns").and_then(Value::as_u64) {
                    limits.max_insns = n.min(limits.max_insns);
                }
                let mut emu = drishti_emu::Emu::new(&l.img, Some(&l.analysis))
                    .context("no emulator for this architecture")?;
                serde_json::to_string_pretty(&emu.call(entry, &args, &limits))?
            }
            "disassemble" => {
                let count = a
                    .get("count")
                    .and_then(Value::as_u64)
                    .unwrap_or(40)
                    .min(1000) as usize;
                drishti_disasm::disasm(&l.img, addr()?, count, &namer)
                    .iter()
                    .map(line)
                    .collect::<Vec<_>>()
                    .join("\n")
            }
            "xrefs_to" => {
                let at = addr()?;
                let x = l.analysis.xrefs_to(at);
                let mut s = format!(
                    "{} references to {} ({})\n",
                    x.len(),
                    Addr(at),
                    namer(at).unwrap_or_default()
                );
                for r in x.iter().take(300) {
                    let f = l.analysis.function_containing(r.from);
                    s += &format!(
                        "{}  {:?}  in {}\n",
                        Addr(r.from),
                        r.kind,
                        f.and_then(|f| fname(f.entry)).unwrap_or_else(|| "?".into())
                    );
                }
                s
            }
            "strings" => {
                let v: Vec<_> = l
                    .strings
                    .iter()
                    .filter(|s| filter.is_empty() || s.value.to_lowercase().contains(&filter))
                    .collect();
                let mut s = format!(
                    "{} strings{}\n",
                    v.len(),
                    if v.len() > limit {
                        format!(" (showing {limit})")
                    } else {
                        String::new()
                    }
                );
                for x in v.into_iter().take(limit) {
                    let refs: Vec<String> = l
                        .analysis
                        .xrefs_to(x.addr.0)
                        .iter()
                        .take(4)
                        .filter_map(|r| {
                            l.analysis
                                .function_containing(r.from)
                                .and_then(|f| fname(f.entry))
                        })
                        .collect();
                    s += &format!(
                        "{}  {:?}{}\n",
                        x.addr,
                        x.value,
                        if refs.is_empty() {
                            String::new()
                        } else {
                            format!("  <- {}", refs.join(", "))
                        }
                    );
                }
                s
            }
            "imports" => {
                let mut s = String::new();
                for i in l
                    .img
                    .imports
                    .iter()
                    .filter(|i| {
                        filter.is_empty() || i.display_name().to_lowercase().contains(&filter)
                    })
                    .take(1500)
                {
                    s += &format!(
                        "{}  {}  [{}]{}\n",
                        i.addr,
                        i.display_name(),
                        i.library.as_deref().unwrap_or("?"),
                        drishti_loader::image::import_capability(&i.name)
                            .map(|c| format!("  ({c})"))
                            .unwrap_or_default()
                    );
                }
                s
            }
            "search_bytes" => {
                use drishti_disasm::search::{
                    self as eng, ByteQuery, Enc, Limits, Mode, Order, Scope,
                };
                let s_of = |k: &str| a.get(k).and_then(Value::as_str).filter(|v| !v.is_empty());
                let (mode, query) = if let Some(h) = s_of("hex") {
                    (Mode::Hex, h)
                } else if let Some(t) = s_of("text") {
                    (Mode::Text, t)
                } else {
                    let m = s_of("mode").unwrap_or("text");
                    (
                        Mode::parse(m).with_context(|| format!("unknown mode `{m}`"))?,
                        s_of("query").context("pass `query` (or `hex` / `text`)")?,
                    )
                };
                let mut bq = ByteQuery::new(mode, query);
                bq.case_sensitive = a
                    .get("case_sensitive")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if let Some(e) = s_of("encodings") {
                    bq.encodings = Enc::parse_list(e).map_err(|e| anyhow!(e))?;
                }
                bq.width = match a.get("width").and_then(Value::as_u64) {
                    None => None,
                    Some(w) => Some(
                        eng::width_bytes(w)
                            .with_context(|| format!("width {w} must be 8, 16, 32 or 64"))?,
                    ),
                };
                bq.endian = match s_of("endian").unwrap_or("file") {
                    "le" | "little" => Some(Order::Little),
                    "be" | "big" => Some(Order::Big),
                    "both" => None,
                    _ if l.img.endian == drishti_model::Endian::Big => Some(Order::Big),
                    _ => Some(Order::Little),
                };
                let c = eng::compile(&bq).map_err(|e| anyhow!(e))?;
                let data = l.blob.as_ref().as_ref();
                let ranges = eng::scope_ranges(
                    data.len(),
                    Some(&l.img),
                    &Scope::parse(s_of("scope").unwrap_or("all")),
                )
                .map_err(|e| anyhow!(e))?;
                let out = eng::scan(
                    data,
                    &ranges,
                    &c,
                    Limits::new(100_000, std::time::Duration::from_secs(20)),
                );
                let mut s = format!(
                    "{}{} matches{}\n",
                    out.total,
                    if out.capped || out.timed_out { "+" } else { "" },
                    if out.total > limit {
                        format!(" (showing {limit})")
                    } else {
                        String::new()
                    }
                );
                for h in out.hits.iter().take(limit) {
                    let va = h
                        .offset
                        .checked_sub(l.img.slice_offset)
                        .and_then(|o| l.img.offset_to_va(o as u64));
                    let f = va
                        .and_then(|v| l.analysis.function_containing(v))
                        .and_then(|f| fname(f.entry));
                    s += &format!(
                        "offset {:#x}  va {}  [{}] {}  {:?}{}\n",
                        h.offset,
                        va.map(|v| Addr(v).to_string())
                            .unwrap_or_else(|| "-".into()),
                        va.and_then(|v| l.img.section_name(v)).unwrap_or("-"),
                        h.label,
                        eng::match_text(data, h)
                            .chars()
                            .take(80)
                            .collect::<String>(),
                        f.map(|f| format!("  in {f}")).unwrap_or_default()
                    );
                }
                s
            }
            "search_code" => {
                use drishti_disasm::search::{self as eng, InsnPattern, Limits};
                let pat = a
                    .get("pattern")
                    .and_then(Value::as_str)
                    .context("missing `pattern`")?;
                let p = InsnPattern::compile(
                    pat,
                    a.get("regex").and_then(Value::as_bool).unwrap_or(false),
                    a.get("case_sensitive")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                )
                .map_err(|e| anyhow!(e))?;
                let only = a
                    .get("addr")
                    .and_then(Value::as_str)
                    .map(|v| Addr::parse(v).map(|x| x.0).context("invalid `addr`"))
                    .transpose()?;
                let out = eng::search_insns(
                    &l.img,
                    &l.analysis,
                    &namer,
                    &p,
                    only,
                    Limits::new(20_000, std::time::Duration::from_secs(30)),
                );
                let mut s = format!(
                    "{}{} matches in {} functions scanned{}\n",
                    out.total,
                    if out.capped || out.timed_out { "+" } else { "" },
                    out.functions_scanned,
                    if out.total > limit {
                        format!(" (showing {limit})")
                    } else {
                        String::new()
                    }
                );
                for h in out.hits.iter().take(limit) {
                    s += &format!(
                        "{}  in {}: {}\n",
                        Addr(h.addr),
                        fname(h.function).unwrap_or_else(|| Addr(h.function).to_string()),
                        h.lines.join(" | ")
                    );
                }
                s
            }
            "find_vulns" => {
                let report = drishti_disasm::vuln::audit(&l.img, &l.analysis);
                let min = a
                    .get("min_confidence")
                    .and_then(Value::as_str)
                    .unwrap_or("low");
                let rank = |c: &str| match c {
                    "high" => 2,
                    "medium" => 1,
                    _ => 0,
                };
                let floor = rank(min);
                let shown: Vec<_> = report
                    .findings
                    .iter()
                    .filter(|f| rank(f.confidence) >= floor)
                    .take(limit)
                    .collect();
                let mut s = format!(
                    "{} potential weak spot(s) ({} sources, {} dangerous-call sites scanned over {} functions).\nNote: {}\n\n",
                    report.findings.len(),
                    report.sources_found,
                    report.sinks_found,
                    report.scanned_functions,
                    report.note
                );
                for f in shown {
                    let sink = fname(f.sink_fn.entry.0).unwrap_or_else(|| f.sink_fn.name.clone());
                    s += &format!(
                        "[{}/{}] {} — in {} ({})\n    {}\n",
                        f.severity, f.confidence, f.title, sink, f.sink_fn.entry, f.explanation
                    );
                    if !f.path.is_empty() {
                        let path = f
                            .path
                            .iter()
                            .map(|p| fname(p.entry.0).unwrap_or_else(|| p.name.clone()))
                            .collect::<Vec<_>>()
                            .join(" → ");
                        s += &format!("    path: {path}\n");
                    }
                    s += "\n";
                }
                s
            }
            "nl_query" => {
                let question = a
                    .get("question")
                    .and_then(Value::as_str)
                    .context("missing `question`")?;
                let t = drishti_disasm::nlq::heuristic(question);
                if t.empty {
                    format!(
                        "Could not translate {question:?} into a query. Try terms like JSON, file, network, shell command, encrypt, password, complex, unused.\nYou can also use the `list_functions` filter directly."
                    )
                } else {
                    let fq = drishti_disasm::search::FnQuery::parse(&t.query).map_err(|e| {
                        anyhow!("translated query `{}` did not parse: {e}", t.query)
                    })?;
                    let is_renamed = |e: u64| renames.contains_key(&e);
                    let cx = drishti_disasm::search::FnCtx {
                        analysis: &l.analysis,
                        image: Some(&l.img),
                        strings: &l.strings,
                        name_of: &namer,
                        is_renamed: &is_renamed,
                    };
                    let v: Vec<_> = l
                        .analysis
                        .functions
                        .iter()
                        .filter(|f| fq.matches(f, &fname(f.entry).unwrap_or_default(), &cx))
                        .collect();
                    let total = v.len();
                    let mut s = format!(
                        "question: {question}\nquery:    {}\nmeaning:  {}\n{total} match(es){}\n\n",
                        t.query,
                        t.notes.join("; "),
                        if total > limit {
                            format!(" (showing {limit})")
                        } else {
                            String::new()
                        }
                    );
                    for f in v.into_iter().take(limit) {
                        s += &format!(
                            "{}  {} bytes  {} callers  {}\n",
                            Addr(f.entry),
                            f.size,
                            f.called_by.len(),
                            fname(f.entry).unwrap_or_default()
                        );
                    }
                    s
                }
            }
            "triage" => {
                let info = drishti_loader::file_info(&l.blob, &l.name, Some(&l.img));
                let (hard, sig) = drishti_loader::insights::hardening(&l.img);
                let beh = drishti_disasm::insights::behaviors(&l.img, Some(&l.analysis));
                let summary = drishti_disasm::insights::summary(
                    &info,
                    Some(&l.img),
                    sig.as_ref(),
                    &beh,
                    Some(l.analysis.functions.len()),
                );
                let iocs = drishti_loader::insights::iocs(&l.strings);
                let report = drishti_disasm::vuln::audit(&l.img, &l.analysis);
                let (mut high, mut med) = (0usize, 0usize);
                for f in &report.findings {
                    match f.confidence {
                        "high" => high += 1,
                        "medium" => med += 1,
                        _ => {}
                    }
                }
                let top_beh = beh
                    .iter()
                    .filter(|b| b.severity != "info")
                    .take(8)
                    .map(|b| format!("  - [{}] {}", b.severity, b.name))
                    .collect::<Vec<_>>()
                    .join("\n");
                let top_ioc = iocs
                    .iter()
                    .take(15)
                    .map(|i| format!("  - {}: {}", i.kind, i.value))
                    .collect::<Vec<_>>()
                    .join("\n");
                format!(
                    "=== TRIAGE BRIEFING: {} ===\n\n{summary}\n\nFACTS\n  sha256: {}\n  format: {:?}  arch: {:?}  platform: {:?}\n  functions: {}  imports: {}  strings: {}\n\nWHAT IT CAN DO\n{}\n\nWEAK SPOTS (static reachability)\n  {} high-confidence, {} medium-confidence input→sink paths (run find_vulns for detail)\n\nINDICATORS\n{}\n\nHARDENING\n  {}\n",
                    l.name,
                    l.sha,
                    info.format,
                    info.arch,
                    info.platform,
                    l.analysis.functions.len(),
                    l.img.imports.len(),
                    l.strings.len(),
                    if top_beh.is_empty() {
                        "  (nothing notable)".into()
                    } else {
                        top_beh
                    },
                    high,
                    med,
                    if top_ioc.is_empty() {
                        "  (none extracted)".into()
                    } else {
                        top_ioc
                    },
                    serde_json::to_string(&hard).unwrap_or_default(),
                )
            }
            "rename" | "comment" => {
                let at = addr()?;
                let (kind, val) = if name == "rename" {
                    ("rename_function", a.get("name"))
                } else {
                    ("comment", a.get("text"))
                };
                let val = val.and_then(Value::as_str).context("missing value")?;
                anyhow::ensure!(val.len() <= 4096, "value too long");
                if name == "rename" {
                    anyhow::ensure!(
                        l.analysis.function_at(at).is_some(),
                        "no function starts at that address"
                    );
                }
                drishti_server::state::annotate_offline(&data_dir, &l.sha, at, kind, val)?;
                format!("saved {kind} at {}", Addr(at))
            }
            other => anyhow::bail!("unknown tool {other}"),
        })
    }
}

/// One JSON-RPC message → its reply (`None` for a notification). Shared by
/// the stdio and HTTP transports.
fn handle(srv: &mut Server, msg: &Value) -> Option<Value> {
    let id = msg.get("id").cloned()?; // notification
    let method = msg.get("method").and_then(Value::as_str).unwrap_or("");
    let params = msg.get("params").cloned().unwrap_or(Value::Null);
    let result: Result<Value, (i64, String)> = match method {
        "initialize" => Ok(json!({
            "protocolVersion": params.get("protocolVersion").and_then(Value::as_str).unwrap_or("2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "drishti", "version": env!("CARGO_PKG_VERSION")},
            "instructions": "Static reverse-engineering tools. Start with open_binary, then list_functions / function / decompile / strings / xrefs_to. Addresses are hex strings. Input files are never executed natively; `emulate` runs one function on Drishti's IR interpreter. AI answers come with claims checked by `verify_claim`.",
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tools()})),
        "tools/call" => {
            let name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            // A panic inside analysis must not kill the session.
            let r =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| srv.call(name, &args)));
            Ok(match r {
                Ok(Ok(text)) => {
                    json!({"content": [{"type": "text", "text": text}], "isError": false})
                }
                Ok(Err(e)) => {
                    json!({"content": [{"type": "text", "text": format!("error: {e:#}")}], "isError": true})
                }
                Err(_) => {
                    json!({"content": [{"type": "text", "text": "internal error while analysing this input"}], "isError": true})
                }
            })
        }
        _ => Err((-32601, format!("method not found: {method}"))),
    };
    Some(match result {
        Ok(r) => json!({"jsonrpc": "2.0", "id": id, "result": r}),
        Err((code, message)) => {
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
        }
    })
}

fn parse_error() -> Value {
    json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}})
}

pub fn run(data_dir: &Path) -> Result<()> {
    let mut srv = Server {
        data_dir: data_dir.to_path_buf(),
        cache: Vec::new(),
    };
    let stdin = std::io::stdin();
    let mut out = std::io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(&mut srv, &msg),
            Err(_) => Some(parse_error()),
        };
        if let Some(r) = reply {
            writeln!(out, "{r}")?;
            out.flush()?;
        }
    }
    Ok(())
}

/// MCP over HTTP (the "streamable HTTP" transport, request/response form):
/// `POST /mcp` with one JSON-RPC message (or a batch) → `application/json`
/// reply; notifications get `202 Accepted`. Listens on loopback only; when
/// `DRISHTI_TOKEN` is set every request needs `Authorization: Bearer
/// <token>`. Requests are handled one at a time (the same session cache as
/// stdio).
pub fn run_http(data_dir: &Path, port: u16) -> Result<()> {
    use std::io::{BufRead, BufReader, Read};
    let listener = std::net::TcpListener::bind(("127.0.0.1", port))
        .with_context(|| format!("cannot listen on 127.0.0.1:{port}"))?;
    eprintln!("drishti MCP over HTTP: http://127.0.0.1:{port}/mcp");
    let token = std::env::var("DRISHTI_TOKEN")
        .ok()
        .filter(|t| !t.is_empty());
    let mut srv = Server {
        data_dir: data_dir.to_path_buf(),
        cache: Vec::new(),
    };
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(30)));
        let mut reader = BufReader::new(match stream.try_clone() {
            Ok(s) => s,
            Err(_) => continue,
        });
        let mut request_line = String::new();
        if reader.read_line(&mut request_line).is_err() {
            continue;
        }
        let mut len = 0usize;
        let mut auth = String::new();
        let mut origin = String::new();
        loop {
            let mut h = String::new();
            if reader.read_line(&mut h).is_err() || h.trim().is_empty() {
                break;
            }
            let lower = h.to_ascii_lowercase();
            if let Some(v) = lower.strip_prefix("content-length:") {
                len = v.trim().parse().unwrap_or(0);
            } else if lower.starts_with("authorization:") {
                auth = h["authorization:".len()..].trim().to_string();
            } else if let Some(v) = lower.strip_prefix("origin:") {
                origin = v.trim().to_string();
            }
        }
        let respond = |s: &mut std::net::TcpStream, code: &str, body: &str| {
            let _ = write!(
                s,
                "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        };
        let mut parts = request_line.split_whitespace();
        let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        if len > 4 << 20 {
            respond(&mut stream, "413 Payload Too Large", "{}");
            continue;
        }
        // Read the body before any reply, refusals included: closing a socket
        // with unread input makes Linux send a reset, and the client then
        // loses the response it was sent.
        let mut body = vec![0u8; len];
        if reader.read_exact(&mut body).is_err() {
            continue;
        }
        if path != "/mcp" {
            respond(&mut stream, "404 Not Found", "{}");
            continue;
        }
        // DNS-rebinding guard: browsers send an Origin; only local pages
        // may talk to this server.
        if !origin.is_empty()
            && !(origin.starts_with("http://127.0.0.1") || origin.starts_with("http://localhost"))
        {
            respond(&mut stream, "403 Forbidden", "{}");
            continue;
        }
        if let Some(t) = &token
            && auth != format!("Bearer {t}")
        {
            respond(&mut stream, "401 Unauthorized", "{}");
            continue;
        }
        if method != "POST" {
            respond(&mut stream, "405 Method Not Allowed", "{}");
            continue;
        }
        let reply = match serde_json::from_slice::<Value>(&body) {
            Ok(Value::Array(batch)) => {
                let r: Vec<Value> = batch.iter().filter_map(|m| handle(&mut srv, m)).collect();
                (!r.is_empty()).then_some(Value::Array(r))
            }
            Ok(msg) => handle(&mut srv, &msg),
            Err(_) => Some(parse_error()),
        };
        match reply {
            Some(r) => respond(&mut stream, "200 OK", &r.to_string()),
            None => respond(&mut stream, "202 Accepted", ""),
        }
    }
    Ok(())
}
