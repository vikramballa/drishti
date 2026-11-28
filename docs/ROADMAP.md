# Roadmap — next big steps

Updated 2026-11-28. Status of finished work: [PROGRESS.md](PROGRESS.md). Design choices: [DECISIONS.md](DECISIONS.md).
Phase numbers refer to `PROJECT_SPEC.md` §10.

The order is deliberate. The machine is a 16 GB Apple Silicon Mac where Docker isn't running. That makes an in-process Rust decompiler the highest-value next feature. Docker-based engines come after it, and AI only becomes useful once there is decompiled code to reason about.

Every milestone keeps the same rules: `make check` stays green, and memory gets measured on the reference apps (Telegram, Electron Framework, Chrome Framework) with no regression beyond 10%. Spec deviations go in DECISIONS.md.

---

## Remaining — authoritative list (2026-11-24)

Phase 5 (own IR / lifter / dataflow) is **done**; Phase 6 (own decompiler) is **done** (spec tasks and acceptance, 2026-11-24). B8 (ObjC/Swift readability), B9 (a dedicated Decompiler tab) and bulk speed on Chromium-scale code are roadmap polish on top of it. Everything else is later.

**Phase 5 — own IR, lifter and dataflow** (spec §10) — ✅ **complete 2026-11-23**
- Done: IR + interpreter + `docs/IR.md` (B1); AArch64 lifter (B2, Telegram 97.99%); x86-64 lifter (B2, 97.7% of corpus -O2); differential tests (B3); SSA + const/copy propagation + DCE + verifier (B4); stack frames + calling conventions (B5): IR prologue walk checked against compact unwind / `.eh_frame` / `.pdata` (corpus 100%, Telegram 99.8% agree), signatures vs DWARF **100% arm64 / 98% x86-64**; value-level taint on x86-64 (Mach-O, ELF, PE); **IR view** (Code → IR tab). DECISIONS #98–102.

**Phase 6 — own decompiler** (spec §10) — ✅ **complete 2026-11-24**
- [x] B6 type recovery v1 + signature DB with full prototypes (`drishti-decompile/src/types.rs`, `drishti-analysis/src/sigdb.rs`) — **done 2026-11-23**.
- [x] B7 `drishti-decompile`: region structuring (post-dominators + Cifuentes follow + goto fallback) → C AST → printer with `line_map`; **348/348 corpus functions, 76/76 at -O0** — **done 2026-11-23** (DECISIONS #103–110).
- [x] B7b switch recovery (jump tables → `switch`, source case values, bounds check → `default`) and structuring v2 with SAILR-style de-optimisations: corpus gotos **51 → 0**, Telegram **224,099 → 165,753** — **done 2026-11-24** (DECISIONS #111–117).
- [x] Bulk speed on Chromium-scale code — **done 2026-11-28**: Electron 0.7 ms/function (was ~6 ms), bulk peak 965 → 339 MB (DECISIONS #125–126).
- [x] Core as an engine in the Compare view (Drishti pane, always available) and the Code view, server `decompile?engine=core`, MCP `decompile` — **done 2026-11-24** (DECISIONS #118).
- [x] B8 ObjC/Swift readability — **done 2026-11-28** (DECISIONS #121–122): `[recv sel:arg]`, `-[Class sel]` names + types from the metadata, `@selector`/`@"…"`, Swift names.
- [x] B9 a dedicated Decompiler tab — **done 2026-11-28** (DECISIONS #127): C ↔ instructions/IR ↔ CFG map, linked both ways.
- [x] B10 recompilation + behaviour benchmark vs Ghidra/angr → `bench/report.md` (`bench/decompilers.py`) — **done 2026-11-24** (DECISIONS #119).

**Phase 7 — AI layer, verifier and MCP server: execution plan (2026-11-28) — ✅ all steps done the same day** (results: PROGRESS.md, `bench/ai_report.md`)

Spec §10 Phase 7 tasks and acceptance, in dependency order. Already in place before this plan: Ollama + cloud chat (`ai.rs`), streaming Q&A with fact citations, `<claims>` checking against imports/strings/calls (`claims.rs`), MCP over stdio with 13 tools.

| # | Step | Done when |
|---|---|---|
| P7.1 ✅ | `drishti-emu`: bounded emulation of one function on the IR interpreter (already difftested against Unicorn, so no Unicorn in the binary): image-backed paged memory with chained-fixup pointers, stack/heap, libc models, unknown imports stop with a status; 10 M instructions / 256 MB / 30 s limits. `drishti emulate`, `POST …/emulate`, MCP `emulate` | corpus functions (`parse_port("443")`, `mix`, `dense`, `fib`, `state_machine("GET")`) return the source's values on arm64 + x86-64, -O0 + -O2 |
| P7.2 ✅ | Claims v2 + verifier: `calls_import`, `calls_function`, `references_string`, `returns_constant` (emulated from several states), `field_offset` (memory accesses through a parameter), free text; VERIFIED / REFUTED / UNVERIFIED. `POST …/verify`, MCP `verify_claim` | each type verified and refuted on corpus functions in tests |
| P7.3 ✅ | Provider abstraction: Anthropic, OpenAI-compatible (incl. Ollama), Null (AI off); one JSON-completion call with token usage; cost from a per-model price table; totals in Settings | AI off → every non-AI test passes; usage recorded per run |
| P7.4 ✅ | AI tasks (`name_function`, `name_variables`, `summarize_function`, `explain_selection`, `suggest_types`, `triage_report`): versioned prompt files with hash, JSON output validated, every output carries `claims`, multi-engine context, cache by (prompt hash, input hash, model) | cached second run costs 0 tokens; malformed output rejected |
| P7.5 ✅ | Suggestions as AI annotations (pending → accepted/rejected), auto-accept verified (setting); UI AI panel with badges in the Code and Decompiler views | accept renames the function everywhere; refuted never auto-applied (test) |
| P7.6 ✅ | MCP v1 tools: `file_info`, `xrefs_from`, `compare_engines`, `rename`, `comment`, `emulate`, `verify_claim`, `ai_suggest`; HTTP transport (`POST /mcp`) next to stdio; setup doc for Claude Code | MCP test: open, list, decompile, compare, rename |
| P7.7 ✅ | Acceptance report: 50 corpus functions named by a local model (Ollama, free) against their real symbol names; claims verified / refuted / unverified | `bench/ai_report.md` published |

The optional fine-tuning experiment is out of scope for this pass (recorded, not done).

**Phase 7+ and beyond** (spec §10)
- [x] C2 server dispatch through the Docker workers — **done 2026-11-28** (`drishti serve --tools docker`, DECISIONS #128).
- [x] D3 emulation verifier (`drishti-emu` on the IR interpreter) for `returns_constant`; D4 AI accept/reject panel + cost tracking; D5 MCP `compare_engines` / `emulate` / `verify_claim` + HTTP transport — **done 2026-11-28** (P7 table above).
- [ ] E1 Tauri 2 `.dmg` (notarised); E2 Homebrew tap; E3 Android lite; E4 `.drishti` project export/import; E5 OIDC multi-user server; E6 ARM32/Thumb, RISC-V64, MIPS analysis (display-only today).
- [ ] F deobfuscation (control-flow flattening, opaque predicates via SMT); type recovery v2 (Retypd/BinSub); FLIRT-like signatures.

Done and out of the way: A1–A7, B1/B3/B4, the x86-64 lifter and the first B5 slice, C3–C7 (Ghidra/radare2/angr, comparison + Compare tab, JADX/ILSpy/wabt/binwalk/oletools/YARA, APK native children + archive safety, Electron asar), D1/D2/D6 with a D2–D4 slice (streaming Q&A, explain, citations), plus the insights / attention / AI-claims work — see PROGRESS.md.

---

## A. Quality debts ✅ done 2026-11-12 (details in PROGRESS.md)

| # | Task | Done when |
|---|---|---|
| A1 | Unit tests for behaviours, IOC extraction, hardening (fixtures from the corpus), the diff matcher, and the MCP JSON-RPC loop (stdio round-trip test) | `cargo test` covers each; MCP test spawns `drishti mcp` |
| A2 | Playwright E2E: upload → overview → function → graph → rename, at 1400 px and 390 px | `make e2e` runs headless and is in CI |
| A3 | Interprocedural no-return propagation: functions whose every exit is a no-return call become no-return, then re-explore their callers | `die()` in the corpus is marked noreturn; no fall-through blocks after calls to it |
| A4 | Diff matching v2: call-graph neighbourhood + basic-block-count similarity for unnamed functions | O0↔O2 corpus pairs match ≥ 80% of functions |
| A5 | Persist the analysis cache (compact binary format, `bincode`-style) keyed by `(sha, engine version, options)` | Server restart reopens Telegram in < 300 ms, without re-analysis |
| A6 | Run the 1-hour fuzz job per target (`cargo +nightly fuzz`), triage crashes, schedule it weekly in CI | Zero crashes, recorded in PROGRESS.md |
| A7 | PE test samples: cross-compile with `zig cc -target x86_64-windows` (no MSVC needed) and add them to the corpus | PE hardening and IAT tests run in CI |

## B. Own IR, lifter and decompiler (spec phases 5–6)

This is the portfolio centrepiece: C-like pseudocode inside Drishti, with no Java or Python required.

| # | Task | Done when |
|---|---|---|
| B1 ✅ | `drishti-ir` crate: varnodes (`Reg`/`Mem`/`Const`/`Temp`) and the op set from spec §7.4; `docs/IR.md` | **done 2026-11-12**: IR types, pretty-printer, reference interpreter, 7 tests |
| B2 ✅ | **AArch64 lifter first** (the user's platform), then the x86-64 integer subset; anything else lifts to `INTRINSIC` | **AArch64 done** 2026-11-15 (`drishti-ir/src/a64.rs`; Telegram 97.99% lifted). **x86-64 core done 2026-11-23** (`drishti-ir/src/x64.rs`, lowered from `iced-x86`): the Unicorn differential suite is green (`crates/drishti-difftest/tests/x64_unicorn.rs`, 0 mismatches over mov extend/add/sub/logic/shift/cmp/setcc/cmov/xchg/push/pop/jcc/sign-extend forms), 97.7% of `netclient-x86_64-O2` instructions lift, `drishti-analysis::Cfg::build` dispatches on arch, and the SSA verifier passes on `netclient-x86_64-{O0,O1,O2,O3,Os}`. Remaining: value-level taint on x86-64 (needs the B5 calling conventions). |
| B3 ✅ | Differential tests: Unicorn (`unicorn-engine` crate) vs the IR interpreter, from random states via `proptest` | **done 2026-11-15**: test-only `crates/drishti-difftest`, part of `make check` |
| B4 ✅ | `drishti-analysis`: dominators (Cooper–Harvey–Kennedy), loops, SSA (Cytron), const/copy propagation, DCE | **done 2026-11-22**: verifier passes on 187 corpus functions + a shapes program, 183 φ nodes, 0 complaints; CLI `drishti ssa`, MCP `ssa_form` |
| B5 ✅ | Stack frames + calling conventions (AAPCS64, SysV AMD64, Win x64); argument/return recovery | **First slice done 2026-11-23** (`drishti-analysis/src/abi.rs`, CLI `drishti frames FILE`): frame size, callee-saved spills and the frame-pointer / link-register saves are recovered for AArch64 and x86-64 (AAPCS64 / System V / Win64 chosen from arch + format), plus the integer signature (leading argument registers read before they are written, with the `xor r,r` zeroing idiom excluded). 7 of the 9 `netclient.c` functions match their source signature on both arches; the two misses are arguments passed straight through to a call without ever being read, which need B6's signature database. Still open: exception/unwind frame recovery, and the “match DWARF ≥ 80%” measurement itself. |
| B6 ✅ | Type recovery v1 + libc / Foundation / Win32 signature database | **done 2026-11-23**: prototypes in `sigdb.rs`, constraint propagation in `drishti-decompile/src/types.rs`; `strlen(char *)` etc. typed at call sites |
| B7 ✅ | `drishti-decompile`: Phoenix-style structuring → C AST → printer with `line_map` | **done 2026-11-23**: 76/76 corpus functions at -O0, 348/348 at all levels, Telegram 250,076/250,081, 0 panics |
| B8 ✅ | ObjC/Swift readability: resolve `objc_msgSend` selectors (`__objc_selrefs`), class names, Swift demangling | Telegram pseudocode shows `[NSString stringWithFormat:]`-style calls |
| B9 ✅ | UI: **Decompiler tab**, with a line ↔ disassembly ↔ CFG sync and an IR toggle | Clicking a C line highlights its instructions |
| B10 | Benchmark: recompilability + behaviour harness vs Ghidra/angr (when available) | `bench/report.md` is published |

Memory note: lift and decompile per function, on demand, and cache them in an LRU. Never decompile the whole binary up front.

## C. External engines and comparison (spec phases 3–4)

Partly done 2026-11-12 as **local sandboxed tools** instead of Docker workers (DECISIONS #33–35): Ghidra and radare2 per-function decompilation (C3), JADX, ILSpy, WABT, binwalk (scan only), oletools, YARA, ClamAV, capa, FLOSS, ExifTool, ipsw (C5), and the Electron `app.asar` browser (C7). **C3 and C4 are done** (2026-11-23, DECISIONS #87–91): angr joined as a third engine with on-demand decompilation and a function list; the comparison engine covers Ghidra/radare2/angr; the Compare tab shows the disagreement list and side-by-side pseudocode panes synced by address; Ghidra `line_map` is read from the decompiler's syntax tree; the no-network sandbox guarantee is an integration test. **C5 and C6 are done** (2026-11-23, DECISIONS #93–95): all six adapters are present; APKs are shredded with package/permissions/components and each `lib/<abi>/*.so` opens from the Overview "Native code" card as its own binary; archive safety (§8.4) is implemented and tested. Still open: wiring the server to dispatch through the Docker workers (C2 — the images and their no-network test exist, `docker/`, `make docker-test`), the per-engine "options" part of the cache key (there are no user-tunable engine options yet).

| # | Task | Done when |
|---|---|---|
| C1 | Adapter base (`python/drishti_adapters`, `uv`) + the worker contract + schema validation | `python -m drishti_adapters.<engine>` writes valid normalized.json |
| C2 ✅ | Docker images with the §8 sandbox (no network, read-only filesystem, seccomp, limits); the scheduler gets per-engine concurrency and timeouts. Docker starts only when an external engine is requested | An integration test confirms there is no network inside workers — **images + no-network test done** (`docker/`, `make docker-test`); server-side Docker dispatch still open |
| C3 ✅ | Ghidra (PyGhidra headless) and angr adapters, decompiling on demand per function | **done 2026-11-23** (#87–91): angr `--list` + on-demand decompilation; three-engine comparison |
| C4 ✅ | Comparison engine (§7.8): boundary agreement, call-set Jaccard, disagreement score; **Compare tab** with synced scrolling | **done 2026-11-23** (#87–91): sortable list + synced pseudocode panes |
| C5 ✅ | JADX (APK/DEX/JAR), ILSpy (.NET), wabt (WASM), binwalk (firmware), oletools (Office), YARA | **done 2026-11-23** (#93–95): sample APK browsable as Java; .NET DLL shown as C# |
| C6 ✅ | Container children: analyse each APK `lib/*/*.so` and fat slice as a linked child binary; full extraction with the §8.4 zip-bomb and traversal guards | **done 2026-11-23** (#93–95): APK native libraries open from the Overview "Native code" card |
| C7 ✅ | Electron apps: extract `app.asar` and show a JS source tree (with a source-map aware viewer) | **done 2026-11-12**: asar browser |

## D. AI layer with verification (spec phase 7)

Partly done 2026-11-12: D1 (local Ollama/OpenAI-compatible and cloud Anthropic/OpenAI/Gemini/OpenRouter/Groq with server-side keys), D6 (local by default, consent for cloud, per-file "keep private"), a first D2/D4 slice (streaming Q&A, "Explain function", answer levels) and a first D3 step (numbered facts with citations the person can open; claims are not machine-verified yet). See DECISIONS #31, #37, #38.

| # | Task | Done when |
|---|---|---|
| D1 | Provider abstraction: Anthropic, OpenAI-compatible local (Ollama/llama.cpp), and Null; keys stored server-side only | Every non-AI feature still works with AI off |
| D2 | Tasks: name function, name variables, summarise, explain selection, triage report; structured JSON with `claims` | Prompts versioned in `prompts/`, results cached by hash |
| D3 | Verifier: check claims against xrefs, imports and strings; emulation (`drishti-emu`, Unicorn) for `returns_constant` | VERIFIED / REFUTED / UNVERIFIED badges in the UI |
| D4 | AI panel: accept/reject suggestions, auto-accept verified ones, cost tracking | Accepted names become annotations |
| D5 | MCP: add `decompile`, `compare_engines`, `emulate`, `verify_claim` tools; HTTP/SSE transport | Claude Code can decompile and verify through MCP |
| D6 | Local-model option (Ollama) with the "sensitive file = local only" policy | Toggle in Settings |

## E. Packaging and platforms (spec phase 8)

| # | Task | Done when |
|---|---|---|
| E1 | Tauri 2 desktop app (macOS universal, Windows, Linux) with `drishti` as a sidecar; notarised macOS build | A `.dmg` installs and runs offline |
| E2 | Homebrew formula / tap (`brew install drishti`) | One-line install |
| E3 | Mobile lite (Android first): loader + disassembly in-app, plus "connect to server" | Triage works offline on a phone |
| E4 | `.drishti` project export/import (annotations + results) | Round-trip test |
| E5 | Server hardening: rate limits, multiple users, OIDC | Server mode is documented behind HTTPS |
| E6 | More architectures in analysis: ARM32/Thumb, RISC-V64, MIPS (currently display-only) | Function-detection metrics reported per architecture |

## F. Stretch (spec phase 9 and beyond)

- Debugger integration (GDB remote / LLDB) and trace recording; the static view gets annotated with runtime values.
- Deobfuscation: control-flow-flattening recovery, opaque predicates via SMT.
- Type recovery v2 (Retypd/BinSub-style), FLIRT-like signatures for static libraries (detect inlined libc / Rust std / Go runtime).
- Collaboration: shared projects with live annotations over the existing WebSocket.
- Vulnerability helpers: dangerous-call audit (`strcpy`, `system` with user input), taint from network to sink. **First slice done 2026-11-12** (`drishti-disasm::vuln`, DECISIONS #46): call-graph reachability from input sources to dangerous sinks, surfaced via the `find_vulns` MCP tool, `/vulns` API and the "Weak spots" UI page. Upgrade to value-level taint once B2/B4 (lifter + dataflow) land.
- Natural-language helpers: plain-English → function query **done 2026-11-12** (`drishti-disasm::nlq`, DECISIONS #47); AI-assisted translation (using `nlq::SYSTEM_PROMPT`) is the follow-up.
- Autonomous agent workflows over MCP (triage → find_vulns → nl_query) **first slice done 2026-11-12** (DECISIONS #48–49).

---

## Suggested next session

Milestones A, B1, B3 and **B4 (dataflow) are done**; the AArch64 lifter (B2) landed 2026-11-15, and value-flow taint is now **value-level and interprocedural** (DECISIONS #82–83) — so this file's earlier "upgrade `vuln` once B2/B4 land" item is closed.

Next, in order:

1. ~~**B2 second half — the x86-64 lifter.**~~ **Core done 2026-11-23**: `drishti-ir/src/x64.rs` lowers `iced-x86`'s decoded form; `Cfg::build` dispatches on arch; the Unicorn differential suite is green (`crates/drishti-difftest/tests/x64_unicorn.rs`); 97.7% of `netclient-x86_64-O2` lifts and the SSA verifier passes on `netclient-x86_64-{O0,O1,O2,O3,Os}`. Still open from this item: value-level taint on x86-64 (`drishti-disasm::taint` is AArch64-only) and the `read`→`system` fixture — both wait on the ABIs below.
2. **B5 stack frames + calling conventions** (AAPCS64, SysV AMD64, Win x64) and argument/return recovery — the prerequisite for anything that reads a function's parameters, the decompiler included. **First slice done 2026-11-23** (`drishti-analysis::abi`, `drishti frames`): frame size + callee-saved spills + fp/lr saves + integer signature, both arches. Remaining: unwind/exception frame recovery (`.eh_frame`/`.pdata` into a stack layout), the DWARF ≥ 80% comparison, and using this ABI layer to give x86-64 the value-level taint that B2 still owes.
3. **B7 `drishti-decompile`** (Phoenix-style structuring → C AST → printer with `line_map`), then B9 the Decompiler tab: the portfolio centrepiece.
4. ~~C4 Compare tab UI~~ — done 2026-11-23 (DECISIONS #87–91): angr adapter, three-engine comparison, synced pseudocode panes, `line_map` from Ghidra's syntax tree, and the no-network sandbox test.

Memory note: lift and decompile per function, on demand, and cache in an LRU — never decompile a whole binary up front. The old note here (shrink `XRefC` 24 → 16 bytes) is closed: xrefs are 12 bytes now (DECISIONS #53).
