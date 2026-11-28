# Progress

Updated 2026-11-28 (Phases 3–6 leftovers closed: B8, bulk speed, B9, C2; Phase 7 complete: emulation, verifier, AI tasks, AI panel, MCP v1 + HTTP).

## Phase 0 — Foundations ✅ (adapted)
- [x] Rust workspace (`crates/*`), web app, `Makefile` (instead of `justfile`)
- [x] CI workflow: fmt, clippy `-D warnings`, tests, web typecheck, schema freshness, audits
- [x] `drishti-model` types → `schema/drishti.schema.json` (generated, freshness checked by `make schema-check`)
- [ ] TypeScript/Pydantic types generated from the schema (UI currently hand-types its API subset; Python arrives in phase 3)
- [x] `docs/DECISIONS.md`, `docs/ARCHITECTURE.md`, `CLAUDE.md`

## Phase 1 — Detection + loader + triage CLI ✅
- [x] Detector: ELF, PE, PE .NET, Mach-O, fat Mach-O vs Java class, DEX, APK/IPA/JAR/OOXML/ZIP, WASM, OLE, PDF, Electron asar, `ar`
- [x] Loader: ELF/PE/Mach-O (thin + fat/universal, arm64e), sections, symbols, imports (GOT/IAT/stubs incl. chained-fixup binaries), exports, entry, memory map, entropy, packer heuristics, demangling
- [x] Function hints: symbols, exports, `.pdata`, TLS callbacks, init/fini arrays, `.eh_frame`, `LC_FUNCTION_STARTS`, compact unwind
- [x] Strings (ASCII + UTF-16LE) with VA mapping
- [x] `drishti info`, `drishti strings` with `--json`
- [x] Robustness tests (truncation, header corruption, random input) in `cargo test`
- [x] Fuzz targets (`fuzz/`: detect, loader, disasm); 1 h/target runs in milestone A6, weekly in CI (`make fuzz-all`)
- [x] Corpus build script (clang, arm64 + x86_64, O0–Os)
- [x] Sample PE files in the test set (clang + rust-lld, milestone A7)

## Phase 2 — Disassembler, functions, CFG, API, UI ✅
- [x] x86/x86-64 (iced) + AArch64 decoding; recursive descent; tail calls; no-return calls; thunk naming
- [x] Jump tables: x86 absolute, GCC/Clang PIC, MSVC RVA; AArch64 `ldr{b,h,sw}`+`add`+`br`
- [x] Gap scanning (prologue + strictly validated post-terminator candidates), code pointers in data/`lea`/`adrp`
- [x] CFG, call graph, xrefs; `drishti analyze` / `drishti worker` write `normalized.json`
- [x] API server: upload (streaming), open-in-place, jobs + WebSocket progress, FileInfo, functions, function detail, disasm, xrefs, strings, imports/exports, bytes, call graph, resolve, annotations, settings, engines
- [x] Live re-analysis when an in-place file changes
- [x] Web UI: home/upload, triage dashboard, functions (virtualized, paged), disassembly, CFG, call graph, hex + inspector, strings, imports/exports, notes, settings; responsive to 360 px with bottom tab bar
- [x] Benchmark: `drishti bench`, `make bench`; corpus test asserts thresholds
- [x] Playwright E2E (`make e2e`, milestone A2)

### Measured (Apple Silicon, release build)
| Binary | Size | Functions | Time | Peak footprint |
|---|---|---|---|---|
| `/bin/ls` (arm64e) | 250 KB | 134 | < 1 ms | 2 MB |
| corpus `switches` all opt levels | — | P/R 100 % / 100 % (with and without loader hints) | | |
| Docker backend (Go) | 214 MB | 180 k | 2.4 s | 248 MB |
| Telegram | 189 MB | 255 k | 2.3 s | 231 MB |
| Electron Framework | 206 MB | 462 k | 7.1 s | 359 MB |
| Chrome Framework 157.0.8103.38 / .52 | 531 MB | 695 k | 10.6 s | 527 MB |

Re-measured 2026-11-12 with no background load (`/usr/bin/time -l`, peak footprint). Since phase 2 the
analyser finds more functions (gap scan + no-return propagation: Chrome 500 k → 695 k), which costs
time; memory per function went down (Chrome 0.87 → 0.76 KB/function) after the allocator-slack fixes
in DECISIONS #26 (before them, the same runs peaked at 265 / 492 / 754 MB).

## Insights and usability round ✅ (2026-11-11, beyond the phase plan)
- [x] Security hardening checks (Mach-O / ELF / PE), Mach-O code-signing details and entitlements
- [x] Behaviour rules (28, capa-style) with the functions that reference the matching imports
- [x] Indicators from strings (URLs, IPs, e-mail, paths, registry, commands), crypto-constant scan
- [x] Plain-language summary; Markdown report export (`/binaries/{sha}/report.md`)
- [x] Byte-pattern (`??` wildcards) and text search
- [x] Binary diff (`/binaries/{sha}/diff?other=`): name → fingerprint → positional matching
- [x] MCP server on stdio (`drishti mcp`, 10 tools) — brings spec phase 7's agent access forward, in-process
- [x] UI: installed-app picker, instruction hints, help/shortcuts overlay, Search and Changes tabs, auto-analysis on open
- [ ] Unit tests for behaviours, diff and the MCP loop (verified manually on Telegram, `/bin/ls` and the corpus)
- [ ] Diff pairs unnamed functions only when the unmatched runs have equal length; heavily re-optimised stripped builds show as added/removed

## Milestone A — quality debts ✅ (2026-11-12)
- [x] A1 Tests: behaviours, IOCs, hardening, crypto, diff, no-return (`drishti-disasm/tests/insights.rs`), PE (`tests/pe.rs`), MCP stdio round trip (`drishti-cli/tests/mcp.rs`); new corpus program `corpus/src/netclient.c`
- [x] A2 Playwright E2E (`make e2e`): upload → overview → function → graph → rename at 1400 px and 390 px (no sideways scroll, no console errors); runs on the macOS CI job
- [x] A3 Interprocedural no-return propagation (`die`, `usage`, wrapper chains); `noreturn` in the schema
- [x] A4 Diff v2: similarity + call-graph matching; O0↔O2 corpus 32/34 = 94 % (was 0 %); `drishti diff OLD NEW`
- [x] A5 Persisted analysis cache (`drishti-disasm/src/cache.rs`, `data/cache/`); Telegram reopens after restart in ~260 ms; shared with `drishti mcp`
- [x] A6 Fuzzing. The runs found 4 bugs, all fixed, with regression fixtures in `drishti-loader/tests/fixtures/fuzz/` (run by the loader and disasm robustness tests, debug and release, with a 5 s time bound):
  - goblin export-trie panic on a bad re-export ordinal, and a stack overflow from its recursive trie walk → own iterative walker (DECISIONS #24)
  - 9.6 s (164 s under the fuzzer) on a 10 KB Mach-O claiming ~4 billion symbols → symbol iteration capped by file size
  - analysis hang (> 5 min) on a 26 KB Mach-O claiming a 9.2×10¹⁸-byte code section → code ranges clipped to file data (DECISIONS #28); this input had stalled the disasm fuzzer at < 1 000 executions
  - The fuzzers now use `-timeout=10`, so slow inputs fail fast instead of stalling a run. Clean re-run: see "Fuzz run" below. Weekly CI job (`fuzz`, Sundays) runs `make fuzz-all`
- [x] A7 PE samples via clang + rust-lld (`corpus/build-pe.sh`): x86-64/ARM64/x86, hardened + weak; ARM64 `.pdata` and PE /GS-cookie detection fixed
- [x] Analysis memory pass (DECISIONS #26): peak footprint −13 % Telegram, −27 % Electron, −30 % Chrome; output byte-identical on all three
- [x] Server fixes found by testing on Telegram (DECISIONS #27): concurrent requests loaded the same binary several times (peak 366 → 199 MB on reopen); reopening an unchanged in-place file no longer re-hashes it (1 s → 1 ms). Covered by `drishti-cli/tests/server.rs`
- [x] `make check` green; schema regenerated (`noreturn`); DECISIONS #21–28

### Fuzz run
Clean re-run 2026-11-14 (`cargo fuzz run <t> -O`, ASan, `-max_total_time=3600 -rss_limit_mb=2048 -timeout=10`, 4 targets in parallel on an M-series Mac): **0 crashes, 0 timeouts, 0 OOMs**, `fuzz/artifacts/` empty.

| Target | Runs (1 h) | Coverage | Corpus | Peak RSS (ASan) |
|---|---|---|---|---|
| detect | 12 519 304 | 2 166 | 2 096 files / 3.1 MB | 1 081 MB |
| loader | 2 715 563 | 4 364 | 2 791 / 16 MB | 863 MB |
| disasm | 591 526 | 8 592 | 3 854 / 51 MB | 674 MB |
| pdf | 1 217 182 | 3 301 | 2 897 / 20 MB | 902 MB |

## Plain-language round (2026-11-12): documents, download origin, local AI
- [x] PDF provenance + safety (`drishti doc FILE [--json]`, Overview cards, report.md, MCP `document_report`): producing software/device, author, created/modified with time zone → region hint, revisions and signature-only saves, IDs, XMP history, earlier-revision metadata, signer/issuer from certificates, page size, fonts, scan detection, links, attachments, scripts/auto-actions/launch/XFA with `#xx` de-obfuscation, document-level JS name trees. Tested on 55 real PDFs (Word, Google Docs, Chrome, Canva, LaTeX, ReportLab, WeasyPrint, jsPDF, iText/JasperReports, Illustrator, PandaDoc, e-signed): ~10 ms and ≤ 15 MB each. Fuzz target `pdf` (2 min, 96 578 runs, 0 crashes)
- [x] Download origin for in-place files (Safari/Chrome URL + referring page, WhatsApp/Mail, time) from macOS xattrs
- [x] Local AI assistant: "Ask Drishti" on the Overview (suggested questions per file type, streaming answers, follow-ups), "Explain" in the Code view (function context), AI card in Settings (model picker, server URL, on/off), setup help when Ollama is missing. Default model `qwen3:4b-instruct`; cloud models never auto-picked
- [x] Non-native files show only the views that apply (Overview, Hex, Strings, Search, Notes); friendlier home/help copy
- [x] `make check` green; schema regenerated (`DocumentReport`, `FileOrigin`); DECISIONS #29–31

## External tools, cloud AI, online checks and UI redesign (2026-11-12)
User request: add external tools (Ghidra etc.), API-key AI, and fix the UX for non-experts. DECISIONS #32–43.
- [x] Tool framework (`drishti-server/src/tools/`): registry of 13 tools, detection on PATH + Homebrew/uv/dotnet folders, versions, macOS sandbox (no network, writes only to the work dir; verified), timeouts with process-group kill, capped output, heavy-tool queue, results cached per (sha, tool, version, rules), 4 GB cap
- [x] Runners + plain-language parsers, each run on real files: YARA + YARA-Forge core (5 132 rules; Telegram 1.7 s), ClamAV (Telegram 12 s), capa 10 + rules/sigs (PE 5 s), FLOSS (PE 2 s), ExifTool (GPS → map link, device serials, authors), oletools (macros), binwalk (scan only), JADX (jar → Java + Android permissions), WABT (`wasm2wat` + imports/exports), ipsw (Telegram: 11 523 classes in 7 s), ILSpy (untested, no .NET SDK)
- [x] Rule/database setup from the UI: YARA-Forge download + `yarac`, capa rules + signatures matching the installed capa, `freshclam`; safe zip extraction
- [x] Decompiler: Ghidra 12.2 headless per function (Telegram first function 9 s incl. import, then ~3 s; small programs get full auto-analysis) and radare2 (`pdc`, `pdg` with r2ghidra). "Readable code" toggle in the Code view
- [x] Electron apps: `app.asar` file browser (own reader, `drishti_loader::asar_read`, unit-tested), also from an opened `.app`
- [x] Cloud AI: Anthropic / OpenAI / Gemini / OpenRouter / Groq with the user's key (curl over stdin config), consent step, per-file "keep private", answer level (very simple / normal / technical), numbered facts with clickable citations, tool and lookup results + decompiled code in the facts
- [x] Online lookups (opt-in): VirusTotal, MalwareBazaar (hash only), URLhaus (domains), AbuseIPDB (public IPs)
- [x] Plain-language report: verdict + reasons, who made it (codesign / Authenticode / document metadata), what it can access (entitlements + the developer's own `NS…UsageDescription` text + behaviours), who it talks to (grouped), ~50 SDK/tracker signatures, A–F grades; in the Markdown report too; `/trust` full signature verification
- [x] My Mac: startup items (launch agents/daemons, signer, leftovers, Homebrew) and a scan of installed apps (signer, notarization, permissions, kits)
- [x] UI redesign: Simple/Expert modes, side navigation, Summary / Ask / Safety checks / Hidden details / Look inside / My Mac / sectioned Settings, glossary tooltips, first-run tour, inline icon set, skeleton loaders, light + dark, phone layout
- [x] Tests: `drishti-cli/tests/safety.rs` (keys never returned, 0600 file, bad keys refused, online checks off by default, no path traversal in the source browser, plain report present), unit tests for curl config quoting, key validation, YARA output parsing, plist XML parsing, host grouping, SDK/brand matching, asar reading; Playwright journey rewritten (tour; summary → checks → Expert → function → graph → rename; desktop + phone) — 3/3 pass; `make check` green
- [x] Memory: Telegram opened + analysed + insights/plain report + tools list: peak footprint 244 MB (budget ~250 MB). Tools run in their own processes (Ghidra JVM capped at 2 GB, one heavy tool at a time)

- ILSpy fix: `ilspycmd` is a .NET app host that only finds Homebrew's runtime via `DOTNET_ROOT`; `tools::run` now sets it (`dotnet_root()`), verified by decompiling a test .NET DLL to 3 C# files. All 13 tools available on the dev Mac; capa rules 10.0.0, YARA-Forge core and ClamAV database downloaded.

## Advanced search (2026-11-12)

- One engine (`drishti_disasm::search`) behind the API, the CLI (`drishti search`) and MCP (`search_bytes` upgraded, new `search_code`, query language in `list_functions`). DECISIONS #44–45.
- Modes: text (case-insensitive, UTF-8/UTF-16LE/BE), YARA-style hex, regex over bytes, numbers (int widths + floats, byte order), instruction patterns with `;` sequences (numbers match in either base: `0x1` ≡ `#1`). Scope: whole file, code, data or one section. Paging, per-kind counts, CSV/JSON export, "Copy as YARA", recent searches, search across every file in the library (`GET /api/v1/search`).
- Functions list: query language (`calls:` `callers:` `str:` `refs:` `name:/re/` `size>` `callers=0` `is:leaf|thunk|unreferenced|recursive|named|renamed|noreturn` `section:` `-term`) with inline help. Strings: `/regex/`, kind, minimum length, "used by code"; tables accept `/regex/`.
- Verified: YARA (4.x) agrees exactly with Drishti on the same hex/text patterns (88/88 hits on /bin/ls). WhatsApp (443 MB): byte searches 0.15–1 s; instruction search over 1M functions / 30.5M instructions ≈ 4 s after analysis (was 60 s+ before the allocator fix + bounded rendering + threads).
- Fix: the `DRISHTI_MEMSTAT` counting allocator now only counts when the variable is set; its atomics were slowing every multi-threaded path.
- Tests: 6 new engine unit tests; E2E journey gains an instruction search that jumps to code.

## Known gaps / next steps
Full ordered plan with acceptance criteria: [ROADMAP.md](ROADMAP.md).

- ARM32/Thumb, MIPS, RISC-V, PPC: display-only (capstone); no analysis yet.
- AArch64 jump-table variants without a preceding `cmp` bound are capped at 64 entries.
- Chrome-scale binaries: back under the 450 MB budget after Day 3 (peak footprint 419 MB for `functions`, was 488 MB). Next lever: the per-function `Func` summary.
- Corpus binaries only build on macOS (`clang -arch`), so Linux CI skips corpus-based tests and E2E.
- Phase 3 (engine adapters, comparison, decompiler views): done 2026-11-23 (DECISIONS #87–92), including hardened worker container images with a passing no-network test (`docker/`, `make docker-test`). Server-side dispatch through those containers (C2) stays open.
- Documents: encrypted PDFs (even with an empty password) hide Info strings; Office (OOXML `docProps`, OLE summary info) provenance is the natural next step; no certificate-chain validation for signatures.
- AI: claims are checked (Day 5), but only the five claim kinds; free prose isn't checked; answers aren't cached; not added to the Playwright journey (needs a model in CI).

## Agent analysis round (2026-11-12): Vuln Hunter, NL query, Triage, IR B1
Requested features (6) analysed; built the three that reuse existing infra end-to-end, plus the IR foundation. Binary rewriting kept analysis-only (user choice). DECISIONS #46–51.
- [x] **Vuln Hunter** (`drishti-disasm/src/vuln.rs`, feature 1 SAST + feature 5 analysis): static input→sink **reachability** over the call graph. Sources (recv/read/fread/getenv/accept/…) → sinks (system/exec/strcpy/sprintf/memcpy/scanf/printf-family/dlopen/…), confidence high/medium/low, call paths, honest "not proof" caveat. Fortified `_chk` variants matched + down-ranked. Tests: `drishti-disasm/tests/vuln.rs` (input→strcpy/system path found; clean program has no highs). Telegram: 255k fns, 44 findings, < 1 s, peak footprint 209 MB (= open-only, +0 MB).
- [x] **Natural-language function search** (`drishti-disasm/src/nlq.rs`, feature 6): keyword→`FnQuery` translator, transparent (shows the query), offline (no model needed); `SYSTEM_PROMPT` ready for an AI translator. Unit tests for json+file, shell+complex, size hints, unknown.
- [x] **Triage briefing** (feature 1 triage specialist): MCP `triage` composes verdict + facts + behaviours + IOCs + weak-spot counts + hardening.
- [x] **MCP** (now 16 tools): `triage`, `find_vulns`, `nl_query` — the "autonomous RE team" surface (verified via JSON-RPC round trip on /bin/ls and Telegram).
- [x] **API**: `GET /binaries/{sha}/vulns`, `POST /binaries/{sha}/nl-query` (tested live on the release server).
- [x] **UI**: "Weak spots" page (Simple + Expert, links to code, plain language) and a plain-English box in Functions. Verified in a real browser (Playwright): weak spots render with confidence badges + paths; NL box translates "large complex functions that format strings" → `calls:printf complexity>20` → 3 matches. E2E journey extended with both.
- [x] **`drishti-ir` crate (milestone B1)**: typed P-code-like IR (varnodes, spec §7.4 op set), pretty-printer, reference interpreter; `docs/IR.md`. 7 unit tests (add/carry, signed overflow, load/store, concat/extract, cbranch). B2 (AArch64/x86-64 lifters) and B3 (Unicorn diff tests) are next.
- [x] `make check` green (fmt, clippy -D warnings, web typecheck, all tests, schema fresh). Not committed (user hasn't asked).

## Day 1 (2026-11-14): saved, fuzzed, tagged
- [x] First commit pushed to github.com/vikramballa/drishti; daily checklist in `docs/DAILY_PLAN.md`
- [x] Fuzz: clean 1 h re-run of all 4 targets, 0 crashes (table under "Fuzz run" above)
- [x] `make check` was failing on `cargo fmt` (stray blank line in `drishti-server/src/ai.rs`); fixed, now green (90 tests)
- [x] Tagged `v0.1.0`

## Days 2–4 (2026-11-15): smaller IR, smaller xrefs, checkable AI claims
- [x] **Day 2 — IR shrink** (DECISIONS #52): `RegId(u16)` per-architecture register tables (AArch64, x86-64), `u64` constants + boxed `Wide`, `Var::Mem` removed, typed `Place` destinations, boxed `Intrinsic`. `Var` 32 → 16 B, `Insn` 128 → 56 B (size test). Fixed shift-amount truncation and 128-bit `Concat`/`Extract` overflow. IR tests 7 → 14. `docs/IR.md` updated.
- [x] **Day 3 — xrefs 24 → 12 bytes** (DECISIONS #53): compact table with a side table for out-of-range xrefs; `ANALYSIS_REV` 3, cache format 2. `drishti analyze` output byte-identical (ignoring `started_at`/`duration_ms`) on all 45 corpus files, Telegram (462 MB JSON) and Chrome Framework (1.7 GB JSON).

  | `DRISHTI_MEMSTAT=1 drishti functions` | heap peak before | after | footprint peak before | after |
  |---|---|---|---|---|
  | Chrome Framework (695k fns, 5.2M xrefs) | 589 MB | 434 MB | 488 MB | 419 MB |
  | Telegram (255k fns, 2.8M xrefs) | 224 MB | 178 MB | 220 MB | 187 MB |

- [x] **Day 4 — structured AI claims** (DECISIONS #54): `<claims>` block in the prompt, lenient parser (`claims.rs`, 3 tests including a sample answer parsed into 5 claims), `POST /binaries/{sha}/ai/claims`, UI hides the block while streaming and lists "What this answer claims · not checked yet". Old answers unchanged.
- [x] `make check` green (103 tests), `make e2e` green (desktop + phone), claims endpoint tested on a live release server.

## Days 5–12 (2026-11-15): claim checker, AArch64 lifter, Unicorn differential tests
- [x] **Day 5 — AI claim checker** (DECISIONS #55): `claims::check` against the call graph, imports/linked libraries, strings and addresses through an `Evidence` trait; `/ai/claims` returns `checked: true` with verified / refuted / unverified + a plain reason per claim. UI badges ("Verified" / "Wrong" / "Unverified"), a warning line when something is wrong, and "Unverified" for answers with no checkable claims. Tests: `true_false_and_uncheckable_claims`, `names_and_addresses`.
- [x] **Days 6–8 — AArch64 lifter** (DECISIONS #56): `drishti-ir/src/a64.rs` decodes encodings directly. Integer data processing with flags, every load/store form (pre/post-index, pairs, literal, register offset, exclusive, acquire/release, LSE atomics, LD1/ST1), all branches (b/bl/br/blr/ret/cbz/tbz/b.cond), hints/barriers/thread-pointer reads, SIMD&FP moves; the rest → `INTRINSIC a64.<class>`. 16 unit-test groups run each instruction through the IR interpreter.
- [x] **Day 9 — coverage** (`drishti lift F --coverage`): corpus arm64 -O2 **100%** (netclient 305/305, switches 222/222); Telegram **97.99%** (15,621,397 of 15,941,899 instructions in 255,317 functions; lifting 0.5 s). The rest: SIMD arithmetic 1.06%, `brk` 0.45%, FP arithmetic 0.43%, SIMD memory 0.05%.
- [x] **Day 10 — on demand + byte cap** (DECISIONS #57): `GET /binaries/{sha}/functions/{addr}/ir`, `drishti lift F ADDR`, `LiftCache` (default 64 MB, `DRISHTI_LIFT_CACHE_MB`). Telegram `functions` without lifting: heap peak 178 MB, footprint 188 MB (Day 3: 178 / 187, unchanged). Load test `--cache-mb 64` (all 255k functions lifted twice, 85.6M IR ops): peak held 64.0 MB, 0 over-cap events, 3.0 s. Process footprint rose to 321 MB during that load test (heap peak stayed 178 MB, so this is allocator churn, not the cache); worth watching when the decompiler starts lifting many functions.
- [x] **Days 11–12 — Unicorn differential tests** (DECISIONS #58): `crates/drishti-difftest` (test-only, GPL via Unicorn, not in the shipped binary). Hand-written single instruction + hand-picked list + proptest random states + a per-group run over 37 encoding groups: 0 mismatches (default run 26 s; long run `DIFF_PER_GROUP=2000 PROPTEST_CASES=20000`, 128 s, also 0). Bugs found on the way are fixed with regression tests in `a64::tests` (`diff_test_regressions`, `signed_atomics`; the latter is a Unicorn 2.1.5 bug, and real Apple silicon agrees with the lifter).
- [x] `make check` green (fmt, clippy incl. difftest, typecheck, all tests, schema, difftest); `make e2e` 3/3. Not committed (user hasn't asked).

## CI repair + fuzz finding (2026-11-15)
- [x] **Fuzz finding fixed:** the weekly CI fuzz run (`disasm` target) found an ELF whose `.init_array` `sh_size` was ~2⁶⁴; the loader scanned it pointer by pointer (hung for 10+ min locally). `elf.rs` now bounds each array by the bytes in the file, uses saturating arithmetic, and caps the total at 2²⁰ pointers. Input kept as `drishti-loader/tests/fixtures/fuzz/elf-huge-init-array.bin` (regression test passes in < 1 s; without the fix it hangs).
- [x] **CI lint failures fixed** (DECISIONS #59): toolchain pinned to 1.100.0 via `rust-toolchain.toml`, newer clippy lints fixed, workspace metadata inherited, actions bumped to checkout/setup-node v5 (Node 24).

## Day 13 (2026-11-15): engine comparison backend
- [x] `GET /binaries/{sha}/compare?sort=score|addr&offset=&limit=&only=&engines=` (DECISIONS #60): Drishti vs Ghidra vs radare2 per function — found-by, extent per engine, boundary agreement, block difference, call-set Jaccard, disagreement score 0–100; summary (found by all, boundaries agree, mean Jaccard, per-engine "only this engine found it"). Engines run in the background in the sandbox; the response says `running` until they finish.
- [x] Live on the release server: netclient-arm64-O2 23/23 functions found by all three, 23 boundaries agree, Jaccard 1.0 (Ghidra 5.3 s, radare2 77 ms). `/bin/ls` (universal): 133/137 found by all, 131 boundaries agree, mean Jaccard 0.98; top disagreement: Ghidra splits `0x1000038e4` into two functions.
- [x] Bug fixed: radare2 could read the wrong slice of a universal binary with two AArch64 slices (also affected the radare2 decompile view).
- [x] Tests: 4 scoring tests (`compare.rs`: full agreement, scored disagreement, non-function call targets ignored, three-engine missing share) + radare2/Ghidra output parsers. `make check` green.
- [x] **Linux CI corpus failure fixed** (DECISIONS #61): glibc's `register_tm_clones` was swallowed by `frame_dummy`'s backwards tail jump; backwards jumps are now tail calls (`ANALYSIS_REV` 4). macOS CI job (incl. E2E) is green after the toolchain pin.
- [x] **Linux CI: behaviours named PLT stubs instead of callers** (DECISIONS #62): shared `import_users` resolves thunks to their callers (also fixes the same gap in the vulnerability finder on ELF); ELF fixture test on macOS too.
- [x] **Linux CI: GNU ld `.plt` FDE hid all PLT stubs** (DECISIONS #62): stub sections ignore FDE ranges (`ANALYSIS_REV` 5). The Ubuntu-built corpus sample is a fixture, so this is tested on macOS too; CI uploads `linux-samples` when the Ubuntu job fails.

## Cleanup round (2026-11-15): duplicated helpers
- [x] Behaviour-preserving cleanup, no new dependency, no schema or API change: one copy each of `host_of` (server `util.rs`), `le16`/`le32`/`be32` and `uleb` (loader `util.rs`), `sext`, `x86_bits` and `capstone_a64` (disasm), `symbol_names` (CLI), `search::width_bytes` (CLI + MCP). Removed the unused `a64::lift_bytes` and the unused `thiserror` dependency of `drishti-server`. `make check` green.
- [ ] Left for a decision: `openapi()` lists about half of the routes; `Function.decompiled` / `Decompilation` / `Variable` are never populated; the old `?hex=` / `?text=` search parameters have no caller in the repo.

## App-shredder Phase A/B (2026-11-18): `drishti app`
- [x] New `drishti-bundle` crate (DECISIONS #63): unpack a `.app` directory or `.ipa`, enumerate every piece, and emit a `BundleReport` (identity, main Mach-O via the loader, embedded frameworks, `.appex` extensions, third-party SDKs, capabilities, URL schemes). `drishti app <path> [--json]`.
- [x] Self-written, bounds-checked plist reader (`plist.rs`) for both binary (`bplist00`) and XML Info.plist/entitlements — no new external dependency. 4 unit tests (XML, entities, binary round-trip, malformed→None).
- [x] SDK fingerprinting + capability extraction (`sdk.rs`): evidence-based SDK table over framework/linked-lib names; capabilities from `NS*UsageDescription`, `UIBackgroundModes`, entitlement keys. 2 unit tests.
- [x] Proven on `/Applications/Telegram.app`: universal stripped Mach-O (93 linked libs), Sparkle SDK, Camera/Mic/Location (with reason strings), 29 frameworks, TelegramShare.appex, schemes `tg`/`telegram`. 7 crate tests pass; clippy `-D warnings` clean.
- [ ] Next: feed entitlements (code-signature blob / `embedded.mobileprovision`) into capabilities; `.ipa` executable deep analysis (extract slice → functions/strip-state); Phase C (Obj-C/Swift class dump via `rabin2 -cc`), Phase D (Android DEX via jadx), Phase E (patch/repackage/re-sign, gated to own/authorized apps).

## App-shredder Phases C–E (2026-11-18): read the code + patch
- [x] **Phase C — class dump + decompile** (DECISIONS #64). `drishti classes PATH [--filter S] [--methods]` lists Obj-C/Swift classes + methods (names survive stripping) via sandboxed radare2 `icj`, each method with its address; `--filter` is the "find the chat / file-storage code" query. `drishti decompile PATH ADDR` reads one function's pseudo-C (radare2 `pdc`, or `pdg` with r2ghidra). Reached from the CLI via `state::cli_state` + blocking wrappers — no new tokio dep, still sandboxed.
- [x] **Phase D — Android/Java source** (DECISIONS #64). `drishti source PATH` runs JADX (sandboxed) on `.apk/.dex/.jar/.class` → Java tree (package, permissions, file count). `source::jadx_path`.
- [x] **Phase E — gated patch** (DECISIONS #65). `drishti patch PATH --at ADDR --bytes HEX [--sign] --i-own-this` byte-patches a copy (addr→offset via `Image::va_to_offset` + slice offset) and re-signs with `codesign`. Refuses without `--i-own-this`.
- [x] Verified on real targets: Telegram (16,460 classes / 35,803 methods; decompiled the download-finished handler), a compiled `.jar` round-tripped through JADX, and a `/bin/ls` copy patched to `nop` + re-signed that still runs. `make`-level checks: bundle 8 tests, server/cli suites green, clippy `-D warnings` clean, fmt clean.
- [ ] Next: `.ipa` executable extraction so classes/decompile work on an ipa directly; `pdg` (r2ghidra) for cleaner C; expose classes as a server endpoint + Compare/Classes tab; assemble `--asm` for patch (currently raw `--bytes`).

## Fix (2026-11-18): Ghidra decompile failed under ~/.drishti
- [x] Ghidra's headless analyzer rejects project/import paths containing a dot-led component (`.drishti`), so all Ghidra decompiles failed in the web UI; radare2 was unaffected. Ghidra now runs entirely from a dot-free temp base (DECISIONS #66). Verified on debug + live release server; clippy/fmt/tests green.

## 2026-11-18 (cont.) — Ghidra reuse bug
- Fixed `Requested project program file(s) not found: input.bin`: non-fat Mach-O is imported via a symlink, Ghidra stores the program under the symlink *target*' basename (e.g. `ChatGPT`) but Drishti recorded the symlink name. Now records the canonicalized name + self-heals (wipe & re-import once) on any stale/renamed/corrupt project. DECISIONS #67. Verified: 3 ChatGPT functions decompiled in sequence (import + two project-reuse calls that used to fail). clippy/fmt clean. Not committed.

## 2026-11-18 (cont.) — Encrypted code handled honestly
- App Store (FairPlay) binaries (`cryptid != 0`) have ciphertext code; the decompile view used to run the engine on it and show garbage as "code". Added `Image.encrypted` + `encrypted_range` (VA) and `FileInfo.encrypted`; decompile now returns `status:"encrypted"` with a plain explanation (what you CAN read: names/strings/SDKs; how to get code: an on-device decrypted dump) for addresses in the encrypted range, while the unencrypted stub still decompiles. Schema regenerated. DECISIONS #68. Verified end-to-end with an injected-encryption Mach-O (fresh sha): inside range -> explained, outside -> allowed, both engines. clippy/fmt/tests green. Not committed.

## 2026-11-18 (cont.) — Source browser: assets not garbage
- "Look inside" showed images/fonts as mojibake (decoded binary as text). Backend now classifies files (text / image data-URL / typed binary marker) and frontend renders images inline, shows a clean placeholder for other binaries, and adds a "Code only" filter. DECISIONS #69. Verified in-browser on claude.asar (PNG renders, woff2 placeholder, JS is code, base64 byte-exact). clippy/fmt green. Not committed.

## 2026-11-20 — Attention map + "what does this function calculate?" (DECISIONS #70–73)
- [x] Attention map: 18 engagement mechanics × name evidence from classes/methods/ivars/strings (native, all embedded frameworks) and DEX classes/methods/fields/string-uses (Android); background task + cache; CLI `drishti attention`, MCP `attention_map`, UI page with filter, per-class drill-down, Explain.
- [x] DEX reader with const-string → method links (`drishti-loader/src/dex.rs`), fixture + tests.
- [x] Explain engine: symbolic walk over the IR with Objective-C names (chained fixups + dyld-info binds), typed nested ivars, outlined helpers, inner functions and blocks followed; Java via JADX single-class. CLI `drishti explain`, MCP `explain_function`.
- [x] Verified on WhatsApp.app (18/18 mechanics, 16.6 s, 578 MB peak; time-spent monitor explained: 30 s idle → new session) and in a real browser (desktop + phone width).
- [ ] Not yet run on a real Instagram APK (mirrors block automated download) — needs a user-supplied `.apk`/`.xapk`.
- [ ] App Store iOS binaries stay unreadable without a decrypted dump (reported honestly).


### 2026-11-20 (second round) — accuracy: conditions, who-uses, ranking (DECISIONS #74–76)
- Explain steps now carry **when** they run (control dependence from post-dominators per function/block; `cmp`/`fcmp`/`ccmp`/`cbz`/`tbz` phrased; loops from dominators). Java too (if/else/loops).
- **`drishti uses PATH NAME`** / MCP `find_uses` / UI "Who uses" + "Callers": every function that reads/changes a variable or calls a method, with the steps and their conditions. Native via a one-pass reference scanner (`refscan.rs`) + own-class methods + accessors; blocks attributed to their creating method. Android via `dex::refs_to`.
- Attention report ranks by real use ("used in N places"); members of a class named for a mechanic are evidence; class dump cached (11 s → 1.3 s for a WhatsApp query).
- Verified on WhatsApp: `WATimeSpentMonitor._lastActivityTime` (3 writers, reader with "If `now - self._lastActivityTime` is more than 30 …"), `-[WAPreferences setTimeSpentLastActivityTime:]` (block of `applicationDidEnterBackground`), `WAStatusViewerOrganicDwellVisitState._focusedTime` (status-viewer dwell time, 6 functions).
- Open: Instagram APK still needs a user-supplied copy; ivar use counts are unknown for fixed-offset ivars (uses query finds them, the report count does not).

### 2026-11-20 (third round) — attention map accuracy: no more false positives (DECISIONS #77)
- Bug: every app looked engagement-driven (remote-control apps Macky/AnyDesk/RealVNC got 8/6/13 mechanics from library and look-alike names).
- Fix: context-gated ambiguous words, library attribution (`libs.rs`, ~70 libraries), per-mechanic confidence (clear/likely/weak hint), overall verdict with "what its own code is about", set-aside names listed for checking. UI verdict card, confidence chips, weak hints, libraries section; CLI prints the same.
- Verified: Macky/AnyDesk/RealVNC → none; Telegram → some; WhatsApp → many (4 s, 208 MB peak). UI checked in a browser on Macky and Telegram.
- Open: no Instagram APK to calibrate Android thresholds; topic words are a rough summary.

### 2026-11-20 (fourth round) — app vetting for security teams and governments (DECISIONS #78)
- `drishti vet` (app or folder, --policy, --json, --md, --out, --verify), `drishti sbom`, MCP `vet_app`/`sbom`, endpoints `/vet`, `/vet/policy`, `/vet.md`, `/sbom.cdx.json`, UI "Security review" page (desktop + phone checked in a browser).
- OWASP MASVS v2 mapping (verified against OWASP sources), Apple privacy-manifest compliance, Android binary-manifest audit, secrets, SBOM (CycloneDX 1.5, schema-valid), integrity digest, policy gate with exit codes, fleet review.
- Calibrated on 44 installed apps: removed false positives found on real apps (PEM markers, non-random "tokens", localhost ATS exceptions, browsers' ATS, hardened runtime for App Store/Apple apps, launcher stack canary). Spot-checked against codesign/plutil.
- docs/VETTING.md describes the capability for buyers.
- Open: CVE matching for components (needs a vulnerability feed), Android network-security-config (needs resources.arsc), no real APK on this machine (Android covered by a synthetic APK test), STIX export, PDF report.

### 2026-11-20 (fifth round) — App explained + readable explanations (DECISIONS #79)
- The user's screenshots (Hopper) came from the old server binary still running on :7878 (old cache, "viewport" pattern) — the new build reports Hopper correctly ("No sign of engagement design"). Restart `make serve` after `make release`.
- New "App explained" page / `drishti understand`: the whole app's story, feature areas, each class's role, key functions in plain words with Explain / Code / Callers, what classes keep, entry points, libraries, search over all classes.
- Explanations now read like sentences: Swift names, no runtime plumbing, dotted call chains, Apple four-char codes decoded, arguments named after the selector, pseudo-code for any function, optional AI "explain simply".
- Open: long functions still produce long step lists (AI button helps); SwiftUI screens have no named functions in stripped apps; areas for obfuscated Android apps are rough.

### 2026-11-22 — data-collection inventory: what an app can learn about your device (DECISIONS #80)
- New `drishti-bundle/src/sources.rs`: a catalogue of 25 privacy-relevant **data sources** in 5 groups (device state, identity, sensors, personal data, app & network context) — battery & charging state, screen, motion, clipboard, location, contacts, photos, camera, microphone, Bluetooth, advertising ID, hardware identifiers, installed apps, usage stats, network/SIM, and more. Each has a plain "what it is" and "why it matters".
- Matching is by name against everything the app keeps readable: native imports, Objective-C selectors (`__objc_methname`), class names, string literals, and — for Android — every DEX method reference and string literal, plus manifest permissions and Info.plist usage keys. Platform-gated (Android needles only match Android code) to avoid cross-platform noise.
- Every source is marked **declared** (Info.plist usage key / Android permission) and **reachable in code**; a source reachable but not declared, where the platform expects a declaration, is the flag. Also reports declared-but-unused (dead capability).
- Surfaces: `drishti data PATH [--only G|ID] [--json]`, MCP `data_inventory`, `GET /binaries/{sha}/data`, and a shared `Report` type (Serialize + Deserialize for the result cache).
- Verified: `/bin/ls` (only `sysctlbyname`), Macky.app (9 sources, 0 declared — correct: no usage keys), **Telegram.app: battery/charging (`batteryLevel`, `isLowBatteryLevel`, `remoteBatteryLevel`) surfaced** with 12 sources reachable / 3 declared in ~2.4 s (debug). 8 unit tests + MCP round-trip test.
- Open: name-based evidence (a name doesn't prove the value is used or sent); FairPlay-encrypted iOS binaries limit code checks; R8/ProGuard-obfuscated Android needs the string-deobfuscation work to reach parity.

### 2026-11-22 (second round) — Phase 1: Data & sensors + Rules & thresholds (DECISIONS #81)
- **`drishti rules PATH [--only K] [--limit N] [--json]`** (new `drishti-disasm/src/rules.rs`): the limits and weights an app's own code compares against and scales by, in plain words — the "knobs" behind ranking, timers and gates. It walks functions with the same symbolic interpreter `explain` uses and keeps the comparison/scaling steps (`threshold`, `weight`, `ratio`, `percent`, `comparison`), each tied to its function and address. Bounded by a function cap, a 2000-rule cap, a wall-clock budget and a skip of very large functions; says so when partial.
- Surfaces: CLI above, **MCP `rules_table`** (uses the in-process analysis), **`GET /binaries/{sha}/rules`** (6 s budget), and a UI page.
- **Two new UI pages** (Simple and Expert mode): **Data & sensors** (`/data` — the Track-1 inventory, grouped, with a "read by the code, not declared" flag and per-source evidence) and **Rules & thresholds** (`/rules` — rules grouped by function, kind chips, filter, a "Code" button that opens the function). Nav entries added; format-gated (data: app formats; rules: Mach-O).
- Verified: unit tests (rules extraction, data catalogue) + MCP round-trip; browser-checked on Macky (data: 6 reachable, 2 not declared) and /bin/ls (rules: 108 rules, 69 limits) at desktop 1400 px and phone 390 px; one mobile layout bug (card header collision) found and fixed. `cargo fmt`/`clippy -D warnings`/tests green.
- Open: rules covers the client side only (a server-sent value is not visible statically); rules needs ARM64 machine code.

### 2026-11-22 (third round) — Phase 2 first slice: value-flow taint (DECISIONS #82)
- New `drishti-disasm/src/taint.rs`: **intraprocedural value-level taint** on the AArch64 IR. It interprets the lifted IR of a function and follows the taint of a value from a source call (`read`, `recv`, `getenv`…) into a dangerous call (`system`, `strcpy`, `memcpy`, `dlopen`…), naming the exact argument that carries the bytes and both addresses. It tracks a per-register **taint** origin and a coarse **location** (`sp + k`, a global) so a buffer whose pointer is recomputed (`add x0, sp, #k`) is still recognised as the one the source filled. Caller-saved registers are clobbered on any call, so nothing is claimed to survive a call it might not.
- This is the upgrade the roadmap called for: `drishti-disasm::vuln` (call-graph reachability) now appends "Proven by value flow: the value from `X` is passed as argument N of `Y`" to a finding when the taint walk confirms it.
- Surfaces: CLI `drishti taint PATH [--only S] [--limit N] [--json]`, MCP `taint_flows`, `GET /binaries/{sha}/taint`, and a **Proven value flows** section on the Weak spots page.
- Bugs found and fixed while building it (all real, caught by tests): (1) the buffer's location was read *after* the caller-saved registers were clobbered, losing the tainted stack slot; (2) the report blamed whichever argument register was tainted rather than the one the sink uses — a per-sink argument table fixed it; (3) register ids are `arch_tag << 8 | index` (x0 = 256, sp = 287), not 0–33, so the id constants are now looked up through `drishti_ir::Arch::reg`; (4) locations were not tracked through lifter temporaries (`t0 = ADD sp, #0x18; x1 = t0`), which broke the common stack-buffer case.
- Verified: unit tests (source table, sp-offset arithmetic) and two integration tests that compile a fixture with clang and require `read → system` (arg 1) on arm64; MCP round-trip; live server check (`/vulns` shows the proven note, `/taint` returns the flow); browser check of the Weak spots page. Scope, stated everywhere: **one function only** — a value crossing a call boundary is not followed yet, and it is **ARM64 only**.

### 2026-11-22 (fourth round) — Phase 2 complete: interprocedural value-flow taint (DECISIONS #83)
- The taint engine now follows a value **across call boundaries**: a tainted argument becomes the callee's tainted parameter, and a callee's tainted return value taints the caller's `x0` after the call, to a fixpoint over the call graph (`taint::interprocedural`, a worklist with a reverse call graph to re-run callers when a return summary grows). The report names both functions: `system (arg 1) ← read in _main`.
- Every surface now uses it: CLI `drishti taint`, MCP `taint_flows`, `GET /binaries/{sha}/taint`, and the Weak spots "Proven value flows" section (which now shows the source function when it differs from the sink's). `taint::scan` (intraprocedural) stays as a building block.
- Verified: a new integration test compiles a fixture with `read()` in `main` and `system()` in a non-inlined helper and requires the flow to be found with the sink in the helper and the source in `main`; plus the existing same-function test. 197 → 198 tests, clippy `-D warnings` clean, browser-checked.
- Still open in Phase 2: flows that pass through an indirect call (`objc_msgSend`, function pointers) stop there, and the engine is AArch64 only.

### 2026-11-22 (fifth round) — Phase 2 complete: `drishti-analysis`, SSA + dataflow (milestone B4)
- New crate **`drishti-analysis`** — the dataflow layer over the lifted IR. `Cfg::build` (basic blocks + edges, IR lifted per block), `Dom::compute` (immediate dominators, Cooper–Harvey–Kennedy), `loops` (natural loops from back edges, with an `irreducible` flag rather than a false clean bill), `Dom::frontier` (dominance frontiers), `ssa::SsaFn::build` (Cytron φ placement + rename), `ssa::verify` (the contract), and `passes` (copy propagation, constant propagation, dead-code elimination).
- The verifier is the milestone's acceptance test and it earned its keep: it caught **two real bugs** the implementation had — (1) `SsaOp::uses()` omitted φ operands, so dead-code elimination removed values a φ still referenced (122 complaints on the corpus); (2) a φ that refers to its own result on a back edge (a legal loop-carried value) was rejected. Both fixed: φ operands are uses, a self-referencing φ operand is allowed only on an edge the φ's own block dominates, and trivial φs (a value merged with itself) are eliminated with a dominance guard.
- Surfaces: CLI `drishti ssa PATH [--only S] [--show] [--limit N] [--json]` and MCP `ssa_form`.
- Verified: synthetic CFGs pin the algorithms (a diamond's idom/frontier, a counted loop's header/latch/body, a φ at the join, an agreeing φ folding to a constant, dead code removed); the acceptance test builds SSA for **187 functions** of the prebuilt corpus plus a purpose-built program with nested branches, a `for`, a `while` and a `switch` at -O0/-O1/-O2 — **183 φ nodes, 62 functions with loops, 0 verifier complaints** after all three passes. Clippy `-D warnings` clean, fmt clean, schema unchanged.
- Honest scope: SSA versions registers and lifter temporaries; **memory is not versioned** (no memory SSA), so a `Load` is a use of the address only. Still open from B4: nothing — the remaining B-milestones (B5 stack frames/ABI, B6 type recovery, B7 the decompiler) are separate.

### 2026-11-23 — Phase 3: React Native / Hermes bytecode reader (DECISIONS #85–86)
- New `crates/drishti-loader/src/hermes.rs`: a bounds-checked reader for **Hermes bytecode** (HBC), the format React Native compiles its JavaScript to. It returns the bytecode version, source hash, counts, the full **string table** (each string flagged identifier or literal, UTF-8 or UTF-16), the **function table** (name, params, bytecode size, code offset) where the layout is known, and the **Metro/CommonJS module table** where it validates. Nothing is executed; malformed input yields fewer results, never a panic (`hostile_input_is_safe`).
- Version-sensitive parts are **detected, not assumed**: the small function header is 16 bytes up to about Hermes for RN 0.72 and 12 bytes later, and the string table is located by validating the string-kind run-length encoding against the header's own `string_count` and decoding every entry. A layout this reader has never seen produces no functions (rather than wrong ones) and says so in a note.
- Fixtures are **real compiler output**, committed with their `.js` source and a README: `hermes-engine` 0.11 (version 84) and current `hermes-compiler` (version 99), plus a UTF-16 fixture (accent, emoji surrogate pair, CJK). Every expected string, function name, parameter count and bytecode size is what `hermesc -dump-bytecode` prints — ground truth, not a self-made encoder: v84 gives all 24 strings and the 8 function names exactly (`global`, `measureWatchTime`, `logEvent`, `sendAnalyticsEvent`, `nextReelAutoplay`, `prefetchNextItem`, `autoplayVideo`, `batteryTelemetry`).
- `Format::Hermes` (schema regenerated) + detection by the 8-byte magic; `file_info` names the toolchain (`hermes`, `react-native`).
- **Attention map** (`feed_hermes`): bundles are read out of an APK (`assets/index.android.bundle`), an `.ipa`/`.app` (`main.jsbundle`) or as a bare file, found by **magic** (a `.bundle` folder is usually localisation data), listed as their own file with version/string/function counts, and every string is fed as evidence exactly like a native string literal. Verified on a synthetic APK whose bundle is real Hermes bytecode: the `watch_time` mechanic appears with `reels_watch_time_ms`, `reel_view_duration` and `nextReelAutoplay`; a non-Hermes `.bundle` is not read (both are tests). `drishti attention <bundle>` on a real bundle prints the same verdict/evidence structure as for native code — the Phase-3 acceptance criterion.
- Surfaces: CLI `drishti hermes PATH [--strings] [--limit N] [--json]` (bundle, app folder, or archive), MCP `hermes_bundle`, `GET /binaries/{sha}/hermes[?strings=1&limit=N]` (counts without materialising the table by default), Overview format label "React Native app code (Hermes bytecode)".
- Open: the newer Hermes function-header layout is not decoded (names are still in the string table); the module table is read only when every entry validates; **no JavaScript decompiler** — this is a name/string/function-level account, not value flow, and the same limits apply to `data`/`rules`/`vet` on a bundle. Flutter (Dart AOT) is a separate reader and remains open.

### 2026-11-23 — Phase 3: engine adapters, comparison, synced decompiler views (DECISIONS #87–91)
- **angr adapter** (`scripts/drishti_angr.py`, `tools/angr.rs`): on-demand decompilation plus a `--list` mode that emits angr's function list (`addr`, `size`, `blocks`, `calls`, `name`) for the comparison engine. Three bugs found and fixed while wiring it: a generator has no `len()` (`sum(1 for _ in f.blocks)`), `get_call_target` returns a single address rather than a collection, and PLT/simprocedure entries were being counted as real functions (now excluded so engines compare like with like). Verified against `corpus/out/netclient-arm64-O2`: 9 functions, `_main` 312 B / 19 blocks / 11 calls.
- **Comparison covers three engines** (`GET /binaries/{sha}/compare`): Ghidra, radare2 and angr, each cached per `(sha, engine, version)` in the sandbox and scored per request. angr is capped at 16 MB because its CFG is Python; Ghidra at 12 MB; radare2 at 32 MB. `netclient-arm64-O2`: 23 functions, 9 found by all three, mean call Jaccard 0.98, 6 high-disagreement rows.
- **Compare tab** (`web/src/views/Compare.tsx`): engine chips with per-engine timing, the function list sorted by disagreement score (or address), and a sheet that opens the external decompilers' pseudocode side by side. Panes scroll together by address; the address↔line map comes from Ghidra's decompiler syntax tree. The pane set is the external engines only — Drishti has no pseudocode of its own, so a "drishti" pane would be empty.
- **Ghidra `line_map`** (`scripts/DrishtiDecompile.java`): each decompiled line is mapped to the instruction addresses it came from, read from the decompiler's syntax tree. Two real bugs fixed: `tidy()` used to collapse blank lines and renumber the source, which silently shifted every line→address mapping; and the script's local variable shadowed the outer `Address`, so the script failed to compile and Ghidra reported a bare `ClassNotFoundException`.
- **Ghidra integration bugs fixed**: (1) a changed script was not picked up because Ghidra caches compiled bundles under `osgi/compiled-bundles` — the cache is now cleared whenever the script source changes; (2) a half-finished import left a project without the marker file, so the next run failed to import into it — the heal path now also re-imports when the log says the import failed.
- **No-network guarantee is a test**: `tools::sandbox_tests::worker_cannot_reach_the_network` runs `curl` through the same sandbox path the engines use and requires the connection to fail fast (literal IP, so DNS cannot be blamed). This is the Phase-3 acceptance criterion for worker isolation.
- **E2E**: a new Playwright journey opens the Compare tab, waits for the engine chips, and opens a function's panes when rows exist. All 5 journeys pass.
- **Corpus acceptance sweep** (spec Phase 3): all **45** corpus binaries compared with all four engines, every one `done` (drishti, ghidra, radare2, angr); 88 decompile calls — 45 angr and 43 Ghidra succeeded, 2 Ghidra calls failed at addresses only angr reported (padding between functions) with the clear message "Ghidra has no function at this address…". 86 of 88 results carried a non-empty `line_map`. So the acceptance rule "Ghidra and angr results are schema-valid or fail with a clear error" holds for the whole corpus.
- **Hardened worker containers** (`docker/`, DECISIONS #92): three images — `drishti-worker` (the single binary), `drishti-angr` (the angr adapter + interpreter) and `drishti-ghidra` (worker + JDK 25 + Ghidra 12.2 so the binary drives headless Ghidra in-container). `docker/run-worker.sh` applies every §8.2 setting (no network, read-only rootfs, input `:ro`, dedicated writable output, `tmpfs /tmp`, non-root, `--cap-drop ALL`, `no-new-privileges`, custom seccomp, pids/memory/cpu limits, wall-clock timeout), and `docker/test-no-network.sh` (with `docker/netprobe.py`) is the §8.3 acceptance test using a **raw IP**. Two profiles: `seccomp.json` (default; Docker's usual deny list, sockets allowed because the JVM needs a loopback socket) and `seccomp-strict.json` (opt-in; denies the whole socket family for the core worker and angr). Verified 2026-11-23 (linux/arm64, Docker 29.6.2): all three images build; the worker emits a `normalized.json` that validates against the schema under the full hardening (15 functions on `switches-arm64-O0`); angr runs its adapter in-container (9 functions); Ghidra imports a real Mach-O under `--network none` + seccomp; every no-network check passes (under the strict profile the angr probe shows `socket()` denied). `make docker-worker` / `make docker-test`; skipped with a note when Docker is not running. Real bugs found: `bookworm-slim` runtime vs trixie builder → `GLIBC_2.39 not found` (runtime now `trixie-slim`); and a single socket-blocking seccomp profile broke Ghidra (`ExceptionInInitializerError` from `FileIDFactory`'s loopback `ServerSocket`) — hence the two profiles.
- Open: the server still dispatches engines as host `sandbox-exec` subprocesses (DECISIONS #33) rather than through these container images — the images exist and are tested, wiring the scheduler to them (C2) is the remaining step. The comparison's per-engine "options" key is the engine version only; there are no user-tunable engine options yet.

### 2026-11-23 — Phase 4: more formats (Android, .NET, Java, WASM, documents) (DECISIONS #93–95)
- **Archive safety (§8.4)** — `drishti-bundle/src/archive.rs`: per-entry and total uncompressed caps, a compression-ratio zip-bomb guard, and path-traversal/symlink rejection (listed, never written). Six tests: normal extraction, traversal, absolute path, symlink, ratio bomb, total-size bomb. All pass.
- **APK shredding + native libraries** — `analyze_apk` in `drishti-bundle/src/lib.rs` (was wrongly routed to the IPA path, so `drishti app` failed on APKs with "not an ipa"). It reads the manifest (binary AXML, with a plain-text fallback), reports package/version/permissions/components, and lists each `lib/<abi>/*.so`. `drishti-bundle/src/native.rs` extracts the libraries safely. CLI `drishti app <apk>` and `drishti natives <apk> [--out DIR]`; server `GET /binaries/{sha}/natives`.
- **UI** — `Natives` component in `web/src/views/Overview.tsx` shows an APK's native libraries with an Open button that navigates to the `.so` as its own binary. Browser-verified on a sample APK.
- **Acceptance verified end to end** (spec Phase 4): sample APK → Java sources browsable (JADX, 3 files), permissions listed, native `.so` decompiled by Ghidra (`_main` → pseudo-C, `line_map` non-empty); sample .NET DLL → C# (`Calculator.cs`, `Greeter.cs`); sample JAR → Java; sample WASM → `.wat`; sample PowerPoint macro → finding (oletools flags the VBA and names the auto-run entry).
- Adapters all present and available: JADX, ILSpy, wabt, binwalk, oletools, YARA.
- **Gate:** `make check` exit 0 (33 suites), fmt clean, clippy `-D warnings` clean; `make e2e` 5/5 journeys pass.
- **Open:** firmware (binwalk) is scan-only; the "Android view" is the existing "Look inside" + "App explained" surfaces rather than a dedicated package-tree page; there is no dedicated findings page beyond Vet/Weak spots.

### 2026-11-23 — Phase 5 (B2): the x86-64 lifter, end to end (DECISIONS #96)
- The x86-64 half of B2 is now correct and wired in. `drishti-ir/src/x64.rs` lowers `iced-x86`'s decoded form (never a hand-rolled decoder, per the roadmap) into the same IR the AArch64 lifter targets, so the whole dataflow stack works unchanged.
- **Real lifter bugs found and fixed by the differential suite**, each with the Unicorn ground truth that exposed it:
  - `OF` was mapped to register-table slot 22, which is `DF`; `OF` is 23. Every `cmp`/`sub`/`sbb`/`neg`/`imul` compared wrong on OF. (`add`/`adc` happened to agree because `Scarry` was already right, which is why the bug hid.)
  - `imul r64,r64` multiplied the source by itself; the two-operand form is `dest = dest * src`.
  - `xchg` read its second operand lazily *after* the first write, so `rsp`-free swaps silently kept one register unchanged. Both operands are now snapshotted into temps first.
  - Shift flag CF/OF read the operand *after* the destination register had been overwritten (again a lazy `Var::Reg` read) — `shr rax,1` with `rax=1` reported CF=0. The source is now snapshotted.
  - Shift counts were not masked to 5/6 bits, so `shr rax,cl` with `cl=0xF0` became an out-of-range shift returning 0 instead of shifting by 48.
  - `push`/`pop`/`leave` used an 8-**bit** width where they meant 8 **bytes**, so `push r64` wrote one byte to the stack.
  - `cwde` was tested with the `0x66 0x98` encoding, which is `cbw`; the test case was wrong, not the lifter.
- **Differential tests**: `crates/drishti-difftest/tests/x64_unicorn.rs` — seven groups (moves/extends, arithmetic/logic, shifts, compares/conditionals, stack/control, sign-extend) comparing all 16 GPRs, CF/PF/ZF/SF/OF, the bytes written and the next PC against Unicorn. **7 passed, 0 mismatches.**
- **Coverage**: `drishti lift corpus/out/netclient-x86_64-O2 --coverage` → **97.72%** (300/307), above the ≥95% acceptance bar; the rest are `movaps`/`xorps` (SSE) and `rol`, which fall back to `INTRINSIC x86.other`.
- **Analysis wiring**: `drishti-analysis::Cfg::build` now dispatches on `img.arch` (AArch64 word-by-word, x86-64 via the new public `drishti_disasm::lift::lift_x64_range`), so dominators/loops/SSA/passes run on x86-64 unchanged. The SSA verifier passes on **`netclient-x86_64-{O0,O1,O2,O3,Os}` — 9 functions each, 0 verifier problems** (the B2 acceptance criterion).
- **Gate:** `make check` exit 0 (34 suites), fmt clean, clippy `-D warnings` clean (also fixed a pre-existing `collapsible_if` in `x64::mem_addr`), schema unchanged.
- **Still open for Phase 5**: value-level taint on x86-64 (`drishti-disasm::taint` hard-codes AArch64 registers) and the `read`→`system` fixture — both need the calling conventions; **B5 (stack frames + AAPCS64/SysV/Win64 ABI + argument recovery)** and the IR toggle in the UI are untouched.

### 2026-11-23 — Phase 5 (B5): stack frames and calling conventions (first slice) (DECISIONS #97)
- New `drishti-analysis/src/abi.rs`. One `Abi` names where a function's arguments, return value, stack pointer, frame pointer and return address live, and is chosen from the image (`Arch::Aarch64 → AAPCS64`; `X86_64 → Win64 for a PE, System V AMD64 otherwise). On top of it:
  - `Frame::detect` walks the **entry block's lifted IR** and follows the stack-pointer offset (through the lifter's temporaries), so it recovers the frame size as the deepest the stack pointer is pushed, the frame-pointer setup (`mov rbp,rsp` / `add x29,sp`), the return-address save (`x30`) and every callee-saved spill, by reading the addresses the prologue stores to. Arch-agnostic: it works on x86-64 because `push rbp` lifts to `rsp = rsp-8; store [rsp] = rbp`, which the same offset tracking follows.
  - `Signature::recover` counts the leading argument registers a function **reads before it writes**, and whether a value is written to the return register. The `xor r,r` / `sub r,r` zeroing idiom is excluded, so a scratch `xor ecx,ecx` is not mistaken for a fourth argument.
- Surface: **`drishti frames FILE [--only S] [--limit N] [--json]`** — per function: frame size, `fp`/`--`, recovered params with their registers, and whether it returns.
- **Verification is against the corpus binary's own source** (`corpus/src/netclient.c`), not a hand-made expectation: `crates/drishti-analysis/tests/frames.rs` compiles that `.c` for arm64 and x86-64 at -O2 and asserts the recovered counts. 7 of 9 match on both arches — `_main` 2, `_parse_port` 1, `_must` 2, `_send_all` 3, `_mix` 2, `_usage` 1, `_fatal` 1. The two misses (`_open_conn` 2, `_run_helper` 1) are arguments **passed straight through to a call without ever being read**, which pure IR analysis cannot see; that is exactly what B6's signature database (or DWARF) supplies, and the test guards the current level so it cannot regress.
- Worked from the real IR of the corpus, not assumptions: the lifter emits `t = sp ± const; sp = t` for stack adjustments and `store [t] = reg` for spills, on both arches; the AArch64 `_open_conn` prologue (`sub sp,sp,#0x60`, `stp x20,x19,[sp,#0x40]`, `stp x29,x30,[sp,#0x50]`, `add x29,sp,#0x50`) and the x86-64 one (`push rbp; mov rbp,rsp; push rbx; sub rsp,0x38`) both come back as size 0x60 / 0x48 with the right spills.
- **Gate:** `make check` green (fmt, clippy `-D warnings`, typecheck, all tests, schema). Still open in B5: unwind/exception frame recovery and the "match DWARF ≥ 80%" measurement.

### 2026-11-23 — Phase 5 complete: x86-64 taint, unwind frames, DWARF signatures, IR view (DECISIONS #98–102)
- **x86-64 value-level taint** (`drishti-disasm/src/taint.rs`, ABI-driven): proves `read → system` on Mach-O arm64/x86-64 at -O0/-O1/-O2/-Os, across a call at -O0/-O2, and `ReadFile → system` on a Win64 PE (clang + rust-lld fixture, `crates/drishti-disasm/tests/taint.rs`). Fixed on both arches: tail calls (`b/jmp _system` at -O2) were ignored; pointers spilled and reloaded at -O0 lost their target; x86 `call` left rsp 8 low. No flow on a safe control program; Telegram 2.1 s, peak RSS unchanged (295 MB).
- **Unwind frames** (`drishti-loader/src/unwind.rs`): compact unwind, `.eh_frame` CFI, `.pdata`. IR frames now carry slots, the unwind view, `agrees` and `shrink_wrapped`. Fixed: x86 `call`'s return-address push was counted in the caller's frame; re-stores and stores of overwritten registers were counted as saves; Win64 `rbp` as scratch looked like a frame pointer.
  - Corpus (dwarf test): frames agree **87/87 arm64, 87/87 x86-64**. `tests/unwind.rs`: ELF x86-64 + AArch64 `.eh_frame` and PE `.pdata` at -O0/-O1/-O2 all agree. Telegram: **99,691 / 99,886 (99.8%)**; the rest are Swift functions spilling `x20`/`x21` (self / error context) as data. 6 s, 301 MB.
- **Signatures vs DWARF** (`crates/drishti-analysis/tests/dwarf.rs`, corpus × O0–Os): **arm64 87/87 = 100%, x86-64 86/87 = 98%** (bar: 80%). The one miss is `fib` at x86-64 -O1, where clang's DWARF has no entry location for `n`. Callee arity from `sigdb.rs` + memoised recovery (`AbiCtx`) finds pass-through arguments.
- **IR view in the UI**: Code → **IR** tab (instruction + the IR ops it lifts to, INTRINSIC highlighted, frame/signature/unwind summary on top), selection shared with Instructions. Fixed: clicking the "Instructions" tab label opened its glossary tooltip instead of switching. E2E journey has an IR step (desktop + mobile pass).
- `drishti frames` prints saves and `= / ≠ <table>` per function, plus JSON `slots`, `unwind`, `unwind_agrees`, `shrink_wrapped`.
- **Fuzz**: loader target now exercises unwind lookups. Seeding with ELF/PE/Mach-O samples found 4 pre-existing crashes, all fixed: goblin PE `.pdata` slice past EOF (bounds-checked before use), goblin Mach-O `LC_MAIN` overflow (pre-checked), ELF section alignment overflow, `Image::offset_to_va`/`va_to_offset` overflow. Final 15-min run: 392,623 execs, 0 crashes.
- **Gate:** `make check` exit 0 (37 suites), `make e2e` 5/5.

### 2026-11-23 — Phase 6, first half: own decompiler (B6 types + B7 `drishti-decompile`) (DECISIONS #103–110)
- **New crate `crates/drishti-decompile`** (prep → SSA → build → types → structure → print, ~3k lines, no new dependency). `drishti decompile FILE NAME|ADDR` now uses it by default (`--json`, `--lines` for the line map, `--all [--limit N] [--show]` for a whole-binary summary; `--engine r2` keeps radare2). Output follows the schema's `Decompilation` (`to_model`, engine `core`).
- **Acceptance (spec Phase 6): output for ≥ 95% of corpus functions at -O0 without crashing** — measured **76/76 at -O0 and 348/348 overall** (netclient + switches × arm64/x86-64 × O0–Os, stripped copies included), 0 panics (`crates/drishti-decompile/tests/corpus.rs`, part of `cargo test`). Real apps: **Telegram 250,076 / 250,081 functions** (the 5 are > 20,000 instructions, refused by design), 0 panics, 60 s, peak footprint 297 MB (the analysis alone); Claude's Electron Framework 40,000 / 40,000 sampled, 0 panics.
- What -O0 output looks like: `decrypt` comes out as `while (local_20 < local_10) { local_8[local_20] ^= local_11; local_20++; }`; `state_machine` with `while (*local_10 != 0)`, `else if` chain, `*local_10 == 'G'`, no goto; `main` with `printf("%d %d %d %d %s %d %s\n", …7 args)` (Apple variadic stack arguments), `ops[local_48 & 1](3, 4)`, `local_70 = local_50[1]`, string literals, the stack-protector check. -O2 `dense` → `if (a1 > 8) return -1; return g_…[a1];`.
- **B6 type recovery v1** (`types.rs`) + **signature database with full prototypes** (`drishti-analysis/src/sigdb.rs`: `prototype()`, `Proto { ret, params, variadic }`; `arity()` derived from it). `strlen(const char *)` & co. type their arguments at call sites; returns typed from the callee.
- **SSA fixes** (DECISIONS #105): renamer stack-pop bug (silent wrong values), `Extract`/`Concat` kept, `Store` width, per-op addresses. Regression test added.
- **Known limits (second half of Phase 6):** jump-table `switch` is printed as `goto *jump_table` with labels; gotos remain where loops have several exits (x86 -O1+ `switches`: 10–12 gotos per binary, arm64 4, netclient 0–2); bulk speed on Chromium-scale code is ~6 ms/function (callee-signature recovery dominates; Telegram 0.24 ms); no Compare-view engine yet; no recompilation benchmark yet.

### 2026-11-24 — Phase 6 complete: switch recovery, structuring v2, core everywhere, B10 benchmark (DECISIONS #111–119)
- **Switch recovery** (`drishti-decompile/src/switch.rs`): jump tables are read back by evaluating the kept jump-target expression for each index the bounds check allows; case labels are source values, the check's other arm is `default`. x86 `state_machine` at -O0 and -O2 now prints `switch (v3) { case 0: … case 3: return 1; }` with no goto. Found on the way: the x86 lifter read `jmp reg`/`call reg` targets as 8 bits (#112).
- **Structuring v2, SAILR-style** (#113): loop-exit duplication, copied no-return tails, `if (a || b)` from duplicated branches, common arm tails hoisted, jump threading undone (shared test block), switch-in-loop as `if` chain when a case leaves the loop, no dead code after a loop that never breaks. **Corpus gotos 51 → 0** (bound ≤ 2 per binary is now a test). **Telegram: 250,076 / 250,081 functions, 0 panics, gotos 224,099 → 165,753 (−26 %), 50 s, peak footprint 316 MB (baseline 306 MB, +3 %, within the 10 % budget).** Electron Framework (5,000-function sample): gotos 60,149 → 44,099, same 45.9 s.
- **Correctness fixes found by running the output** (#115, #116): unsigned comparisons printed with signed casts (`parse_port` returned 0 for `"0"`), `(uint)(char)x` for a zero extension, x86 `rol` silently missing (unknown instructions left their outputs unchanged — now clobbered; `rol`/`ror` lifted and difftested against Unicorn), `g_1[…]` for a small offset. **Output is now deterministic** (φ placement followed hash order; same binary printed different variable numbers run to run — also true before today; test `output_is_deterministic`).
- **Core output compiles on its own** (#117): `extern` declarations for globals (function-pointer tables typed as such), flag helpers folded (`cmn`+`b.ls` carry → unsigned compare), intrinsics as valid identifiers. `tests/recompile.rs`: all 174 corpus functions pass `cc -fsyntax-only`.
- **Core is an engine** (#118): server `decompile?engine=core` (in-process, ms), Compare view **Drishti** pane (always present), Code view **Drishti** button, MCP `decompile` (by address or name). Tests: `tests/server.rs::core_engine_decompiles_over_http`, MCP round trip, e2e asserts the Drishti pane.
- **B10 benchmark** (#119): `python3 -I bench/decompilers.py` → `bench/report.md` + `bench/results.json`. 174 functions × 3 engines on 20 corpus binaries (switches + netclient × arm64/x86-64 × -O0…-Os):

  | engine | gotos | recompiles | behaviour | + binary's data |
  |---|---|---|---|---|
  | core | **0** | **174/174** | **74/82** | **82/82** |
  | Ghidra 12.2 | 15 | 88/174 | 64/82 | 78/82 |
  | angr | 7 | 157/174 | 60/82 | 68/82 |

  Core's 8 strict behaviour failures are all `dense` at -O1+ (a lookup table in the binary's data); with that data supplied all pass. Ghidra mostly fails to recompile on undeclared `PTR_…`/`DAT_…`/named globals, and its arm64 -O1+ `mix` runs with wrong results; angr has VEX helpers left in (`arm64g_calculate_condition`), and wrong results on x86 -O1+ `state_machine` and `parse_port`. Harness fairness: per-engine type preludes (Ghidra `undefined4`/`CONCAT44`/`addrinfo`, angr `__ROL__`), Mach-O underscores and source symbols normalised for all engines.
- **Spec Phase 6 acceptance met:** ≥ 95 % of -O0 corpus functions decompile without crashing (76/76; 348/348 overall incl. stripped); benchmark report with goto counts, recompilability and behaviour pass rates for core, Ghidra and angr is published.
- **Still open (roadmap, not spec Phase 6):** B8 ObjC/Swift readability; B9 a dedicated Decompiler tab with CFG sync; bulk speed on Chromium-scale code (Electron: 45.9 s for a 5,000-function sample including the whole-file analysis; measured that lifting callers for the void/value decision is *not* the cost; a call-site-window rewrite gave no speedup and was reverted); globals' **data** (lookup tables) are declared, not emitted, so `dense` at -O1+ only runs with the binary's data supplied.

### 2026-11-28 — Phases 3–6 leftovers closed: B8 Obj-C/Swift, bulk speed, B9 Decompiler tab, C2 Docker dispatch (DECISIONS #121–128)
- **B8 Obj-C/Swift readability.** Stripped methods are named and typed from the runtime metadata (`-[Greeter greetTimes:into:]` → `void Greeter_greetTimes_into(id self, SEL _cmd, long a3, id a4)`), in the decompiler *and* the analysis (function list, call graph). Sends print as Objective-C: `[NSString stringWithFormat:a3 < 0xc ? @"Good morning, %@" : @"Good evening, %@", v1]`, `[[Greeter alloc] init]`, `[v2 respondsToSelector:@selector(shout)]` — arm64 `__objc_stubs` and x86-64 GOT calls alike. Swift symbols readable (`Foundation_URLRequest_httpMethod_set`). New corpus sample `corpus/src/objc/greeter.m` + test `objective_c_reads_like_the_source`. Telegram sample: 2,584 message sends (was 0), raw `objc_msgSend(` 2,585 → 88, Swift `f_(` 939 → 7.
- **Lifter:** `sxtw`/`sxth`/`sxtb`/`uxtb`/`uxth` are one extension each (`(long)(int)a1`), difftested against Unicorn.
- **Bulk speed and memory on Chromium-scale code.** Electron Framework 40,000 functions: **30.6 s → 27.5 s after pruning, 0.7 ms/function (was ~6 ms); peak footprint 965 MB → 339 MB** (the analysis alone; budget 450 MB). Causes found by profiling (`sample`): an image-wide symbol map rebuilt on every `Analysis::cfg()` call, a symbol scan per printed constant, SipHash in SSA, and minimal-SSA φs for every lifter temporary (one function: +156 MB). Telegram: 250,076/250,081, 0 panics, 51 s (was 60 s); output byte-identical before/after the SSA change.
- **B9 Decompiler tab** (Expert → Investigate → Decompiler): C | instructions-or-IR | CFG map, all linked both ways; engine picker (Drishti/Ghidra/angr/radare2). E2E `desktop: decompiler tab` passes.
- **C2** `drishti serve --tools docker`: Ghidra/angr run in the hardened worker images with every §8.2 flag; Settings → Tools shows the backend and built images. Verified with Docker: angr decompile through the container, and the opt-in dispatch test (`DRISHTI_DOCKER_TEST=1 … dispatched_worker_has_no_network`) proves no network, writable work dir, read-only image. Not verified here: the Ghidra image (not rebuilt this session).
- **Still open:** x86-64 sends whose `objc_msgSend`/selector sits in a stack slot stay C calls; floating-point message arguments show as `__float_arg()` (the IR is integer-only); globals' data are declared, not emitted.

### 2026-11-28 — Phase 7 complete: emulation, claim verifier, AI tasks, AI panel, MCP v1 (DECISIONS #129–134)
- **P7.1 `drishti-emu`** — bounded emulation of one function on Drishti's own IR interpreter (the Unicorn-difftested oracle; no Unicorn in the binary): paged image memory with chained-fixup pointers, stack/heap, ~50 modelled libc functions, unknown imports stop with `unknown_import`; 10 M instructions / 256 MB / 30 s. `parse_port("443")`, `mix`, `dense`, `sparse`, `state_machine("GET")`, recursive `fib` return the source's values on arm64 + x86-64 at -O0 and -O2. `drishti emulate`, `POST …/emulate`, MCP `emulate`. Open: ELF `R_*_RELATIVE` data pointers not applied.
- **P7.2 claim verifier** (`drishti-server/src/verify.rs`, `POST …/verify`): `calls_import`, `calls_function`, `references_string`, `returns_constant` (12 argument states — random states alone "verified" a false `parse_port returns 443`), `field_offset` (accesses through a zeroed argument buffer), free text → VERIFIED / REFUTED / UNVERIFIED. Each type verified and refuted in tests.
- **P7.3 providers** (`llm.rs`): one JSON completion over local Ollama / OpenAI-compatible / Anthropic / the clouds; Null = AI off (tasks answer 503, everything else unchanged). Token usage per run in `ai_usage` (migration `0002_ai.sql`), cost from a price table, totals in Settings.
- **P7.4 tasks** (`tasks.rs`, `crates/drishti-server/prompts/*.md`): `name_function`, `name_variables`, `summarize_function`, `explain_selection`, `suggest_types`, `triage_report`; prompt hash in the cache key, cache hit costs 0 tokens, malformed JSON gets one retry then fails with the reason; claims verified before the answer is returned.
- **P7.5 AI panel** in the Code and Decompiler views: suggestions as `author = 'ai'` annotations with verdict badges and evidence, Accept / Reject, opt-in auto-accept of verified names (a refuted one never is).
- **P7.6 MCP v1**: `file_info`, `xrefs_from`, `compare_engines`, `verify_claim`, `emulate`, `ai_task` (plus existing `rename`/`comment`/`decompile`); `drishti mcp --http PORT` on loopback with an Origin guard and optional `DRISHTI_TOKEN`.
- **P7.7 acceptance** (`bench/ai_report.md`, `python3 -I bench/ai_eval.py`): 50 stripped corpus function instances named by qwen3:4b-instruct (local, $0, 10.7 min): **18/50 names acceptable** (conservative automatic judge); **279 claims: 168 verified, 67 refuted, 44 unverified**. Most refutations are `returns_constant` (35) — the small model guesses return values that emulation disproves, which is the verifier doing its job.
- **Gate:** `make check` green.
- **Next:** Day 15 public release (README install steps, screenshots, macOS arm64 tarball) or Phase 8 (Tauri, Android lite, `.drishti` export, server hardening).
