# Drishti — agent guide

Full spec: PROJECT_SPEC.md (read the relevant section before each task).
Progress: docs/PROGRESS.md · Daily checklist: docs/DAILY_PLAN.md · Next steps: docs/ROADMAP.md · Decisions: docs/DECISIONS.md · Architecture: docs/ARCHITECTURE.md

## Current state (2026-11-28)
Spec phases 0–6 done, and their leftovers closed 2026-11-28 (DECISIONS #121–128): B8 Obj-C/Swift readability (`[recv sel:arg]`, `-[Class sel]` names + types from runtime metadata, in decompiler and analysis), bulk speed/memory on Chromium-scale code (Electron 0.7 ms/function, bulk peak 339 MB), B9 Decompiler tab (C ↔ instructions/IR ↔ CFG), C2 `drishti serve --tools docker`. Phase 6: own C decompiler `drishti-decompile` (DECISIONS #103–120). Phase 7 done 2026-11-28 (DECISIONS #129–134): `drishti-emu` emulation, claim verifier (VERIFIED/REFUTED/UNVERIFIED), provider layer + six AI tasks with versioned prompts (`crates/drishti-server/prompts/`), AI panel, MCP v1 tools + `drishti mcp --http`; acceptance in bench/ai_report.md. Phase 8 not started. Daily plan: Day 15 (public release) open.

## Commands
- `make check`   fmt + clippy (-D warnings) + web typecheck + all tests + schema freshness
- `make release` build the UI and the single `drishti` binary (target/release/drishti)
- `make corpus` / `make bench`  build test binaries / function-detection report
- `python3 -I bench/decompilers.py [--engines core,ghidra,angr] [--only F,…] [--merge]` decompiler benchmark: gotos, recompile, behaviour vs the source → bench/report.md (core-only run ≈ 2 min; with Ghidra+angr ≈ 2 h)
- `make e2e`     Playwright journey (desktop + phone) against the release binary
- `make difftest` lifter vs Unicorn (test-only crate, needs cmake; part of `make check`)
- `drishti lift F [ADDR] [--coverage] [--cache-mb N]` AArch64/x86-64 → IR, coverage report, cache load test
- `drishti frames F [--only S] [--json]` stack frame + signature per function, checked against compact unwind / .eh_frame / .pdata (`drishti-loader/src/unwind.rs`)
- `drishti taint F` value-level taint (AArch64 + x86-64; AAPCS64 / SysV / Win64)
- `make fuzz-all` all fuzz targets, FUZZ_SECONDS each (default 3600; needs nightly + cargo-fuzz)
- `make schema`  regenerate schema/drishti.schema.json
- `make serve`   run the server + UI on http://127.0.0.1:7878 (`drishti serve --tools docker`: Ghidra/angr in the hardened worker images; `DRISHTI_DOCKER_TEST=1 cargo test -p drishti-server dispatched_worker` checks them)
- `drishti doc F` PDF provenance + safety, download origin
- `drishti search F Q -m text|hex|regex|number|insn` advanced search (engine: drishti-disasm/src/search.rs)
- `drishti app PATH [--json]` shred an app bundle (.app dir or .ipa): identity, main Mach-O, embedded frameworks, .appex extensions, third-party SDKs, capabilities, URL schemes (crate: drishti-bundle; app-shredder Phase A/B, DECISIONS #63)
- `drishti classes PATH [--filter S] [--methods]` Obj-C/Swift class+method dump via radare2 (names survive stripping; each method has its address) — app-shredder Phase C, DECISIONS #64
- `drishti decompile PATH NAME|ADDR [--json] [--lines] [--engine core|r2]` one function's C — own decompiler by default (`crates/drishti-decompile`), radare2 with `--engine r2`; `--all [--limit N] [--show]` decompiles every function and prints success/goto/time summary; `DRISHTI_DECOMPILE_DEBUG=1|time` dumps the SSA / phase timings
- `drishti source PATH` Android/Java app (.apk/.dex/.jar/.class) → Java via JADX — Phase D
- `drishti patch PATH --at ADDR --bytes HEX [--sign] --i-own-this` byte-patch a copy + re-sign; gated to own/authorized apps — Phase E, DECISIONS #65
- `drishti attention PATH [--only S]` attention map: code behind engagement mechanics (feed, autoplay, prefetch, notifications, badges…) and attention measurement (time spent, watch time, impressions) in .app/.ipa/.apk/.dex — verdict + confidence; ambiguous words need content context, library code set aside (`drishti-bundle/src/libs.rs`) — DECISIONS #70, #77
- `drishti explain PATH ADDR` / `--java CLASS.METHOD` what a function calculates, in plain words, each step with the condition it runs under (symbolic IR walk + control dependence; Java via JADX) — DECISIONS #72, #74
- `drishti uses PATH NAME` who reads/changes a variable or calls a method (`Class._ivar`, `-[Class sel]`, `0xADDR`, `com.x.Class.member`), with the steps and conditions — DECISIONS #75
- `drishti understand PATH [-a AREA]` the whole app explained: feature areas, class roles, key functions in plain words, entry points (UI page "App explained") — DECISIONS #79
- `drishti vet PATH|DIR [--policy P.json] [--out DIR] [--md|--json] [--verify]` security & privacy review mapped to OWASP MASVS v2 (+ privacy manifest, secrets, SBOM, integrity digest; exit 2 = policy failed) — DECISIONS #78, docs/VETTING.md
- `drishti sbom PATH [-o F]` CycloneDX 1.5 SBOM
- `drishti mcp`   MCP server on stdio (Claude Code: `claude mcp add drishti -- drishti mcp`); tools include `decompile` (core engine, by address or name)
- `drishti engines` which optional tools are installed (+ install commands)

## Non-negotiables
- Work phase by phase (spec §10); update docs/PROGRESS.md at the end of each session.
- Never execute input binaries natively; external tools only run under `tools::run` (sandbox, no network) (spec §8, DECISIONS #33).
- API keys only via `secrets.rs`; never log them, never return them, never put them on a command line (curl reads them from stdin).
- No real malware in the repo. No unwrap() on file-derived data in Rust.
- The normalized schema is the only contract between engines and the rest.
- Verify third-party APIs against installed versions (~/.cargo/registry/src) before using them.
- New dependency or scope change → one line in docs/DECISIONS.md.
- Memory budget matters: measure with `DRISHTI_MEMSTAT=1 drishti functions <big binary>`.
