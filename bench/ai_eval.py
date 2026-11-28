#!/usr/bin/env python3
"""Phase 7 acceptance (P7.7): name 50 corpus functions with the configured AI
model from *stripped* binaries, judge each proposal against the function's real
symbol name, and count how the model's claims fared with the verifier.

Usage:  python3 -I bench/ai_eval.py [--limit 50] [--model qwen3:4b-instruct]

It drives a private `drishti serve` (temporary data directory, the local
Ollama at its default address unless DRISHTI_AI_URL says otherwise), exactly
as the app does. Writes bench/ai_report.md and bench/ai_results.json.

"Acceptable" is judged automatically and conservatively: the proposal shares a
meaningful word with the real name, or one of a few listed synonyms (parse ~
decode, fatal ~ die/abort, …). Every pair is listed in the report so a person
can disagree with the judge.
"""
import argparse
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "release", "drishti")
CORPUS = os.path.join(ROOT, "corpus", "out")

SYNONYMS = {
    "parse": {"decode", "read", "convert", "atoi", "number", "port"},
    "fatal": {"die", "abort", "error", "exit", "fail", "panic"},
    "usage": {"help", "print", "show"},
    "must": {"check", "ensure", "assert", "verify", "validate"},
    "mix": {"hash", "checksum", "digest", "scramble", "combine"},
    "send": {"write", "transmit", "post"},
    "open": {"connect", "create", "establish"},
    "conn": {"connection", "connect", "socket", "network", "client"},
    "run": {"exec", "execute", "spawn", "launch", "start"},
    "helper": {"process", "child", "command", "program"},
    "fib": {"fibonacci"},
    "dense": {"lookup", "table", "map", "switch"},
    "sparse": {"lookup", "map", "switch", "classify"},
    "decrypt": {"xor", "decode", "deobfuscate", "unscramble"},
    "init": {"initialize", "setup", "create", "set", "fill"},
    "state": {"fsm", "parse", "match", "scan", "detect"},
    "machine": {"fsm", "match"},
    "add": {"sum", "plus"},
    "mul": {"multiply", "product", "times"},
    "greeting": {"greet", "hello", "message"},
    "greet": {"greeting", "hello", "say"},
    "shout": {"uppercase", "upper", "loud", "yell"},
    "name": {"get", "getter", "title"},
    "count": {"counter", "number", "get"},
    "main": {"entry", "start", "run"},
}


def words(name):
    s = re.sub(r"([a-z])([A-Z])", r"\1_\2", name).lower()
    return {w for w in re.split(r"[^a-z0-9]+", s) if len(w) >= 3 or w in {"add", "mul", "fib", "run"}}


def acceptable(proposed, real):
    p, r = words(proposed), words(real)
    if p & r:
        return True
    for w in r:
        if p & SYNONYMS.get(w, set()):
            return True
    return False


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Api:
    def __init__(self, port):
        self.base = f"http://127.0.0.1:{port}/api/v1"

    def call(self, method, path, body=None, timeout=900):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"content-type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, json.load(r)
        except urllib.error.HTTPError as e:
            return e.code, {"error": e.read().decode(errors="replace")[:500]}


def real_functions(path):
    """address -> real name, from the unstripped twin (same addresses)."""
    out = subprocess.run([BIN, "functions", path], capture_output=True, text=True).stdout
    names = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[0].startswith("0x"):
            name = parts[4]
            if "[thunk]" in line or name.startswith("sub_") or name == "entry":
                continue
            names[parts[0]] = name.lstrip("_")
    return names


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--model", default="qwen3:4b-instruct")
    args = ap.parse_args()
    if not os.path.exists(BIN):
        sys.exit("build the release binary first: make release")

    # Function instances: real name from the symbolised build, proposal
    # from the stripped one. Interleave programs/arches so 50 covers all.
    progs = []
    for prog in ["netclient", "switches", "greeter"]:
        for arch in ["arm64", "x86_64"]:
            for opt in ["O0", "O2"]:
                p = os.path.join(CORPUS, f"{prog}-{arch}-{opt}")
                if os.path.exists(p) and os.path.exists(p + ".stripped"):
                    progs.append(p)
    pool = []
    for p in progs:
        for addr, name in real_functions(p).items():
            pool.append((p, addr, name))
    # Round-robin over binaries so every program and architecture is used.
    by_bin = {}
    for item in pool:
        by_bin.setdefault(item[0], []).append(item)
    picked = []
    while len(picked) < args.limit and any(by_bin.values()):
        for b in list(by_bin):
            if by_bin[b] and len(picked) < args.limit:
                picked.append(by_bin[b].pop(0))

    data = tempfile.mkdtemp(prefix="drishti-ai-eval-")
    port = free_port()
    srv = subprocess.Popen([BIN, "serve", "--port", str(port), "--data", data],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    api = Api(port)
    try:
        for _ in range(100):
            try:
                if api.call("GET", "/health")[0] == 200:
                    break
            except OSError:
                time.sleep(0.1)
        api.call("PUT", "/settings", {"ai.model": args.model, "ai.enabled": True})
        shas = {}
        results = []
        t_all = time.time()
        for i, (p, addr, real) in enumerate(picked):
            stripped = p + ".stripped"
            if stripped not in shas:
                st, v = api.call("POST", "/binaries/open", {"path": stripped})
                shas[stripped] = v["binary_id"]
                for _ in range(600):
                    if api.call("GET", f"/binaries/{shas[stripped]}")[1].get("analysed"):
                        break
                    time.sleep(0.2)
            sha = shas[stripped]
            t0 = time.time()
            st, v = api.call("POST", f"/binaries/{sha}/ai/task", {"task": "name_function", "addr": addr})
            dt = time.time() - t0
            row = {"binary": os.path.basename(p), "addr": addr, "real": real, "seconds": round(dt, 1)}
            if st != 200:
                row.update({"error": v.get("error", str(v))[:300]})
            else:
                name = v["output"]["name"]
                row.update({
                    "proposed": name,
                    "acceptable": acceptable(name, real),
                    "claims": [{"type": c["claim"].get("type"), "status": c["status"]} for c in v["claims"]],
                    "tokens": v["usage"]["input_tokens"] + v["usage"]["output_tokens"],
                    "cost_usd": v["usage"]["cost_usd"],
                })
            results.append(row)
            print(f"[{i + 1:>2}/{len(picked)}] {row['binary']:<26} {real:<22} → {row.get('proposed', 'ERROR')}"
                  f"  {'ok' if row.get('acceptable') else '--'}  {dt:.1f}s", flush=True)
        total_s = time.time() - t_all
    finally:
        srv.terminate()
        srv.wait()
        shutil.rmtree(data, ignore_errors=True)

    named = [r for r in results if "proposed" in r]
    ok = sum(1 for r in named if r["acceptable"])
    claims = [c for r in named for c in r["claims"]]
    by = {s: sum(1 for c in claims if c["status"] == s) for s in ["verified", "refuted", "unverified"]}
    by_type = {}
    for c in claims:
        t = by_type.setdefault(c["type"], {"verified": 0, "refuted": 0, "unverified": 0})
        t[c["status"]] += 1
    pct = lambda a, b: f"{100 * a / b:.0f} %" if b else "–"
    with open(os.path.join(ROOT, "bench", "ai_results.json"), "w") as f:
        json.dump({"model": args.model, "results": results}, f, indent=1)
    lines = [
        "# AI naming and claim verification (Phase 7 acceptance)",
        "",
        f"Generated by `python3 -I bench/ai_eval.py` · model **{args.model}** (local, Ollama) · "
        f"{len(picked)} function instances from the stripped corpus (netclient, switches, greeter × arm64/x86-64 × -O0/-O2) · "
        f"{total_s / 60:.1f} min · cost $0 (local model).",
        "",
        "The corpus has about 28 distinct functions; the 50 are instances of them across architectures and optimisation "
        "levels (the code differs, the true name does not). Names are judged automatically against the real symbol "
        "(a shared word or a listed synonym) — conservative, and every pair is listed below.",
        "",
        "| | |",
        "|---|---|",
        f"| names judged acceptable | **{ok} / {len(named)} ({pct(ok, len(named))})** |",
        f"| failed runs | {len(results) - len(named)} |",
        f"| claims made | {len(claims)} |",
        f"| verified | {by['verified']} ({pct(by['verified'], len(claims))}) |",
        f"| refuted | {by['refuted']} ({pct(by['refuted'], len(claims))}) |",
        f"| unverified | {by['unverified']} ({pct(by['unverified'], len(claims))}) |",
        "",
        "## Claims by type",
        "",
        "| type | verified | refuted | unverified |",
        "|---|---|---|---|",
    ]
    for t, v in sorted(by_type.items()):
        lines.append(f"| {t} | {v['verified']} | {v['refuted']} | {v['unverified']} |")
    lines += ["", "## Every function", "", "| binary | real name | proposed | judged | claims (v/r/u) |", "|---|---|---|---|---|"]
    for r in results:
        if "proposed" in r:
            c = r["claims"]
            vru = "/".join(str(sum(1 for x in c if x["status"] == s)) for s in ["verified", "refuted", "unverified"])
            lines.append(f"| {r['binary']} | `{r['real']}` | `{r['proposed']}` | {'acceptable' if r['acceptable'] else 'not acceptable'} | {vru} |")
        else:
            lines.append(f"| {r['binary']} | `{r['real']}` | — | error: {r['error'][:80]} | |")
    with open(os.path.join(ROOT, "bench", "ai_report.md"), "w") as f:
        f.write("\n".join(lines) + "\n")
    print(f"\n{ok}/{len(named)} acceptable; claims {by}; report: bench/ai_report.md")


if __name__ == "__main__":
    main()
