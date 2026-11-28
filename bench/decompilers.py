#!/usr/bin/env python3
"""Decompiler benchmark (spec Phase 6, milestone B10): Drishti's own
decompiler (`core`) against Ghidra and angr on the test corpus.

For every function of every corpus binary, each engine's C is

  1. counted   — gotos and lines (readability, spec §7.6);
  2. recompiled — `cc -c` with a small per-engine prelude of the engine's
     type names (Ghidra's `undefined4`, …), the same lenient flags for all;
  3. run       — for the pure functions of `switches.c` (and `mix` /
     `parse_port` of `netclient.c`) the decompiled function is linked
     against a driver that calls it with test vectors and compares every
     result with the original source function.

Everything goes through a private `drishti serve` (temporary data dir), so
Ghidra and angr run exactly as in the app: under `tools::run`, sandboxed,
without network. Input binaries are never executed. The only programs run
are the test drivers built here from the corpus sources plus decompiled C;
they run under `sandbox-exec` with network and file writes denied, with a
time limit.

Usage: python3 -I bench/decompilers.py [--engines core,ghidra,angr]
                                        [--only switches-arm64-O2,...]
Writes bench/report.md and bench/results.json.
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
import urllib.parse
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "target", "release", "drishti")
CORPUS = os.path.join(ROOT, "corpus", "out")
SRC = os.path.join(ROOT, "corpus", "src")

PROGRAMS = ["switches", "netclient"]
ARCHES = ["arm64", "x86_64"]
OPTS = ["O0", "O1", "O2", "O3", "Os"]

# name -> (driver prototype, test body using `dec`, the reference `ref`)
TESTS = {
    "dense": ("long dec(long);",
              "for (int x = -3; x < 14; x++) CHECK((int)dec(x) == dense(x), x);"),
    "sparse": ("long dec(long);",
               "int v[] = {3, 100, 1000, 77777, 0, 5, -1, 99, 1001};"
               "for (int i = 0; i < 9; i++) CHECK((int)dec(v[i]) == sparse(v[i]), v[i]);"),
    "fib": ("long dec(long);",
            "for (int x = 0; x < 16; x++) CHECK((int)dec(x) == fib(x), x);"),
    "add": ("long dec(long, long);",
            "for (int a = -3; a < 4; a++) for (int b = -2; b < 3; b++) CHECK((int)dec(a, b) == add(a, b), a);"),
    "mul": ("long dec(long, long);",
            "for (int a = -3; a < 4; a++) for (int b = -2; b < 3; b++) CHECK((int)dec(a, b) == mul(a, b), a);"),
    "state_machine": ("long dec(const char *);",
                      "const char *v[] = {\"GET /\", \"GE\", \"xGET\", \"\", \"GGET\", \"GEGET\", \"GETx\", \"G\"};"
                      "for (int i = 0; i < 8; i++) CHECK((int)dec(v[i]) == state_machine(v[i]), i);"),
    "decrypt": ("void dec(char *, unsigned long, long);",
                "char a[8] = \"abcdefg\", b[8] = \"abcdefg\"; dec(a, 7, 9); decrypt(b, 7, 9);"
                "CHECK(memcmp(a, b, 8) == 0, 0);"),
    "mix": ("long dec(const char *, unsigned long);",
            "const char *v[] = {\"\", \"a\", \"hello world\", \"GET / HTTP/1.1\"};"
            "for (int i = 0; i < 4; i++) CHECK((unsigned)dec(v[i], strlen(v[i])) == mix(v[i], strlen(v[i])), i);"),
    "parse_port": ("long dec(const char *);",
                   "const char *v[] = {\"80\", \"443\", \"0\", \"65535\", \"65536\", \"\", \"8080\"};"
                   "for (int i = 0; i < 7; i++) CHECK((int)dec(v[i]) == parse_port(v[i]), i);"),
}

PRELUDE_COMMON = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>
#include <spawn.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/wait.h>
typedef unsigned char uchar;
typedef unsigned short ushort;
typedef unsigned int uint;
typedef unsigned long ulong;
typedef long long longlong;
typedef unsigned long long ulonglong;
extern unsigned long __stack_chk_guard;
void __stack_chk_fail(void);
extern char **environ;
"""

PRELUDE = {
    # Drishti core: C types plus the short unsigned names.
    "core": PRELUDE_COMMON,
    # Ghidra's built-in type names and helper macros.
    "ghidra": PRELUDE_COMMON + r"""
typedef unsigned char undefined;
typedef unsigned char undefined1;
typedef unsigned short undefined2;
typedef unsigned int undefined3;
typedef unsigned int undefined4;
typedef unsigned long undefined5;
typedef unsigned long undefined6;
typedef unsigned long undefined7;
typedef unsigned long undefined8;
typedef unsigned char byte;
typedef unsigned int uint3;
typedef unsigned long ulong5, ulong6, ulong7;
typedef long long5, long6, long7;
typedef unsigned short word;
typedef unsigned int dword;
typedef unsigned long qword;
typedef void code(void);
typedef struct addrinfo addrinfo;
typedef struct sockaddr sockaddr;
typedef unsigned short wchar16;
typedef unsigned int wchar32;
#define CONCAT11(a,b) ((ushort)(((ushort)(uchar)(a) << 8) | (uchar)(b)))
#define CONCAT22(a,b) ((uint)(((uint)(ushort)(a) << 16) | (ushort)(b)))
#define CONCAT44(a,b) ((ulong)(((ulong)(uint)(a) << 32) | (uint)(b)))
#define CONCAT31(a,b) ((uint)(((uint)(a) << 8) | (uchar)(b)))
#define CONCAT71(a,b) ((ulong)(((ulong)(a) << 8) | (uchar)(b)))
#define SUB41(x,c) ((uchar)((uint)(x) >> ((c)*8)))
#define SUB81(x,c) ((uchar)((ulong)(x) >> ((c)*8)))
#define SUB84(x,c) ((uint)((ulong)(x) >> ((c)*8)))
#define ZEXT48(x) ((ulong)(uint)(x))
#define SEXT48(x) ((long)(int)(x))
#define ZEXT14(x) ((uint)(uchar)(x))
#define ZEXT18(x) ((ulong)(uchar)(x))
#define SEXT14(x) ((int)(signed char)(x))
#define SEXT18(x) ((long)(signed char)(x))
#define CARRY4(a,b) ((uint)(a) + (uint)(b) < (uint)(a))
#define CARRY8(a,b) ((ulong)(a) + (ulong)(b) < (ulong)(a))
#define SCARRY4(a,b) __builtin_add_overflow_p((int)(a),(int)(b),(int)0)
#define SBORROW4(a,b) __builtin_sub_overflow_p((int)(a),(int)(b),(int)0)
#define POPCOUNT(x) __builtin_popcountl(x)
""",
    # angr's decompiler prints C types; a few helper names appear.
    "angr": PRELUDE_COMMON + r"""
typedef unsigned __int128 uint128_t;
#define __ROL__(x, n) ((x) << ((n) & (sizeof(x) * 8 - 1)) | (x) >> ((sizeof(x) * 8 - (n)) & (sizeof(x) * 8 - 1)))
#define __ROR__(x, n) ((x) >> ((n) & (sizeof(x) * 8 - 1)) | (x) << ((sizeof(x) * 8 - (n)) & (sizeof(x) * 8 - 1)))
""",
}

CFLAGS = ["-std=gnu11", "-w", "-Wno-error=implicit-function-declaration",
          "-Wno-error=int-conversion", "-Wno-error=incompatible-pointer-types",
          "-Wno-error=implicit-int", "-Wno-error=return-type", "-fno-builtin"]

SANDBOX = "(version 1)(allow default)(deny network*)(deny file-write*)(allow file-write* (literal \"/dev/null\"))"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Api:
    def __init__(self, port):
        self.base = f"http://127.0.0.1:{port}/api/v1"

    def get(self, path, **q):
        url = self.base + path + ("?" + urllib.parse.urlencode(q) if q else "")
        for _ in range(600):
            try:
                with urllib.request.urlopen(url, timeout=1200) as r:
                    return json.loads(r.read())
            except urllib.error.HTTPError as e:
                if e.code != 409:  # 409: the analysis is still running
                    raise
                time.sleep(0.5)
        raise TimeoutError(url)

    def raw(self, path, **q):
        url = self.base + path + "?" + urllib.parse.urlencode(q)
        with urllib.request.urlopen(url, timeout=60) as r:
            return r.read()

    def upload(self, path):
        with open(path, "rb") as f:
            data = f.read()
        name = os.path.basename(path)
        req = urllib.request.Request(
            self.base + "/binaries?" + urllib.parse.urlencode({"name": name, "analyze": "true"}),
            data=data, method="POST", headers={"content-type": "application/octet-stream"})
        with urllib.request.urlopen(req, timeout=600) as r:
            return json.loads(r.read())


def decompile(api, sha, addr, engine, limit_s):
    t0 = time.time()
    while True:
        try:
            d = api.get(f"/binaries/{sha}/decompile", addr=addr, engine=engine)
        except Exception as e:  # noqa: BLE001 - report, never crash the bench
            return {"status": "failed", "message": str(e)}
        if d.get("status") not in ("queued", "running"):
            d["wall_s"] = round(time.time() - t0, 2)
            return d
        if time.time() - t0 > limit_s:
            return {"status": "failed", "message": "timed out"}
        time.sleep(1.0)


def count_gotos(code):
    return len(re.findall(r"\bgoto\b", code))


# File-scope names of each corpus program (functions and tables). The test
# driver makes them visible (`static` removed), and Mach-O's leading
# underscore (`_K256`, `___stack_chk_guard`) is dropped from every engine's
# output alike, so a decompiled reference links to the real definition.
SYMBOLS = {
    "switches": ["dense", "sparse", "fib", "add", "mul", "ops", "init_conn", "decrypt", "die",
                 "state_machine"],
    "netclient": ["K256", "UPDATE_URL", "MIRROR_IP", "CONTACT", "CONFIG_PATH", "fatal", "usage", "must",
                  "mix", "open_conn", "send_all", "run_helper", "parse_port"],
}
LIBC = ["__stack_chk_guard", "__stack_chk_fail", "__stderrp", "environ"]


def rename(code, name, prog):
    """Normalise symbol spellings; the function under test (and its
    recursive calls) becomes dec_<name>."""
    for sym in SYMBOLS.get(prog, []) + LIBC:
        code = re.sub(r"\b_" + re.escape(sym) + r"\b", sym, code)
    return re.sub(r"\b" + re.escape(name) + r"\b", "dec_" + name, code)


def run(cmd, cwd, timeout=60):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout + p.stderr
    except subprocess.TimeoutExpired:
        return -1, "timeout"


def first_error(log):
    for line in log.splitlines():
        if "error:" in line:
            return line.split("error:", 1)[1].strip()[:160]
    return log.strip().splitlines()[-1][:160] if log.strip() else ""


def driver(prog, name, work):
    proto, body = TESTS[name]
    src = os.path.join(SRC, prog + ".c")
    d = os.path.join(work, f"driver-{prog}-{name}.c")
    with open(d, "w") as f:
        f.write(f"""
#define main original_main
#define static
#include "{src}"
#undef static
#undef main
#define dec dec_{name}
{proto}
static int fails;
#define CHECK(c, k) do {{ if (!(c)) {{ fails++; printf("mismatch at %ld\\n", (long)(k)); }} }} while (0)
int main(void) {{ {body} printf(fails ? "FAIL\\n" : "PASS\\n"); return fails != 0; }}
""")
    return d


# Address-named globals each engine prints: core `g_100000f9c`, Ghidra
# `DAT_100000f9c` / `PTR_…`, angr `g_100000f9c` / `data_…`.
DATA_NAME = re.compile(r"^_*(?:g|DAT|PTR|data|byte|word|dword|qword|off|unk)_\w*?([0-9a-fA-F]{6,16})$")


def data_shim(log, api, sha, work, tag):
    """A C file defining every undefined address-named global from the
    original binary's bytes (256 bytes from that address), or None."""
    names = set(re.findall(r'"(_?\w+)", referenced from', log))
    names |= set(re.findall(r"undefined reference to `(\w+)'", log))
    defs = []
    for n in sorted(names):
        m = DATA_NAME.match(n)
        if not m:
            continue
        try:
            b = api.raw(f"/binaries/{sha}/bytes", va=hex(int(m.group(1), 16)), len=256)
        except Exception:  # noqa: BLE001
            continue
        c = n[1:] if n.startswith("_") else n
        defs.append(f"__attribute__((aligned(16))) unsigned char {c}[{max(len(b), 1)}] = "
                    "{" + ",".join(str(x) for x in b or b"\0") + "};")
    if not defs:
        return None
    path = os.path.join(work, f"{tag}-data.c")
    with open(path, "w") as f:
        f.write("\n".join(defs) + "\n")
    return path


def bench_one(code, engine, prog, name, work, tag, api=None, sha=None):
    """(compiles, behaviour, why, behaviour-with-data-shim)."""
    c = os.path.join(work, f"{tag}.c")
    with open(c, "w") as f:
        f.write(PRELUDE[engine])
        f.write("\n")
        f.write(rename(code, name, prog))
    o = c[:-2] + ".o"
    rc, log = run(["cc", "-c", *CFLAGS, c, "-o", o], work)
    compiled = rc == 0
    strict_why = "" if compiled else first_error(log)
    if not compiled:
        # For the "+ binary's data" column only: declare address-named
        # globals the output uses without declaring (Ghidra's `DAT_…`) as
        # bytes, the way that engine treats them, and try again.
        undeclared = sorted({n for n in re.findall(r"undeclared identifier '(\w+)'", log)
                             if DATA_NAME.match(n) or n in SYMBOLS.get(prog, [])})
        if name not in TESTS or not undeclared:
            return False, None, strict_why, None
        with open(c, "w") as f:
            f.write(PRELUDE[engine])
            body = rename(code, name, prog)
            # Declared as the output uses it: `&DAT_x + i` → a byte object,
            # `K256 + i` / `K256[i]` → a byte array.
            f.write("".join(
                f"extern unsigned char {n};\n" if re.search(r"&\s*" + re.escape(n) + r"\b", body)
                else f"extern unsigned char {n}[];\n" for n in undeclared))
            f.write(rename(code, name, prog))
        rc, log = run(["cc", "-c", *CFLAGS, c, "-o", o], work)
        if rc != 0:
            return False, None, strict_why, False
    if name not in TESTS:
        return True, None, "", None
    drv = driver(prog, name, work)
    exe = c[:-2] + ".exe"

    def execute():
        rc, out = run(["sandbox-exec", "-p", SANDBOX, exe], work, timeout=10)
        return rc == 0 and "PASS" in out, out.strip()[-160:] if rc != 0 else ""

    rc, log = run(["cc", "-std=gnu11", "-w", "-O0", drv, o, "-o", exe], work)
    if rc == 0:
        ok, why = execute()
        return compiled, ok and compiled, why or strict_why, ok
    why = "link: " + (", ".join(sorted(set(re.findall(r'"(_?\w+)", referenced from', log)))) or first_error(log))
    # Strict run failed to link; with the binary's data for address-named
    # globals, does the logic hold?
    shim = data_shim(log, api, sha, work, tag) if api else None
    why = strict_why or why
    if not shim:
        return compiled, False, why, False
    rc, log2 = run(["cc", "-std=gnu11", "-w", "-O0", drv, o, shim, "-o", exe], work)
    if rc != 0:
        return compiled, False, why, False
    ok, _ = execute()
    return compiled, False, why, ok


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--engines", default="core,ghidra,angr")
    ap.add_argument("--only", default="")
    ap.add_argument("--keep", action="store_true", help="keep the work directory")
    ap.add_argument("--merge", action="store_true",
                    help="replace only the (binary, engine) rows of this run in bench/results.json")
    args = ap.parse_args()
    engines = [e for e in args.engines.split(",") if e]
    files = [f"{p}-{a}-{o}" for p in PROGRAMS for a in ARCHES for o in OPTS]
    if args.only:
        files = [f for f in files if f in args.only.split(",")]
    files = [f for f in files if os.path.exists(os.path.join(CORPUS, f))]
    if not files:
        sys.exit("no corpus binaries (run `make corpus`)")
    if not os.path.exists(BIN):
        sys.exit("no release binary (run `make release`)")

    data = tempfile.mkdtemp(prefix="drishti-bench-")
    work = tempfile.mkdtemp(prefix="drishti-bench-work-")
    env = dict(os.environ)
    venv = os.path.expanduser("~/.drishti/tools/angr-venv/bin/python")
    if os.path.exists(venv) and "DRISHTI_ANGR_PYTHON" not in env:
        env["DRISHTI_ANGR_PYTHON"] = venv
    port = free_port()
    srv = subprocess.Popen([BIN, "serve", "--port", str(port), "--data", data],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
    api = Api(port)
    try:
        for _ in range(100):
            try:
                api.get("/health")
                break
            except Exception:  # noqa: BLE001
                time.sleep(0.2)
        results = []
        for fname in files:
            prog = fname.split("-")[0]
            up = api.upload(os.path.join(CORPUS, fname))
            sha = up["binary_id"]
            rows = api.get(f"/binaries/{sha}/functions", limit=500)["items"]
            for r in rows:
                if r.get("thunk") or r.get("insns", 0) == 0:
                    continue
                name = r["name"].lstrip("_")
                if name.startswith("sub_") or name in ("start",):
                    continue
                for eng in engines:
                    d = decompile(api, sha, r["entry"], eng, 900)
                    row = {"file": fname, "function": name, "engine": eng,
                           "status": d.get("status"), "message": d.get("message"),
                           "seconds": d.get("wall_s")}
                    if d.get("status") == "done" and d.get("code"):
                        code = d["code"]
                        tag = f"{fname}-{name}-{eng}"
                        ok, beh, why, beh_data = bench_one(code, eng, prog, name, work, tag, api, sha)
                        row.update({"gotos": count_gotos(code), "lines": code.count("\n") + 1,
                                    "compiles": ok, "behaviour": beh, "behaviour_with_data": beh_data,
                                    "why": why})
                    results.append(row)
                    print(f"{fname:24} {name:16} {eng:7} {row['status']:7} "
                          f"gotos={row.get('gotos', '-')} compiles={row.get('compiles', '-')} "
                          f"behaviour={row.get('behaviour', '-')} {row.get('why') or row.get('message') or ''}"[:200],
                          flush=True)
        out = os.path.join(ROOT, "bench")
        prev = os.path.join(out, "results.json")
        if args.merge and os.path.exists(prev):
            with open(prev) as f:
                old = json.load(f)
            ran = {(r["file"], r["engine"]) for r in results}
            results = [r for r in old if (r["file"], r["engine"]) not in ran] + results
            engines = [e for e in ["core", "ghidra", "angr"] if any(r["engine"] == e for r in results)]
            files = [f for f in dict.fromkeys(
                [f"{p}-{a}-{o}" for p in PROGRAMS for a in ARCHES for o in OPTS])
                if any(r["file"] == f for r in results)]
            results.sort(key=lambda r: (files.index(r["file"]), r["function"], engines.index(r["engine"])))
        with open(prev, "w") as f:
            json.dump(results, f, indent=1)
        with open(os.path.join(out, "report.md"), "w") as f:
            f.write(report(results, engines, files))
        print("wrote bench/report.md and bench/results.json")
    finally:
        srv.terminate()
        try:
            srv.wait(timeout=10)
        except subprocess.TimeoutExpired:
            srv.kill()
        shutil.rmtree(data, ignore_errors=True)
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
        else:
            print("work dir:", work)


def pct(a, b):
    return f"{a}/{b} ({100.0 * a / b:.0f}%)" if b else "–"


def report(results, engines, files):
    def rows(eng, **kw):
        return [r for r in results if r["engine"] == eng and all(r.get(k) == v for k, v in kw.items())]

    out = ["# Decompiler benchmark: Drishti core vs Ghidra vs angr", "",
           f"Generated by `bench/decompilers.py` on {time.strftime('%Y-%m-%d')}. "
           f"Corpus: {len(files)} binaries (`corpus/src/{{switches,netclient}}.c` × arm64/x86-64 × -O0…-Os, "
           "macOS clang), every named function each engine was asked for.", "",
           "- **Output**: the engine returned C for the function.",
           "- **Gotos / lines**: summed over the functions that engine decompiled.",
           "- **Recompiles**: `cc -c -std=gnu11` accepts the output with a prelude of that engine's type "
           "names; the same lenient flags for every engine (implicit declarations and int/pointer "
           "conversions are warnings). References to the original binary's data (`g_100000f9c`, "
           "`DAT_100000f9c`) are not declared, so they fail — for every engine alike.",
           "- **Behaviour**: for the pure functions (`dense`, `sparse`, `fib`, `add`, `mul`, `state_machine`, "
           "`decrypt`, `mix`, `parse_port`) the recompiled function is linked against a driver that compares "
           "it with the original source on test vectors (run sandboxed: no network, no file writes, 10 s). "
           "Counted against every build where the engine was asked for the function (no output = fail).",
           "- **+ binary's data**: the same, but address-named globals (`g_100000f9c`, `DAT_100000f9c`, "
           "`PTR_…`: a lookup table the compiler made) are declared when the output does not declare them, "
           "and defined from 256 bytes of the original binary at that address — separating wrong logic from "
           "missing data. Applied to every engine alike.", "",
           "## Summary", "",
           "| engine | output | gotos | lines | recompiles | behaviour passes | + binary's data | median time |",
           "|---|---|---|---|---|---|---|---|"]
    for e in engines:
        rs = rows(e)
        done = [r for r in rs if r["status"] == "done" and "compiles" in r]
        comp = [r for r in done if r["compiles"]]
        tested = [r for r in done if r["function"] in TESTS]
        passed = [r for r in tested if r.get("behaviour")]
        passed_d = [r for r in tested if r.get("behaviour_with_data")]
        times = sorted(r["seconds"] for r in rs if r.get("seconds") is not None)
        med = f"{times[len(times) // 2]:.1f} s" if times else "–"
        all_tested = [r for r in rs if r["function"] in TESTS]
        out.append(f"| {e} | {pct(len(done), len(rs))} | {sum(r['gotos'] for r in done)} | "
                   f"{sum(r['lines'] for r in done)} | {pct(len(comp), len(done))} | "
                   f"{pct(len(passed), len(all_tested))} | {pct(len(passed_d), len(all_tested))} | {med} |")
    out += ["", "## Behaviour, per function", "",
            "Passing builds out of the builds where the function exists (it is inlined away at higher "
            "optimisation levels in some builds).", "",
            "| function | " + " | ".join(engines) + " |", "|---" * (len(engines) + 1) + "|"]
    for fn in TESTS:
        cells = []
        for e in engines:
            tested = [r for r in rows(e, function=fn) if r["status"] == "done" and "compiles" in r]
            allr = rows(e, function=fn)
            if not allr:
                cells.append("–")
                continue
            strict = len([r for r in tested if r.get("behaviour")])
            data = len([r for r in tested if r.get("behaviour_with_data")])
            cells.append(pct(strict, len(allr)) + (f" · {data} with data" if data != strict else ""))
        out.append(f"| `{fn}` | " + " | ".join(cells) + " |")
    out += ["", "## Per binary (gotos / recompiles)", "",
            "| binary | " + " | ".join(engines) + " |", "|---" * (len(engines) + 1) + "|"]
    for fname in files:
        cells = []
        for e in engines:
            rs = rows(e, file=fname)
            done = [r for r in rs if r["status"] == "done" and "compiles" in r]
            cells.append(f"{sum(r['gotos'] for r in done)} / {len([r for r in done if r['compiles']])}"
                         f" of {len(rs)}")
        out.append(f"| {fname} | " + " | ".join(cells) + " |")
    fails = [r for r in results if r.get("status") == "done" and (not r.get("compiles") or r.get("behaviour") is False)]
    if fails:
        out += ["", "## Failures (first reason)", "", "| binary | function | engine | reason |", "|---|---|---|---|"]
        for r in fails:
            why = (r.get("why") or "").replace("|", "\\|").replace("\n", " ")
            out.append(f"| {r['file']} | `{r['function']}` | {r['engine']} | {why} |")
    errs = [r for r in results if r.get("status") != "done"]
    if errs:
        out += ["", "## No output", "", "| binary | function | engine | message |", "|---|---|---|---|"]
        for r in errs:
            msg = (r.get("message") or r.get("status") or "").replace("|", "\\|").replace("\n", " ")[:160]
            out.append(f"| {r['file']} | `{r['function']}` | {r['engine']} | {msg} |")
    out.append("")
    return "\n".join(out)


if __name__ == "__main__":
    main()
