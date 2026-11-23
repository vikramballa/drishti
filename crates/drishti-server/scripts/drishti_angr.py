#!/usr/bin/env python3
"""Drishti: decompile functions with angr and write JSON.

angr is the second decompiler in the engine comparison (spec §7.8): its
structured output and its own address mapping are independent of Ghidra's, so
the two can be checked against each other.

Input addresses are Drishti virtual addresses. angr may load a position-
independent file at a different base, so the image base is passed in and the
shift is applied in both directions.

Usage:
  drishti_angr.py --binary B --base HEX --out F --addr HEX [--addr HEX ...]

Writes {"engine","version","image_base","functions":[{addr,name,code,line_map}]}
and exits 0 even when an individual function cannot be decompiled: the entry
carries an "error" instead. A failure to load the binary at all exits 2 with
the reason on stderr.
"""
import argparse
import bisect
import json
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", required=True)
    ap.add_argument("--base", required=True, help="Drishti image base, hex")
    ap.add_argument("--out", required=True)
    ap.add_argument("--addr", action="append", default=[])
    ap.add_argument(
        "--list",
        action="store_true",
        help="emit angr's function list instead of decompiling addresses",
    )
    args = ap.parse_args()

    try:
        import angr
    except Exception as e:  # pragma: no cover - depends on the install
        print(f"angr is not installed: {e}", file=sys.stderr)
        return 2

    our_base = int(args.base, 16)
    try:
        proj = angr.Project(args.binary, auto_load_libs=False, load_debug_info=False)
    except Exception as e:
        print(f"angr could not load the file: {e}", file=sys.stderr)
        return 2

    mapped = proj.loader.main_object.mapped_base
    delta = mapped - our_base

    try:
        cfg = proj.analyses.CFGFast(normalize=True, data_references=True)
    except Exception as e:
        print(f"angr could not analyse the file: {e}", file=sys.stderr)
        return 2

    out = {
        "engine": "angr",
        "version": getattr(angr, "__version__", None),
        "image_base": hex(mapped),
        "functions": [],
    }
    if args.list:
        # Every function angr found, for the engine comparison: entry, extent,
        # block count and direct call targets (spec §7.8's metrics).
        for f in cfg.kb.functions.values():
            if f.is_plt or f.is_simprocedure:
                continue
            calls = set()
            try:
                for site in f.get_call_sites():
                    target = f.get_call_target(site)
                    if target is None:
                        continue
                    # angr returns a single address, but allow a collection.
                    if isinstance(target, int):
                        calls.add(target)
                    else:
                        calls.update(int(t) for t in target)
            except Exception:
                pass
            out["functions"].append(
                {
                    "addr": f"{int(f.addr) - delta:x}",
                    "size": int(f.size),
                    "blocks": sum(1 for _ in f.blocks),
                    "calls": [f"{c - delta:x}" for c in sorted(calls)],
                    "name": f.name,
                }
            )
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(out, fh, ensure_ascii=False)
        return 0
    for raw in args.addr:
        our = int(raw, 16)
        entry = {"addr": raw}
        try:
            f = cfg.kb.functions.get(our + delta)
            if f is None:
                entry["error"] = "angr found no function at this address"
                out["functions"].append(entry)
                continue
            dec = proj.analyses.Decompiler(f, cfg=cfg)
            cg = dec.codegen
            if cg is None:
                entry["error"] = "angr produced no code for this function"
                out["functions"].append(entry)
                continue
            text = cg.text or ""
            entry["name"] = f.name
            entry["code"] = text
            entry["line_map"] = line_map(cg, text, delta)
            if not text.strip():
                entry["error"] = "angr produced empty code for this function"
        except Exception as e:  # one bad function must not lose the others
            entry["error"] = f"{type(e).__name__}: {e}"
        out["functions"].append(entry)

    with open(args.out, "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False)
    return 0


def line_map(cg, text: str, delta: int):
    """Map each printed source line to the instruction addresses it came from.

    angr's PositionMapping maps a character offset in the text to a code node;
    the node's tags carry the instruction address. Offsets are grouped by the
    line they fall on, so a line shows every address behind it.
    """
    try:
        items = list(cg.map_pos_to_addr.items())
    except Exception:
        return []
    if not items:
        return []
    starts = [pos for pos, _ in items]
    lines = text.split("\n")
    by_line = {}
    offset = 0
    for idx, line in enumerate(lines):
        end = offset + len(line)
        i = bisect.bisect_left(starts, offset)
        while i < len(starts) and starts[i] <= end:
            elem = items[i][1]
            obj = getattr(elem, "obj", None)
            tags = getattr(obj, "tags", None) or {}
            ins = tags.get("ins_addr")
            if ins is not None:
                by_line.setdefault(idx + 1, set()).add(int(ins) - delta)
            i += 1
        offset = end + 1
    return [
        {"line": ln, "addrs": [f"{a:x}" for a in sorted(addrs)]}
        for ln, addrs in sorted(by_line.items())
    ]


if __name__ == "__main__":
    sys.exit(main())
