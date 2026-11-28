// Decompiler tab (ROADMAP B9): readable C next to the machine code it came
// from, with the function's control-flow graph as a map. All three are kept
// in sync: click a C line and its instructions light up (and their blocks in
// the graph); click an instruction or a block and the C lines built from it
// light up. The right-hand pane toggles between instructions and Drishti's IR.
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { api, Decompiled, FunctionDetail } from '../api';
import { useAsync } from '../components/hooks';
import { layout } from '../components/layout';
import { PanZoom } from '../components/PanZoom';
import { binary, dataVersion, go, goAddr, route } from '../store';
import { InsnRow } from './Code';
import { AiPanel } from '../components/AiPanel';

const ENGINES: [string, string][] = [['core', 'Drishti'], ['ghidra', 'Ghidra'], ['angr', 'angr'], ['radare2', 'radare2']];
/** Line-map addresses come with or without `0x`; compare them normalised. */
const norm = (a: string) => '0x' + a.replace(/^0x/i, '').toLowerCase().replace(/^0+(?=.)/, '');

export function Decompiler() {
  const sha = route.value.sha!;
  const b = binary.value;
  const addr = route.value.addr ?? b?.file.entry_point ?? null;
  const fn = useAsync(() => (addr && b?.analysed ? api.fn(sha, addr) : null), [sha, addr, b?.analysed, dataVersion.value]);
  if (!addr) return <div class="empty">No entry point. Pick a function or use Go to.</div>;
  if (fn.error) return <div class="empty">{fn.error}</div>;
  if (!fn.data) return <div class="empty">Loading…</div>;
  return <Split key={fn.data.entry} f={fn.data} />;
}

/** Where the last selection came from, so only the *other* panes scroll. */
type From = 'c' | 'asm' | 'cfg' | null;

function Split({ f }: { f: FunctionDetail }) {
  const sha = route.value.sha!;
  const [engine, setEngine] = useState<string>(() => { try { return localStorage.getItem('drishti-decomp') ?? 'core'; } catch { return 'core'; } });
  const [right, setRight] = useState<'asm' | 'ir'>(() => { try { return (localStorage.getItem('drishti-decomp-right') as 'asm' | 'ir') || 'asm'; } catch { return 'asm'; } });
  const [d, setD] = useState<Decompiled | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [from, setFrom] = useState<From>(null);
  const [ai, setAi] = useState(false);
  const cRef = useRef<HTMLDivElement>(null);
  const aRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    let alive = true;
    setErr(null);
    setD(null);
    api.decompile(sha, f.entry, engine).then((r) => alive && setD(r), (e: Error) => alive && setErr(e.message));
    return () => { alive = false; };
  }, [sha, f.entry, engine, tick]);
  useEffect(() => {
    if (!d || (d.status !== 'queued' && d.status !== 'running')) return;
    const id = setTimeout(() => setTick((t) => t + 1), 1500);
    return () => clearTimeout(id);
  }, [d]);

  const blocks = useMemo(() => [...f.blocks].sort((a, b) => (BigInt(a.start) < BigInt(b.start) ? -1 : 1)), [f]);
  /** Instruction address → block start. */
  const blockOf = useMemo(() => {
    const m = new Map<string, string>();
    for (const bl of f.blocks) for (const i of bl.instructions) m.set(norm(i.addr), bl.start);
    return m;
  }, [f]);
  const lines = useMemo(() => (d?.status === 'done' && d.code ? d.code.split('\n') : []), [d]);
  /** C line → its addresses; address → the C lines that came from it. */
  const { lineAddrs, addrLines } = useMemo(() => {
    const la = new Map<number, string[]>();
    const al = new Map<string, number[]>();
    for (const lm of d?.line_map ?? []) {
      const addrs = lm.addrs.map(norm);
      la.set(lm.line, addrs);
      for (const a of addrs) {
        const v = al.get(a);
        if (v) v.push(lm.line);
        else al.set(a, [lm.line]);
      }
    }
    return { lineAddrs: la, addrLines: al };
  }, [d]);
  const selLines = useMemo(() => {
    const s = new Set<number>();
    for (const a of sel) for (const l of addrLines.get(a) ?? []) s.add(l);
    return s;
  }, [sel, addrLines]);
  const selBlocks = useMemo(() => {
    const s = new Set<string>();
    for (const a of sel) {
      const bl = blockOf.get(a);
      if (bl) s.add(bl);
    }
    return s;
  }, [sel, blockOf]);

  // Scroll the panes the selection did not come from.
  useEffect(() => {
    if (from !== 'c' && selLines.size) {
      const first = Math.min(...selLines);
      cRef.current?.querySelector(`[data-line="${first}"]`)?.scrollIntoView({ block: 'center' });
    }
    if (from !== 'asm' && sel.size) {
      const first = [...sel].sort((x, y) => (BigInt(x) < BigInt(y) ? -1 : 1))[0];
      aRef.current?.querySelector(`[data-addr="${first}"]`)?.scrollIntoView({ block: 'center' });
    }
  }, [sel, from, right]);

  const pickLine = (n: number) => {
    const a = lineAddrs.get(n);
    if (!a?.length) return;
    setFrom('c');
    setSel(new Set(a));
  };
  const pickAddr = (a: string) => { setFrom('asm'); setSel(new Set([norm(a)])); };
  const pickBlock = (start: string) => {
    const bl = f.blocks.find((x) => x.start === start);
    if (!bl) return;
    setFrom('cfg');
    setSel(new Set(bl.instructions.map((i) => norm(i.addr))));
  };
  const pickEngine = (e: string) => { setEngine(e); try { localStorage.setItem('drishti-decomp', e); } catch { /* ignore */ } };
  const pickRight = (r: 'asm' | 'ir') => { setRight(r); try { localStorage.setItem('drishti-decomp-right', r); } catch { /* ignore */ } };
  const busy = d && (d.status === 'queued' || d.status === 'running');
  const arch = binary.value?.file.arch ?? '';
  const canLift = arch === 'aarch64' || arch === 'x86_64';

  return (
    <div class="code decomp">
      <div class="code-head">
        <h2 title={f.original_name}>{d?.name && d.engine === 'core' ? d.name : f.name}</h2>
        <span class="muted">{f.entry} · {f.metrics.block_count} blocks{d?.status === 'done' && d.duration_ms != null ? ` · ${d.duration_ms < 1000 ? `${d.duration_ms} ms` : `${(d.duration_ms / 1000).toFixed(1)} s`}` : ''}</span>
        <div class="seg small-seg" role="tablist" aria-label="Decompiler engine">
          {ENGINES.map(([id, label]) => (
            <button role="tab" aria-selected={engine === id} class={engine === id ? 'on' : ''} onClick={() => pickEngine(id)} title={id === 'core' ? "Drishti's own decompiler: built in, nothing to install" : undefined}>{label}</button>
          ))}
        </div>
        <div class="actions">
          <button onClick={() => go({ view: 'code', addr: f.entry })}>Listing</button>
          <button onClick={() => go({ view: 'graph', addr: f.entry })}>Graph</button>
          {sel.size > 0 && <button onClick={() => { setSel(new Set()); setFrom(null); }}>Clear selection</button>}
          <button class={ai ? 'on' : ''} onClick={() => setAi(!ai)} title="Name, summary, variables, structures — each claim checked against the program">AI</button>
        </div>
      </div>
      <div class={`decomp-body${ai ? ' with-ai' : ''}`}>
        <section class="decomp-c" ref={cRef} aria-label="Decompiled code">
          {err && <p class="bad small pad">{err}</p>}
          {!d && !err && <div class="skeleton" style={{ margin: '12px', height: '160px' }} />}
          {busy && <p class="pad muted"><span class="spin" /> {d!.first_time ? 'Loading this program into the engine for the first time; large apps take a minute or two.' : `Decompiling… ${d!.elapsed_s ? `${d!.elapsed_s} s` : ''}`}</p>}
          {d?.status === 'missing' && <p class="pad small">{d.message} <code>{d.install}</code></p>}
          {d?.status === 'failed' && <p class="pad small bad">{d.message ?? 'Failed'} <button onClick={() => setTick((t) => t + 1)}>Try again</button></p>}
          {lines.length > 0 && (
            <div class="c-code-lines decomp-lines" role="list">
              {lines.map((text, i) => {
                const n = i + 1;
                const mapped = lineAddrs.has(n);
                return (
                  <div role="listitem" data-line={n} class={`c-line${mapped ? ' mapped' : ''}${selLines.has(n) ? ' sel' : ''}`} onClick={() => pickLine(n)} title={mapped ? `${lineAddrs.get(n)!.length} instruction(s)` : undefined}>
                    <span class="c-ln">{n}</span>
                    <span class="c-txt">{text || ' '}</span>
                  </div>
                );
              })}
            </div>
          )}
          {d?.status === 'done' && !d.line_map?.length && <p class="pad small muted">This engine gives no line → address map, so the panes cannot be linked.</p>}
          <p class="small muted pad">Click a line to light up the instructions it came from; click an instruction or a block to find its line. Names like <span class="mono">v1</span> and <span class="mono">local_10</span> are made up; the logic is real.</p>
        </section>
        <section class="decomp-asm" aria-label="Machine code">
          <div class="readable-head">
            <div class="seg small-seg" role="tablist" aria-label="Right pane">
              <button role="tab" aria-selected={right === 'asm'} class={right === 'asm' ? 'on' : ''} onClick={() => pickRight('asm')}>Instructions</button>
              {canLift && <button role="tab" aria-selected={right === 'ir'} class={right === 'ir' ? 'on' : ''} onClick={() => pickRight('ir')} title="Drishti's intermediate representation: what each instruction does, spelled out">IR</button>}
            </div>
            <span class="small muted">{sel.size ? `${sel.size} selected` : ''}</span>
          </div>
          <div class="listing decomp-listing" ref={aRef}>
            {right === 'asm' ? blocks.map((bl) => (
              <div class="blk" key={bl.start}>
                <div class={`lbl${selBlocks.has(bl.start) ? ' on' : ''}`} onClick={() => pickBlock(bl.start)}>{bl.start === f.entry ? f.name : `loc_${bl.start.replace(/^0x/, '')}`}:</div>
                {bl.instructions.map((i) => <InsnRow ins={i} selected={sel.has(norm(i.addr))} onSelect={pickAddr} showBytes={false} noHelp />)}
              </div>
            )) : <IrPane sha={sha} f={f} sel={sel} onPick={pickAddr} />}
          </div>
          <MiniCfg f={f} selBlocks={selBlocks} onPick={pickBlock} />
        </section>
        {ai && <AiPanel sha={sha} addr={f.entry} selection={[...selLines].sort((a, b) => a - b).map((n) => lines[n - 1]).join('\n')} onClose={() => setAi(false)} />}
      </div>
    </div>
  );
}

/** IR grouped under the instruction it came from; shares the selection. */
function IrPane({ sha, f, sel, onPick }: { sha: string; f: FunctionDetail; sel: Set<string>; onPick: (a: string) => void }) {
  const ir = useAsync(() => api.ir(sha, f.entry), [sha, f.entry]);
  const groups = useMemo(() => {
    const out: { addr: string; ops: string[] }[] = [];
    for (const o of ir.data?.ir ?? []) {
      const last = out[out.length - 1];
      if (last && last.addr === o.addr) last.ops.push(o.op);
      else out.push({ addr: o.addr, ops: [o.op] });
    }
    return out;
  }, [ir.data]);
  if (ir.error) return <p class="pad small bad">{ir.error}</p>;
  if (!ir.data) return <div class="skeleton" style={{ margin: '12px', height: '120px' }} />;
  return (
    <div class="ir-listing">
      {groups.map((g) => (
        <div class={`ir-grp${sel.has(norm(g.addr)) ? ' sel' : ''}`} data-addr={g.addr} onClick={() => onPick(g.addr)}>
          <div class="ir-asm"><span class="ia">{g.addr.replace(/^0x/, '')}</span></div>
          {g.ops.map((op) => <div class={`ir-op${op.includes('INTRINSIC') ? ' ir-intr' : ''}`}>{op}</div>)}
        </div>
      ))}
    </div>
  );
}

/** The control-flow graph as a small map: one box per block, selected
 * blocks highlighted, click a block to select it. */
function MiniCfg({ f, selBlocks, onPick }: { f: FunctionDetail; selBlocks: Set<string>; onPick: (start: string) => void }) {
  const big = f.blocks.length > 800;
  const g = useMemo(() => {
    if (big) return null;
    const nodes = f.blocks.map((b) => ({ id: b.start, w: 74, h: 22 }));
    const edges = f.blocks.flatMap((b) => b.successors.map((s) => ({ from: b.start, to: s.target, kind: s.kind })));
    return layout(nodes, edges, f.entry);
  }, [f]);
  const focus = useMemo(() => {
    const first = [...selBlocks][0];
    const p = first && g?.nodes.get(first);
    return p ? { x: p.x + p.w / 2, y: p.y } : null;
  }, [g, selBlocks]);
  if (!g) return <div class="decomp-cfg small muted pad">{f.blocks.length} blocks: too many to draw here. <a onClick={() => goAddr(f.entry, 'graph')}>Open the flow graph</a></div>;
  return (
    <div class="decomp-cfg" aria-label="Control-flow map">
      <PanZoom width={g.width} height={g.height} focus={focus}>
        {g.edges.map(({ e, d, back }) => <path d={d} class={`gedge e-${e.kind}${back ? ' back' : ''}`} />)}
        {f.blocks.map((b) => {
          const p = g.nodes.get(b.start);
          if (!p) return null;
          return (
            <g transform={`translate(${p.x},${p.y})`} class={`gnode mini${b.start === f.entry ? ' entry' : ''}${selBlocks.has(b.start) ? ' sel' : ''}`} onClick={() => onPick(b.start)}>
              <rect width={p.w} height={p.h} rx="3" />
              <text x="6" y="15" class="ga">{b.start.slice(-6)}</text>
            </g>
          );
        })}
      </PanZoom>
    </div>
  );
}
