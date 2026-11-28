// Engines compared (spec §7.8): Drishti's function boundaries against Ghidra's,
// angr's and radare2's, sorted by how much they disagree. Opening a function
// shows the engines' pseudocode side by side, scrolled together by address.
import { useEffect, useMemo, useRef, useState } from 'preact/hooks';
import { api, CompareResult, CompareRow, Decompiled } from '../api';
import { go, route } from '../store';

const LINE_H = 20;
// Drishti's own decompiler (`core`, built in, always available) first, then
// the external decompilers that analysed this file. The spec's acceptance
// case is core vs Ghidra vs angr side by side.
const PANE_ENGINES = ['core', 'ghidra', 'angr', 'radare2'];
const BUILT_IN = new Set(['core']);

interface Pane {
  engine: string;
  state: 'loading' | 'done' | 'failed' | 'missing' | 'skipped';
  d?: Decompiled;
  message?: string;
}

/** Addresses each line is attributed to, for sync and diff highlighting. */
function addrIndex(d: Decompiled | undefined): Map<string, number> {
  const m = new Map<string, number>();
  for (const lm of d?.line_map ?? []) for (const a of lm.addrs) m.set(a, lm.line);
  return m;
}

function lineOf(d: Decompiled | undefined, addr: string): number | null {
  const m = addrIndex(d);
  const hit = m.get(addr);
  if (hit != null) return hit;
  return null;
}

function PaneView({ p, panes, onJump }: { p: Pane; panes: Pane[]; onJump: (a: string) => void }) {
  const ref = useRef<HTMLDivElement | null>(null);
  const lock = useRef(false);
  const lines = useMemo(() => (p.d?.code ?? '').split('\n'), [p.d]);
  const others = useMemo(() => {
    const set = new Set<string>();
    for (const q of panes) if (q !== p) for (const a of addrIndex(q.d).keys()) set.add(a);
    return set;
  }, [p, panes]);
  const only = useMemo(() => {
    if (panes.length < 2) return new Set<number>();
    const s = new Set<number>();
    for (const lm of p.d?.line_map ?? []) {
      if (lm.addrs.length && !lm.addrs.some((a) => others.has(a))) s.add(lm.line);
    }
    return s;
  }, [p.d, others, panes.length]);

  const sync = () => {
    const el = ref.current;
    if (!el || lock.current) return;
    const line = Math.max(1, Math.round(el.scrollTop / LINE_H) + 1);
    const lm = p.d?.line_map?.find((x) => x.line === line) ?? p.d?.line_map?.find((x) => x.line >= line);
    const addr = lm?.addrs[0];
    if (!addr) return;
    lock.current = true;
    for (const q of panes) {
      if (q === p) continue;
      const target = lineOf(q.d, addr);
      if (target == null) continue;
      const nodes = document.querySelectorAll(`[data-pane="${q.engine}"]`);
      const node = nodes[0] as HTMLElement | undefined;
      if (node) node.scrollTop = Math.max(0, (target - 1) * LINE_H);
    }
    setTimeout(() => { lock.current = false; }, 60);
  };

  return (
    <div class="cmp-pane">
      <div class="cmp-pane-head">
        <b>{p.engine === 'core' ? 'Drishti' : p.engine}</b>
        {p.state === 'loading' && <span class="small muted">working…</span>}
        {p.state === 'failed' && <span class="small bad">{p.message ?? 'failed'}</span>}
        {p.state === 'missing' && <span class="small muted">not installed</span>}
        {p.state === 'skipped' && <span class="small muted">skipped</span>}
        {p.state === 'done' && p.d?.line_map?.length ? <span class="small muted">{(p.d.line_map.length).toLocaleString()} mapped lines</span> : null}
      </div>
      {p.state === 'done' && p.d?.code ? (
        <div class="cmp-scroll" data-pane={p.engine} ref={ref} onScroll={sync}>
          {lines.map((text, i) => {
            const n = i + 1;
            const lm = p.d?.line_map?.find((x) => x.line === n);
            return (
              <div
                class={`cmp-line${only.has(n) ? ' only' : ''}`}
                title={lm ? lm.addrs.map((a) => `0x${a}`).join(', ') : undefined}
                onClick={() => lm?.addrs[0] && onJump(lm.addrs[0])}
              >
                <span class="cmp-ln">{n}</span>
                <span class="cmp-code">{text || ' '}</span>
              </div>
            );
          })}
        </div>
      ) : (
        <div class="cmp-empty small muted">{p.state === 'loading' ? 'Decompiling…' : p.message ?? 'No code'}</div>
      )}
    </div>
  );
}

export function Compare() {
  const sha = route.value.sha!;
  const [sort, setSort] = useState<'score' | 'addr'>('score');
  const [res, setRes] = useState<CompareResult | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [sel, setSel] = useState<CompareRow | null>(null);
  const [panes, setPanes] = useState<Pane[]>([]);

  useEffect(() => {
    let alive = true;
    let timer: number | undefined;
    const run = () => {
      api.compare(sha, { sort, limit: 500 }).then(
        (r) => {
          if (!alive) return;
          setRes(r);
          setErr(null);
          if (r.status === 'running') timer = window.setTimeout(run, 1500);
        },
        (e: Error) => { if (alive) setErr(e.message); },
      );
    };
    run();
    return () => { alive = false; if (timer) clearTimeout(timer); };
  }, [sha, sort]);

  useEffect(() => {
    if (!sel) { setPanes([]); return; }
    let alive = true;
    const engines = PANE_ENGINES.filter((e) => BUILT_IN.has(e) || res?.engines?.some((x) => x.engine === e && ['done', 'running', 'queued'].includes(x.status)));
    setPanes(engines.map((engine) => ({ engine, state: 'loading' })));
    for (const engine of engines) {
      let tries = 0;
      const load = () => {
        api.decompile(sha, sel.addr, engine).then(
          (d) => {
            if (!alive) return;
            if (d.status === 'queued' || d.status === 'running') {
              if (tries++ < 120) { window.setTimeout(load, 1200); return; }
              setPanes((ps) => ps.map((p) => (p.engine === engine ? { engine, state: 'loading', d, message: 'still working — this can take a minute' } : p)));
              return;
            }
            const state = d.status === 'done' ? 'done' : d.status === 'missing' ? 'missing' : 'failed';
            setPanes((ps) => ps.map((p) => (p.engine === engine ? { engine, state, d, message: d.message ?? (d.status === 'encrypted' ? 'the app is encrypted' : undefined) } : p)));
          },
          (e: Error) => { if (alive) setPanes((ps) => ps.map((p) => (p.engine === engine ? { engine, state: 'failed', message: e.message } : p))); },
        );
      };
      load();
    }
    return () => { alive = false; };
  }, [sel, sha, res]);

  const s = res?.summary;
  const rows = res?.functions ?? [];
  return (
    <div class="table-view">
      <div class="code-head">
        <h2>Engines compared</h2>
        <div class="actions">
          <div class="seg small-seg" role="tablist" aria-label="Sort">
            <button class={sort === 'score' ? 'on' : ''} onClick={() => setSort('score')}>Most disagreement</button>
            <button class={sort === 'addr' ? 'on' : ''} onClick={() => setSort('addr')}>By address</button>
          </div>
        </div>
      </div>

      {err && <div class="empty">{err}</div>}
      {!res && !err && <div class="empty">Comparing engines…</div>}

      {res && (
        <>
          <div class="cmp-engines">
            {(res.engines ?? []).map((e) => (
              <span class={`cmp-chip ${e.status}`} title={e.error ?? e.install ?? ''}>
                {e.engine} · {e.status}
                {e.functions != null ? ` · ${e.functions.toLocaleString()} functions` : ''}
                {e.duration_ms != null ? ` · ${(e.duration_ms / 1000).toFixed(1)} s` : ''}
              </span>
            ))}
          </div>
          {res.status === 'running' && <div class="empty">The other engines are still analysing this file. This page refreshes itself.</div>}
          {res.status === 'unavailable' && <div class="empty">No other engine could analyse this file. Install Ghidra or angr in Settings → Engines, or run it on a smaller program.</div>}
          {s && (
            <div class="diff-stats">
              <div><b>{s.functions.toLocaleString()}</b><span>functions</span></div>
              <div><b>{s.found_by_all.toLocaleString()}</b><span>found by all</span></div>
              <div><b>{s.boundaries_agree.toLocaleString()}</b><span>boundaries agree</span></div>
              <div><b>{Math.round(s.mean_call_jaccard * 100)}%</b><span>mean call match</span></div>
              <div><b class="c-chg">{s.high_disagreement.toLocaleString()}</b><span>high disagreement</span></div>
            </div>
          )}
          {s && Object.keys(s.only ?? {}).length > 0 && (
            <p class="small muted pad">Only one engine found: {Object.entries(s.only).map(([k, v]) => `${k} ${v}`).join(' · ')}</p>
          )}
          <div class="listing">
            {rows.length === 0 && res.status === 'done' && <div class="empty">No functions to compare.</div>}
            {rows.map((r) => (
              <button class={`cmp-row${sel?.addr === r.addr ? ' on' : ''}`} onClick={() => setSel(r)}>
                <span class={`cmp-score s${Math.min(9, Math.floor(r.score / 10))}`} title="Disagreement score (0–100)">{r.score}</span>
                <span class="mono cmp-name">{r.name ?? `sub_${r.addr.replace(/^0x/, '')}`}</span>
                <span class="mono muted">{r.addr}</span>
                <span class="small muted">{r.found_by} engine{r.found_by === 1 ? '' : 's'}</span>
                <span class={`small ${r.boundary_agree ? 'ok' : 'bad'}`}>{r.boundary_agree ? 'same extent' : 'extent differs'}</span>
                <span class="small muted">blocks ±{r.block_diff}</span>
                <span class="small muted">calls {Math.round(r.call_jaccard * 100)}%</span>
              </button>
            ))}
          </div>
          {sel && (
            <div class="cmp-sheet">
              <div class="code-head">
                <h3>{sel.name ?? sel.addr} <span class="mono muted">{sel.addr}</span></h3>
                <div class="actions">
                  <button onClick={() => go({ view: 'code', addr: sel.addr })}>Open in Code</button>
                  <button onClick={() => setSel(null)}>Close</button>
                </div>
              </div>
              <p class="small muted pad">Scrolling one pane scrolls the others to the same address. Lines marked <span class="cmp-only-key">like this</span> are code the other engines did not attribute to that address.</p>
              <div class="cmp-panes">
                {panes.map((p) => <PaneView p={p} panes={panes} onJump={(a) => go({ view: 'code', addr: a })} />)}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
