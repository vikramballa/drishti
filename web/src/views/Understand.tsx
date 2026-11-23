// App explained: the whole application from its own code — what it is made
// of, its feature areas, every class's role and key functions in plain
// words, and how the system starts it. Any function opens in the shared
// panel: what it does (plain words), its code (pseudo-C), who calls it.
import { useEffect, useState } from 'preact/hooks';
import { api, AppMap, MapArea, MapClass, MapEntry } from '../api';
import { Icon } from '../components/Icon';
import { useAsync, useDebounced } from '../components/hooks';
import { notify, route } from '../store';
import { Panel, Target } from './Attention';

const ROLE: Record<string, [string, string]> = {
  screen: ['Screen', 'What the user sees: a screen or a part of one'],
  logic: ['Logic', 'Code that does the work: talks to servers, decides, computes'],
  data: ['Data', 'A kind of information the app passes around or saves'],
  events: ['Events', 'Code the system or other parts call when something happens'],
  other: ['Part', 'A building block'],
};
const ENTRY: Record<string, string> = {
  launch: 'Starts the app', link: 'Opens links', notification: 'Notifications', lifecycle: 'App state changes',
  background: 'Background work', screen: 'Screen', service: 'Background service', receiver: 'Listens for events', provider: 'Shares data',
};

function hex(n: number) { return `0x${n.toString(16)}`; }
function shortName(n: string) { return n.split('(')[0].split('.').slice(-1)[0]; }

function FuncRow({ f, cls, file, open, java }: { f: { name: string; plain: string; addr?: number }; cls: string; file: number; open: (t: Target) => void; java: boolean }) {
  const title = `${shortName(cls)} ${f.name}`;
  return (
    <li class="ux-fn">
      <div class="grow">
        <div>{f.plain}</div>
        <div class="muted small mono">{f.name}{f.addr ? ` · ${hex(f.addr)}` : ''}</div>
      </div>
      <div class="att-act">
        {f.addr ? <>
          <button class="small-btn primary" onClick={() => open({ kind: 'native', file, addr: f.addr!, title })} title="What this function does, step by step, in plain words"><Icon name="sparkle" size={12} /> Explain</button>
          <button class="small-btn" onClick={() => open({ kind: 'pseudo', file, addr: f.addr!, title })} title="The code, turned back into C-like code">Code</button>
          <button class="small-btn" onClick={() => open({ kind: 'uses', file, name: `${cls} ${f.name}`, title: `-[${shortName(cls)} ${f.name}]` })} title="Every function that calls this">Callers</button>
        </> : java && <>
          <button class="small-btn primary" onClick={() => open({ kind: 'java', file, cls, method: f.name, title: `${cls}.${f.name}` })}><Icon name="sparkle" size={12} /> Explain</button>
          <button class="small-btn" onClick={() => open({ kind: 'uses', file, name: `${cls}.${f.name}`, title: `${cls}.${f.name}` })}>Callers</button>
        </>}
      </div>
    </li>
  );
}

function ClassCard({ c, open, java }: { c: MapClass; open: (t: Target) => void; java: boolean }) {
  const [r, tip] = ROLE[c.role] ?? ROLE.other;
  return (
    <details class="ux-class">
      <summary>
        <span class={`ux-role r-${c.role}`} title={tip}>{r}</span>
        <span class="grow"><b class="mono">{shortName(c.name)}</b> <span class="muted small">— {c.summary.replace(/^"[^"]*" — /, '')}</span></span>
        <span class="muted small">{c.methods} fn · {c.fields} var</span>
      </summary>
      <div class="ux-class-body">
        <p class="muted small mono">{c.name}{c.superclass ? ` : ${c.superclass}` : ''}</p>
        {c.holds && c.holds.length > 0 && <p class="small"><b>Keeps:</b> {c.holds.join(', ')}</p>}
        {c.key.length > 0
          ? <><h4>What it does</h4><ul class="ux-fns">{c.key.map((f) => <FuncRow f={f} cls={c.name} file={c.file} open={open} java={java} />)}</ul></>
          : <p class="muted small">No named functions (common for SwiftUI screens and stripped Swift code: their names are not kept in the app).</p>}
        <button class="small-btn" onClick={() => open({ kind: 'class', file: c.file, name: c.name })}>All {c.methods} functions and {c.fields} variables</button>
      </div>
    </details>
  );
}

function AreaView({ a, open, java, back }: { a: MapArea; open: (t: Target) => void; java: boolean; back: () => void }) {
  const [role, setRole] = useState<string | null>(null);
  const shown = role ? a.top.filter((c) => c.role === role) : a.top;
  return (
    <section class="ux-area-view">
      <button class="link small" onClick={back}><Icon name="chevron" size={12} /> All parts</button>
      <h3>{a.title}</h3>
      <p>{a.blurb}</p>
      <p class="muted small">{a.classes} classes · {a.functions} functions{a.key ? <> · found from the word <span class="mono">{a.key}</span> in their names</> : null}</p>
      <div class="ux-roles">
        <button class={!role ? 'on small-btn' : 'small-btn'} onClick={() => setRole(null)}>All</button>
        {Object.entries(a.roles).map(([k, n]) => <button class={role === k ? 'on small-btn' : 'small-btn'} onClick={() => setRole(k)}>{(ROLE[k] ?? ROLE.other)[0]} {n}</button>)}
      </div>
      <div class="ux-classes">{shown.map((c) => <ClassCard c={c} open={open} java={java} />)}</div>
      {a.classes > a.top.length && <p class="muted small">Showing the {a.top.length} biggest of {a.classes} classes — search above for the rest.</p>}
    </section>
  );
}

function Entries({ entries, open, java }: { entries: MapEntry[]; open: (t: Target) => void; java: boolean }) {
  if (!entries.length) return null;
  return (
    <section class="att-group">
      <h3>How the app starts and is called</h3>
      <p class="muted small">The places where the system hands control to the app: launch, links, notifications{java ? ', and the screens and services in its manifest' : ''}.</p>
      <ul class="att-list ux-entries">{entries.slice(0, 30).map((e) => (
        <li class="att-row">
          <span class={`ux-role r-${e.kind === 'launch' ? 'screen' : 'events'}`}>{ENTRY[e.kind] ?? e.kind}</span>
          <div class="grow">
            <div>{e.plain}</div>
            <div class="muted small mono">{e.class}{e.method ? ` ${e.method}` : ''}</div>
          </div>
          <div class="att-act">
            {e.addr ? <>
              <button class="small-btn primary" onClick={() => open({ kind: 'native', file: e.file, addr: e.addr!, title: `${shortName(e.class)} ${e.method}` })}><Icon name="sparkle" size={12} /> Explain</button>
              <button class="small-btn" onClick={() => open({ kind: 'pseudo', file: e.file, addr: e.addr!, title: `${shortName(e.class)} ${e.method}` })}>Code</button>
            </> : java && <button class="small-btn" onClick={() => open({ kind: 'class', file: e.file, name: e.class })}>Open</button>}
          </div>
        </li>
      ))}</ul>
    </section>
  );
}

function Search({ sha, open }: { sha: string; open: (t: Target) => void }) {
  const [q, setQ] = useState('');
  const dq = useDebounced(q, 200);
  const r = useAsync(() => (dq.trim().length >= 2 ? api.understandClasses(sha, dq.trim()) : null), [sha, dq]);
  return (
    <div class="ux-search">
      <input type="search" placeholder="Find any class (e.g. login, payment, connection)…" value={q} onInput={(e) => setQ((e.target as HTMLInputElement).value)} aria-label="Find a class" />
      {r.data && dq.trim().length >= 2 && (
        <ul class="att-list ux-results">
          {r.data.classes.length === 0 && <li class="muted small">No class name contains "{dq}".</li>}
          {r.data.classes.slice(0, 60).map((c) => (
            <li class="att-row">
              <span class={`ux-role r-${c.role}`}>{(ROLE[c.role] ?? ROLE.other)[0]}</span>
              <div class="grow"><b class="mono">{shortName(c.name)}</b> <span class="muted small">{c.area_title ?? ''} · {c.methods} fn · {c.fields} var</span><div class="muted small mono">{c.name}</div></div>
              <button class="small-btn" onClick={() => open({ kind: 'class', file: c.file, name: c.name })}>Open</button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function Understand() {
  const sha = route.value.sha!;
  const [tick, setTick] = useState(0);
  const [refresh, setRefresh] = useState(false);
  const st = useAsync(() => api.understand(sha, refresh), [sha, tick]);
  const [area, setArea] = useState<string | null>(null);
  const [stack, setStack] = useState<Target[]>([]);
  const busy = st.data && (st.data.status === 'queued' || st.data.status === 'running');
  useEffect(() => {
    if (!busy) return;
    const h = setTimeout(() => { setRefresh(false); setTick((x) => x + 1); }, 2000);
    return () => clearTimeout(h);
  }, [busy, st.data]);
  const head = (
    <header class="view-head">
      <h2><Icon name="app" size={20} /> App explained</h2>
      <p class="muted">The whole app from its own code: what it is made of, its main parts, what each part's classes and functions do — in plain words. Open any function to see what it does step by step, its code, and who calls it.</p>
    </header>
  );
  if (st.error) return <div class="pad ux">{head}<p class="bad">{st.error}</p></div>;
  if (!st.data || busy) return <div class="pad ux">{head}<div class="callout"><span class="spin" /><p>Reading every class, function and variable in the app{st.data?.seconds ? ` (${st.data.seconds} s)` : ''}… A big app takes up to a minute; the result is saved.</p></div></div>;
  const m: AppMap | undefined = st.data.map;
  if (st.data.status === 'failed' || !m) {
    return <div class="pad ux">{head}<div class="callout warn"><Icon name="caution" size={16} /><p>{st.data.error ?? 'The scan did not finish.'}</p><button onClick={() => { setRefresh(true); setTick((x) => x + 1); }}>Try again</button></div></div>;
  }
  const java = (st.data.files ?? []).some((f) => f.kind === 'dex');
  const open = (t: Target) => setStack([t]);
  const a = area ? m.areas.find((x) => x.id === area) : null;
  return (
    <div class="pad ux">
      {head}
      <section class="ux-story">
        {m.story.map((s, i) => i === 0 ? <p class="ux-lead">{s}</p> : <p>{s}</p>)}
        {m.notes.map((n) => <p class="muted small">{n}</p>)}
        <div class="ux-split" aria-label="Own code versus libraries">
          <span style={{ flex: Math.max(m.own_classes, 1) }} class="own" title={`${m.own_classes} classes written for this app`} />
          <span style={{ flex: Math.max(m.library_classes, 0) }} class="lib" title={`${m.library_classes} classes from libraries`} />
        </div>
        <p class="muted small"><span class="ux-dot own" /> Its own code: {m.own_classes.toLocaleString()} classes, {m.own_functions.toLocaleString()} functions · <span class="ux-dot lib" /> Libraries: {m.library_classes.toLocaleString()} classes</p>
      </section>
      <div class="att-tools">
        <Search sha={sha} open={open} />
        <button class="small-btn" onClick={() => { setRefresh(true); setTick((x) => x + 1); notify('Reading the app again…'); }}><Icon name="refresh" size={13} /> Rescan</button>
      </div>
      {a ? <AreaView a={a} open={open} java={java} back={() => setArea(null)} /> : <>
        <section class="att-group">
          <h3>Main parts of the app</h3>
          <p class="muted small">Found from the words its classes share{java ? ' and its packages' : ''}. Pick one to see its screens, logic and data, and what each function does.</p>
          <div class="ux-areas">
            {m.areas.map((x) => (
              <button class="ux-area" onClick={() => { setArea(x.id); window.scrollTo(0, 0); }}>
                <b>{x.title}</b>
                <span class="small muted">{x.blurb}</span>
                <span class="small">{x.classes.toLocaleString()} classes · {x.functions.toLocaleString()} functions</span>
              </button>
            ))}
          </div>
        </section>
        <Entries entries={m.entries} open={open} java={java} />
        {m.libraries.length > 0 && (
          <section class="att-group">
            <h3>Built on these libraries</h3>
            <ul class="att-list">{m.libraries.map(([n, p, c]) => <li class="att-row"><b class="grow">{n}</b><span class="small muted">{p}</span><span class="chip">{c} classes</span></li>)}</ul>
          </section>
        )}
      </>}
      {stack.length > 0 && <Panel sha={sha} stack={stack} setStack={setStack} />}
    </div>
  );
}
