// Attention map: the code in an app that is built to hold attention
// (endless feed, autoplay, prefetch, notifications, badges, streaks) and
// that measures it (time spent, watch time, on-screen impressions, scroll
// signals), plus the remote experiments and ranking that tune it. Every
// finding names the class, function or variable, and functions can be
// explained in plain words: what they read, work out, compare and store.
import { useEffect, useMemo, useState } from 'preact/hooks';
import { api, AttentionEvidence, AttentionFound, AttentionLib, AttentionReport, Explanation, ExplainStep, UsesUser } from '../api';
import { Icon } from '../components/Icon';
import { useAsync, useDebounced } from '../components/hooks';
import { goAddr, mode, notify, route, setMode } from '../store';

const KIND_LABEL: Record<string, string> = {
  method: 'Function', java_method: 'Function', field: 'Variable', java_field: 'Variable',
  class: 'Class', java_class: 'Class', string: 'Text', java_string: 'Text', sdk: 'Library',
};
const CONF_LABEL: Record<string, string> = { clear: 'Clear evidence', likely: 'Likely', weak: 'Weak hint' };
const LEVEL_METER: Record<string, number> = { none: 0, low: 1, some: 2, high: 3 };
const PAGE = 12;

export type Target =
  | { kind: 'native'; file: number; addr: number; title: string }
  | { kind: 'pseudo'; file: number; addr: number; title: string }
  | { kind: 'java'; file: number; cls: string; method: string; title: string }
  | { kind: 'class'; file: number; name: string }
  | { kind: 'uses'; file: number; name: string; title: string };

function hex(n: number) { return `0x${n.toString(16)}`; }

function canExplain(e: AttentionEvidence, files: AttentionReport['files']): Target | null {
  const f = files[e.file];
  if (e.kind === 'method' && e.addr) return { kind: 'native', file: e.file, addr: e.addr, title: `${e.owner ?? ''} ${e.name}`.trim() };
  if (e.kind === 'java_method' && e.owner) return { kind: 'java', file: e.file, cls: e.owner, method: e.name, title: `${e.owner}.${e.name}` };
  if (e.kind === 'java_string' && e.owner && e.method) return { kind: 'java', file: e.file, cls: e.owner, method: e.method, title: `${e.owner}.${e.method}` };
  void f;
  return null;
}

/** The "who uses this" query for a function or variable. */
function usesQuery(e: AttentionEvidence): Target | null {
  if (!e.owner) return null;
  if (e.kind === 'field' || e.kind === 'java_field' || e.kind === 'java_method') {
    return { kind: 'uses', file: e.file, name: `${e.owner}.${e.name}`, title: `${e.owner}.${e.name}` };
  }
  if (e.kind === 'method') return { kind: 'uses', file: e.file, name: `${e.owner} ${e.name}`, title: `-[${e.owner} ${e.name}]` };
  return null;
}

function UsesChip({ n }: { n?: number }) {
  if (n == null) return null;
  if (n === 0) return <span class="chip att-unused" title="No instruction in this file refers to it directly: unused, or only reached by name at run time (e.g. by the system)">no direct use</span>;
  return <span class="chip att-used" title="Instructions in the app's code that use it">used in {n.toLocaleString()} {n === 1 ? 'place' : 'places'}</span>;
}

function Row({ e, files, open }: { e: AttentionEvidence; files: AttentionReport['files']; open: (t: Target) => void }) {
  const t = canExplain(e, files);
  const u = usesQuery(e);
  const cls = e.owner && (e.kind === 'method' || e.kind === 'field' || e.kind === 'java_method' || e.kind === 'java_field') ? e.owner : e.kind === 'class' || e.kind === 'java_class' ? e.name : null;
  const file = e.file > 0 ? files[e.file]?.path : null;
  return (
    <li class={`att-row${e.strong ? ' strong' : ''}`}>
      <span class={`att-kind k-${KIND_LABEL[e.kind] ?? 'x'}`}>{KIND_LABEL[e.kind] ?? e.kind}</span>
      <div class="grow att-main">
        {e.kind === 'sdk'
          ? <><span class="att-name"><b>{e.name}</b></span> <span class="muted small">is built into the app</span></>
          : e.kind === 'java_string'
          ? <><span class="mono att-name">"{e.name}"</span> <span class="muted small">used in <span class="mono">{e.owner}.{e.method}</span></span></>
          : <><span class="mono att-name">{e.name}</span>{e.owner && <span class="muted small mono"> in {e.owner}</span>}</>}
        <div class="att-meta small muted">
          {e.measures && <span class="chip att-meas">holds {e.measures}</span>}
          {e.weak && <span class="chip att-weakword" title={`"${e.matched}" can mean other things; it counts here because the name or its class also mentions content (posts, videos, users…)`}>ambiguous word, counted for its context</span>}
          {e.lib && e.kind !== 'sdk' && <span class="chip att-lib" title="Code from a library built for engagement (analytics, campaigns, experiments)">via {e.lib}</span>}
          <UsesChip n={e.uses} />
          {e.ty && <span class="mono">type {e.ty.replace(/^@"|"$/g, '')}</span>}
          {e.addr != null && <span class="mono">{hex(e.addr)}</span>}
          {file && !e.lib && <span title={file}>· {file.split('/').slice(-1)[0]}</span>}
        </div>
      </div>
      <div class="att-act">
        {t && <button class="small-btn primary" onClick={() => open(t)} title="What does this function calculate?"><Icon name="sparkle" size={13} /> Explain</button>}
        {u && <button class="small-btn" onClick={() => open(u)} title={e.kind.includes('field') ? 'Every function that reads or changes this variable, and what it does with it' : 'Every function that calls this'}>Who uses</button>}
        {cls && <button class="small-btn" onClick={() => open({ kind: 'class', file: e.file, name: cls })} title="All functions and variables of this class">Class</button>}
      </div>
    </li>
  );
}

function Mechanic({ m, files, open, q, startOpen }: { m: AttentionFound; files: AttentionReport['files']; open: (t: Target) => void; q: string; startOpen: boolean }) {
  const [shown, setShown] = useState(PAGE);
  const items = useMemo(() => {
    if (!q) return m.evidence;
    const ql = q.toLowerCase();
    return m.evidence.filter((e) => e.name.toLowerCase().includes(ql) || (e.owner ?? '').toLowerCase().includes(ql));
  }, [m, q]);
  if (q && items.length === 0) return null;
  return (
    <details class="att-mech" open={startOpen || Boolean(q)}>
      <summary>
        <span class="att-title">
          <b>{m.title}</b>
          <span class={`chip att-conf c-${m.confidence}`} title={`Evidence score ${m.score}: names in code weigh more than text, specific names more than ambiguous ones, and one class counts at most a little`}>{CONF_LABEL[m.confidence]}</span>
          <span class="chip">{m.count.toLocaleString()} {m.count === 1 ? 'place' : 'places'}</span>
          {m.common && <span class="chip att-common" title="Found in most apps; not by itself a sign of design built to hold attention">common in most apps</span>}
        </span>
        <span class="muted small att-what">{m.what}</span>
      </summary>
      <p class="att-why small"><b>Why it works on people:</b> {m.why}</p>
      <ul class="att-list">{items.slice(0, shown).map((e) => <Row e={e} files={files} open={open} />)}</ul>
      {items.length > shown && <button class="link small" onClick={() => setShown(shown + PAGE * 2)}>Show more ({(items.length - shown).toLocaleString()} left{m.count > m.evidence.length && !q ? `, ${m.count.toLocaleString()} found in total` : ''})</button>}
      {(m.filtered > 0 || m.ignored > 0) && (
        <p class="muted small att-setaside">
          Not counted:
          {m.filtered > 0 && <> {m.filtered.toLocaleString()} look-alike name{m.filtered === 1 ? '' : 's'} in the app's own code{m.filtered_examples?.length ? <> (e.g. {m.filtered_examples.slice(0, 3).map((x, i) => <>{i > 0 && ', '}<span class="mono">{x}</span></>)})</> : null}</>}
          {m.filtered > 0 && m.ignored > 0 && ';'}
          {m.ignored > 0 && <> {m.ignored.toLocaleString()} in libraries used for other things</>}.
        </p>
      )}
    </details>
  );
}

function List({ title, items }: { title: string; items: string[] }) {
  if (!items.length) return null;
  return <div class="ex-list"><h4>{title}</h4><div>{items.map((x) => <span class="tag" title={x}>{x.length > 80 ? `${x.slice(0, 80)}…` : x}</span>)}</div></div>;
}

/** Walk-through rows, with a heading row whenever the condition changes. */
function walkRows(steps: ExplainStep[], native: boolean) {
  const out = [];
  let cur: string | undefined;
  for (const s of steps) {
    if (s.when !== cur) {
      cur = s.when;
      if (cur) out.push(<tr class="ex-when"><td colSpan={3}>{cur}:</td></tr>);
    }
    out.push(
      <tr class={`k-${s.kind}${s.when ? ' ex-in' : ''}`}>
        <td class="muted">{native ? hex(s.addr) : `line ${s.addr}`}</td>
        <td class="ex-k">{s.kind}</td>
        <td>{s.code.replace(/&?OBJC_CLASS_\$_/g, '')}{s.via && <span class="muted"> · in {s.via}</span>}</td>
      </tr>,
    );
  }
  return out;
}

function UserCard({ u, file, open, java }: { u: UsesUser; file: number; open: (t: Target) => void; java: boolean }) {
  const name = u.name ?? (u.addr ? `sub_${u.addr.replace(/^0x/, '')}` : '?');
  const ex: Target | null = java && u.class && u.method
    ? { kind: 'java', file, cls: u.class, method: u.method, title: name }
    : u.addr ? { kind: 'native', file, addr: parseInt(u.addr, 16), title: name } : null;
  return (
    <li class="uses-card">
      <div class="uses-head">
        <span class="mono grow uses-name">{name}</span>
        {u.access.map((a) => <span class={`chip acc-${a}`}>{a === 'write' ? 'changes it' : a === 'read' ? 'reads it' : 'calls it'}</span>)}
        {ex && <button class="small-btn" onClick={() => open(ex)}>Explain</button>}
      </div>
      {u.parent && <p class="muted small">{u.parent}</p>}
      {u.lines && u.lines.length > 0 && (
        <ul class="uses-lines">{u.lines.map((l) => (
          <li class={`acc-${l.access}`}>
            {l.when && <div class="uses-when small">{l.when}:</div>}
            <div class="mono small">{l.code}</div>
            <div class="muted small">{l.plain}</div>
          </li>
        ))}</ul>
      )}
    </li>
  );
}

function UsesView({ sha, t, open }: { sha: string; t: Extract<Target, { kind: 'uses' }>; open: (t: Target) => void }) {
  const r = useAsync(() => api.attentionUses(sha, t.file, t.name), [sha, t.file, t.name]);
  if (r.loading) return <div class="ex-wait"><span class="spin" /> Finding every place in the code that uses it…</div>;
  if (r.error) return <p class="bad small">{r.error}</p>;
  if (!r.data) return null;
  if (r.data.error) return <p class="bad small">{r.data.error}</p>;
  const java = r.data.target.kind === 'java';
  return (
    <div class="ex-body">
      <p class="ex-one">{r.data.summary}</p>
      {r.data.target.type && <p class="muted small mono">type {r.data.target.type.replace(/^@"|"$/g, '')}</p>}
      <ul class="uses-list">{r.data.users.map((u) => <UserCard u={u} file={t.file} open={open} java={java} />)}</ul>
      {r.data.notes.map((n) => <p class="muted small">{n}</p>)}
    </div>
  );
}

/** The AI's simple explanation of one function (main executable only:
 * the AI's facts and pseudo-code come from the opened file). */
function AiSimple({ sha, addr }: { sha: string; addr: number }) {
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const run = () => {
    setBusy(true); setErr(null); setText('');
    const ctl = new AbortController();
    api.ask(sha, 'Explain this function to someone who does not program: what does it do, when does the app use it, and why does the app need it? Use short sentences and everyday words; mention any limits, timers, servers or user data it touches.', [], hex(addr), setText, ctl.signal, 'simple')
      .catch((e: Error) => setErr(e.message))
      .finally(() => setBusy(false));
  };
  if (!text && !busy && !err) return <button onClick={run} title="Uses the AI set up in Settings; it answers only from facts Drishti extracted"><Icon name="ask" size={14} /> Explain simply with AI</button>;
  return (
    <div class="ex-ai">
      <h4>In simple words (AI)</h4>
      {err ? <p class="bad small">{err} — set up an AI in Settings.</p> : <p class="ex-ai-text">{text.replace(/<claims>[\s\S]*$/, '').trim() || '…'}</p>}
      {busy && <span class="spin" />}
    </div>
  );
}

function ExplainView({ sha, t, open }: { sha: string; t: Extract<Target, { kind: 'native' | 'java' }>; open: (t: Target) => void }) {
  const r = useAsync(() => t.kind === 'native' ? api.attentionExplain(sha, { file: t.file, addr: hex(t.addr) }) : api.attentionExplain(sha, { file: t.file, class: t.cls, method: t.method }), [sha, JSON.stringify(t)]);
  if (r.loading) return <div class="ex-wait"><span class="spin" /> {t.kind === 'java' ? 'Decompiling this class with JADX (large apps take up to a minute)…' : 'Reading the machine code…'}</div>;
  if (r.error) return <p class="bad small">{r.error}</p>;
  if (!r.data) return null;
  const e: Explanation = r.data.explanation;
  const native = r.data.kind === 'native';
  return (
    <div class="ex-body">
      <p class="ex-one">{e.one_line}</p>
      {e.summary.length > 0 && <><h4>Step by step</h4><ol class="ex-steps">{e.summary.map((s) => <li>{s}</li>)}</ol></>}
      <List title="Values it reads" items={e.reads} />
      <List title="Values it changes" items={e.writes} />
      <List title="Numbers it uses (limits, factors)" items={e.numbers} />
      <List title="Text it uses" items={e.strings} />
      {e.callees && e.callees.length > 0 && native && (
        <div class="ex-list"><h4>Inner functions it hands work to</h4><div>{e.callees.slice(0, 12).map((c) => <button class="small-btn" onClick={() => open({ kind: 'native', file: t.file, addr: c, title: `sub_${c.toString(16)}` })}>sub_{c.toString(16)}</button>)}</div></div>
      )}
      {r.data.source && <details open><summary>Java source</summary><pre class="codeblock ex-src">{r.data.source}</pre></details>}
      {e.steps.length > 0 && (
        <details>
          <summary>Walk-through ({e.steps.length} steps)</summary>
          <table class="ex-walk mono">
            <tbody>{walkRows(e.steps, native)}</tbody>
          </table>
        </details>
      )}
      {e.notes.map((n) => <p class="muted small">{n}</p>)}
      {native && t.file === 0 && <AiSimple sha={sha} addr={(t as { addr: number }).addr} />}
      {native && <button onClick={() => open({ kind: 'pseudo', file: t.file, addr: (t as { addr: number }).addr, title: t.title })}><Icon name="code" size={14} /> Show the code (pseudo-C)</button>}
      {native && r.data.in_session && <button onClick={() => { if (mode.value !== 'expert') setMode('expert'); goAddr(hex(e.entry), 'code'); }}><Icon name="code" size={14} /> Open in Code view</button>}
    </div>
  );
}

function ClassView({ sha, t, open }: { sha: string; t: Extract<Target, { kind: 'class' }>; open: (t: Target) => void }) {
  const r = useAsync(() => api.attentionClass(sha, t.file, t.name), [sha, t.file, t.name]);
  if (r.loading) return <div class="ex-wait"><span class="spin" /> Loading…</div>;
  if (r.error) return <p class="bad small">{r.error}</p>;
  if (!r.data) return null;
  const java = !r.data.methods.some((m) => m.addr);
  return (
    <div class="ex-body">
      <h4>Variables ({r.data.fields.length})</h4>
      {r.data.fields.length === 0 ? <p class="muted small">None listed.</p> : (
        <table class="ex-walk mono"><tbody>{r.data.fields.map((f) => (
          <tr><td>{f.name}</td><td class="muted">{f.kind === 'property' ? 'property' : f.offset != null ? `+${hex(f.offset)}` : ''}</td><td class="muted">{(f.type ?? '').replace(/^@"|"$/g, '')}</td>
            <td><button class="small-btn" onClick={() => open({ kind: 'uses', file: t.file, name: `${t.name}.${f.name}`, title: `${t.name}.${f.name}` })}>Who uses</button></td></tr>
        ))}</tbody></table>
      )}
      <h4>Functions ({r.data.methods.length})</h4>
      <ul class="att-list">{r.data.methods.map((m) => (
        <li class="att-row">
          <span class="mono grow">{m.name}</span>
          {m.addr && <span class="mono muted small">{m.addr}</span>}
          {m.addr
            ? <><button class="small-btn" onClick={() => open({ kind: 'native', file: t.file, addr: parseInt(m.addr!, 16), title: `${t.name} ${m.name}` })}>Explain</button>
               <button class="small-btn" onClick={() => open({ kind: 'pseudo', file: t.file, addr: parseInt(m.addr!, 16), title: `${t.name} ${m.name}` })}>Code</button></>
            : java && !m.name.startsWith('<') && <button class="small-btn" onClick={() => open({ kind: 'java', file: t.file, cls: t.name, method: m.name, title: `${t.name}.${m.name}` })}>Explain</button>}
          {!m.name.startsWith('<') && <button class="small-btn" onClick={() => open(java
            ? { kind: 'uses', file: t.file, name: `${t.name}.${m.name}`, title: `${t.name}.${m.name}` }
            : { kind: 'uses', file: t.file, name: `${t.name} ${m.name}`, title: `-[${t.name} ${m.name}]` })}>Callers</button>}
        </li>
      ))}</ul>
    </div>
  );
}

function PseudoView({ sha, t, open }: { sha: string; t: Extract<Target, { kind: 'pseudo' }>; open: (t: Target) => void }) {
  const r = useAsync(() => api.attentionPseudo(sha, t.file, hex(t.addr)), [sha, t.file, t.addr]);
  if (r.loading) return <div class="ex-wait"><span class="spin" /> Decompiling with radare2…</div>;
  if (r.error) return <p class="bad small">{r.error}</p>;
  if (!r.data) return null;
  return (
    <div class="ex-body">
      <p class="muted small">Pseudo-code: the machine code turned back into C-like code ({r.data.engine}). Names of the app's methods and variables are shown where the binary keeps them.</p>
      <div class="row"><button class="small-btn primary" onClick={() => open({ kind: 'native', file: t.file, addr: t.addr, title: t.title })}><Icon name="sparkle" size={13} /> Explain in plain words</button></div>
      <pre class="codeblock ex-src">{r.data.code}</pre>
    </div>
  );
}

export function Panel({ sha, stack, setStack }: { sha: string; stack: Target[]; setStack: (s: Target[]) => void }) {
  const t = stack[stack.length - 1];
  useEffect(() => {
    const k = (e: KeyboardEvent) => { if (e.key === 'Escape') { e.stopPropagation(); setStack([]); } };
    window.addEventListener('keydown', k, true);
    return () => window.removeEventListener('keydown', k, true);
  }, []);
  const open = (n: Target) => setStack([...stack, n]);
  const title = t.kind === 'class' ? t.name : t.title;
  return (
    <div class="sheet center" onClick={() => setStack([])}>
      <div class="att-panel" role="dialog" aria-modal="true" aria-label={title} onClick={(e) => e.stopPropagation()}>
        <div class="att-panel-head">
          {stack.length > 1 && <button class="icon" onClick={() => setStack(stack.slice(0, -1))} aria-label="Back" title="Back"><Icon name="chevron" size={16} /></button>}
          <div class="grow">
            <div class="muted small">{t.kind === 'class' ? 'Class' : t.kind === 'uses' ? 'Who uses this?' : t.kind === 'pseudo' ? 'Code' : 'What does this function do?'}</div>
            <h3 class="mono">{title}</h3>
          </div>
          <button class="icon" onClick={() => setStack([])} aria-label="Close" title="Close"><Icon name="close" size={18} /></button>
        </div>
        {t.kind === 'class' ? <ClassView sha={sha} t={t} open={open} />
          : t.kind === 'uses' ? <UsesView sha={sha} t={t} open={open} />
          : t.kind === 'pseudo' ? <PseudoView sha={sha} t={t} open={open} />
          : <ExplainView sha={sha} t={t} open={open} />}
      </div>
    </div>
  );
}

function VerdictCard({ r }: { r: AttentionReport }) {
  const v = r.verdict;
  const n = LEVEL_METER[v.level] ?? 0;
  return (
    <section class={`att-verdict lv-${v.level}`} aria-label="Verdict">
      <div class="att-meter" aria-hidden="true">{[1, 2, 3].map((i) => <span class={i <= n ? 'on' : ''} />)}</div>
      <div class="grow">
        <h3>{v.title}</h3>
        <p>{v.summary}</p>
        {v.points.length > 0 && <ul>{v.points.map((p) => <li>{p}</li>)}</ul>}
        {r.topics.length > 0 && (
          <div class="att-topics" title="Most frequent words in the names of the app's own classes">
            {r.topics.map((t) => <span class="tag">{t.word} <span class="muted">{t.classes}</span></span>)}
          </div>
        )}
      </div>
    </section>
  );
}

function Libraries({ libs }: { libs: AttentionLib[] }) {
  if (!libs.length) return null;
  return (
    <details class="att-mech att-libs">
      <summary>
        <span class="att-title"><b>Libraries inside the app</b> <span class="chip">{libs.length}</span></span>
        <span class="muted small att-what">Code the app did not write itself. Names inside libraries built for other things (video calls, updates, sign-in) are not counted; libraries built for engagement (analytics, campaigns, A/B tests, ads) are.</span>
      </summary>
      <ul class="att-list">
        {libs.map((l) => (
          <li class="att-row">
            <span class={`att-kind ${l.engagement ? 'k-Engage' : 'k-Lib'}`}>{l.engagement ? 'Counted' : 'Ignored'}</span>
            <div class="grow att-main">
              <b>{l.name}</b> <span class="muted small">— {l.purpose}</span>
              {l.ignored > 0 && l.examples && l.examples.length > 0 && (
                <div class="small muted">
                  {l.ignored.toLocaleString()} look-alike name{l.ignored === 1 ? '' : 's'} set aside, e.g. {l.examples.slice(0, 3).map(([n, t], i) => <>{i > 0 && '; '}<span class="mono">{n.length > 60 ? `${n.slice(0, 60)}…` : n}</span> (looked like {t.toLowerCase()})</>)}
                </div>
              )}
              {l.counted > 0 && <div class="small muted">{l.counted.toLocaleString()} name{l.counted === 1 ? '' : 's'} counted as evidence</div>}
            </div>
          </li>
        ))}
      </ul>
    </details>
  );
}

export function Attention() {
  const sha = route.value.sha!;
  const [tick, setTick] = useState(0);
  const [refresh, setRefresh] = useState(false);
  const st = useAsync(() => api.attention(sha, refresh), [sha, tick]);
  const [q, setQ] = useState('');
  const dq = useDebounced(q, 150);
  const [stack, setStack] = useState<Target[]>([]);
  const busy = st.data && (st.data.status === 'queued' || st.data.status === 'running');
  useEffect(() => {
    if (!busy) return;
    const h = setTimeout(() => { setRefresh(false); setTick((x) => x + 1); }, 2000);
    return () => clearTimeout(h);
  }, [busy, st.data]);
  const r = st.data?.report;
  const head = (
    <header class="view-head">
      <h2><Icon name="eye" size={20} /> Attention map</h2>
      <p class="muted">The code in this app that is built to hold your attention, and what it measures about you. Found by name in the app's classes, functions, variables and text — open any function to see what it calculates.</p>
    </header>
  );
  if (st.error) return <div class="pad attention">{head}<p class="bad">{st.error}</p></div>;
  if (!st.data || busy) {
    return (
      <div class="pad attention">{head}
        <div class="callout"><span class="spin" /><p>Reading every class, function and variable in the app{st.data?.seconds ? ` (${st.data.seconds} s)` : ''}… A big app takes 20–60 seconds; the result is saved.</p></div>
      </div>
    );
  }
  if (st.data.status === 'failed' || !r) {
    return (
      <div class="pad attention">{head}
        <div class="callout warn"><Icon name="caution" size={16} /><p>{st.data.error ?? 'The scan did not finish.'}</p>
          <button onClick={() => { setRefresh(true); setTick((x) => x + 1); }}>Try again</button></div>
      </div>
    );
  }
  const unreadable = r.files.filter((f) => f.note);
  return (
    <div class="pad attention">
      {head}
      {r.verdict ? <VerdictCard r={r} /> : <p class="att-headline">{r.headline}</p>}
      <div class="att-tools">
        <input type="search" placeholder="Filter by name (e.g. time, video, scroll)…" value={q} onInput={(e) => setQ((e.target as HTMLInputElement).value)} aria-label="Filter findings" />
        <span class="muted small">{r.scanned.classes.toLocaleString()} classes · {r.scanned.methods.toLocaleString()} functions · {r.scanned.fields.toLocaleString()} variables · {r.files.length} code file{r.files.length === 1 ? '' : 's'}</span>
        <button class="small-btn" onClick={() => { setRefresh(true); setTick((x) => x + 1); notify('Scanning again…'); }} title="Scan the app again"><Icon name="refresh" size={13} /> Rescan</button>
      </div>
      {r.groups.map((g, gi) => (
        <section class="att-group">
          <h3>{g.title}</h3>
          <p class="muted small">{g.blurb}</p>
          {g.mechanics.map((m, mi) => <Mechanic m={m} files={r.files} open={(t) => setStack([t])} q={dq} startOpen={gi === 0 && mi === 0 && !m.common} />)}
        </section>
      ))}
      {(r.weak ?? []).length > 0 && (
        <section class="att-group">
          <h3>Weak hints</h3>
          <p class="muted small">Too little evidence to count — usually a single name that happens to fit. Shown so you can check.</p>
          {r.weak.map((m) => <Mechanic m={m} files={r.files} open={(t) => setStack([t])} q={dq} startOpen={false} />)}
        </section>
      )}
      {r.libraries && <section class="att-group"><Libraries libs={r.libraries} /></section>}
      {unreadable.length > 0 && (
        <div class="callout warn"><Icon name="lock" size={16} /><div>
          {unreadable.map((f) => <p class="small"><b>{f.path}</b>: {f.note}</p>)}
        </div></div>
      )}
      <div class="callout"><Icon name="help" size={16} /><div>{r.notes.map((n) => <p class="small">{n}</p>)}</div></div>
      {stack.length > 0 && <Panel sha={sha} stack={stack} setStack={setStack} />}
    </div>
  );
}
