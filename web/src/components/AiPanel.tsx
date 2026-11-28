// AI suggestions for one function (P7.5): name, summary, variable names,
// structure types, or an explanation of selected lines. Every answer comes
// with its claims and the verifier's verdict on each (VERIFIED / REFUTED /
// UNVERIFIED); a proposed name is a pending suggestion until accepted.
import { useState } from 'preact/hooks';
import { AiTaskResult, CheckedClaim, api } from '../api';
import { notify, refreshData } from '../store';

const TASKS: [string, string, string][] = [
  ['name_function', 'Suggest a name', 'A name for this function from what it does'],
  ['summarize_function', 'Summarise', 'What it does, in a few sentences'],
  ['name_variables', 'Name variables', 'Meaningful names for a1, v1, local_18 …'],
  ['suggest_types', 'Find structures', 'Structures behind pointer arguments, with field offsets'],
  ['explain_selection', 'Explain selected lines', 'Select lines in the code first'],
];

const BADGE: Record<CheckedClaim['status'], string> = { verified: 'VERIFIED', refuted: 'REFUTED', unverified: 'UNVERIFIED' };

function claimText(c: Record<string, unknown>): string {
  const f = (k: string) => String(c[k] ?? '');
  switch (c.type) {
    case 'calls_import': return `calls ${f('import')}`;
    case 'calls_function': return `calls ${f('target')}`;
    case 'references_string': return `uses the text "${f('value')}"`;
    case 'returns_constant': return `always returns ${f('value')}`;
    case 'field_offset': return `${f('struct') || 'structure'}.${f('field') || '?'} at offset ${f('offset')} (${f('size')} bytes)`;
    default: return f('description') || String(c.type ?? 'claim');
  }
}

export function Claims({ claims }: { claims: CheckedClaim[] }) {
  if (!claims.length) return null;
  return (
    <ul class="ai-claims">
      {claims.map((c) => (
        <li class={`ai-claim ${c.status}`} title={c.reason}>
          <span class={`ai-badge ${c.status}`}>{BADGE[c.status]}</span>
          <span>{claimText(c.claim)}</span>
          <span class="small muted ai-reason">{c.reason}</span>
        </li>
      ))}
    </ul>
  );
}

function Output({ r }: { r: AiTaskResult }) {
  const o = r.output as Record<string, any>;
  switch (r.task) {
    case 'name_function': return <p><b class="mono">{o.name}</b> — {o.rationale}</p>;
    case 'summarize_function': return <p>{o.summary}</p>;
    case 'explain_selection': return <p>{o.explanation}</p>;
    case 'name_variables': {
      const m = Object.entries((o.names ?? {}) as Record<string, string>);
      return m.length ? <table class="ai-table"><tbody>{m.map(([a, b]) => <tr><td class="mono">{a}</td><td>→</td><td class="mono">{b}</td></tr>)}</tbody></table> : <p class="muted">No variable with a clear role.</p>;
    }
    case 'suggest_types': {
      const ss = (o.structs ?? []) as { name: string; param?: number; fields: { name: string; offset: number; size: number; type?: string }[] }[];
      if (!ss.length) return <p class="muted">No structure found behind the arguments.</p>;
      return <>{ss.map((s) => (
        <pre class="codeblock ai-struct">{`struct ${s.name} {   /* argument ${(s.param ?? 0) + 1} */\n${s.fields.map((f) => `    ${f.type ?? 'char'} ${f.name};   /* +0x${f.offset.toString(16)}, ${f.size} bytes */`).join('\n')}\n};`}</pre>
      ))}</>;
    }
    default: return <pre class="codeblock">{JSON.stringify(o, null, 2)}</pre>;
  }
}

export function AiPanel({ sha, addr, selection, onClose }: { sha: string; addr: string; selection?: string; onClose?: () => void }) {
  const [busy, setBusy] = useState<string | null>(null);
  const [r, setR] = useState<AiTaskResult | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [decided, setDecided] = useState<string | null>(null);
  const run = async (task: string, fresh = false) => {
    setBusy(task); setErr(null); setDecided(null);
    try { setR(await api.aiTask(sha, task, addr, task === 'explain_selection' ? selection : undefined, fresh)); }
    catch (e) { setErr((e as Error).message); setR(null); }
    finally { setBusy(null); }
  };
  const decide = async (s: 'accepted' | 'rejected') => {
    if (!r?.annotation) return;
    try {
      await api.setAiStatus(sha, r.annotation.id, s);
      setDecided(s);
      if (s === 'accepted') { refreshData(sha); notify(`Renamed to ${r.annotation.value}`, 'ok'); }
    } catch (e) { notify((e as Error).message, 'error'); }
  };
  const u = r?.usage;
  const st = r?.annotation?.ai_status;
  return (
    <aside class="ai-panel" aria-label="AI suggestions">
      <div class="ai-head">
        <h3>AI suggestions</h3>
        {onClose && <button class="link" onClick={onClose} aria-label="Close AI suggestions">Close</button>}
      </div>
      <div class="ai-tasks">
        {TASKS.map(([t, label, hint]) => (
          <button disabled={!!busy || (t === 'explain_selection' && !selection)} title={hint} class={r?.task === t ? 'on' : ''} onClick={() => run(t)}>
            {busy === t ? <span class="spin" /> : null}{label}
          </button>
        ))}
      </div>
      {err && <p class="bad small">{err}</p>}
      {busy && <p class="small muted"><span class="spin" /> Asking the model… local models take a few seconds.</p>}
      {r && !busy && (
        <div class="ai-result">
          <Output r={r} />
          {r.annotation && (
            <div class="ai-decide">
              {decided ? <span class="small">{decided === 'accepted' ? '✓ Accepted — the new name shows everywhere.' : 'Rejected.'}</span> : st === 'accepted' ? <span class="small ok">✓ Applied automatically (claims verified).</span> : (
                <>
                  {st === 'refuted' && <span class="small bad">A claim behind this name was refuted — check before accepting.</span>}
                  <button class="primary" onClick={() => decide('accepted')}>Accept name</button>
                  <button onClick={() => decide('rejected')}>Reject</button>
                </>
              )}
            </div>
          )}
          <Claims claims={r.claims} />
          <p class="small muted">
            {u?.model} · {u?.location === 'local' ? 'on this computer' : u?.provider}
            {u?.cached ? ' · from cache (no tokens used)' : ` · ${u?.input_tokens ?? 0} + ${u?.output_tokens ?? 0} tokens${u?.cost_usd ? ` · $${u.cost_usd.toFixed(4)}` : ''}`}
            {' · '}<button class="link" onClick={() => run(r.task, true)}>Ask again</button>
          </p>
          <p class="small muted">AI output is a suggestion. Claims marked VERIFIED were checked against the program; UNVERIFIED ones were not.</p>
        </div>
      )}
    </aside>
  );
}
