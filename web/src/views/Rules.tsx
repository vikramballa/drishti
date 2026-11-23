// Rules & thresholds: the limits and weights the app's own code compares
// against and scales by — the "knobs" behind ranking, timers and thresholds —
// each tied to the function it lives in.
import { useMemo, useState } from 'preact/hooks';
import { api, hex, Rule } from '../api';
import { Icon } from '../components/Icon';
import { useAsync } from '../components/hooks';
import { go, notify, route } from '../store';

const KIND_LABEL: Record<string, string> = {
  threshold: 'limit', weight: 'weight', ratio: 'ratio', percent: 'percent', comparison: 'comparison',
};

function RuleRow({ r }: { r: Rule }) {
  return (
    <li class="rule">
      <div class="rule-main">
        <span class={`rule-kind k-${r.kind}`}>{KIND_LABEL[r.kind] ?? r.kind}</span>
        {r.limit != null && <span class="rule-limit mono" title="The constant compared against or scaled by">{r.limit}</span>}
        <span class="grow">{r.what}</span>
        <button class="small-btn" onClick={() => go({ view: 'code', addr: hex(r.entry) })} title={`Open ${r.func} in the code view`}><Icon name="code" size={13} /> Code</button>
      </div>
      {r.when && <div class="rule-when muted small">when {r.when}</div>}
      <div class="rule-code mono small">{r.code}</div>
    </li>
  );
}

export function Rules() {
  const sha = route.value.sha!;
  const [tick, setTick] = useState(0);
  const [kind, setKind] = useState('all');
  const [q, setQ] = useState('');
  const st = useAsync(() => api.rules(sha), [sha, tick]);
  const head = (
    <header class="view-head">
      <h2><Icon name="functions" size={20} /> Rules &amp; thresholds</h2>
      <p class="muted">The numbers the app's own code compares against and scales by, read from the instructions and said in plain words — the limits and weights behind ranking, timers and gates. Each rule names the function it lives in. A value the <b>server</b> sends at runtime is not visible here.</p>
    </header>
  );
  if (st.loading) return <div class="pad rules">{head}<div class="callout"><span class="spin" /><p>Reading the code for limits and weights…</p></div></div>;
  if (st.error || !st.data) return <div class="pad rules">{head}<p class="bad">{st.error ?? 'No result.'}</p></div>;
  const rep = st.data.report;
  const ql = q.trim().toLowerCase();
  const list = useMemo(
    () => rep.rules.filter((r) => (kind === 'all' || r.kind === kind) && (!ql || r.what.toLowerCase().includes(ql) || r.code.toLowerCase().includes(ql) || r.func.toLowerCase().includes(ql) || (r.limit ?? '').includes(ql))),
    [rep, kind, ql],
  );
  // Group the shown rules by the function they live in.
  const byFn = useMemo(() => {
    const m = new Map<string, { entry: number; rules: Rule[] }>();
    for (const r of list) {
      const e = m.get(r.func) ?? { entry: r.entry, rules: [] };
      e.rules.push(r);
      m.set(r.func, e);
    }
    return [...m.entries()];
  }, [list]);
  return (
    <div class="pad rules">
      {head}
      <section class="att-tools">
        {rep.counts.map(([k, n]) => (
          <button class={`chip kind-chip${kind === k ? ' on' : ''}`} onClick={() => setKind(kind === k ? 'all' : k)}>{n} {KIND_LABEL[k] ?? k}</button>
        ))}
        <span class="chip">{rep.functions_scanned} functions read{rep.truncated ? ' (partial)' : ''}</span>
        {rep.functions_skipped > 0 && <span class="chip" title="Very large functions were skipped">{rep.functions_skipped} skipped</span>}
        <span class="grow" />
        <input class="data-filter" type="search" placeholder="Filter…" value={q} onInput={(e) => setQ((e.target as HTMLInputElement).value)} aria-label="Filter rules" />
        {kind !== 'all' && <button class="small-btn" onClick={() => setKind('all')}><Icon name="close" size={13} /> {KIND_LABEL[kind] ?? kind}</button>}
        <button class="small-btn" onClick={() => { setTick((x) => x + 1); notify('Reading the code again…'); }}><Icon name="refresh" size={13} /> Again</button>
      </section>

      {list.length === 0 && <p class="muted">{rep.rules.length === 0 ? 'No limits or weights stand out in the code read.' : 'Nothing matches the filter.'}</p>}

      {byFn.map(([fn, { entry, rules }]) => (
        <section class="att-group">
          <h3><a href="#" onClick={(e) => { e.preventDefault(); go({ view: 'code', addr: hex(entry) }); }}>{fn}</a> <span class="chip">{rules.length}</span></h3>
          <ul class="rule-list">{rules.map((r) => <RuleRow r={r} />)}</ul>
        </section>
      ))}

      <div class="callout"><Icon name="details" size={16} /><div class="small">
        <p>{rep.note}</p>
        <p class="muted">See also the <a href="#" onClick={(e) => { e.preventDefault(); go({ view: 'data' }); }}>data &amp; sensors</a> page for what the code can read, and <a href="#" onClick={(e) => { e.preventDefault(); go({ view: 'attention' }); }}>the attention map</a> for the engagement mechanics.</p>
      </div></div>
    </div>
  );
}
