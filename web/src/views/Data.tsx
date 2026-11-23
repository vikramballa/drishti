// Data & sensors: what an app's code can learn about your device and you —
// battery and charging state, screen, motion, clipboard, location, contacts,
// photos, camera, microphone, the advertising ID, which other apps are
// installed, network and SIM details — each marked declared and/or reachable
// in code, with the names behind it.
import { useState } from 'preact/hooks';
import { api, DataSource } from '../api';
import { Icon } from '../components/Icon';
import { useAsync } from '../components/hooks';
import { go, notify, route } from '../store';

const ICON: Record<string, string> = {
  battery: 'power', screen: 'screen', 'device-clock': 'dot', 'advertising-id': 'tracker',
  'device-identifier': 'key', 'device-fingerprint': 'details', location: 'location', motion: 'heart',
  clipboard: 'clipboard', camera: 'camera', microphone: 'mic', bluetooth: 'bluetooth',
  contacts: 'contacts', photos: 'photos', calendar: 'calendar', health: 'heart', biometrics: 'key',
  telephony: 'calls', 'installed-apps': 'app', 'usage-stats': 'details', 'network-state': 'wifi',
  'local-network': 'globe', notifications: 'dot', keystore: 'lock',
};

function tags(s: DataSource): string[] {
  const t: string[] = [];
  if (s.requires_declaration) t.push(s.declared ? 'declared' : 'not declared');
  if (s.reachable) t.push(`${s.hits} in code`);
  if (s.can_leave_device) t.push('can leave the device');
  return t;
}

function SourceRow({ s }: { s: DataSource }) {
  const flagged = s.reachable && !s.declared && s.requires_declaration;
  return (
    <details class={`data-src${flagged ? ' flagged' : ''}`}>
      <summary>
        <div class="data-sum-top">
          <Icon name={ICON[s.id] ?? 'details'} size={16} />
          <b>{s.title}</b>
          {flagged && <span class="chip bad" title="Read by the code, not declared where the platform expects a declaration">not declared</span>}
          {tags(s).map((x) => <span class="chip">{x}</span>)}
        </div>
        <div class="data-sum-what muted small">{s.what}</div>
      </summary>
      <div class="data-body">
        {flagged && <p class="data-risk"><b>Why it matters:</b> {s.risk}</p>}
        {s.evidence.length > 0 && (
          <>
            <h4>Where in the code</h4>
            <ul class="data-ev">
              {s.evidence.map((e) => <li><span class="kind">{e.kind}</span> <span class="mono small">{e.text}</span></li>)}
            </ul>
          </>
        )}
        {s.reachable && !flagged && <p class="muted small">{s.risk}</p>}
      </div>
    </details>
  );
}

export function Data() {
  const sha = route.value.sha!;
  const [tick, setTick] = useState(0);
  const [refresh, setRefresh] = useState(false);
  const [only, setOnly] = useState('');
  const st = useAsync(() => api.data(sha, refresh), [sha, tick]);
  const head = (
    <header class="view-head">
      <h2><Icon name="tracker" size={20} /> Data & sensors</h2>
      <p class="muted">What can this app learn about your device and you? Every private input its code can reach — battery and charging state, screen, motion, clipboard, location, contacts, photos, the advertising ID, which other apps are installed, network and SIM details — with the names behind it. A source <b>read by the code but not declared</b>, where the platform expects a declaration, is the flag.</p>
    </header>
  );
  if (st.loading) return <div class="pad data">{head}<div class="callout"><span class="spin" /><p>Reading the app's code for private inputs…</p></div></div>;
  if (st.error || !st.data) return <div class="pad data">{head}<p class="bad">{st.error ?? 'No result.'}</p></div>;
  const r = st.data.report;
  const groups = st.data.groups;
  const w = only.trim().toLowerCase();
  const keeps = (s: DataSource) =>
    !w || s.title.toLowerCase().includes(w) || s.id.includes(w) || s.what.toLowerCase().includes(w) || s.evidence.some((e) => e.text.includes(w));
  const reachable = r.sources.filter((s) => s.reachable).length;
  const declared = r.sources.filter((s) => s.declared).length;
  return (
    <div class="pad data">
      {head}
      <section class="att-tools">
        <span class="chip">{reachable} reachable in code</span>
        <span class="chip">{declared} declared</span>
        {r.undeclared.length > 0 && <span class="chip bad">{r.undeclared.length} reachable, not declared</span>}
        {r.declared_unused.length > 0 && <span class="chip">{r.declared_unused.length} declared, no code</span>}
        <span class="grow" />
        <input class="data-filter" type="search" placeholder="Filter…" value={only} onInput={(e) => setOnly((e.target as HTMLInputElement).value)} aria-label="Filter sources" />
        <button class="small-btn" onClick={() => { setRefresh(true); setTick((x) => x + 1); notify('Reading the code again…'); }}><Icon name="refresh" size={13} /> Again</button>
      </section>

      {r.undeclared.length > 0 && (
        <div class="callout warn">
          <Icon name="caution" size={16} />
          <div class="small"><p><b>Read by the code, not declared:</b> {r.undeclared.join(', ')}.</p>
            <p class="muted">The app can reach these inputs, but the permission prompt or the store listing does not mention them. Check the evidence below.</p></div>
        </div>
      )}

      {groups.map((g) => {
        const list = r.sources.filter((s) => s.group === g.id && keeps(s));
        if (!list.length) return null;
        return (
          <section class="att-group">
            <h3>{g.title} <span class="chip">{list.length}</span></h3>
            {list.map((s) => <SourceRow s={s} />)}
          </section>
        );
      })}
      {r.sources.filter(keeps).length === 0 && <p class="muted">Nothing matches “{only}”.</p>}

      <div class="callout"><Icon name="lock" size={16} /><div class="small">
        <p>{r.note}</p>
        {r.notes.map((n) => <p class="muted">{n}</p>)}
        <p class="muted">Open the <a href="#" onClick={(e) => { e.preventDefault(); go({ view: 'rules' }); }}>rules & thresholds</a> to see the limits this code applies, or <a href="#" onClick={(e) => { e.preventDefault(); go({ view: 'attention' }); }}>the attention map</a> for what it does to keep you.</p>
      </div></div>
    </div>
  );
}
