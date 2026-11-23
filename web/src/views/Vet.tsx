// Security review: the app vetting report (OWASP MASVS v2), with a policy
// check, the privacy manifest comparison, the component inventory (SBOM)
// and downloads that carry an integrity digest.
import { useMemo, useState } from 'preact/hooks';
import { api, VetFinding, VetPolicy, VetPolicyResult, VetReport } from '../api';
import { Icon } from '../components/Icon';
import { useAsync } from '../components/hooks';
import { notify, route } from '../store';

const SEV_LABEL: Record<string, string> = { high: 'High', medium: 'Medium', low: 'Low', info: 'Note', pass: 'Passed' };
const ORDER = ['high', 'medium', 'low', 'info'];

const BASELINE: VetPolicy = {
  name: 'Strict baseline',
  fail_on: 'high',
  min_score: 70,
  deny_findings: ['ATS-ARBITRARY-LOADS', 'DEBUGGABLE', 'CLEARTEXT', 'SSL-ERROR-PROCEED', 'UNSIGNED', 'ENT-DISABLE-LIBRARY-VALIDATION'],
  deny_tracking_sdks: true,
  deny_permissions: ['READ_SMS', 'RECEIVE_SMS', 'READ_CALL_LOG', 'QUERY_ALL_PACKAGES', 'ACCESS_BACKGROUND_LOCATION', 'LocationAlways'],
};

function FindingRow({ f, statement }: { f: VetFinding; statement?: string }) {
  return (
    <details class={`vet-f sev-${f.severity}`}>
      <summary>
        <span class={`vet-sev sev-${f.severity}`}>{SEV_LABEL[f.severity]}</span>
        <span class="grow"><b>{f.title}</b> <span class="muted small mono">{f.id}</span></span>
        <span class="chip vet-masvs" title={statement}>{f.masvs}</span>
      </summary>
      <div class="vet-body">
        <p>{f.detail}</p>
        {statement && <p class="muted small"><b>{f.masvs}:</b> {statement}</p>}
        {f.evidence && f.evidence.length > 0 && (
          <><h4>Evidence</h4><ul class="vet-ev">{f.evidence.map((e) => <li class="mono small">{e}</li>)}</ul></>
        )}
        {f.fix && <p class="vet-fix"><b>Fix:</b> {f.fix}</p>}
      </div>
    </details>
  );
}

function PolicyBox({ sha }: { sha: string }) {
  const [text, setText] = useState(JSON.stringify(BASELINE, null, 2));
  const [res, setRes] = useState<VetPolicyResult | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const run = async () => {
    setErr(null);
    let p: VetPolicy;
    try { p = JSON.parse(text); } catch (e) { setErr(`Not valid JSON: ${(e as Error).message}`); return; }
    try { setRes(await api.vetPolicy(sha, p)); } catch (e) { setErr((e as Error).message); }
  };
  return (
    <details class="att-mech vet-policy">
      <summary>
        <span class="att-title"><b>Check against a policy</b></span>
        <span class="muted small att-what">Your organisation's rules — which findings, SDKs, permissions and servers are not allowed. The same JSON works with <span class="mono">drishti vet --policy</span> in CI (exit code 2 on failure).</span>
      </summary>
      <div class="vet-body">
        <textarea class="mono vet-policy-text" rows={12} value={text} onInput={(e) => setText((e.target as HTMLTextAreaElement).value)} aria-label="Policy JSON" spellcheck={false} />
        <div class="row"><button class="primary" onClick={run}>Check</button>{err && <span class="bad small">{err}</span>}</div>
        {res && (
          <div class={`callout ${res.passed ? 'good' : 'warn'}`}>
            <Icon name={res.passed ? 'good' : 'caution'} size={16} />
            <div><p><b>{res.policy}: {res.passed ? 'passed' : 'failed'}</b></p>
              {res.reasons.length > 0 && <ul class="small">{res.reasons.map((r) => <li>{r}</li>)}</ul>}</div>
          </div>
        )}
      </div>
    </details>
  );
}

function Score({ r }: { r: VetReport }) {
  const s = r.summary;
  const tone = s.high > 0 ? 'bad' : s.medium > 0 ? 'warn' : 'ok';
  return (
    <section class={`vet-score tone-${tone}`}>
      <div class="vet-grade" aria-label={`Grade ${s.grade}`}>{s.grade}<span>{s.score}/100</span></div>
      <div class="grow">
        <h3>{r.app.name} <span class="muted small">{r.app.platform}{r.app.version ? ` ${r.app.version}` : ''}</span></h3>
        <p class="muted small mono">{[r.app.bundle_id, r.app.signer && `team ${r.app.signer}`, r.app.min_os && `min OS ${r.app.min_os}`].filter(Boolean).join(' · ')}</p>
        <div class="vet-counts">
          {s.high > 0 && <span class="vet-sev sev-high">{s.high} high</span>}
          {s.medium > 0 && <span class="vet-sev sev-medium">{s.medium} medium</span>}
          {s.low > 0 && <span class="vet-sev sev-low">{s.low} low</span>}
          <span class="vet-sev sev-info">{s.info} notes</span>
          <span class="vet-sev sev-pass">{s.passed} passed</span>
        </div>
      </div>
    </section>
  );
}

export function Vet() {
  const sha = route.value.sha!;
  const [tick, setTick] = useState(0);
  const [refresh, setRefresh] = useState(false);
  const st = useAsync(() => api.vet(sha, refresh), [sha, tick]);
  const masvs = useMemo(() => new Map((st.data?.masvs ?? []).map((m) => [m.id, m.statement])), [st.data]);
  const head = (
    <header class="view-head">
      <h2><Icon name="shield" size={20} /> Security review</h2>
      <p class="muted">A security and privacy review of the whole app, checked against OWASP MASVS v2 — the standard used for mobile app vetting. Each finding shows the evidence and how to fix it. Nothing in the app is run.</p>
    </header>
  );
  if (st.loading) return <div class="pad vet">{head}<div class="callout"><span class="spin" /><p>Reviewing the app (settings, signature, code, text, libraries)…</p></div></div>;
  if (st.error || !st.data) return <div class="pad vet">{head}<p class="bad">{st.error ?? 'No result.'}</p></div>;
  const r = st.data.report;
  const issues = r.findings.filter((f) => f.severity !== 'pass');
  const passed = r.findings.filter((f) => f.severity === 'pass');
  const pm = r.privacy_manifest;
  const cats = pm ? Array.from(new Set([...Object.keys(pm.used), ...Object.keys(pm.declared)])).sort() : [];
  return (
    <div class="pad vet">
      {head}
      <Score r={r} />
      <div class="att-tools">
        <a class="btn small-btn" href={api.vetMdUrl(sha)} download><Icon name="file" size={13} /> Report (Markdown)</a>
        <a class="btn small-btn" href={api.sbomUrl(sha)} download><Icon name="file" size={13} /> SBOM (CycloneDX)</a>
        <button class="small-btn" onClick={() => { setRefresh(true); setTick((x) => x + 1); notify('Reviewing again…'); }}><Icon name="refresh" size={13} /> Review again</button>
      </div>

      {ORDER.map((sev) => {
        const list = issues.filter((f) => f.severity === sev);
        if (!list.length) return null;
        return (
          <section class="att-group">
            <h3>{sev === 'info' ? 'Notes' : `${SEV_LABEL[sev]} severity`} <span class="chip">{list.length}</span></h3>
            {list.map((f) => <FindingRow f={f} statement={masvs.get(f.masvs)} />)}
          </section>
        );
      })}
      {passed.length > 0 && (
        <details class="att-mech">
          <summary><span class="att-title"><b>Passed checks</b> <span class="chip">{passed.length}</span></span></summary>
          <ul class="att-list">{passed.map((f) => <li class="att-row"><span class="vet-sev sev-pass">✓</span><div class="grow"><b>{f.title}</b> <span class="muted small">— {f.detail}</span></div><span class="chip vet-masvs" title={masvs.get(f.masvs)}>{f.masvs}</span></li>)}</ul>
        </details>
      )}

      <section class="att-group"><PolicyBox sha={sha} /></section>

      {pm && cats.length > 0 && (
        <section class="att-group">
          <h3>Privacy manifest</h3>
          <p class="muted small">Apple's "required-reason" APIs the code uses, and whether a privacy manifest in the app declares them. Undeclared use gets App Store uploads rejected (ITMS-91053).</p>
          <table class="vet-table">
            <thead><tr><th>API category</th><th>Used by the code</th><th>Declared</th></tr></thead>
            <tbody>{cats.map((c) => (
              <tr>
                <td>{c.replace('NSPrivacyAccessedAPICategory', '')}</td>
                <td class="mono small">{pm.used[c]?.join(', ') ?? '—'}</td>
                <td>{pm.declared[c] ? <span class="ok">yes{pm.declared[c].length ? ` (${pm.declared[c].join(', ')})` : ''}</span> : <b class="bad">no</b>}</td>
              </tr>
            ))}</tbody>
          </table>
          <p class="muted small">{pm.files.length} manifest file{pm.files.length === 1 ? '' : 's'} in the app{pm.tracking != null ? ` · tracking declared: ${pm.tracking ? 'yes' : 'no'}` : ''}.</p>
        </section>
      )}

      <section class="att-group">
        <h3>Components <span class="chip">{r.components.length}</span></h3>
        <p class="muted small">The software bill of materials: frameworks and libraries inside the app. ⚑ marks analytics, advertising or marketing SDKs.</p>
        <table class="vet-table">
          <thead><tr><th>Component</th><th>Version</th><th>What it does</th><th>Found as</th></tr></thead>
          <tbody>{r.components.map((c) => (
            <tr>
              <td>{c.tracking && <span title="Collects usage data or identifiers">⚑ </span>}<b>{c.name}</b>{c.id && <div class="muted small mono">{c.id}</div>}</td>
              <td class="mono small">{c.version ?? '—'}</td>
              <td class="small">{c.purpose ?? ''}</td>
              <td class="small muted" title={c.sha256 ? `SHA-256 ${c.sha256}` : undefined}>{c.evidence}</td>
            </tr>
          ))}</tbody>
        </table>
      </section>

      {r.permissions.length > 0 && (
        <section class="att-group">
          <h3>Permissions <span class="chip">{r.permissions.length}</span></h3>
          <ul class="att-list">{r.permissions.map(([p, why]) => <li class="att-row"><span class="mono small grow">{p}</span>{why && <span class="small muted">"{why}"</span>}</li>)}</ul>
        </section>
      )}
      {r.endpoints.length > 0 && (
        <section class="att-group">
          <h3>Servers referenced <span class="chip">{r.endpoints.length}</span></h3>
          <div>{r.endpoints.map((e) => <span class="tag">{e}</span>)}</div>
        </section>
      )}

      <div class="callout"><Icon name="lock" size={16} /><div class="small">
        <p><b>Integrity</b> {st.data.integrity_ok ? '✓ report digest verified' : '✗ digest mismatch'} — input SHA-256 <span class="mono">{r.meta.input_sha256}</span>; report SHA-256 <span class="mono">{r.meta.report_sha256}</span>; {r.meta.tool} {r.meta.tool_version}, rules {r.meta.rules}, {r.meta.generated}. Check a saved report with <span class="mono">drishti vet --verify report.json</span>.</p>
        {r.notes.map((n) => <p class="muted">{n}</p>)}
      </div></div>
    </div>
  );
}
