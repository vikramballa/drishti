// Disassembly: the current function as an address-ordered listing with
// labels, branch links, comments and an xref/callee side panel.
import { useEffect, useMemo, useState } from 'preact/hooks';
import { api, Decompiled, FunctionDetail, FunctionIr, Insn } from '../api';
import { Assistant } from '../components/Assistant';
import { AiPanel } from '../components/AiPanel';
import { Icon } from '../components/Icon';
import { Term } from '../components/Term';
import { useAsync } from '../components/hooks';
import { mnemonicHelp } from '../components/mnemonics';
import { binary, dataVersion, go, goAddr, isMobile, notify, refreshData, route } from '../store';

const HEXRE = /(0x[0-9a-f]+)/gi;

export function Operands({ ins }: { ins: Insn }) {
  const targets = new Set((ins.targets ?? []).map((t) => BigInt(t)));
  const parts = ins.operands.split(HEXRE);
  return (
    <span class="ops">
      {parts.map((p, i) => {
        if (i % 2 === 1) {
          let v: bigint | null = null;
          try { v = BigInt(p); } catch { /* not a number */ }
          if (v !== null && (targets.has(v) || v > 0x1000n)) {
            const a = '0x' + v.toString(16);
            return <a class={targets.has(v) ? 'tgt' : 'num'} href={`#/b/${route.value.sha}/code?a=${a}`} onClick={(e) => { e.preventDefault(); goAddr(a); }}>{p}</a>;
          }
          return <span class="num">{p}</span>;
        }
        return p;
      })}
    </span>
  );
}

export function InsnRow({ ins, selected, onSelect, showBytes, noHelp }: { ins: Insn; selected: boolean; onSelect: (a: string) => void; showBytes: boolean; noHelp?: boolean }) {
  const help = mnemonicHelp(ins.mnemonic, binary.value?.file.arch);
  return (
    <>
      <div class={`insn k-${ins.kind}${selected ? ' sel' : ''}`} onClick={() => onSelect(ins.addr)} data-addr={ins.addr}>
        <span class="ia">{ins.addr.replace(/^0x/, '')}</span>
        {showBytes && <span class="ib">{ins.bytes}</span>}
        <span class="im" title={help}>{ins.mnemonic}</span>
        <Operands ins={ins} />
        {ins.comment && (
          <span class="ic" onClick={(e) => { if (ins.targets?.length) { e.stopPropagation(); goAddr(ins.targets[0]); } }}>; {ins.comment}</span>
        )}
      </div>
      {selected && help && !noHelp && <div class="ihelp">{ins.mnemonic} — {help}</div>}
    </>
  );
}

async function promptAnnotate(sha: string, addr: string, kind: 'rename_function' | 'comment', current: string) {
  const v = window.prompt(kind === 'comment' ? `Comment at ${addr}` : `Rename function at ${addr}`, current);
  if (v === null) return;
  try {
    await api.annotate(sha, addr, kind, v);
    refreshData(sha);
    notify(kind === 'comment' ? 'Comment saved' : `Renamed to ${v}`, 'ok');
  } catch (e) {
    notify((e as Error).message, 'error');
  }
}

export function Code() {
  const sha = route.value.sha!;
  const b = binary.value;
  const addr = route.value.addr ?? b?.file.entry_point ?? null;
  const [sel, setSel] = useState<string | null>(addr);
  const fn = useAsync(() => (addr && b?.analysed ? api.fn(sha, addr) : null), [sha, addr, b?.analysed, dataVersion.value]);
  const raw = useAsync(() => (addr && (fn.error || (b && !b.analysed)) ? api.disasm(sha, addr, 400) : null), [sha, addr, fn.error, b?.analysed, dataVersion.value]);
  const showBytes = !isMobile.value;

  if (!addr) return <div class="empty">No entry point. Pick a function or use Go to.</div>;
  if (fn.loading && !fn.data) return <div class="empty">Loading…</div>;

  if (!fn.data) {
    const d = raw.data;
    return (
      <div class="code">
        <div class="code-head"><h2>{d?.function?.name ?? addr}</h2><span class="muted">{d?.section ?? ''} · raw listing</span></div>
        <div class="listing">{d?.instructions.map((i) => <InsnRow ins={i} selected={i.addr === sel} onSelect={setSel} showBytes={showBytes} />)}</div>
      </div>
    );
  }
  return <FunctionListing f={fn.data} sel={sel} setSel={setSel} showBytes={showBytes} />;
}

/** C-like code for one function from Drishti's own decompiler, Ghidra, angr or radare2 (polled while it runs). */
function Readable({ sha, entry, sel, onLine }: { sha: string; entry: string; sel: string | null; onLine: (addr: string) => void }) {
  const [engine, setEngine] = useState<string | undefined>(() => { try { return localStorage.getItem('drishti-decomp') ?? undefined; } catch { return undefined; } });
  const [d, setD] = useState<Decompiled | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  useEffect(() => {
    let alive = true;
    setErr(null);
    api.decompile(sha, entry, engine).then((r) => { if (alive) setD(r); }, (e: Error) => alive && setErr(e.message));
    return () => { alive = false; };
  }, [sha, entry, engine, tick]);
  useEffect(() => {
    if (!d || (d.status !== 'queued' && d.status !== 'running')) return;
    const id = setTimeout(() => setTick((t) => t + 1), 1500);
    return () => clearTimeout(id);
  }, [d]);
  const pick = (e: string) => { setEngine(e); setD(null); try { localStorage.setItem('drishti-decomp', e); } catch { /* ignore */ } };
  const busy = d && (d.status === 'queued' || d.status === 'running');
  return (
    <div class="readable">
      <div class="readable-head">
        <span class="small muted"><Term k="decompiler">Decompiled</Term> by</span>
        <div class="seg small-seg">
          {['core', 'ghidra', 'angr', 'radare2'].map((e) => <button class={(d?.engine ?? engine) === e ? 'on' : ''} title={e === 'core' ? "Drishti's own decompiler: built in, nothing to install" : undefined} onClick={() => pick(e)}>{e === 'core' ? 'Drishti' : e === 'ghidra' ? 'Ghidra' : e === 'angr' ? 'angr' : 'radare2'}</button>)}
        </div>
        {d?.status === 'done' && <span class="small muted">{d.duration_ms != null ? (d.duration_ms < 1000 ? `${d.duration_ms} ms` : `${(d.duration_ms / 1000).toFixed(1)} s`) : ''}{d.quality === 'basic' ? ' · basic output (install r2ghidra for better)' : ''}</span>}
      </div>
      {err && <p class="bad small pad">{err}</p>}
      {!d && !err && <div class="skeleton" style={{ margin: '12px', height: '160px' }} />}
      {busy && (
        <p class="pad muted"><span class="spin" /> {d!.first_time ? 'Ghidra is loading this program for the first time. Large apps take a minute or two; later functions take a few seconds.' : `Decompiling… ${d!.elapsed_s ? `${d!.elapsed_s} s` : ''}`}</p>
      )}
      {d?.status === 'missing' && <p class="pad small">{d.message} <code>{d.install}</code></p>}
      {d?.status === 'failed' && <p class="pad small bad">{d.message ?? 'Failed'} <button onClick={() => setTick((t) => t + 1)}>Try again</button></p>}
      {d?.status === 'done' && d.code && (
        d.line_map?.length ? (
          <div class="c-code-lines" role="list">
            {d.code.split('\n').map((text, i) => {
              const n = i + 1;
              const lm = d.line_map?.find((x) => x.line === n);
              const hit = !!sel && !!lm?.addrs.includes(sel);
              return (
                <div
                  role="listitem"
                  class={`c-line${hit ? ' sel' : ''}${lm ? ' mapped' : ''}`}
                  title={lm ? lm.addrs.map((a) => `0x${a}`).join(', ') : undefined}
                  onClick={() => lm?.addrs[0] && onLine(lm.addrs[0])}
                >
                  <span class="c-ln">{n}</span>
                  <span class="c-txt">{text || ' '}</span>
                </div>
              );
            })}
          </div>
        ) : (
          <pre class="codeblock c-code">{d.code}</pre>
        )
      )}
      <p class="small muted pad">Names like <span class="mono">iVar</span> and <span class="mono">local_</span> are made up by the decompiler; the logic is real.{d?.line_map?.length ? ' Click a line to see the instruction it came from.' : ''}</p>
    </div>
  );
}

const hexOff = (o: number) => (o < 0 ? `-0x${(-o).toString(16)}` : `+0x${o.toString(16)}`);

/** The recovered frame and signature, and whether the unwind table agrees. */
function FrameSummary({ a }: { a: NonNullable<FunctionIr['abi']> }) {
  const { frame: fr, signature: sig } = a;
  const u = fr.unwind;
  return (
    <div class="ir-frame small">
      <span title="Calling convention for this file's architecture and format">{a.abi}</span>
      <span>
        takes <b>{sig.params}</b> argument{sig.params === 1 ? '' : 's'}
        {sig.param_regs.length > 0 && <span class="mono muted"> ({sig.param_regs.join(', ')})</span>}
        {sig.returns ? ' · returns a value' : ''}
      </span>
      <span title="Bytes the prologue moves the stack pointer down by">
        frame <span class="mono">{fr.size ? `0x${fr.size.toString(16)}` : 'none'}</span>
        {fr.uses_fp ? ' · frame pointer' : ''}{fr.shrink_wrapped ? ' · prologue shrink-wrapped' : ''}
      </span>
      {fr.slots.length > 0 && (
        <span title="Registers the prologue saves, at their offset from the stack pointer on entry">
          saves {fr.slots.map((s) => <span class="mono ir-slot">{s.reg}@{hexOff(s.offset)}</span>)}
        </span>
      )}
      {u && (
        <span class={fr.agrees ? 'ok' : 'warn-t'} title={`What the ${u.source} table says: ${u.saved.map((s) => `${s.reg}@${hexOff(s.offset)}`).join(' ') || 'no saves'}${u.size != null ? `, frame 0x${u.size.toString(16)}` : ''}`}>
          {fr.agrees ? `✓ matches ${u.source}` : `≠ ${u.source} differs`}
        </span>
      )}
    </div>
  );
}

/** Drishti's own IR for one function, grouped under the machine instruction
 * each op came from. Selection is shared with the instruction listing. */
function IrView({ sha, f, sel, setSel }: { sha: string; f: FunctionDetail; sel: string | null; setSel: (a: string) => void }) {
  const ir = useAsync(() => api.ir(sha, f.entry), [sha, f.entry]);
  const asm = useMemo(() => {
    const m = new Map<string, Insn>();
    for (const b of f.blocks) for (const i of b.instructions) m.set(i.addr, i);
    return m;
  }, [f]);
  const groups = useMemo(() => {
    const out: { addr: string; ops: string[] }[] = [];
    for (const o of ir.data?.ir ?? []) {
      const last = out[out.length - 1];
      if (last && last.addr === o.addr) last.ops.push(o.op);
      else out.push({ addr: o.addr, ops: [o.op] });
    }
    return out;
  }, [ir.data]);
  useEffect(() => {
    if (sel) document.querySelector(`.ir-listing [data-addr="${sel}"]`)?.scrollIntoView({ block: 'center' });
  }, [groups]);
  if (ir.error) return <p class="pad small bad">{ir.error}</p>;
  if (!ir.data) return <div class="skeleton" style={{ margin: '12px', height: '160px' }} />;
  const d = ir.data;
  const pct = d.instructions ? Math.round((d.lifted * 1000) / d.instructions) / 10 : 0;
  return (
    <div class="ir-listing">
      <div class="ir-head small muted">
        <Term k="ir">IR</Term>: {d.ops} operations from {d.instructions} instructions · {pct}% with full meaning
        {d.lifted < d.instructions ? ' (the rest are kept as INTRINSIC)' : ''}{d.truncated ? ' · truncated' : ''}
      </div>
      {d.abi && <FrameSummary a={d.abi} />}
      {groups.map((g) => {
        const i = asm.get(g.addr);
        return (
          <div class={`ir-grp${g.addr === sel ? ' sel' : ''}`} data-addr={g.addr} onClick={() => setSel(g.addr)}>
            <div class="ir-asm"><span class="ia">{g.addr.replace(/^0x/, '')}</span>{i ? <><span class="im">{i.mnemonic}</span> <span class="ops">{i.operands}</span></> : null}</div>
            {g.ops.map((op) => <div class={`ir-op${op.startsWith('INTRINSIC') || op.includes('= INTRINSIC') ? ' ir-intr' : ''}`}>{op}</div>)}
          </div>
        );
      })}
    </div>
  );
}

function FunctionListing({ f, sel, setSel, showBytes }: { f: FunctionDetail; sel: string | null; setSel: (a: string) => void; showBytes: boolean }) {
  const sha = route.value.sha!;
  const [panel, setPanel] = useState(!isMobile.value);
  const [ai, setAi] = useState(false);
  const [explain, setExplain] = useState(false);
  type View = 'asm' | 'ir' | 'c';
  const [view, setView] = useState<View>(() => { try { return (localStorage.getItem('drishti-codeview') as View) || 'asm'; } catch { return 'asm'; } });
  const pickView = (v: View) => { setView(v); try { localStorage.setItem('drishti-codeview', v); } catch { /* ignore */ } };
  const arch = binary.value?.file.arch ?? '';
  const canLift = arch === 'aarch64' || arch === 'x86_64';
  useEffect(() => { if (view === 'ir' && !canLift) setView('asm'); }, [canLift]);
  const blocks = useMemo(() => [...f.blocks].sort((a, b) => (BigInt(a.start) < BigInt(b.start) ? -1 : 1)), [f]);
  const xrefs = useAsync(() => (sel && sel !== f.entry ? api.xrefsTo(sha, sel) : null), [sha, sel]);
  useEffect(() => {
    if (sel && sel !== f.entry) document.querySelector(`.listing [data-addr="${sel}"]`)?.scrollIntoView({ block: 'center' });
  }, [f]);
  return (
    <div class="code">
      <div class="code-head">
        <h2 title={f.original_name}>{f.name}</h2>
        <span class="muted">{f.entry} · {f.size} bytes · {f.metrics.block_count} blocks · CC {f.metrics.cyclomatic}{f.is_thunk ? ' · thunk' : ''}{f.noreturn ? ' · noreturn' : ''}</span>
        <div class="seg small-seg" role="tablist" aria-label="Code view">
          <button role="tab" aria-selected={view === 'asm'} class={view === 'asm' ? 'on' : ''} onClick={() => pickView('asm')} title="The program's machine code shown as individual processor instructions.">Instructions</button>
          {canLift && <button role="tab" aria-selected={view === 'ir'} class={view === 'ir' ? 'on' : ''} onClick={() => pickView('ir')} title="Drishti's own intermediate representation: what each instruction does, spelled out">IR</button>}
          <button role="tab" aria-selected={view === 'c'} class={view === 'c' ? 'on' : ''} onClick={() => pickView('c')}>Readable code</button>
        </div>
        <div class="actions">
          <button class="primary" onClick={() => setExplain(true)} title="Plain-language explanation from the AI"><Icon name="sparkle" size={14} /> Explain</button>
          <button onClick={() => promptAnnotate(sha, f.entry, 'rename_function', f.name)}>Rename</button>
          <button onClick={() => sel && promptAnnotate(sha, sel, 'comment', '')} disabled={!sel}>Comment</button>
          <button onClick={() => go({ view: 'decompile', addr: f.entry })} title="Readable code side by side with the instructions and the flow graph, linked">Decompiler</button>
          <button onClick={() => go({ view: 'graph', addr: f.entry })}>Graph</button>
          <button onClick={() => go({ view: 'hex', addr: sel ?? f.entry })}>Hex</button>
          <button class={panel ? 'on' : ''} onClick={() => setPanel(!panel)}>Refs</button>
          <button class={ai ? 'on' : ''} onClick={() => setAi(!ai)} title="Name, summary, variables, structures — each claim checked against the program">AI</button>
        </div>
      </div>
      <div class="code-body">
        {view === 'c' && <div class="listing c-listing"><Readable sha={sha} entry={f.entry} sel={sel} onLine={(a) => { pickView('asm'); setSel(a); }} />{explain && (
            <div class="sheet center" onClick={() => setExplain(false)}>
              <div class="ai-sheet" onClick={(e) => e.stopPropagation()}>
                <Assistant sha={sha} kind="fn" addr={f.entry} fnName={f.name} autoAsk="Explain what this function does in simple words." />
                <button onClick={() => setExplain(false)}>Close</button>
              </div>
            </div>
          )}</div>}
        {view === 'ir' && <div class="listing"><IrView sha={sha} f={f} sel={sel} setSel={setSel} /></div>}
        <div class="listing" hidden={view !== 'asm'}>
          {blocks.map((b) => (
            <div class="blk" key={b.start}>
              <div class="lbl">{b.start === f.entry ? f.name : `loc_${b.start.replace(/^0x/, '')}`}:</div>
              {b.instructions.map((i) => <InsnRow ins={i} selected={i.addr === sel} onSelect={setSel} showBytes={showBytes} />)}
              {b.successors.length > 0 && (
                <div class="succ">
                  {b.successors.map((s) => (
                    <a class={`edge e-${s.kind}`} onClick={() => { setSel(s.target); document.querySelector(`[data-addr="${s.target}"]`)?.scrollIntoView({ block: 'center' }); }}>
                      {s.kind} → {s.target.replace(/^0x/, '')}
                    </a>
                  ))}
                </div>
              )}
            </div>
          ))}
          {f.truncated && <div class="muted pad">Listing truncated (very large function).</div>}
          {explain && (
            <div class="sheet center" onClick={() => setExplain(false)}>
              <div class="ai-sheet" onClick={(e) => e.stopPropagation()}>
                <Assistant sha={sha} kind="fn" addr={f.entry} fnName={f.name} autoAsk="Explain what this function does in simple words." />
                <button onClick={() => setExplain(false)}>Close</button>
              </div>
            </div>
          )}
        </div>
        {ai && <AiPanel sha={sha} addr={f.entry} onClose={() => setAi(false)} />}
        {panel && !ai && (
          <aside class="refs">
            {sel && sel !== f.entry && xrefs.data && xrefs.data.items.length > 0 && (
              <section><h3>Xrefs to {sel}</h3>{xrefs.data.items.slice(0, 50).map((x) => <a onClick={() => goAddr(x.from)}>{x.from} <span class="muted">{x.kind} {x.function?.name ?? ''}</span></a>)}</section>
            )}
            <section><h3>Callers ({f.callers.length})</h3>{f.callers.slice(0, 200).map((c) => <a onClick={() => goAddr(c.addr)}>{c.name ?? c.addr}</a>)}</section>
            <section><h3>Calls ({f.callees.length})</h3>{f.callees.slice(0, 200).map((c) => <a onClick={() => goAddr(c.addr)}>{c.name ?? c.addr}</a>)}</section>
            {f.strings.length > 0 && <section><h3>Strings ({f.strings.length})</h3>{f.strings.slice(0, 200).map((s) => <a onClick={() => { setSel(s.from); document.querySelector(`[data-addr="${s.from}"]`)?.scrollIntoView({ block: 'center' }); }} title={s.value}>"{s.value}"</a>)}</section>}
            <section><h3>Xrefs to function ({f.xrefs_to.length})</h3>{f.xrefs_to.slice(0, 200).map((x) => <a onClick={() => goAddr(x.from)}>{x.from} <span class="muted">{x.kind}</span></a>)}</section>
          </aside>
        )}
      </div>
    </div>
  );
}
