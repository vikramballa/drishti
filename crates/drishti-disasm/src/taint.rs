//! **Value-level taint** — proves that the bytes from an untrusted-input call
//! actually reach a dangerous call, and names the argument that carries them.
//!
//! [`crate::vuln`] reports *reachability*: a function that reads input and (in
//! the same function or down the call graph) calls a dangerous API. This module
//! goes further and follows the *value*:
//!
//!   * **inside a function** ([`scan`] / [`function_flows`]) it interprets the
//!     lifted IR, so a finding can say "the bytes read into `buf` are passed as
//!     argument 1 of `system`" instead of "this function reads input and calls
//!     `system`";
//!   * **across calls** ([`interprocedural`]) it propagates a tainted argument
//!     into the callee's parameter and a tainted return value back to the
//!     caller, to a fixpoint over the call graph — so the common shape
//!     (`read()` in `main`, `system()` in a helper) is proven too.
//!
//! Two things are tracked per value, caller-saved-aware:
//!   * **taint** — which source produced it (a register holds it, or a pointer
//!     to it does), and
//!   * **location** — a coarse identity for a stack slot (`sp + k`) or a global,
//!     so a buffer whose pointer is *recomputed* (the usual `add x0, sp, #k`) is
//!     still recognised as the same buffer the source filled.
//!
//! Registers come from the image's calling convention ([`Abi`]): AAPCS64 on
//! AArch64, System V AMD64 or Windows x64 on x86-64 — so the same interpreter
//! runs on both lifters' IR. On x86-64 a `call [rip+slot]` through an import
//! slot (ELF `-fno-plt`, every PE import) is resolved to the import.
//!
//! Scope, stated honestly: AArch64 and x86-64 only (the two lifters), integer
//! registers only (arguments passed on the stack are not followed), and flows
//! that pass through an unresolved indirect call (`objc_msgSend`, a function
//! pointer) stop there. It never executes the input.

use crate::abi::Abi;
use crate::analyze::Analysis;
use crate::vuln;
use drishti_ir::{Insn, Place, RegId, Var, a64};
use drishti_loader::Image;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

/// Most flows kept in one scan.
pub const MAX_FLOWS: usize = 2000;
/// Most functions interpreted in one scan.
pub const MAX_FUNCTIONS: usize = 4000;
/// Most interpret runs in the interprocedural fixpoint.
pub const MAX_RUNS: usize = 40_000;
/// Functions larger than this many instructions are skipped (their symbolic
/// walk is slow and they are usually compiler-generated bulk).
pub const MAX_FUNC_INSNS: u32 = 6000;

/// One proven value flow: a source's bytes reach a dangerous call.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Flow {
    /// The function the dangerous call is in.
    pub func: String,
    /// That function's entry address.
    pub entry: u64,
    /// The untrusted-input API (`recv`, `read`, `getenv`, …).
    pub source_api: String,
    /// The address of the source call.
    pub source_addr: u64,
    /// The function the source call is in (the same one, or a caller).
    pub source_func: String,
    /// The dangerous API (`system`, `strcpy`, …).
    pub sink_api: String,
    /// The address of the sink call.
    pub sink_addr: u64,
    /// 0-based argument index of the sink that carries the tainted value.
    pub arg: u32,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaintReport {
    pub flows: Vec<Flow>,
    /// Functions whose IR was interpreted.
    pub functions_scanned: usize,
    pub functions_with_flow: usize,
    pub truncated: bool,
    pub note: String,
}

/// Where a tainted value came from: the source API, its call address, and the
/// function that call is in.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Origin {
    api: String,
    addr: u64,
    func: String,
}

/// A coarse identity for a memory location: a stack slot or a global.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Loc {
    /// `sp + k` (k signed, so a `sub sp, sp, #n` prologue is handled).
    Sp(i64),
    /// A fixed address (a global or a constant pointer).
    Global(u64),
}

/// What an untrusted-input call does: whether its **return value** carries
/// untrusted data, and which **argument** (0-based) it fills with untrusted
/// bytes (the buffer a caller passes in).
fn source_spec(api: &str) -> Option<(bool, Option<u32>)> {
    Some(match api {
        // Fill a caller buffer (arg 1) with bytes from a file/socket.
        "recv" | "recvfrom" | "recvmsg" | "read" | "pread" | "SSL_read" | "ReadFile"
        | "InternetReadFile" | "WinHttpReadData" => (false, Some(1)),
        // Fill a caller buffer (arg 0).
        "fread" | "fgets" | "gets" | "getline" => (false, Some(0)),
        // Return a pointer to untrusted data.
        "getenv" | "accept" => (true, None),
        _ => return None,
    })
}

/// Which argument of a dangerous call carries the untrusted data (0-based).
/// Buffer-copy sinks take their source in argument 1; everything else (a
/// command, a program name, a library path) in argument 0. This keeps the
/// report precise instead of blaming whichever register happens to be tainted.
fn sink_arg(api: &str) -> &'static [u32] {
    match api {
        "strcpy" | "strcat" | "strncpy" | "strncat" | "memcpy" | "memmove" | "sprintf"
        | "snprintf" | "vsprintf" | "vsnprintf" | "asprintf" | "wcscpy" | "swprintf" => &[1],
        _ => &[0],
    }
}

/// A direct call made by a function, with the taint of each argument register
/// captured at the call (for propagation into the callee's parameters).
#[derive(Debug, Clone)]
struct CallSite {
    target: u64,
    args: [Option<Origin>; 8],
}

/// The result of interpreting one function.
struct Run {
    flows: Vec<Flow>,
    calls: Vec<CallSite>,
    /// Taint of the return value (x0) at a `return`, when one is tainted.
    ret: Option<Origin>,
}

struct St<'a> {
    abi: Abi,
    /// Argument registers, in ABI order (at most 8 are tracked).
    args: Vec<u16>,
    func: String,
    entry: u64,
    regs: HashMap<u16, Origin>,
    temps: HashMap<u32, Origin>,
    /// Taint of a memory location, keyed by its coarse identity.
    mem: HashMap<Loc, Origin>,
    /// Pointers stored in memory: a stack slot or global that holds the
    /// address of another location (`-O0` spills `&buf` and reloads it).
    mloc: HashMap<Loc, Loc>,
    loc: HashMap<u16, Loc>,
    /// The same, for lifter temporaries (`t0 = ADD sp, #0x18`).
    tloc: HashMap<u32, Loc>,
    /// Temporaries loaded from a constant address (`t = LOAD 0x1000`), so an
    /// x86-64 `call [rip+slot]` can be resolved to the import in that slot.
    tslot: HashMap<u32, u64>,
    flows: Vec<Flow>,
    calls: Vec<CallSite>,
    ret: Option<Origin>,
    /// Known taint of other functions' return values (the interprocedural
    /// summary), so a call's result can be marked tainted.
    rets: &'a HashMap<u64, Origin>,
    /// Function entries, so a jump to another function is read as a tail call.
    analysis: Option<&'a Analysis>,
}

impl<'a> St<'a> {
    fn new(abi: Abi, func: String, entry: u64, rets: &'a HashMap<u64, Origin>) -> Self {
        let mut args: Vec<u16> = abi.arg_regs().iter().map(|r| r.0).collect();
        args.truncate(8);
        let mut st = St {
            abi,
            args,
            func,
            entry,
            regs: HashMap::new(),
            temps: HashMap::new(),
            mem: HashMap::new(),
            mloc: HashMap::new(),
            loc: HashMap::new(),
            tloc: HashMap::new(),
            tslot: HashMap::new(),
            flows: Vec::new(),
            calls: Vec::new(),
            ret: None,
            rets,
            analysis: None,
        };
        st.loc.insert(abi.sp().0, Loc::Sp(0));
        if abi.lr().is_some() {
            // AArch64: the prologue sets x29 from sp; treat them as one until
            // then. (On x86-64 rbp is the caller's until `mov rbp, rsp`.)
            st.loc.insert(abi.fp().0, Loc::Sp(0));
        }
        st
    }

    fn arg(&self, i: u32) -> Option<u16> {
        self.args.get(i as usize).copied()
    }
    fn ret_reg(&self) -> u16 {
        self.abi.ret().0
    }
}

fn word(img: &Image, pc: u64) -> Option<u32> {
    let o = usize::try_from(img.va_to_offset(pc)?).ok()?;
    let b = img.bytes().get(o..o.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// Lift every instruction of `f` in address order and hand each IR op to
/// `each` (AArch64 one word at a time, so no whole-function buffer).
fn for_each_insn(img: &Image, f: &crate::analyze::Func, mut each: impl FnMut(&Insn)) {
    let (Some(&(start, _)), Some(&(_, end))) = (f.ranges.first(), f.ranges.last()) else {
        return;
    };
    let mut buf = Vec::new();
    match img.arch {
        drishti_model::Arch::Aarch64 => {
            let mut pc = start;
            while pc.checked_add(4).is_some_and(|e| e <= end) {
                let Some(w) = word(img, pc) else { break };
                buf.clear();
                a64::lift(w, pc, &mut buf);
                buf.iter().for_each(&mut each);
                pc += 4;
            }
        }
        drishti_model::Arch::X86_64 => {
            // Variable-length: decode each code range in address order.
            for &(s, e) in f.ranges.iter() {
                buf.clear();
                crate::lift::lift_x64_range(img, s, e, &mut buf);
                buf.iter().for_each(&mut each);
            }
        }
        _ => {}
    }
}

/// If the function at `target` is an import thunk (`jmp [IAT slot]` on PE,
/// `adrp/ldr/br` on AArch64), the address that names its import.
fn thunk_import(img: &Image, analysis: Option<&Analysis>, target: u64) -> Option<u64> {
    let f = analysis?.function_at(target)?;
    if !f.is_thunk || f.insns > 8 {
        return None;
    }
    // Tiny constant propagation: which temps/registers hold a constant, and
    // which were loaded from a constant address (an import slot).
    let mut val: HashMap<(bool, u32), u64> = HashMap::new();
    let mut slot: HashMap<(bool, u32), u64> = HashMap::new();
    let key_p = |p: &Place| match p {
        Place::Reg { id, .. } => (true, u32::from(id.0)),
        Place::Temp { id, .. } => (false, *id),
    };
    let key_v = |v: &Var| match v {
        Var::Reg { id, .. } => Some((true, u32::from(id.0))),
        Var::Temp { id, .. } => Some((false, *id)),
        _ => None,
    };
    let get = |v: &Var, val: &HashMap<(bool, u32), u64>| match v {
        Var::Const { value, .. } => Some(*value),
        _ => key_v(v).and_then(|k| val.get(&k).copied()),
    };
    let mut found = None;
    for_each_insn(img, f, |insn| {
        if found.is_some() {
            return;
        }
        use drishti_ir::Op::*;
        match &insn.op {
            Copy { dst, a } => {
                let k = key_p(dst);
                match get(a, &val) {
                    Some(c) => {
                        val.insert(k, c);
                    }
                    None => {
                        val.remove(&k);
                    }
                }
                match key_v(a).and_then(|ka| slot.get(&ka).copied()) {
                    Some(sv) => {
                        slot.insert(k, sv);
                    }
                    None => {
                        slot.remove(&k);
                    }
                }
            }
            Bin {
                dst,
                op: drishti_ir::BinOp::Add,
                a,
                b,
            } => {
                let k = key_p(dst);
                match (get(a, &val), get(b, &val)) {
                    (Some(x), Some(y)) => {
                        val.insert(k, x.wrapping_add(y));
                    }
                    _ => {
                        val.remove(&k);
                    }
                }
            }
            Load { dst, addr } => {
                let k = key_p(dst);
                val.remove(&k);
                match get(addr, &val) {
                    Some(a) => {
                        slot.insert(k, a);
                    }
                    None => {
                        slot.remove(&k);
                    }
                }
            }
            BranchInd { target } => {
                found = key_v(target)
                    .and_then(|k| slot.get(&k).copied())
                    .filter(|a| import_name(img, *a).is_some());
            }
            Branch { target } => {
                found = Some(*target).filter(|a| import_name(img, *a).is_some());
            }
            _ => {}
        }
    });
    found
}

fn taint_var(v: &Var, st: &St) -> Option<Origin> {
    match v {
        Var::Reg { id, .. } => st.regs.get(&id.0).cloned(),
        Var::Temp { id, .. } => st.temps.get(id).cloned(),
        Var::Const { .. } | Var::Wide { .. } => None,
    }
}

fn loc_var(v: &Var, st: &St) -> Option<Loc> {
    match v {
        Var::Reg { id, .. } => st.loc.get(&id.0).copied(),
        Var::Temp { id, .. } => st.tloc.get(id).copied(),
        Var::Const { value, .. } => Some(Loc::Global(*value)),
        _ => None,
    }
}

fn set_place(p: &Place, t: Option<Origin>, st: &mut St) {
    match p {
        Place::Reg { id, .. } => match t {
            Some(o) => {
                st.regs.insert(id.0, o);
            }
            None => {
                st.regs.remove(&id.0);
            }
        },
        Place::Temp { id, .. } => match t {
            Some(o) => {
                st.temps.insert(*id, o);
            }
            None => {
                st.temps.remove(id);
            }
        },
    }
}

fn set_loc(p: &Place, l: Option<Loc>, st: &mut St) {
    match p {
        Place::Reg { id, .. } => match l {
            Some(v) => {
                st.loc.insert(id.0, v);
            }
            None => {
                st.loc.remove(&id.0);
            }
        },
        Place::Temp { id, .. } => match l {
            Some(v) => {
                st.tloc.insert(*id, v);
            }
            None => {
                st.tloc.remove(id);
            }
        },
    }
}

fn const_of(v: &Var) -> Option<u64> {
    match v {
        Var::Const { value, .. } => Some(*value),
        _ => None,
    }
}

/// `sp + k`, `g + k`, or a plain constant address.
fn bin_loc(op: drishti_ir::BinOp, a: &Var, b: &Var, st: &St) -> Option<Loc> {
    use drishti_ir::BinOp::{Add, Sub};
    let (base, delta, add) = match op {
        Add => (a, const_of(b)? as i64, true),
        Sub => (a, const_of(b)? as i64, false),
        _ => return None,
    };
    let d = if add { delta } else { -delta };
    match loc_var(base, st)? {
        Loc::Sp(k) => Some(Loc::Sp(k.wrapping_add(d))),
        Loc::Global(g) => Some(Loc::Global(g.wrapping_add_signed(d))),
    }
}

/// A call returns: forget what the callee may overwrite. On x86-64 the
/// `call` lowering pushed the return address; the callee's `ret` pops it, so
/// the stack pointer is back where it was before the call.
fn clobber(st: &mut St) {
    let (abi, sp) = (st.abi, st.abi.sp().0);
    st.regs.retain(|r, _| !abi.clobbered_by_call(RegId(*r)));
    st.loc.retain(|r, _| !abi.clobbered_by_call(RegId(*r)));
    st.temps.clear();
    st.tloc.clear();
    st.tslot.clear();
    if abi.ret_addr_on_stack()
        && let Some(Loc::Sp(k)) = st.loc.get(&sp).copied()
    {
        st.loc.insert(sp, Loc::Sp(k.wrapping_add(8)));
    }
}

fn import_name(img: &Image, target: u64) -> Option<String> {
    let n = img
        .import_at(target)
        .or_else(|| img.imports.iter().find(|s| s.addr.0 == target))
        .map(|s| s.display_name().trim_start_matches('_').to_string())?;
    (!n.is_empty()).then_some(n)
}

/// The taint each argument register carries right now (pointer or pointee).
fn arg_taints(st: &St) -> [Option<Origin>; 8] {
    std::array::from_fn(|i| {
        let r = st.arg(i as u32)?;
        st.regs
            .get(&r)
            .cloned()
            .or_else(|| st.loc.get(&r).and_then(|l| st.mem.get(l).cloned()))
    })
}

fn call(img: &Image, target: u64, at: u64, st: &mut St) {
    // A call through an import thunk is a call to the import.
    let target = if import_name(img, target).is_none() {
        thunk_import(img, st.analysis, target).unwrap_or(target)
    } else {
        target
    };
    let name = import_name(img, target);
    let args = arg_taints(st);
    // A sink: does the argument that carries the data hold a tainted value, or
    // point at a tainted location?
    if let Some(sapi) = name.as_deref().and_then(vuln::sink_api) {
        for &arg in sink_arg(sapi) {
            if let Some(o) = args[arg as usize].clone() {
                st.flows.push(Flow {
                    func: st.func.clone(),
                    entry: st.entry,
                    source_api: o.api.clone(),
                    source_addr: o.addr,
                    source_func: o.func.clone(),
                    sink_api: sapi.to_string(),
                    sink_addr: at,
                    arg,
                    note: format!(
                        "the value from `{}` is passed as argument {} of `{}` — the bytes really reach it",
                        o.api,
                        arg + 1,
                        sapi
                    ),
                });
            }
        }
    }
    // Record the call for interprocedural propagation (the taints are captured
    // before the clobber below).
    st.calls.push(CallSite { target, args });
    // The buffer a source fills lives in an argument register: capture where it
    // points *before* the call clobbers the caller-saved registers.
    let src = name
        .as_deref()
        .and_then(vuln::source_api)
        .and_then(source_spec);
    let buf_loc = src
        .and_then(|(_, buf)| buf)
        .and_then(|b| st.arg(b))
        .and_then(|r| st.loc.get(&r).copied());
    clobber(st);
    // A source: mark the return value and/or the filled buffer as tainted.
    if let (Some(sapi), Some((ret, buf))) = (name.as_deref().and_then(vuln::source_api), src) {
        let o = Origin {
            api: sapi.to_string(),
            addr: at,
            func: st.func.clone(),
        };
        if ret {
            st.regs.insert(st.ret_reg(), o.clone());
        }
        if let Some(r) = buf.and_then(|b| st.arg(b)) {
            // The pointer itself is tainted (a later load through it is too)…
            st.regs.insert(r, o.clone());
            // …and the location it points at is tainted, so a pointer that is
            // recomputed later (`add x0, sp, #k`) is recognised as the buffer.
            if let Some(l) = buf_loc {
                st.mem.insert(l, o);
            }
        }
    } else if let Some(o) = st.rets.get(&target) {
        // A call to a known function whose return value is tainted.
        st.regs.insert(st.ret_reg(), o.clone());
    }
}

fn is_tail_target(img: &Image, target: u64, st: &St) -> bool {
    if target == st.entry {
        return false; // a loop back to the entry, not a call
    }
    import_name(img, target).is_some()
        || st
            .analysis
            .and_then(|a| a.function_at(target))
            .is_some_and(|f| f.entry != st.entry)
}

fn step(insn: &Insn, img: &Image, st: &mut St) {
    use drishti_ir::Op::*;
    match &insn.op {
        Copy { dst, a } => {
            set_place(dst, taint_var(a, st), st);
            set_loc(dst, loc_var(a, st), st);
        }
        Bin { dst, op, a, b } => {
            let t = taint_var(a, st).or_else(|| taint_var(b, st));
            set_place(dst, t, st);
            set_loc(dst, bin_loc(*op, a, b, st), st);
        }
        Un { dst, a, .. }
        | Zext { dst, a }
        | Sext { dst, a }
        | Trunc { dst, a }
        | Extract { dst, a, .. } => {
            set_place(dst, taint_var(a, st), st);
            set_loc(dst, None, st);
        }
        Concat { dst, hi, lo } => {
            let t = taint_var(hi, st).or_else(|| taint_var(lo, st));
            set_place(dst, t, st);
            set_loc(dst, None, st);
        }
        Load { dst, addr } => {
            // Reading through a tainted pointer yields tainted data.
            let at = loc_var(addr, st);
            let t = at
                .and_then(|l| st.mem.get(&l).cloned())
                .or_else(|| taint_var(addr, st));
            set_place(dst, t, st);
            // Reloading a spilled pointer gives back where it points.
            let pointee = at.and_then(|l| st.mloc.get(&l).copied());
            set_loc(dst, pointee, st);
            if let (Place::Temp { id, .. }, Some(a)) = (dst, const_of(addr)) {
                st.tslot.insert(*id, a);
            }
        }
        Store { addr, a } => {
            if let Some(l) = loc_var(addr, st) {
                match loc_var(a, st).filter(|_| !matches!(a, Var::Const { .. })) {
                    Some(v) => {
                        st.mloc.insert(l, v);
                    }
                    None => {
                        st.mloc.remove(&l);
                    }
                }
                match taint_var(a, st) {
                    Some(o) => {
                        st.mem.insert(l, o);
                    }
                    None => {
                        st.mem.remove(&l);
                    }
                }
            }
        }
        Call { target } => call(img, *target, insn.addr, st),
        CallInd { target } => {
            // `call [rip+slot]` through an import slot is a call to the import.
            let slot = match target {
                Var::Temp { id, .. } => st.tslot.get(id).copied(),
                _ => None,
            };
            match slot.filter(|a| import_name(img, *a).is_some()) {
                Some(a) => call(img, a, insn.addr, st),
                None => clobber(st),
            }
        }
        Return => {
            if let Some(o) = st.regs.get(&st.ret_reg()).cloned() {
                st.ret = Some(o);
            }
        }
        Undef { dst } => {
            set_place(dst, None, st);
            set_loc(dst, None, st);
        }
        // A jump to an import or to another function's entry is a tail call
        // (`b _system` / `jmp _system` at -O2): the callee runs with the
        // current argument registers, then returns to *our* caller.
        Branch { target } => {
            if is_tail_target(img, *target, st) {
                call(img, *target, insn.addr, st);
            }
        }
        BranchInd { target } => {
            let slot = match target {
                Var::Temp { id, .. } => st.tslot.get(id).copied(),
                _ => None,
            };
            if let Some(a) = slot.filter(|a| import_name(img, *a).is_some()) {
                call(img, a, insn.addr, st);
            }
        }
        CBranch { .. } | Intrinsic(_) => {}
    }
}

/// Interpret one function. `params` seeds the taint of its argument registers
/// (x0–x7) — the interprocedural summary of what callers pass in.
fn interpret(
    img: &Image,
    analysis: &Analysis,
    entry: u64,
    params: &[Option<Origin>; 8],
    rets: &HashMap<u64, Origin>,
) -> Option<Run> {
    let abi = Abi::of(img)?;
    let f = analysis.function_at(entry)?;
    if f.ranges.is_empty() {
        return None;
    }
    let mut st = St::new(abi, f.name.to_string(), entry, rets);
    st.analysis = Some(analysis);
    for (i, p) in params.iter().enumerate() {
        if let (Some(o), Some(r)) = (p, st.arg(i as u32)) {
            st.regs.insert(r, o.clone());
        }
    }
    for_each_insn(img, f, |insn| step(insn, img, &mut st));
    Some(Run {
        flows: dedup(st.flows),
        calls: st.calls,
        ret: st.ret,
    })
}

/// Every proven flow inside the function at `entry` (no interprocedural taint).
pub fn function_flows(img: &Image, analysis: &Analysis, entry: u64) -> Vec<Flow> {
    if Abi::of(img).is_none() {
        return Vec::new(); // no lifter / calling convention for this arch
    }
    let none = std::array::from_fn(|_| None);
    let rets = HashMap::new();
    interpret(img, analysis, entry, &none, &rets)
        .map(|r| r.flows)
        .unwrap_or_default()
}

fn dedup(mut flows: Vec<Flow>) -> Vec<Flow> {
    flows.sort_by(|a, b| {
        (a.sink_addr, a.arg, &a.source_api, &a.func).cmp(&(
            b.sink_addr,
            b.arg,
            &b.source_api,
            &b.func,
        ))
    });
    flows.dedup_by(|a, b| {
        a.sink_addr == b.sink_addr
            && a.arg == b.arg
            && a.source_api == b.source_api
            && a.func == b.func
    });
    flows
}

fn arch_note() -> TaintReport {
    TaintReport {
        flows: Vec::new(),
        functions_scanned: 0,
        functions_with_flow: 0,
        truncated: false,
        note: "Value-flow taint reads AArch64 and x86-64 machine code; this file is another architecture. `drishti vuln` still reports reachability.".into(),
    }
}

/// Scan the functions that call a dangerous API, for flows proven *inside* one
/// function. Bounded by `cap` and `budget`; says so when partial.
pub fn scan(img: &Image, analysis: &Analysis, cap: usize, budget: Duration) -> TaintReport {
    let start = Instant::now();
    let cap = cap.clamp(1, MAX_FUNCTIONS);
    if Abi::of(img).is_none() {
        return arch_note();
    }
    // Only functions that reference a sink import can produce a flow.
    let mut candidates: Vec<u64> = Vec::new();
    for imp in &img.imports {
        if vuln::sink_api(&imp.name).is_some() {
            let mut fns = Vec::new();
            crate::insights::import_users(analysis, imp.addr.0, 4000, &mut fns);
            candidates.extend(fns);
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    let mut truncated = candidates.len() > cap;
    let mut flows: Vec<Flow> = Vec::new();
    let mut scanned = 0usize;
    let mut with_flow = 0usize;
    for e in candidates.into_iter().take(cap) {
        if start.elapsed() >= budget || flows.len() >= MAX_FLOWS {
            truncated = true;
            break;
        }
        scanned += 1;
        let fs = function_flows(img, analysis, e);
        if !fs.is_empty() {
            with_flow += 1;
        }
        for f in fs {
            if flows.len() < MAX_FLOWS {
                flows.push(f);
            }
        }
    }
    let flows = dedup(flows);
    TaintReport {
        flows,
        functions_scanned: scanned,
        functions_with_flow: with_flow,
        truncated,
        note: "Value flow is proven inside a single function (AArch64 and x86-64). A value that crosses a call boundary is not followed by this scan; use `interprocedural` (the default) for that.".into(),
    }
}

/// Follow taint across calls to a fixpoint: a tainted argument becomes the
/// callee's tainted parameter, and a callee's tainted return value taints the
/// caller's `x0` after the call.
///
/// Bounded by `cap` functions, `MAX_RUNS` interpret runs and `budget`.
pub fn interprocedural(
    img: &Image,
    analysis: &Analysis,
    cap: usize,
    budget: Duration,
) -> TaintReport {
    let start = Instant::now();
    let cap = cap.clamp(1, MAX_FUNCTIONS);
    if Abi::of(img).is_none() {
        return arch_note();
    }
    // Candidate functions (skip thunks and very large bodies).
    let mut funcs: Vec<u64> = analysis
        .functions
        .iter()
        .filter(|f| !f.is_thunk && f.insns > 0 && f.insns <= MAX_FUNC_INSNS)
        .map(|f| f.entry)
        .collect();
    funcs.sort_unstable();
    let mut truncated = funcs.len() > cap;
    funcs.truncate(cap);

    // Reverse call graph, to re-run callers when a callee's return taint grows.
    let known: HashSet<u64> = funcs.iter().copied().collect();
    let mut callers: HashMap<u64, Vec<u64>> = HashMap::new();
    for f in &analysis.functions {
        if !known.contains(&f.entry) {
            continue;
        }
        for &t in f.calls.iter() {
            if known.contains(&t) {
                callers.entry(t).or_default().push(f.entry);
            }
        }
    }

    let mut params: HashMap<u64, [Option<Origin>; 8]> = HashMap::new();
    let mut rets: HashMap<u64, Origin> = HashMap::new();
    let mut flows: Vec<Flow> = Vec::new();
    let mut seen: HashSet<u64> = HashSet::new();
    let mut queue: VecDeque<u64> = funcs.iter().copied().collect();
    let mut queued: HashSet<u64> = funcs.iter().copied().collect();
    let mut runs = 0usize;

    while let Some(f) = queue.pop_front() {
        queued.remove(&f);
        if start.elapsed() >= budget || flows.len() >= MAX_FLOWS || runs >= MAX_RUNS {
            truncated = true;
            break;
        }
        runs += 1;
        seen.insert(f);
        let p = params
            .get(&f)
            .cloned()
            .unwrap_or_else(|| std::array::from_fn(|_| None));
        let Some(run) = interpret(img, analysis, f, &p, &rets) else {
            continue;
        };
        for fl in run.flows {
            if flows.len() < MAX_FLOWS {
                flows.push(fl);
            }
        }
        // Propagate argument taint into callees.
        for cs in &run.calls {
            if !known.contains(&cs.target) {
                continue;
            }
            let e = params
                .entry(cs.target)
                .or_insert_with(|| std::array::from_fn(|_| None));
            let mut changed = false;
            for i in 0..8 {
                if e[i].is_none() && cs.args[i].is_some() {
                    e[i] = cs.args[i].clone();
                    changed = true;
                }
            }
            if changed && !queued.contains(&cs.target) {
                queued.insert(cs.target);
                queue.push_back(cs.target);
            }
        }
        // Propagate a tainted return value back to the callers.
        if let Some(r) = run.ret
            && rets.get(&f) != Some(&r)
        {
            rets.insert(f, r);
            for &c in callers.get(&f).map(Vec::as_slice).unwrap_or_default() {
                if !queued.contains(&c) {
                    queued.insert(c);
                    queue.push_back(c);
                }
            }
        }
    }

    let flows = dedup(flows);
    let with_flow = flows.iter().map(|f| f.entry).collect::<HashSet<_>>().len();
    TaintReport {
        flows,
        functions_scanned: seen.len(),
        functions_with_flow: with_flow,
        truncated,
        note: "Value flow is followed across calls: a tainted argument carries into the callee's parameter and a tainted return value back to the caller (AArch64 and x86-64; integer registers only). A flow that passes through an indirect call (objc_msgSend, a function pointer) stops there.".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use drishti_ir::{BinOp, RegId, Var};

    fn sp() -> u16 {
        Abi::Aapcs64.sp().0
    }
    fn x(n: u16) -> u16 {
        Abi::Aapcs64.arg_regs()[n as usize].0
    }
    fn reg(id: u16) -> Var {
        Var::reg(RegId(id))
    }
    fn con(v: u64) -> Var {
        Var::con(v as u128, 64)
    }

    #[test]
    fn source_spec_matches_the_common_calls() {
        assert_eq!(source_spec("read"), Some((false, Some(1))));
        assert_eq!(source_spec("fgets"), Some((false, Some(0))));
        assert_eq!(source_spec("getenv"), Some((true, None)));
        assert_eq!(source_spec("printf"), None);
    }

    #[test]
    fn sp_offset_arithmetic() {
        let rets = HashMap::new();
        let mut st = St::new(Abi::Aapcs64, "f".into(), 0, &rets);
        st.loc.insert(sp(), Loc::Sp(0));
        // sub sp, sp, #0x40  →  sp = Sp(-64)
        let l = bin_loc(BinOp::Sub, &reg(sp()), &con(0x40), &st);
        assert_eq!(l, Some(Loc::Sp(-64)));
        st.loc.insert(sp(), l.unwrap());
        // add x0, sp, #0x10  →  x0 = Sp(-48)
        let l = bin_loc(BinOp::Add, &reg(sp()), &con(0x10), &st);
        assert_eq!(l, Some(Loc::Sp(-48)));
        // a non-constant delta is not tracked
        assert_eq!(bin_loc(BinOp::Add, &reg(sp()), &reg(x(1)), &st), None);
    }

    /// The x86-64 `call` lowering pushes the return address; after the call
    /// the stack pointer must be back where it was, or every `lea rdi,
    /// [rsp+k]` after a call would name a different slot.
    #[test]
    fn x86_call_restores_the_stack_pointer() {
        let rets = HashMap::new();
        let abi = Abi::SysVAmd64;
        let mut st = St::new(abi, "f".into(), 0, &rets);
        st.loc.insert(abi.sp().0, Loc::Sp(-0x48));
        // what `call` lowers to: rsp = rsp - 8, then the call itself
        st.loc.insert(abi.sp().0, Loc::Sp(-0x50));
        clobber(&mut st);
        assert_eq!(st.loc.get(&abi.sp().0), Some(&Loc::Sp(-0x48)));
    }

    /// Caller-saved registers are forgotten at a call; callee-saved kept.
    #[test]
    fn call_clobbers_by_abi() {
        let rets = HashMap::new();
        let abi = Abi::SysVAmd64;
        let r = |n: &str| drishti_ir::Arch::X86_64.reg(n).unwrap().0;
        let o = Origin {
            api: "read".into(),
            addr: 1,
            func: "f".into(),
        };
        let mut st = St::new(abi, "f".into(), 0, &rets);
        st.regs.insert(r("rdi"), o.clone());
        st.regs.insert(r("rbx"), o);
        clobber(&mut st);
        assert!(!st.regs.contains_key(&r("rdi")), "rdi is caller-saved");
        assert!(st.regs.contains_key(&r("rbx")), "rbx is callee-saved");
    }

    #[test]
    fn sink_argument_table() {
        assert_eq!(sink_arg("system"), &[0]);
        assert_eq!(sink_arg("strcpy"), &[1]);
        assert_eq!(sink_arg("dlopen"), &[0]);
    }
}
