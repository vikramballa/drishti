//! `drishti-emu` — bounded emulation of one function (spec §7.9).
//!
//! The function runs on Drishti's own IR interpreter (`drishti_ir::interp`),
//! the same oracle the lifters are difftested against Unicorn with — so the
//! semantics are checked, and the binary needs no Unicorn (GPL) and no C
//! toolchain. Nothing is ever executed natively.
//!
//! * **Memory** is paged and materialised on first touch: image pages are
//!   copied from the file, with every pointer slot the loader would fix up
//!   (chained fixups, binds, import slots) written as the address it would
//!   hold; the stack and the heap belong to the emulator; anything else is a
//!   fault. Imports get synthetic addresses, so a call through a GOT slot
//!   lands on the import's model.
//! * **Calls** into the program run; calls to imports run a small model of
//!   the C library (`strlen`, `memcpy`, `malloc`, `printf`, …). An import
//!   with no model stops the run with [`Status::UnknownImport`] — the
//!   emulator never guesses.
//! * **Limits** (spec): 10 M instructions, 256 MB of mapped memory, 30 s.
//!
//! Users: the AI claim verifier (`returns_constant`), "emulate this function
//! with these arguments" in the UI/CLI/MCP.
#![forbid(unsafe_code)]

mod libc;

use drishti_disasm::abi::Abi;
use drishti_disasm::analyze::Analysis;
use drishti_ir::{Insn, Op};
use drishti_ir::{State, Step};
use drishti_loader::Image;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

pub const PAGE: u64 = 0x1000;
/// The emulator's own regions (well away from any image).
pub const STACK_TOP: u64 = 0x7ff0_0000_0000;
pub const STACK_SIZE: u64 = 1 << 20;
pub const HEAP_BASE: u64 = 0x6000_0000_0000;
pub const HEAP_SIZE: u64 = 64 << 20;
/// Synthetic addresses for imports: `IMPORT_BASE + 16 * index`.
pub const IMPORT_BASE: u64 = 0x7e00_0000_0000;
/// Return address of the outermost frame: returning here ends the run.
const SENTINEL: u64 = 0x7ddd_dddd_d000;

/// Hard limits for one run.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Limits {
    pub max_insns: u64,
    pub max_mem: u64,
    pub max_time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_insns: 10_000_000,
            max_mem: 256 << 20,
            max_time: Duration::from_secs(30),
        }
    }
}

/// One argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arg {
    Int(u64),
    /// Bytes placed on the heap (NUL-terminated); the pointer is passed.
    Str(String),
    Bytes(Vec<u8>),
    /// A zeroed buffer of this many bytes; accesses into it are recorded
    /// (`Outcome::arg_accesses`) — how a structure's field offsets show.
    Buffer(usize),
}

impl Arg {
    /// `443`, `0x1f`, `-1`, or `"text"` (quoted) as a string argument.
    pub fn parse(s: &str) -> Option<Arg> {
        let t = s.trim();
        if let Some(q) = t.strip_prefix('"').and_then(|r| r.strip_suffix('"')) {
            return Some(Arg::Str(q.replace("\\n", "\n")));
        }
        if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            return u64::from_str_radix(h, 16).ok().map(Arg::Int);
        }
        if let Ok(v) = t.parse::<i64>() {
            return Some(Arg::Int(v as u64));
        }
        t.parse::<u64>().ok().map(Arg::Int)
    }
}

/// Why the run stopped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Status {
    /// The function returned; `ret` holds the return register.
    Returned,
    /// The program called `exit`/`abort`/a no-return failure.
    Exited {
        code: Option<i64>,
        via: String,
    },
    /// A call to an import with no model.
    UnknownImport {
        name: String,
        addr: u64,
    },
    /// An instruction the IR has no semantics for.
    Unsupported {
        addr: u64,
        what: String,
    },
    /// A read or write outside every mapped region, or a jump to one.
    Fault {
        addr: u64,
        at: u64,
        access: String,
    },
    InsnLimit,
    MemLimit,
    Timeout,
}

/// A call the run made (imports and internal functions), capped.
#[derive(Debug, Clone, Serialize)]
pub struct CallRec {
    pub at: u64,
    pub target: u64,
    pub name: String,
    pub args: Vec<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Outcome {
    pub status: Status,
    /// The return register when the function returned.
    pub ret: Option<u64>,
    pub insns: u64,
    pub calls: Vec<CallRec>,
    /// What the program printed (`printf`, `puts`, … to any stream).
    pub output: String,
    /// Distinct addresses read / written in the image's own data (capped).
    pub data_reads: Vec<u64>,
    pub data_writes: Vec<u64>,
    /// Loads and stores into argument buffers (strings, bytes, buffers):
    /// which argument, at what offset, how wide.
    pub arg_accesses: Vec<ArgAccess>,
    pub duration_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ArgAccess {
    pub arg: usize,
    pub offset: u64,
    pub size: u64,
    pub write: bool,
}

const MAX_CALLS: usize = 256;
const MAX_ADDRS: usize = 256;

/// Emulator for one image (keeps the lifted-instruction cache and the
/// pointer-slot table between runs).
pub struct Emu<'a> {
    img: &'a Image,
    analysis: Option<&'a Analysis>,
    abi: Abi,
    /// Sorted pointer slots (chained fixups, binds, import slots).
    fixups: Vec<u64>,
    names: drishti_loader::objc::Names<'a>,
    cache: HashMap<u64, (Vec<Insn>, u64, bool)>,
}

/// Mutable state of one run.
struct Run<'r> {
    st: State,
    pages: HashSet<u64>,
    mem_used: u64,
    heap_next: u64,
    shadow: Vec<u64>,
    calls: Vec<CallRec>,
    output: String,
    reads: Vec<u64>,
    writes: Vec<u64>,
    /// `(argument index, base, length)` of the argument buffers.
    regions: Vec<(usize, u64, u64)>,
    accesses: Vec<ArgAccess>,
    limits: &'r Limits,
}

impl<'a> Emu<'a> {
    /// `None` when the architecture has no lifter / calling convention.
    pub fn new(img: &'a Image, analysis: Option<&'a Analysis>) -> Option<Emu<'a>> {
        let abi = Abi::of(img)?;
        if !matches!(
            img.arch,
            drishti_model::Arch::Aarch64 | drishti_model::Arch::X86_64
        ) {
            return None;
        }
        let names = drishti_loader::objc::Names::new(img);
        let fixups = names.fixup_slots();
        Some(Emu {
            img,
            analysis,
            abi,
            fixups,
            names,
            cache: HashMap::new(),
        })
    }

    pub fn abi(&self) -> Abi {
        self.abi
    }

    /// Run the function at `entry` with `args` in the argument registers.
    pub fn call(&mut self, entry: u64, args: &[Arg], limits: &Limits) -> Outcome {
        let mut r = Run {
            st: State::new(),
            pages: HashSet::new(),
            mem_used: 0,
            heap_next: HEAP_BASE,
            shadow: Vec::new(),
            calls: Vec::new(),
            output: String::new(),
            reads: Vec::new(),
            writes: Vec::new(),
            regions: Vec::new(),
            accesses: Vec::new(),
            limits,
        };
        let t0 = Instant::now();
        let sp = self.abi.sp();
        // Stack: 16-byte aligned, a little headroom above for the callee's
        // incoming-argument area.
        let mut top = STACK_TOP - 0x100;
        // Arguments: strings and buffers go to the heap.
        let regs = self.abi.arg_regs();
        let mut vals: Vec<u64> = Vec::new();
        for (k, a) in args.iter().enumerate() {
            let bytes = match a {
                Arg::Int(v) => {
                    vals.push(*v);
                    continue;
                }
                Arg::Str(s) => {
                    let mut b = s.as_bytes().to_vec();
                    b.push(0);
                    b
                }
                Arg::Bytes(b) => b.clone(),
                Arg::Buffer(n) => vec![0; (*n).min(1 << 20)],
            };
            match self.heap_bytes(&mut r, &bytes) {
                Ok(p) => {
                    r.regions.push((k, p, bytes.len() as u64));
                    vals.push(p);
                }
                Err(s) => return self.finish(r, s, None, 0, t0),
            }
        }
        for (i, v) in vals.iter().enumerate() {
            match regs.get(i) {
                Some(reg) => r.st.set_reg(*reg, u128::from(*v)),
                None => {
                    // Stack arguments after the register ones (above the
                    // return address on x86-64).
                    let k = (i - regs.len()) as u64;
                    let at = top + 8 + 8 * k.min(64) + if self.is_x86() { 8 } else { 0 };
                    if let Err(s) = self.write(&mut r, at, u128::from(*v), 8, 0) {
                        return self.finish(r, s, None, 0, t0);
                    }
                }
            }
        }
        // Return address: x30 on AArch64; pushed on x86-64.
        if self.is_x86() {
            top -= 8;
            if let Err(s) = self.write(&mut r, top, u128::from(SENTINEL), 8, 0) {
                return self.finish(r, s, None, 0, t0);
            }
        } else if let Some(lr) = self.abi.lr() {
            r.st.set_reg(lr, u128::from(SENTINEL));
        }
        r.st.set_reg(sp, u128::from(top));

        let mut pc = entry;
        let mut n: u64 = 0;
        loop {
            if n >= limits.max_insns {
                return self.finish(r, Status::InsnLimit, None, n, t0);
            }
            if n & 0xfff == 0 && t0.elapsed() > limits.max_time {
                return self.finish(r, Status::Timeout, None, n, t0);
            }
            if pc == SENTINEL {
                let ret = r.st.reg(self.abi.ret()) as u64;
                return self.finish(r, Status::Returned, Some(ret), n, t0);
            }
            // A call or jump to an import: run its model, then return.
            if let Some(name) = self.import_name(pc) {
                let back = match self.pop_return(&mut r) {
                    Some(b) => b,
                    None => SENTINEL,
                };
                match libc::call(self, &mut r, &name, pc) {
                    Ok(Some(v)) => r.st.set_reg(self.abi.ret(), u128::from(v)),
                    Ok(None) => {}
                    Err(s) => return self.finish(r, s, None, n, t0),
                }
                pc = back;
                n += 1;
                continue;
            }
            let (ir, len, ok) = match self.lift(pc) {
                Some(x) => x,
                None => {
                    let st = Status::Fault {
                        addr: pc,
                        at: pc,
                        access: "execute".into(),
                    };
                    return self.finish(r, st, None, n, t0);
                }
            };
            if !ok {
                let what = ir
                    .iter()
                    .find_map(|i| match &i.op {
                        Op::Intrinsic(x) => Some(x.name.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| "unknown".into());
                let st = Status::Unsupported { addr: pc, what };
                return self.finish(r, st, None, n, t0);
            }
            n += 1;
            let next = pc.wrapping_add(len);
            let mut to = next;
            for insn in &ir {
                if let Err(s) = self.memory_ops(&mut r, insn, pc) {
                    return self.finish(r, s, None, n, t0);
                }
                let step = match r.st.exec(insn) {
                    Ok(s) => s,
                    Err(e) => {
                        let st = Status::Unsupported {
                            addr: pc,
                            what: format!("{e:?}"),
                        };
                        return self.finish(r, st, None, n, t0);
                    }
                };
                // Writes are copied into the page set by `memory_ops`; reads
                // of fresh pages were materialised there too.
                match step {
                    Step::Next | Step::NotTaken => continue,
                    Step::Branch(t) => {
                        to = t;
                        break;
                    }
                    Step::Call(t) => {
                        self.record_call(&mut r, pc, t);
                        r.shadow.push(next);
                        to = t;
                        break;
                    }
                    Step::Indirect(t) => {
                        if matches!(insn.op, Op::CallInd { .. }) {
                            self.record_call(&mut r, pc, t);
                            r.shadow.push(next);
                        }
                        to = t;
                        break;
                    }
                    Step::Return => {
                        to = match r.shadow.pop() {
                            Some(a) => a,
                            None => SENTINEL,
                        };
                        break;
                    }
                }
            }
            pc = to;
        }
    }

    fn is_x86(&self) -> bool {
        self.img.arch == drishti_model::Arch::X86_64
    }

    /// The return address of a call into an import, consuming it: the
    /// shadow stack's top, and (x86-64) the pushed copy on the stack.
    fn pop_return(&self, r: &mut Run) -> Option<u64> {
        let b = r.shadow.pop();
        if self.is_x86() {
            let sp = self.abi.sp();
            let v = r.st.reg(sp) as u64;
            r.st.set_reg(sp, u128::from(v.wrapping_add(8)));
        }
        b
    }

    fn record_call(&self, r: &mut Run, at: u64, target: u64) {
        if r.calls.len() >= MAX_CALLS {
            return;
        }
        let name = self.import_name(target).unwrap_or_else(|| {
            self.analysis
                .and_then(|a| a.function_at(target))
                .map(|f| f.name.to_string())
                .unwrap_or_else(|| format!("sub_{target:x}"))
        });
        let args = self
            .abi
            .arg_regs()
            .iter()
            .take(4)
            .map(|reg| r.st.reg(*reg) as u64)
            .collect();
        r.calls.push(CallRec {
            at,
            target,
            name,
            args,
        });
    }

    /// The import a code address stands for: its synthetic address, a stub
    /// or PLT entry, or an analysed import thunk.
    pub fn import_name(&self, addr: u64) -> Option<String> {
        if (IMPORT_BASE..IMPORT_BASE + 16 * (self.img.imports.len() as u64)).contains(&addr) {
            let i = ((addr - IMPORT_BASE) / 16) as usize;
            return self.img.imports.get(i).map(|s| s.name.clone());
        }
        if let Some(s) = self.img.import_at(addr) {
            return Some(s.name.clone());
        }
        let f = self.analysis?.function_at(addr)?;
        f.is_thunk.then(|| f.name.to_string())
    }

    /// Lifted IR, length and "fully lifted" for the instruction at `pc`.
    fn lift(&mut self, pc: u64) -> Option<(Vec<Insn>, u64, bool)> {
        if let Some(x) = self.cache.get(&pc) {
            return Some(x.clone());
        }
        if !self.img.is_code(pc) {
            return None;
        }
        let mut out = Vec::new();
        let (len, ok) = match self.img.arch {
            drishti_model::Arch::Aarch64 => {
                let b = self.img.read(pc, 4).filter(|b| b.len() == 4)?;
                let w = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                let l = drishti_ir::a64::lift(w, pc, &mut out);
                (4, l == drishti_ir::a64::Lifted::Ok)
            }
            drishti_model::Arch::X86_64 => {
                let b = self.img.read(pc, 15).or_else(|| self.img.read(pc, 1))?;
                let mut d = iced_x86::Decoder::with_ip(64, b, pc, iced_x86::DecoderOptions::NONE);
                let ins = d.decode();
                if ins.is_invalid() {
                    return None;
                }
                let l = drishti_ir::x64::lift(&ins, pc, &mut out);
                (ins.len() as u64, l == drishti_ir::x64::Lifted::Ok)
            }
            _ => return None,
        };
        if self.cache.len() > 1 << 20 {
            self.cache.clear();
        }
        self.cache.insert(pc, (out.clone(), len, ok));
        Some((out, len, ok))
    }

    /// Before an op reads or writes memory: map the pages it touches.
    fn memory_ops(&self, r: &mut Run, insn: &Insn, at: u64) -> Result<(), Status> {
        match &insn.op {
            Op::Load { dst, addr } => {
                let a = r.st.eval(addr) as u64;
                let n = u64::from(dst.width()).div_ceil(8).max(1);
                self.touch(r, a, n, at, "read")?;
                note_access(r, a, n, false);
                if self.in_image(a) && r.reads.len() < MAX_ADDRS && !r.reads.contains(&a) {
                    r.reads.push(a);
                }
            }
            Op::Store { addr, a: v } => {
                let a = r.st.eval(addr) as u64;
                let n = u64::from(v.width()).div_ceil(8).max(1);
                self.touch(r, a, n, at, "write")?;
                note_access(r, a, n, true);
                if self.in_image(a) && r.writes.len() < MAX_ADDRS && !r.writes.contains(&a) {
                    r.writes.push(a);
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn in_image(&self, a: u64) -> bool {
        self.img.is_mapped(a)
    }

    /// Make `[a, a + n)` addressable, materialising image pages.
    fn touch(&self, r: &mut Run, a: u64, n: u64, at: u64, access: &str) -> Result<(), Status> {
        let last = a.checked_add(n.saturating_sub(1)).ok_or(Status::Fault {
            addr: a,
            at,
            access: access.into(),
        })?;
        let mut p = a & !(PAGE - 1);
        while p <= last {
            if !r.pages.contains(&p) {
                self.map_page(r, p).map_err(|e| match e {
                    MapErr::Limit => Status::MemLimit,
                    MapErr::Unmapped => Status::Fault {
                        addr: a,
                        at,
                        access: access.into(),
                    },
                })?;
            }
            p = match p.checked_add(PAGE) {
                Some(x) => x,
                None => break,
            };
        }
        Ok(())
    }

    fn map_page(&self, r: &mut Run, p: u64) -> Result<(), MapErr> {
        if r.mem_used + PAGE > r.limits.max_mem {
            return Err(MapErr::Limit);
        }
        let stack = (STACK_TOP - STACK_SIZE..STACK_TOP).contains(&p);
        let heap = (HEAP_BASE..HEAP_BASE + HEAP_SIZE).contains(&p);
        let imports = (IMPORT_BASE..IMPORT_BASE + 16 * (self.img.imports.len() as u64 + 1))
            .contains(&p)
            || (p..p.saturating_add(PAGE)).contains(&IMPORT_BASE);
        if !(stack || heap || imports) {
            let in_image = self.img.segments.iter().any(|s| {
                // `__PAGEZERO` and other no-access ranges fault.
                s.perms != 0
                    && s.vsize > 0
                    && s.vaddr < p.saturating_add(PAGE)
                    && p < s.vaddr.saturating_add(s.vsize)
            });
            if !in_image {
                return Err(MapErr::Unmapped);
            }
            // File-backed bytes; zero-fill (bss) stays implicit zero.
            for chunk in (0..PAGE).step_by(64) {
                let va = p.wrapping_add(chunk);
                if let Some(b) = self.img.read(va, 64) {
                    for (i, &x) in b.iter().enumerate() {
                        if x != 0 {
                            r.st.store_byte(va.wrapping_add(i as u64), x);
                        }
                    }
                } else {
                    for i in 0..64 {
                        if let Some(b) = self.img.read(va.wrapping_add(i), 1) {
                            r.st.store_byte(va.wrapping_add(i), b[0]);
                        }
                    }
                }
            }
            // Pointer slots hold what the loader would put there.
            let lo = self.fixups.partition_point(|&x| x < p);
            for &slot in self.fixups[lo..]
                .iter()
                .take_while(|&&x| x < p.saturating_add(PAGE))
            {
                let v = self.slot_value(slot);
                for i in 0..8 {
                    r.st.store_byte(slot.wrapping_add(i), (v >> (8 * i)) as u8);
                }
            }
        }
        r.pages.insert(p);
        r.mem_used += PAGE;
        Ok(())
    }

    /// The value the loader writes into a pointer slot.
    fn slot_value(&self, slot: u64) -> u64 {
        if let Some(s) = self.img.import_at(slot) {
            return self.import_addr(&s.name);
        }
        match self.names.ptr(slot) {
            Some(drishti_loader::objc::Ptr::Rebase(t)) => t,
            Some(drishti_loader::objc::Ptr::Bind(name)) => self.import_addr(&name),
            None => 0,
        }
    }

    /// Synthetic address of an import, by name.
    fn import_addr(&self, name: &str) -> u64 {
        match self.img.imports.iter().position(|s| s.name == name) {
            Some(i) => IMPORT_BASE + 16 * i as u64,
            // Bound to something the import table does not list: a distinct
            // address past the table that still names nothing callable.
            None => IMPORT_BASE + 16 * (self.img.imports.len() as u64),
        }
    }

    fn write(&self, r: &mut Run, a: u64, v: u128, n: u64, at: u64) -> Result<(), Status> {
        self.touch(r, a, n, at, "write")?;
        for i in 0..n {
            r.st.store_byte(a.wrapping_add(i), (v >> (8 * i)) as u8);
        }
        Ok(())
    }

    fn read(&self, r: &mut Run, a: u64, n: u64, at: u64) -> Result<u64, Status> {
        self.touch(r, a, n, at, "read")?;
        let mut v = 0u64;
        for i in 0..n.min(8) {
            v |= u64::from(r.st.load_byte(a.wrapping_add(i))) << (8 * i);
        }
        Ok(v)
    }

    /// A NUL-terminated string from emulated memory (at most `max` bytes).
    fn cstr(&self, r: &mut Run, a: u64, max: usize) -> Result<Vec<u8>, Status> {
        let mut out = Vec::new();
        for i in 0..max as u64 {
            let b = self.read(r, a.wrapping_add(i), 1, 0)? as u8;
            if b == 0 {
                break;
            }
            out.push(b);
        }
        Ok(out)
    }

    fn heap_alloc(&self, r: &mut Run, n: u64) -> Result<u64, Status> {
        let p = (r.heap_next + 15) & !15;
        let end = p.checked_add(n.max(1)).ok_or(Status::MemLimit)?;
        if end > HEAP_BASE + HEAP_SIZE {
            return Err(Status::MemLimit);
        }
        r.heap_next = end;
        Ok(p)
    }

    fn heap_bytes(&self, r: &mut Run, b: &[u8]) -> Result<u64, Status> {
        let p = self.heap_alloc(r, b.len() as u64 + 1)?;
        self.touch(r, p, b.len() as u64 + 1, 0, "write")?;
        for (i, &x) in b.iter().enumerate() {
            r.st.store_byte(p.wrapping_add(i as u64), x);
        }
        Ok(p)
    }

    fn arg(&self, r: &Run, i: usize) -> u64 {
        self.abi
            .arg_regs()
            .get(i)
            .map_or(0, |reg| r.st.reg(*reg) as u64)
    }

    fn finish(&self, r: Run, status: Status, ret: Option<u64>, insns: u64, t0: Instant) -> Outcome {
        Outcome {
            status,
            ret,
            insns,
            calls: r.calls,
            output: r.output,
            data_reads: r.reads,
            data_writes: r.writes,
            arg_accesses: r.accesses,
            duration_ms: t0.elapsed().as_millis() as u64,
        }
    }
}

/// Record a load/store that falls inside an argument buffer.
fn note_access(r: &mut Run, a: u64, n: u64, write: bool) {
    if r.accesses.len() >= 512 {
        return;
    }
    if let Some(&(arg, base, _)) = r.regions.iter().find(|(_, b, l)| a >= *b && a - b < *l) {
        let x = ArgAccess {
            arg,
            offset: a - base,
            size: n,
            write,
        };
        if !r.accesses.contains(&x) {
            r.accesses.push(x);
        }
    }
}

enum MapErr {
    Limit,
    Unmapped,
}

/// Convenience: emulate `entry` once with default limits.
pub fn emulate(
    img: &Image,
    analysis: Option<&Analysis>,
    entry: u64,
    args: &[Arg],
) -> Option<Outcome> {
    Some(Emu::new(img, analysis)?.call(entry, args, &Limits::default()))
}
