//! Stack-frame layout from the **unwind tables** the compiler wrote for the
//! exception runtime (milestone B5): which callee-saved registers a function's
//! prologue spills, where, and how far it moves the stack pointer.
//!
//! Three formats, one result ([`UnwindFrame`]):
//!   * Mach-O `__TEXT,__unwind_info` — Apple *compact unwind* (arm64, x86-64),
//!     falling back to `__eh_frame` when the encoding says "DWARF";
//!   * ELF / Mach-O `.eh_frame` — DWARF CFI, evaluated over the whole FDE;
//!   * PE `.pdata` + `UNWIND_INFO` — Windows x64 unwind codes.
//!
//! Offsets are relative to the **stack pointer at function entry** (the value
//! right after the `call`/`bl`), so they line up with an IR prologue walk:
//! on x86-64 the return address sits at entry `sp + 0` and `push rbp` lands at
//! `-8`; on AArch64 `stp x29, x30, [sp, #-16]!` lands at `-16`/`-8`.
//!
//! Everything is parsed on demand from the mapped file; [`UnwindTables`] keeps
//! only a sorted `(pc, fde offset)` index for `.eh_frame` (16 bytes per FDE).
//! Malformed tables yield `None`, never a panic.

use crate::Image;
use drishti_model::{Arch, Format};

/// Which table a frame came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnwindSource {
    CompactUnwind,
    EhFrame,
    Pdata,
}

impl UnwindSource {
    pub fn name(self) -> &'static str {
        match self {
            UnwindSource::CompactUnwind => "compact unwind",
            UnwindSource::EhFrame => ".eh_frame",
            UnwindSource::Pdata => ".pdata",
        }
    }
}

/// A function's frame as its unwind table describes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnwindFrame {
    pub source: UnwindSource,
    /// Bytes the prologue moves the stack pointer down by, when the table
    /// says (stack-pointer-based frames; frame-pointer frames don't encode it).
    pub size: Option<u32>,
    /// The frame pointer (`rbp` / `x29`) is the frame's base.
    pub uses_fp: bool,
    /// Saved registers and their slot, relative to the entry stack pointer,
    /// in ascending register-name order of appearance. Includes the frame
    /// pointer and (AArch64) the link register.
    pub saved: Vec<(&'static str, i64)>,
}

const X64_DWARF: [&str; 17] = [
    "rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15", "rip",
];
const X64_WIN: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];
const A64_X: [&str; 32] = [
    "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14",
    "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
    "x28", "x29", "x30", "sp",
];
const A64_D: [&str; 32] = [
    "d0", "d1", "d2", "d3", "d4", "d5", "d6", "d7", "d8", "d9", "d10", "d11", "d12", "d13", "d14",
    "d15", "d16", "d17", "d18", "d19", "d20", "d21", "d22", "d23", "d24", "d25", "d26", "d27",
    "d28", "d29", "d30", "d31",
];

fn dwarf_reg(arch: Arch, r: u64) -> Option<&'static str> {
    match arch {
        Arch::X86_64 => X64_DWARF.get(r as usize).copied(),
        Arch::Aarch64 => match r {
            0..=31 => A64_X.get(r as usize).copied(),
            64..=95 => A64_D.get((r - 64) as usize).copied(),
            _ => None,
        },
        _ => None,
    }
}

fn rd16(d: &[u8], o: usize) -> Option<u16> {
    let b = d.get(o..o.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}
fn rd32(d: &[u8], o: usize) -> Option<u32> {
    let b = d.get(o..o.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// The bytes of a section by (exact) name.
fn section<'a>(img: &'a Image, names: &[&str]) -> Option<(u64, &'a [u8])> {
    let s = img
        .sections
        .iter()
        .find(|s| names.contains(&s.name.as_str()))?;
    // PE pads raw data to the file alignment; the virtual size is the table.
    let n = if s.vsize > 0 {
        s.file_size.min(s.vsize)
    } else {
        s.file_size
    };
    let len = usize::try_from(n).ok()?;
    Some((s.vaddr.0, img.read(s.vaddr.0, len)?))
}

/// Unwind lookups for one image. Cheap to build: only `.eh_frame` is
/// indexed (sorted FDE starts); everything else is read on demand.
pub struct UnwindTables<'a> {
    img: &'a Image,
    eh: Option<(u64, &'a [u8])>,
    /// `(pc_begin, pc_end, fde offset)`, sorted by `pc_begin`.
    fdes: Vec<(u64, u64, u32)>,
}

impl<'a> UnwindTables<'a> {
    pub fn new(img: &'a Image) -> Self {
        let eh = section(img, &[".eh_frame", "__TEXT,__eh_frame"]);
        let mut fdes = Vec::new();
        if let Some((va, d)) = eh {
            for (start, len, off) in fde_index(d, va) {
                fdes.push((start, start.wrapping_add(len), off));
            }
            fdes.sort_unstable();
        }
        UnwindTables { img, eh, fdes }
    }

    /// The frame of the function starting at `func`, if a table covers it.
    pub fn frame_at(&self, func: u64) -> Option<UnwindFrame> {
        let img = self.img;
        match img.format {
            Format::Macho | Format::MachoFat => self.compact(func).or_else(|| self.eh_frame(func)),
            Format::Pe | Format::PeDotnet => pdata_frame(img, func),
            _ => self.eh_frame(func),
        }
    }

    fn eh_frame(&self, func: u64) -> Option<UnwindFrame> {
        let i = self.fdes.partition_point(|f| f.0 <= func).checked_sub(1)?;
        let &(start, end, off) = self.fdes.get(i)?;
        if func < start || func >= end {
            return None;
        }
        let (va, d) = self.eh?;
        eval_fde(d, va, off as usize, self.img.arch)
    }

    fn eh_frame_at_offset(&self, off: usize) -> Option<UnwindFrame> {
        let (va, d) = self.eh?;
        eval_fde(d, va, off, self.img.arch)
    }

    // ---- Mach-O compact unwind ------------------------------------------

    fn compact(&self, func: u64) -> Option<UnwindFrame> {
        let img = self.img;
        let (_, d) = section(img, &["__TEXT,__unwind_info"])?;
        // Offsets are relative to the image's mach header (the segment that
        // maps file offset 0, i.e. __TEXT).
        let base = img
            .segments
            .iter()
            .find(|s| s.file_offset == 0 && s.file_size > 0)?
            .vaddr;
        let f = u32::try_from(func.checked_sub(base)?).ok()?;
        let enc = compact_encoding(d, f)?;
        match img.arch {
            Arch::Aarch64 => match enc & 0x0f00_0000 {
                0x0200_0000 => {
                    // FRAMELESS: stack size in 16-byte units; saved pairs at
                    // the top of the frame, x19 first.
                    let size = ((enc >> 12) & 0xfff) * 16;
                    let mut saved = Vec::new();
                    let mut at = 0i64;
                    a64_pairs(enc, &mut |r| {
                        at -= 8;
                        saved.push((r, at));
                    });
                    Some(UnwindFrame {
                        source: UnwindSource::CompactUnwind,
                        size: Some(size),
                        uses_fp: false,
                        saved,
                    })
                }
                0x0400_0000 => {
                    // FRAME: fp/lr at entry-16/-8, pairs below them.
                    let mut saved = vec![("x29", -16), ("x30", -8)];
                    let mut at = -16i64;
                    a64_pairs(enc, &mut |r| {
                        at -= 8;
                        saved.push((r, at));
                    });
                    Some(UnwindFrame {
                        source: UnwindSource::CompactUnwind,
                        size: None,
                        uses_fp: true,
                        saved,
                    })
                }
                0x0300_0000 => self.eh_frame_at_offset((enc & 0x00ff_ffff) as usize),
                _ => None,
            },
            Arch::X86_64 => match enc & 0x0f00_0000 {
                0x0100_0000 => {
                    // RBP_FRAME: rbp at entry-8; up to five registers saved
                    // at rbp - 8*offset + 8*i.
                    let offset = i64::from((enc >> 16) & 0xff);
                    let regs = enc & 0x7fff;
                    let mut saved = vec![("rbp", -8)];
                    for i in 0..5 {
                        let r = (regs >> (3 * i)) & 7;
                        if let Some(n) = x64_compact_reg(r) {
                            saved.push((n, -16 - 8 * offset + 8 * i64::from(i) + 8));
                        }
                    }
                    Some(UnwindFrame {
                        source: UnwindSource::CompactUnwind,
                        size: None,
                        uses_fp: true,
                        saved,
                    })
                }
                m @ (0x0200_0000 | 0x0300_0000) => {
                    // STACK_IMMD / STACK_IND: frameless, permuted registers.
                    let stack = if m == 0x0200_0000 {
                        ((enc >> 16) & 0xff) * 8
                    } else {
                        // The size is the immediate of the `sub rsp, N` at
                        // `func + ((enc >> 16) & 0xff)`, plus 8 * adjust.
                        let at = func.checked_add(u64::from((enc >> 16) & 0xff))?;
                        let b = img.read(at, 4)?;
                        let imm = u32::from_le_bytes(b.get(..4)?.try_into().ok()?);
                        imm.checked_add(((enc >> 13) & 7) * 8)?
                    };
                    let count = (enc >> 10) & 7;
                    let regs = x64_permutation(count, enc & 0x3ff)?;
                    let mut saved = Vec::new();
                    // libunwind: register i lives at entry - 8*count + 8*i
                    // (the last one pushed is lowest).
                    for (i, r) in regs.iter().enumerate() {
                        let n = x64_compact_reg(*r)?;
                        saved.push((n, -8 * (count as i64) + 8 * i as i64));
                    }
                    Some(UnwindFrame {
                        source: UnwindSource::CompactUnwind,
                        // `stack` counts the return address.
                        size: Some(stack.saturating_sub(8)),
                        uses_fp: false,
                        saved,
                    })
                }
                0x0400_0000 => self.eh_frame_at_offset((enc & 0x00ff_ffff) as usize),
                _ => None,
            },
            _ => None,
        }
    }
}

/// Convenience: one lookup without keeping the tables around.
pub fn frame_at(img: &Image, func: u64) -> Option<UnwindFrame> {
    UnwindTables::new(img).frame_at(func)
}

fn a64_pairs(enc: u32, push: &mut dyn FnMut(&'static str)) {
    const PAIRS: [(u32, &str, &str); 9] = [
        (0x001, "x19", "x20"),
        (0x002, "x21", "x22"),
        (0x004, "x23", "x24"),
        (0x008, "x25", "x26"),
        (0x010, "x27", "x28"),
        (0x100, "d8", "d9"),
        (0x200, "d10", "d11"),
        (0x400, "d12", "d13"),
        (0x800, "d14", "d15"),
    ];
    for (bit, a, b) in PAIRS {
        if enc & bit != 0 {
            push(a);
            push(b);
        }
    }
}

fn x64_compact_reg(r: u32) -> Option<&'static str> {
    match r {
        1 => Some("rbx"),
        2 => Some("r12"),
        3 => Some("r13"),
        4 => Some("r14"),
        5 => Some("r15"),
        6 => Some("rbp"),
        _ => None,
    }
}

/// Decode compact unwind's register permutation (libunwind's algorithm):
/// the registers in push order.
fn x64_permutation(count: u32, mut perm: u32) -> Option<Vec<u32>> {
    if count > 6 {
        return None;
    }
    let mut p = [0u32; 6];
    match count {
        6 => {
            p[0] = perm / 120;
            perm -= p[0] * 120;
            p[1] = perm / 24;
            perm -= p[1] * 24;
            p[2] = perm / 6;
            perm -= p[2] * 6;
            p[3] = perm / 2;
            perm -= p[3] * 2;
            p[4] = perm;
            p[5] = 0;
        }
        5 => {
            p[0] = perm / 120;
            perm -= p[0] * 120;
            p[1] = perm / 24;
            perm -= p[1] * 24;
            p[2] = perm / 6;
            perm -= p[2] * 6;
            p[3] = perm / 2;
            perm -= p[3] * 2;
            p[4] = perm;
        }
        4 => {
            p[0] = perm / 60;
            perm -= p[0] * 60;
            p[1] = perm / 12;
            perm -= p[1] * 12;
            p[2] = perm / 3;
            perm -= p[2] * 3;
            p[3] = perm;
        }
        3 => {
            p[0] = perm / 20;
            perm -= p[0] * 20;
            p[1] = perm / 4;
            perm -= p[1] * 4;
            p[2] = perm;
        }
        2 => {
            p[0] = perm / 5;
            perm -= p[0] * 5;
            p[1] = perm;
        }
        1 => p[0] = perm,
        _ => {}
    }
    // Each entry indexes the registers not used yet (1..=6).
    let mut used = [false; 7];
    let mut out = Vec::with_capacity(count as usize);
    for &k in p.iter().take(count as usize) {
        let mut n = 0;
        let mut pick = None;
        for r in 1..7u32 {
            if !used[r as usize] {
                if n == k {
                    pick = Some(r);
                    break;
                }
                n += 1;
            }
        }
        let r = pick?;
        used[r as usize] = true;
        out.push(r);
    }
    Some(out)
}

/// The 32-bit compact encoding for function offset `f` (from the header).
fn compact_encoding(d: &[u8], f: u32) -> Option<u32> {
    if rd32(d, 0)? != 1 {
        return None;
    }
    let common_off = rd32(d, 4)? as usize;
    let common_n = rd32(d, 8)?;
    let idx_off = rd32(d, 20)? as usize;
    let idx_n = rd32(d, 24)?.min(1 << 20) as usize;
    // Last index entry whose function offset is <= f (the final one is a
    // sentinel with no page).
    let mut lo = 0usize;
    let mut hi = idx_n;
    while lo < hi {
        let mid = (lo + hi) / 2;
        if rd32(d, idx_off.checked_add(mid * 12)?)? <= f {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let i = lo.checked_sub(1)?;
    let e = idx_off.checked_add(i * 12)?;
    let first = rd32(d, e)?;
    let page = rd32(d, e + 4)? as usize;
    if page == 0 {
        return None;
    }
    match rd32(d, page)? {
        2 => {
            // REGULAR: {functionOffset, encoding}[]
            let eo = page.checked_add(usize::from(rd16(d, page + 4)?))?;
            let n = usize::from(rd16(d, page + 6)?);
            let mut best = None;
            for k in 0..n {
                let fo = rd32(d, eo.checked_add(k * 8)?)?;
                if fo > f {
                    break;
                }
                best = Some(rd32(d, eo + k * 8 + 4)?);
            }
            best
        }
        3 => {
            // COMPRESSED: u32 {enc index:8, offset:24}
            let eo = page.checked_add(usize::from(rd16(d, page + 4)?))?;
            let n = usize::from(rd16(d, page + 6)?);
            let enc_off = page.checked_add(usize::from(rd16(d, page + 8)?))?;
            let mut best = None;
            for k in 0..n {
                let w = rd32(d, eo.checked_add(k * 4)?)?;
                if first.checked_add(w & 0x00ff_ffff)? > f {
                    break;
                }
                best = Some(w >> 24);
            }
            let ix = best?;
            if ix < common_n {
                rd32(d, common_off.checked_add(ix as usize * 4)?)
            } else {
                rd32(d, enc_off.checked_add((ix - common_n) as usize * 4)?)
            }
        }
        _ => None,
    }
}

// ---- DWARF CFI (.eh_frame) ----------------------------------------------

struct R<'a> {
    d: &'a [u8],
    p: usize,
}

impl R<'_> {
    fn u8(&mut self) -> Option<u8> {
        let v = *self.d.get(self.p)?;
        self.p += 1;
        Some(v)
    }
    fn u16(&mut self) -> Option<u16> {
        let v = rd16(self.d, self.p)?;
        self.p += 2;
        Some(v)
    }
    fn u32(&mut self) -> Option<u32> {
        let v = rd32(self.d, self.p)?;
        self.p += 4;
        Some(v)
    }
    fn u64(&mut self) -> Option<u64> {
        let b = self.d.get(self.p..self.p.checked_add(8)?)?;
        self.p += 8;
        Some(u64::from_le_bytes(b.try_into().ok()?))
    }
    fn uleb(&mut self) -> Option<u64> {
        crate::util::uleb(self.d, &mut self.p)
    }
    fn sleb(&mut self) -> Option<i64> {
        let mut r = 0i64;
        let mut shift = 0u32;
        loop {
            let b = self.u8()?;
            if shift < 64 {
                r |= i64::from(b & 0x7f) << shift;
            }
            shift += 7;
            if b & 0x80 == 0 {
                if shift < 64 && b & 0x40 != 0 {
                    r |= -1i64 << shift;
                }
                return Some(r);
            }
            if shift > 70 {
                return None;
            }
        }
    }
    fn skip(&mut self, n: usize) -> Option<()> {
        let e = self.p.checked_add(n)?;
        (e <= self.d.len()).then(|| self.p = e)
    }
    fn encoded(&mut self, enc: u8, va: u64) -> Option<u64> {
        if enc == 0xff {
            return None;
        }
        let here = va.wrapping_add(self.p as u64);
        let raw = match enc & 0x0f {
            0x00 | 0x04 | 0x0c => self.u64()?,
            0x01 => self.uleb()?,
            0x02 => u64::from(self.u16()?),
            0x03 => u64::from(self.u32()?),
            0x09 => self.sleb()? as u64,
            0x0a => i64::from(self.u16()? as i16) as u64,
            0x0b => i64::from(self.u32()? as i32) as u64,
            _ => return None,
        };
        match enc & 0x70 {
            0x00 => Some(raw),
            0x10 => Some(here.wrapping_add(raw)),
            _ => None,
        }
    }
}

/// One entry's bounds: `(entry start, body start, next entry)`.
fn entry_at(d: &[u8], at: usize) -> Option<(usize, usize, usize)> {
    let len32 = rd32(d, at)?;
    if len32 == 0 || len32 == 0xffff_ffff {
        return None; // terminator / 64-bit DWARF (not used by .eh_frame)
    }
    let body = at.checked_add(4)?;
    let next = body.checked_add(len32 as usize)?;
    (next <= d.len()).then_some((at, body, next))
}

struct Cie {
    data_align: i64,
    ra: u64,
    fde_enc: u8,
    has_z: bool,
    init: (usize, usize),
}

fn parse_cie(d: &[u8], at: usize) -> Option<Cie> {
    let (_, body, next) = entry_at(d, at)?;
    let mut r = R { d, p: body };
    if r.u32()? != 0 {
        return None; // not a CIE
    }
    let version = r.u8()?;
    let s = r.p;
    let n = d.get(s..next)?.iter().position(|&b| b == 0)?;
    let aug = d.get(s..s + n)?;
    r.p = s + n + 1;
    if aug.windows(2).any(|w| w == b"eh") {
        return None;
    }
    r.uleb()?; // code alignment (advance_loc is not needed: we keep the union)
    let data_align = r.sleb()?;
    let ra = if version == 1 {
        u64::from(r.u8()?)
    } else {
        r.uleb()?
    };
    let mut fde_enc = 0u8;
    let has_z = aug.first() == Some(&b'z');
    if has_z {
        let len = r.uleb()? as usize;
        let end = r.p.checked_add(len)?;
        for &c in aug.get(1..)? {
            match c {
                b'R' => fde_enc = r.u8()?,
                b'P' => {
                    let e = r.u8()?;
                    r.encoded(e & 0x7f, 0)?;
                }
                b'L' => {
                    r.u8()?;
                }
                _ => {}
            }
        }
        r.p = end;
    }
    Some(Cie {
        data_align,
        ra,
        fde_enc,
        has_z,
        init: (r.p, next),
    })
}

/// `(pc_begin, pc_len, fde offset)` for every FDE.
fn fde_index(d: &[u8], va: u64) -> Vec<(u64, u64, u32)> {
    let mut out = Vec::new();
    let mut at = 0usize;
    let mut guard = 0u32;
    while let Some((_, body, next)) = entry_at(d, at) {
        guard += 1;
        if guard > 4_000_000 {
            break;
        }
        if let Some(id) = rd32(d, body)
            && id != 0
            && let Some(cie) = body.checked_sub(id as usize).and_then(|c| parse_cie(d, c))
        {
            let mut r = R { d, p: body + 4 };
            if let Some(pc) = r.encoded(cie.fde_enc, va)
                && let Some(len) = r.encoded(cie.fde_enc & 0x0f, va)
                && pc != 0
                && let Ok(off) = u32::try_from(at)
            {
                out.push((pc, len, off));
            }
        }
        at = next;
    }
    out
}

#[derive(Clone, Default)]
struct CfaState {
    /// CFA register (DWARF number) and offset.
    reg: u64,
    off: i64,
    /// Saved registers: (DWARF number, CFA-relative offset).
    saved: Vec<(u64, i64)>,
}

fn eval_fde(d: &[u8], va: u64, at: usize, arch: Arch) -> Option<UnwindFrame> {
    let (_, body, next) = entry_at(d, at)?;
    let id = rd32(d, body)?;
    if id == 0 {
        return None;
    }
    let cie = parse_cie(d, body.checked_sub(id as usize)?)?;
    let mut r = R { d, p: body + 4 };
    r.encoded(cie.fde_enc, va)?;
    r.encoded(cie.fde_enc & 0x0f, va)?;
    if cie.has_z {
        let n = r.uleb()? as usize;
        r.skip(n)?;
    }
    let (sp, fp) = match arch {
        Arch::X86_64 => (7u64, 6u64),
        Arch::Aarch64 => (31, 29),
        _ => return None,
    };
    let mut st = CfaState::default();
    let mut track = Track {
        sp,
        fp,
        max_sp_off: None,
        uses_fp: false,
        saved: Vec::new(),
    };
    let mut stack: Vec<CfaState> = Vec::new();
    run_cfi(
        d, cie.init.0, cie.init.1, &cie, &mut st, &mut stack, &mut track,
    )?;
    track.max_sp_off = None; // the CIE's own CFA (sp + 8 / sp + 0) is the entry
    run_cfi(d, r.p, next, &cie, &mut st, &mut stack, &mut track)?;

    // The entry stack pointer is CFA - 8 on x86-64 (the return address) and
    // the CFA itself on AArch64.
    let ra_adj: i64 = if arch == Arch::X86_64 { 8 } else { 0 };
    let saved: Vec<(&'static str, i64)> = track
        .saved
        .iter()
        .filter(|(r, _)| *r != cie.ra || arch == Arch::Aarch64)
        .filter_map(|(r, o)| Some((dwarf_reg(arch, *r)?, o + ra_adj)))
        .collect();
    let size = if track.uses_fp {
        None
    } else {
        Some(u32::try_from(track.max_sp_off.unwrap_or(ra_adj).saturating_sub(ra_adj)).unwrap_or(0))
    };
    Some(UnwindFrame {
        source: UnwindSource::EhFrame,
        size,
        uses_fp: track.uses_fp,
        saved,
    })
}

struct Track {
    sp: u64,
    fp: u64,
    max_sp_off: Option<i64>,
    uses_fp: bool,
    /// First slot seen for each register (the prologue's save).
    saved: Vec<(u64, i64)>,
}

impl Track {
    fn cfa(&mut self, st: &CfaState) {
        if st.reg == self.sp {
            self.max_sp_off = Some(self.max_sp_off.map_or(st.off, |m| m.max(st.off)));
        } else if st.reg == self.fp {
            self.uses_fp = true;
        }
    }
    fn save(&mut self, reg: u64, off: i64) {
        if !self.saved.iter().any(|(r, _)| *r == reg) {
            self.saved.push((reg, off));
        }
    }
}

fn run_cfi(
    d: &[u8],
    from: usize,
    to: usize,
    cie: &Cie,
    st: &mut CfaState,
    stack: &mut Vec<CfaState>,
    track: &mut Track,
) -> Option<()> {
    let d = d.get(..to)?;
    let mut r = R { d, p: from };
    let da = cie.data_align;
    let mut steps = 0u32;
    while r.p < d.len() {
        steps += 1;
        if steps > 100_000 {
            return None;
        }
        let op = r.u8()?;
        let (hi, lo) = (op >> 6, u64::from(op & 0x3f));
        match hi {
            1 => continue, // advance_loc
            2 => {
                let o = (r.uleb()? as i64).checked_mul(da)?;
                st.saved.push((lo, o));
                track.save(lo, o);
                continue;
            }
            3 => {
                st.saved.retain(|(x, _)| *x != lo);
                continue;
            }
            _ => {}
        }
        match op {
            0x00 => {}
            0x01 => {
                r.encoded(cie.fde_enc, 0)?;
            }
            0x02 => {
                r.u8()?;
            }
            0x03 => {
                r.u16()?;
            }
            0x04 => {
                r.u32()?;
            }
            0x05 => {
                let reg = r.uleb()?;
                let o = (r.uleb()? as i64).checked_mul(da)?;
                st.saved.push((reg, o));
                track.save(reg, o);
            }
            0x06..=0x08 => {
                let reg = r.uleb()?;
                st.saved.retain(|(x, _)| *x != reg);
            }
            0x09 => {
                r.uleb()?;
                r.uleb()?;
            }
            0x0a => stack.push(st.clone()),
            0x0b => {
                if let Some(s) = stack.pop() {
                    *st = s;
                }
            }
            0x0c => {
                st.reg = r.uleb()?;
                st.off = r.uleb()? as i64;
                track.cfa(st);
            }
            0x0d => {
                st.reg = r.uleb()?;
                track.cfa(st);
            }
            0x0e => {
                st.off = r.uleb()? as i64;
                track.cfa(st);
            }
            0x0f => {
                let n = r.uleb()? as usize;
                r.skip(n)?;
            }
            0x10 | 0x16 => {
                r.uleb()?;
                let n = r.uleb()? as usize;
                r.skip(n)?;
            }
            0x11 => {
                let reg = r.uleb()?;
                let o = r.sleb()?.checked_mul(da)?;
                st.saved.push((reg, o));
                track.save(reg, o);
            }
            0x12 => {
                st.reg = r.uleb()?;
                st.off = r.sleb()?.checked_mul(da)?;
                track.cfa(st);
            }
            0x13 => {
                st.off = r.sleb()?.checked_mul(da)?;
                track.cfa(st);
            }
            0x14 => {
                r.uleb()?;
                r.uleb()?;
            }
            0x15 => {
                r.uleb()?;
                r.sleb()?;
            }
            0x2d => {} // AArch64 negate_ra_state
            0x2e => {
                r.uleb()?;
            }
            0x2f => {
                let reg = r.uleb()?;
                let o = -(r.uleb()? as i64).checked_mul(da)?;
                st.saved.push((reg, o));
                track.save(reg, o);
            }
            _ => return None,
        }
    }
    Some(())
}

// ---- PE .pdata (Windows x64) --------------------------------------------

fn pdata_frame(img: &Image, func: u64) -> Option<UnwindFrame> {
    if img.arch != Arch::X86_64 {
        return None; // ARM64 Windows packs unwind data differently
    }
    let (_, d) = section(img, &[".pdata"])?;
    let base = img.image_base;
    let rva = u32::try_from(func.checked_sub(base)?).ok()?;
    // RUNTIME_FUNCTION { begin, end, unwind } sorted by begin.
    let n = d.len() / 12;
    let (mut lo, mut hi) = (0usize, n);
    while lo < hi {
        let mid = (lo + hi) / 2;
        if rd32(d, mid * 12)? <= rva {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let i = lo.checked_sub(1)?;
    if rd32(d, i * 12)? != rva {
        return None;
    }
    let ui = rd32(d, i * 12 + 8)?;
    let mut frame = UnwindFrame {
        source: UnwindSource::Pdata,
        size: Some(0),
        uses_fp: false,
        saved: Vec::new(),
    };
    win64_unwind(img, base.checked_add(u64::from(ui))?, &mut frame, 0)?;
    Some(frame)
}

/// Apply one UNWIND_INFO (and its chain) to `frame`.
fn win64_unwind(img: &Image, at: u64, frame: &mut UnwindFrame, depth: u32) -> Option<()> {
    if depth > 8 {
        return None;
    }
    let hdr = img.read(at, 4)?;
    let (ver_flags, count, fr) = (*hdr.first()?, *hdr.get(2)?, *hdr.get(3)?);
    let flags = ver_flags >> 3;
    let codes = img.read(at.checked_add(4)?, usize::from(count) * 2)?;
    let slot = |i: usize| -> Option<u32> { rd16(codes, i * 2).map(u32::from) };
    if fr & 0x0f != 0 {
        frame.uses_fp = true;
    }
    // Codes are listed in reverse prologue order; first total the stack
    // movement, then place pushes (from the entry sp down) and saves (up
    // from the final sp).
    let mut ops: Vec<(u8, u8, u64)> = Vec::new(); // (op, info, operand)
    let mut i = 0usize;
    while i < usize::from(count) {
        let w = slot(i)?;
        let (op, info) = (((w >> 8) & 0x0f) as u8, ((w >> 12) & 0x0f) as u8);
        let (operand, used) = match op {
            0 | 3 | 10 => (0u64, 1),
            1 if info == 0 => (u64::from(slot(i + 1)?) * 8, 2),
            1 => (u64::from(slot(i + 1)?) | (u64::from(slot(i + 2)?) << 16), 3),
            2 => (u64::from(info) * 8 + 8, 1),
            4 => (u64::from(slot(i + 1)?) * 8, 2),
            5 => (u64::from(slot(i + 1)?) | (u64::from(slot(i + 2)?) << 16), 3),
            8 => (u64::from(slot(i + 1)?) * 16, 2),
            9 => (u64::from(slot(i + 1)?) | (u64::from(slot(i + 2)?) << 16), 3),
            6 => (0, 2), // v2 epilog code
            _ => return None,
        };
        ops.push((op, info, operand));
        i += used;
    }
    let mut sp = -i64::from(frame.size.unwrap_or(0));
    let mut pushed: Vec<(&'static str, i64)> = Vec::new();
    for &(op, info, operand) in ops.iter().rev() {
        match op {
            0 => {
                sp -= 8;
                if let Some(n) = X64_WIN.get(usize::from(info)) {
                    pushed.push((n, sp));
                }
            }
            1 | 2 => sp -= operand as i64,
            10 => sp -= if info == 1 { 48 } else { 40 },
            _ => {}
        }
    }
    for &(op, info, operand) in ops.iter().rev() {
        if let (4 | 5, Some(n)) = (op, X64_WIN.get(usize::from(info))) {
            pushed.push((n, sp + operand as i64));
        }
    }
    frame.saved.extend(pushed);
    frame.size = Some(u32::try_from(-sp).unwrap_or(0));
    if flags & 0x4 != 0 {
        // UNW_FLAG_CHAININFO: a RUNTIME_FUNCTION follows the (even-padded)
        // codes; its unwind info describes the outer part of the prologue.
        let off = 4 + (usize::from(count) + (usize::from(count) & 1)) * 2;
        let rf = img.read(at.checked_add(off as u64)?, 12)?;
        let ui = rd32(rf, 8)?;
        win64_unwind(
            img,
            img.image_base.checked_add(u64::from(ui))?,
            frame,
            depth + 1,
        )?;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permutation_decodes_like_libunwind() {
        // Two registers pushed: rbx then r12 → indices (0, 0) → 0*5 + 0.
        assert_eq!(x64_permutation(2, 0), Some(vec![1, 2]));
        // r12 then rbx → (1, 0) → 1*5 + 0 = 5.
        assert_eq!(x64_permutation(2, 5), Some(vec![2, 1]));
        assert_eq!(x64_permutation(1, 4), Some(vec![5]));
        assert_eq!(x64_permutation(7, 0), None);
    }

    #[test]
    fn eh_frame_x86_rbp_frame() {
        // CIE: version 1, "zR", code 1, data -8, RA 16, aug len 1, enc
        // pcrel|sdata4; initial: def_cfa rsp+8, offset rip at cfa-8.
        let cie: &[u8] = &[
            0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b, 0x0c, 7, 8, 0x90, 1, 0, 0,
        ];
        let mut d = Vec::new();
        d.extend_from_slice(&(cie.len() as u32).to_le_bytes());
        d.extend_from_slice(cie);
        let fde_at = d.len();
        let mut fde = Vec::new();
        fde.extend_from_slice(&((fde_at + 4) as u32).to_le_bytes());
        let field_va = 0x2000u64 + (fde_at + 8) as u64;
        fde.extend_from_slice(&((0x1000i64 - field_va as i64) as i32).to_le_bytes());
        fde.extend_from_slice(&0x40u32.to_le_bytes());
        fde.push(0); // aug data len
        // push rbp: advance 1, def_cfa_offset 16, offset rbp cfa-16
        fde.extend_from_slice(&[0x41, 0x0e, 16, 0x86, 2]);
        // mov rbp,rsp: advance 3, def_cfa_register rbp
        fde.extend_from_slice(&[0x43, 0x0d, 6]);
        // push rbx: offset rbx cfa-24
        fde.extend_from_slice(&[0x83, 3]);
        while fde.len() % 4 != 0 {
            fde.push(0);
        }
        d.extend_from_slice(&(fde.len() as u32).to_le_bytes());
        d.extend_from_slice(&fde);
        d.extend_from_slice(&[0, 0, 0, 0]);

        let idx = fde_index(&d, 0x2000);
        assert_eq!(idx, vec![(0x1000, 0x40, fde_at as u32)]);
        let f = eval_fde(&d, 0x2000, fde_at, Arch::X86_64).unwrap();
        assert!(f.uses_fp);
        assert_eq!(f.size, None);
        assert_eq!(f.saved, vec![("rbp", -8), ("rbx", -16)]);
    }

    #[test]
    fn garbage_never_panics() {
        for seed in 0..300u32 {
            let d: Vec<u8> = (0..96)
                .map(|i| (i as u32).wrapping_mul(seed | 1).wrapping_add(seed) as u8)
                .collect();
            let _ = fde_index(&d, 0);
            for at in 0..8 {
                let _ = eval_fde(&d, 0, at, Arch::X86_64);
                let _ = eval_fde(&d, 0, at, Arch::Aarch64);
            }
            let _ = compact_encoding(&d, seed);
        }
    }
}
