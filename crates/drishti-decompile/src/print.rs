//! The C printer: statements → text, with a `line_map` from each output line
//! to the machine addresses it came from.

use crate::ast::Stmt;
use crate::build::{Body, NO_VAR, VarKind};
use crate::expr::E;
use crate::objc::{Objc, Send};
use crate::prep::{CallInfo, clean_name};
use crate::types::{Types, int_ty};
use drishti_analysis::ssa::ExtOp;
use drishti_disasm::analyze::Analysis;
use drishti_ir::{BinOp, UnOp, Width, sign_extend};
use drishti_loader::Image;
use std::collections::{BTreeSet, HashSet};

pub struct Printed {
    pub code: String,
    pub line_map: Vec<(u32, Vec<u64>)>,
    pub gotos: usize,
    pub casts: usize,
    pub lines: usize,
}

pub struct Printer<'a> {
    pub img: &'a Image,
    pub analysis: &'a Analysis,
    pub body: &'a Body,
    pub types: &'a Types,
    pub calls: &'a [CallInfo],
    pub name: String,
    pub entry: u64,
    out: String,
    line: u32,
    map: Vec<(u32, Vec<u64>)>,
    targets: HashSet<usize>,
    casts: std::cell::Cell<usize>,
    gotos: usize,
    /// Globals the code reads or writes, for `extern` declarations at the top
    /// of the body (so the output compiles on its own).
    globals: std::cell::RefCell<std::collections::BTreeMap<String, Global>>,
    /// Objective-C names (B8) and the readable name for the header comment.
    objc: Option<&'a Objc<'a>>,
    display: Option<String>,
    data_syms: Option<&'a std::collections::HashMap<u64, u32>>,
    /// Printing a statement's top-level call: an identity runtime call
    /// (`objc_retain(x);`) must stay visible there.
    stmt_call: std::cell::Cell<bool>,
}

/// Runtime calls that return their argument (ownership bookkeeping): inside
/// an expression they print as the argument itself.
const IDENTITY: &[&str] = &[
    "objc_retain",
    "objc_retainAutoreleasedReturnValue",
    "objc_claimAutoreleasedReturnValue",
    "objc_unsafeClaimAutoreleasedReturnValue",
    "objc_retainAutorelease",
    "objc_retainAutoreleaseReturnValue",
    "objc_autoreleaseReturnValue",
    "objc_autorelease",
    "objc_retainBlock",
    "swift_retain",
    "swift_bridgeObjectRetain",
    "swift_unknownObjectRetain",
];

/// How a global is used: as an array of `w`-bit elements, a `w`-bit
/// scalar, or only by address. Conflicting uses get no declaration.
#[derive(Default, Clone, Copy)]
struct Global {
    array: Option<Width>,
    scalar: Option<Width>,
    addr: bool,
    /// Elements are called (`ops[i](3, 4)`): function pointers.
    call: bool,
}

// C operator precedence (higher binds tighter).
const PRIMARY: u8 = 16;
const UNARY: u8 = 14;
const COND: u8 = 3;

fn bin_prec(op: BinOp, w: Width) -> (u8, &'static str) {
    use BinOp::*;
    match op {
        Mul => (13, "*"),
        Udiv | Sdiv => (13, "/"),
        Urem | Srem => (13, "%"),
        Add => (12, "+"),
        Sub => (12, "-"),
        Shl => (11, "<<"),
        Lshr | Ashr => (11, ">>"),
        Ult | Slt => (10, "<"),
        Ule | Sle => (10, "<="),
        Eq => (9, "=="),
        Ne => (9, "!="),
        And if w == 1 => (5, "&&"),
        Or if w == 1 => (4, "||"),
        Xor if w == 1 => (9, "!="),
        And => (8, "&"),
        Xor => (7, "^"),
        Or => (6, "|"),
        Carry => (PRIMARY, "__carry"),
        Scarry => (PRIMARY, "__scarry"),
        Sborrow => (PRIMARY, "__sborrow"),
    }
}

/// Address → index of the first named symbol at that address.
pub fn symbol_index(img: &Image) -> std::collections::HashMap<u64, u32> {
    let mut m = std::collections::HashMap::new();
    for (i, s) in img.symbols.iter().enumerate() {
        if !s.name.is_empty() {
            m.entry(s.addr.0).or_insert(i as u32);
        }
    }
    m
}

/// A C string literal stored at `va` (escaped, quoted), if one is there.
pub fn c_string(img: &Image, va: u64) -> Option<String> {
    if va < 0x1000 || img.is_code(va) || img.perms(va) == 0 {
        return None;
    }
    let bytes = img.read(va, 512)?;
    let end = bytes.iter().position(|&b| b == 0)?;
    let s = &bytes[..end];
    let sec = img.section_name(va).unwrap_or("").to_ascii_lowercase();
    let stringy = sec.contains("cstring") || sec.contains("rodata") || sec.contains("rdata");
    let min = if stringy { 1 } else { 4 };
    if s.len() < min && !(stringy && s.is_empty()) {
        return None;
    }
    if !s
        .iter()
        .all(|&b| (0x20..0x7f).contains(&b) || matches!(b, b'\n' | b'\t' | b'\r' | 0x1b))
    {
        return None;
    }
    Some(escape(s))
}

/// Width of a printed integer type (`int` → 32).
fn ty_width(t: &str) -> Option<Width> {
    Some(match t {
        "bool" => 1,
        "char" | "uchar" | "BOOL" => 8,
        "id" | "SEL" | "Class" => 64,
        "short" | "ushort" => 16,
        "int" | "uint" => 32,
        "long" | "ulong" => 64,
        _ if t.ends_with('*') => 64,
        _ => return None,
    })
}

/// Pointee width of a pointer type (`int *` → 32).
fn pointee_of(t: &str) -> Option<Width> {
    let base = t.strip_suffix('*')?.trim().trim_start_matches("const ");
    ty_width(base).filter(|w| *w >= 8)
}

/// `i` when `e` is `i * size` (as a multiply or a shift); `e` itself for
/// byte-sized elements.
fn index_of(e: &E, size: i64) -> Option<E> {
    if size == 1 {
        return Some(e.clone());
    }
    let inner = |x: &E| match x {
        E::Ext(ExtOp::Sext | ExtOp::Zext, i, _) => (**i).clone(),
        other => other.clone(),
    };
    match e {
        E::Bin(BinOp::Mul, i, k, _) if matches!(**k, E::C(c, _) if c as i64 == size) => {
            Some(inner(i))
        }
        E::Bin(BinOp::Shl, i, k, _) if matches!(**k, E::C(c, _) if c < 63 && (1i64 << c) == size) => {
            Some(inner(i))
        }
        E::Ext(_, x, _) => index_of(x, size),
        _ => None,
    }
}

fn wrap(s: String, p: u8, need: u8) -> String {
    if p < need { format!("({s})") } else { s }
}

fn escape(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() + 2);
    s.push('"');
    for &b in bytes {
        match b {
            b'"' => s.push_str("\\\""),
            b'\\' => s.push_str("\\\\"),
            b'\n' => s.push_str("\\n"),
            b'\t' => s.push_str("\\t"),
            b'\r' => s.push_str("\\r"),
            0x20..=0x7e => s.push(b as char),
            _ => s.push_str(&format!("\\x{b:02x}")),
        }
    }
    s.push('"');
    s
}

impl<'a> Printer<'a> {
    pub fn new(
        img: &'a Image,
        analysis: &'a Analysis,
        body: &'a Body,
        types: &'a Types,
        calls: &'a [CallInfo],
        name: String,
        entry: u64,
    ) -> Self {
        Printer {
            img,
            analysis,
            body,
            types,
            calls,
            name,
            entry,
            out: String::new(),
            line: 0,
            map: Vec::new(),
            targets: HashSet::new(),
            casts: std::cell::Cell::new(0),
            gotos: 0,
            globals: std::cell::RefCell::new(std::collections::BTreeMap::new()),
            objc: None,
            display: None,
            data_syms: None,
            stmt_call: std::cell::Cell::new(false),
        }
    }

    /// Objective-C names for selectors, classes and literals, and the
    /// readable function name (`-[Greeter shout]`) for the header comment.
    pub fn with_objc(mut self, objc: Option<&'a Objc<'a>>, display: Option<String>) -> Self {
        self.objc = objc;
        self.display = display;
        self
    }

    /// A selector the expression names: a load from a `__objc_selrefs` slot
    /// (or the selector string's address).
    fn selector_of(&self, e: &E) -> Option<String> {
        let o = self.objc?;
        match e {
            E::Mem(inner, 64) => match **inner {
                E::C(a, _) => o.selector_at(a),
                _ => None,
            },
            E::C(a, _) => o.selector_at(*a),
            _ => None,
        }
    }

    /// `[recv sel:…]` for a message send, or a runtime helper written the
    /// way the source wrote it (`objc_alloc_init(cls)` → `[[cls alloc] init]`).
    fn objc_call(&self, c: &CallInfo, args: &[E]) -> Option<String> {
        self.objc_send(c.send.as_ref(), &c.name, args)
    }

    fn objc_send(&self, send: Option<&Send>, name: &str, args: &[E]) -> Option<String> {
        self.objc?;
        let arg = |i: usize| args.get(i).map(|a| self.expr(a).0);
        // A call through an import slot (x86-64 `call [objc_msgSend@GOT]`).
        let by_name = match name {
            "objc_msgSend" | "objc_msgSend_stret" | "objc_msgSend_fpret" => Some(Send::Plain),
            "objc_msgSendSuper2" | "objc_msgSendSuper" => Some(Send::Super),
            _ => None,
        };
        if let Some(send) = send.or(by_name.as_ref()) {
            let (recv, sel, rest) = match send {
                Send::Stub(sel) => (arg(0)?, sel.clone(), args.get(1..).unwrap_or(&[])),
                Send::Plain => (
                    arg(0)?,
                    self.selector_of(args.get(1)?)?,
                    args.get(2..).unwrap_or(&[]),
                ),
                Send::Super => (
                    "super".to_string(),
                    self.selector_of(args.get(1)?)?,
                    args.get(2..).unwrap_or(&[]),
                ),
            };
            let n = if Objc::variadic_selector(&sel) {
                usize::MAX
            } else {
                crate::objc::selector_arity(&sel)
            };
            // An argument register the caller never set: the argument travels
            // in a floating-point register (or as a by-value struct), which
            // the integer IR does not model.
            let mut margs: Vec<String> = rest
                .iter()
                .take(n)
                .map(|a| match a {
                    E::Undef(_) => "__float_arg()".to_string(),
                    _ => self.expr(a).0,
                })
                .collect();
            // `stringWithFormat:fmt, a, b`: the variadic tail after the last
            // argument, comma-separated as in the source.
            let k = crate::objc::selector_arity(&sel);
            if margs.len() > k && k > 0 {
                let tail = margs.split_off(k);
                if let Some(last) = margs.last_mut() {
                    for t in tail {
                        last.push_str(", ");
                        last.push_str(&t);
                    }
                }
            }
            return crate::objc::message(&recv, &sel, &margs);
        }
        Some(match name {
            "objc_alloc" => format!("[{} alloc]", arg(0)?),
            "objc_allocWithZone" => format!("[{} allocWithZone:nil]", arg(0)?),
            "objc_alloc_init" => format!("[[{} alloc] init]", arg(0)?),
            "objc_opt_new" => format!("[{} new]", arg(0)?),
            "objc_opt_class" => format!("[{} class]", arg(0)?),
            "objc_opt_self" => format!("[{} self]", arg(0)?),
            "objc_opt_isKindOfClass" => format!("[{} isKindOfClass:{}]", arg(0)?, arg(1)?),
            "objc_opt_respondsToSelector" => {
                format!("[{} respondsToSelector:{}]", arg(0)?, arg(1)?)
            }
            _ => return None,
        })
    }

    fn emit(&mut self, depth: usize, text: &str, at: &[u64]) {
        for _ in 0..depth {
            self.out.push_str("    ");
        }
        self.out.push_str(text);
        self.out.push('\n');
        self.line += 1;
        if !at.is_empty() {
            let mut a = at.to_vec();
            a.sort_unstable();
            a.dedup();
            self.map.push((self.line, a));
        }
    }

    fn var_name(&self, x: u32) -> String {
        self.body
            .vars
            .get(x as usize)
            .map_or_else(|| format!("var{x}"), |v| v.name.clone())
    }

    fn val_name(&self, v: u32) -> String {
        match self.body.val_var.get(v as usize) {
            Some(&x) if x != NO_VAR => self.var_name(x),
            _ => format!("t{v}"),
        }
    }

    fn label(&self, b: usize) -> String {
        let start = self.body.blocks.get(b).map_or(0, |x| x.start);
        format!("label_{start:x}")
    }

    fn slot_name(o: i64) -> String {
        if o < 0 {
            format!("local_{:x}", -o)
        } else {
            format!("stack_{o:x}")
        }
    }

    fn cast(&self, t: &str) -> String {
        self.casts.set(self.casts.get() + 1);
        format!("({t})")
    }

    fn string_at(&self, va: u64) -> Option<String> {
        c_string(self.img, va)
    }

    fn func_name(&self, va: u64) -> Option<String> {
        if let Some(s) = self.img.import_at(va) {
            return Some(clean_name(s.display_name()));
        }
        let f = self.analysis.function_at(va)?;
        Some(if f.name.is_empty() {
            format!("sub_{va:x}")
        } else {
            clean_name(&f.name)
        })
    }

    fn data_symbol(&self, va: u64) -> Option<String> {
        if let Some(ix) = self.data_syms {
            let i = *ix.get(&va)? as usize;
            return self
                .img
                .symbols
                .get(i)
                .map(|s| clean_name(s.display_name()));
        }
        self.img
            .symbols
            .iter()
            .find(|s| s.addr.0 == va && !s.name.is_empty())
            .map(|s| clean_name(s.display_name()))
    }

    /// Address → first named symbol there (see [`symbol_index`]), shared by
    /// every function of one image instead of a scan per constant.
    pub fn with_symbols(mut self, ix: &'a std::collections::HashMap<u64, u32>) -> Self {
        self.data_syms = Some(ix);
        self
    }

    /// A 64-bit constant that is an address: a string, a function, a symbol.
    fn const_addr(&self, v: u64) -> Option<(String, u8)> {
        // Mapped and backed by something readable (not `__PAGEZERO`).
        if v < 0x1000 || !self.img.is_mapped(v) || self.img.perms(v) == 0 {
            return None;
        }
        if let Some(o) = self.objc {
            if let Some(t) = o.cfstring_at(v) {
                return Some((format!("@{}", escape(t.as_bytes())), PRIMARY));
            }
            if let Some(sel) = o.selector_at(v) {
                return Some((format!("@selector({sel})"), PRIMARY));
            }
            if let Some(c) = o.class_object(v) {
                return Some((c.replace('.', "_"), PRIMARY));
            }
        }
        if let Some(s) = self.string_at(v) {
            return Some((s, PRIMARY));
        }
        if let Some(f) = self.func_name(v) {
            return Some((f, PRIMARY));
        }
        let n = self.data_symbol(v).unwrap_or_else(|| format!("g_{v:x}"));
        self.note_global(&n, |g| g.addr = true);
        Some((format!("&{n}"), UNARY))
    }

    /// A constant that is the address of something in the image (not a
    /// small offset such as the `1` of `p[i + 1]`).
    fn is_global(&self, v: u64) -> bool {
        v >= 0x1000 && self.img.is_mapped(v) && self.img.perms(v) != 0
    }

    fn note_global(&self, name: &str, f: impl FnOnce(&mut Global)) {
        let mut m = self.globals.borrow_mut();
        f(m.entry(name.to_string()).or_default());
    }

    /// `extern` declarations for the globals used (address-named `g_…` and
    /// the binary's own data symbols; imports are the library's business).
    fn global_decls(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (n, g) in self.globals.borrow().iter() {
            let d = match (g.array, g.scalar) {
                (Some(64), None) if g.call => format!("extern long (*{n}[])();"),
                (None, Some(64)) if g.call && !g.addr => format!("extern long (*{n})();"),
                (Some(w), None) => format!("extern {} {n}[];", int_ty(w, true)),
                (None, Some(w)) if !g.addr => format!("extern {} {n};", int_ty(w, true)),
                (None, None) => format!("extern char {n};"),
                _ => continue,
            };
            out.push(d);
        }
        out
    }

    fn constant(&self, v: u64, w: Width) -> (String, u8) {
        if w == 1 {
            return (if v != 0 { "1" } else { "0" }.into(), PRIMARY);
        }
        let s = sign_extend(u128::from(v), w.clamp(1, 64)) as i64;
        if s < 0 && s > -0x10000 {
            return (
                format!(
                    "-{}",
                    if -s < 10 {
                        format!("{}", -s)
                    } else {
                        format!("{:#x}", -s)
                    }
                ),
                UNARY,
            );
        }
        if w == 64
            && let Some(r) = self.const_addr(v)
        {
            return r;
        }
        if v < 10 {
            (format!("{v}"), PRIMARY)
        } else {
            (format!("{v:#x}"), PRIMARY)
        }
    }

    /// `&local` / `local` / `local + k` for the stack address `entry_sp + o`.
    fn stack_addr(&self, o: i64) -> (String, u8) {
        match self.types.slot_at(o) {
            Some((base, s)) if s.addr_taken => {
                let n = Self::slot_name(base);
                if base == o {
                    (n, PRIMARY)
                } else {
                    (format!("{n} + {:#x}", o - base), 12)
                }
            }
            Some((base, _)) if base == o => (format!("&{}", Self::slot_name(o)), UNARY),
            _ => (format!("&{}", Self::slot_name(o)), UNARY),
        }
    }

    fn type_ptr(w: Width) -> String {
        format!("{} *", int_ty(w, true))
    }

    /// A memory access as an lvalue/rvalue.
    fn mem(&self, addr: &E, w: Width) -> (String, u8) {
        match addr {
            E::Sp(o) => {
                if let Some((base, s)) = self.types.slot_at(*o) {
                    let n = Self::slot_name(base);
                    if !s.addr_taken && base == *o && s.width == w {
                        return (n, PRIMARY);
                    }
                    if s.addr_taken {
                        let k = o - base;
                        if w == 8 {
                            return (format!("{n}[{k}]"), PRIMARY);
                        }
                        let p = if k == 0 { n } else { format!("{n} + {k:#x}") };
                        let c = self.cast(&Self::type_ptr(w));
                        return (format!("*{c}({p})"), UNARY);
                    }
                    let c = self.cast(&Self::type_ptr(w));
                    let k = o - base;
                    let p = if k == 0 {
                        format!("&{n}")
                    } else {
                        format!("(char *)&{n} + {k:#x}")
                    };
                    return (format!("*{c}({p})"), UNARY);
                }
                (Self::slot_name(*o), PRIMARY)
            }
            E::C(a, _) => {
                if let Some(o) = self.objc
                    && w == 64
                {
                    if let Some(sel) = o.selector_at(*a) {
                        return (format!("@selector({sel})"), PRIMARY);
                    }
                    if let Some(c) = o.class_at(*a) {
                        return (c.replace('.', "_"), PRIMARY);
                    }
                }
                // The value of an import's pointer slot: the import itself.
                if w == 64
                    && let Some(s) = self.img.import_at(*a)
                {
                    return (clean_name(s.display_name()), PRIMARY);
                }
                let n = self.data_symbol(*a).unwrap_or_else(|| format!("g_{a:x}"));
                self.note_global(&n, |g| g.scalar = Some(g.scalar.map_or(w, |x| x.max(w))));
                (n, PRIMARY)
            }
            // `*(slot)` where the slot is an import's pointer: the import.
            E::Mem(inner, 64) if matches!(**inner, E::C(..)) => {
                let E::C(a, _) = **inner else { unreachable!() };
                if let Some(s) = self.img.import_at(a) {
                    let n = clean_name(s.display_name());
                    if w == 64 {
                        return (n, PRIMARY);
                    }
                    let c = self.cast(&Self::type_ptr(w));
                    return (format!("*{c}&{n}"), UNARY);
                }
                self.deref(addr, w)
            }
            E::V(..) | E::Var(..) | E::Mem(..) => {
                if let Some((n, pw)) = self.ptr_name(addr)
                    && pw == w
                {
                    return (format!("*{n}"), UNARY);
                }
                self.deref(addr, w)
            }
            E::Bin(BinOp::Add, base, off, _) => {
                let size = i64::from(w / 8).max(1);
                if let Some((n, pw)) = self.ptr_name(base)
                    && pw == w
                {
                    match **off {
                        E::C(k, kw) => {
                            let k = sign_extend(u128::from(k), kw.clamp(1, 64)) as i64;
                            if k % size == 0 {
                                return (format!("{n}[{}]", k / size), PRIMARY);
                            }
                        }
                        _ => {
                            if let Some(i) = index_of(off, size) {
                                return (format!("{n}[{}]", self.expr(&i).0), PRIMARY);
                            }
                        }
                    }
                }
                // A global array: `table[i]`.
                if let E::C(g, 64) = **base
                    && self.is_global(g)
                    && let Some(i) = index_of(off, size)
                {
                    let n = self.data_symbol(g).unwrap_or_else(|| format!("g_{g:x}"));
                    self.note_global(&n, |x| x.array = Some(x.array.map_or(w, |y| y.min(w))));
                    return (format!("{n}[{}]", self.expr(&i).0), PRIMARY);
                }
                if let E::C(g, 64) = **off
                    && self.is_global(g)
                    && let Some(i) = index_of(base, size)
                {
                    let n = self.data_symbol(g).unwrap_or_else(|| format!("g_{g:x}"));
                    self.note_global(&n, |x| x.array = Some(x.array.map_or(w, |y| y.min(w))));
                    return (format!("{n}[{}]", self.expr(&i).0), PRIMARY);
                }
                self.deref(addr, w)
            }
            _ => self.deref(addr, w),
        }
    }

    fn deref(&self, addr: &E, w: Width) -> (String, u8) {
        let (a, p) = self.expr(addr);
        let c = self.cast(&Self::type_ptr(w));
        (format!("*{c}{}", wrap(a, p, UNARY)), UNARY)
    }

    /// Name and pointee width of a pointer-typed variable or stack slot.
    fn ptr_name(&self, e: &E) -> Option<(String, Width)> {
        match e {
            E::Mem(a, 64) => match **a {
                E::Sp(o) => {
                    let (base, s) = self.types.slot_at(o)?;
                    if base != o || s.addr_taken {
                        return None;
                    }
                    Some((Self::slot_name(o), pointee_of(&s.ty)?))
                }
                _ => None,
            },
            _ => {
                let x = self.var_of(e)?;
                Some((self.var_name(x), self.types.pointee(x)?))
            }
        }
    }

    fn var_of(&self, e: &E) -> Option<u32> {
        match e {
            E::V(v, _) => self
                .body
                .val_var
                .get(*v as usize)
                .copied()
                .filter(|x| *x != NO_VAR),
            E::Var(x, _) => Some(*x),
            _ => None,
        }
    }

    fn call_name(&self, k: u32) -> String {
        self.calls
            .get(k as usize)
            .map_or_else(|| format!("call_{k}"), |c| c.name.clone())
    }

    fn args(&self, args: &[E]) -> String {
        args.iter()
            .map(|a| self.expr(a).0)
            .collect::<Vec<_>>()
            .join(", ")
    }

    fn is_unsigned_e(&self, e: &E) -> bool {
        match e {
            E::C(..) => true,
            E::V(v, _) => {
                let x = self
                    .body
                    .val_var
                    .get(*v as usize)
                    .copied()
                    .unwrap_or(NO_VAR);
                x != NO_VAR && self.types.is_unsigned(x)
            }
            E::Var(x, _) => self.types.is_unsigned(*x),
            E::Ext(ExtOp::Zext, ..) => true,
            E::Mem(a, _) => match **a {
                E::Sp(o) => self
                    .types
                    .slot_at(o)
                    .is_some_and(|(_, s)| s.ty.starts_with('u') || s.ty.ends_with('*')),
                _ => false,
            },
            _ => false,
        }
    }

    /// The declared C type of a leaf (a variable or a plain stack slot).
    fn decl_ty(&self, e: &E) -> Option<String> {
        match e {
            E::V(v, _) => {
                let x = *self.body.val_var.get(*v as usize)?;
                (x != NO_VAR).then(|| self.types.var.get(x as usize).cloned())?
            }
            E::Var(x, _) => self.types.var.get(*x as usize).cloned(),
            E::Mem(a, w) => match **a {
                E::Sp(o) => self
                    .types
                    .slot_at(o)
                    .filter(|(base, s)| *base == o && !s.addr_taken && s.width == *w)
                    .map(|(_, s)| s.ty.clone())
                    .filter(|t| !t.is_empty()),
                _ => None,
            },
            _ => None,
        }
    }

    /// `e` as an operand of an operation that needs `w`-bit
    /// signed (`signed`) or unsigned semantics — a comparison, a division, a
    /// right shift. C decides those by the operands' types, so anything whose
    /// declared type is not already right gets a cast, and a constant prints
    /// as the value it has under that signedness.
    fn typed_operand(&self, e: &E, w: Width, signed: bool, prec: u8) -> String {
        let w = w.clamp(8, 64);
        if let E::C(v, cw) = e {
            let m = drishti_ir::mask(u128::from(*v), (*cw).clamp(1, 64)) as u64;
            if signed {
                let sv = sign_extend(u128::from(m), w) as i64;
                return if (-9..=9).contains(&sv) {
                    format!("{sv}")
                } else if sv < 0 {
                    format!("-{:#x}", sv.unsigned_abs())
                } else {
                    format!("{sv:#x}")
                };
            }
            let uv = drishti_ir::mask(u128::from(m), w) as u64;
            let suffix = if w == 32 && uv > 0x7fff_ffff { "U" } else { "" };
            return if uv < 10 {
                format!("{uv}")
            } else {
                format!("{uv:#x}{suffix}")
            };
        }
        // A boolean (a comparison, possibly zero-extended) is 0 or 1 under
        // any signedness.
        let boolean = |x: &E| match x {
            E::Ext(ExtOp::Zext, b, _) => b.width() == 1,
            _ => x.width() == 1,
        };
        if boolean(e) {
            let (x, xp) = self.expr(e);
            return wrap(x, xp, prec);
        }
        let ok = self.decl_ty(e).is_some_and(|t| {
            let ptr = t.ends_with('*');
            let uns = ptr || t.starts_with('u') || t == "bool";
            let tw = ty_width(&t);
            // Below int, both sides are promoted to int: the value of an
            // unsigned narrow type is non-negative either way.
            (ptr && !signed && w == 64) || (uns != signed && tw == Some(w))
        });
        let (x, xp) = self.expr(e);
        if ok {
            return wrap(x, xp, prec);
        }
        // Casting a truncation again is the same truncation.
        let (x, xp) = match e {
            E::Ext(ExtOp::Trunc, inner, tw) if *tw == w => self.expr(inner),
            _ => (x, xp),
        };
        let c = self.cast(int_ty(w, signed));
        format!("{c}{}", wrap(x, xp, UNARY))
    }

    /// An expression and its precedence.
    pub fn expr(&self, e: &E) -> (String, u8) {
        match e {
            E::C(v, w) => self.constant(*v, *w),
            E::V(v, _) => (self.val_name(*v), PRIMARY),
            E::Var(x, _) => (self.var_name(*x), PRIMARY),
            E::Sp(o) => self.stack_addr(*o),
            E::Mem(a, w) => self.mem(a, *w),
            E::Bin(op, a, b, w) => {
                // `x + -c` prints as `x - c`.
                if *op == BinOp::Add
                    && let E::C(c, cw) = **b
                {
                    let s = sign_extend(u128::from(c), cw.clamp(1, 64)) as i64;
                    if s < 0 && s > -0x1_0000_0000 {
                        let (l, lp) = self.expr(a);
                        let k = -s;
                        let ks = if k < 10 {
                            format!("{k}")
                        } else {
                            format!("{k:#x}")
                        };
                        return (format!("{} - {ks}", wrap(l, lp, 12)), 12);
                    }
                }
                // Ordered comparisons: both sides at the comparison's exact
                // width and signedness; `c < x` reads better as `x > c`.
                if matches!(op, BinOp::Slt | BinOp::Sle | BinOp::Ult | BinOp::Ule) {
                    let signed = matches!(op, BinOp::Slt | BinOp::Sle);
                    let ow = a.width().max(b.width());
                    let (x, y, sym) = if a.is_const() && !b.is_const() {
                        let sym = match op {
                            BinOp::Slt | BinOp::Ult => ">",
                            _ => ">=",
                        };
                        (b, a, sym)
                    } else {
                        (a, b, bin_prec(*op, *w).1)
                    };
                    let l = self.typed_operand(x, ow, signed, 10);
                    let r = self.typed_operand(y, ow, signed, 11);
                    return (format!("{l} {sym} {r}"), 10);
                }
                // Division, remainder and right shifts depend on signedness
                // the same way.
                if matches!(
                    op,
                    BinOp::Udiv | BinOp::Sdiv | BinOp::Urem | BinOp::Srem | BinOp::Ashr
                ) || (*op == BinOp::Lshr && !self.is_unsigned_e(a))
                {
                    let signed = matches!(op, BinOp::Sdiv | BinOp::Srem | BinOp::Ashr);
                    let (p, sym) = bin_prec(*op, *w);
                    let l = self.typed_operand(a, a.width(), signed, p);
                    let r = if matches!(op, BinOp::Ashr | BinOp::Lshr) {
                        let (r, rp) = self.expr(b);
                        wrap(r, rp, p + 1)
                    } else {
                        self.typed_operand(b, b.width(), signed, p + 1)
                    };
                    return (format!("{l} {sym} {r}"), p);
                }
                // `x == c` with x of a narrow unsigned type: the constant as
                // an unsigned value (a signed `-1` would never match after
                // promotion).
                if matches!(op, BinOp::Eq | BinOp::Ne)
                    && let E::C(..) = **b
                    && a.width() < 32
                    && self.is_unsigned_e(a)
                    && !matches!(**a, E::C(..))
                {
                    let (p, sym) = bin_prec(*op, *w);
                    let (l, lp) = self.expr(a);
                    let r = self.typed_operand(b, a.width(), false, p + 1);
                    return (format!("{} {sym} {r}", wrap(l, lp, p)), p);
                }
                // A byte compared with a printable constant: a character.
                if matches!(op, BinOp::Eq | BinOp::Ne)
                    && let E::C(c, _) = **b
                    && (0x20..0x7f).contains(&c)
                    && a.width() == 8
                    && matches!(**a, E::Mem(..))
                {
                    let (l, lp) = self.expr(a);
                    let ch = match c as u8 {
                        b'\'' => "'\\''".to_string(),
                        b'\\' => "'\\\\'".to_string(),
                        x => format!("'{}'", x as char),
                    };
                    let sym = if *op == BinOp::Eq { "==" } else { "!=" };
                    return (format!("{} {sym} {ch}", wrap(l, lp, 9)), 9);
                }
                let (p, sym) = bin_prec(*op, *w);
                if p == PRIMARY {
                    return (
                        format!("{sym}({}, {})", self.expr(a).0, self.expr(b).0),
                        PRIMARY,
                    );
                }
                let (l, lp) = self.expr(a);
                let (r, rp) = self.expr(b);
                let l = wrap(l, lp, p);
                (format!("{l} {sym} {}", wrap(r, rp, p + 1)), p)
            }
            E::Un(op, a, w) => {
                let (s, p) = self.expr(a);
                let s = wrap(s, p, UNARY);
                match op {
                    UnOp::Neg => (format!("-{s}"), UNARY),
                    UnOp::Not if *w == 1 => (format!("!{s}"), UNARY),
                    UnOp::Not => (format!("~{s}"), UNARY),
                    UnOp::Popcount => {
                        (format!("__builtin_popcountll({})", self.expr(a).0), PRIMARY)
                    }
                }
            }
            E::Ext(op, a, w) => {
                if *op == ExtOp::Zext && a.width() == 1 {
                    return self.expr(a);
                }
                // A variable whose declared type already has this width.
                if *op == ExtOp::Trunc
                    && let Some(x) = self.var_of(a)
                    && self.types.var.get(x as usize).and_then(|t| ty_width(t)) == Some(*w)
                {
                    return self.expr(a);
                }
                // A widening keeps its meaning only if the narrow value has
                // the right signedness: `(uint)(uchar)x` zero-extends,
                // `(uint)(char)x` would sign-extend.
                if matches!(op, ExtOp::Zext | ExtOp::Sext) && a.width() < *w {
                    let inner = self.typed_operand(a, a.width(), *op == ExtOp::Sext, UNARY);
                    let c = self.cast(int_ty(*w, *op == ExtOp::Sext));
                    return (format!("{c}{inner}"), UNARY);
                }
                let (s, p) = self.expr(a);
                let c = self.cast(int_ty(*w, *op != ExtOp::Zext));
                (format!("{c}{}", wrap(s, p, UNARY)), UNARY)
            }
            E::Extract(a, lo, hi) => {
                let (s, p) = self.expr(a);
                let width = hi.saturating_sub(*lo);
                let sh = format!("{} >> {lo}", wrap(s, p, 11));
                if matches!(width, 8 | 16 | 32) {
                    let c = self.cast(int_ty(width, false));
                    (format!("{c}({sh})"), UNARY)
                } else {
                    let m = if width >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << width) - 1
                    };
                    (format!("({sh}) & {m:#x}"), 8)
                }
            }
            E::Concat(h, l, lw, _) => {
                let (hs, hp) = self.expr(h);
                let (ls, lp) = self.expr(l);
                let c = self.cast("ulong");
                (
                    format!("{c}{} << {lw} | {}", wrap(hs, hp, UNARY), wrap(ls, lp, 7)),
                    6,
                )
            }
            E::Ite(c, a, b, _) => {
                let (cs, cp) = self.expr(c);
                let (as_, ap) = self.expr(a);
                let (bs, bp) = self.expr(b);
                (
                    format!(
                        "{} ? {} : {}",
                        wrap(cs, cp, 4),
                        wrap(as_, ap, 4),
                        wrap(bs, bp, COND)
                    ),
                    COND,
                )
            }
            E::Call(k, args, _) => {
                let top = self.stmt_call.replace(false);
                if let Some(c) = self.calls.get(*k as usize) {
                    if let Some(m) = self.objc_call(c, args) {
                        return (m, PRIMARY);
                    }
                    // `objc_retain(x)` used as a value is just `x`.
                    if !top
                        && self.objc.is_some()
                        && args.len() == 1
                        && IDENTITY.contains(&c.name.as_str())
                    {
                        return self.expr(&args[0]);
                    }
                }
                (
                    format!("{}({})", self.call_name(*k), self.args(args)),
                    PRIMARY,
                )
            }
            E::CallPtr(t, args, _) => {
                let name = match &**t {
                    E::Mem(inner, 64) => match **inner {
                        E::C(a, _) => self.img.import_at(a).map(|s| clean_name(s.display_name())),
                        _ => None,
                    },
                    E::C(a, _) => self.func_name(*a),
                    _ => None,
                };
                if let Some(n) = &name
                    && let Some(m) = self.objc_send(None, n, args)
                {
                    return (m, PRIMARY);
                }
                match name {
                    Some(n) => (format!("{n}({})", self.args(args)), PRIMARY),
                    None => {
                        let before: Vec<String> = self.globals.borrow().keys().cloned().collect();
                        let (s, p) = self.expr(t);
                        // A global the callee was loaded from holds function
                        // pointers (declared as such).
                        if let E::Mem(..) = &**t {
                            let mut g = self.globals.borrow_mut();
                            for (k, v) in g.iter_mut() {
                                if s.starts_with(k.as_str()) && !before.contains(k) {
                                    v.call = true;
                                }
                            }
                        }
                        let f = if p >= PRIMARY { s } else { format!("({s})") };
                        (format!("{f}({})", self.args(args)), PRIMARY)
                    }
                }
            }
            // Not C: `x86.other` → `__x86_other()` so the output still parses.
            E::Intrin(n, args, _) => (
                format!("__{}({})", n.replace(['.', ':', '-'], "_"), self.args(args)),
                PRIMARY,
            ),
            E::Undef(_) => ("__undefined()".into(), PRIMARY),
        }
    }

    fn collect_targets(&mut self, v: &[Stmt]) {
        for s in v {
            match s {
                Stmt::Goto(b) => {
                    self.targets.insert(*b);
                }
                Stmt::GotoTable(bs) => self.targets.extend(bs.iter().copied()),
                Stmt::If { then, els, .. } => {
                    self.collect_targets(then);
                    self.collect_targets(els);
                }
                Stmt::Loop { body, .. } | Stmt::While { body, .. } | Stmt::DoWhile { body, .. } => {
                    self.collect_targets(body)
                }
                Stmt::Switch { cases, default, .. } => {
                    for c in cases {
                        self.collect_targets(&c.body);
                    }
                    if let Some(d) = default {
                        self.collect_targets(d);
                    }
                }
                _ => {}
            }
        }
    }

    fn collect_vars(&self, v: &[Stmt], used: &mut BTreeSet<u32>) {
        let mut on = |e: &E| {
            e.walk(&mut |x| match x {
                E::V(v, _) => {
                    if let Some(&var) = self.body.val_var.get(*v as usize)
                        && var != NO_VAR
                    {
                        used.insert(var);
                    }
                }
                E::Var(var, _) => {
                    used.insert(*var);
                }
                _ => {}
            })
        };
        fn go(v: &[Stmt], on: &mut dyn FnMut(&E)) {
            for s in v {
                match s {
                    Stmt::Assign { lhs, rhs, .. } => {
                        on(lhs);
                        on(rhs);
                    }
                    Stmt::Expr { e, .. } => on(e),
                    Stmt::If {
                        cond, then, els, ..
                    } => {
                        on(cond);
                        go(then, on);
                        go(els, on);
                    }
                    Stmt::Loop { body, .. } => go(body, on),
                    Stmt::While { cond, body, .. } | Stmt::DoWhile { body, cond, .. } => {
                        on(cond);
                        go(body, on);
                    }
                    Stmt::Return { e: Some(e), .. } => on(e),
                    Stmt::Switch {
                        on: x,
                        cases,
                        default,
                        ..
                    } => {
                        on(x);
                        for c in cases {
                            go(&c.body, on);
                        }
                        if let Some(d) = default {
                            go(d, on);
                        }
                    }
                    _ => {}
                }
            }
        }
        go(v, &mut on);
    }

    fn stmts(&mut self, v: &[Stmt], d: usize) {
        for s in v {
            self.stmt(s, d);
        }
    }

    fn stmt(&mut self, s: &Stmt, d: usize) {
        match s {
            Stmt::Assign { lhs, rhs, at } => {
                let (l, _) = self.expr(lhs);
                // `x = x + c` → `x += c`
                let text = match rhs {
                    E::Bin(
                        op @ (BinOp::Add | BinOp::Sub | BinOp::Or | BinOp::And | BinOp::Xor),
                        a,
                        b,
                        w,
                    ) if **a == *lhs && *w > 1 => {
                        let (r, _) = self.expr(b);
                        let mut sym = bin_prec(*op, *w).1;
                        let mut r = r;
                        if *op == BinOp::Add
                            && let E::C(c, cw) = **b
                        {
                            let sv = sign_extend(u128::from(c), cw.clamp(1, 64)) as i64;
                            if sv == 1 {
                                return self.emit(d, &format!("{l}++;"), at);
                            }
                            if sv == -1 {
                                return self.emit(d, &format!("{l}--;"), at);
                            }
                            if sv < 0 && sv > -0x1_0000_0000 {
                                sym = "-";
                                r = if -sv < 10 {
                                    format!("{}", -sv)
                                } else {
                                    format!("{:#x}", -sv)
                                };
                            }
                        }
                        format!("{l} {sym}= {r};")
                    }
                    _ => format!("{l} = {};", self.expr(rhs).0),
                };
                self.emit(d, &text, at);
            }
            Stmt::Expr { e, at } => {
                self.stmt_call.set(true);
                let t = format!("{};", self.expr(e).0);
                self.stmt_call.set(false);
                self.emit(d, &t, at);
            }
            Stmt::If {
                cond,
                then,
                els,
                at,
            } => {
                let t = format!("if ({}) {{", self.expr(cond).0);
                self.emit(d, &t, at);
                self.stmts(then, d + 1);
                let mut els: &[Stmt] = els;
                loop {
                    if els.is_empty() {
                        self.emit(d, "}", &[]);
                        break;
                    }
                    // `else if` (labels nothing jumps to do not count)
                    let real: Vec<&Stmt> = els
                        .iter()
                        .filter(|s| !matches!(s, Stmt::Label(b) if !self.targets.contains(b)))
                        .collect();
                    if let [
                        Stmt::If {
                            cond,
                            then,
                            els: e2,
                            at,
                        },
                    ] = real.as_slice()
                    {
                        let t = format!("}} else if ({}) {{", self.expr(cond).0);
                        self.emit(d, &t, at);
                        self.stmts(then, d + 1);
                        els = e2;
                        continue;
                    }
                    self.emit(d, "} else {", &[]);
                    self.stmts(els, d + 1);
                    self.emit(d, "}", &[]);
                    break;
                }
            }
            Stmt::Loop { body, at } => {
                self.emit(d, "while (1) {", at);
                self.stmts(body, d + 1);
                self.emit(d, "}", &[]);
            }
            Stmt::While { cond, body, at } => {
                let t = format!("while ({}) {{", self.expr(cond).0);
                self.emit(d, &t, at);
                self.stmts(body, d + 1);
                self.emit(d, "}", &[]);
            }
            Stmt::DoWhile { body, cond, at } => {
                self.emit(d, "do {", &[]);
                self.stmts(body, d + 1);
                let t = format!("}} while ({});", self.expr(cond).0);
                self.emit(d, &t, at);
            }
            Stmt::Switch {
                on,
                cases,
                default,
                at,
            } => {
                let t = format!("switch ({}) {{", self.expr(on).0);
                self.emit(d, &t, at);
                for c in cases {
                    for l in &c.labels {
                        let t = if (-9..=9).contains(l) {
                            format!("case {l}:")
                        } else if *l < 0 {
                            format!("case -{:#x}:", l.unsigned_abs())
                        } else {
                            format!("case {l:#x}:")
                        };
                        self.emit(d, &t, &[]);
                    }
                    self.stmts(&c.body, d + 1);
                }
                if let Some(b) = default {
                    self.emit(d, "default:", &[]);
                    self.stmts(b, d + 1);
                }
                self.emit(d, "}", &[]);
            }
            Stmt::Unreachable => {}
            Stmt::Break => self.emit(d, "break;", &[]),
            Stmt::Continue => self.emit(d, "continue;", &[]),
            Stmt::Goto(b) => {
                self.gotos += 1;
                let t = format!("goto {};", self.label(*b));
                self.emit(d, &t, &[]);
            }
            Stmt::GotoTable(bs) => {
                self.gotos += 1;
                let names: Vec<String> = bs.iter().map(|b| self.label(*b)).collect();
                let t = format!("goto *jump_table; // {}", names.join(", "));
                self.emit(d, &t, &[]);
            }
            Stmt::Label(b) => {
                if self.targets.contains(b) {
                    let t = format!("{}:", self.label(*b));
                    self.emit(d.saturating_sub(1), &t, &[]);
                }
            }
            Stmt::Return { e, at } => {
                let t = match e {
                    Some(e) => format!("return {};", self.expr(e).0),
                    None => "return;".into(),
                };
                self.emit(d, &t, at);
            }
            Stmt::Comment(c) => {
                let t = format!("// {c}");
                self.emit(d, &t, &[]);
            }
        }
    }

    /// Print the whole function.
    pub fn function(mut self, ast: &[Stmt]) -> Printed {
        self.collect_targets(ast);
        let mut used = BTreeSet::new();
        self.collect_vars(ast, &mut used);
        let params: Vec<String> = (0..self.body.nparams)
            .map(|i| {
                let t = self
                    .types
                    .var
                    .get(i)
                    .cloned()
                    .unwrap_or_else(|| "long".into());
                let sep = if t.ends_with('*') { "" } else { " " };
                format!("{t}{sep}{}", self.var_name(i as u32))
            })
            .collect();
        let rsep = if self.types.ret.ends_with('*') {
            ""
        } else {
            " "
        };
        let sig = format!(
            "{}{rsep}{}({})",
            self.types.ret,
            self.name,
            if params.is_empty() {
                "void".to_string()
            } else {
                params.join(", ")
            }
        );
        let head = format!(
            "// {} @ {:#x} — Drishti core decompiler",
            self.display.as_deref().unwrap_or(&self.name),
            self.entry
        );
        self.emit(0, &head, &[]);
        let entry = self.entry;
        self.emit(0, &sig, &[entry]);
        self.emit(0, "{", &[]);
        // Globals are only known once the expressions are printed: print
        // them once into nothing to collect the names.
        {
            let mut all: Vec<&E> = Vec::new();
            fn exprs<'s>(v: &'s [Stmt], all: &mut Vec<&'s E>) {
                for s in v {
                    match s {
                        Stmt::Assign { lhs, rhs, .. } => {
                            all.push(lhs);
                            all.push(rhs);
                        }
                        Stmt::Expr { e, .. } | Stmt::Return { e: Some(e), .. } => all.push(e),
                        Stmt::If {
                            cond, then, els, ..
                        } => {
                            all.push(cond);
                            exprs(then, all);
                            exprs(els, all);
                        }
                        Stmt::Loop { body, .. } => exprs(body, all),
                        Stmt::While { cond, body, .. } | Stmt::DoWhile { body, cond, .. } => {
                            all.push(cond);
                            exprs(body, all);
                        }
                        Stmt::Switch {
                            on, cases, default, ..
                        } => {
                            all.push(on);
                            for c in cases {
                                exprs(&c.body, all);
                            }
                            if let Some(d) = default {
                                exprs(d, all);
                            }
                        }
                        _ => {}
                    }
                }
            }
            exprs(ast, &mut all);
            let casts = self.casts.get();
            for e in all {
                let _ = self.expr(e);
            }
            self.casts.set(casts);
        }
        let globals = self.global_decls();
        let mut decls = Vec::new();
        for &x in &used {
            let Some(v) = self.body.vars.get(x as usize) else {
                continue;
            };
            if matches!(v.kind, VarKind::Param(_)) {
                continue;
            }
            let t = self
                .types
                .var
                .get(x as usize)
                .cloned()
                .unwrap_or_else(|| "long".into());
            let sep = if t.ends_with('*') { "" } else { " " };
            decls.push(format!("{t}{sep}{};", v.name));
        }
        for (o, s) in &self.types.slots {
            if s.addr_taken {
                decls.push(format!("char {}[{:#x}];", Self::slot_name(*o), s.size));
            } else {
                let t = if s.ty.is_empty() {
                    int_ty(s.width, true).to_string()
                } else {
                    s.ty.clone()
                };
                let sep = if t.ends_with('*') { "" } else { " " };
                decls.push(format!("{t}{sep}{};", Self::slot_name(*o)));
            }
        }
        for g in &globals {
            self.emit(1, g, &[]);
        }
        if !globals.is_empty() && !decls.is_empty() {
            self.emit(0, "", &[]);
        }
        for dl in &decls {
            self.emit(1, dl, &[]);
        }
        if !decls.is_empty() || !globals.is_empty() {
            self.emit(0, "", &[]);
        }
        // A bare `return;` at the very end says nothing.
        let body: &[Stmt] = match ast.last() {
            Some(Stmt::Return { e: None, .. }) => &ast[..ast.len() - 1],
            _ => ast,
        };
        self.stmts(body, 1);
        self.emit(0, "}", &[]);
        let lines = self.line as usize;
        Printed {
            code: self.out,
            line_map: self.map,
            gotos: self.gotos,
            casts: self.casts.get(),
            lines,
        }
    }
}
