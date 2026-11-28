//! Naming what a data address refers to in a Mach-O, so machine code can be
//! explained in words: an Objective-C selector reference (`__objc_selrefs`),
//! a class reference (`__objc_classrefs`), a string literal (`__cstring`,
//! `__cfstring`), an imported symbol (a GOT slot or a chained-fixup bind), or
//! a plain constant.
//!
//! Modern Mach-O files store pointers as *chained fixups*: the on-disk value
//! of a pointer slot is an encoded rebase (target address) or bind (an
//! imported symbol's ordinal), not the address itself. [`Names::ptr`] decodes
//! both, using the pointer format and import table from
//! `LC_DYLD_CHAINED_FIXUPS`. Older files store plain addresses.
//!
//! Everything is read on demand from the mapped file and bounds-checked;
//! nothing is allocated up front except the few header fields.

use crate::Image;
use drishti_model::Format;

const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const LC_SEGMENT_64: u32 = 0x19;
/// Most bind records decoded from `LC_DYLD_INFO` opcodes.
const MAX_BINDS: usize = 1 << 21;
/// Longest C string returned (selectors, class names, literals).
const MAX_STR: usize = 512;

/// A decoded pointer slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ptr {
    /// Points at this virtual address in the image.
    Rebase(u64),
    /// Bound at load time to an imported symbol (raw name, e.g.
    /// `_OBJC_CLASS_$_NSDate`).
    Bind(String),
}

/// What a data address holds, in words.
#[derive(Debug, Clone, PartialEq)]
pub enum Named {
    /// An Objective-C selector reference: the method name sent.
    Selector(String),
    /// A class reference (or a class object itself).
    Class(String),
    /// A string literal.
    Str(String),
    /// An imported function or variable (name without the leading `_`).
    Import(String),
    /// An Objective-C instance-variable offset variable (`__objc_ivar`); the
    /// caller names it from the class metadata.
    IvarOffset,
}

#[derive(Debug, Clone, Copy)]
struct Chained {
    /// `DYLD_CHAINED_PTR_*` format of the first segment with fixups.
    format: u16,
    imports_off: usize,
    imports_count: u32,
    imports_format: u32,
    symbols_off: usize,
}

/// Address → name resolver for one Mach-O image.
pub struct Names<'a> {
    img: &'a Image,
    chained: Option<Chained>,
    /// Older files (`LC_DYLD_INFO`): pointer slot → bound symbol, decoded
    /// from the bind opcodes (the slot itself holds 0 on disk).
    binds: std::collections::HashMap<u64, String>,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(o..o.checked_add(2)?)?.try_into().ok()?,
    ))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(o..o.checked_add(4)?)?.try_into().ok()?,
    ))
}
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(o..o.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn cstr_at(b: &[u8], o: usize) -> Option<String> {
    let rest = b.get(o..)?;
    let end = rest.iter().take(MAX_STR).position(|&c| c == 0)?;
    let s = std::str::from_utf8(&rest[..end]).ok()?;
    (!s.is_empty()).then(|| s.to_string())
}

/// `_TtC14WAAppKitBridge16MacPluginManager` → `WAAppKitBridge.MacPluginManager`
/// (the simple Swift class-name mangling Objective-C metadata uses).
pub fn swift_class_name(raw: &str) -> String {
    let Some(mut rest) = raw
        .strip_prefix("_TtC")
        .or_else(|| raw.strip_prefix("_TtCs"))
    else {
        return raw.to_string();
    };
    let mut parts = Vec::new();
    while !rest.is_empty() {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        if digits == 0 {
            break;
        }
        let Ok(n) = rest[..digits].parse::<usize>() else {
            break;
        };
        let Some(part) = rest.get(digits..digits + n) else {
            break;
        };
        parts.push(part);
        rest = &rest[digits + n..];
    }
    if parts.is_empty() {
        raw.to_string()
    } else {
        parts.join(".")
    }
}

impl<'a> Names<'a> {
    pub fn new(img: &'a Image) -> Self {
        let macho = matches!(img.format, Format::Macho | Format::MachoFat);
        let chained = if macho {
            parse_chained(img.bytes())
        } else {
            None
        };
        let binds = if macho && chained.is_none() {
            parse_binds(img.bytes())
        } else {
            Default::default()
        };
        Names {
            img,
            chained,
            binds,
        }
    }

    pub fn image(&self) -> &Image {
        self.img
    }

    fn off(&self, va: u64) -> Option<usize> {
        usize::try_from(self.img.va_to_offset(va)?).ok()
    }

    /// Raw little-endian 64-bit value stored at `va`.
    pub fn u64(&self, va: u64) -> Option<u64> {
        u64_at(self.img.bytes(), self.off(va)?)
    }

    /// Raw little-endian 32-bit value stored at `va`.
    pub fn u32(&self, va: u64) -> Option<u32> {
        u32_at(self.img.bytes(), self.off(va)?)
    }

    /// NUL-terminated UTF-8 string at `va`.
    pub fn cstr(&self, va: u64) -> Option<String> {
        cstr_at(self.img.bytes(), self.off(va)?)
    }

    /// Name of chained-fixup import number `ord`.
    fn import_name(&self, ord: u64) -> Option<String> {
        let c = self.chained?;
        if ord >= u64::from(c.imports_count) {
            return None;
        }
        let ord = usize::try_from(ord).ok()?;
        let b = self.img.bytes();
        let name_off = match c.imports_format {
            1 => u32_at(b, c.imports_off.checked_add(ord.checked_mul(4)?)?)? >> 9,
            2 => u32_at(b, c.imports_off.checked_add(ord.checked_mul(8)?)?)? >> 9,
            3 => {
                let e = u64_at(b, c.imports_off.checked_add(ord.checked_mul(16)?)?)?;
                u32::try_from(e >> 32).ok()?
            }
            _ => return None,
        };
        cstr_at(b, c.symbols_off.checked_add(name_off as usize)?)
    }

    /// Decode the pointer slot at `va`.
    pub fn ptr(&self, va: u64) -> Option<Ptr> {
        if let Some(sym) = self.img.import_at(va) {
            return Some(Ptr::Bind(sym.name.clone()));
        }
        if let Some(n) = self.binds.get(&va) {
            return Some(Ptr::Bind(n.clone()));
        }
        let v = self.u64(va)?;
        if v == 0 {
            return None;
        }
        let base = self.img.image_base;
        let Some(c) = self.chained else {
            return Some(Ptr::Rebase(v));
        };
        let fix = |t: u64| if t < base { t.wrapping_add(base) } else { t };
        match c.format {
            // DYLD_CHAINED_PTR_64 / _64_OFFSET
            2 | 6 => {
                if v >> 63 == 1 {
                    self.import_name(v & 0xff_ffff).map(Ptr::Bind)
                } else {
                    let t = v & 0xf_ffff_ffff;
                    Some(Ptr::Rebase(if c.format == 6 {
                        t.wrapping_add(base)
                    } else {
                        fix(t)
                    }))
                }
            }
            // DYLD_CHAINED_PTR_ARM64E / _USERLAND / _USERLAND24
            1 | 9 | 12 => {
                let auth = v >> 63 == 1;
                let bind = (v >> 62) & 1 == 1;
                let ord_mask = if c.format == 12 { 0xff_ffff } else { 0xffff };
                if bind {
                    self.import_name(v & ord_mask).map(Ptr::Bind)
                } else if auth {
                    Some(Ptr::Rebase((v & 0xffff_ffff).wrapping_add(base)))
                } else {
                    let t = v & 0x7ff_ffff_ffff;
                    Some(Ptr::Rebase(if c.format == 1 {
                        fix(t)
                    } else {
                        t.wrapping_add(base)
                    }))
                }
            }
            _ => Some(Ptr::Rebase(fix(v & 0xf_ffff_ffff))),
        }
    }

    /// Section name (`SEG,sect`) containing `va`.
    pub fn section(&self, va: u64) -> Option<&str> {
        self.img.section_name(va)
    }

    /// The name of an Objective-C class object at `cls` (via its read-only
    /// data), Swift names unmangled.
    pub fn class_name_at(&self, cls: u64) -> Option<String> {
        let Ptr::Rebase(data) = self.ptr(cls.checked_add(0x20)?)? else {
            return None;
        };
        let ro = data & !7;
        let Ptr::Rebase(name) = self.ptr(ro.checked_add(0x18)?)? else {
            return None;
        };
        self.cstr(name).map(|n| swift_class_name(&n))
    }

    /// A CFString literal object at `va` → its text.
    pub fn cfstring(&self, va: u64) -> Option<String> {
        let Ptr::Rebase(chars) = self.ptr(va.checked_add(0x10)?)? else {
            return None;
        };
        let flags = self.u32(va.checked_add(8)?)?;
        if flags & 0x10 != 0 || flags == 0x7d0 {
            // UTF-16 literal.
            let len = usize::try_from(self.u64(va.checked_add(0x18)?)?).ok()?;
            let o = self.off(chars)?;
            let raw = self
                .img
                .bytes()
                .get(o..o.checked_add(len.min(MAX_STR) * 2)?)?;
            let units: Vec<u16> = raw
                .as_chunks::<2>()
                .0
                .iter()
                .map(|p| u16::from_le_bytes(*p))
                .collect();
            return Some(String::from_utf16_lossy(&units));
        }
        self.cstr(chars)
    }

    /// What the data at `va` is, if it is something with a name.
    pub fn name(&self, va: u64) -> Option<Named> {
        let sect = self.section(va)?;
        let s = sect.rsplit(',').next().unwrap_or(sect);
        match s {
            "__objc_selrefs" => match self.ptr(va)? {
                Ptr::Rebase(t) => self.cstr(t).map(Named::Selector),
                Ptr::Bind(_) => None,
            },
            "__objc_classrefs" | "__objc_superrefs" => match self.ptr(va)? {
                Ptr::Rebase(t) => self.class_name_at(t).map(Named::Class),
                Ptr::Bind(n) => Some(Named::Class(clean_class(&n))),
            },
            "__objc_data" => self.class_name_at(va).map(Named::Class),
            "__objc_ivar" => Some(Named::IvarOffset),
            "__cfstring" => self.cfstring(va).map(Named::Str),
            "__cstring" | "__objc_methname" | "__objc_classname" | "__swift5_reflstr"
            | "__oslogstring" | "__const_cstr" => self.cstr(va).map(Named::Str),
            "__got" | "__auth_got" | "__la_symbol_ptr" | "__nl_symbol_ptr" => {
                match self.ptr(va)? {
                    Ptr::Bind(n) => Some(Named::Import(n.trim_start_matches('_').to_string())),
                    Ptr::Rebase(_) => None,
                }
            }
            _ => self
                .img
                .import_at(va)
                .map(|s| Named::Import(s.display_name().trim_start_matches('_').to_string())),
        }
    }
}

/// What a mangled Swift symbol is, read far enough to name it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwiftSym {
    /// Module, types and member: `["Foundation", "URLRequest", "httpMethod"]`.
    pub path: Vec<String>,
    /// `getter`, `setter`, `modify`, `init`, `deinit`, `metadata`,
    /// `descriptor`, `witness`, or empty for a plain function / variable.
    pub kind: &'static str,
}

impl SwiftSym {
    /// `Foundation.URLRequest.httpMethod.setter`
    pub fn dotted(&self) -> String {
        let mut s = self.path.join(".");
        if !self.kind.is_empty() {
            s.push('.');
            s.push_str(self.kind);
        }
        s
    }
}

/// Standard-library type substitutions (`$sSS…` is `Swift.String`).
fn swift_std(c: u8) -> Option<&'static str> {
    Some(match c {
        b'S' => "String",
        b'i' => "Int",
        b'u' => "UInt",
        b'b' => "Bool",
        b'd' => "Double",
        b'f' => "Float",
        b'a' => "Array",
        b'D' => "Dictionary",
        b'h' => "Set",
        b'q' => "Optional",
        b's' => "Substring",
        b'J' => "Character",
        b'p' => "UnsafeMutablePointer",
        b'P' => "UnsafePointer",
        b'v' => "UnsafeMutableRawPointer",
        b'V' => "UnsafeRawPointer",
        b'r' => "UnsafeBufferPointer",
        b'R' => "UnsafeRawBufferPointer",
        _ => return None,
    })
}

/// Read a mangled Swift symbol (`$s…`, with or without the Mach-O `_`) into
/// its module/type/member path and what kind of entity it is. Not a full
/// demangler: it reads the nominal context and the member name, which is
/// what a reader needs to recognise a call; `None` when even the first name
/// cannot be read.
pub fn swift_symbol(sym: &str) -> Option<SwiftSym> {
    let s = sym.strip_prefix('_').unwrap_or(sym);
    let s = s.strip_prefix("$s").or_else(|| s.strip_prefix("$S"))?;
    let b = s.as_bytes();
    let mut i = 0;
    let mut path: Vec<String> = Vec::new();
    // Context start: the Swift module (`s`), an Objective-C import (`So`),
    // or a standard-library type (`SS`, `Si`, …).
    if b.first() == Some(&b's') && b.get(1).is_some_and(u8::is_ascii_digit) {
        path.push("Swift".into());
        i = 1;
    } else if s.starts_with("So") {
        i = 2;
    } else if b.first() == Some(&b'S')
        && let Some(t) = b.get(1).copied().and_then(swift_std)
    {
        path.push(t.into());
        i = 2;
    }
    while i < b.len() && path.len() < 8 {
        if !b[i].is_ascii_digit() {
            break;
        }
        let st = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let n: usize = s[st..i].parse().ok()?;
        // `0…`: an identifier built from word substitutions — stop here.
        if n == 0 || i + n > b.len() {
            break;
        }
        let first = path.is_empty();
        path.push(s[i..i + n].to_string());
        i += n;
        // The first name is the module: the type follows directly.
        if first && b.get(i).is_some_and(u8::is_ascii_digit) {
            continue;
        }
        if i < b.len() && matches!(b[i], b'V' | b'C' | b'O' | b'P' | b'E') {
            i += 1; // a nominal type; more names may follow
        } else {
            break; // the member name; its signature follows
        }
    }
    if path.is_empty() {
        return None;
    }
    let t = s.trim_end_matches('Z'); // static members
    let kind = if t.ends_with("Ma") {
        "metadata"
    } else if ["Mn", "MN", "Mf", "MD", "Mp", "Mm", "Tq"]
        .iter()
        .any(|x| t.ends_with(x))
    {
        "descriptor"
    } else if ["Wp", "WP", "Mc", "Wl", "WL"]
        .iter()
        .any(|x| t.ends_with(x))
    {
        "witness"
    } else if t.ends_with("vg") {
        "getter"
    } else if t.ends_with("vs") {
        "setter"
    } else if t.ends_with("vM") || t.ends_with("vr") {
        "modify"
    } else if t.ends_with("fC") || t.ends_with("fc") {
        "init"
    } else if t.ends_with("fD") || t.ends_with("fd") {
        "deinit"
    } else {
        ""
    };
    Some(SwiftSym { path, kind })
}

/// One Objective-C method implemented in the image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Method {
    /// `-[Greeter greetTimes:into:]`
    pub name: String,
    /// The runtime type encoding (`v32@0:8q16@24`), when readable.
    pub types: Option<String>,
}

impl Method {
    /// The selector (`greetTimes:into:`).
    pub fn selector(&self) -> &str {
        self.name
            .split_once(' ')
            .map_or("", |(_, s)| s.trim_end_matches(']'))
    }
}

/// Most method implementations [`Names::methods`] collects (a bound on work
/// and memory for hostile files; real apps have tens of thousands).
const MAX_METHODS: usize = 1 << 20;
/// Most entries read from one method list.
const MAX_LIST: u32 = 1 << 16;

impl Names<'_> {
    /// Every Objective-C method implemented in this image, by the address of
    /// its code: `0x100004a20 → "-[TGChatController sendMessage:]"`
    /// (`+[…]` for class methods; categories as `-[Class(Category) sel]`).
    /// Names survive stripping — they are runtime metadata, not symbols.
    /// Read from `__objc_classlist` (classes and their metaclasses) and
    /// `__objc_catlist`; both the pointer and the relative (12-byte) method
    /// list encodings. Empty for non-Mach-O files.
    pub fn methods(&self) -> std::collections::HashMap<u64, Method> {
        let mut out = std::collections::HashMap::new();
        if !matches!(self.img.format, Format::Macho | Format::MachoFat) {
            return out;
        }
        let lists = |suffix: &str| -> Vec<(u64, u64)> {
            self.img
                .sections
                .iter()
                .filter(|s| s.name.rsplit(',').next() == Some(suffix))
                .map(|s| (s.vaddr.0, s.vsize))
                .collect()
        };
        for (start, size) in lists("__objc_classlist") {
            for i in 0..(size / 8).min(MAX_METHODS as u64) {
                let Some(Ptr::Rebase(cls)) = self.ptr(start + i * 8) else {
                    continue;
                };
                let Some(name) = self.class_name_at(cls) else {
                    continue;
                };
                if let Some(ml) = self.ro_methods(cls) {
                    self.method_list(ml, '-', &name, &mut out);
                }
                // The metaclass (`isa`) holds the class methods.
                if let Some(Ptr::Rebase(meta)) = self.ptr(cls)
                    && let Some(ml) = self.ro_methods(meta)
                {
                    self.method_list(ml, '+', &name, &mut out);
                }
            }
        }
        for (start, size) in lists("__objc_catlist") {
            for i in 0..(size / 8).min(MAX_METHODS as u64) {
                let Some(Ptr::Rebase(cat)) = self.ptr(start + i * 8) else {
                    continue;
                };
                let cat_name = match self.ptr(cat) {
                    Some(Ptr::Rebase(n)) => self.cstr(n),
                    _ => None,
                };
                let class = match self.ptr(cat + 8) {
                    Some(Ptr::Rebase(c)) => self.class_name_at(c),
                    Some(Ptr::Bind(n)) => Some(clean_class(&n)),
                    None => None,
                };
                let Some(class) = class else { continue };
                let label = match cat_name {
                    Some(c) => format!("{class}({c})"),
                    None => class,
                };
                for (off, kind) in [(0x10, '-'), (0x18, '+')] {
                    if let Some(Ptr::Rebase(ml)) = self.ptr(cat + off) {
                        self.method_list(ml, kind, &label, &mut out);
                    }
                }
            }
        }
        out
    }

    /// The base method list of a class object (`class_ro_t.baseMethods`).
    fn ro_methods(&self, cls: u64) -> Option<u64> {
        let Ptr::Rebase(data) = self.ptr(cls.checked_add(0x20)?)? else {
            return None;
        };
        match self.ptr((data & !7).checked_add(0x20)?)? {
            Ptr::Rebase(ml) => Some(ml),
            Ptr::Bind(_) => None,
        }
    }

    fn method_list(
        &self,
        ml: u64,
        kind: char,
        class: &str,
        out: &mut std::collections::HashMap<u64, Method>,
    ) {
        let (Some(flags), Some(count)) =
            (self.u32(ml), ml.checked_add(4).and_then(|a| self.u32(a)))
        else {
            return;
        };
        let relative = flags & 0x8000_0000 != 0;
        let entsize = u64::from(flags & 0xfffc);
        let min = if relative { 12 } else { 24 };
        if entsize < min {
            return;
        }
        for i in 0..u64::from(count.min(MAX_LIST)) {
            if out.len() >= MAX_METHODS {
                return;
            }
            let Some(e) = ml.checked_add(8 + i * entsize) else {
                return;
            };
            let (sel, types, imp) = if relative {
                // { int32 name (→ selref), int32 types, int32 imp }, each
                // relative to its own field.
                let rel = |field: u64| -> Option<u64> {
                    let d = self.u32(field)? as i32;
                    field.checked_add_signed(i64::from(d))
                };
                let Some(selref) = rel(e) else { continue };
                let sel = match self.ptr(selref) {
                    Some(Ptr::Rebase(s)) => self.cstr(s),
                    // Uniqued selectors (shared cache): the name itself.
                    _ => self.cstr(selref),
                };
                let types = e.checked_add(4).and_then(rel).and_then(|t| self.cstr(t));
                (sel, types, e.checked_add(8).and_then(rel))
            } else {
                let sel = match self.ptr(e) {
                    Some(Ptr::Rebase(s)) => self.cstr(s),
                    _ => None,
                };
                let types = match e.checked_add(8).and_then(|a| self.ptr(a)) {
                    Some(Ptr::Rebase(t)) => self.cstr(t),
                    _ => None,
                };
                let imp = match e.checked_add(16).and_then(|a| self.ptr(a)) {
                    Some(Ptr::Rebase(a)) => Some(a),
                    _ => None,
                };
                (sel, types, imp)
            };
            if let (Some(sel), Some(imp)) = (sel, imp)
                && imp != 0
            {
                out.entry(imp & !1).or_insert_with(|| Method {
                    name: format!("{kind}[{class} {sel}]"),
                    types,
                });
            }
        }
    }
}

/// Most pointer slots [`Names::fixup_slots`] collects (bounds work on
/// hostile files; Telegram has ~1.5 M).
const MAX_FIXUPS: usize = 1 << 23;

impl Names<'_> {
    /// Every pointer slot the loader would fix up, by virtual address, sorted:
    /// the walk of each page's `LC_DYLD_CHAINED_FIXUPS` chain, or the bind
    /// slots of an older `LC_DYLD_INFO` file plus the import pointer slots.
    /// On disk a chained slot holds an *encoded* rebase or bind, not the
    /// address; an emulator must read it through [`Names::ptr`].
    pub fn fixup_slots(&self) -> Vec<u64> {
        let mut out: Vec<u64> = Vec::new();
        if self.chained.is_some() {
            walk_chains(self.img, &mut out);
        }
        out.extend(self.binds.keys().copied());
        out.extend(self.img.import_slots.keys().copied());
        out.sort_unstable();
        out.dedup();
        out
    }
}

/// Walk every chain of `dyld_chained_starts_in_image` into `out` (VAs).
fn walk_chains(img: &Image, out: &mut Vec<u64>) -> Option<()> {
    let b = img.bytes();
    let magic = u32_at(b, 0)?;
    let hdr = match magic {
        0xfeed_facf => 32,
        _ => return None, // chained fixups on 64-bit images only
    };
    let ncmds = u32_at(b, 16)?;
    let mut o = hdr;
    let mut data = None;
    for _ in 0..ncmds.min(4096) {
        let cmd = u32_at(b, o)?;
        let size = u32_at(b, o + 4)? as usize;
        if size < 8 {
            return None;
        }
        if cmd == LC_DYLD_CHAINED_FIXUPS {
            data = Some(u32_at(b, o + 8)? as usize);
            break;
        }
        o = o.checked_add(size)?;
    }
    let data = data?;
    let starts = data.checked_add(u32_at(b, data + 4)? as usize)?;
    let segs = u32_at(b, starts)?;
    for i in 0..segs.min(64) as usize {
        let so = u32_at(b, starts + 4 + i * 4)? as usize;
        if so == 0 {
            continue;
        }
        let seg = starts.checked_add(so)?;
        // dyld_chained_starts_in_segment: size u32, page_size u16,
        // pointer_format u16, segment_offset u64, max_valid_pointer u32,
        // page_count u16, page_start[page_count] u16.
        let page_size = u64::from(u16_at(b, seg + 4)?);
        let format = u16_at(b, seg + 6)?;
        let seg_off = u64_at(b, seg + 8)?;
        let pages = u16_at(b, seg + 20)?;
        // Stride of `next` and its bits (ARM64E formats: 8 bytes, 11 bits;
        // the 64-bit formats: 4 bytes, 12 bits).
        let (stride, next_mask) = match format {
            1 | 9 | 12 => (8u64, 0x7ffu64),
            2 | 6 => (4, 0xfff),
            _ => continue,
        };
        for p in 0..u64::from(pages) {
            let ps = u16_at(b, seg + 22 + (p as usize) * 2)?;
            if ps == 0xffff || ps & 0x8000 != 0 {
                continue; // no fixups on this page (or a 32-bit multi-start)
            }
            let mut va = img
                .image_base
                .checked_add(seg_off)?
                .checked_add(p * page_size)?
                .checked_add(u64::from(ps))?;
            for _ in 0..(page_size / 4 + 1) {
                if out.len() >= MAX_FIXUPS {
                    return Some(());
                }
                let Some(off) = img.va_to_offset(va).and_then(|x| usize::try_from(x).ok()) else {
                    break;
                };
                let Some(v) = u64_at(b, off) else { break };
                out.push(va);
                let next = (v >> 51) & next_mask;
                if next == 0 {
                    break;
                }
                va = va.checked_add(next * stride)?;
            }
        }
    }
    Some(())
}

/// `_OBJC_CLASS_$_NSDate` → `NSDate`.
fn clean_class(raw: &str) -> String {
    let n = raw
        .trim_start_matches("_OBJC_CLASS_$_")
        .trim_start_matches("_OBJC_METACLASS_$_");
    swift_class_name(n)
}

fn sleb(b: &[u8], o: &mut usize) -> Option<i64> {
    let mut r: i64 = 0;
    let mut shift = 0;
    loop {
        let c = *b.get(*o)?;
        *o += 1;
        if shift < 64 {
            r |= i64::from(c & 0x7f) << shift;
        }
        shift += 7;
        if c & 0x80 == 0 {
            if shift < 64 && c & 0x40 != 0 {
                r |= -1i64 << shift;
            }
            return Some(r);
        }
        if shift > 70 {
            return None;
        }
    }
}

fn uleb(b: &[u8], o: &mut usize) -> Option<u64> {
    let mut r: u64 = 0;
    let mut shift = 0;
    loop {
        let c = *b.get(*o)?;
        *o += 1;
        if shift < 64 {
            r |= u64::from(c & 0x7f) << shift;
        }
        shift += 7;
        if c & 0x80 == 0 {
            return Some(r);
        }
        if shift > 70 {
            return None;
        }
    }
}

/// Decode `LC_DYLD_INFO` bind + weak-bind opcodes into slot → symbol.
fn parse_binds(b: &[u8]) -> std::collections::HashMap<u64, String> {
    let mut out = std::collections::HashMap::new();
    let Some(magic) = u32_at(b, 0) else {
        return out;
    };
    if magic != 0xfeed_facf {
        return out;
    }
    let Some(ncmds) = u32_at(b, 16) else {
        return out;
    };
    let mut segs: Vec<u64> = Vec::new();
    let mut tables: Vec<(usize, usize)> = Vec::new();
    let mut o = 32usize;
    for _ in 0..ncmds.min(4096) {
        let (Some(cmd), Some(size)) = (u32_at(b, o), u32_at(b, o + 4)) else {
            break;
        };
        match cmd {
            LC_SEGMENT_64 => segs.push(u64_at(b, o + 24).unwrap_or(0)),
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                for k in [16usize, 24] {
                    if let (Some(off), Some(sz)) = (u32_at(b, o + k), u32_at(b, o + k + 4)) {
                        tables.push((off as usize, sz as usize));
                    }
                }
            }
            _ => {}
        }
        if size < 8 {
            break;
        }
        o += size as usize;
    }
    for (off, size) in tables {
        let Some(ops) = b.get(off..off.saturating_add(size)) else {
            continue;
        };
        let (mut p, mut sym, mut addr) = (0usize, String::new(), 0u64);
        let bind = |addr: u64, sym: &str, out: &mut std::collections::HashMap<u64, String>| {
            if out.len() < MAX_BINDS && !sym.is_empty() {
                out.insert(addr, sym.to_string());
            }
        };
        while p < ops.len() {
            let byte = ops[p];
            p += 1;
            let (op, imm) = (byte & 0xf0, u64::from(byte & 0x0f));
            match op {
                0x00 => {
                    // DONE ends one record group (weak/lazy tables), not the stream.
                }
                0x10 | 0x30 | 0x50 => {}
                0x20 => {
                    if uleb(ops, &mut p).is_none() {
                        break;
                    }
                }
                0x40 => {
                    let Some(end) = ops[p..].iter().position(|&c| c == 0) else {
                        break;
                    };
                    sym = String::from_utf8_lossy(&ops[p..p + end]).into_owned();
                    p += end + 1;
                }
                0x60 => {
                    if sleb(ops, &mut p).is_none() {
                        break;
                    }
                }
                0x70 => {
                    let Some(off) = uleb(ops, &mut p) else { break };
                    let base = segs.get(imm as usize).copied().unwrap_or(0);
                    addr = base.wrapping_add(off);
                }
                0x80 => {
                    let Some(d) = uleb(ops, &mut p) else { break };
                    addr = addr.wrapping_add(d);
                }
                0x90 => {
                    bind(addr, &sym, &mut out);
                    addr = addr.wrapping_add(8);
                }
                0xa0 => {
                    bind(addr, &sym, &mut out);
                    let Some(d) = uleb(ops, &mut p) else { break };
                    addr = addr.wrapping_add(d).wrapping_add(8);
                }
                0xb0 => {
                    bind(addr, &sym, &mut out);
                    addr = addr.wrapping_add(imm * 8 + 8);
                }
                0xc0 => {
                    let (Some(n), Some(skip)) = (uleb(ops, &mut p), uleb(ops, &mut p)) else {
                        break;
                    };
                    for _ in 0..n.min(1 << 20) {
                        bind(addr, &sym, &mut out);
                        addr = addr.wrapping_add(skip).wrapping_add(8);
                    }
                }
                _ => break, // threaded binds etc.: not used by these files
            }
        }
    }
    out
}

fn parse_chained(b: &[u8]) -> Option<Chained> {
    let magic = u32_at(b, 0)?;
    let hdr = match magic {
        0xfeed_facf => 32,
        0xfeed_face => 28,
        _ => return None,
    };
    let ncmds = u32_at(b, 16)?;
    let mut o = hdr;
    for _ in 0..ncmds.min(4096) {
        let cmd = u32_at(b, o)?;
        let size = u32_at(b, o + 4)? as usize;
        if size < 8 {
            return None;
        }
        if cmd == LC_DYLD_CHAINED_FIXUPS {
            let data = u32_at(b, o + 8)? as usize;
            let starts = data.checked_add(u32_at(b, data + 4)? as usize)?;
            let imports_off = data.checked_add(u32_at(b, data + 8)? as usize)?;
            let symbols_off = data.checked_add(u32_at(b, data + 12)? as usize)?;
            let imports_count = u32_at(b, data + 16)?;
            let imports_format = u32_at(b, data + 20)?;
            let segs = u32_at(b, starts)?;
            let mut format = 0;
            for i in 0..segs.min(64) as usize {
                let so = u32_at(b, starts + 4 + i * 4)? as usize;
                if so == 0 {
                    continue;
                }
                // dyld_chained_starts_in_segment: size u32, page_size u16, pointer_format u16
                format = u16_at(b, starts.checked_add(so)? + 6)?;
                if format != 0 {
                    break;
                }
            }
            return Some(Chained {
                format,
                imports_off,
                imports_count,
                imports_format,
                symbols_off,
            });
        }
        o = o.checked_add(size)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn swift_names() {
        assert_eq!(
            swift_class_name("_TtC14WAAppKitBridge16MacPluginManager"),
            "WAAppKitBridge.MacPluginManager"
        );
        assert_eq!(swift_class_name("NSObject"), "NSObject");
        assert_eq!(swift_class_name("_TtC3Foo"), "Foo");
        assert_eq!(clean_class("_OBJC_CLASS_$_NSDate"), "NSDate");
    }

    #[test]
    fn swift_symbols_read_as_paths() {
        let d = |s: &str| swift_symbol(s).map(|x| x.dotted());
        assert_eq!(
            d("_$s10Foundation10URLRequestV10httpMethodSSSgvs").as_deref(),
            Some("Foundation.URLRequest.httpMethod.setter")
        );
        assert_eq!(
            d("_$s10Foundation11JSONDecoderCACycfc").as_deref(),
            Some("Foundation.JSONDecoder.init")
        );
        assert_eq!(
            d("_$s10Foundation10URLRequestVMa").as_deref(),
            Some("Foundation.URLRequest.metadata")
        );
        assert_eq!(
            d("_$s10Foundation12CharacterSetV11whitespacesACvgZ").as_deref(),
            Some("Foundation.CharacterSet.whitespaces.getter")
        );
        assert_eq!(
            d("_$s10Foundation10URLRequestV8setValue_18forHTTPHeaderFieldySSSg_SStF").as_deref(),
            Some("Foundation.URLRequest.setValue")
        );
        assert_eq!(d("$sSS5countSivg").as_deref(), Some("String.count.getter"));
        assert_eq!(
            d("$ss27_allocateUninitializedArrayySayxG_BptBwlF").as_deref(),
            Some("Swift._allocateUninitializedArray")
        );
        assert_eq!(d("_objc_msgSend"), None);
        assert_eq!(d("_$s"), None);
    }

    #[test]
    fn bounded_reads() {
        let b = [b'h', b'i', 0, 1, 2];
        assert_eq!(cstr_at(&b, 0).as_deref(), Some("hi"));
        assert_eq!(cstr_at(&b, 9), None);
        assert_eq!(u64_at(&b, 0), None);
        assert!(parse_chained(&[0u8; 8]).is_none());
        assert!(parse_binds(&[0u8; 8]).is_empty());
        let mut p = 0;
        assert_eq!(uleb(&[0xe5, 0x8e, 0x26], &mut p), Some(624_485));
        let mut p = 0;
        assert_eq!(sleb(&[0x7f], &mut p), Some(-1));
    }
}
