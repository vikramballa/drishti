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
