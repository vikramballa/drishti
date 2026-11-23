//! A small, bounds-checked Dalvik (`.dex`) reader for finding the code behind
//! a feature in an Android app without decompiling all of it: every class,
//! the methods and fields it declares, and — by walking each method's
//! bytecode for `const-string` — which method uses which string literal
//! (analytics event names, setting keys, experiment names survive
//! obfuscation, so a string is often the best handle on obfuscated code).
//!
//! Only the structures needed for that are parsed. Malformed input yields
//! fewer results, never a panic.

/// A class declared in the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexClass {
    /// Java name (`com.example.Feed`).
    pub name: String,
    pub methods: Vec<String>,
    pub fields: Vec<String>,
    /// How many instructions in this file call each method (parallel to
    /// `methods`; overloads summed).
    pub method_uses: Vec<u32>,
    /// How many instructions read or write each field (parallel to `fields`).
    pub field_uses: Vec<u32>,
}

/// One instruction that uses a field or method.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DexRef {
    /// Class and method containing the instruction.
    pub class: String,
    pub method: String,
    /// `read`, `write` or `call`.
    pub access: &'static str,
}

/// A string literal and the method that loads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DexStringUse {
    pub string: String,
    pub class: String,
    pub method: String,
}

#[derive(Debug, Default)]
pub struct DexScan {
    pub classes: Vec<DexClass>,
    pub string_uses: Vec<DexStringUse>,
    /// Bytecode that could not be fully walked (unknown layout).
    pub skipped_methods: usize,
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
fn uleb(b: &[u8], o: &mut usize) -> Option<u32> {
    let mut r: u32 = 0;
    for i in 0..5 {
        let c = *b.get(*o)?;
        *o += 1;
        r |= u32::from(c & 0x7f) << (7 * i);
        if c & 0x80 == 0 {
            return Some(r);
        }
    }
    None
}

/// `Lcom/example/Feed$Item;` → `com.example.Feed$Item`.
pub fn java_name(desc: &str) -> String {
    let d = desc.strip_prefix('L').unwrap_or(desc);
    d.strip_suffix(';').unwrap_or(d).replace('/', ".")
}

struct Dex<'a> {
    b: &'a [u8],
    string_ids: (usize, usize),
    type_ids: (usize, usize),
    field_ids: (usize, usize),
    method_ids: (usize, usize),
    class_defs: (usize, usize),
}

impl<'a> Dex<'a> {
    fn parse(b: &'a [u8]) -> Option<Self> {
        if !b.starts_with(b"dex\n") || b.len() < 0x70 {
            return None;
        }
        let pair = |o: usize| -> Option<(usize, usize)> {
            Some((u32_at(b, o)? as usize, u32_at(b, o + 4)? as usize))
        };
        let (sn, so) = pair(0x38)?;
        let (tn, to) = pair(0x40)?;
        let (fnn, fo) = pair(0x50)?;
        let (mn, mo) = pair(0x58)?;
        let (cn, co) = pair(0x60)?;
        Some(Dex {
            b,
            string_ids: (so, sn),
            type_ids: (to, tn),
            field_ids: (fo, fnn),
            method_ids: (mo, mn),
            class_defs: (co, cn),
        })
    }

    fn string(&self, i: usize) -> Option<String> {
        if i >= self.string_ids.1 {
            return None;
        }
        let mut o = u32_at(self.b, self.string_ids.0.checked_add(i * 4)?)? as usize;
        let _utf16_len = uleb(self.b, &mut o)?;
        let rest = self.b.get(o..)?;
        let end = rest.iter().take(4096).position(|&c| c == 0)?;
        // MUTF-8: close enough to UTF-8 for names and literals.
        Some(String::from_utf8_lossy(&rest[..end]).into_owned())
    }

    fn type_name(&self, i: usize) -> Option<String> {
        if i >= self.type_ids.1 {
            return None;
        }
        let s = u32_at(self.b, self.type_ids.0.checked_add(i * 4)?)? as usize;
        self.string(s).map(|d| java_name(&d))
    }

    fn method_name(&self, i: usize) -> Option<String> {
        if i >= self.method_ids.1 {
            return None;
        }
        let o = self.method_ids.0.checked_add(i * 8)?;
        self.string(u32_at(self.b, o + 4)? as usize)
    }

    /// (class, name) of a field or method id table entry.
    fn member(&self, table: (usize, usize), i: usize) -> Option<(String, String)> {
        if i >= table.1 {
            return None;
        }
        let o = table.0.checked_add(i * 8)?;
        let class = self.type_name(usize::from(u16_at(self.b, o)?))?;
        let name = self.string(u32_at(self.b, o + 4)? as usize)?;
        Some((class, name))
    }

    fn field_name(&self, i: usize) -> Option<String> {
        if i >= self.field_ids.1 {
            return None;
        }
        let o = self.field_ids.0.checked_add(i * 8)?;
        self.string(u32_at(self.b, o + 4)? as usize)
    }
}

/// Code units of the instruction starting with `op`, or `None` if unknown.
fn insn_units(op: u8) -> Option<usize> {
    Some(match op {
        0x00..=0x01 | 0x04 | 0x07 | 0x0a..=0x12 | 0x1d | 0x1e | 0x21 | 0x27 | 0x28 => 1,
        0x02 | 0x05 | 0x08 | 0x13 | 0x15 | 0x16 | 0x19 | 0x1a | 0x1c | 0x1f | 0x20 | 0x22
        | 0x23 | 0x29 => 2,
        0x03 | 0x06 | 0x09 | 0x14 | 0x17 | 0x1b | 0x24..=0x26 | 0x2a..=0x2c => 3,
        0x18 => 5,
        0x2d..=0x31 => 2,
        0x32..=0x3d => 2,
        0x3e..=0x43 => 1,
        0x44..=0x51 => 2,
        0x52..=0x5f => 2,
        0x60..=0x6d => 2,
        0x6e..=0x72 => 3,
        0x73 => 1,
        0x74..=0x78 => 3,
        0x79 | 0x7a => 1,
        0x7b..=0x8f => 1,
        0x90..=0xaf => 2,
        0xb0..=0xcf => 1,
        0xd0..=0xe2 => 2,
        0xe3..=0xf9 => 1,
        0xfa | 0xfb => 4,
        0xfc | 0xfd => 3,
        0xfe | 0xff => 2,
    })
}

/// What one instruction refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    Str(u32),
    Read(u32),
    Write(u32),
    Call(u32),
}

/// String indices loaded by `const-string` in a method's bytecode.
#[cfg(test)]
fn const_strings(b: &[u8], code_off: usize, out: &mut Vec<u32>) -> bool {
    walk_code(b, code_off, &mut |u| {
        if let Use::Str(i) = u {
            out.push(i);
        }
    })
}

/// Visit the strings, fields and methods a method's bytecode refers to.
/// Returns false when the code could not be fully walked.
fn walk_code(b: &[u8], code_off: usize, visit: &mut dyn FnMut(Use)) -> bool {
    let Some(n) = u32_at(b, code_off + 12) else {
        return false;
    };
    let start = code_off + 16;
    let n = n as usize;
    if n > 1 << 22 {
        return false;
    }
    let mut pc = 0usize;
    while pc < n {
        let Some(unit) = u16_at(b, start + pc * 2) else {
            return false;
        };
        let op = (unit & 0xff) as u8;
        if op == 0x00 && unit != 0 {
            // Payload pseudo-instructions inside the code array.
            let size = u16_at(b, start + pc * 2 + 2).unwrap_or(0) as usize;
            let units = match unit {
                0x0100 => size * 2 + 4,
                0x0200 => size * 4 + 2,
                0x0300 => {
                    let w = size;
                    let cnt = u32_at(b, start + pc * 2 + 4).unwrap_or(0) as usize;
                    cnt.saturating_mul(w).div_ceil(2) + 4
                }
                _ => return false,
            };
            pc += units;
            continue;
        }
        let idx16 = || u16_at(b, start + pc * 2 + 2).map(u32::from);
        let u = match op {
            0x1a => idx16().map(Use::Str),
            0x1b => u32_at(b, start + pc * 2 + 2).map(Use::Str),
            // iget*, sget*
            0x52..=0x58 | 0x60..=0x66 => idx16().map(Use::Read),
            // iput*, sput*
            0x59..=0x5f | 0x67..=0x6d => idx16().map(Use::Write),
            // invoke-*, invoke-*/range
            0x6e..=0x72 | 0x74..=0x78 => idx16().map(Use::Call),
            _ => None,
        };
        if let Some(u) = u {
            visit(u);
        }
        let Some(u) = insn_units(op) else {
            return false;
        };
        pc += u;
    }
    true
}

/// Every method the `.dex` refers to (its own and the platform's), as
/// (class, name) — the method-id table. `keep` filters, keeping memory small
/// (e.g. only `android.webkit.` calls).
pub fn method_refs(b: &[u8], keep: &mut dyn FnMut(&str, &str) -> bool) -> Vec<(String, String)> {
    let Some(d) = Dex::parse(b) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for i in 0..d.method_ids.1.min(1 << 22) {
        if let Some((c, n)) = d.member(d.method_ids, i)
            && keep(&c, &n)
        {
            out.push((c, n));
        }
    }
    out
}

/// Scan one `.dex` file. `keep` decides which string literals are worth
/// recording (the caller usually filters by keyword, keeping memory small).
pub fn scan(b: &[u8], keep: &mut dyn FnMut(&str) -> bool) -> DexScan {
    let mut out = DexScan::default();
    let Some(d) = Dex::parse(b) else {
        return out;
    };
    let mut kept: std::collections::HashMap<u32, Option<String>> = Default::default();
    let mut idx = Vec::new();
    let mut m_uses = vec![0u32; d.method_ids.1.min(1 << 20)];
    let mut f_uses = vec![0u32; d.field_ids.1.min(1 << 20)];
    // Member ids per class, to fill in the use counts at the end.
    let mut ids: Vec<(Vec<u32>, Vec<u32>)> = Vec::new();
    for c in 0..d.class_defs.1.min(1 << 20) {
        let Some(co) = d.class_defs.0.checked_add(c * 32) else {
            break;
        };
        let Some(ci) = u32_at(b, co) else { break };
        let name = d.type_name(ci as usize).unwrap_or_default();
        let mut cls = DexClass {
            name,
            methods: Vec::new(),
            fields: Vec::new(),
            method_uses: Vec::new(),
            field_uses: Vec::new(),
        };
        let (mut cm, mut cf): (Vec<u32>, Vec<u32>) = (Vec::new(), Vec::new());
        let data = u32_at(b, co + 24).unwrap_or(0) as usize;
        if data != 0 {
            let mut o = data;
            let (Some(sf), Some(inf), Some(dm), Some(vm)) = (
                uleb(b, &mut o),
                uleb(b, &mut o),
                uleb(b, &mut o),
                uleb(b, &mut o),
            ) else {
                out.classes.push(cls);
                ids.push((cm, cf));
                continue;
            };
            let mut ok = true;
            for count in [sf, inf] {
                let mut fi = 0u32;
                for _ in 0..count.min(1 << 16) {
                    let (Some(diff), Some(_acc)) = (uleb(b, &mut o), uleb(b, &mut o)) else {
                        ok = false;
                        break;
                    };
                    fi = fi.wrapping_add(diff);
                    if let Some(n) = d.field_name(fi as usize) {
                        cls.fields.push(n);
                        cf.push(fi);
                    }
                }
            }
            if ok {
                for count in [dm, vm] {
                    let mut mi = 0u32;
                    for _ in 0..count.min(1 << 16) {
                        let (Some(diff), Some(_acc), Some(code)) =
                            (uleb(b, &mut o), uleb(b, &mut o), uleb(b, &mut o))
                        else {
                            break;
                        };
                        mi = mi.wrapping_add(diff);
                        let mname = d.method_name(mi as usize).unwrap_or_default();
                        if code != 0 {
                            idx.clear();
                            let ok = walk_code(b, code as usize, &mut |u| match u {
                                Use::Str(i) => idx.push(i),
                                Use::Call(i) => {
                                    if let Some(c) = m_uses.get_mut(i as usize) {
                                        *c = c.saturating_add(1);
                                    }
                                }
                                Use::Read(i) | Use::Write(i) => {
                                    if let Some(c) = f_uses.get_mut(i as usize) {
                                        *c = c.saturating_add(1);
                                    }
                                }
                            });
                            if !ok {
                                out.skipped_methods += 1;
                            }
                            for &si in &idx {
                                let s = kept
                                    .entry(si)
                                    .or_insert_with(|| d.string(si as usize).filter(|s| keep(s)));
                                if let Some(s) = s {
                                    out.string_uses.push(DexStringUse {
                                        string: s.clone(),
                                        class: cls.name.clone(),
                                        method: mname.clone(),
                                    });
                                }
                            }
                        }
                        match cls.methods.iter().position(|m| *m == mname) {
                            Some(p) => cm.push(p as u32),
                            None => {
                                cls.methods.push(mname);
                                cm.push((cls.methods.len() - 1) as u32);
                            }
                        }
                        cm.push(mi);
                    }
                }
            }
        }
        out.classes.push(cls);
        ids.push((cm, cf));
    }
    // Fill in use counts now that every method has been walked.
    for (cls, (cm, cf)) in out.classes.iter_mut().zip(ids) {
        cls.method_uses = vec![0; cls.methods.len()];
        for &[slot, mi] in cm.as_chunks::<2>().0 {
            let (slot, mi) = (slot as usize, mi as usize);
            if let (Some(u), Some(n)) = (cls.method_uses.get_mut(slot), m_uses.get(mi)) {
                *u = u.saturating_add(*n);
            }
        }
        cls.field_uses = cf
            .iter()
            .map(|&fi| f_uses.get(fi as usize).copied().unwrap_or(0))
            .collect();
    }
    out.string_uses.dedup();
    out
}

/// Every instruction in the file that uses member `member` of class
/// `class` (a field read/write or a method call), with the method that
/// contains it. At most `cap` results.
pub fn refs_to(b: &[u8], class: &str, member: &str, cap: usize) -> Vec<DexRef> {
    let mut out = Vec::new();
    let Some(d) = Dex::parse(b) else {
        return out;
    };
    let pick = |table: (usize, usize)| -> std::collections::HashSet<u32> {
        (0..table.1.min(1 << 20))
            .filter(|&i| {
                d.member(table, i)
                    .is_some_and(|(c, n)| c == class && n == member)
            })
            .map(|i| i as u32)
            .collect()
    };
    let (fields, methods) = (pick(d.field_ids), pick(d.method_ids));
    if fields.is_empty() && methods.is_empty() {
        return out;
    }
    for c in 0..d.class_defs.1.min(1 << 20) {
        let Some(co) = d.class_defs.0.checked_add(c * 32) else {
            break;
        };
        let Some(ci) = u32_at(b, co) else { break };
        let data = u32_at(b, co + 24).unwrap_or(0) as usize;
        if data == 0 {
            continue;
        }
        let mut o = data;
        let (Some(sf), Some(inf), Some(dm), Some(vm)) = (
            uleb(b, &mut o),
            uleb(b, &mut o),
            uleb(b, &mut o),
            uleb(b, &mut o),
        ) else {
            continue;
        };
        let mut ok = true;
        for _ in 0..(sf.saturating_add(inf)).min(1 << 17) {
            if uleb(b, &mut o).is_none() || uleb(b, &mut o).is_none() {
                ok = false;
                break;
            }
        }
        if !ok {
            continue;
        }
        let cname = d.type_name(ci as usize).unwrap_or_default();
        for count in [dm, vm] {
            let mut mi = 0u32;
            for _ in 0..count.min(1 << 16) {
                let (Some(diff), Some(_acc), Some(code)) =
                    (uleb(b, &mut o), uleb(b, &mut o), uleb(b, &mut o))
                else {
                    break;
                };
                mi = mi.wrapping_add(diff);
                if code == 0 {
                    continue;
                }
                let mut acc: Vec<&'static str> = Vec::new();
                walk_code(b, code as usize, &mut |u| {
                    let a = match u {
                        Use::Read(i) if fields.contains(&i) => "read",
                        Use::Write(i) if fields.contains(&i) => "write",
                        Use::Call(i) if methods.contains(&i) => "call",
                        _ => return,
                    };
                    if !acc.contains(&a) {
                        acc.push(a);
                    }
                });
                if acc.is_empty() {
                    continue;
                }
                let mname = d.method_name(mi as usize).unwrap_or_default();
                for a in acc {
                    if out.len() >= cap {
                        return out;
                    }
                    out.push(DexRef {
                        class: cname.clone(),
                        method: mname.clone(),
                        access: a,
                    });
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(java_name("Lcom/a/Feed$Item;"), "com.a.Feed$Item");
        assert_eq!(java_name("I"), "I");
    }

    #[test]
    fn hostile_input_is_safe() {
        assert!(scan(b"not a dex", &mut |_| true).classes.is_empty());
        let mut b = b"dex\n035\0".to_vec();
        b.resize(0x70, 0xff);
        let s = scan(&b, &mut |_| true);
        assert!(s.classes.is_empty());
    }

    #[test]
    fn walks_const_string() {
        // code_item: regs, ins, outs, tries (u16) | debug (u32) | insns_size (u32) | insns
        let mut b = vec![0u8; 16];
        b[12..16].copy_from_slice(&5u32.to_le_bytes());
        // const-string v0, #7 ; const/4 ; return-void ; nop
        for u in [0x001a_u16, 7, 0x0012, 0x000e, 0x0000] {
            b.extend_from_slice(&u.to_le_bytes());
        }
        let mut out = Vec::new();
        assert!(const_strings(&b, 0, &mut out));
        assert_eq!(out, vec![7]);
    }
}
