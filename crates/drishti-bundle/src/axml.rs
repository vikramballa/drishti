//! Android binary XML (`AndroidManifest.xml` inside an APK). Every read is
//! bounds-checked; a damaged file yields fewer elements, never a panic.
//!
//! Format: a `RES_XML_TYPE` chunk holding a string pool, an optional
//! resource-id map (attribute name → `android:` attribute id, used when an
//! obfuscator blanks the names) and a stream of element start/end chunks.

/// One element, flattened in document order with its depth.
#[derive(Debug, Clone, PartialEq)]
pub struct Elem {
    pub depth: usize,
    pub name: String,
    /// (attribute name without namespace, value as text).
    pub attrs: Vec<(String, String)>,
}

impl Elem {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    pub fn flag(&self, name: &str) -> Option<bool> {
        match self.attr(name)? {
            "true" => Some(true),
            "false" => Some(false),
            _ => None,
        }
    }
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

/// `android:` attribute names by resource id (for blanked names).
fn android_attr(id: u32) -> Option<&'static str> {
    Some(match id {
        0x0101_0003 => "name",
        0x0101_0006 => "permission",
        0x0101_000f => "debuggable",
        0x0101_0010 => "exported",
        0x0101_001b => "label",
        0x0101_020c => "minSdkVersion",
        0x0101_0270 => "targetSdkVersion",
        0x0101_0280 => "allowBackup",
        0x0101_021b => "versionCode",
        0x0101_021c => "versionName",
        0x0101_04ec => "usesCleartextTraffic",
        0x0101_0527 => "networkSecurityConfig",
        0x0101_0018 => "authorities",
        0x0101_001e => "scheme",
        0x0101_0028 => "host",
        0x0101_0024 => "grantUriPermissions",
        _ => return None,
    })
}

struct Pool {
    strings: Vec<String>,
}

impl Pool {
    fn parse(b: &[u8], at: usize) -> Option<Pool> {
        let header = usize::from(u16_at(b, at + 2)?);
        let count = u32_at(b, at + 8)? as usize;
        let flags = u32_at(b, at + 16)?;
        let start = u32_at(b, at + 20)? as usize;
        let utf8 = flags & 0x100 != 0;
        let base = at.checked_add(start)?;
        let mut strings = Vec::with_capacity(count.min(1 << 16));
        for i in 0..count.min(1 << 20) {
            let off = u32_at(b, at + header + i * 4)? as usize;
            let o = base.checked_add(off)?;
            let s = if utf8 {
                utf8_str(b, o)
            } else {
                utf16_str(b, o)
            };
            strings.push(s.unwrap_or_default());
        }
        Some(Pool { strings })
    }
    fn get(&self, i: u32) -> Option<&str> {
        if i == u32::MAX {
            return None;
        }
        self.strings.get(i as usize).map(String::as_str)
    }
}

fn utf8_str(b: &[u8], mut o: usize) -> Option<String> {
    // UTF-16 length, then UTF-8 length, each 1 or 2 bytes.
    let skip = |b: &[u8], o: &mut usize| -> Option<usize> {
        let x = usize::from(*b.get(*o)?);
        *o += 1;
        if x & 0x80 != 0 {
            let y = usize::from(*b.get(*o)?);
            *o += 1;
            Some(((x & 0x7f) << 8) | y)
        } else {
            Some(x)
        }
    };
    skip(b, &mut o)?;
    let n = skip(b, &mut o)?;
    Some(String::from_utf8_lossy(b.get(o..o.checked_add(n)?)?).into_owned())
}

fn utf16_str(b: &[u8], mut o: usize) -> Option<String> {
    let mut n = usize::from(u16_at(b, o)?);
    o += 2;
    if n & 0x8000 != 0 {
        n = ((n & 0x7fff) << 16) | usize::from(u16_at(b, o)?);
        o += 2;
    }
    let units: Vec<u16> = (0..n.min(1 << 16))
        .map_while(|i| u16_at(b, o + i * 2))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

/// A typed attribute value as text.
fn value(pool: &Pool, raw: u32, ty: u8, data: u32) -> String {
    if let Some(s) = pool.get(raw) {
        return s.to_string();
    }
    match ty {
        0x03 => pool.get(data).unwrap_or("").to_string(),
        0x12 => (if data != 0 { "true" } else { "false" }).to_string(),
        0x10 => (data as i32).to_string(),
        0x11 => format!("0x{data:x}"),
        0x01 | 0x02 => format!("@0x{data:08x}"),
        _ => format!("0x{data:x}"),
    }
}

/// Parse a binary XML document into its elements. Returns `None` when the
/// bytes are not binary XML (e.g. a plain-text manifest).
pub fn parse(b: &[u8]) -> Option<Vec<Elem>> {
    if u16_at(b, 0)? != 0x0003 {
        return None;
    }
    let total = (u32_at(b, 4)? as usize).min(b.len());
    let mut o = usize::from(u16_at(b, 2)?);
    let mut pool: Option<Pool> = None;
    let mut res_ids: Vec<u32> = Vec::new();
    let mut out = Vec::new();
    let mut depth = 0usize;
    while o + 8 <= total && out.len() < 200_000 {
        let ty = u16_at(b, o)?;
        let header = usize::from(u16_at(b, o + 2)?);
        let size = u32_at(b, o + 4)? as usize;
        if size < 8 || o.checked_add(size)? > total {
            break;
        }
        match ty {
            0x0001 => pool = Pool::parse(b, o),
            0x0180 => {
                res_ids = (0..(size - header) / 4)
                    .map_while(|i| u32_at(b, o + header + i * 4))
                    .collect();
            }
            0x0102 => {
                let Some(p) = &pool else { break };
                let ext = o + header;
                let name = p.get(u32_at(b, ext + 4)?).unwrap_or("").to_string();
                let a_start = usize::from(u16_at(b, ext + 8)?);
                let a_size = usize::from(u16_at(b, ext + 10)?).max(20);
                let a_count = usize::from(u16_at(b, ext + 12)?);
                let mut attrs = Vec::new();
                for k in 0..a_count.min(256) {
                    let a = ext + a_start + k * a_size;
                    let (Some(nm), Some(raw), Some(dt), Some(data)) = (
                        u32_at(b, a + 4),
                        u32_at(b, a + 8),
                        b.get(a + 15).copied(),
                        u32_at(b, a + 16),
                    ) else {
                        break;
                    };
                    let mut key = p.get(nm).unwrap_or("").to_string();
                    if let Some(id) = res_ids.get(nm as usize)
                        && let Some(n) = android_attr(*id)
                        && (key.is_empty() || key.len() <= 2)
                    {
                        key = n.to_string();
                    }
                    attrs.push((key, value(p, raw, dt, data)));
                }
                out.push(Elem { depth, name, attrs });
                depth += 1;
            }
            0x0103 => depth = depth.saturating_sub(1),
            _ => {}
        }
        o += size;
    }
    Some(out)
}

/// Test helper: build a binary XML document from start/end events.
#[cfg(test)]
pub(crate) mod build {
    pub enum V<'a> {
        S(&'a str),
        B(bool),
        I(i32),
    }
    pub enum Ev<'a> {
        Start(&'a str, Vec<(&'a str, V<'a>)>),
        End,
    }

    fn chunk(ty: u16, header: u16, body: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(ty.to_le_bytes());
        v.extend(header.to_le_bytes());
        v.extend(((body.len() + 8) as u32).to_le_bytes());
        v.extend(body);
        v
    }

    pub fn doc(events: &[Ev]) -> Vec<u8> {
        let mut strs: Vec<String> = Vec::new();
        let id = |s: &str, strs: &mut Vec<String>| -> u32 {
            match strs.iter().position(|x| x == s) {
                Some(i) => i as u32,
                None => {
                    strs.push(s.to_string());
                    (strs.len() - 1) as u32
                }
            }
        };
        let mut elems = Vec::new();
        let mut stack = Vec::new();
        for e in events {
            match e {
                Ev::Start(name, attrs) => {
                    let n = id(name, &mut strs);
                    let mut a = Vec::new();
                    for (k, v) in attrs {
                        let kn = id(k, &mut strs);
                        let (raw, ty, data) = match v {
                            V::S(t) => {
                                let i = id(t, &mut strs);
                                (i, 0x03u8, i)
                            }
                            V::B(b) => (u32::MAX, 0x12, if *b { u32::MAX } else { 0 }),
                            V::I(x) => (u32::MAX, 0x10, *x as u32),
                        };
                        a.push((kn, raw, ty, data));
                    }
                    stack.push(n);
                    let mut v = Vec::new();
                    v.extend(1u32.to_le_bytes());
                    v.extend(u32::MAX.to_le_bytes());
                    v.extend(u32::MAX.to_le_bytes());
                    v.extend(n.to_le_bytes());
                    v.extend(20u16.to_le_bytes());
                    v.extend(20u16.to_le_bytes());
                    v.extend((a.len() as u16).to_le_bytes());
                    v.extend([0u8; 6]);
                    for (kn, raw, ty, data) in a {
                        v.extend(u32::MAX.to_le_bytes());
                        v.extend(kn.to_le_bytes());
                        v.extend(raw.to_le_bytes());
                        v.extend(8u16.to_le_bytes());
                        v.push(0);
                        v.push(ty);
                        v.extend(data.to_le_bytes());
                    }
                    elems.push(chunk(0x0102, 16, &v));
                }
                Ev::End => {
                    let n = stack.pop().unwrap_or(0);
                    let mut v = Vec::new();
                    v.extend(1u32.to_le_bytes());
                    v.extend(u32::MAX.to_le_bytes());
                    v.extend(u32::MAX.to_le_bytes());
                    v.extend(n.to_le_bytes());
                    elems.push(chunk(0x0103, 16, &v));
                }
            }
        }
        let mut data = Vec::new();
        let mut offs = Vec::new();
        for s in &strs {
            offs.push(data.len() as u32);
            data.push(s.len() as u8);
            data.push(s.len() as u8);
            data.extend(s.as_bytes());
            data.push(0);
        }
        while data.len() % 4 != 0 {
            data.push(0);
        }
        let mut pool = Vec::new();
        pool.extend((strs.len() as u32).to_le_bytes());
        pool.extend(0u32.to_le_bytes());
        pool.extend(0x100u32.to_le_bytes());
        pool.extend((28 + 4 * strs.len() as u32).to_le_bytes());
        pool.extend(0u32.to_le_bytes());
        for o in offs {
            pool.extend(o.to_le_bytes());
        }
        pool.extend(data);
        let mut body = chunk(0x0001, 28, &pool);
        for e in elems {
            body.extend(e);
        }
        let mut d = Vec::new();
        d.extend(0x0003u16.to_le_bytes());
        d.extend(8u16.to_le_bytes());
        d.extend(((body.len() + 8) as u32).to_le_bytes());
        d.extend(body);
        d
    }
}

#[cfg(test)]
mod tests {
    use super::build::{Ev, V, doc};
    use super::*;

    fn sample() -> Vec<u8> {
        doc(&[
            Ev::Start("manifest", vec![("package", V::S("a.b"))]),
            Ev::Start("application", vec![("debuggable", V::B(true))]),
            Ev::End,
            Ev::End,
        ])
    }

    #[test]
    fn parses_elements_and_typed_values() {
        let e = parse(&sample()).expect("binary xml");
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].name, "manifest");
        assert_eq!(e[0].attr("package"), Some("a.b"));
        assert_eq!(e[1].depth, 1);
        assert_eq!(e[1].flag("debuggable"), Some(true));
    }

    #[test]
    fn garbage_is_none_or_empty() {
        assert!(parse(b"<manifest/>").is_none());
        let mut s = sample();
        s.truncate(s.len() / 2);
        assert!(parse(&s).is_some_and(|e| e.len() <= 2));
    }
}
