//! Minimal, dependency-free property-list reader.
//!
//! Handles the two encodings that ship inside Apple app bundles: the Apple
//! binary plist (`bplist00`, the common on-device form) and the XML plist
//! (`<?xml …>`, common for `Info.plist` and entitlements on disk). Only the
//! value shapes that appear in bundle metadata are supported: booleans,
//! integers, reals, strings, data, arrays and dictionaries.
//!
//! Every offset is bounds-checked and recursion is depth-capped, so malformed
//! input yields `None`, never a panic. Nothing here executes input.

/// A property-list value. Dictionaries keep insertion order (they are small).
#[derive(Debug, Clone, PartialEq)]
pub enum Plist {
    Bool(bool),
    Int(i64),
    Real(f64),
    Str(String),
    Data(Vec<u8>),
    Array(Vec<Plist>),
    Dict(Vec<(String, Plist)>),
}

const MAX_DEPTH: usize = 32;

impl Plist {
    /// Parse either a binary or XML plist. Returns `None` on malformed input.
    pub fn parse(bytes: &[u8]) -> Option<Plist> {
        if bytes.starts_with(b"bplist00") {
            binary::parse(bytes)
        } else {
            // Skip a UTF-8 BOM / leading whitespace before sniffing.
            let s = std::str::from_utf8(bytes).ok()?;
            xml::parse(s)
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Plist::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Plist::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Plist]> {
        match self {
            Plist::Array(a) => Some(a),
            _ => None,
        }
    }

    /// Dictionary lookup (linear; dicts here are small).
    pub fn get(&self, key: &str) -> Option<&Plist> {
        match self {
            Plist::Dict(d) => d.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    /// Convenience: a dict entry that is a string.
    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Plist::as_str)
    }

    /// All keys, if this is a dict.
    pub fn keys(&self) -> Vec<&str> {
        match self {
            Plist::Dict(d) => d.iter().map(|(k, _)| k.as_str()).collect(),
            _ => Vec::new(),
        }
    }
}

mod binary {
    use super::{MAX_DEPTH, Plist};

    struct Reader<'a> {
        b: &'a [u8],
        offsets: Vec<usize>,
        ref_size: usize,
    }

    pub fn parse(b: &[u8]) -> Option<Plist> {
        if b.len() < 40 {
            return None;
        }
        let trailer = &b[b.len() - 32..];
        let offset_size = trailer[6] as usize;
        let ref_size = trailer[7] as usize;
        let num_objects = be(&trailer[8..16]) as usize;
        let top = be(&trailer[16..24]) as usize;
        let table_off = be(&trailer[24..32]) as usize;
        if offset_size == 0 || offset_size > 8 || ref_size == 0 || ref_size > 8 {
            return None;
        }
        // The offset table lives between the objects and the trailer.
        let table_end = table_off.checked_add(num_objects.checked_mul(offset_size)?)?;
        if table_end > b.len().saturating_sub(32) || num_objects == 0 {
            return None;
        }
        let mut offsets = Vec::with_capacity(num_objects);
        for i in 0..num_objects {
            let o = table_off + i * offset_size;
            offsets.push(be(&b[o..o + offset_size]) as usize);
        }
        let r = Reader {
            b,
            offsets,
            ref_size,
        };
        r.object(top, 0)
    }

    fn be(s: &[u8]) -> u64 {
        s.iter().fold(0u64, |a, &x| (a << 8) | x as u64)
    }

    impl Reader<'_> {
        fn object(&self, idx: usize, depth: usize) -> Option<Plist> {
            if depth > MAX_DEPTH {
                return None;
            }
            let start = *self.offsets.get(idx)?;
            let marker = *self.b.get(start)?;
            let (ty, info) = (marker >> 4, (marker & 0x0f) as usize);
            match ty {
                0x0 => match info {
                    0x08 => Some(Plist::Bool(false)),
                    0x09 => Some(Plist::Bool(true)),
                    _ => None,
                },
                0x1 => {
                    // Integer: 2^info bytes, big-endian.
                    let n = 1usize << info;
                    let bytes = self.b.get(start + 1..start + 1 + n)?;
                    Some(Plist::Int(be(bytes) as i64))
                }
                0x2 => {
                    let n = 1usize << info;
                    let bytes = self.b.get(start + 1..start + 1 + n)?;
                    let v = match n {
                        4 => f32::from_bits(be(bytes) as u32) as f64,
                        8 => f64::from_bits(be(bytes)),
                        _ => return None,
                    };
                    Some(Plist::Real(v))
                }
                0x4 => {
                    let (len, data_at) = self.sized(start, info, depth)?;
                    let bytes = self.b.get(data_at..data_at.checked_add(len)?)?;
                    Some(Plist::Data(bytes.to_vec()))
                }
                0x5 => {
                    // ASCII string.
                    let (len, data_at) = self.sized(start, info, depth)?;
                    let bytes = self.b.get(data_at..data_at.checked_add(len)?)?;
                    Some(Plist::Str(
                        bytes.iter().map(|&c| c as char).collect::<String>(),
                    ))
                }
                0x6 => {
                    // UTF-16BE string: `len` is the number of 16-bit units.
                    let (len, data_at) = self.sized(start, info, depth)?;
                    let nbytes = len.checked_mul(2)?;
                    let bytes = self.b.get(data_at..data_at.checked_add(nbytes)?)?;
                    let units: Vec<u16> = bytes
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|c| u16::from_be_bytes(*c))
                        .collect();
                    Some(Plist::Str(String::from_utf16_lossy(&units)))
                }
                0xa => {
                    let (count, data_at) = self.sized(start, info, depth)?;
                    let mut out = Vec::with_capacity(count.min(1024));
                    for i in 0..count {
                        let r = self.read_ref(data_at, i)?;
                        out.push(self.object(r, depth + 1)?);
                    }
                    Some(Plist::Array(out))
                }
                0xd => {
                    let (count, data_at) = self.sized(start, info, depth)?;
                    let vals_at = data_at.checked_add(count.checked_mul(self.ref_size)?)?;
                    let mut out = Vec::with_capacity(count.min(1024));
                    for i in 0..count {
                        let kref = self.read_ref(data_at, i)?;
                        let vref = self.read_ref(vals_at, i)?;
                        let key = match self.object(kref, depth + 1)? {
                            Plist::Str(s) => s,
                            _ => continue,
                        };
                        out.push((key, self.object(vref, depth + 1)?));
                    }
                    Some(Plist::Dict(out))
                }
                _ => None,
            }
        }

        /// Decode a marker's length nibble, returning `(count, data_start)`.
        /// A nibble of 0xF means an int object with the real count follows.
        fn sized(&self, start: usize, info: usize, depth: usize) -> Option<(usize, usize)> {
            if info != 0x0f {
                return Some((info, start + 1));
            }
            let int_marker = *self.b.get(start + 1)?;
            if int_marker >> 4 != 0x1 {
                return None;
            }
            let _ = depth;
            let n = 1usize << (int_marker & 0x0f);
            let bytes = self.b.get(start + 2..start + 2 + n)?;
            Some((be(bytes) as usize, start + 2 + n))
        }

        fn read_ref(&self, base: usize, i: usize) -> Option<usize> {
            let o = base.checked_add(i.checked_mul(self.ref_size)?)?;
            let bytes = self.b.get(o..o.checked_add(self.ref_size)?)?;
            Some(be(bytes) as usize)
        }
    }
}

mod xml {
    use super::{MAX_DEPTH, Plist};

    /// Parse the `<plist>` body. We walk the tag stream with a cursor.
    pub fn parse(s: &str) -> Option<Plist> {
        let mut c = Cursor { s, pos: 0 };
        // Advance to the first element inside <plist>.
        c.seek_after("<plist")?;
        c.seek_after(">")?;
        c.value(0)
    }

    struct Cursor<'a> {
        s: &'a str,
        pos: usize,
    }

    impl<'a> Cursor<'a> {
        fn rest(&self) -> &'a str {
            &self.s[self.pos..]
        }

        fn seek_after(&mut self, pat: &str) -> Option<()> {
            let i = self.rest().find(pat)?;
            self.pos += i + pat.len();
            Some(())
        }

        /// Skip whitespace, comments and the XML declaration.
        fn skip_ws(&mut self) {
            loop {
                let r = self.rest();
                let t = r.trim_start();
                self.pos += r.len() - t.len();
                if let Some(end) = t.strip_prefix("<!--")
                    && let Some(i) = end.find("-->")
                {
                    self.pos += 4 + i + 3;
                    continue;
                }
                break;
            }
        }

        /// Read the next opening tag name (without `<`/`>`), noting self-close.
        fn next_tag(&mut self) -> Option<(String, bool)> {
            self.skip_ws();
            let r = self.rest();
            if !r.starts_with('<') {
                return None;
            }
            let end = r.find('>')?;
            let raw = &r[1..end];
            self.pos += end + 1;
            let self_close = raw.ends_with('/');
            let name = raw.trim_end_matches('/').trim();
            // Only the tag name matters (plist elements carry no attributes we use).
            let name = name.split_whitespace().next().unwrap_or("").to_string();
            Some((name, self_close))
        }

        fn text_until_close(&mut self, tag: &str) -> Option<String> {
            let close = format!("</{tag}>");
            let i = self.rest().find(&close)?;
            let raw = &self.rest()[..i];
            self.pos += i + close.len();
            Some(unescape(raw))
        }

        fn skip_until_close(&mut self, tag: &str) -> Option<()> {
            let close = format!("</{tag}>");
            self.seek_after(&close)
        }

        fn value(&mut self, depth: usize) -> Option<Plist> {
            if depth > MAX_DEPTH {
                return None;
            }
            let (tag, self_close) = self.next_tag()?;
            match tag.as_str() {
                "true" => Some(Plist::Bool(true)),
                "false" => Some(Plist::Bool(false)),
                "string" => {
                    if self_close {
                        return Some(Plist::Str(String::new()));
                    }
                    Some(Plist::Str(self.text_until_close("string")?))
                }
                "integer" => {
                    let t = self.text_until_close("integer")?;
                    Some(Plist::Int(t.trim().parse().ok()?))
                }
                "real" => {
                    let t = self.text_until_close("real")?;
                    Some(Plist::Real(t.trim().parse().ok()?))
                }
                "data" => Some(Plist::Data(self.text_until_close("data")?.into_bytes())),
                "date" => Some(Plist::Str(self.text_until_close("date")?)),
                "array" => {
                    let mut out = Vec::new();
                    if self_close {
                        return Some(Plist::Array(out));
                    }
                    loop {
                        self.skip_ws();
                        if self.rest().starts_with("</array>") {
                            self.pos += "</array>".len();
                            break;
                        }
                        out.push(self.value(depth + 1)?);
                    }
                    Some(Plist::Array(out))
                }
                "dict" => {
                    let mut out: Vec<(String, Plist)> = Vec::new();
                    if self_close {
                        return Some(Plist::Dict(out));
                    }
                    loop {
                        self.skip_ws();
                        if self.rest().starts_with("</dict>") {
                            self.pos += "</dict>".len();
                            break;
                        }
                        let (kt, _) = self.next_tag()?;
                        if kt != "key" {
                            // Unexpected; bail gracefully.
                            self.skip_until_close(&kt)?;
                            continue;
                        }
                        let key = self.text_until_close("key")?;
                        let val = self.value(depth + 1)?;
                        out.push((key, val));
                    }
                    Some(Plist::Dict(out))
                }
                _ => None,
            }
        }
    }

    fn unescape(s: &str) -> String {
        if !s.contains('&') {
            return s.to_string();
        }
        s.replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&amp;", "&")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_basic() {
        let x = r#"<?xml version="1.0"?>
        <plist version="1.0">
        <dict>
            <key>CFBundleIdentifier</key>
            <string>com.example.App</string>
            <key>LSMinimumSystemVersion</key>
            <string>13.0</string>
            <key>UIRequiresFullScreen</key>
            <true/>
            <key>CFBundleDocumentTypes</key>
            <array>
                <string>public.image</string>
                <string>public.text</string>
            </array>
        </dict>
        </plist>"#;
        let p = Plist::parse(x.as_bytes()).expect("parse");
        assert_eq!(p.get_str("CFBundleIdentifier"), Some("com.example.App"));
        assert_eq!(
            p.get("UIRequiresFullScreen").and_then(Plist::as_bool),
            Some(true)
        );
        let arr = p
            .get("CFBundleDocumentTypes")
            .and_then(Plist::as_array)
            .unwrap();
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0].as_str(), Some("public.image"));
    }

    #[test]
    fn xml_entities() {
        let x = r#"<plist><dict><key>A&amp;B</key><string>x &lt; y</string></dict></plist>"#;
        let p = Plist::parse(x.as_bytes()).unwrap();
        assert_eq!(p.get_str("A&B"), Some("x < y"));
    }

    #[test]
    fn binary_roundtrip_shapes() {
        // Hand-built bplist: { "k": true }
        // Objects: 0:dict(1) 1:ascii "k" 2:true
        let mut b = Vec::new();
        b.extend_from_slice(b"bplist00");
        // obj0 dict: marker 0xD1, key refs [1], val refs [2]
        let o0 = b.len();
        b.extend_from_slice(&[0xD1, 0x01, 0x02]);
        let o1 = b.len();
        b.extend_from_slice(&[0x51, b'k']); // ascii len 1
        let o2 = b.len();
        b.push(0x09); // true
        let table = b.len();
        b.extend_from_slice(&[o0 as u8, o1 as u8, o2 as u8]); // offset_size 1
        // trailer
        let mut tr = [0u8; 32];
        tr[6] = 1; // offset_size
        tr[7] = 1; // ref_size
        tr[8..16].copy_from_slice(&(3u64).to_be_bytes()); // num objects
        tr[16..24].copy_from_slice(&(0u64).to_be_bytes()); // top
        tr[24..32].copy_from_slice(&(table as u64).to_be_bytes());
        b.extend_from_slice(&tr);
        let p = Plist::parse(&b).expect("bplist");
        assert_eq!(p.get("k").and_then(Plist::as_bool), Some(true));
    }

    #[test]
    fn malformed_is_none_not_panic() {
        assert!(Plist::parse(b"bplist00short").is_none());
        assert!(Plist::parse(&[0xff, 0xfe, 0x00]).is_none());
    }
}
