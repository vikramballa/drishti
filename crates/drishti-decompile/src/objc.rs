//! Objective-C and Swift readability (milestone B8).
//!
//! * **Method names.** Stripped Mach-O code still carries the Objective-C
//!   runtime metadata, so every method implementation is named
//!   `-[Class selector]` and typed from its type encoding (`v32@0:8q16@24` →
//!   `void (id self, SEL _cmd, long a3, id a4)`).
//! * **Message sends.** `objc_msgSend(obj, sel, a, b)` prints as
//!   `[obj greetTimes:a into:b]`. The selector comes from the `__objc_selrefs`
//!   slot the caller loads into the second argument register, or — for the
//!   Xcode 14+ `__objc_stubs` that load it themselves — from the stub's own
//!   `adrp x1 / ldr x1` pair.
//! * **Data.** Selector references print as `@selector(name)`, class
//!   references as the class name, CFString literals as `@"text"`.
//! * **Swift.** Mangled symbols (`$s10Foundation10URLRequestV…vs`) become
//!   `Foundation_URLRequest_httpMethod_set` instead of an unreadable stem.
//!
//! Everything is read from the mapped file, bounds-checked, on demand.

use drishti_loader::Image;
use drishti_loader::objc::{Method, Named, Names};
use std::cell::RefCell;
use std::collections::HashMap;

/// How a call target sends a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Send {
    /// `objc_msgSend(recv, sel, …)`: the selector is the second argument.
    Plain,
    /// `objc_msgSendSuper2(&super, sel, …)`.
    Super,
    /// An `__objc_stubs` entry for this selector: `stub(recv, …)` (the
    /// selector register is set by the stub itself).
    Stub(String),
}

/// Objective-C facts about one image, built once per [`crate::Decompiler`].
pub struct Objc<'a> {
    pub names: Names<'a>,
    methods: HashMap<u64, Method>,
    stubs: RefCell<HashMap<u64, Option<String>>>,
}

impl<'a> Objc<'a> {
    /// `None` for images without Objective-C metadata (ELF, PE, plain C).
    pub fn new(img: &'a Image) -> Option<Self> {
        let has = img.sections.iter().any(|s| {
            let n = s.name.rsplit(',').next().unwrap_or(&s.name);
            matches!(n, "__objc_selrefs" | "__objc_classlist" | "__objc_stubs")
        });
        if !has {
            return None;
        }
        let names = Names::new(img);
        let methods = names.methods();
        Some(Objc {
            names,
            methods,
            stubs: RefCell::new(HashMap::new()),
        })
    }

    pub fn method(&self, entry: u64) -> Option<&Method> {
        self.methods.get(&entry)
    }

    pub fn method_count(&self) -> usize {
        self.methods.len()
    }

    /// The selector an address names: a `__objc_selrefs` slot, or a
    /// selector string itself (`__objc_methname`).
    pub fn selector_at(&self, va: u64) -> Option<String> {
        let sect = self.names.section(va)?;
        let s = sect.rsplit(',').next().unwrap_or(sect);
        match s {
            "__objc_selrefs" => match self.names.name(va)? {
                Named::Selector(n) => Some(n),
                _ => None,
            },
            "__objc_methname" => self.names.cstr(va),
            _ => None,
        }
    }

    /// The class a `__objc_classrefs` / `__objc_superrefs` slot (or a class
    /// object in `__objc_data`) names.
    pub fn class_at(&self, va: u64) -> Option<String> {
        match self.names.name(va)? {
            Named::Class(c) => Some(c),
            // Newer linkers bind class references through the GOT.
            Named::Import(n) => n
                .trim_start_matches('_')
                .strip_prefix("OBJC_CLASS_$_")
                .map(drishti_loader::objc::swift_class_name),
            _ => None,
        }
    }

    /// A class object defined in this image (`__objc_data`), by address.
    pub fn class_object(&self, va: u64) -> Option<String> {
        let sect = self.names.section(va)?;
        if !sect.ends_with("__objc_data") {
            return None;
        }
        self.names.class_name_at(va)
    }

    /// Selectors that take a C variadic tail after their last argument
    /// (`stringWithFormat:`, `arrayWithObjects:`), by Cocoa convention.
    pub fn variadic_selector(sel: &str) -> bool {
        let last = sel.trim_end_matches(':').rsplit(':').next().unwrap_or("");
        sel.ends_with(':')
            && (last.ends_with("Format")
                || last.ends_with("WithObjects")
                || last.ends_with("ObjectsAndKeys")
                || last == "initWithObjects")
    }

    /// A CFString literal (`@"text"`).
    pub fn cfstring_at(&self, va: u64) -> Option<String> {
        let sect = self.names.section(va)?;
        if !sect.ends_with("__cfstring") {
            return None;
        }
        self.names.cfstring(va)
    }

    /// How a call to `target` (named `name`) sends a message, if it does.
    pub fn send_kind(&self, img: &Image, target: u64, name: &str) -> Option<Send> {
        if let Some(sel) = self.stub_selector(img, target) {
            return Some(Send::Stub(sel));
        }
        match name {
            "objc_msgSend" | "objc_msgSend_stret" | "objc_msgSend_fpret" => Some(Send::Plain),
            "objc_msgSendSuper2" | "objc_msgSendSuper" => Some(Send::Super),
            _ => None,
        }
    }

    /// The selector an `__objc_stubs` entry sends (AArch64:
    /// `adrp x1, page; ldr x1, [x1, #off]`, then a jump to `objc_msgSend`).
    fn stub_selector(&self, img: &Image, target: u64) -> Option<String> {
        if let Some(s) = self.stubs.borrow().get(&target) {
            return s.clone();
        }
        let in_stubs = img
            .section_name(target)
            .is_some_and(|s| s.ends_with("__objc_stubs"));
        let sel = if in_stubs {
            self.decode_stub(target)
        } else {
            None
        };
        self.stubs.borrow_mut().insert(target, sel.clone());
        sel
    }

    fn decode_stub(&self, at: u64) -> Option<String> {
        let w0 = self.names.u32(at)?;
        let w1 = self.names.u32(at.checked_add(4)?)?;
        // ADRP x1: 1 immlo(2) 10000 immhi(19) Rd(5), Rd = 1.
        if w0 & 0x9f00_001f != 0x9000_0001 {
            return None;
        }
        let lo = u64::from((w0 >> 29) & 3);
        let hi = u64::from((w0 >> 5) & 0x7_ffff);
        let imm = ((hi << 2) | lo) << 12;
        // Sign-extend the 33-bit page offset.
        let imm = ((imm << 31) as i64) >> 31;
        let page = (at & !0xfff).checked_add_signed(imm)?;
        // LDR x1, [x1, #imm12 * 8].
        if w1 & 0xffc0_03ff != 0xf940_0021 {
            return None;
        }
        let off = u64::from((w1 >> 10) & 0xfff) * 8;
        self.selector_at(page.checked_add(off)?)
    }
}

/// `-[Greeter greetTimes:into:]` → `Greeter_greetTimes_into_` (a C name for
/// the prototype line; the readable form goes in the header comment).
pub fn method_ident(name: &str) -> String {
    let inner = name
        .trim_start_matches(['-', '+'])
        .trim_start_matches('[')
        .trim_end_matches(']');
    let mut s: String = inner
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    while s.contains("__") {
        s = s.replace("__", "_");
    }
    let s = s.trim_matches('_').to_string();
    if name.starts_with('+') {
        format!("{s}_class")
    } else {
        s
    }
}

/// Number of arguments a selector takes (its colons).
pub fn selector_arity(sel: &str) -> usize {
    sel.matches(':').count()
}

/// `[recv greetTimes:a into:b]`. `None` when the arguments do not fit.
pub fn message(recv: &str, sel: &str, args: &[String]) -> Option<String> {
    let parts: Vec<&str> = sel.split(':').filter(|p| !p.is_empty()).collect();
    let n = selector_arity(sel);
    if n == 0 {
        return Some(format!("[{recv} {sel}]"));
    }
    if args.len() < n || parts.len() != n {
        return None;
    }
    let mut s = format!("[{recv}");
    for (p, a) in parts.iter().zip(args) {
        s.push(' ');
        s.push_str(p);
        s.push(':');
        s.push_str(a);
    }
    s.push(']');
    Some(s)
}

/// One element of an Objective-C type encoding, as the decompiler prints
/// it, and whether it travels in an integer register.
fn enc_type(e: &str) -> (&'static str, bool) {
    match e.as_bytes().first() {
        Some(b'@') => ("id", true),
        Some(b'#') => ("Class", true),
        Some(b':') => ("SEL", true),
        Some(b'*') => ("char *", true),
        Some(b'^') => ("void *", true),
        Some(b'c') => ("char", true),
        Some(b'C') => ("uchar", true),
        Some(b'B') => ("BOOL", true),
        Some(b's') => ("short", true),
        Some(b'S') => ("ushort", true),
        Some(b'i') => ("int", true),
        Some(b'I') => ("uint", true),
        Some(b'l') | Some(b'q') => ("long", true),
        Some(b'L') | Some(b'Q') => ("ulong", true),
        Some(b'v') => ("void", true),
        Some(b'f') => ("float", false),
        Some(b'd') => ("double", false),
        _ => ("long", false), // structs, unions, arrays: by memory / several regs
    }
}

/// A method's prototype from its type encoding: the return type and the
/// integer-register parameters in order (`self`, `_cmd`, then the rest).
/// `None` when the encoding cannot be read or an argument does not travel
/// in one integer register (floats, structs), so the register count would
/// be wrong.
pub fn encoding_signature(types: &str) -> Option<(&'static str, Vec<&'static str>)> {
    // Elements are a type (with qualifiers `r n N o O R V A`) followed by a
    // stack offset; `{…}`, `(…)`, `[…]` nest; `@"Class"` and `@?` are ids.
    let b = types.as_bytes();
    let mut i = 0;
    let mut elems: Vec<&str> = Vec::new();
    while i < b.len() && elems.len() < 32 {
        while i < b.len() && b"rnNoORVA".contains(&b[i]) {
            i += 1;
        }
        let st = i;
        // Pointers: `^` before one element (possibly an aggregate).
        while b.get(i) == Some(&b'^') {
            i += 1;
        }
        match b.get(i)? {
            b'{' | b'(' | b'[' => {
                let mut depth = 0i32;
                while i < b.len() {
                    match b[i] {
                        b'{' | b'(' | b'[' => depth += 1,
                        b'}' | b')' | b']' => {
                            depth -= 1;
                            if depth == 0 {
                                i += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    i += 1;
                }
            }
            b'@' => {
                i += 1;
                if b.get(i) == Some(&b'?') {
                    i += 1;
                } else if b.get(i) == Some(&b'"') {
                    i += 1;
                    while i < b.len() && b[i] != b'"' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            _ => i += 1,
        }
        elems.push(types.get(st..i.min(b.len()))?);
        while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'-') {
            i += 1;
        }
    }
    let (ret, args) = elems.split_first()?;
    let (r, r_int) = enc_type(ret);
    if !r_int {
        return None;
    }
    let mut params = Vec::with_capacity(args.len());
    for a in args {
        let (t, int) = enc_type(a);
        if !int {
            return None;
        }
        params.push(t);
    }
    if params.len() < 2 {
        return None;
    }
    Some((r, params))
}

/// A Swift symbol as a C identifier: `Foundation_URLRequest_httpMethod_set`.
pub fn swift_ident(raw: &str) -> Option<String> {
    let s = drishti_loader::objc::swift_symbol(raw)?;
    let mut parts: Vec<String> = s.path.clone();
    let tag = match s.kind {
        "getter" => "get",
        "setter" => "set",
        "modify" => "modify",
        "init" => "init",
        "deinit" => "deinit",
        "metadata" => "metadata",
        "descriptor" => "descriptor",
        "witness" => "witness",
        _ => "",
    };
    if !tag.is_empty() {
        parts.push(tag.to_string());
    }
    let id: String = parts
        .join("_")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    (!id.is_empty()).then_some(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages_interleave_arguments() {
        assert_eq!(
            message("g", "greetTimes:into:", &["n".into(), "out".into()]).as_deref(),
            Some("[g greetTimes:n into:out]")
        );
        assert_eq!(message("self", "name", &[]).as_deref(), Some("[self name]"));
        assert_eq!(message("x", "addObject:", &[]), None);
    }

    #[test]
    fn variadic_selectors() {
        assert!(Objc::variadic_selector("stringWithFormat:"));
        assert!(Objc::variadic_selector("arrayWithObjects:"));
        assert!(Objc::variadic_selector("dictionaryWithObjectsAndKeys:"));
        assert!(!Objc::variadic_selector("arrayWithObjects:count:"));
        assert!(!Objc::variadic_selector("addObject:"));
    }

    #[test]
    fn method_names_become_identifiers() {
        assert_eq!(
            method_ident("-[Greeter greetTimes:into:]"),
            "Greeter_greetTimes_into"
        );
        assert_eq!(
            method_ident("+[Greeter greeterWithName:]"),
            "Greeter_greeterWithName_class"
        );
        assert_eq!(
            method_ident("-[Greeter(Shouting) shout]"),
            "Greeter_Shouting_shout"
        );
    }

    #[test]
    fn type_encodings_give_prototypes() {
        assert_eq!(
            encoding_signature("v32@0:8q16@24"),
            Some(("void", vec!["id", "SEL", "long", "id"]))
        );
        assert_eq!(
            encoding_signature("@24@0:8q16"),
            Some(("id", vec!["id", "SEL", "long"]))
        );
        assert_eq!(
            encoding_signature("@\"NSString\"16@0:8"),
            Some(("id", vec!["id", "SEL"]))
        );
        assert_eq!(encoding_signature("v24@0:8d16"), None); // a double argument
        assert_eq!(
            encoding_signature("B24@0:8^{CGPoint=dd}16"),
            Some(("BOOL", vec!["id", "SEL", "void *"]))
        );
        assert_eq!(
            encoding_signature("{CGRect={CGPoint=dd}{CGSize=dd}}16@0:8"),
            None
        );
    }

    #[test]
    fn swift_identifiers() {
        assert_eq!(
            swift_ident("_$s10Foundation10URLRequestV10httpMethodSSSgvs").as_deref(),
            Some("Foundation_URLRequest_httpMethod_set")
        );
        assert_eq!(
            swift_ident("_$s10Foundation11JSONDecoderCACycfc").as_deref(),
            Some("Foundation_JSONDecoder_init")
        );
        assert_eq!(swift_ident("_printf"), None);
    }
}
