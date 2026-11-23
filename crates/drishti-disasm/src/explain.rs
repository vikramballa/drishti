//! "What does this function calculate?" — a plain-language walk through one
//! function of compiled ARM64 code (and, via [`explain_java`], one Java
//! method), built for reading *shipping apps*: which values it reads, what it
//! works out from them, what it compares them against, what it stores, and
//! what it reports.
//!
//! How it works (native): the function is lifted to the Drishti IR one
//! machine instruction at a time and run through a small **symbolic
//! evaluator**. Registers hold expressions instead of numbers — `self`, an
//! instance variable (`self._lastActivityTime`), the result of a call
//! (`CACurrentMediaTime()`), a float constant read from the data section
//! (`300.0`) — so `fsub d0, d0, d1` becomes
//! `CACurrentMediaTime() - self._lastActivityTime` and the following `fcmp`
//! becomes "compares it with 300". Objective-C messages are named from the
//! selector references (`[NSDate date]`), instance-variable offsets from the
//! class metadata, string literals and imported functions from the image
//! (see `drishti_loader::objc`). Tiny "outlined" helper functions, which
//! optimising compilers create in large apps, are followed inline so their
//! work is attributed to the caller.
//!
//! It is a *reading aid*, not a decompiler: the walk is linear (it does not
//! split paths at branches), so a value can come from either side of an
//! `if`. Every step keeps its instruction address, so the claim can be
//! checked in the Code view.

use crate::analyze::Analysis;
use crate::condeps::{Deps, Flow as CFlow, flow};
use drishti_ir::a64;
use drishti_ir::{BinOp, Insn, Op, Place, RegId, UnOp, Var};
use drishti_loader::Image;
use drishti_loader::objc::{Named, Names, Ptr};
use drishti_model::Arch;
use serde::Serialize;
use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

/// Largest function walked (machine instructions, including inlined helpers).
const MAX_INSNS: usize = 8000;
/// Most steps reported.
const MAX_STEPS: usize = 300;
/// Expression nesting shown before eliding with `…`.
const MAX_DEPTH: u8 = 5;

/// Names the caller knows from class metadata (e.g. a radare2 class dump).
#[derive(Debug, Clone, Default)]
pub struct Hints {
    /// Function address → name. Objective-C methods as `Class selector`
    /// (`WATimeSpentMonitor applicationDidSendEvent`).
    pub methods: HashMap<u64, String>,
    /// `__objc_ivar` offset-variable address → instance-variable name.
    pub ivars: HashMap<u64, String>,
    /// Fields of the explained function's own class: byte offset → name.
    pub self_fields: HashMap<u64, String>,
    /// The explained function's class, when it is a method.
    pub self_class: Option<String>,
    /// Every known class: byte offset → instance-variable name.
    pub class_fields: HashMap<String, HashMap<u64, String>>,
    /// `Class.ivar` → the class of the object it holds (from `@"Type"`).
    pub field_types: HashMap<String, String>,
    /// The function is a method: `self` arrives in x0 (Objective-C) or x20
    /// (Swift).
    pub is_method: bool,
    pub swift: bool,
}

/// One thing the function does, in order.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Step {
    /// Machine address (native) or line number (Java).
    pub addr: u64,
    /// `call`, `write`, `compute`, `compare` or `check`.
    pub kind: &'static str,
    /// The reconstructed expression.
    pub code: String,
    /// The same thing as a sentence.
    pub plain: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<&'static str>,
    /// Inside which inner function or block this happens (`sub_…`,
    /// `block passed to dispatch_async`), when not the function itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// When it happens, from the branches that decide it
    /// (`If \`now - self._last\` is more than 30`, `In a loop`, …).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub when: Option<String>,
}

/// The whole explanation of one function.
#[derive(Debug, Clone, Serialize, Default)]
pub struct Explanation {
    pub entry: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub size: u64,
    pub instructions: u32,
    /// One sentence: what the function is for, from what it does.
    pub one_line: String,
    /// The key steps as sentences, de-duplicated, in order.
    pub summary: Vec<String>,
    pub steps: Vec<Step>,
    /// Values it reads (instance variables, globals).
    pub reads: Vec<String>,
    /// Values it changes.
    pub writes: Vec<String>,
    /// What it calls, in first-call order.
    pub calls: Vec<String>,
    /// Constants it computes or compares with (limits, factors).
    pub numbers: Vec<String>,
    /// Text it uses (event names, keys).
    pub strings: Vec<String>,
    /// Behaviour tags (`time`, `counter`, `threshold`, `log`, …).
    pub tags: Vec<&'static str>,
    /// Limits of this reading.
    pub notes: Vec<String>,
    /// Inner functions it calls that were not walked (open them next).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub callees: Vec<u64>,
}

// ---- symbolic values ---------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
struct CallE {
    /// Callee (selector or function name), for classification.
    name: Rc<str>,
    /// Rendered call.
    text: Rc<str>,
    /// For boxing/unboxing (`[NSNumber numberWithLongLong:x]`,
    /// `[x doubleValue]`): the value itself, shown in sentences.
    inner: Option<Rc<E>>,
}

#[derive(Debug, Clone, PartialEq)]
enum E {
    Unknown,
    K(u64),
    F(f64),
    Str(Rc<str>),
    Sel(Rc<str>),
    Class(Rc<str>),
    Import(Rc<str>),
    /// The value of an Objective-C ivar offset variable.
    Ivar(Rc<str>),
    SelfObj,
    Arg(u8),
    /// `sp + n` at entry.
    Stack(i64),
    /// An Objective-C block: its code address and where the block lives.
    Block(u64, Rc<E>),
    Field(Rc<E>, Rc<str>),
    Call(Rc<CallE>),
    Bin(&'static str, Rc<E>, Rc<E>),
    Un(&'static str, Rc<E>),
}

impl E {
    fn rc(self) -> Rc<E> {
        Rc::new(self)
    }
    fn is_unknown(&self) -> bool {
        matches!(self, E::Unknown)
    }
    /// Carries meaning worth telling a reader (not a stack slot or unknown).
    fn meaningful(&self) -> bool {
        match self {
            E::Unknown | E::Stack(_) => false,
            E::K(_) => false,
            E::Bin(_, a, b) => a.meaningful() || b.meaningful(),
            E::Un(_, a) => a.meaningful(),
            _ => true,
        }
    }
    /// A value (not an address or object reference).
    fn valueish(&self) -> bool {
        match self {
            E::Field(..) | E::Call(_) | E::F(_) | E::Arg(_) => true,
            E::Bin(_, a, b) => a.valueish() || b.valueish(),
            E::Un(_, a) => a.valueish(),
            _ => false,
        }
    }
    /// Could be an object (something with fields), not a number.
    fn objectish(&self) -> bool {
        matches!(
            self,
            E::SelfObj | E::Arg(_) | E::Field(..) | E::Call(_) | E::Class(_) | E::Import(_)
        )
    }
    /// Contains bit-twiddling or comparisons (compiler-made selects).
    fn has_bits(&self) -> bool {
        match self {
            E::Bin(op, a, b) => {
                matches!(*op, "&" | "|" | "^" | "==" | "!=" | "<" | "<=")
                    || a.has_bits()
                    || b.has_bits()
            }
            E::Un(op, a) => *op == "~" || a.has_bits(),
            _ => false,
        }
    }
    fn has_stack(&self) -> bool {
        match self {
            E::Stack(_) => true,
            E::Bin(_, a, b) => a.has_stack() || b.has_stack(),
            E::Un(_, a) | E::Field(a, _) => a.has_stack(),
            _ => false,
        }
    }
    /// Involves the clock (a time call or a time-named field).
    fn has_time(&self) -> bool {
        match self {
            E::Call(c) => is_time_name(&c.name) || c.inner.as_ref().is_some_and(|i| i.has_time()),
            E::Field(_, n) => {
                let l = n.to_ascii_lowercase();
                [
                    "time",
                    "date",
                    "timestamp",
                    "duration",
                    "interval",
                    "since",
                    "elapsed",
                ]
                .iter()
                .any(|k| l.contains(k))
            }
            E::Bin(_, a, b) => a.has_time() || b.has_time(),
            E::Un(_, a) => a.has_time(),
            _ => false,
        }
    }
    fn number(&self) -> Option<String> {
        match self {
            E::K(v) if *v != 0 && *v < 1_000_000_000 => Some(v.to_string()),
            E::F(f) if f.is_finite() => Some(fmt_f(*f)),
            _ => None,
        }
    }
}

fn lower_first(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) if !s.starts_with("`") => f.to_lowercase().chain(c).collect(),
        _ => s.to_string(),
    }
}

fn fmt_f(f: f64) -> String {
    if f.fract() == 0.0 && f.abs() < 1e15 {
        format!("{}", f as i64)
    } else {
        let s = format!("{f:.6}");
        s.trim_end_matches('0').trim_end_matches('.').to_string()
    }
}

fn show(e: &E) -> String {
    show_d(e, 0)
}

/// Rendering for sentences: a clock reading is "now", casts are dropped.
fn show_plain(e: &E) -> String {
    PLAIN.with(|p| p.set(true));
    let s = show_d(e, 0);
    PLAIN.with(|p| p.set(false));
    s
}

thread_local! {
    static PLAIN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn show_d(e: &E, d: u8) -> String {
    if d > MAX_DEPTH {
        return "…".into();
    }
    if PLAIN.with(|p| p.get()) {
        match e {
            E::Call(c) if is_time_name(&c.name) => return "now".into(),
            E::Call(c) if c.inner.is_some() => {
                return c.inner.as_deref().map(|i| show_d(i, d)).unwrap_or_default();
            }
            E::Call(c) => return readable(&c.text),
            E::Import(n) => return readable(n),
            E::Un("(int)", a) => return show_d(a, d),
            _ => {}
        }
    }
    match e {
        E::Unknown => "?".into(),
        E::K(v) => {
            if *v < 1_000_000 {
                v.to_string()
            } else if *v > u64::MAX - 1_000_000 {
                format!("-{}", u64::MAX - v + 1)
            } else {
                format!("{v:#x}")
            }
        }
        E::F(f) => fmt_f(*f),
        E::Str(s) => format!("\"{}\"", clip(s, 60)),
        E::Sel(s) => format!("@selector({s})"),
        E::Class(c) => c.to_string(),
        E::Import(n) => format!("&{n}"),
        E::Ivar(n) => format!("offsetof({n})"),
        E::SelfObj => "self".into(),
        E::Arg(i) => format!("arg{i}"),
        E::Stack(o) => format!("&local{o:+}"),
        E::Block(c, _) => format!("^{{block sub_{c:x}}}"),
        E::Field(b, n) => format!("{}.{n}", show_d(b, d + 1)),
        E::Call(c) => c.text.to_string(),
        E::Bin(op, a, b) => match *op {
            "max" | "min" => format!("{op}({}, {})", show_d(a, d + 1), show_d(b, d + 1)),
            "?:" => format!("pick({}, {})", show_d(a, d + 1), show_d(b, d + 1)),
            _ => {
                let s = format!("{} {op} {}", show_d(a, d + 1), show_d(b, d + 1));
                if d == 0 { s } else { format!("({s})") }
            }
        },
        E::Un(op, a) => format!("{op}{}", show_d(a, d + 1)),
    }
}

// ---- readability -------------------------------------------------------------

/// `$s10Foundation12NotificationV36_unconditionallyBridge…` →
/// `Foundation.Notification._unconditionallyBridge…`: the names inside a
/// mangled Swift symbol (module, type, member), enough to read it.
pub fn swift_path(sym: &str) -> Option<String> {
    let s = sym.trim_start_matches('_');
    let s = s.strip_prefix("$s").or_else(|| s.strip_prefix("$S"))?;
    let b = s.as_bytes();
    let mut i = 0;
    if s.starts_with("So") {
        i = 2;
    }
    let mut out: Vec<&str> = Vec::new();
    let mut after_kind = false;
    while i < b.len() && out.len() < 6 {
        if !b[i].is_ascii_digit() {
            break;
        }
        let st = i;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        let n: usize = s[st..i].parse().ok()?;
        if n == 0 || i + n > b.len() {
            break;
        }
        out.push(&s[i..i + n]);
        i += n;
        if after_kind {
            break; // the member name follows the type; its labels are not needed
        }
        // A type kind (struct, class, enum, protocol) before the member name.
        if i < b.len() && matches!(b[i], b'V' | b'C' | b'O' | b'P' | b'E') {
            i += 1;
            after_kind = true;
        }
    }
    (!out.is_empty()).then(|| out.join("."))
}

/// Swift runtime and compiler plumbing (metadata accessors, outlined
/// copies, bridging): never what a function is about.
fn is_swift_plumbing(n: &str) -> bool {
    let t = n.trim_start_matches('_');
    if t.starts_with("$s") || t.starts_with("$S") {
        let tail = t.trim_end_matches(|c: char| c.is_ascii_digit());
        return [
            "Ma", "Mn", "MD", "Mb", "Mf", "Wl", "WL", "WOy", "WOe", "WOh", "WOb", "WOc", "WOd",
            "WOs", "WOr", "Tm", "TA", "Tq", "TR", "Wb", "WV",
        ]
        .iter()
        .any(|suf| tail.ends_with(suf))
            || t.contains("_unconditionallyBridgeFromObjectiveC")
            || t.contains("_bridgeToObjectiveC")
            || t.contains("_forceBridgeFromObjectiveC");
    }
    t.starts_with("swift_getWitnessTable")
        || t.starts_with("swift_getGenericMetadata")
        || t.starts_with("swift_initStackObject")
        || t.starts_with("swift_setDeallocating")
        || t.starts_with("swift_dynamicCast")
        || t.starts_with("swift_checkMetadataState")
        || t.starts_with("swift_getAssociated")
        || t.starts_with("swift_getEnumCaseMultiPayload")
        || t.starts_with("swift_storeEnumTagMultiPayload")
        || t.starts_with("swift_arrayInit")
        || t.starts_with("swift_arrayDestroy")
        || t.starts_with("swift_isUniquelyReferenced")
        || t.contains("instantiateConcreteTypeFromMangledName")
        || t.starts_with("chkstk")
        || t.contains("chkstk_darwin")
}

/// Four-character codes (`0x6f617070` = 'oapp') that Apple APIs use for
/// events, file types and keywords.
fn fourcc(v: u64) -> Option<String> {
    if !(0x2020_2020..=0x7e7e_7e7e).contains(&v) {
        return None;
    }
    let b = (v as u32).to_be_bytes();
    let letters = b.iter().filter(|c| c.is_ascii_alphabetic()).count();
    (b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b' ') && letters >= 3)
        .then(|| format!("'{}'", String::from_utf8_lossy(&b)))
}

/// What well-known four-character codes mean.
fn fourcc_meaning(code: &str) -> Option<&'static str> {
    Some(match code {
        "'oapp'" => "the app was opened normally (Apple event \"open application\")",
        "'rapp'" => "the app was re-opened (clicked in the Dock while running)",
        "'odoc'" => "the app was asked to open documents",
        "'pdoc'" => "the app was asked to print documents",
        "'quit'" => "the app was asked to quit",
        "'GURL'" => "the app was asked to open a link (URL)",
        "'lgit'" => "the app was started automatically at login (a login item)",
        "'prdt'" => "the event's property data",
        "'aevt'" => "a core Apple event",
        "'----'" => "the event's main parameter",
        "'utf8'" => "UTF-8 text",
        "'TEXT'" => "plain text",
        _ => return None,
    })
}

/// `[[X a] b:c]` → `X.a.b(c)`; anything that does not parse is kept.
fn dotted(s: &str) -> String {
    fn parse(s: &[char], i: &mut usize) -> Option<String> {
        // At '[': receiver, then message, then ']'.
        *i += 1;
        let recv = if s.get(*i) == Some(&'[') {
            parse(s, i)?
        } else {
            let st = *i;
            while *i < s.len() && s[*i] != ' ' && s[*i] != ']' {
                *i += 1;
            }
            s[st..*i].iter().collect::<String>()
        };
        if s.get(*i) == Some(&']') {
            *i += 1;
            return Some(recv);
        }
        *i += 1; // space
        // Message: `sel` or `part:arg part:arg`, args may hold brackets.
        let mut parts: Vec<(String, String)> = Vec::new();
        let mut cur = String::new();
        let mut arg = String::new();
        let mut in_arg = false;
        let mut closed = false;
        while *i < s.len() {
            let c = s[*i];
            if c == ']' {
                *i += 1;
                closed = true;
                break;
            }
            if c == '[' && in_arg {
                arg.push_str(&parse(s, i)?);
                continue;
            }
            if c == ':' && !in_arg {
                in_arg = true;
                *i += 1;
                continue;
            }
            if c == ' ' && in_arg {
                // A space ends an argument when a new `part:` follows.
                let rest: String = s[*i + 1..]
                    .iter()
                    .take_while(|c| **c != ' ' && **c != ']')
                    .collect();
                if rest.contains(':') && !rest.starts_with(':') {
                    parts.push((std::mem::take(&mut cur), std::mem::take(&mut arg)));
                    in_arg = false;
                    *i += 1;
                    continue;
                }
            }
            if in_arg {
                arg.push(c);
            } else {
                cur.push(c);
            }
            *i += 1;
        }
        if !closed {
            return None;
        }
        parts.push((cur, arg));
        let recv = recv.trim_start_matches('&').to_string();
        let (first, rest) = parts.split_first()?;
        if parts.len() == 1 && !first.0.is_empty() && first.1.is_empty() && !s.is_empty() {
            return Some(format!("{recv}.{}", first.0));
        }
        let mut args = vec![first.1.trim().to_string()];
        for (p, a) in rest {
            args.push(format!("{}: {}", p.trim(), a.trim()));
        }
        Some(format!("{recv}.{}({})", first.0.trim(), args.join(", ")))
    }
    if !s.contains('[') {
        return s.to_string();
    }
    let cs: Vec<char> = s.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < cs.len() {
        if cs[i] == '[' {
            let mut j = i;
            match parse(&cs, &mut j) {
                Some(t) if j > i => {
                    out.push_str(&t);
                    i = j;
                    continue;
                }
                _ => return s.to_string(),
            }
        }
        out.push(cs[i]);
        i += 1;
    }
    out
}

/// Names for a method's arguments from its selector:
/// `loadDSYM:length:forFile:` → `dsym`, `length`, `file`.
fn param_names(name: &str) -> Vec<String> {
    let sel = name.rsplit(' ').next().unwrap_or(name);
    if !sel.contains(':') {
        return Vec::new();
    }
    let parts: Vec<&str> = sel.split(':').collect();
    let mut out: Vec<String> = Vec::new();
    for p in parts.iter().take(parts.len().saturating_sub(1)) {
        let ws = words(p);
        let skip = [
            "for", "with", "and", "of", "in", "at", "from", "to", "by", "using", "on", "into",
        ];
        let w: Vec<&String> = ws.iter().filter(|w| !skip.contains(&w.as_str())).collect();
        let n = match w.last() {
            Some(l) if out.is_empty() => (*l).clone(),
            _ => w.iter().map(|s| s.as_str()).collect::<Vec<_>>().join("_"),
        };
        let mut n = if n.is_empty() {
            format!("value{}", out.len() + 1)
        } else {
            n
        };
        while out.contains(&n) {
            n.push('2');
        }
        out.push(n);
    }
    out
}

/// Replace `arg1`, `arg2`… (whole words) with names.
fn name_args(s: &str, names: &[String]) -> String {
    if names.is_empty() || !s.contains("arg") {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if s[i..].starts_with("arg")
            && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
        {
            let digits: String = s[i + 3..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            let after = i + 3 + digits.len();
            let boundary =
                after >= b.len() || !(b[after].is_ascii_alphanumeric() || b[after] == b'_');
            if let Ok(k) = digits.parse::<usize>()
                && boundary
                && k >= 1
                && let Some(n) = names.get(k - 1)
            {
                out.push_str(n);
                i = after;
                continue;
            }
        }
        let ch = s[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Text for people: Swift names readable, Objective-C messages as
/// `object.method`, class references without `&OBJC_CLASS_$_`, and
/// four-character codes as text.
pub fn readable(s: &str) -> String {
    let mut t = s.replace("&OBJC_CLASS_$_", "").replace("OBJC_CLASS_$_", "");
    // Swift symbols.
    while let Some(p) = t.find("$s").filter(|&p| {
        t[p + 2..].starts_with(|c: char| c.is_ascii_digit()) || t[p + 2..].starts_with("So")
    }) {
        let end = t[p..]
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '$'))
            .map(|e| p + e)
            .unwrap_or(t.len());
        let start = if p > 0 && t.as_bytes()[p - 1] == b'_' {
            p - 1
        } else {
            p
        };
        let rep = swift_path(&t[p..end]).unwrap_or_else(|| "a Swift function".into());
        t.replace_range(start..end, &rep);
    }
    let t = dotted(&t);
    // 0x6f617070 → 'oapp'
    let mut out = String::with_capacity(t.len());
    let mut rest = t.as_str();
    while let Some(p) = rest.find("0x") {
        out.push_str(&rest[..p]);
        let hex: String = rest[p + 2..]
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        let v = (hex.len() == 8)
            .then(|| u64::from_str_radix(&hex, 16).ok())
            .flatten();
        match v.and_then(fourcc) {
            Some(code) => out.push_str(&code),
            None => {
                out.push_str("0x");
                out.push_str(&hex);
            }
        }
        rest = &rest[p + 2 + hex.len()..];
    }
    out.push_str(rest);
    out
}

fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

// ---- names → meaning ---------------------------------------------------------

pub use drishti_loader::util::ident_words as words;

fn is_time_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    const T: &[&str] = &[
        "currentmediatime",
        "absolute_time",
        "continuous_time",
        "approximate_time",
        "clock_gettime",
        "gettimeofday",
        "absolutetimegetcurrent",
        "timeintervalsince",
        "systemuptime",
        "uptimemillis",
        "elapsedrealtime",
        "currenttimemillis",
        "nanotime",
        "date.init",
        "date.now",
        "instant.now",
        "monotonic",
    ];
    T.iter().any(|k| l.contains(k)) || l == "date" || l == "now" || l == "time"
}

fn has_word(ws: &[String], list: &[&str]) -> bool {
    ws.iter().any(|w| list.contains(&w.as_str()))
}

/// What a call does, as a sentence and tags. `name` is the selector or
/// function, `recv` the receiver text (for messages), `key` a string
/// argument if any.
fn classify_call(name: &str, recv: &str, key: Option<&str>) -> (String, Vec<&'static str>) {
    let l = name.to_ascii_lowercase();
    let rl = recv.to_ascii_lowercase();
    let ws = words(name);
    let short = clip(name, 70);
    let k = key
        .map(|k| format!(" “{}”", clip(k, 60)))
        .unwrap_or_default();
    if is_time_name(name) || (l == "date" && rl.contains("date")) {
        return (format!("Reads the clock (`{short}`)."), vec!["time"]);
    }
    if rl.contains("abprop")
        || rl.contains("experiment")
        || rl.contains("mobileconfig")
        || rl.contains("gatekeeper")
        || l.contains("abprop")
        || l.contains("experiment")
        || l.contains("mobileconfig")
        || l.contains("gatekeeper")
        || has_word(&ws, &["qe", "gk", "abtest", "holdout"])
    {
        return (
            format!(
                "Reads a remotely controlled experiment setting (`{short}`){k} — the company can change this per user without an app update."
            ),
            vec!["experiment"],
        );
    }
    if l.ends_with("forkey:") || l.ends_with("forkey") {
        if l.starts_with("set") || l.starts_with("remove") {
            return (
                format!("Saves a stored setting{k} (kept across app restarts)."),
                vec!["settings"],
            );
        }
        return (format!("Reads a stored setting{k}."), vec!["settings"]);
    }
    if has_word(
        &ws,
        &[
            "log",
            "logs",
            "logging",
            "logger",
            "track",
            "tracking",
            "tracker",
            "analytics",
            "impression",
            "impressions",
            "telemetry",
            "metric",
            "metrics",
            "beacon",
            "falco",
            "pigeon",
            "honey",
            "wam",
            "funnel",
            "qpl",
            "vpv",
        ],
    ) || (has_word(&ws, &["event", "events"])
        && has_word(
            &ws,
            &["send", "post", "submit", "record", "add", "commit", "flush"],
        ))
    {
        return (
            format!("Records a tracking/analytics event (`{short}`){k}."),
            vec!["log"],
        );
    }
    if l.contains("scheduledtimer")
        || l.contains("timerwithtimeinterval")
        || l.contains("dispatch_after")
        || l.contains("afterdelay")
        || l.contains("postdelayed")
        || l.contains("asyncafter")
    {
        return (
            format!("Schedules work to run later (`{short}`)."),
            vec!["timer"],
        );
    }
    if l.contains("usernotification")
        || l.contains("localnotification")
        || l.contains("badgenumber")
        || l.contains("badgecount")
        || has_word(&ws, &["badge", "push"])
    {
        return (
            format!("Deals with notifications or the badge count (`{short}`)."),
            vec!["notify"],
        );
    }
    if has_word(
        &ws,
        &["prefetch", "preload", "precache", "warmup", "prewarm"],
    ) {
        return (
            format!("Loads content ahead of time (`{short}`)."),
            vec!["prefetch"],
        );
    }
    if has_word(
        &ws,
        &[
            "autoplay", "play", "pause", "seek", "player", "playback", "loop", "looping",
        ],
    ) {
        return (
            format!("Controls media playback (`{short}`)."),
            vec!["playback"],
        );
    }
    if has_word(&ws, &["random", "arc4random", "shuffle", "shuffled"]) || l.contains("arc4random") {
        return (format!("Uses a random number (`{short}`)."), vec!["random"]);
    }
    if has_word(
        &ws,
        &["haptic", "haptics", "vibrate", "vibration", "vibrator"],
    ) || l.contains("impactoccurred")
        || l.contains("feedbackgenerator")
    {
        return (
            format!("Gives haptic feedback (`{short}`)."),
            vec!["haptic"],
        );
    }
    if has_word(
        &ws,
        &[
            "scroll",
            "scrolling",
            "pagination",
            "paginate",
            "reload",
            "insert",
            "fetch",
            "more",
        ],
    ) && has_word(
        &ws,
        &[
            "scroll",
            "scrolling",
            "pagination",
            "paginate",
            "data",
            "items",
            "rows",
            "more",
            "page",
            "feed",
        ],
    ) {
        return (
            format!("Updates or loads more of a scrolling list (`{short}`)."),
            vec!["feed"],
        );
    }
    if has_word(
        &ws,
        &["request", "upload", "graphql", "http", "url", "send"],
    ) || l.contains("datatask")
        || l.contains("urlsession")
    {
        return (
            format!("Talks to the network (`{short}`){k}."),
            vec!["network"],
        );
    }
    (format!("Calls `{short}`{k}."), Vec::new())
}

// ---- the evaluator -----------------------------------------------------------

const X0: u16 = 0x100;
const FLAG_N: u16 = 0x100 | 33;
const V0: u16 = 0x100 | 37;
const NREG: usize = 96;

fn xreg(n: u32) -> RegId {
    RegId(X0 | n as u16)
}
fn vreg(n: u32) -> RegId {
    RegId(V0 + n as u16)
}
fn is_v(id: RegId) -> bool {
    let i = id.0 & 0xff;
    (37..69).contains(&i)
}

struct St<'a> {
    names: &'a Names<'a>,
    hints: &'a Hints,
    regs: Vec<E>,
    temps: HashMap<u32, E>,
    stack: HashMap<i64, E>,
    steps: Vec<Step>,
    reads: Vec<String>,
    writes: Vec<String>,
    calls: Vec<String>,
    numbers: BTreeSet<String>,
    strings: Vec<String>,
    budget: usize,
    truncated: bool,
    /// Labels of the inner functions/blocks being walked.
    via: Vec<String>,
    /// Report steps at the call site (outlined helpers) instead of their own
    /// addresses.
    site_mode: bool,
    /// Inner functions called but not walked (for the reader to open).
    callees: Vec<u64>,
    /// Nesting of outlined helpers being followed.
    helper_depth: u8,
    /// Functions being walked (outermost first), for `when` conditions.
    frames: Vec<Frame>,
    /// Branch address → (condition when taken, when not taken).
    conds: HashMap<u64, (Option<String>, Option<String>)>,
    /// What last set the condition flags.
    flags: Option<Rc<Flags>>,
    /// Flags a conditional compare (`ccmp`) leaves, applied after its IR.
    pending_flags: Option<Rc<Flags>>,
}

/// One function being walked: its control dependences and current address.
struct Frame {
    deps: Option<Deps>,
    pc: u64,
}

/// The source of the condition flags, to phrase the branch that reads them.
#[derive(Debug)]
enum Flags {
    /// `cmp a, b` / `fcmp a, b`
    Cmp(E, E),
    /// Flags from a value (`tst`, `ands`, `adds`): Z means it is zero.
    Test(E),
    /// `ccmp a, b, #nzcv, cc` after `prev`.
    Ccmp {
        prev: Rc<Flags>,
        cc: u8,
        a: E,
        b: E,
        nzcv: u8,
    },
}

impl<'a> St<'a> {
    fn new(names: &'a Names<'a>, hints: &'a Hints) -> Self {
        let mut regs = vec![E::Unknown; NREG];
        for (i, r) in regs.iter_mut().enumerate().take(8) {
            *r = E::Arg(i as u8);
        }
        if hints.is_method {
            if hints.swift {
                regs[20] = E::SelfObj;
            } else {
                regs[0] = E::SelfObj;
                regs[1] = E::Unknown;
                for (i, r) in regs.iter_mut().enumerate().take(8).skip(2) {
                    *r = E::Arg(i as u8 - 1);
                }
            }
        }
        regs[31] = E::Stack(0);
        St {
            names,
            hints,
            regs,
            temps: HashMap::new(),
            stack: HashMap::new(),
            steps: Vec::new(),
            reads: Vec::new(),
            writes: Vec::new(),
            calls: Vec::new(),
            numbers: BTreeSet::new(),
            strings: Vec::new(),
            budget: MAX_INSNS,
            truncated: false,
            via: Vec::new(),
            site_mode: false,
            callees: Vec::new(),
            helper_depth: 0,
            frames: Vec::new(),
            conds: HashMap::new(),
            flags: None,
            pending_flags: None,
        }
    }

    fn reg(&self, id: RegId) -> E {
        self.regs
            .get(usize::from(id.0 & 0xff))
            .cloned()
            .unwrap_or(E::Unknown)
    }

    fn set_reg(&mut self, id: RegId, v: E) {
        if let Some(r) = self.regs.get_mut(usize::from(id.0 & 0xff)) {
            *r = v;
        }
    }

    fn val(&self, v: &Var) -> E {
        match v {
            Var::Reg { id, .. } => self.reg(*id),
            Var::Temp { id, .. } => self.temps.get(id).cloned().unwrap_or(E::Unknown),
            Var::Const { value, .. } => E::K(*value),
            Var::Wide { .. } => E::Unknown,
        }
    }

    fn put(&mut self, at: u64, p: &Place, v: E) {
        match p {
            Place::Temp { id, .. } => {
                self.temps.insert(*id, v);
            }
            Place::Reg { id, .. } => {
                let idx = id.0 & 0xff;
                // `cmp`/`subs` set Z from `a - b == 0`: that is the comparison.
                if idx == 34 {
                    self.flags = None;
                    if let E::Bin("==", d, z) = &v
                        && matches!(**z, E::K(0))
                    {
                        if let E::Bin("-", a, b) = &**d {
                            let (a, b) = ((**a).clone(), (**b).clone());
                            self.flags = Some(Rc::new(Flags::Cmp(a.clone(), b.clone())));
                            self.compare_step(at, a, b);
                        } else {
                            self.flags = Some(Rc::new(Flags::Test((**d).clone())));
                        }
                    }
                }
                // A register gets a freshly computed value: report it as a
                // calculation when it combines meaningful values.
                if idx != 31 && !(33..37).contains(&idx) {
                    self.maybe_compute(at, &v);
                }
                self.set_reg(*id, v);
            }
        }
    }

    fn maybe_compute(&mut self, at: u64, v: &E) {
        let E::Bin(op, a, b) = v else { return };
        if !matches!(*op, "+" | "-" | "*" | "/" | "%" | "max" | "min") {
            return;
        }
        if v.has_stack() || !(a.valueish() || b.valueish()) {
            return;
        }
        // Pointer arithmetic on objects is not a calculation.
        let pointerish = |e: &E| {
            matches!(
                e,
                E::SelfObj | E::Class(_) | E::Import(_) | E::Str(_) | E::Sel(_) | E::Ivar(_)
            )
        };
        if pointerish(a) || pointerish(b) {
            return;
        }
        if matches!(*op, "+" | "-") && matches!(**b, E::K(n) if n >= 0x1000) {
            return;
        }
        // `object + 8`: an address inside an object, not arithmetic.
        if *op == "+"
            && matches!(**b, E::K(n) if n % 8 == 0 && n <= 0x400)
            && matches!(**a, E::Field(..) | E::Call(_))
            && !a.has_time()
        {
            return;
        }
        let code = show(v);
        if self.steps.last().is_some_and(|s| s.code == code) {
            return;
        }
        for x in [a, b] {
            if let Some(n) = x.number() {
                self.numbers.insert(n);
            }
        }
        let (plain, tags) = plain_compute(op, a, b, &show_plain(v));
        self.push(at, "compute", code, plain, tags);
    }

    fn push(
        &mut self,
        at: u64,
        kind: &'static str,
        code: String,
        plain: String,
        tags: Vec<&'static str>,
    ) {
        if self.steps.len() >= MAX_STEPS {
            self.truncated = true;
            return;
        }
        let via = (!self.via.is_empty()).then(|| self.via.join(" › "));
        let when = self.when();
        self.steps.push(Step {
            addr: at,
            kind,
            code,
            plain,
            tags,
            via,
            when,
        });
    }

    /// The conditions under which the current instruction runs, across the
    /// function and the inner functions being walked.
    fn when(&self) -> Option<String> {
        let mut parts: Vec<String> = Vec::new();
        let (mut unknown, mut in_loop) = (false, false);
        for f in &self.frames {
            let Some(d) = &f.deps else { continue };
            let (ds, l) = d.at(f.pc);
            in_loop |= l;
            for (br, taken) in ds {
                let t = self
                    .conds
                    .get(&br)
                    .and_then(|c| if taken { c.0.clone() } else { c.1.clone() });
                match t {
                    Some(t) if t.is_empty() => {}
                    Some(t) if !parts.contains(&t) => parts.push(t),
                    Some(_) => {}
                    None => unknown = true,
                }
            }
        }
        // Comparisons say more than "is set" checks; then the innermost
        // conditions say the most.
        let weak = |p: &String| {
            !p.contains(" and ")
                && !p.contains(" or ")
                && (p.ends_with(" is set") || p.ends_with(" is missing (nil)"))
        };
        while parts.len() > 3
            && let Some(i) = parts.iter().position(weak)
        {
            parts.remove(i);
        }
        if parts.len() > 3 {
            parts.drain(..parts.len() - 3);
        }
        if parts.len() > 1 {
            for p in &mut parts {
                if p.contains(" or ") {
                    *p = format!("({p})");
                }
            }
        }
        let cond = (!parts.is_empty()).then(|| parts.join(" and "));
        match (cond, in_loop, unknown) {
            (Some(c), true, _) => Some(format!("In a loop, if {c}")),
            (Some(c), false, _) => Some(format!("If {c}")),
            (None, true, _) => Some("In a loop".into()),
            (None, false, true) => Some("On some paths".into()),
            (None, false, false) => None,
        }
    }

    /// Before an instruction runs: phrase a conditional branch from the
    /// current values, and note a conditional compare's operands.
    fn pre(&mut self, pc: u64, w: u32) {
        let reg = |st: &Self, n: u32| {
            if n == 31 { E::K(0) } else { st.reg(xreg(n)) }
        };
        if w & 0x1fe0_0010 == 0x1a40_0000 && (w >> 29) & 1 == 1 && (w >> 10) & 1 == 0 {
            // CCMP / CCMN
            let a = reg(self, (w >> 5) & 31);
            let rm = (w >> 16) & 31;
            let mut b = if (w >> 11) & 1 == 1 {
                E::K(u64::from(rm))
            } else {
                reg(self, rm)
            };
            if (w >> 30) & 1 == 0 {
                b = match b {
                    E::K(k) => E::K(k.wrapping_neg()),
                    x => E::Un("-", x.rc()),
                };
            }
            self.pending_flags = self.flags.clone().map(|prev| {
                Rc::new(Flags::Ccmp {
                    prev,
                    cc: ((w >> 12) & 0xf) as u8,
                    a,
                    b,
                    nzcv: (w & 0xf) as u8,
                })
            });
            return;
        }
        if !matches!(flow(w, pc), CFlow::Cond(_)) {
            return;
        }
        let (yes, no) = if w & 0xff00_0010 == 0x5400_0000 {
            let cc = (w & 0xf) as u8;
            match &self.flags {
                Some(f) => (cc_text(f, cc), cc_text(f, cc ^ 1)),
                None => (None, None),
            }
        } else if w & 0x7e00_0000 == 0x3400_0000 {
            let v = reg(self, w & 31);
            let nz = (w >> 24) & 1 == 1;
            (zero_text(&v, !nz), zero_text(&v, nz))
        } else {
            let v = reg(self, w & 31);
            let bit = ((w >> 31) << 5) | ((w >> 19) & 31);
            let nz = (w >> 24) & 1 == 1;
            (bit_text(&v, bit, nz), bit_text(&v, bit, !nz))
        };
        self.conds.insert(pc, (yes, no));
    }

    /// Walk `[start, end)` as a function of its own (top level or inner).
    fn walk(&mut self, start: u64, end: u64, depth: u8) -> u32 {
        let img = self.names.image();
        let deps = Deps::build(start, end, &|pc| word(img, pc), &|t| {
            noreturn_import(img, t)
        });
        self.frames.push(Frame { deps, pc: start });
        let mut buf = Vec::new();
        let mut pc = start;
        let mut n = 0u32;
        while pc < end {
            let Some(w) = word(img, pc) else { break };
            buf.clear();
            a64::lift(w, pc, &mut buf);
            n += 1;
            if let Some(f) = self.frames.last_mut() {
                f.pc = pc;
            }
            self.pre(pc, w);
            let r = self.run(pc, &buf, w, (start, end), depth);
            if let Some(p) = self.pending_flags.take() {
                self.flags = Some(p);
            }
            if let Flow::Stop = r {
                break;
            }
            pc += 4;
        }
        self.frames.pop();
        n
    }

    /// Something worth naming at a constant address.
    fn addr_value(&self, p: u64) -> Option<E> {
        match self.names.name(p)? {
            Named::Str(s) => Some(E::Str(s.into())),
            Named::Class(c) => Some(E::Class(c.into())),
            Named::Selector(s) => Some(E::Sel(s.into())),
            Named::Import(n) => Some(E::Import(n.into())),
            Named::IvarOffset => None,
        }
    }

    fn load_const(&self, p: u64, width: u16, fp: bool) -> E {
        match self.names.name(p) {
            Some(Named::Selector(s)) => return E::Sel(s.into()),
            Some(Named::Class(c)) => return E::Class(c.into()),
            Some(Named::Import(n)) => return E::Import(n.into()),
            Some(Named::IvarOffset) => {
                let n = self
                    .hints
                    .ivars
                    .get(&p)
                    .cloned()
                    .unwrap_or_else(|| format!("ivar_{p:x}"));
                return E::Ivar(n.into());
            }
            Some(Named::Str(s)) if !fp => return E::Str(s.into()),
            _ => {}
        }
        if fp {
            return match width {
                32 => self
                    .names
                    .u32(p)
                    .map(|b| E::F(f64::from(f32::from_bits(b))))
                    .unwrap_or(E::Unknown),
                _ => self
                    .names
                    .u64(p)
                    .map(|b| E::F(f64::from_bits(b)))
                    .unwrap_or(E::Unknown),
            };
        }
        match width {
            64 => match self.names.ptr(p) {
                Some(Ptr::Rebase(t)) => self.addr_value(t).unwrap_or(E::K(t)),
                Some(Ptr::Bind(n)) => E::Import(
                    n.trim_start_matches("_OBJC_CLASS_$_")
                        .trim_start_matches('_')
                        .to_string()
                        .into(),
                ),
                None => E::Unknown,
            },
            32 => self
                .names
                .u32(p)
                .map(|v| E::K(v.into()))
                .unwrap_or(E::Unknown),
            _ => E::Unknown,
        }
    }

    /// The memory location `base + off`, as a value expression.
    fn field(&mut self, base: &E, off: &E) -> E {
        match (base, off) {
            (E::K(a), E::K(b)) => E::K(a.wrapping_add(*b)),
            (E::Ivar(n), b) | (b, E::Ivar(n)) => E::Field(b.clone().rc(), n.clone()),
            (E::Stack(o), E::K(n)) | (E::K(n), E::Stack(o)) => E::Stack(o + *n as i64),
            (b, E::K(n)) | (E::K(n), b) if b.meaningful() && b.objectish() => {
                let named = if *b == E::SelfObj {
                    self.hints.self_fields.get(n).cloned()
                } else {
                    self.type_of(b)
                        .and_then(|t| self.hints.class_fields.get(&t))
                        .and_then(|m| m.get(n))
                        .cloned()
                };
                let name = named.unwrap_or_else(|| format!("field_{n:#x}"));
                E::Field(b.clone().rc(), name.into())
            }
            _ => E::Unknown,
        }
    }

    /// The class of the object an expression refers to, when known.
    fn type_of(&self, e: &E) -> Option<String> {
        match e {
            E::SelfObj => self.hints.self_class.clone(),
            E::Field(b, n) => {
                let t = self.type_of(b)?;
                self.hints.field_types.get(&format!("{t}.{n}")).cloned()
            }
            _ => None,
        }
    }

    /// Value read from the address expression `a`.
    fn load(&mut self, a: &E, width: u16, fp: bool) -> E {
        let r = match a {
            E::K(p) => self.load_const(*p, width, fp),
            E::Stack(o) => self.stack.get(o).cloned().unwrap_or(E::Unknown),
            E::Bin("+", b, o) => {
                let loc = self.field(&b.clone(), &o.clone());
                match loc {
                    E::K(p) => self.load_const(p, width, fp),
                    E::Stack(o) => self.stack.get(&o).cloned().unwrap_or(E::Unknown),
                    other => other,
                }
            }
            E::SelfObj | E::Field(..) | E::Call(_) | E::Arg(_) => self.field(&a.clone(), &E::K(0)),
            _ => E::Unknown,
        };
        if let E::Field(b, n) = &r
            && **b == E::SelfObj
        {
            let s = format!("self.{n}");
            if !self.reads.contains(&s) {
                self.reads.push(s);
            }
        }
        r
    }

    fn store(&mut self, at: u64, a: &E, v: E) {
        let target = match a {
            E::Stack(o) => {
                self.stack.insert(*o, v);
                return;
            }
            E::Bin("+", b, o) => self.field(&b.clone(), &o.clone()),
            E::SelfObj | E::Field(..) | E::Call(_) | E::Arg(_) => self.field(&a.clone(), &E::K(0)),
            E::K(p) => match self.names.name(*p) {
                Some(Named::Import(n)) => {
                    E::Field(E::Import(n.clone().into()).rc(), "value".into())
                }
                _ => E::Unknown,
            },
            _ => E::Unknown,
        };
        match target {
            E::Stack(o) => {
                self.stack.insert(o, v);
            }
            E::Field(..) => self.record_write(at, &target, &v),
            _ => {}
        }
    }

    fn record_write(&mut self, at: u64, target: &E, v: &E) {
        let E::Field(base, name) = target else {
            return;
        };
        if !(**base == E::SelfObj || v.meaningful()) {
            return;
        }
        let t = show(target);
        let code = format!("{t} = {}", show(v));
        if self.steps.last().is_some_and(|s| s.code == code) {
            return;
        }
        if !self.writes.contains(&t) {
            self.writes.push(t.clone());
        }
        if let Some(n) = v.number() {
            self.numbers.insert(n);
        }
        let (plain, tags) = plain_write(&t, name, v);
        let _ = show_plain;
        self.push(at, "write", code, plain, tags);
    }

    fn compare_step(&mut self, at: u64, a: E, b: E) {
        self.branch_cond(at, &E::Bin("-", a.rc(), b.rc()));
    }

    fn branch_cond(&mut self, at: u64, c: &E) {
        let Some((a, op, b)) = find_compare(c) else {
            return;
        };
        if a.has_bits() || b.has_bits() {
            return;
        }
        if !(a.meaningful() || b.meaningful()) || a.has_stack() {
            return;
        }
        // Null checks on the object itself or an argument are not news.
        if op == "zero" && matches!(a, E::SelfObj | E::Arg(_)) {
            return;
        }
        let (code, plain, kind, tags) = if op == "zero" {
            let s = show(&a);
            (
                format!("if ({s} == 0)"),
                format!(
                    "Checks whether {} is set (non-zero / not empty).",
                    plain_name(&a)
                ),
                "check",
                Vec::new(),
            )
        } else {
            let (sa, sb) = (show(&a), show(&b));
            let mut tags = Vec::new();
            if b.number().is_some() || a.number().is_some() {
                tags.push("threshold");
            }
            if a.has_time() || b.has_time() {
                tags.push("time");
            }
            for x in [&a, &b] {
                if let Some(n) = x.number() {
                    self.numbers.insert(n);
                }
            }
            let plain = if let Some(n) = b.number() {
                if a.has_time() {
                    format!("Checks {} against a time limit of {n}.", plain_name(&a))
                } else {
                    format!("Checks {} against the limit {n}.", plain_name(&a))
                }
            } else {
                format!("Compares {} with {}.", plain_name(&a), plain_name(&b))
            };
            (format!("compare({sa}, {sb})"), plain, "compare", tags)
        };
        if self.steps.last().is_some_and(|s| s.code == code) {
            return;
        }
        self.push(at, kind, code, plain, tags);
    }

    fn clobber_after_call(&mut self, ret: E) {
        // Caller-saved: x1–x18, v0–v7, v16–v31, and the flags.
        for r in self.regs[1..=18].iter_mut() {
            *r = E::Unknown;
        }
        for r in self.regs[33..37 + 8].iter_mut() {
            *r = E::Unknown;
        }
        for r in self.regs[37 + 16..37 + 32].iter_mut() {
            *r = E::Unknown;
        }
        self.regs[37] = ret.clone();
        self.regs[0] = ret;
        self.flags = None;
    }

    fn record_call(&mut self, at: u64, name: &str, text: String, recv: &str, args: &[E]) -> E {
        let key = args.iter().find_map(|a| match a {
            E::Str(s) => Some(s.to_string()),
            _ => None,
        });
        for a in args {
            if let E::Str(s) = a {
                let s = clip(s, 120);
                if !self.strings.contains(&s) {
                    self.strings.push(s);
                }
            }
        }
        let (plain, tags) = classify_call(name, recv, key.as_deref());
        let short = clip(&text, 120);
        if !self.calls.contains(&short) && self.calls.len() < 60 {
            self.calls.push(short);
        }
        self.push(at, "call", clip(&text, 240), plain, tags);
        E::Call(Rc::new(CallE {
            name: name.into(),
            // Full text: sentences shorten the readable form, not this.
            text: clip(&text, 1200).into(),
            inner: None,
        }))
    }

    fn msg_send(&mut self, at: u64, sup: bool) {
        let recv = if sup {
            "super".to_string()
        } else {
            show(&self.regs[0])
        };
        let sel = match &self.regs[1] {
            E::Sel(s) => s.to_string(),
            _ => "?".into(),
        };
        self.send(at, &recv, &sel);
    }

    fn send(&mut self, at: u64, recv: &str, sel: &str) {
        let nargs = sel.matches(':').count().min(6);
        let args: Vec<E> = (0..nargs)
            .map(|i| self.blockify(self.regs[2 + i].clone()))
            .collect();
        let text = if nargs == 0 {
            format!("[{recv} {sel}]")
        } else {
            let parts: Vec<&str> = sel.split(':').filter(|p| !p.is_empty()).collect();
            let mut t = format!("[{recv}");
            for (i, a) in args.iter().enumerate() {
                let p = parts.get(i).copied().unwrap_or("");
                t.push_str(&format!(" {p}:{}", show_d(a, 1)));
            }
            t.push(']');
            t
        };
        let r = self.record_call(at, sel, text, recv, &args);
        // Boxing and unboxing numbers is only wrapping: keep the value.
        let inner = if sel.starts_with("numberWith") && nargs == 1 {
            Some(args[0].clone())
        } else if matches!(
            sel,
            "longLongValue"
                | "doubleValue"
                | "integerValue"
                | "intValue"
                | "floatValue"
                | "unsignedLongLongValue"
                | "unsignedIntegerValue"
                | "boolValue"
        ) {
            Some(self.regs[0].clone())
        } else {
            None
        };
        let r = match (r, inner) {
            (E::Call(c), Some(i)) if i.meaningful() => E::Call(Rc::new(CallE {
                name: c.name.clone(),
                text: c.text.clone(),
                inner: Some(i.rc()),
            })),
            (r, _) => r,
        };
        self.clobber_after_call(r);
        self.walk_blocks(sel, &args);
    }

    /// An argument that is an Objective-C block literal (on the stack, or a
    /// global block) becomes `E::Block`, so its body can be walked.
    fn blockify(&self, a: E) -> E {
        let code_at = |p: u64| -> Option<u64> {
            self.names
                .image()
                .code
                .iter()
                .any(|c| p >= c.start && p < c.end && !c.is_stub)
                .then_some(p)
        };
        match &a {
            E::Stack(o) => match self.stack.get(&(o + 16)) {
                Some(E::K(c)) => code_at(*c)
                    .map(|c| E::Block(c, a.clone().rc()))
                    .unwrap_or(a),
                _ => a,
            },
            E::K(p) => {
                let isa_global = matches!(self.names.ptr(*p), Some(Ptr::Bind(n)) if n.contains("NSConcreteGlobalBlock"));
                if !isa_global {
                    return a;
                }
                match self.names.ptr(p.wrapping_add(16)) {
                    Some(Ptr::Rebase(c)) => {
                        code_at(c).map(|c| E::Block(c, a.clone().rc())).unwrap_or(a)
                    }
                    _ => a,
                }
            }
            _ => a,
        }
    }

    /// Walk the bodies of blocks handed to a call (they usually run later,
    /// e.g. on a queue); their effects don't change the caller's registers.
    fn walk_blocks(&mut self, callee: &str, args: &[E]) {
        if self.via.len() >= 3 {
            return;
        }
        for a in args.iter().take(2) {
            let E::Block(code, base) = a else { continue };
            let saved = self.regs.clone();
            for r in self.regs.iter_mut().take(8) {
                *r = E::Unknown;
            }
            self.regs[0] = (**base).clone();
            let end = self
                .fn_end(*code)
                .unwrap_or(*code + 0x400)
                .min(*code + 0x1000);
            self.inline_fn(
                *code,
                end,
                format!("block sub_{code:x} passed to {}", clip(callee, 40)),
            );
            self.regs = saved;
        }
    }

    /// End of the function starting at `target`, when it can be told.
    fn fn_end(&self, target: u64) -> Option<u64> {
        let img = self.names.image();
        if let Some((_, e)) = img.known_range_at(target) {
            return Some(e);
        }
        if !img.function_ranges.is_empty() && !img.inside_known_range(target) {
            return None;
        }
        let known = |a: u64| self.hints.methods.contains_key(&a);
        Some(sweep_end(img, target, &known))
    }

    /// Walk an inner function (or block) with the current values, reporting
    /// its steps at their own addresses under `label`.
    fn inline_fn(&mut self, target: u64, end: u64, label: String) {
        let saved_mode = self.site_mode;
        self.site_mode = false;
        self.via.push(label);
        let depth = self.via.len() as u8;
        let flags = self.flags.take();
        self.walk(target, end, depth);
        self.flags = flags;
        self.via.pop();
        self.site_mode = saved_mode;
    }

    /// A call to an imported function (by name, leading `_` removed).
    fn call_import(&mut self, at: u64, raw: &str) {
        let n = raw.trim_start_matches('_');
        if let Some(sel) = n.strip_prefix("objc_msgSend$") {
            let recv = show(&self.regs[0]);
            return self.send(at, &recv, sel);
        }
        match n {
            "objc_msgSend" | "objc_msgSend_stret" | "objc_msgSend_fpret" => {
                return self.msg_send(at, false);
            }
            "objc_msgSendSuper2" | "objc_msgSendSuper" => return self.msg_send(at, true),
            "objc_alloc" | "objc_alloc_init" | "objc_opt_new" => {
                let c = show(&self.regs[0]);
                let what = if n == "objc_alloc" { "alloc" } else { "new" };
                let r = E::Call(Rc::new(CallE {
                    name: what.into(),
                    text: format!("[{c} {what}]").into(),
                    inner: None,
                }));
                self.clobber_after_call(r);
                return;
            }
            "objc_opt_class"
            | "objc_opt_self"
            | "objc_opt_isKindOfClass"
            | "objc_opt_respondsToSelector" => {
                let r = self.regs[0].clone();
                self.clobber_after_call(r);
                return;
            }
            "objc_storeStrong" | "objc_storeWeak" => {
                let (a, v) = (self.regs[0].clone(), self.regs[1].clone());
                self.store(at, &a, v);
                return;
            }
            "objc_loadWeakRetained" | "objc_loadWeak" => {
                let a = self.regs[0].clone();
                let r = self.load(&a, 64, false);
                self.clobber_after_call(r);
                return;
            }
            "objc_setProperty_nonatomic"
            | "objc_setProperty_nonatomic_copy"
            | "objc_setProperty_atomic"
            | "objc_setProperty_atomic_copy"
            | "objc_setProperty" => {
                let (b, v, o) = (
                    self.regs[0].clone(),
                    self.regs[2].clone(),
                    self.regs[3].clone(),
                );
                let t = self.field(&b, &o);
                if matches!(t, E::Field(..)) {
                    self.record_write(at, &t, &v);
                }
                return;
            }
            "objc_getProperty" => {
                let (b, o) = (self.regs[0].clone(), self.regs[2].clone());
                let r = self.field(&b, &o);
                self.clobber_after_call(r);
                return;
            }
            _ => {}
        }
        if is_bookkeeping(n) {
            return;
        }
        // Plain C / Swift function. Show the arguments that carry meaning.
        let shown = short_import(n);
        let arity = known_arity(n);
        let args: Vec<E> = match arity {
            Some(k) => (0..k)
                .map(|i| self.blockify(self.regs[i].clone()))
                .collect(),
            None => {
                let mut v: Vec<E> = (0..4)
                    .map(|i| self.blockify(self.regs[i].clone()))
                    .collect();
                while v.last().is_some_and(|e| !e.meaningful()) {
                    v.pop();
                }
                v
            }
        };
        let text = format!(
            "{shown}({})",
            args.iter()
                .map(|a| show_d(a, 1))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let r = self.record_call(at, &shown, text, "", &args);
        self.clobber_after_call(r);
        self.walk_blocks(&shown, &args);
    }

    fn call_method(&mut self, at: u64, name: &str) {
        // `Class selector` (Objective-C) or a Swift name.
        let (cls, sel) = name.split_once(' ').unwrap_or(("", name));
        let recv = match &self.regs[0] {
            E::Unknown => cls.to_string(),
            r => show(r),
        };
        if name.contains(' ') {
            self.send(at, &recv, sel);
        } else {
            let text = format!("{name}()");
            let r = self.record_call(at, name, text, "", &[]);
            self.clobber_after_call(r);
        }
    }

    fn call(&mut self, at: u64, target: u64, depth: u8) {
        let img = self.names.image();
        if let Some(sym) = img.import_at(target) {
            let n = sym.display_name().to_string();
            return self.call_import(at, &n);
        }
        if let Some(n) = self.hints.methods.get(&target).cloned() {
            return self.call_method(at, &n);
        }
        if self.helper_depth < 3 && self.is_helper(target) {
            self.helper_depth += 1;
            self.inline(at, target, depth + 1);
            self.helper_depth -= 1;
            return;
        }
        // A small unnamed inner function: walk it with the caller's values,
        // so `arg0.field_0x50` reads as `self._lastActivityTime`.
        if self.via.len() < 3
            && img.import_at(target).is_none()
            && img
                .symbols
                .binary_search_by_key(&target, |s| s.addr.0)
                .is_err()
            && let Some(end) = self.fn_end(target)
            && end > target
            && end - target <= 1600
        {
            self.inline_fn(target, end, format!("sub_{target:x}"));
            // If the walk did not leave a fresh value in x0, name the result.
            // A constant is the last path's return value, not the answer.
            if matches!(self.regs[0], E::SelfObj | E::Arg(_) | E::Unknown | E::K(_))
                || self.regs[0].has_bits()
                || self.regs[0].has_stack()
            {
                self.regs[0] = E::Call(Rc::new(CallE {
                    name: format!("sub_{target:x}").into(),
                    text: format!("sub_{target:x}(…)").into(),
                    inner: None,
                }));
            }
            return;
        }
        if let Some(s) = img
            .symbols
            .binary_search_by_key(&target, |s| s.addr.0)
            .ok()
            .and_then(|i| img.symbols.get(i))
        {
            let n = s.display_name().to_string();
            return self.call_import(at, &n);
        }
        let text = format!("sub_{target:x}(…)");
        if !self.callees.contains(&target) && self.callees.len() < 40 {
            self.callees.push(target);
        }
        let r = self.record_call(at, &format!("sub_{target:x}"), text, "", &[]);
        self.clobber_after_call(r);
    }

    /// A tiny compiler-made helper (outlined code or an `objc_msgSend$sel`
    /// stub) whose work belongs to the caller.
    fn is_helper(&self, target: u64) -> bool {
        let img = self.names.image();
        if self
            .names
            .section(target)
            .is_some_and(|s| s.ends_with("__objc_stubs"))
        {
            return true;
        }
        if let Some((s, e)) = img.known_range_at(target) {
            return e - s <= 64;
        }
        if !img.function_ranges.is_empty() {
            return false;
        }
        // No function table: a short stub with no frame set-up.
        let Some(first) = word(img, target) else {
            return false;
        };
        let prologue = (first >> 30) == 2
            && matches!(first & 0x3fc0_0000, 0x2980_0000 | 0x2900_0000)
            && (first >> 10) & 31 == 30;
        if prologue || first == 0xd503_237f || first & 0xff00_03ff == 0xd100_03ff {
            return false;
        }
        let known = |a: u64| self.hints.methods.contains_key(&a);
        sweep_end(img, target, &known) - target <= 64
    }

    fn inline(&mut self, site: u64, target: u64, depth: u8) {
        let img = self.names.image();
        let end = match img.known_range_at(target) {
            Some(r) => r.1,
            None => {
                let known = |a: u64| self.hints.methods.contains_key(&a);
                sweep_end(img, target, &known)
            }
        }
        .min(target + 64);
        let saved_mode = self.site_mode;
        self.site_mode = true;
        let mut buf = Vec::new();
        let mut pc = target;
        while pc < end {
            let Some(w) = word(img, pc) else { break };
            buf.clear();
            a64::lift(w, pc, &mut buf);
            if let Flow::Stop = self.run(site, &buf, w, (target, end), depth) {
                break;
            }
            pc += 4;
        }
        self.site_mode = saved_mode;
    }

    /// Evaluate one machine instruction's IR. `site` is the address steps are
    /// reported at (the call site when inlining), `range` the code being
    /// walked (branches outside it are tail calls).
    fn run(&mut self, site: u64, ir: &[Insn], word: u32, range: (u64, u64), depth: u8) -> Flow {
        if self.budget == 0 {
            self.truncated = true;
            return Flow::Stop;
        }
        self.budget -= 1;
        self.temps.clear();
        let site_mode = self.site_mode;
        let at = |i: &Insn| if site_mode { site } else { i.addr };
        let flag = |v: &Var| matches!(v, Var::Reg { id, .. } if (33..37).contains(&(id.0 & 0xff)));
        let reads_flags = ir.iter().any(|i| match &i.op {
            Op::Copy { a, .. } | Op::Un { a, .. } => flag(a),
            Op::Bin { a, b, .. } => flag(a) || flag(b),
            Op::CBranch { cond, .. } => flag(cond),
            _ => false,
        });
        for i in ir {
            match &i.op {
                Op::Copy { dst, a } => {
                    let v = self.val(a);
                    self.put(at(i), dst, v);
                }
                Op::Load { dst, addr } => {
                    let a = self.val(addr);
                    let fp = matches!(dst, Place::Reg { id, .. } if is_v(*id));
                    let v = self.load(&a, dst.width(), fp);
                    match dst {
                        Place::Temp { id, .. } => {
                            self.temps.insert(*id, v);
                        }
                        Place::Reg { id, .. } => self.set_reg(*id, v),
                    }
                }
                Op::Store { addr, a } => {
                    let (ad, v) = (self.val(addr), self.val(a));
                    self.store(at(i), &ad, v);
                }
                Op::Bin { dst, op, a, b } => {
                    let v = bin(*op, self.val(a), self.val(b));
                    self.put(at(i), dst, v);
                }
                Op::Un { dst, op, a } => {
                    let x = self.val(a);
                    let v = match (op, &x) {
                        (_, E::K(k)) => E::K(match op {
                            UnOp::Neg => k.wrapping_neg(),
                            UnOp::Not => !k,
                            UnOp::Popcount => u64::from(k.count_ones()),
                        }),
                        (UnOp::Neg, _) => E::Un("-", x.rc()),
                        (UnOp::Not, _) => E::Un("~", x.rc()),
                        (UnOp::Popcount, _) => E::Unknown,
                    };
                    self.put(at(i), dst, v);
                }
                Op::Zext { dst, a } | Op::Sext { dst, a } | Op::Trunc { dst, a } => {
                    let v = self.val(a);
                    let v = match (&v, dst.width()) {
                        (E::K(k), w) if w < 64 => E::K(k & ((1u64 << w) - 1)),
                        _ => v,
                    };
                    match dst {
                        Place::Temp { id, .. } => {
                            self.temps.insert(*id, v);
                        }
                        Place::Reg { id, .. } => self.set_reg(*id, v),
                    }
                }
                Op::Extract { dst, a, lo, .. } => {
                    let v = match self.val(a) {
                        E::K(k) => E::K(k >> lo.min(&63)),
                        x if *lo == 0 => x,
                        _ => E::Unknown,
                    };
                    match dst {
                        Place::Temp { id, .. } => {
                            self.temps.insert(*id, v);
                        }
                        Place::Reg { id, .. } => self.set_reg(*id, v),
                    }
                }
                Op::Concat { dst, lo, .. } => {
                    let v = self.val(lo);
                    match dst {
                        Place::Temp { id, .. } => {
                            self.temps.insert(*id, v);
                        }
                        Place::Reg { id, .. } => self.set_reg(*id, v),
                    }
                }
                Op::CBranch { cond, .. } => {
                    // Flag-based branches were reported at their `cmp`;
                    // here only zero and bit tests (cbz/tbz).
                    if !reads_flags {
                        let c = self.val(cond);
                        self.branch_cond(at(i), &c);
                    }
                }
                Op::Branch { target } => {
                    if *target < range.0 || *target >= range.1 {
                        self.call(at(i), *target, depth);
                        if depth > 0 {
                            return Flow::Stop;
                        }
                    }
                }
                Op::Call { target } => self.call(at(i), *target, depth),
                Op::CallInd { target } | Op::BranchInd { target } => {
                    let tail = matches!(i.op, Op::BranchInd { .. });
                    match self.val(target) {
                        E::Import(n) => self.call_import(at(i), &n),
                        E::K(t) if self.names.image().import_at(t).is_some() => {
                            self.call(at(i), t, depth)
                        }
                        E::K(t) if !tail => self.call(at(i), t, depth),
                        other if !tail => {
                            let text = format!("{}(…)", show_d(&other, 1));
                            let r = self.record_call(at(i), "callback", text, "", &[]);
                            self.clobber_after_call(r);
                        }
                        _ => {}
                    }
                    if tail && depth > 0 {
                        return Flow::Stop;
                    }
                }
                Op::Return => {
                    if depth > 0 {
                        return Flow::Stop;
                    }
                }
                Op::Intrinsic(x) => {
                    if x.name == "a64.fp" {
                        self.fp(at(i), word);
                    } else if x.name == "a64.simd" || x.name == "a64.simd_mem" {
                        self.set_reg(vreg(word & 31), E::Unknown);
                    } else if let Some(o) = &x.out {
                        self.put(at(i), o, E::Unknown);
                    }
                }
                Op::Undef { dst } => self.put(at(i), dst, E::Unknown),
            }
        }
        Flow::Next
    }

    /// A floating-point register as a value (`fmov d0, #1.0` and `movi`
    /// leave raw bits; interpret them as a number of the instruction's size).
    fn fv(&self, n: u32, double: bool) -> E {
        match self.reg(vreg(n)) {
            E::K(bits) if double => E::F(f64::from_bits(bits)),
            E::K(bits) => E::F(f64::from(f32::from_bits(bits as u32))),
            e => e,
        }
    }

    fn xv(&self, n: u32) -> E {
        if n == 31 { E::K(0) } else { self.reg(xreg(n)) }
    }

    /// Scalar floating-point instructions (lifted as `a64.fp` intrinsics).
    fn fp(&mut self, at: u64, w: u32) {
        let (rd, rn, rm, ra) = (w & 31, (w >> 5) & 31, (w >> 16) & 31, (w >> 10) & 31);
        let double = (w >> 22) & 3 == 1;
        if w & 0x5f20_0c00 == 0x1e20_0800 {
            let op = match (w >> 12) & 0xf {
                0 => "*",
                1 => "/",
                2 => "+",
                3 => "-",
                4 | 6 => "max",
                5 | 7 => "min",
                _ => "*",
            };
            let v = bin_f(op, self.fv(rn, double), self.fv(rm, double));
            let v = if (w >> 12) & 0xf == 8 {
                E::Un("-", v.rc())
            } else {
                v
            };
            self.maybe_compute(at, &v);
            self.set_reg(vreg(rd), v);
        } else if w & 0x5f20_fc00 == 0x1e20_2000 {
            let b = if w & 8 != 0 {
                E::F(0.0)
            } else {
                self.fv(rm, double)
            };
            let a = self.fv(rn, double);
            self.compare_step(at, a.clone(), b.clone());
            self.flags = Some(Rc::new(Flags::Cmp(a.clone(), b.clone())));
            let c = E::Bin("fcmp", a.rc(), b.rc());
            for f in 0..4 {
                self.set_reg(RegId(FLAG_N + f), c.clone());
            }
        } else if w & 0x5f20_7c00 == 0x1e20_4000 {
            let x = self.fv(rn, double);
            let v = match (w >> 15) & 0x3f {
                0 | 4 | 5 | 7 => x,
                1 => E::Un("abs ", x.rc()),
                2 => E::Un("-", x.rc()),
                3 => E::Un("sqrt ", x.rc()),
                8..=15 => E::Un("round ", x.rc()),
                _ => E::Unknown,
            };
            self.set_reg(vreg(rd), v);
        } else if w & 0x5f20_fc00 == 0x1e20_0000 {
            let opc = (w >> 16) & 7;
            let rmode = (w >> 19) & 3;
            match (rmode, opc) {
                (0, 2) | (0, 3) => {
                    let v = self.xv(rn);
                    self.set_reg(vreg(rd), v);
                }
                (_, 0) | (_, 1) | (0, 4) | (0, 5) => {
                    let v = match self.fv(rn, double) {
                        E::F(f) => E::K(f as i64 as u64),
                        e => E::Un("(int)", e.rc()),
                    };
                    self.set_reg(xreg(rd), v);
                }
                (_, 6) => {
                    let v = self.reg(vreg(rn));
                    self.set_reg(xreg(rd), v);
                }
                (_, 7) => {
                    let v = self.xv(rn);
                    self.set_reg(vreg(rd), v);
                }
                _ => self.set_reg(vreg(rd), E::Unknown),
            }
        } else if w & 0x5f20_0c00 == 0x1e20_0c00 {
            let v = E::Bin("?:", self.fv(rn, double).rc(), self.fv(rm, double).rc());
            self.set_reg(vreg(rd), v);
        } else if w & 0x5f00_0000 == 0x1f00_0000 {
            let (n, m, a) = (
                self.fv(rn, double),
                self.fv(rm, double),
                self.fv(ra, double),
            );
            let prod = bin_f("*", n, m);
            let v = match ((w >> 21) & 1, (w >> 15) & 1) {
                (0, 0) => bin_f("+", a, prod),
                (0, 1) => bin_f("-", a, prod),
                (1, 0) => E::Un("-", bin_f("+", a, prod).rc()),
                _ => bin_f("-", prod, a),
            };
            self.maybe_compute(at, &v);
            self.set_reg(vreg(rd), v);
        } else {
            self.set_reg(vreg(rd), E::Unknown);
        }
    }
}

enum Flow {
    Next,
    Stop,
}

fn bin_f(op: &'static str, a: E, b: E) -> E {
    match (op, &a, &b) {
        ("+", E::F(x), E::F(y)) => E::F(x + y),
        ("-", E::F(x), E::F(y)) => E::F(x - y),
        ("*", E::F(x), E::F(y)) => E::F(x * y),
        ("/", E::F(x), E::F(y)) if *y != 0.0 => E::F(x / y),
        ("*", E::F(o), _) if *o == 1.0 => b,
        ("*", _, E::F(o)) if *o == 1.0 => a,
        _ if a.is_unknown() && b.is_unknown() => E::Unknown,
        _ => E::Bin(op, a.rc(), b.rc()),
    }
}

fn bin(op: BinOp, a: E, b: E) -> E {
    use BinOp::*;
    if matches!(op, Add | Sub | Mul | Udiv | Sdiv) && (a.has_bits() || b.has_bits()) {
        return E::Unknown;
    }
    match op {
        Add => match (&a, &b) {
            (E::K(x), E::K(y)) => E::K(x.wrapping_add(*y)),
            (E::Stack(o), E::K(n)) | (E::K(n), E::Stack(o)) => E::Stack(o + *n as i64),
            (E::K(0), _) => b,
            (_, E::K(0)) => a,
            _ if a.is_unknown() || b.is_unknown() => E::Unknown,
            _ => E::Bin("+", a.rc(), b.rc()),
        },
        Sub => match (&a, &b) {
            (E::K(x), E::K(y)) => E::K(x.wrapping_sub(*y)),
            (E::Stack(o), E::K(n)) => E::Stack(o - *n as i64),
            (_, E::K(0)) => a,
            _ if a.is_unknown() && b.is_unknown() => E::Unknown,
            _ => E::Bin("-", a.rc(), b.rc()),
        },
        Or => match (&a, &b) {
            (E::K(x), E::K(y)) => E::K(x | y),
            (E::K(0), _) => b,
            (_, E::K(0)) => a,
            _ => E::Bin("|", a.rc(), b.rc()),
        },
        And => match (&a, &b) {
            (E::K(x), E::K(y)) => E::K(x & y),
            _ => E::Bin("&", a.rc(), b.rc()),
        },
        Xor => match (&a, &b) {
            (E::K(x), E::K(y)) => E::K(x ^ y),
            _ => E::Bin("^", a.rc(), b.rc()),
        },
        Shl => match (&a, &b) {
            (E::K(x), E::K(y)) => E::K(x.checked_shl(*y as u32).unwrap_or(0)),
            (_, E::K(0)) => a,
            _ => E::Bin("<<", a.rc(), b.rc()),
        },
        Lshr | Ashr => match (&a, &b) {
            (E::K(x), E::K(y)) => E::K(x.checked_shr(*y as u32).unwrap_or(0)),
            (_, E::K(0)) => a,
            _ => E::Bin(">>", a.rc(), b.rc()),
        },
        Mul => match (&a, &b) {
            (E::K(x), E::K(y)) => E::K(x.wrapping_mul(*y)),
            _ if a.is_unknown() || b.is_unknown() => E::Unknown,
            _ => E::Bin("*", a.rc(), b.rc()),
        },
        Udiv | Sdiv => match (&a, &b) {
            (E::K(x), E::K(y)) if *y != 0 => E::K(x / y),
            _ if a.is_unknown() || b.is_unknown() => E::Unknown,
            _ => E::Bin("/", a.rc(), b.rc()),
        },
        Urem | Srem => E::Bin("%", a.rc(), b.rc()),
        Eq => E::Bin("==", a.rc(), b.rc()),
        Ne => E::Bin("!=", a.rc(), b.rc()),
        Ult | Slt => E::Bin("<", a.rc(), b.rc()),
        Ule | Sle => E::Bin("<=", a.rc(), b.rc()),
        Carry | Scarry | Sborrow => E::Unknown,
    }
}

// ---- branch conditions in words ------------------------------------------------

/// An operand of a condition: a number as is, anything else as code.
fn cond_operand(e: &E) -> Option<String> {
    if let Some(n) = e.number() {
        return Some(n);
    }
    match e {
        E::K(0) => Some("0".into()),
        E::F(f) => Some(fmt_f(*f)),
        E::Unknown => None,
        x if x.has_stack() || x.has_bits() || !x.meaningful() => None,
        x => Some(format!("`{}`", clip(&show_plain(x), 70))),
    }
}

/// Looks like a yes/no value (`isPlaying`, `shouldPrefetch`, `enabled`).
fn boolish(e: &E) -> bool {
    let n = match e {
        E::Call(c) => c.name.to_string(),
        E::Field(_, n) => n.to_string(),
        E::Un("(int)", a) => return boolish(a),
        _ => return false,
    };
    let ws = words(n.trim_start_matches('_'));
    ws.first().is_some_and(|w| {
        matches!(
            w.as_str(),
            "is" | "has" | "should" | "can" | "did" | "was" | "will" | "allows" | "needs"
        )
    }) || ws
        .last()
        .is_some_and(|w| matches!(w.as_str(), "enabled" | "visible" | "active" | "playing"))
}

/// `v` is zero (`zero == true`) or not, in words.
fn zero_text(v: &E, zero: bool) -> Option<String> {
    if let E::Bin("&", x, m) = v
        && let E::K(m) = **m
        && m.is_power_of_two()
    {
        return bit_text(x, m.trailing_zeros(), !zero);
    }
    // Nil checks on the object itself or an argument are not news.
    if matches!(v, E::SelfObj | E::Arg(_)) {
        return Some(String::new());
    }
    let x = cond_operand(v)?;
    if v.number().is_some() {
        return None;
    }
    let unnamed = matches!(v, E::Call(c) if c.name.starts_with("sub_"));
    Some(if boolish(v) {
        format!("{x} is {}", if zero { "false" } else { "true" })
    } else if v.objectish() && !unnamed {
        format!("{x} is {}", if zero { "missing (nil)" } else { "set" })
    } else {
        format!("{x} is {}0", if zero { "" } else { "not " })
    })
}

/// Bit `bit` of `v` is set (`set == true`) or clear.
fn bit_text(v: &E, bit: u32, set: bool) -> Option<String> {
    let x = cond_operand(v)?;
    Some(match bit {
        0 => {
            format!("{x} is {}", if set { "true" } else { "false" })
        }
        31 | 63 => format!("{x} is {}negative", if set { "" } else { "not " }),
        b => format!("bit {b} of {x} is {}", if set { "set" } else { "clear" }),
    })
}

/// Does condition code `cc` hold for constant flags `nzcv`?
fn eval_cc(nzcv: u8, cc: u8) -> bool {
    let (n, z, c, v) = (nzcv & 8 != 0, nzcv & 4 != 0, nzcv & 2 != 0, nzcv & 1 != 0);
    let base = match cc >> 1 {
        0 => z,
        1 => c,
        2 => n,
        3 => v,
        4 => c && !z,
        5 => n == v,
        6 => n == v && !z,
        _ => true,
    };
    if cc & 1 == 1 && cc != 15 { !base } else { base }
}

/// Condition code `cc` applied to the flags from `f`, in words.
fn cc_text(f: &Flags, cc: u8) -> Option<String> {
    match f {
        Flags::Cmp(a, b) => {
            let op = match cc {
                0 => "equals",
                1 => "is not",
                2 | 5 | 10 => "is at least",
                3 | 4 | 11 => "is less than",
                8 | 12 => "is more than",
                9 | 13 => "is at most",
                _ => return None,
            };
            if matches!(b, E::K(0)) && cc <= 1 {
                return zero_text(a, cc == 0);
            }
            if matches!(a, E::K(0)) && cc <= 1 {
                return zero_text(b, cc == 0);
            }
            if !(a.meaningful() || b.meaningful()) {
                return None;
            }
            Some(format!("{} {op} {}", cond_operand(a)?, cond_operand(b)?))
        }
        Flags::Test(x) => match cc {
            0 => zero_text(x, true),
            1 => zero_text(x, false),
            4 => Some(format!("{} is negative", cond_operand(x)?)),
            5 => Some(format!("{} is not negative", cond_operand(x)?)),
            _ => None,
        },
        Flags::Ccmp {
            prev,
            cc: pcc,
            a,
            b,
            nzcv,
        } => {
            let this = cc_text(&Flags::Cmp(a.clone(), b.clone()), cc)?;
            if eval_cc(*nzcv, cc) {
                Some(format!("{} or {this}", cc_text(prev, pcc ^ 1)?))
            } else {
                Some(format!("{} and {this}", cc_text(prev, *pcc)?))
            }
        }
    }
}

/// The comparison inside a branch condition: `(a, "cmp", b)` for a
/// subtraction or float compare, `(x, "zero", _)` for a zero test.
fn find_compare(c: &E) -> Option<(E, &'static str, E)> {
    match c {
        E::Bin("-" | "fcmp", a, b) => Some(((**a).clone(), "cmp", (**b).clone())),
        E::Bin("==" | "!=", a, b) if matches!(**b, E::K(0)) => {
            find_compare(a).or_else(|| Some(((**a).clone(), "zero", E::Unknown)))
        }
        E::Bin("&", a, b) if matches!(**b, E::K(_)) => {
            find_compare(a).or_else(|| Some(((**a).clone(), "zero", E::Unknown)))
        }
        E::Bin(_, a, b) => find_compare(a).or_else(|| find_compare(b)),
        E::Un(_, a) => find_compare(a),
        _ => None,
    }
}

fn plain_name(e: &E) -> String {
    match e {
        E::Field(b, n) if **b == E::SelfObj => format!("its `{n}`"),
        E::Call(c) if is_time_name(&c.name) => "the current time".into(),
        E::Call(c) if c.inner.is_some() => c.inner.as_deref().map(plain_name).unwrap_or_default(),
        E::Un("(int)", a) => plain_name(a),
        E::Call(_) => format!("the result of `{}`", clip(&show_plain(e), 70)),
        _ => format!("`{}`", clip(&show_plain(e), 80)),
    }
}

fn plain_compute(op: &str, a: &E, b: &E, code: &str) -> (String, Vec<&'static str>) {
    let c = clip(code, 120);
    let num = |e: &E| match e {
        E::K(k) => Some(*k as f64),
        E::F(f) => Some(*f),
        _ => None,
    };
    match op {
        "-" if a.has_time() || b.has_time() => (
            format!("Works out how much time has passed: `{c}`."),
            vec!["time", "duration"],
        ),
        "+" if num(b) == Some(1.0) || num(a) == Some(1.0) => {
            (format!("Adds one: `{c}` (a counter)."), vec!["counter"])
        }
        "*" if num(b) == Some(100.0) || num(a) == Some(100.0) => (
            format!("Turns a fraction into a percentage: `{c}`."),
            vec!["percent"],
        ),
        "*" | "/"
            if [1000.0, 1e6, 1e9, 60.0, 3600.0, 86400.0]
                .iter()
                .any(|u| num(b) == Some(*u) || num(a) == Some(*u)) =>
        {
            (
                format!("Converts units (e.g. seconds ↔ milliseconds): `{c}`."),
                vec!["units"],
            )
        }
        "/" => (
            format!("Divides one value by another (a rate, average or share): `{c}`."),
            vec!["ratio"],
        ),
        "*" => (
            format!("Multiplies (scales/weights) a value: `{c}`."),
            vec!["weight"],
        ),
        "max" | "min" => (format!("Clamps a value: `{c}`."), vec!["threshold"]),
        _ => (format!("Calculates `{c}`."), Vec::new()),
    }
}

fn plain_write(target: &str, name: &str, v: &E) -> (String, Vec<&'static str>) {
    let field = format!("`{}`", target.trim_start_matches("self."));
    let _ = name;
    if let E::Bin(op @ ("+" | "-"), a, b) = v
        && show(a) == target
        && matches!(**b, E::K(_))
    {
        let n = show(b);
        let verb = if *op == "+" { "Adds" } else { "Subtracts" };
        let prep = if *op == "+" { "to" } else { "from" };
        return (
            format!("{verb} {n} {prep} the counter {field}."),
            vec!["counter"],
        );
    }
    if v.has_time() {
        let what = if matches!(v, E::Call(_)) {
            "the current time"
        } else {
            "a time value"
        };
        return (
            format!("Remembers {what} in {field}."),
            vec!["time", "timestamp"],
        );
    }
    if let Some(n) = v.number() {
        return (format!("Sets {field} to {n}."), Vec::new());
    }
    match v {
        E::Call(_) => (
            format!("Saves `{}` in {field}.", clip(&show_plain(v), 70)),
            Vec::new(),
        ),
        E::K(0) => (format!("Clears {field}."), Vec::new()),
        _ => (
            format!("Updates {field} to `{}`.", clip(&show_plain(v), 80)),
            Vec::new(),
        ),
    }
}

fn is_bookkeeping(n: &str) -> bool {
    if is_swift_plumbing(n) {
        return true;
    }
    const P: &[&str] = &[
        "objc_retain",
        "objc_release",
        "objc_autorelease",
        "objc_claimAutoreleasedReturnValue",
        "objc_unsafeClaimAutoreleasedReturnValue",
        "objc_destroyWeak",
        "objc_initWeak",
        "objc_copyWeak",
        "objc_moveWeak",
        "objc_enumerationMutation",
        "objc_autoreleasePoolPush",
        "objc_autoreleasePoolPop",
        "objc_sync_enter",
        "objc_sync_exit",
        "swift_retain",
        "swift_release",
        "swift_bridgeObjectRetain",
        "swift_bridgeObjectRelease",
        "swift_unknownObjectRetain",
        "swift_unknownObjectRelease",
        "swift_beginAccess",
        "swift_endAccess",
        "swift_once",
        "swift_getObjCClassMetadata",
        "swift_getObjCClassFromMetadata",
        "swift_unknownObjectWeak",
        "swift_weak",
        "swift_allocObject",
        "swift_deallocObject",
        "swift_getKeyPath",
        "swift_getTypeByMangledName",
        "stack_chk_fail",
        "Block_copy",
        "Block_release",
        "Block_object_assign",
        "Block_object_dispose",
        "dispatch_once",
        "os_unfair_lock",
        "pthread_mutex",
    ];
    P.iter().any(|p| n.starts_with(p))
}

fn known_arity(n: &str) -> Option<usize> {
    Some(match n {
        "CACurrentMediaTime"
        | "mach_absolute_time"
        | "mach_continuous_time"
        | "arc4random"
        | "CFAbsoluteTimeGetCurrent"
        | "rand"
        | "random" => 0,
        "arc4random_uniform" | "time" | "sqrt" | "floor" | "ceil" | "round" | "exp" | "log" => 1,
        "pow" | "fmod" | "dispatch_async" | "dispatch_sync" | "dispatch_time" => 2,
        "dispatch_after" => 3,
        _ => return None,
    })
}

/// A readable name for an import: Swift's demangled
/// `Foundation.Date.init() -> Foundation.Date` becomes `Date.init`.
fn short_import(n: &str) -> String {
    if let Some(p) = swift_path(n) {
        let parts: Vec<&str> = p.split('.').collect();
        return if parts.len() > 2 {
            parts[parts.len() - 2..].join(".")
        } else {
            p
        };
    }
    let head = n.split(" -> ").next().unwrap_or(n);
    let head = head.split('(').next().unwrap_or(head);
    let parts: Vec<&str> = head.split('.').collect();
    if parts.len() > 2 {
        parts[parts.len() - 2..].join(".")
    } else {
        head.to_string()
    }
}

fn word(img: &Image, pc: u64) -> Option<u32> {
    let o = usize::try_from(img.va_to_offset(pc)?).ok()?;
    let b = img.bytes().get(o..o.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

/// A call to `target` never returns (`abort`, `__stack_chk_fail`, …).
pub fn is_noreturn_target(img: &Image, target: u64) -> bool {
    noreturn_import(img, target)
}

fn noreturn_import(img: &Image, target: u64) -> bool {
    img.import_at(target).is_some_and(|s| {
        let n = s.name.as_str();
        n.contains("stack_chk_fail")
            || n.ends_with("abort")
            || n.contains("objc_terminate")
            || n.contains("__assert")
            || n.contains("swift_unexpectedError")
            || n.contains("fatalError")
            || n.ends_with("_exit")
    })
}

/// Where a function that starts at `start` ends, when the file has no
/// function-start table: follow forward branches, and stop at a return,
/// an indirect jump or a tail call (a `b` after the frame was torn down, or
/// to another known function) once no forward branch reaches further.
pub fn sweep_end(img: &Image, start: u64, known: &dyn Fn(u64) -> bool) -> u64 {
    let code_end = img
        .code
        .iter()
        .find(|c| start >= c.start && start < c.end)
        .map(|c| c.end)
        .unwrap_or(start + 0x4000);
    let mut pc = start;
    let mut maxt = start;
    let mut torn = false;
    for _ in 0..32768 {
        if pc >= code_end {
            return pc;
        }
        let Some(w) = word(img, pc) else { return pc };
        let next = pc + 4;
        let sext = |v: u64, bits: u32| -> i64 { ((v << (64 - bits)) as i64) >> (64 - bits) };
        let mut end_here = false;
        if w & 0xfc00_0000 == 0x1400_0000 {
            // B
            let t = pc.wrapping_add((sext(u64::from(w & 0x03ff_ffff), 26) * 4) as u64);
            let intra = t > pc && t < pc + 0x10000 && t < code_end && !torn && !known(t);
            if intra {
                maxt = maxt.max(t);
            } else if pc >= maxt {
                end_here = true;
            }
            torn = false;
        } else if w & 0xff00_0010 == 0x5400_0000 || w & 0x7e00_0000 == 0x3400_0000 {
            // B.cond, CBZ/CBNZ
            let t = pc.wrapping_add((sext(u64::from((w >> 5) & 0x7ffff), 19) * 4) as u64);
            if t > pc && t < code_end {
                maxt = maxt.max(t);
            }
            torn = false;
        } else if w & 0x7e00_0000 == 0x3600_0000 {
            // TBZ/TBNZ
            let t = pc.wrapping_add((sext(u64::from((w >> 5) & 0x3fff), 14) * 4) as u64);
            if t > pc && t < code_end {
                maxt = maxt.max(t);
            }
            torn = false;
        } else if w & 0xfe1f_f000 == 0xd61f_0000 || w & 0xfffffbff == 0xd65f0bff {
            // RET / BR / BLR-less indirect jumps (incl. pointer-auth forms)
            let is_blr = w & 0xffff_fc1f == 0xd63f_0000 || w & 0xfeff_f800 == 0xd63f_0800;
            if !is_blr && pc >= maxt {
                end_here = true;
            }
        } else if w & 0xfc00_0000 == 0x9400_0000 {
            // BL to a function that never returns ends this path.
            let t = pc.wrapping_add((sext(u64::from(w & 0x03ff_ffff), 26) * 4) as u64);
            if noreturn_import(img, t) && pc >= maxt {
                end_here = true;
            }
        } else if (w >> 30) == 2
            && matches!(w & 0x3fc0_0000, 0x28c0_0000 | 0x2940_0000 | 0x29c0_0000)
            && (w >> 10) & 31 == 30
        {
            // ldp x29, x30, … — the frame is being torn down.
            torn = true;
        } else if w == 0xd503_23ff || w == 0xd503_23bf {
            // autibsp / autiasp
            torn = true;
        }
        if end_here || (pc >= maxt && known(next)) {
            return next;
        }
        pc = next;
    }
    pc
}

/// The extent `[start, end)` of the function containing `addr` (`addr` is
/// taken as the start when nothing better is known).
pub fn extent(
    img: &Image,
    addr: u64,
    analysis: Option<&Analysis>,
    known: &dyn Fn(u64) -> bool,
) -> Option<(u64, u64)> {
    if let Some(f) = analysis.and_then(|a| a.function_containing(addr)) {
        let end = f
            .ranges
            .iter()
            .map(|r| r.1)
            .max()
            .unwrap_or(f.entry + f.size);
        return Some((f.entry, end));
    }
    let i = img.function_ranges.partition_point(|&(s, _)| s <= addr);
    if let Some(&(s, e)) = i.checked_sub(1).and_then(|j| img.function_ranges.get(j))
        && addr < e
    {
        return Some((s, e));
    }
    word(img, addr)?;
    Some((addr, sweep_end(img, addr, known)))
}

/// Explain the ARM64 function containing `addr`.
pub fn explain(
    img: &Image,
    names: &Names,
    hints: &Hints,
    addr: u64,
    analysis: Option<&Analysis>,
) -> Result<Explanation, String> {
    if img.arch != Arch::Aarch64 {
        return Err(format!(
            "explaining calculations needs ARM64 code; this file is {:?} (open the arm64 slice)",
            img.arch
        ));
    }
    if img.encrypted {
        let inside = img
            .encrypted_range
            .is_none_or(|(s, e)| addr >= s && addr < e);
        if inside {
            return Err("this code is App Store–encrypted on disk, so its instructions can't be read; analyse a decrypted copy or the Android build".into());
        }
    }
    let known = |a: u64| hints.methods.contains_key(&a);
    let (start, end) = extent(img, addr, analysis, &known).ok_or("address is not in the file")?;
    let mut st = St::new(names, hints);
    let n = st.walk(start, end, 0);
    let name = hints.methods.get(&start).cloned().or_else(|| {
        img.symbols
            .binary_search_by_key(&start, |s| s.addr.0)
            .ok()
            .and_then(|i| img.symbols.get(i))
            .map(|s| s.display_name().trim_start_matches('_').to_string())
    });
    Ok(finish(st, start, end - start, n, name))
}

const TAG_PHRASES: &[(&str, &str)] = &[
    ("duration", "measures how much time passes"),
    ("timestamp", "records when things happen"),
    ("time", "works with the clock"),
    ("counter", "counts things"),
    ("percent", "computes percentages"),
    ("ratio", "computes rates or averages"),
    ("weight", "weights or scales values"),
    ("threshold", "compares values against limits"),
    ("log", "reports what happened to analytics"),
    (
        "experiment",
        "depends on remotely controlled experiment settings",
    ),
    ("prefetch", "loads content ahead of time"),
    ("playback", "controls media playback"),
    ("notify", "deals with notifications or badges"),
    ("timer", "schedules work for later"),
    ("feed", "updates a scrolling list"),
    ("network", "talks to the network"),
    ("random", "uses randomness"),
    ("haptic", "gives haptic feedback"),
    ("settings", "reads or saves stored settings"),
];

fn finish(st: St, entry: u64, size: u64, insns: u32, name: Option<String>) -> Explanation {
    let mut tags: Vec<&'static str> = Vec::new();
    for s in &st.steps {
        for t in &s.tags {
            if !tags.contains(t) {
                tags.push(t);
            }
        }
    }
    let phrases: Vec<&str> = TAG_PHRASES
        .iter()
        .filter(|(t, _)| tags.contains(t))
        .filter(|(t, _)| !(*t == "time" && tags.contains(&"duration")))
        .map(|(_, p)| *p)
        .collect();
    let one_line = if phrases.is_empty() {
        if st.calls.is_empty() {
            "This function mostly moves data around (no calls or calculations stand out).".into()
        } else {
            format!(
                "This function mainly hands work to other code: {}.",
                st.calls
                    .iter()
                    .take(3)
                    .map(|c| format!("`{}`", clip(c, 50)))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        }
    } else {
        let mut s = String::from("This function ");
        match phrases.len() {
            1 => s.push_str(phrases[0]),
            n => {
                s.push_str(&phrases[..n - 1].join(", "));
                s.push_str(" and ");
                s.push_str(phrases[n - 1]);
            }
        }
        s.push('.');
        s
    };
    let mut summary: Vec<String> = Vec::new();
    for (i, s) in st.steps.iter().enumerate() {
        // A calculation stored right away is told once, by the store.
        if s.kind == "compute"
            && st
                .steps
                .get(i + 1)
                .is_some_and(|n| n.kind == "write" && n.code.ends_with(&format!(" = {}", s.code)))
        {
            continue;
        }
        let important = !s.tags.is_empty() || matches!(s.kind, "write" | "compute" | "compare");
        if !important && summary.len() >= 4 {
            continue;
        }
        let line = match &s.when {
            Some(w) => format!("{w}: {}", lower_first(&s.plain)),
            None => s.plain.clone(),
        };
        if !summary.contains(&line) {
            summary.push(line);
        }
        if summary.len() >= 16 {
            break;
        }
    }
    // Readable text everywhere people look; a method's arguments named
    // after its selector.
    let pn = name.as_deref().map(param_names).unwrap_or_default();
    let summary: Vec<String> = summary
        .iter()
        .map(|l| name_args(&readable(l), &pn))
        .collect();
    let one_line = name_args(&readable(&one_line), &pn);
    let mut legend: Vec<String> = Vec::new();
    for l in summary.iter().chain(std::iter::once(&one_line)) {
        let mut rest = l.as_str();
        while let Some(p) = rest.find('\'') {
            let code: String = rest[p..].chars().take(6).collect();
            if code.len() == 6
                && code.ends_with('\'')
                && let Some(m) = fourcc_meaning(&code)
            {
                let line = format!("{code} means {m}.");
                if !legend.contains(&line) {
                    legend.push(line);
                }
            }
            rest = &rest[p + 1..];
        }
    }
    let mut summary = summary;
    if !legend.is_empty() {
        summary.push(format!("Codes used: {}", legend.join(" ")));
    }
    let calls: Vec<String> = st
        .calls
        .iter()
        .map(|c| name_args(&readable(c), &pn))
        .collect();
    // A plain one-liner when nothing more specific was found: the longest
    // call chains (not their prefixes), and what any known codes mean.
    let one_line = if one_line.starts_with("This function mainly hands work") {
        let mut chains: Vec<&String> = Vec::new();
        for c in calls
            .iter()
            .filter(|c| !c.starts_with('?') && !c.starts_with("sub_"))
        {
            let base = c.split('(').next().unwrap_or(c);
            chains.retain(|x| !base.starts_with(x.split('(').next().unwrap_or(x)));
            if !chains
                .iter()
                .any(|x| x.split('(').next().unwrap_or(x).starts_with(base))
            {
                chains.push(c);
            }
        }
        let mut t = format!(
            "This function mainly works through {}.",
            chains
                .iter()
                .take(3)
                .map(|c| format!("`{}`", clip(c, 80)))
                .collect::<Vec<_>>()
                .join(", ")
        );
        if !legend.is_empty() {
            let means: Vec<&str> = legend
                .iter()
                .filter_map(|l| l.split_once(" means ").map(|x| x.1.trim_end_matches('.')))
                .collect();
            t.push_str(&format!(
                " It checks whether {}.",
                means.join(", or whether ")
            ));
        }
        t
    } else {
        one_line
    };
    let numbers: Vec<String> = st.numbers.iter().map(|c| readable(c)).collect();
    let mut steps = st.steps;
    for s in &mut steps {
        s.plain = name_args(&readable(&s.plain), &pn);
        if let Some(w) = &s.when {
            s.when = Some(name_args(&readable(w), &pn));
        }
    }
    let mut notes = vec![
        "Reconstructed from machine code by following values through registers. Each step says under which condition it runs (from the branches that decide it); a value that reaches a step from both sides of an `if` shows the side walked last.".to_string(),
    ];
    if st.truncated {
        notes.push("Long function: only the first part was walked.".into());
    }
    Explanation {
        entry,
        name,
        size,
        instructions: insns,
        one_line,
        summary,
        steps,
        reads: st.reads,
        writes: st.writes,
        calls,
        numbers,
        strings: st.strings,
        tags,
        notes,
        callees: st.callees,
    }
}

#[cfg(test)]
mod readable_tests {
    use super::*;

    #[test]
    fn swift_and_objc_become_readable() {
        assert_eq!(
            swift_path("$s10Foundation12NotificationV36_unconditionallyBridgeFromObjectiveCyACSo14NSNotificationCSgFZ").as_deref(),
            Some("Foundation.Notification._unconditionallyBridgeFromObjectiveC")
        );
        assert_eq!(
            swift_path("$s5Macky17ConnectionManagerC7connect2toySS_tF").as_deref(),
            Some("Macky.ConnectionManager.connect")
        );
        assert!(is_swift_plumbing("$s10Foundation12NotificationVMa"));
        assert!(is_swift_plumbing("chkstk_darwin"));
        assert!(!is_swift_plumbing(
            "$s5Macky17ConnectionManagerC7connect2toySS_tF"
        ));
        assert_eq!(
            readable(
                "[[&OBJC_CLASS_$_NSAppleEventManager sharedAppleEventManager] currentAppleEvent]"
            ),
            "NSAppleEventManager.sharedAppleEventManager.currentAppleEvent"
        );
        assert_eq!(
            readable("[x paramDescriptorForKeyword:0x70726474]"),
            "x.paramDescriptorForKeyword('prdt')"
        );
        assert_eq!(
            readable("[a setObject:b forKey:\"k\"]"),
            "a.setObject(b, forKey: \"k\")"
        );
        assert_eq!(readable("compare(y, 0x6f617070)"), "compare(y, 'oapp')");
        assert_eq!(readable("x == 0x12345678"), "x == 0x12345678");
        assert_eq!(
            readable("[[x foo] bar"),
            "[[x foo] bar",
            "unbalanced text is kept"
        );
    }

    #[test]
    fn arguments_named_from_selector() {
        let n = param_names("MachOLoader loadDSYM:length:forFile:");
        assert_eq!(n, ["dsym", "length", "file"]);
        assert_eq!(
            name_args("self.read(arg3) + arg1 - arg10x", &n),
            "self.read(file) + dsym - arg10x"
        );
    }
}

// ---- Java -------------------------------------------------------------------

/// The text of method `name` in a Java source file (first overload), with
/// the 1-based line it starts on.
pub fn java_method(src: &str, name: &str) -> Option<(u32, String)> {
    let lines: Vec<&str> = src.lines().collect();
    let needle = format!("{name}(");
    for (i, l) in lines.iter().enumerate() {
        let t = l.trim_start();
        let Some(p) = t.find(&needle) else { continue };
        // A declaration: something before the name, no `=`/`.` call/return.
        let before = &t[..p];
        if before.is_empty()
            || before.contains('=')
            || before.contains('.')
            || before.trim_start().starts_with("return")
            || before.contains('(')
            || t.ends_with(';')
            || !(before.ends_with(' ') || before.ends_with('>'))
        {
            continue;
        }
        // From here to the matching close brace.
        let mut depth = 0i32;
        let mut started = false;
        let mut out = String::new();
        for l2 in lines.iter().skip(i) {
            out.push_str(l2);
            out.push('\n');
            let mut in_str = false;
            let mut esc = false;
            let mut quote = '"';
            for c in l2.chars() {
                if in_str {
                    if esc {
                        esc = false;
                    } else if c == '\\' {
                        esc = true;
                    } else if c == quote {
                        in_str = false;
                    }
                    continue;
                }
                match c {
                    '"' | '\'' => {
                        in_str = true;
                        quote = c;
                    }
                    '{' => {
                        depth += 1;
                        started = true;
                    }
                    '}' => depth -= 1,
                    _ => {}
                }
            }
            if started && depth <= 0 {
                return Some((i as u32 + 1, out));
            }
            if !started && l2.trim_end().ends_with(';') {
                break; // abstract / interface method
            }
            if out.len() > 200_000 {
                break;
            }
        }
    }
    None
}

/// Explain a Java method's source (as JADX writes it), line by line.
pub fn explain_java(name: &str, src: &str, first_line: u32) -> Explanation {
    let hints = Hints::default();
    let mut steps: Vec<Step> = Vec::new();
    let mut calls = Vec::new();
    let mut writes = Vec::new();
    let mut reads = Vec::new();
    let mut numbers = BTreeSet::new();
    let mut strings = Vec::new();
    // Local variables holding a time value (`long now = SystemClock…`).
    let mut time_vars: Vec<String> = Vec::new();
    let _ = &hints;
    let call_re = regex::Regex::new(r"([A-Za-z_$][\w$]*)\s*\(").ok();
    let str_re = regex::Regex::new(r#""((?:[^"\\]|\\.){2,200})""#).ok();
    let num_re = regex::Regex::new(r"(?:[<>]=?|==|!=)\s*(-?\d+(?:\.\d+)?)[fFdDlL]?").ok();
    let assign_re = regex::Regex::new(
        r"^\s*(?:final\s+)?(?:[\w.<>\[\]]+\s+)?((?:this\.)?[\w.$]+)\s*([+\-*/]?=)\s*([^=].*);\s*$",
    )
    .ok();
    let field_re = regex::Regex::new(r"\bthis\.([A-Za-z_$][\w$]*)").ok();
    const KEYWORDS: &[&str] = &[
        "if",
        "for",
        "while",
        "switch",
        "catch",
        "synchronized",
        "return",
        "new",
        "super",
        "this",
        "throw",
        "else",
    ];
    // Enclosing conditions: (brace depth inside, condition in words).
    let mut conds: Vec<(i32, String)> = Vec::new();
    let mut depth = 0i32;
    let mut last_closed: Option<String> = None;
    for (k, line) in src.lines().enumerate() {
        let ln = u64::from(first_line) + k as u64;
        let t = line.trim();
        let lead = t.chars().take_while(|&c| c == '}').count() as i32;
        depth -= lead;
        while conds.last().is_some_and(|c| c.0 > depth) {
            last_closed = conds.pop().map(|c| c.1);
        }
        let when = java_when(&conds);
        if t.ends_with('{') {
            let inner = depth + 1;
            if let Some(c) = java_cond(t) {
                let prior = if t.starts_with("} else if") {
                    last_closed
                        .take()
                        .map(|p| format!("{} and ", negate_java(&p)))
                } else {
                    None
                };
                conds.push((inner, format!("{}{c}", prior.unwrap_or_default())));
            } else if t.starts_with("} else") {
                if let Some(p) = last_closed.take() {
                    conds.push((inner, negate_java(&p)));
                }
            } else if t.starts_with("for ")
                || t.starts_with("for(")
                || t.starts_with("while ")
                || t.starts_with("while(")
                || t.starts_with("do ")
            {
                conds.push((inner, "\u{0}loop".into()));
            }
        }
        let (o, c) = braces(t);
        depth += o - (c - lead);
        // The first line is the method's own declaration.
        if k == 0
            || t.is_empty()
            || t.starts_with("//")
            || t.starts_with('*')
            || t.starts_with("/*")
        {
            continue;
        }
        if let Some(re) = &str_re {
            for c in re.captures_iter(t) {
                let s = c[1].to_string();
                if !strings.contains(&s) && strings.len() < 60 {
                    strings.push(s);
                }
            }
        }
        if let Some(re) = &field_re {
            for c in re.captures_iter(t) {
                let f = format!("this.{}", &c[1]);
                if !reads.contains(&f) {
                    reads.push(f);
                }
            }
        }
        let time = is_time_name(t)
            || t.contains("currentTimeMillis")
            || t.contains("elapsedRealtime")
            || t.contains("uptimeMillis")
            || t.contains("nanoTime")
            || t.contains("Clock")
            || t.contains("now()")
            || time_vars.iter().any(|v| words_in(t).any(|w| w == v));
        // Calls on the line.
        let mut line_tags: Vec<&'static str> = Vec::new();
        let mut line_plain: Option<String> = None;
        if let Some(re) = &call_re {
            for c in re.captures_iter(t) {
                let n = &c[1];
                if KEYWORDS.contains(&n)
                    || n.chars().next().is_some_and(char::is_uppercase)
                        && t.contains(&format!("new {n}"))
                {
                    continue;
                }
                if !calls.contains(&n.to_string()) && calls.len() < 60 {
                    calls.push(n.to_string());
                }
                let key = str_re
                    .as_ref()
                    .and_then(|r| r.captures(t))
                    .map(|c| c[1].to_string());
                let (p, tags) = classify_call(n, t, key.as_deref());
                if !tags.is_empty() && line_plain.is_none() {
                    line_plain = Some(p);
                    line_tags.extend(tags);
                }
            }
        }
        if time && !line_tags.contains(&"time") {
            line_tags.push("time");
        }
        let has_num = num_re
            .as_ref()
            .and_then(|r| r.captures(t))
            .map(|c| c[1].to_string());
        if let Some(n) = &has_num {
            numbers.insert(n.clone());
        }
        let (kind, plain) = if t.starts_with("if ")
            || t.starts_with("if(")
            || t.starts_with("} else if")
            || t.contains(" ? ")
        {
            let mut p = if let Some(n) = &has_num {
                line_tags.push("threshold");
                format!("Checks a value against the limit {n}.")
            } else {
                "Checks a condition.".to_string()
            };
            if t.contains("* 100") || t.contains("*100") {
                line_tags.push("percent");
                p = format!(
                    "Checks a percentage (share watched/seen) against {}%.",
                    has_num.as_deref().unwrap_or("a limit")
                );
            } else if time && has_num.is_some() {
                p = format!(
                    "Checks elapsed time against the limit {}.",
                    has_num.as_deref().unwrap_or("?")
                );
            }
            ("compare", p)
        } else if let Some(c) = assign_re.as_ref().and_then(|r| r.captures(t)) {
            let target = c[1].to_string();
            let op = c[2].to_string();
            let rhs = c[3].to_string();
            let is_field = target.starts_with("this.") || target.contains('.');
            if time && !time_vars.contains(&target) {
                time_vars.push(target.trim_start_matches("this.").to_string());
                time_vars.push(target.clone());
            }
            if is_field && !writes.contains(&target) {
                writes.push(target.clone());
            }
            if (op == "+=" || op == "-=") && time {
                line_tags.push("duration");
                (
                    "write",
                    format!("Adds the elapsed time to the running total `{target}`."),
                )
            } else if op == "+=" || op == "-=" || rhs.contains(&format!("{target} + 1")) {
                line_tags.push("counter");
                ("write", format!("Adds to the counter `{target}`."))
            } else if time && rhs.contains(" - ") {
                line_tags.push("duration");
                (
                    "compute",
                    format!("Works out elapsed time: `{target} = {}`.", clip(&rhs, 100)),
                )
            } else if time {
                (
                    "write",
                    format!("Remembers the current time in `{target}`."),
                )
            } else if rhs.contains(" / ") {
                line_tags.push("ratio");
                (
                    "compute",
                    format!(
                        "Divides values (a rate, average or share): `{}`.",
                        clip(&rhs, 100)
                    ),
                )
            } else if rhs.contains(" * ") {
                line_tags.push("weight");
                (
                    "compute",
                    format!("Scales/weights a value: `{}`.", clip(&rhs, 100)),
                )
            } else if let Some(p) = line_plain.clone() {
                ("call", p)
            } else if is_field {
                ("write", format!("Updates `{target}`."))
            } else {
                continue;
            }
        } else if t.contains("++") || t.contains("--;") {
            line_tags.push("counter");
            ("write", "Increments a counter.".to_string())
        } else if let Some(p) = line_plain.clone() {
            ("call", p)
        } else if t.starts_with("return ") && t.len() > 8 {
            (
                "compute",
                format!(
                    "Returns `{}`.",
                    clip(t.trim_start_matches("return ").trim_end_matches(';'), 100)
                ),
            )
        } else {
            continue;
        };
        if steps.len() < MAX_STEPS {
            steps.push(Step {
                addr: ln,
                kind,
                code: clip(t, 240),
                plain,
                tags: line_tags,
                via: None,
                when: when.clone(),
            });
        }
    }
    let st_like = JavaParts {
        steps,
        reads,
        writes,
        calls,
        numbers,
        strings,
    };
    let lines = src.lines().count() as u32;
    let mut e = finish_java(st_like, name);
    e.entry = u64::from(first_line);
    e.instructions = lines;
    e.notes = vec![
        "Read from Java recovered by JADX (names may be obfuscated); explained line by line."
            .into(),
    ];
    e
}

/// Identifier-like words of a Java line (`this.mStart` → `this`, `mStart`).
/// `{` and `}` on a Java line, outside string and char literals.
fn braces(t: &str) -> (i32, i32) {
    let (mut o, mut c, mut q) = (0, 0, None::<char>);
    let mut prev = ' ';
    for ch in t.chars() {
        match (q, ch) {
            (Some(x), _) if ch == x && prev != '\\' => q = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => q = Some(ch),
            (None, '{') => o += 1,
            (None, '}') => c += 1,
            _ => {}
        }
        prev = ch;
    }
    (o, c)
}

/// The condition of an `if (…) {` / `} else if (…) {` / `while (…) {` line.
fn java_cond(t: &str) -> Option<String> {
    let rest = t.trim_start_matches('}').trim_start();
    let rest = rest.strip_prefix("else ").unwrap_or(rest).trim_start();
    let rest = rest.strip_prefix("if")?.trim_start();
    let body = rest.strip_prefix('(')?;
    let mut d = 1;
    for (i, ch) in body.char_indices() {
        match ch {
            '(' => d += 1,
            ')' => {
                d -= 1;
                if d == 0 {
                    return Some(format!("`{}`", clip(body[..i].trim(), 90)));
                }
            }
            _ => {}
        }
    }
    None
}

fn negate_java(c: &str) -> String {
    match c.strip_prefix("not ") {
        Some(x) => x.to_string(),
        None => format!("not {c}"),
    }
}

/// The `when` text for a Java line inside `conds`.
fn java_when(conds: &[(i32, String)]) -> Option<String> {
    let in_loop = conds.iter().any(|c| c.1 == "\u{0}loop");
    let mut parts: Vec<&str> = conds
        .iter()
        .filter(|c| c.1 != "\u{0}loop")
        .map(|c| c.1.as_str())
        .collect();
    if parts.len() > 3 {
        parts.drain(..parts.len() - 3);
    }
    let c = parts.join(" and ");
    match (c.is_empty(), in_loop) {
        (true, false) => None,
        (true, true) => Some("In a loop".into()),
        (false, true) => Some(format!("In a loop, if {c}")),
        (false, false) => Some(format!("If {c}")),
    }
}

fn words_in(t: &str) -> impl Iterator<Item = &str> {
    t.split(|c: char| !(c.is_alphanumeric() || c == '_' || c == '$'))
        .filter(|w| !w.is_empty())
}

struct JavaParts {
    steps: Vec<Step>,
    reads: Vec<String>,
    writes: Vec<String>,
    calls: Vec<String>,
    numbers: BTreeSet<String>,
    strings: Vec<String>,
}

fn finish_java(p: JavaParts, name: &str) -> Explanation {
    // Reuse the native summariser by building the same shape.
    let mut tags: Vec<&'static str> = Vec::new();
    for s in &p.steps {
        for t in &s.tags {
            if !tags.contains(t) {
                tags.push(t);
            }
        }
    }
    let phrases: Vec<&str> = TAG_PHRASES
        .iter()
        .filter(|(t, _)| tags.contains(t))
        .filter(|(t, _)| !(*t == "time" && tags.contains(&"duration")))
        .map(|(_, p)| *p)
        .collect();
    let one_line = match phrases.len() {
        0 => "This method mostly passes data along; no clear calculation stands out.".to_string(),
        1 => format!("This method {}.", phrases[0]),
        n => format!(
            "This method {} and {}.",
            phrases[..n - 1].join(", "),
            phrases[n - 1]
        ),
    };
    let mut summary = Vec::new();
    for s in &p.steps {
        let line = match &s.when {
            Some(w) => format!("{w}: {}", lower_first(&s.plain)),
            None => s.plain.clone(),
        };
        if !summary.contains(&line) {
            summary.push(line);
        }
        if summary.len() >= 14 {
            break;
        }
    }
    Explanation {
        entry: 0,
        name: Some(name.to_string()),
        size: 0,
        instructions: 0,
        one_line,
        summary,
        steps: p.steps,
        reads: p.reads,
        writes: p.writes,
        calls: p.calls,
        numbers: p.numbers.into_iter().collect(),
        strings: p.strings,
        tags,
        notes: Vec::new(),
        callees: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn word_split() {
        assert_eq!(
            words("logImpressionIfNeeded"),
            ["log", "impression", "if", "needed"]
        );
        assert_eq!(words("VPVLogging"), ["vpv", "logging"]);
        assert_eq!(words("time_spent2x"), ["time", "spent", "2", "x"]);
    }

    #[test]
    fn call_classes() {
        assert!(
            classify_call("CACurrentMediaTime", "", None)
                .1
                .contains(&"time")
        );
        assert!(
            classify_call("logGlobalSERPImpression:", "x", None)
                .1
                .contains(&"log")
        );
        assert!(classify_call("catalog", "x", None).1.is_empty());
        assert!(
            classify_call("channels_video_autoplay", "WAABProperties", None)
                .1
                .contains(&"experiment")
        );
        let (p, t) = classify_call("setDouble:forKey:", "NSUserDefaults", Some("last_seen"));
        assert!(t.contains(&"settings") && p.contains("last_seen"));
    }

    #[test]
    fn expressions() {
        let now = E::Call(Rc::new(CallE {
            name: "CACurrentMediaTime".into(),
            text: "CACurrentMediaTime()".into(),
            inner: None,
        }));
        let last = E::Field(E::SelfObj.rc(), "_lastActivityTime".into());
        let d = bin_f("-", now, last);
        assert_eq!(show(&d), "CACurrentMediaTime() - self._lastActivityTime");
        assert!(d.has_time());
        let (p, t) = plain_compute("-", &E::Unknown, &E::F(1.0), "x");
        assert!(t.is_empty() || !p.is_empty());
        let c = E::Bin("fcmp", d.rc(), E::F(300.0).rc());
        let (a, op, b) = find_compare(&c).expect("compare");
        assert_eq!(op, "cmp");
        assert_eq!(b, E::F(300.0));
        assert!(a.has_time());
        // counter write
        let cnt = E::Field(E::SelfObj.rc(), "_foregroundCount".into());
        let v = bin(BinOp::Add, cnt, E::K(1));
        let (p, t) = plain_write("self._foregroundCount", "_foregroundCount", &v);
        assert!(t.contains(&"counter"), "{p}");
    }

    #[test]
    fn java() {
        let src = r#"
class A {
    public void onScrollStateChanged(int state) {
        long now = SystemClock.elapsedRealtime();
        long spent = now - this.mStart;
        if (spent > 3000) {
            this.mLogger.logEvent("feed_time_spent", spent);
        } else {
            this.mShort++;
        }
        this.mCount++;
    }
    void other() {}
}
"#;
        let (line, body) = java_method(src, "onScrollStateChanged").expect("method");
        assert_eq!(line, 3);
        assert!(body.contains("mCount++"));
        assert!(!body.contains("other()"));
        let e = explain_java("A.onScrollStateChanged", &body, line);
        assert!(e.tags.contains(&"duration"), "{:?}", e.steps);
        assert!(e.tags.contains(&"threshold"));
        assert!(e.tags.contains(&"log"));
        assert!(e.tags.contains(&"counter"));
        assert!(e.strings.iter().any(|s| s == "feed_time_spent"));
        assert!(e.numbers.iter().any(|n| n == "3000"));
        let when = |needle: &str| {
            e.steps
                .iter()
                .find(|s| s.code.contains(needle))
                .map(|s| s.when.clone())
        };
        assert_eq!(
            when("logEvent"),
            Some(Some("If `spent > 3000`".to_string()))
        );
        assert_eq!(
            when("mShort"),
            Some(Some("If not `spent > 3000`".to_string()))
        );
        assert_eq!(when("mCount"), Some(None));
    }
}
