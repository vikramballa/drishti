//! "Who uses this?" for the attention map: every function in a Mach-O that
//! reads or changes an instance variable, sends a message, or calls a
//! function — each with what it does there, in words, from the explain
//! engine — and use counts for ranking the report.
//!
//! Compiled Objective-C reaches an ivar through its offset variable
//! (`__objc_ivar`) and sends messages through selector references
//! (`__objc_selrefs`, often via `objc_msgSend$sel` stubs in `__objc_stubs`),
//! so references to those addresses find the users without a whole-program
//! analysis (`drishti_disasm::refscan`). Calls made by name at run time
//! (the OS calling a delegate, `performSelector:`, key-value observing) leave
//! no such reference, and are reported as such.

use crate::attention::SavedHints;
use drishti_disasm::explain::{self, Hints};
use drishti_disasm::refscan::{self, RefKind};
use drishti_loader::Image;
use drishti_loader::objc::{Named, Names};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Most functions listed for one query.
const MAX_USERS: usize = 40;
/// Most functions read (explained) for one query.
const MAX_EXPLAIN: usize = 400;
/// Most reference sites kept per target.
const MAX_SITES: usize = 400;
/// Size of one `objc_msgSend$sel` stub.
const STUB: u64 = 32;

/// Selector name → its selector-reference slots.
pub(crate) fn selrefs(img: &Image, names: &Names) -> HashMap<String, Vec<u64>> {
    let mut out: HashMap<String, Vec<u64>> = HashMap::new();
    for s in &img.sections {
        if !s.name.ends_with("__objc_selrefs") {
            continue;
        }
        let mut va = s.vaddr.0;
        let end = va.saturating_add(s.vsize.min(64 << 20));
        while va < end {
            if let Some(Named::Selector(n)) = names.name(va) {
                out.entry(n).or_default().push(va);
            }
            va += 8;
        }
    }
    out
}

fn stubs_range(img: &Image) -> Option<(u64, u64)> {
    img.sections
        .iter()
        .find(|s| s.name.ends_with("__objc_stubs"))
        .map(|s| (s.vaddr.0, s.vaddr.0.saturating_add(s.vsize)))
}

/// Selector-reference sites inside `__objc_stubs` → the stub's start.
fn stub_starts(stubs: Option<(u64, u64)>, sites: &[(u64, RefKind)]) -> Vec<u64> {
    let Some((s, e)) = stubs else {
        return Vec::new();
    };
    let mut v: Vec<u64> = sites
        .iter()
        .filter(|(a, _)| *a >= s && *a < e)
        .map(|(a, _)| s + (a - s) / STUB * STUB)
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Use counts for many members at once: ivar offset variables, selectors,
/// method implementations. Two passes over the code (the second resolves
/// `objc_msgSend$sel` stubs).
pub(crate) struct Counts {
    pub ivars: HashMap<u64, u32>,
    pub selectors: HashMap<String, u32>,
    pub imps: HashMap<u64, u32>,
}

pub(crate) fn count_uses(
    img: &Image,
    names: &Names,
    ivars: &[u64],
    selectors: &HashSet<String>,
    imps: &[u64],
) -> Counts {
    let refs = selrefs(img, names);
    let mut slot_sel: HashMap<u64, &str> = HashMap::new();
    for s in selectors {
        for &slot in refs.get(s).map(Vec::as_slice).unwrap_or(&[]) {
            slot_sel.insert(slot, s.as_str());
        }
    }
    let mut targets: HashSet<u64> = ivars.iter().copied().collect();
    targets.extend(imps.iter().copied());
    targets.extend(slot_sel.keys().copied());
    let (sites, counts) = refscan::scan(img, &targets, 64);
    let stubs = stubs_range(img);
    let mut selectors_out: HashMap<String, u32> = HashMap::new();
    let mut stub_sel: HashMap<u64, &str> = HashMap::new();
    for (slot, sel) in &slot_sel {
        let all = sites.get(slot).map(Vec::as_slice).unwrap_or(&[]);
        let in_stubs = stub_starts(stubs, all);
        let direct = counts.get(slot).copied().unwrap_or(0) - in_stubs.len() as u32;
        *selectors_out.entry(sel.to_string()).or_default() += direct;
        for st in in_stubs {
            stub_sel.insert(st, sel);
        }
    }
    if !stub_sel.is_empty() {
        let t: HashSet<u64> = stub_sel.keys().copied().collect();
        let (_, c2) = refscan::scan(img, &t, 0);
        for (st, n) in c2 {
            if let Some(sel) = stub_sel.get(&st) {
                *selectors_out.entry(sel.to_string()).or_default() += n;
            }
        }
    }
    let pick = |v: &[u64]| -> HashMap<u64, u32> {
        v.iter()
            .map(|a| (*a, counts.get(a).copied().unwrap_or(0)))
            .collect()
    };
    Counts {
        ivars: pick(ivars),
        selectors: selectors_out,
        imps: pick(imps),
    }
}

/// What a "who uses" query is about.
#[derive(Debug, Clone)]
pub(crate) enum Target {
    Field {
        class: String,
        ivar: String,
        offvar: u64,
        ty: Option<String>,
    },
    Method {
        class: Option<String>,
        sel: String,
        imps: Vec<u64>,
    },
    Function(u64),
}

impl Target {
    fn label(&self) -> String {
        match self {
            Target::Field { class, ivar, .. } => format!("{class}.{ivar}"),
            Target::Method {
                class: Some(c),
                sel,
                ..
            } => format!("-[{c} {sel}]"),
            Target::Method { sel, .. } => sel.clone(),
            Target::Function(a) => format!("sub_{a:x}"),
        }
    }
}

fn parse_addr(s: &str) -> Option<u64> {
    u64::from_str_radix(s.trim().strip_prefix("0x")?, 16).ok()
}

/// Read a query: `Class._ivar` / `Class.ivar` (field or method),
/// `-[Class sel]`, `Class sel`, a bare `_ivar` or selector, or `0x…`.
pub(crate) fn resolve(saved: &SavedHints, q: &str) -> Result<Target, String> {
    let q = q.trim();
    if let Some(a) = parse_addr(q) {
        return Ok(Target::Function(a));
    }
    let imps_of = |class: Option<&str>, sel: &str| -> Vec<u64> {
        saved
            .m
            .iter()
            .filter(|(_, n)| {
                let (c, s) = n.split_once(' ').unwrap_or(("", n));
                (s == sel || s.trim_end_matches(':') == sel.trim_end_matches(':'))
                    && class.is_none_or(|k| c == k || c.split('(').next() == Some(k))
            })
            .map(|(a, _)| *a)
            .collect()
    };
    let field = |class: &str, member: &str| -> Option<Target> {
        let fs = saved.c.get(class)?;
        let f = fs.iter().find(|f| {
            f.4 != 0
                && (f.0 == member || f.0.trim_start_matches('_') == member.trim_start_matches('_'))
        })?;
        Some(Target::Field {
            class: class.to_string(),
            ivar: f.0.clone(),
            offvar: f.4,
            ty: f.3.clone(),
        })
    };
    let method = |class: Option<&str>, sel: &str| -> Target {
        Target::Method {
            class: class.map(str::to_string),
            sel: sel.to_string(),
            imps: imps_of(class, sel),
        }
    };
    // -[Class sel] / +[Class sel]
    if let Some(inner) = q
        .strip_prefix("-[")
        .or_else(|| q.strip_prefix("+["))
        .and_then(|r| r.strip_suffix(']'))
        && let Some((c, s)) = inner.split_once(' ')
    {
        return Ok(method(Some(c), s));
    }
    if let Some((c, s)) = q.split_once(' ') {
        return Ok(method(Some(c), s));
    }
    if let Some((c, m)) = q.rsplit_once('.')
        && saved.c.contains_key(c)
    {
        if let Some(t) = field(c, m) {
            return Ok(t);
        }
        return Ok(method(Some(c), m));
    }
    // Bare ivar name: unique owner wanted.
    if q.starts_with('_') {
        let owners: Vec<&String> = saved
            .c
            .iter()
            .filter(|(_, fs)| fs.iter().any(|f| f.0 == q && f.4 != 0))
            .map(|(c, _)| c)
            .collect();
        return match owners.as_slice() {
            [one] => field(one, q).ok_or_else(|| "no such variable".into()),
            [] => Err(format!("no instance variable named {q}")),
            many => Err(format!(
                "{q} exists in {} classes; say which, e.g. {}.{q}",
                many.len(),
                many[0]
            )),
        };
    }
    Ok(method(None, q))
}

/// Set the "explained function" parts of `h` for the function at `addr`.
pub(crate) fn focus(
    h: &mut Hints,
    saved_fields: &HashMap<String, HashMap<u64, String>>,
    addr: u64,
) {
    h.self_fields.clear();
    h.self_class = None;
    h.is_method = false;
    if let Some(n) = h.methods.get(&addr).cloned() {
        h.is_method = true;
        let cls = n.split(' ').next().unwrap_or("");
        let base = cls.split('(').next().unwrap_or(cls);
        h.self_class = Some(base.to_string());
        for key in [cls, base] {
            if let Some(m) = saved_fields.get(key) {
                for (o, name) in m {
                    h.self_fields.insert(*o, name.clone());
                }
            }
        }
    }
}

/// The class of the method at `addr`, from its `Class selector` name.
fn h_class(h: &Hints, addr: u64) -> Option<String> {
    let n = h.methods.get(&addr)?;
    let c = n.split(' ').next()?;
    Some(c.split('(').next().unwrap_or(c).to_string())
}

/// Byte offsets read off the first argument (`arg0.field_0x28`).
fn arg0_offsets(e: &explain::Explanation) -> HashSet<u64> {
    let mut out = HashSet::new();
    for s in &e.steps {
        let mut rest = s.code.as_str();
        while let Some(i) = rest.find("arg0.field_0x") {
            let tail = &rest[i + "arg0.field_0x".len()..];
            let hex: String = tail.chars().take_while(char::is_ascii_hexdigit).collect();
            if let Ok(v) = u64::from_str_radix(&hex, 16) {
                out.insert(v);
            }
            rest = tail;
        }
    }
    out
}

/// `.name` followed by a non-identifier character (or the end).
fn mentions(code: &str, name: &str) -> Option<usize> {
    let pat = format!(".{name}");
    let mut from = 0;
    while let Some(i) = code[from..].find(&pat) {
        let at = from + i;
        let after = code[at + pat.len()..].chars().next();
        if !after.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '$') {
            return Some(at);
        }
        from = at + pat.len();
    }
    None
}

/// Does a call step send `sel` (`[x sel]`, `[x sel:…]`, `sel:` keyword)?
fn sends(code: &str, sel: &str) -> bool {
    let first = sel.split(':').next().unwrap_or(sel);
    if sel.contains(':') {
        code.contains(&format!(" {first}:"))
    } else {
        code.contains(&format!(" {first}]"))
    }
}

/// Every function that uses `t`, with what it does there.
pub(crate) fn find_uses(img: &Image, saved: &SavedHints, t: &Target) -> Value {
    let names = Names::new(img);
    let mut notes: Vec<String> = Vec::new();
    // Targets → sites.
    let mut targets: HashSet<u64> = HashSet::new();
    let mut via_sel: Vec<u64> = Vec::new();
    let mut accessors: Vec<(String, &'static str)> = Vec::new();
    match t {
        Target::Field {
            class,
            ivar,
            offvar,
            ..
        } => {
            targets.insert(*offvar);
            // Property accessors of the same class reach it too.
            let prop = ivar.trim_start_matches('_');
            let mut cap = prop.chars();
            let setter = cap
                .next()
                .map(|f| format!("set{}{}:", f.to_uppercase(), cap.as_str()))
                .unwrap_or_default();
            let prefix = format!("{class} ");
            for (_, n) in &saved.m {
                if let Some(s) = n.strip_prefix(&prefix) {
                    if s == prop {
                        accessors.push((s.to_string(), "read"));
                    } else if s == setter {
                        accessors.push((s.to_string(), "write"));
                    }
                }
            }
            if !accessors.is_empty() {
                let refs = selrefs(img, &names);
                for (s, _) in &accessors {
                    for &slot in refs.get(s).map(Vec::as_slice).unwrap_or(&[]) {
                        targets.insert(slot);
                        via_sel.push(slot);
                    }
                }
            }
        }
        Target::Method { sel, imps, .. } => {
            let refs = selrefs(img, &names);
            for &slot in refs.get(sel).map(Vec::as_slice).unwrap_or(&[]) {
                targets.insert(slot);
                via_sel.push(slot);
            }
            targets.extend(imps.iter().copied());
            if !refs.contains_key(sel) && imps.is_empty() {
                notes.push(format!(
                    "No selector or implementation named `{sel}` was found."
                ));
            }
        }
        Target::Function(a) => {
            targets.insert(*a);
        }
    }
    let (mut sites, counts) = refscan::scan(img, &targets, MAX_SITES);
    // Messages sent through `objc_msgSend$sel` stubs: find calls to them.
    let stubs = stubs_range(img);
    let mut stub_list = Vec::new();
    for slot in &via_sel {
        if let Some(v) = sites.get(slot) {
            stub_list.extend(stub_starts(stubs, v));
        }
    }
    let mut total: u64 = counts.values().map(|&n| u64::from(n)).sum::<u64>();
    if !stub_list.is_empty() {
        let st: HashSet<u64> = stub_list.iter().copied().collect();
        let (s2, c2) = refscan::scan(img, &st, MAX_SITES);
        total = total.saturating_sub(stub_list.len() as u64);
        total += c2.values().map(|&n| u64::from(n)).sum::<u64>();
        for (k, v) in s2 {
            sites.entry(k).or_default().extend(v);
        }
    }
    let in_stub = |a: u64| stubs.is_some_and(|(s, e)| a >= s && a < e);
    let mut all_sites: Vec<(u64, RefKind)> = sites
        .values()
        .flatten()
        .copied()
        .filter(|(a, _)| !in_stub(*a))
        .collect();
    all_sites.sort_unstable();
    all_sites.dedup();

    // Sites → functions.
    let mut starts: Vec<u64> = saved.m.iter().map(|(a, _)| *a).collect();
    starts.extend(
        img.symbols
            .iter()
            .filter(|s| s.addr.0 != 0 && img.is_code(s.addr.0))
            .map(|s| s.addr.0),
    );
    starts.sort_unstable();
    starts.dedup();
    let mut by_fn: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let mut unplaced = 0usize;
    for (site, _) in &all_sites {
        match refscan::function_start(img, *site, &starts) {
            Some(f) => by_fn.entry(f).or_default().push(*site),
            None => unplaced += 1,
        }
    }
    // Modern compilers reach ivars of classes with a known layout at a
    // fixed offset (`ldr x0, [x19, #0x28]`), leaving no reference to the
    // offset variable: so also read every method of the class itself.
    let mut own: HashSet<u64> = HashSet::new();
    if let Target::Field { class, .. } = t {
        let (p1, p2) = (format!("{class} "), format!("{class}("));
        for (a, n) in &saved.m {
            if n.starts_with(&p1) || n.starts_with(&p2) {
                own.insert(*a);
                by_fn.entry(*a).or_default();
            }
        }
    }
    // Hints for explaining each user.
    let mut class_fields: HashMap<String, HashMap<u64, String>> = HashMap::new();
    let mut h = Hints {
        methods: saved.m.iter().cloned().collect(),
        ivars: saved.i.iter().cloned().collect(),
        ..Default::default()
    };
    for (cls, fs) in &saved.c {
        let mut offs = HashMap::new();
        for f in fs {
            if let (Some(o), "var") = (f.2, f.1.as_str()) {
                offs.insert(o, f.0.clone());
            }
            if let Some(ty) = f.3.as_deref().and_then(crate::attention::objc_type_class) {
                h.field_types.insert(format!("{cls}.{}", f.0), ty);
            }
        }
        if !offs.is_empty() {
            class_fields.insert(cls.clone(), offs);
        }
    }
    h.class_fields = class_fields.clone();
    // Unnamed users (blocks, inner functions): follow who creates or calls
    // them, up to a named method, so they can be read with that method's
    // names (`self._x` instead of `arg0.field_0x28`).
    let mut parent_of: HashMap<u64, (u64, RefKind)> = HashMap::new();
    let mut level: HashSet<u64> = by_fn
        .keys()
        .filter(|a| !h.methods.contains_key(a) && !own.contains(a))
        .copied()
        .take(MAX_USERS)
        .collect();
    for _ in 0..5 {
        if level.is_empty() {
            break;
        }
        let (s3, _) = refscan::scan(img, &level, 4);
        let mut next = HashSet::new();
        for (f, v) in s3 {
            if let Some((site, k)) = v.iter().find(|(a, _)| !in_stub(*a))
                && let Some(p) = refscan::function_start(img, *site, &starts)
                && p != f
            {
                parent_of.insert(f, (p, *k));
                if !h.methods.contains_key(&p) && !parent_of.contains_key(&p) {
                    next.insert(p);
                }
            }
        }
        level = next;
    }
    // f → (named ancestor, how f is reached from it).
    let ancestor = |f: u64| -> Option<(u64, String)> {
        let mut cur = f;
        let mut block = false;
        for _ in 0..6 {
            let (p, k) = *parent_of.get(&cur)?;
            block |= k == RefKind::Data;
            if h.methods.contains_key(&p) {
                let what = if block {
                    "a block this method schedules"
                } else {
                    "code this method calls"
                };
                return Some((p, format!("in {what} (sub_{f:x})")));
            }
            cur = p;
        }
        None
    };
    let ancestors: HashMap<u64, (u64, String)> = by_fn
        .keys()
        .filter_map(|&f| Some((f, ancestor(f)?)))
        .collect();
    let mut explained: HashMap<u64, Option<explain::Explanation>> = HashMap::new();
    let sym_name = |a: u64| {
        img.symbols
            .binary_search_by_key(&a, |s| s.addr.0)
            .ok()
            .and_then(|i| img.symbols.get(i))
            .map(|s| s.display_name().trim_start_matches('_').to_string())
    };
    // How a step uses the target, if it does.
    let classify = |s: &explain::Step| -> Option<&'static str> {
        match t {
            Target::Field { ivar, .. } => match mentions(&s.code, ivar) {
                Some(_)
                    if s.kind == "write"
                        && s.code
                            .split_once(" = ")
                            .is_some_and(|(lhs, _)| mentions(lhs, ivar).is_some()) =>
                {
                    Some("write")
                }
                Some(_) => Some("read"),
                None => accessors
                    .iter()
                    .find(|(sel, _)| s.kind == "call" && sends(&s.code, sel))
                    .map(|(_, a)| *a),
            },
            Target::Method { sel, .. } => {
                (s.kind == "call" && sends(&s.code, sel)).then_some("call")
            }
            Target::Function(a) => {
                // What the call works out here: its own steps (walked
                // inline) or the call itself.
                let tag = format!("sub_{a:x}");
                let inside = s.via.as_deref().is_some_and(|v| v.contains(&tag));
                ((inside && matches!(s.kind, "write" | "compare" | "compute"))
                    || s.code.contains(&tag))
                .then_some("call")
            }
        }
    };
    // Changes first, then calculations and comparisons, then plain reads.
    let rank = |a: &str, kind: &str| -> u8 {
        match (a, kind) {
            ("write", _) => 0,
            (_, "compute" | "compare") | ("call", _) => 1,
            _ => 2,
        }
    };
    let line = |s: &explain::Step, a: &str| {
        json!({
            "addr": format!("{:#x}", s.addr), "kind": s.kind, "access": a,
            "code": s.code, "plain": s.plain, "when": s.when, "via": s.via,
        })
    };
    let mut users = Vec::new();
    let (mut readers, mut writers, mut callers) = (0usize, 0usize, 0usize);
    let mut fn_total = 0usize;
    for (n_explained, (f, fsites)) in by_fn.iter().enumerate() {
        if n_explained >= MAX_EXPLAIN {
            notes.push(format!(
                "Stopped after reading {MAX_EXPLAIN} functions; more may use it."
            ));
            break;
        }
        // Read an unnamed user inside its named ancestor when possible.
        let (shown_at, inner) = match ancestors.get(f) {
            Some((a, how)) => (*a, Some((how.clone(), *f))),
            None => (*f, None),
        };
        focus(&mut h, &class_fields, shown_at);
        let name = h
            .methods
            .get(&shown_at)
            .cloned()
            .or_else(|| sym_name(shown_at));
        // Object teardown releases every ivar; that is not a use.
        if name
            .as_deref()
            .is_some_and(|n| n.ends_with(" .cxx_destruct") || n.ends_with(" dealloc"))
        {
            continue;
        }
        let e = explained
            .entry(shown_at)
            .or_insert_with(|| explain::explain(img, &names, &h, shown_at, None).ok())
            .clone();
        let inner_range = inner.as_ref().map(|&(_, f)| {
            let known = |a: u64| h.methods.contains_key(&a);
            (f, explain::sweep_end(img, f, &known), format!("sub_{f:x}"))
        });
        let mut lines = Vec::new();
        let mut access: Vec<&'static str> = Vec::new();
        if let Some(e) = &e {
            for s in &e.steps {
                if let Some((lo, hi, tag)) = &inner_range
                    && !(s.addr >= *lo && s.addr < *hi)
                    && !s.via.as_deref().is_some_and(|v| v.contains(tag.as_str()))
                {
                    continue;
                }
                let Some(a) = classify(s) else { continue };
                if !access.contains(&a) {
                    access.push(a);
                }
                if !lines
                    .iter()
                    .any(|(_, l): &(u8, Value)| l["code"] == s.code.as_str())
                {
                    lines.push((rank(a, s.kind), line(s, a)));
                }
            }
        }
        if lines.is_empty()
            && let Some((_, f)) = &inner
        {
            // The method's walk did not reach it: read the inner code alone.
            // If every field it reads off its first argument is an ivar of
            // the method's class, that argument is `self`: read it so.
            focus(&mut h, &class_fields, *f);
            let mut e2 = explain::explain(img, &names, &h, *f, None).ok();
            if let Some(first) = &e2
                && let Some(cls) = h_class(&h, shown_at)
                && let Some(offs) = class_fields.get(&cls)
            {
                let used = arg0_offsets(first);
                if !used.is_empty() && used.iter().all(|o| offs.contains_key(o)) {
                    focus(&mut h, &class_fields, shown_at);
                    h.is_method = true;
                    h.swift = false;
                    if let Ok(e3) = explain::explain(img, &names, &h, *f, None) {
                        e2 = Some(e3);
                    }
                }
            }
            if let Some(e2) = e2 {
                for s in &e2.steps {
                    if let Some(a) = classify(s) {
                        if !access.contains(&a) {
                            access.push(a);
                        }
                        lines.push((rank(a, s.kind), line(s, a)));
                    }
                }
            }
        }
        lines.sort_by_key(|l| l.0);
        lines.truncate(10);
        let lines: Vec<Value> = lines.into_iter().map(|l| l.1).collect();
        if fsites.is_empty() && lines.is_empty() {
            // One of the class's own methods that does not touch it.
            continue;
        }
        fn_total += 1;
        for a in &access {
            match *a {
                "read" => readers += 1,
                "write" => writers += 1,
                _ => callers += 1,
            }
        }
        if users.len() >= MAX_USERS {
            continue;
        }
        users.push(json!({
            "addr": format!("{shown_at:#x}"),
            "name": name,
            "parent": inner.as_ref().map(|i| i.0.clone()),
            "sites": fsites.iter().map(|a| format!("{a:#x}")).collect::<Vec<_>>(),
            "access": access,
            "one_line": e.as_ref().map(|e| e.one_line.clone()),
            "lines": lines,
        }));
    }
    // Writers first, then readers, then the rest.
    users.sort_by_key(|u| {
        let a = u["access"].as_array().cloned().unwrap_or_default();
        let has = |x: &str| a.iter().any(|v| v == x);
        (
            !has("write"),
            !has("read") && !has("call"),
            u["name"].is_null(),
        )
    });
    let shown = users.len();
    let summary = match t {
        Target::Field { .. } => format!(
            "{} function{} touch it: {writers} change it, {readers} read it.",
            fn_total,
            if fn_total == 1 { "" } else { "s" },
        ),
        _ => format!(
            "Called from {fn_total} function{} ({total} call site{}).",
            if fn_total == 1 { "" } else { "s" },
            if total == 1 { "" } else { "s" }
        ),
    };
    if fn_total > shown {
        notes.push(format!(
            "Showing the first {shown} of {fn_total} functions."
        ));
    }
    if unplaced > 0 {
        notes.push(format!(
            "{unplaced} use{} could not be placed in a function.",
            if unplaced == 1 { "" } else { "s" }
        ));
    }
    if matches!(t, Target::Method { .. }) {
        notes.push("Objective-C can also call a method by name while running (the system calling a delegate or notification handler, performSelector:, key-value observing). Those callers leave no trace in the code and are not listed.".into());
        let _ = callers;
    }
    if fn_total == 0 {
        notes.push("No direct use was found in this file's code. It may be used from another framework of the app, only by name at run time, or not at all.".into());
    }
    let (kind, ty) = match t {
        Target::Field { ty, .. } => ("field", ty.clone()),
        Target::Method { .. } => ("method", None),
        Target::Function(_) => ("function", None),
    };
    json!({
        "target": {"kind": kind, "label": t.label(), "type": ty},
        "summary": summary,
        "total_sites": total,
        "functions": fn_total,
        "users": users,
        "notes": notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mentions_whole_names() {
        assert!(mentions("self._last = 1", "_last").is_some());
        assert!(mentions("self._lastActivity = 1", "_last").is_none());
        assert!(mentions("[self._last longLongValue]", "_last").is_some());
    }

    #[test]
    fn sends_selectors() {
        assert!(sends("[x setFoo:1]", "setFoo:"));
        assert!(sends("[x foo]", "foo"));
        assert!(!sends("[x foobar]", "foo"));
        assert!(sends("[x a:1 b:2]", "a:b:"));
    }
}
