//! Models of common C-library imports. Each reads its arguments from the
//! calling convention's registers (variadic ones from where the platform
//! passes them) and returns the value for the return register. Output is
//! captured, never written anywhere. An import not listed here stops the run.

use super::{Emu, Run, Status};

/// Most bytes a string/memory model handles in one call.
const MAX_LEN: usize = 1 << 20;

/// `_printf$NOCANCEL` → `printf`, `memcpy@GLIBC_2.14` → `memcpy`.
fn base(raw: &str) -> &str {
    let n = raw.trim_start_matches('_');
    n.split(['$', '@']).next().unwrap_or(n)
}

/// Run the model of import `raw`. `Ok(None)`: a `void` function.
pub(crate) fn call(emu: &Emu, r: &mut Run, raw: &str, pc: u64) -> Result<Option<u64>, Status> {
    let a = |r: &Run, i: usize| emu.arg(r, i);
    let name = base(raw);
    // `__memcpy_chk(d, s, n, dstlen)` and friends behave like the plain call.
    let name = name
        .strip_suffix("_chk")
        .map(|b| b.trim_start_matches('_'))
        .unwrap_or(name);
    let v = match name {
        "strlen" => {
            let s = emu.cstr(r, a(r, 0), MAX_LEN)?;
            s.len() as u64
        }
        "strnlen" => {
            let n = a(r, 1) as usize;
            emu.cstr(r, a(r, 0), n.min(MAX_LEN))?.len() as u64
        }
        "strcmp" | "strncmp" => {
            let n = if name == "strncmp" {
                (a(r, 2) as usize).min(MAX_LEN)
            } else {
                MAX_LEN
            };
            let x = emu.cstr(r, a(r, 0), n)?;
            let y = emu.cstr(r, a(r, 1), n)?;
            cmp(&x[..x.len().min(n)], &y[..y.len().min(n)])
        }
        "memcmp" | "bcmp" => {
            let n = (a(r, 2) as usize).min(MAX_LEN);
            let x = bytes(emu, r, a(r, 0), n)?;
            let y = bytes(emu, r, a(r, 1), n)?;
            cmp(&x, &y)
        }
        "memcpy" | "memmove" => {
            let (d, s, n) = (a(r, 0), a(r, 1), (a(r, 2) as usize).min(MAX_LEN));
            let b = bytes(emu, r, s, n)?;
            put(emu, r, d, &b)?;
            d
        }
        "memset" => {
            let (d, c, n) = (a(r, 0), a(r, 1) as u8, (a(r, 2) as usize).min(MAX_LEN));
            put(emu, r, d, &vec![c; n])?;
            d
        }
        "bzero" => {
            let n = (a(r, 1) as usize).min(MAX_LEN);
            put(emu, r, a(r, 0), &vec![0; n])?;
            return Ok(None);
        }
        "strcpy" | "stpcpy" => {
            let d = a(r, 0);
            let mut s = emu.cstr(r, a(r, 1), MAX_LEN)?;
            let len = s.len() as u64;
            s.push(0);
            put(emu, r, d, &s)?;
            if name == "stpcpy" {
                d.wrapping_add(len)
            } else {
                d
            }
        }
        "strncpy" => {
            let (d, n) = (a(r, 0), (a(r, 2) as usize).min(MAX_LEN));
            let mut s = emu.cstr(r, a(r, 1), n)?;
            s.resize(n, 0);
            put(emu, r, d, &s)?;
            d
        }
        "strcat" => {
            let d = a(r, 0);
            let dl = emu.cstr(r, d, MAX_LEN)?.len() as u64;
            let mut s = emu.cstr(r, a(r, 1), MAX_LEN)?;
            s.push(0);
            put(emu, r, d.wrapping_add(dl), &s)?;
            d
        }
        "strchr" | "strrchr" => {
            let p = a(r, 0);
            let c = a(r, 1) as u8;
            let s = emu.cstr(r, p, MAX_LEN)?;
            let hit = if c == 0 {
                Some(s.len())
            } else if name == "strchr" {
                s.iter().position(|&x| x == c)
            } else {
                s.iter().rposition(|&x| x == c)
            };
            hit.map_or(0, |i| p.wrapping_add(i as u64))
        }
        "strstr" => {
            let p = a(r, 0);
            let h = emu.cstr(r, p, MAX_LEN)?;
            let n = emu.cstr(r, a(r, 1), MAX_LEN)?;
            if n.is_empty() {
                p
            } else {
                h.windows(n.len())
                    .position(|w| w == n.as_slice())
                    .map_or(0, |i| p.wrapping_add(i as u64))
            }
        }
        "atoi" | "atol" | "atoll" => {
            let s = emu.cstr(r, a(r, 0), 64)?;
            let v = parse_int(&s, 10).0;
            if name == "atoi" {
                v as i32 as i64 as u64
            } else {
                v as u64
            }
        }
        "strtol" | "strtoll" | "strtoul" | "strtoull" => {
            let p = a(r, 0);
            let s = emu.cstr(r, p, 64)?;
            let (v, used) = parse_int(&s, a(r, 2) as u32);
            let end = a(r, 1);
            if end != 0 {
                emu.write(r, end, u128::from(p.wrapping_add(used as u64)), 8, pc)?;
            }
            v as u64
        }
        "toupper" => u64::from((a(r, 0) as u8).to_ascii_uppercase()),
        "tolower" => u64::from((a(r, 0) as u8).to_ascii_lowercase()),
        "isdigit" => u64::from((a(r, 0) as u8).is_ascii_digit()),
        "isalpha" => u64::from((a(r, 0) as u8).is_ascii_alphabetic()),
        "isalnum" => u64::from((a(r, 0) as u8).is_ascii_alphanumeric()),
        "isspace" => u64::from((a(r, 0) as u8).is_ascii_whitespace()),
        "isupper" => u64::from((a(r, 0) as u8).is_ascii_uppercase()),
        "islower" => u64::from((a(r, 0) as u8).is_ascii_lowercase()),
        "isxdigit" => u64::from((a(r, 0) as u8).is_ascii_hexdigit()),
        "abs" => (a(r, 0) as i32).unsigned_abs() as u64,
        "labs" | "llabs" => (a(r, 0) as i64).unsigned_abs(),
        "malloc" => emu.heap_alloc(r, a(r, 0))?,
        "calloc" => {
            let n = a(r, 0).saturating_mul(a(r, 1));
            let p = emu.heap_alloc(r, n)?;
            emu.touch(r, p, n.max(1), pc, "write")?;
            p
        }
        "realloc" => {
            let (old, n) = (a(r, 0), a(r, 1));
            let p = emu.heap_alloc(r, n)?;
            if old != 0 {
                let b = bytes(emu, r, old, (n as usize).min(MAX_LEN))?;
                put(emu, r, p, &b)?;
            }
            p
        }
        "free" => return Ok(None),
        "puts" => {
            let s = emu.cstr(r, a(r, 0), MAX_LEN)?;
            r.output.push_str(&String::from_utf8_lossy(&s));
            r.output.push('\n');
            s.len() as u64 + 1
        }
        "putchar" => {
            r.output.push(a(r, 0) as u8 as char);
            a(r, 0) & 0xff
        }
        "fputs" => {
            let s = emu.cstr(r, a(r, 0), MAX_LEN)?;
            r.output.push_str(&String::from_utf8_lossy(&s));
            s.len() as u64
        }
        "printf" | "fprintf" | "dprintf" => {
            let fixed = if name == "printf" { 1 } else { 2 };
            let s = format(emu, r, a(r, fixed - 1), fixed)?;
            r.output.push_str(&s);
            s.len() as u64
        }
        "sprintf" | "snprintf" => {
            let fixed = if name == "sprintf" { 2 } else { 3 };
            // `__sprintf_chk(d, flag, len, fmt, …)` / `__snprintf_chk(d, n, flag, len, fmt, …)`.
            let chk = raw.contains("_chk");
            let fixed = if chk { fixed + 2 } else { fixed };
            let s = format(emu, r, a(r, fixed - 1), fixed)?;
            let mut b = s.as_bytes().to_vec();
            if name == "snprintf" {
                let n = a(r, 1) as usize;
                b.truncate(n.saturating_sub(1));
            }
            b.push(0);
            put(emu, r, a(r, 0), &b)?;
            s.len() as u64
        }
        "perror" => {
            let s = emu.cstr(r, a(r, 0), 4096)?;
            r.output.push_str(&String::from_utf8_lossy(&s));
            r.output.push_str(": error\n");
            return Ok(None);
        }
        "exit" | "_exit" | "_Exit" => {
            return Err(Status::Exited {
                code: Some(a(r, 0) as i32 as i64),
                via: name.into(),
            });
        }
        "abort" | "__stack_chk_fail" | "stack_chk_fail" | "__assert_rtn" | "assert_rtn"
        | "__assert_fail" | "assert_fail" => {
            return Err(Status::Exited {
                code: None,
                via: name.trim_start_matches('_').into(),
            });
        }
        // Stack probes and other bookkeeping with no visible effect.
        "chkstk_darwin" | "__chkstk_darwin" | "___chkstk_darwin" => return Ok(None),
        "getenv" => 0,
        "time" => {
            let p = a(r, 0);
            if p != 0 {
                emu.write(r, p, 0, 8, pc)?;
            }
            0
        }
        _ => {
            return Err(Status::UnknownImport {
                name: raw.trim_start_matches('_').to_string(),
                addr: pc,
            });
        }
    };
    Ok(Some(v))
}

fn cmp(x: &[u8], y: &[u8]) -> u64 {
    for (a, b) in x.iter().zip(y) {
        if a != b {
            return (i64::from(*a) - i64::from(*b)) as u64;
        }
    }
    (x.len() as i64 - y.len() as i64).signum() as u64
}

fn bytes(emu: &Emu, r: &mut Run, a: u64, n: usize) -> Result<Vec<u8>, Status> {
    if n == 0 {
        return Ok(Vec::new());
    }
    emu.touch(r, a, n as u64, 0, "read")?;
    Ok((0..n as u64)
        .map(|i| r.st.load_byte(a.wrapping_add(i)))
        .collect())
}

fn put(emu: &Emu, r: &mut Run, a: u64, b: &[u8]) -> Result<(), Status> {
    if b.is_empty() {
        return Ok(());
    }
    emu.touch(r, a, b.len() as u64, 0, "write")?;
    for (i, &x) in b.iter().enumerate() {
        r.st.store_byte(a.wrapping_add(i as u64), x);
    }
    Ok(())
}

/// `strtol`-style parse: leading space, sign, `0x` for base 16/0. Returns
/// the value and the bytes consumed (0 when no digits).
fn parse_int(s: &[u8], base: u32) -> (i64, usize) {
    let mut i = 0;
    while i < s.len() && s[i].is_ascii_whitespace() {
        i += 1;
    }
    let mut neg = false;
    if i < s.len() && (s[i] == b'-' || s[i] == b'+') {
        neg = s[i] == b'-';
        i += 1;
    }
    let mut base = if base == 0 { 10 } else { base.clamp(2, 36) };
    if (base == 16 || base == 10)
        && i + 1 < s.len()
        && s[i] == b'0'
        && (s[i + 1] | 0x20) == b'x'
        && base == 16
    {
        i += 2;
        base = 16;
    }
    let start = i;
    let mut v: i64 = 0;
    while i < s.len() {
        let d = match (s[i] as char).to_digit(base) {
            Some(d) => d,
            None => break,
        };
        v = v.wrapping_mul(i64::from(base)).wrapping_add(i64::from(d));
        i += 1;
    }
    if i == start {
        return (0, 0);
    }
    (if neg { v.wrapping_neg() } else { v }, i)
}

/// `printf`-style formatting. Variadic arguments come from the stack on
/// Apple AArch64, from the remaining argument registers (then the stack)
/// elsewhere.
fn format(emu: &Emu, r: &mut Run, fmt: u64, fixed: usize) -> Result<String, Status> {
    let f = emu.cstr(r, fmt, 4096)?;
    let apple_a64 = emu.img.arch == drishti_model::Arch::Aarch64
        && matches!(
            emu.img.format,
            drishti_model::Format::Macho | drishti_model::Format::MachoFat
        );
    let sp = r.st.reg(emu.abi.sp()) as u64;
    let nregs = emu.abi.arg_regs().len();
    let mut k = 0usize;
    let mut next = |r: &mut Run| -> Result<u64, Status> {
        let v = if apple_a64 {
            emu.read(r, sp.wrapping_add(8 * k as u64), 8, 0)?
        } else if fixed + k < nregs {
            emu.arg(r, fixed + k)
        } else {
            emu.read(r, sp.wrapping_add(8 * (fixed + k - nregs) as u64), 8, 0)?
        };
        k += 1;
        Ok(v)
    };
    let mut out = String::new();
    let mut i = 0;
    while i < f.len() {
        if f[i] != b'%' {
            out.push(f[i] as char);
            i += 1;
            continue;
        }
        i += 1;
        let mut flags = String::new();
        while i < f.len() && b"-+ #0".contains(&f[i]) {
            flags.push(f[i] as char);
            i += 1;
        }
        let mut width = 0usize;
        while i < f.len() && f[i].is_ascii_digit() {
            width = width * 10 + usize::from(f[i] - b'0');
            i += 1;
        }
        let mut prec: Option<usize> = None;
        if i < f.len() && f[i] == b'.' {
            i += 1;
            let mut p = 0;
            while i < f.len() && f[i].is_ascii_digit() {
                p = p * 10 + usize::from(f[i] - b'0');
                i += 1;
            }
            prec = Some(p);
        }
        let mut long = false;
        let mut half = 0;
        while i < f.len() && b"lhzjtq".contains(&f[i]) {
            match f[i] {
                b'h' => half += 1,
                _ => long = true,
            }
            i += 1;
        }
        let Some(&c) = f.get(i) else { break };
        i += 1;
        let s = match c {
            b'%' => "%".to_string(),
            b'd' | b'i' => {
                let v = next(r)?;
                let v = if long {
                    v as i64
                } else if half == 1 {
                    i64::from(v as i16)
                } else if half >= 2 {
                    i64::from(v as i8)
                } else {
                    i64::from(v as i32)
                };
                v.to_string()
            }
            b'u' | b'x' | b'X' | b'o' => {
                let v = next(r)?;
                let v = if long { v } else { u64::from(v as u32) };
                match c {
                    b'x' => format!("{v:x}"),
                    b'X' => format!("{v:X}"),
                    b'o' => format!("{v:o}"),
                    _ => v.to_string(),
                }
            }
            b'p' => format!("0x{:x}", next(r)?),
            b'c' => ((next(r)? as u8) as char).to_string(),
            b's' => {
                let p = next(r)?;
                let b = if p == 0 {
                    b"(null)".to_vec()
                } else {
                    emu.cstr(r, p, prec.unwrap_or(4096))?
                };
                String::from_utf8_lossy(&b).into_owned()
            }
            b'@' => {
                let _ = next(r)?;
                "<object>".to_string()
            }
            // Floating point travels in vector registers the IR does not
            // model: say so instead of printing a wrong number.
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => "<float>".to_string(),
            other => format!("%{}", other as char),
        };
        let pad = width.saturating_sub(s.chars().count());
        if flags.contains('-') {
            out.push_str(&s);
            out.extend(std::iter::repeat_n(' ', pad));
        } else {
            let z = if flags.contains('0') && c != b's' {
                '0'
            } else {
                ' '
            };
            out.extend(std::iter::repeat_n(z, pad));
            out.push_str(&s);
        }
        if out.len() > MAX_LEN {
            break;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_numbers() {
        assert_eq!(base("_printf$NOCANCEL"), "printf");
        assert_eq!(base("memcpy@GLIBC_2.14"), "memcpy");
        assert_eq!(parse_int(b"  -42x", 10), (-42, 5));
        assert_eq!(parse_int(b"0x1f", 16), (31, 4));
        assert_eq!(parse_int(b"abc", 10), (0, 0));
        assert_eq!(cmp(b"abc", b"abd"), (-1i64) as u64);
        assert_eq!(cmp(b"ab", b"ab"), 0);
    }
}
