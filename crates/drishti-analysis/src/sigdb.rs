//! The **signature database** for library imports (milestone B6): the C
//! prototype of well-known libc / POSIX / Darwin / Win32 functions.
//!
//! Two users:
//! * signature recovery ([`crate::abi`]) needs only the **arity**, to see
//!   pass-through arguments — an incoming argument register a function never
//!   reads itself but hands, untouched, to a callee (`open_conn(host, …)` →
//!   `getaddrinfo(host, …)`). Variadic functions count only their fixed
//!   arguments (`printf` = 1, `snprintf` = 3): the variadic part is always set
//!   up by the caller, never passed through.
//! * the decompiler (`drishti-decompile`) needs the **types**, so a call site
//!   reads `strlen(char *)` and the value it returns is a `ulong`.
//!
//! Each entry is a prototype string `ret(arg, arg, ...)`, the only source of
//! truth for both. Types are spelled the way the decompiler prints them:
//! `int`, `uint`, `long`, `ulong` (also `size_t`), `char *`, `void *`,
//! `FILE *`, `wchar_t *`. Win32 handles are `void *`, `DWORD` is `uint`.
//! Only functions whose prototypes are fixed by a standard are listed.

/// A parsed prototype.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proto {
    pub ret: &'static str,
    /// Fixed parameters, in order.
    pub params: Vec<&'static str>,
    /// Takes `...` after the fixed parameters.
    pub variadic: bool,
}

/// Strip import spellings: leading underscores (`_read`), Mach-O variant
/// suffixes (`_write$NOCANCEL`), ELF versions (`memcpy@GLIBC_2.14`).
fn base_name(raw: &str) -> &str {
    let n = raw.trim_start_matches('_');
    n.split(['$', '@']).next().unwrap_or(n)
}

fn lookup(name: &str) -> Option<&'static str> {
    TABLE
        .binary_search_by(|(k, _)| k.cmp(&name))
        .ok()
        .and_then(|i| TABLE.get(i))
        .map(|(_, p)| *p)
}

fn parse(p: &'static str) -> Option<Proto> {
    let open = p.find('(')?;
    let close = p.rfind(')')?;
    let ret = p.get(..open)?.trim();
    let inner = p.get(open + 1..close)?.trim();
    let mut params = Vec::new();
    let mut variadic = false;
    if inner != "void" && !inner.is_empty() {
        for a in inner.split(',') {
            let a = a.trim();
            if a == "..." {
                variadic = true;
            } else {
                params.push(a);
            }
        }
    }
    Some(Proto {
        ret,
        params,
        variadic,
    })
}

/// The prototype of a library function, by (raw import) name. Fortified
/// `_chk` variants get their extra parameters: `__memcpy_chk(dst, src, n,
/// dstlen)` appends the object size; `__sprintf_chk(s, flag, slen, fmt, ...)`
/// inserts a flag and the size before the format.
pub fn prototype(raw: &str) -> Option<Proto> {
    let n = base_name(raw);
    match n.strip_suffix("_chk") {
        Some(b) => {
            let mut p = parse(lookup(b)?)?;
            match b {
                "sprintf" | "vsprintf" => {
                    p.params.splice(1..1, ["int", "ulong"]);
                }
                "snprintf" | "vsnprintf" => {
                    p.params.splice(2..2, ["int", "ulong"]);
                }
                _ => p.params.push("ulong"),
            }
            Some(p)
        }
        None => parse(lookup(n)?),
    }
}

/// Integer/pointer argument count of a library function, by name (the fixed
/// arguments only for a variadic function). Accepts raw import spellings.
pub fn arity(raw: &str) -> Option<usize> {
    prototype(raw).map(|p| p.params.len())
}

/// Sorted by name (checked by a test).
const TABLE: &[(&str, &str)] = &[
    ("CloseHandle", "int(void *)"),
    (
        "CreateFileA",
        "void *(const char *, uint, uint, void *, uint, uint, void *)",
    ),
    (
        "CreateFileW",
        "void *(const wchar_t *, uint, uint, void *, uint, uint, void *)",
    ),
    (
        "CreateProcessA",
        "int(const char *, char *, void *, void *, int, uint, void *, const char *, void *, void *)",
    ),
    (
        "CreateProcessW",
        "int(const wchar_t *, wchar_t *, void *, void *, int, uint, void *, const wchar_t *, void *, void *)",
    ),
    (
        "CreateThread",
        "void *(void *, ulong, void *, void *, uint, uint *)",
    ),
    ("DeleteFileA", "int(const char *)"),
    ("DeleteFileW", "int(const wchar_t *)"),
    ("ExitProcess", "void(uint)"),
    ("FreeLibrary", "int(void *)"),
    ("GetLastError", "uint(void)"),
    ("GetModuleHandleA", "void *(const char *)"),
    ("GetModuleHandleW", "void *(const wchar_t *)"),
    ("GetProcAddress", "void *(void *, const char *)"),
    ("GetStdHandle", "void *(uint)"),
    ("HeapAlloc", "void *(void *, uint, ulong)"),
    ("HeapFree", "int(void *, uint, void *)"),
    ("LoadLibraryA", "void *(const char *)"),
    ("LoadLibraryW", "void *(const wchar_t *)"),
    (
        "MessageBoxA",
        "int(void *, const char *, const char *, uint)",
    ),
    (
        "MessageBoxW",
        "int(void *, const wchar_t *, const wchar_t *, uint)",
    ),
    ("NSLog", "void(void *, ...)"),
    ("NSLogv", "void(void *, void *)"),
    ("ReadFile", "int(void *, void *, uint, uint *, void *)"),
    (
        "RegOpenKeyExA",
        "int(void *, const char *, uint, uint, void **)",
    ),
    (
        "RegSetValueExA",
        "int(void *, const char *, uint, uint, const uchar *, uint)",
    ),
    (
        "ShellExecuteA",
        "void *(void *, const char *, const char *, const char *, const char *, int)",
    ),
    (
        "ShellExecuteW",
        "void *(void *, const wchar_t *, const wchar_t *, const wchar_t *, const wchar_t *, int)",
    ),
    ("Sleep", "void(uint)"),
    ("VirtualAlloc", "void *(void *, ulong, uint, uint)"),
    ("VirtualFree", "int(void *, ulong, uint)"),
    ("VirtualProtect", "int(void *, ulong, uint, uint *)"),
    ("WinExec", "uint(const char *, uint)"),
    (
        "WriteFile",
        "int(void *, const void *, uint, uint *, void *)",
    ),
    ("abort", "void(void)"),
    ("accept", "int(int, void *, uint *)"),
    ("access", "int(const char *, int)"),
    ("atoi", "int(const char *)"),
    ("atol", "long(const char *)"),
    ("bind", "int(int, const void *, uint)"),
    ("bzero", "void(void *, ulong)"),
    ("calloc", "void *(ulong, ulong)"),
    ("chdir", "int(const char *)"),
    ("chmod", "int(const char *, ushort)"),
    ("close", "int(int)"),
    ("closedir", "int(void *)"),
    ("connect", "int(int, const void *, uint)"),
    ("dispatch_async", "void(void *, void *)"),
    ("dispatch_once", "void(long *, void *)"),
    ("dispatch_sync", "void(void *, void *)"),
    ("dlclose", "int(void *)"),
    ("dlopen", "void *(const char *, int)"),
    ("dlsym", "void *(void *, const char *)"),
    ("dup", "int(int)"),
    ("dup2", "int(int, int)"),
    ("execl", "int(const char *, const char *, ...)"),
    ("execlp", "int(const char *, const char *, ...)"),
    ("execv", "int(const char *, char **)"),
    ("execve", "int(const char *, char **, char **)"),
    ("execvp", "int(const char *, char **)"),
    ("exit", "void(int)"),
    ("fclose", "int(FILE *)"),
    ("fcntl", "int(int, int, ...)"),
    ("fdopen", "FILE *(int, const char *)"),
    ("feof", "int(FILE *)"),
    ("ferror", "int(FILE *)"),
    ("fflush", "int(FILE *)"),
    ("fgetc", "int(FILE *)"),
    ("fgets", "char *(char *, int, FILE *)"),
    ("fileno", "int(FILE *)"),
    ("fopen", "FILE *(const char *, const char *)"),
    ("fork", "int(void)"),
    ("fprintf", "int(FILE *, const char *, ...)"),
    ("fputc", "int(int, FILE *)"),
    ("fputs", "int(const char *, FILE *)"),
    ("fread", "ulong(void *, ulong, ulong, FILE *)"),
    ("free", "void(void *)"),
    ("freeaddrinfo", "void(void *)"),
    ("freopen", "FILE *(const char *, const char *, FILE *)"),
    ("fscanf", "int(FILE *, const char *, ...)"),
    ("fseek", "int(FILE *, long, int)"),
    ("fstat", "int(int, void *)"),
    ("ftell", "long(FILE *)"),
    ("fwrite", "ulong(const void *, ulong, ulong, FILE *)"),
    (
        "getaddrinfo",
        "int(const char *, const char *, const void *, void **)",
    ),
    ("getcwd", "char *(char *, ulong)"),
    ("getenv", "char *(const char *)"),
    ("gethostbyname", "void *(const char *)"),
    ("getline", "long(char **, ulong *, FILE *)"),
    ("getpid", "int(void)"),
    ("getppid", "int(void)"),
    ("gets", "char *(char *)"),
    ("getsockopt", "int(int, int, int, void *, uint *)"),
    ("getuid", "uint(void)"),
    ("htonl", "uint(uint)"),
    ("htons", "ushort(ushort)"),
    ("inet_addr", "uint(const char *)"),
    ("inet_ntop", "const char *(int, const void *, char *, uint)"),
    ("inet_pton", "int(int, const char *, void *)"),
    ("ioctl", "int(int, ulong, ...)"),
    ("isatty", "int(int)"),
    ("kill", "int(int, int)"),
    ("listen", "int(int, int)"),
    ("lseek", "long(int, long, int)"),
    ("lstat", "int(const char *, void *)"),
    ("malloc", "void *(ulong)"),
    ("memchr", "void *(const void *, int, ulong)"),
    ("memcmp", "int(const void *, const void *, ulong)"),
    ("memcpy", "void *(void *, const void *, ulong)"),
    ("memmove", "void *(void *, const void *, ulong)"),
    ("memset", "void *(void *, int, ulong)"),
    ("mkdir", "int(const char *, ushort)"),
    ("mmap", "void *(void *, ulong, int, int, int, long)"),
    ("mprotect", "int(void *, ulong, int)"),
    ("munmap", "int(void *, ulong)"),
    ("nanosleep", "int(const void *, void *)"),
    ("ntohl", "uint(uint)"),
    ("ntohs", "ushort(ushort)"),
    ("objc_alloc", "void *(void *)"),
    ("objc_allocWithZone", "void *(void *)"),
    ("objc_alloc_init", "void *(void *)"),
    ("objc_autorelease", "void *(void *)"),
    ("objc_autoreleasePoolPop", "void(void *)"),
    ("objc_autoreleasePoolPush", "void *(void)"),
    ("objc_autoreleaseReturnValue", "void *(void *)"),
    ("objc_begin_catch", "void *(void *)"),
    ("objc_claimAutoreleasedReturnValue", "void *(void *)"),
    ("objc_copyWeak", "void(void *, void *)"),
    ("objc_destroyWeak", "void(void *)"),
    ("objc_end_catch", "void(void)"),
    ("objc_enumerationMutation", "void(void *)"),
    ("objc_exception_throw", "void(void *)"),
    ("objc_getClass", "void *(const char *)"),
    (
        "objc_getProperty",
        "void *(void *, const char *, long, int)",
    ),
    ("objc_initWeak", "void *(void *, void *)"),
    ("objc_loadWeakRetained", "void *(void *)"),
    ("objc_moveWeak", "void(void *, void *)"),
    ("objc_msgSend", "void *(void *, const char *, ...)"),
    ("objc_msgSendSuper2", "void *(void *, const char *, ...)"),
    ("objc_opt_class", "void *(void *)"),
    ("objc_opt_isKindOfClass", "char(void *, void *)"),
    ("objc_opt_new", "void *(void *)"),
    ("objc_opt_respondsToSelector", "char(void *, const char *)"),
    ("objc_opt_self", "void *(void *)"),
    ("objc_release", "void(void *)"),
    ("objc_retain", "void *(void *)"),
    ("objc_retainAutorelease", "void *(void *)"),
    ("objc_retainAutoreleaseReturnValue", "void *(void *)"),
    ("objc_retainAutoreleasedReturnValue", "void *(void *)"),
    ("objc_retainBlock", "void *(void *)"),
    (
        "objc_setProperty_atomic",
        "void(void *, const char *, void *, long)",
    ),
    (
        "objc_setProperty_atomic_copy",
        "void(void *, const char *, void *, long)",
    ),
    (
        "objc_setProperty_nonatomic",
        "void(void *, const char *, void *, long)",
    ),
    (
        "objc_setProperty_nonatomic_copy",
        "void(void *, const char *, void *, long)",
    ),
    ("objc_storeStrong", "void(void *, void *)"),
    ("objc_storeWeak", "void *(void *, void *)"),
    ("objc_sync_enter", "int(void *)"),
    ("objc_sync_exit", "int(void *)"),
    ("objc_unsafeClaimAutoreleasedReturnValue", "void *(void *)"),
    ("open", "int(const char *, int, ...)"),
    ("opendir", "void *(const char *)"),
    ("perror", "void(const char *)"),
    ("pipe", "int(int *)"),
    ("popen", "FILE *(const char *, const char *)"),
    (
        "posix_spawn",
        "int(int *, const char *, const void *, const void *, char **, char **)",
    ),
    (
        "posix_spawnp",
        "int(int *, const char *, const void *, const void *, char **, char **)",
    ),
    ("pread", "long(int, void *, ulong, long)"),
    ("printf", "int(const char *, ...)"),
    (
        "pthread_create",
        "int(void *, const void *, void *, void *)",
    ),
    ("pthread_join", "int(void *, void **)"),
    ("pthread_mutex_init", "int(void *, const void *)"),
    ("pthread_mutex_lock", "int(void *)"),
    ("pthread_mutex_unlock", "int(void *)"),
    ("ptrace", "int(int, int, void *, int)"),
    ("putchar", "int(int)"),
    ("puts", "int(const char *)"),
    ("pwrite", "long(int, const void *, ulong, long)"),
    ("qsort", "void(void *, ulong, ulong, void *)"),
    ("raise", "int(int)"),
    ("rand", "int(void)"),
    ("read", "long(int, void *, ulong)"),
    ("readdir", "void *(void *)"),
    ("readlink", "long(const char *, char *, ulong)"),
    ("realloc", "void *(void *, ulong)"),
    ("realpath", "char *(const char *, char *)"),
    ("recv", "long(int, void *, ulong, int)"),
    ("recvfrom", "long(int, void *, ulong, int, void *, uint *)"),
    ("recvmsg", "long(int, void *, int)"),
    ("remove", "int(const char *)"),
    ("rename", "int(const char *, const char *)"),
    ("rmdir", "int(const char *)"),
    ("scanf", "int(const char *, ...)"),
    ("select", "int(int, void *, void *, void *, void *)"),
    ("send", "long(int, const void *, ulong, int)"),
    ("sendmsg", "long(int, const void *, int)"),
    (
        "sendto",
        "long(int, const void *, ulong, int, const void *, uint)",
    ),
    ("setenv", "int(const char *, const char *, int)"),
    ("setsockopt", "int(int, int, int, const void *, uint)"),
    ("setuid", "int(uint)"),
    ("signal", "void *(int, void *)"),
    ("sleep", "uint(uint)"),
    ("snprintf", "int(char *, ulong, const char *, ...)"),
    ("socket", "int(int, int, int)"),
    ("sprintf", "int(char *, const char *, ...)"),
    ("srand", "void(uint)"),
    ("sscanf", "int(const char *, const char *, ...)"),
    ("stack_chk_fail", "void(void)"),
    ("stat", "int(const char *, void *)"),
    ("strcasecmp", "int(const char *, const char *)"),
    ("strcat", "char *(char *, const char *)"),
    ("strchr", "char *(const char *, int)"),
    ("strcmp", "int(const char *, const char *)"),
    ("strcpy", "char *(char *, const char *)"),
    ("strdup", "char *(const char *)"),
    ("strerror", "char *(int)"),
    ("strlcat", "ulong(char *, const char *, ulong)"),
    ("strlcpy", "ulong(char *, const char *, ulong)"),
    ("strlen", "ulong(const char *)"),
    ("strncasecmp", "int(const char *, const char *, ulong)"),
    ("strncat", "char *(char *, const char *, ulong)"),
    ("strncmp", "int(const char *, const char *, ulong)"),
    ("strncpy", "char *(char *, const char *, ulong)"),
    ("strndup", "char *(const char *, ulong)"),
    ("strnlen", "ulong(const char *, ulong)"),
    ("strrchr", "char *(const char *, int)"),
    ("strstr", "char *(const char *, const char *)"),
    ("strtok", "char *(char *, const char *)"),
    ("strtol", "long(const char *, char **, int)"),
    ("strtoul", "ulong(const char *, char **, int)"),
    ("swift_allocObject", "void *(void *, ulong, ulong)"),
    ("swift_beginAccess", "void(void *, void *, ulong, void *)"),
    ("swift_bridgeObjectRelease", "void(void *)"),
    ("swift_bridgeObjectRetain", "void *(void *)"),
    ("swift_deallocClassInstance", "void(void *, ulong, ulong)"),
    ("swift_deallocObject", "void(void *, ulong, ulong)"),
    ("swift_dynamicCastClass", "void *(void *, void *)"),
    ("swift_endAccess", "void(void *)"),
    ("swift_errorRelease", "void(void *)"),
    ("swift_errorRetain", "void *(void *)"),
    ("swift_getObjCClassMetadata", "void *(void *)"),
    ("swift_getObjectType", "void *(void *)"),
    ("swift_getWitnessTable", "void *(void *, void *, void *)"),
    ("swift_isUniquelyReferenced_nonNull_native", "char(void *)"),
    ("swift_once", "void(long *, void *)"),
    ("swift_release", "void(void *)"),
    ("swift_release_n", "void(void *, uint)"),
    ("swift_retain", "void *(void *)"),
    ("swift_retain_n", "void *(void *, uint)"),
    ("swift_unknownObjectRelease", "void(void *)"),
    ("swift_unknownObjectRetain", "void *(void *)"),
    ("swift_unknownObjectWeakAssign", "void *(void *, void *)"),
    ("swift_unknownObjectWeakDestroy", "void(void *)"),
    ("swift_unknownObjectWeakInit", "void *(void *, void *)"),
    ("swift_unknownObjectWeakLoadStrong", "void *(void *)"),
    ("swift_weakAssign", "void *(void *, void *)"),
    ("swift_weakDestroy", "void(void *)"),
    ("swift_weakInit", "void *(void *, void *)"),
    ("swift_weakLoadStrong", "void *(void *)"),
    ("syscall", "int(int, ...)"),
    ("sysctl", "int(int *, uint, void *, ulong *, void *, ulong)"),
    ("system", "int(const char *)"),
    ("time", "long(long *)"),
    ("tolower", "int(int)"),
    ("toupper", "int(int)"),
    ("umask", "ushort(ushort)"),
    ("uname", "int(void *)"),
    ("unlink", "int(const char *)"),
    ("unsetenv", "int(const char *)"),
    ("usleep", "int(uint)"),
    ("vfprintf", "int(FILE *, const char *, void *)"),
    ("vprintf", "int(const char *, void *)"),
    ("vsnprintf", "int(char *, ulong, const char *, void *)"),
    ("vsprintf", "int(char *, const char *, void *)"),
    ("waitpid", "int(int, int *, int)"),
    ("wcscpy", "wchar_t *(wchar_t *, const wchar_t *)"),
    ("wcslen", "ulong(const wchar_t *)"),
    ("write", "long(int, const void *, ulong)"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_and_unique() {
        for w in TABLE.windows(2) {
            assert!(w[0].0 < w[1].0, "{} must sort before {}", w[0].0, w[1].0);
        }
    }

    #[test]
    fn every_prototype_parses() {
        for (name, p) in TABLE {
            let proto = parse(p).unwrap_or_else(|| panic!("{name}: bad prototype {p}"));
            assert!(!proto.ret.is_empty(), "{name}: no return type");
            for a in &proto.params {
                assert!(
                    !a.is_empty() && *a != "void",
                    "{name}: bad parameter in {p}"
                );
            }
        }
    }

    #[test]
    fn import_spellings_resolve() {
        assert_eq!(arity("_getaddrinfo"), Some(4));
        assert_eq!(arity("_write$NOCANCEL"), Some(3));
        assert_eq!(arity("memcpy@GLIBC_2.14"), Some(3));
        assert_eq!(arity("__memcpy_chk"), Some(4));
        assert_eq!(arity("___snprintf_chk"), Some(5));
        assert_eq!(arity("___stack_chk_fail"), Some(0));
        assert_eq!(arity("ReadFile"), Some(5));
        assert_eq!(arity("_printf"), Some(1));
        assert_eq!(arity("_no_such_function"), None);
    }

    #[test]
    fn types() {
        let p = prototype("_strlen").expect("strlen");
        assert_eq!(
            (p.ret, p.params.as_slice(), p.variadic),
            ("ulong", &["const char *"][..], false)
        );
        let p = prototype("_printf").expect("printf");
        assert!(p.variadic);
        let p = prototype("___sprintf_chk").expect("sprintf_chk");
        assert_eq!(p.params, ["char *", "int", "ulong", "const char *"]);
        assert!(p.variadic);
        assert_eq!(prototype("_exit").map(|p| p.ret), Some("void"));
    }
}
