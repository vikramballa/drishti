//! A small **signature database** for library imports (first slice of
//! milestone B6): how many integer/pointer arguments a call to a well-known
//! libc / POSIX / Darwin / Win32 function consumes.
//!
//! Used by signature recovery to see **pass-through** arguments — an incoming
//! argument register a function never reads itself but hands, untouched, to a
//! callee (`open_conn(host, …)` → `getaddrinfo(host, …)`). Variadic functions
//! count only their fixed arguments (`printf` = 1, `snprintf` = 3): the
//! variadic part is always set up by the caller, never passed through.
//!
//! Types come later (B6 proper); this table only needs to be *right* about
//! counts, so it lists functions whose prototypes are fixed by a standard.

/// Integer/pointer argument count of a library function, by name. Accepts
/// raw import spellings: leading underscores (`_read`), Mach-O variant
/// suffixes (`_write$NOCANCEL`), ELF versions (`memcpy@GLIBC_2.14`).
pub fn arity(raw: &str) -> Option<usize> {
    let n = raw.trim_start_matches('_');
    let n = n.split(['$', '@']).next().unwrap_or(n);
    // Fortified `__memcpy_chk(dst, src, n, dstlen)` takes the object size
    // too; the printf family takes a flag and the size.
    let (base, extra) = match n.strip_suffix("_chk") {
        Some(b @ ("sprintf" | "snprintf" | "vsprintf" | "vsnprintf")) => (b, 2),
        Some(b) => (b, 1),
        None => (n, 0),
    };
    TABLE
        .binary_search_by(|(k, _)| k.cmp(&base))
        .ok()
        .and_then(|i| TABLE.get(i))
        .map(|(_, a)| usize::from(*a) + extra)
}

/// Sorted by name (checked by a test).
const TABLE: &[(&str, u8)] = &[
    ("CloseHandle", 1),
    ("CreateFileA", 7),
    ("CreateFileW", 7),
    ("CreateProcessA", 10),
    ("CreateProcessW", 10),
    ("CreateThread", 6),
    ("DeleteFileA", 1),
    ("DeleteFileW", 1),
    ("ExitProcess", 1),
    ("FreeLibrary", 1),
    ("GetLastError", 0),
    ("GetModuleHandleA", 1),
    ("GetModuleHandleW", 1),
    ("GetProcAddress", 2),
    ("GetStdHandle", 1),
    ("HeapAlloc", 3),
    ("HeapFree", 3),
    ("LoadLibraryA", 1),
    ("LoadLibraryW", 1),
    ("MessageBoxA", 4),
    ("MessageBoxW", 4),
    ("ReadFile", 5),
    ("RegOpenKeyExA", 5),
    ("RegSetValueExA", 6),
    ("ShellExecuteA", 6),
    ("ShellExecuteW", 6),
    ("Sleep", 1),
    ("VirtualAlloc", 4),
    ("VirtualFree", 3),
    ("VirtualProtect", 4),
    ("WinExec", 2),
    ("WriteFile", 5),
    ("abort", 0),
    ("accept", 3),
    ("access", 2),
    ("atoi", 1),
    ("atol", 1),
    ("bind", 3),
    ("bzero", 2),
    ("calloc", 2),
    ("chdir", 1),
    ("chmod", 2),
    ("close", 1),
    ("closedir", 1),
    ("connect", 3),
    ("dispatch_async", 2),
    ("dispatch_once", 2),
    ("dispatch_sync", 2),
    ("dlclose", 1),
    ("dlopen", 2),
    ("dlsym", 2),
    ("dup", 1),
    ("dup2", 2),
    ("execl", 2),
    ("execlp", 2),
    ("execv", 2),
    ("execve", 3),
    ("execvp", 2),
    ("exit", 1),
    ("fclose", 1),
    ("fcntl", 2),
    ("fdopen", 2),
    ("feof", 1),
    ("ferror", 1),
    ("fflush", 1),
    ("fgetc", 1),
    ("fgets", 3),
    ("fileno", 1),
    ("fopen", 2),
    ("fork", 0),
    ("fprintf", 2),
    ("fputc", 2),
    ("fputs", 2),
    ("fread", 4),
    ("free", 1),
    ("freeaddrinfo", 1),
    ("freopen", 3),
    ("fscanf", 2),
    ("fseek", 3),
    ("fstat", 2),
    ("ftell", 1),
    ("fwrite", 4),
    ("getaddrinfo", 4),
    ("getcwd", 2),
    ("getenv", 1),
    ("gethostbyname", 1),
    ("getline", 3),
    ("getpid", 0),
    ("getppid", 0),
    ("gets", 1),
    ("getsockopt", 5),
    ("getuid", 0),
    ("htonl", 1),
    ("htons", 1),
    ("inet_addr", 1),
    ("inet_ntop", 4),
    ("inet_pton", 3),
    ("ioctl", 2),
    ("isatty", 1),
    ("kill", 2),
    ("listen", 2),
    ("lseek", 3),
    ("lstat", 2),
    ("malloc", 1),
    ("memchr", 3),
    ("memcmp", 3),
    ("memcpy", 3),
    ("memmove", 3),
    ("memset", 3),
    ("mkdir", 2),
    ("mmap", 6),
    ("mprotect", 3),
    ("munmap", 2),
    ("nanosleep", 2),
    ("ntohl", 1),
    ("ntohs", 1),
    ("objc_autoreleasePoolPop", 1),
    ("objc_autoreleasePoolPush", 0),
    ("objc_autoreleaseReturnValue", 1),
    ("objc_getClass", 1),
    ("objc_msgSend", 2),
    ("objc_release", 1),
    ("objc_retain", 1),
    ("objc_retainAutoreleasedReturnValue", 1),
    ("open", 2),
    ("opendir", 1),
    ("perror", 1),
    ("pipe", 1),
    ("popen", 2),
    ("posix_spawn", 6),
    ("posix_spawnp", 6),
    ("pread", 4),
    ("printf", 1),
    ("pthread_create", 4),
    ("pthread_join", 2),
    ("pthread_mutex_init", 2),
    ("pthread_mutex_lock", 1),
    ("pthread_mutex_unlock", 1),
    ("ptrace", 4),
    ("putchar", 1),
    ("puts", 1),
    ("pwrite", 4),
    ("qsort", 4),
    ("raise", 1),
    ("rand", 0),
    ("read", 3),
    ("readdir", 1),
    ("readlink", 3),
    ("realloc", 2),
    ("realpath", 2),
    ("recv", 4),
    ("recvfrom", 6),
    ("recvmsg", 3),
    ("remove", 1),
    ("rename", 2),
    ("rmdir", 1),
    ("scanf", 1),
    ("select", 5),
    ("send", 4),
    ("sendmsg", 3),
    ("sendto", 6),
    ("setenv", 3),
    ("setsockopt", 5),
    ("setuid", 1),
    ("signal", 2),
    ("sleep", 1),
    ("snprintf", 3),
    ("socket", 3),
    ("sprintf", 2),
    ("srand", 1),
    ("sscanf", 2),
    ("stack_chk_fail", 0),
    ("stat", 2),
    ("strcasecmp", 2),
    ("strcat", 2),
    ("strchr", 2),
    ("strcmp", 2),
    ("strcpy", 2),
    ("strdup", 1),
    ("strerror", 1),
    ("strlcat", 3),
    ("strlcpy", 3),
    ("strlen", 1),
    ("strncasecmp", 3),
    ("strncat", 3),
    ("strncmp", 3),
    ("strncpy", 3),
    ("strndup", 2),
    ("strnlen", 2),
    ("strrchr", 2),
    ("strstr", 2),
    ("strtok", 2),
    ("strtol", 3),
    ("strtoul", 3),
    ("syscall", 1),
    ("sysctl", 6),
    ("system", 1),
    ("time", 1),
    ("tolower", 1),
    ("toupper", 1),
    ("umask", 1),
    ("uname", 1),
    ("unlink", 1),
    ("unsetenv", 1),
    ("usleep", 1),
    ("vfprintf", 3),
    ("vprintf", 2),
    ("vsnprintf", 4),
    ("vsprintf", 3),
    ("waitpid", 3),
    ("wcscpy", 2),
    ("wcslen", 1),
    ("write", 3),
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
    fn import_spellings_resolve() {
        assert_eq!(arity("_getaddrinfo"), Some(4));
        assert_eq!(arity("_write$NOCANCEL"), Some(3));
        assert_eq!(arity("memcpy@GLIBC_2.14"), Some(3));
        assert_eq!(arity("__memcpy_chk"), Some(4));
        assert_eq!(arity("___snprintf_chk"), Some(5));
        assert_eq!(arity("___stack_chk_fail"), Some(0));
        assert_eq!(arity("ReadFile"), Some(5));
        assert_eq!(arity("_no_such_function"), None);
    }
}
