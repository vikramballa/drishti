//! Engines inside the hardened worker containers (spec §8.2, ROADMAP C2).
//!
//! The default backend runs each tool as a sandboxed subprocess
//! (`sandbox-exec`, DECISIONS #33). A self-hosted server can instead run the
//! engines that have a worker image (Ghidra, angr) inside Docker, with every
//! setting `docker/run-worker.sh` applies: no network, read-only root
//! filesystem, non-root user, no capabilities, `no-new-privileges`, the
//! seccomp profile, pid/memory/CPU limits and a wall-clock deadline.
//!
//! Select it with `DRISHTI_TOOLS_BACKEND=docker` (or `drishti serve --tools
//! docker`): it is a deployment decision, made once when the server starts.
//!
//! The worker contract is unchanged. Host paths are mounted at the **same**
//! path inside the container — the tool's work directory (and any extra
//! writable directory) read-write, every input or script the arguments name
//! read-only — so no adapter rewrites its arguments. Environment values go
//! through an `--env-file` (never the command line), and a timeout kills the
//! *container* by name: killing the `docker` client alone would leave it
//! running.

use super::{Output, RunSpec, read_capped};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The syscall filter the workers run under (the default profile; see
/// `docker/README.md` for why sockets are allowed and the network is
/// removed by the namespace instead).
const SECCOMP: &str = include_str!("../../../../docker/seccomp.json");

/// Prefix of the `bin` path that stands for "this tool, in its image".
const MARK: &str = "docker:";

/// A worker image and the program to run in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Container {
    pub image: &'static str,
    pub program: &'static str,
}

/// Engines with a worker image (`make docker-worker`).
pub fn container_for(tool: &str) -> Option<Container> {
    Some(match tool {
        "ghidra" => Container {
            image: "drishti-ghidra",
            program: "/opt/ghidra/support/analyzeHeadless",
        },
        "angr" => Container {
            image: "drishti-angr",
            program: "python",
        },
        _ => return None,
    })
}

/// The backend chosen for this process: `docker` when
/// `DRISHTI_TOOLS_BACKEND=docker`, else the subprocess sandbox.
pub fn active() -> bool {
    *ON.get_or_init(|| {
        std::env::var("DRISHTI_TOOLS_BACKEND")
            .is_ok_and(|v| v.trim().eq_ignore_ascii_case("docker"))
    })
}

static ON: OnceLock<bool> = OnceLock::new();

/// Choose the backend before the first tool runs (`drishti serve --tools`).
/// Later calls, and calls after the first [`active`], change nothing.
pub fn select(docker: bool) {
    let _ = ON.set(docker);
}

/// Status for the Settings page: the backend and, in Docker mode, which
/// worker images are built.
pub fn status() -> serde_json::Value {
    if !active() {
        return serde_json::json!({"backend": "sandbox"});
    }
    let images: Vec<serde_json::Value> = ["ghidra", "angr"]
        .iter()
        .filter_map(|t| container_for(t))
        .map(|c| serde_json::json!({"image": c.image, "id": image_id(c.image)}))
        .collect();
    serde_json::json!({"backend": "docker", "docker": docker_bin().is_some(), "images": images})
}

/// The `bin` a tool gets in Docker mode when its image exists.
pub fn marker(c: Container) -> PathBuf {
    PathBuf::from(format!("{MARK}{}", c.image))
}

/// The image a `bin` from [`marker`] names.
pub fn image_of(bin: &Path) -> Option<&str> {
    bin.to_str()?.strip_prefix(MARK)
}

fn docker_bin() -> Option<PathBuf> {
    [
        "/usr/local/bin/docker",
        "/opt/homebrew/bin/docker",
        "/usr/bin/docker",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.is_file())
}

/// `docker image inspect` for `image`: its short id, cached for the life of
/// the process (images change only when rebuilt; restart to pick them up).
pub fn image_id(image: &str) -> Option<String> {
    static IDS: OnceLock<std::sync::Mutex<std::collections::HashMap<String, Option<String>>>> =
        OnceLock::new();
    let m = IDS.get_or_init(Default::default);
    if let Ok(g) = m.lock()
        && let Some(v) = g.get(image)
    {
        return v.clone();
    }
    let id = docker_bin().and_then(|d| {
        let o = std::process::Command::new(d)
            .args(["image", "inspect", "-f", "{{.Id}}", image])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
        let s = s.strip_prefix("sha256:").unwrap_or(&s);
        (o.status.success() && !s.is_empty()).then(|| s.chars().take(12).collect())
    });
    if let Ok(mut g) = m.lock() {
        g.insert(image.to_string(), id.clone());
    }
    id
}

/// What `locate` returns for a tool in Docker mode: the marker when the
/// tool has an image and it is built.
pub fn locate(tool: &str) -> Option<PathBuf> {
    let c = container_for(tool)?;
    image_id(c.image).map(|_| marker(c))
}

/// Directories to mount: `(host source, path inside, writable)`. Each is
/// mounted at the path the tool is given *and* at its canonical path
/// (macOS `/var` → `/private/var`, `/tmp` → `/private/tmp`), so either
/// spelling — and a symlink resolved to the other — works inside.
pub fn mounts(spec: &RunSpec<'_>) -> Vec<(PathBuf, PathBuf, bool)> {
    let canon = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    // (given, canonical) directory pairs.
    let rw: Vec<(PathBuf, PathBuf)> = std::iter::once(&spec.work)
        .chain(spec.extra_writable.iter())
        .map(|p| (p.clone(), canon(p)))
        .collect();
    let mut ro: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut want = |p: &Path| {
        if !p.is_absolute() || !p.exists() {
            return;
        }
        let (dir, cdir) = if p.is_dir() {
            (p.to_path_buf(), canon(p))
        } else {
            match (p.parent(), canon(p).parent()) {
                (Some(d), Some(c)) => (d.to_path_buf(), c.to_path_buf()),
                _ => return,
            }
        };
        ro.push((dir, cdir));
    };
    for a in &spec.args {
        let p = Path::new(a);
        want(p);
        // A link inside the work directory (the input under a name with the
        // right extension) is followed in the container too: mount its
        // target as well.
        if let Ok(t) = std::fs::read_link(p) {
            want(&if t.is_absolute() {
                t
            } else {
                p.parent().unwrap_or(Path::new("/")).join(t)
            });
        }
    }
    let rw_canon: Vec<&PathBuf> = rw.iter().map(|(_, c)| c).collect();
    // Nothing a writable mount already covers, never the whole filesystem.
    ro.retain(|(_, c)| c != Path::new("/") && !rw_canon.iter().any(|w| c.starts_with(w)));
    let mut out: Vec<(PathBuf, PathBuf, bool)> = Vec::new();
    let mut add = |given: &Path, c: &Path, w: bool| {
        for target in [c, given] {
            if !out.iter().any(|(_, t, _)| target.starts_with(t)) {
                out.push((c.to_path_buf(), target.to_path_buf(), w));
            }
        }
    };
    for (g, c) in &rw {
        add(g, c, true);
    }
    ro.sort_by(|a, b| a.1.cmp(&b.1));
    for (g, c) in &ro {
        add(g, c, false);
    }
    out
}

/// The full `docker run` argument list (without the `docker` program).
/// Pure, so the hardening is unit-tested without a Docker daemon.
pub fn command(
    spec: &RunSpec<'_>,
    c: Container,
    name: &str,
    user: (u32, u32),
    seccomp: &Path,
    env_file: &Path,
) -> Vec<OsString> {
    let mut a: Vec<OsString> = [
        "run",
        "--rm",
        "--name",
        name,
        "--network",
        "none",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=256m",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "256",
        "--memory",
        "3g",
        "--memory-swap",
        "3g",
        "--cpus",
        "2",
    ]
    .iter()
    .map(OsString::from)
    .collect();
    let mut sec = OsString::from("seccomp=");
    sec.push(seccomp);
    a.extend(["--security-opt".into(), sec]);
    a.extend(["--user".into(), format!("{}:{}", user.0, user.1).into()]);
    for (src, target, writable) in mounts(spec) {
        let mut v = OsString::from(&src);
        v.push(":");
        v.push(&target);
        v.push(if writable { ":rw" } else { ":ro" });
        a.extend(["-v".into(), v]);
    }
    a.extend(["-w".into(), spec.work.clone().into_os_string()]);
    a.extend(["--env-file".into(), env_file.as_os_str().to_owned()]);
    a.extend(["--entrypoint".into(), c.program.into()]);
    a.push(c.image.into());
    a.extend(spec.args.iter().cloned());
    a
}

/// `KEY=value` lines for `--env-file`: the run's environment plus the
/// same `HOME`/`TMPDIR` redirection the subprocess sandbox applies.
fn env_lines(spec: &RunSpec<'_>) -> String {
    let mut s = String::new();
    s.push_str("HOME=/tmp\n");
    s.push_str(&format!("TMPDIR={}\n", spec.work.display()));
    s.push_str("PYTHONDONTWRITEBYTECODE=1\n");
    for (k, v) in &spec.env {
        // An env file holds one value per line: drop anything that would
        // break the format rather than smuggle a second variable in.
        let v = v.to_string_lossy();
        if k.contains(['=', '\n']) || v.contains('\n') {
            continue;
        }
        s.push_str(&format!("{k}={v}\n"));
    }
    s
}

/// Run `spec` in its tool's worker image.
pub async fn run(spec: RunSpec<'_>, seccomp_dir: &Path) -> Result<Output, String> {
    let c = container_for(spec.tool.id)
        .ok_or_else(|| format!("{} has no worker image", spec.tool.name))?;
    let docker = docker_bin().ok_or("Docker is not installed")?;
    std::fs::create_dir_all(&spec.work).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(seccomp_dir).map_err(|e| e.to_string())?;
    let seccomp = seccomp_dir.join("seccomp.json");
    if std::fs::read_to_string(&seccomp).ok().as_deref() != Some(SECCOMP) {
        std::fs::write(&seccomp, SECCOMP).map_err(|e| e.to_string())?;
    }
    let env_file = spec.work.join(".env");
    write_private(&env_file, &env_lines(&spec))?;
    #[cfg(unix)]
    let user = {
        use std::os::unix::fs::MetadataExt;
        let m = std::fs::metadata(&spec.work).map_err(|e| e.to_string())?;
        // Never root inside the container, even for a server run as root.
        if m.uid() == 0 {
            (10000, 10000)
        } else {
            (m.uid(), m.gid())
        }
    };
    #[cfg(not(unix))]
    let user = (10000, 10000);
    let name = format!("drishti-{}-{}", spec.tool.id, crate::util::new_id());
    let args = command(&spec, c, &name, user, &seccomp, &env_file);

    let out_p = spec.work.join(".stdout");
    let err_p = spec.work.join(".stderr");
    let out_f = std::fs::File::create(&out_p).map_err(|e| e.to_string())?;
    let err_f = std::fs::File::create(&err_p).map_err(|e| e.to_string())?;
    let t0 = Instant::now();
    let mut child = tokio::process::Command::new(&docker)
        .args(&args)
        .stdin(Stdio::null())
        .stdout(Stdio::from(out_f))
        .stderr(Stdio::from(err_f))
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("cannot start Docker: {e}"))?;
    let (code, timed_out) = match tokio::time::timeout(spec.timeout, child.wait()).await {
        Ok(Ok(s)) => (s.code(), false),
        Ok(Err(e)) => {
            let _ = std::fs::remove_file(&env_file);
            return Err(e.to_string());
        }
        Err(_) => {
            kill(&docker, &name).await;
            let _ = child.kill().await;
            (None, true)
        }
    };
    let _ = std::fs::remove_file(&env_file);
    let stdout = read_capped(&out_p, spec.stdout_cap);
    let stderr = String::from_utf8_lossy(&read_capped(&err_p, 16 << 10)).into_owned();
    let _ = std::fs::remove_file(&out_p);
    let _ = std::fs::remove_file(&err_p);
    // 125: Docker itself failed (daemon down, image missing): say so.
    if code == Some(125) {
        return Err(format!(
            "Docker could not start the {} worker: {}",
            spec.tool.name,
            stderr
                .lines()
                .last()
                .unwrap_or("is the Docker daemon running?")
        ));
    }
    Ok(Output {
        code,
        stdout,
        stderr,
        timed_out,
        duration_ms: t0.elapsed().as_millis() as u64,
    })
}

async fn kill(docker: &Path, name: &str) {
    let _ = tokio::time::timeout(
        Duration::from_secs(20),
        tokio::process::Command::new(docker)
            .args(["kill", name])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
    )
    .await;
}

fn write_private(p: &Path, s: &str) -> Result<(), String> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = o.open(p).map_err(|e| e.to_string())?;
    f.write_all(s.as_bytes()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec<'a>(t: &'a super::super::ToolDef, work: PathBuf, args: Vec<OsString>) -> RunSpec<'a> {
        RunSpec {
            tool: t,
            bin: marker(container_for(t.id).unwrap()),
            args,
            work,
            extra_writable: Vec::new(),
            env: vec![("GHIDRA_MAXMEM".into(), "2G".into())],
            timeout: Duration::from_secs(5),
            stdout_cap: 1024,
        }
    }

    #[test]
    fn command_applies_every_hardening_flag() {
        let t = super::super::def("ghidra").unwrap();
        let root = std::env::temp_dir().join(format!("drishti-docker-test-{}", std::process::id()));
        let work = root.join("work");
        let inputs = root.join("blobs");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&inputs).unwrap();
        let input = inputs.join("abc.bin");
        std::fs::write(&input, b"x").unwrap();
        let s = spec(
            t,
            work.clone(),
            vec![
                work.clone().into(),
                "drishti".into(),
                "-import".into(),
                input.clone().into(),
            ],
        );
        let c = container_for("ghidra").unwrap();
        let a: Vec<String> = command(
            &s,
            c,
            "n1",
            (501, 20),
            Path::new("/x/seccomp.json"),
            &work.join(".env"),
        )
        .iter()
        .map(|o| o.to_string_lossy().into_owned())
        .collect();
        let has = |w: &[&str]| a.windows(w.len()).any(|x| x == w);
        assert!(has(&["--network", "none"]));
        assert!(has(&["--read-only"]));
        assert!(has(&["--cap-drop", "ALL"]));
        assert!(has(&["--security-opt", "no-new-privileges"]));
        assert!(has(&["--security-opt", "seccomp=/x/seccomp.json"]));
        assert!(has(&["--user", "501:20"]));
        assert!(has(&["--pids-limit", "256"]));
        assert!(has(&[
            "--entrypoint",
            "/opt/ghidra/support/analyzeHeadless",
            "drishti-ghidra"
        ]));
        let w = std::fs::canonicalize(&work).unwrap();
        let i = std::fs::canonicalize(&inputs).unwrap();
        assert!(
            a.contains(&format!("{}:{}:rw", w.display(), w.display())),
            "{a:?}"
        );
        assert!(
            a.contains(&format!("{}:{}:ro", i.display(), i.display())),
            "input read-only: {a:?}"
        );
        // No environment value on the command line.
        assert!(!a.iter().any(|x| x.contains("2G")), "{a:?}");
        // The tool's arguments follow the image unchanged.
        let img = a.iter().position(|x| x == "drishti-ghidra").unwrap();
        assert_eq!(a[img + 1], work.display().to_string());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn env_file_is_one_variable_per_line() {
        let t = super::super::def("angr").unwrap();
        let mut s = spec(t, PathBuf::from("/w"), Vec::new());
        s.env.push(("EVIL".into(), "a\nB=c".into()));
        let e = env_lines(&s);
        assert!(e.contains("GHIDRA_MAXMEM=2G\n"));
        assert!(e.contains("HOME=/tmp\n"));
        assert!(!e.contains("EVIL"), "a value with a newline is dropped");
    }

    /// The §8.3 acceptance test, through the server's own dispatch path:
    /// code run by [`run`] in the angr worker cannot open a connection to a
    /// raw IP (no DNS to blame), and can write its work directory but not
    /// the image. Needs Docker and `drishti-angr` (`make docker-worker`);
    /// opt in with `DRISHTI_DOCKER_TEST=1`.
    #[tokio::test]
    async fn dispatched_worker_has_no_network() {
        if std::env::var_os("DRISHTI_DOCKER_TEST").is_none() {
            eprintln!("skipping: set DRISHTI_DOCKER_TEST=1 (needs Docker + drishti-angr)");
            return;
        }
        let t = super::super::def("angr").unwrap();
        let root = std::env::temp_dir().join(format!("drishti-docker-it-{}", std::process::id()));
        let work = root.join("work");
        std::fs::create_dir_all(&work).unwrap();
        let probe = "import socket, os\n\
try:\n    socket.create_connection(('1.1.1.1', 80), timeout=3); print('NET-OPEN')\n\
except OSError as e: print('NET-DENIED', e)\n\
open(os.path.join(os.environ['TMPDIR'], 'w.txt'), 'w').write('ok'); print('WORK-WRITABLE')\n\
try:\n    open('/opt/x', 'w'); print('ROOT-WRITABLE')\n\
except OSError: print('ROOT-READONLY')\n";
        let mut s = spec(t, work.clone(), vec!["-c".into(), probe.into()]);
        s.timeout = Duration::from_secs(60);
        let o = run(s, &root).await.expect("docker run");
        let out = String::from_utf8_lossy(&o.stdout);
        assert!(
            out.contains("NET-DENIED"),
            "network reachable: {out} {}",
            o.stderr
        );
        assert!(!out.contains("NET-OPEN"));
        assert!(out.contains("WORK-WRITABLE"), "{out} {}", o.stderr);
        assert!(out.contains("ROOT-READONLY"), "{out}");
        assert!(work.join("w.txt").is_file());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn markers_round_trip() {
        let c = container_for("angr").unwrap();
        assert_eq!(image_of(&marker(c)), Some("drishti-angr"));
        assert_eq!(image_of(Path::new("/usr/bin/python3")), None);
        assert!(container_for("radare2").is_none());
    }
}
