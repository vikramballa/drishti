# Drishti worker containers

Spec §8.2 requires every engine to run in a container with **no network**, a
read-only root filesystem, a non-root user, no Linux capabilities, no new
privileges, a custom seccomp profile and resource limits. This directory holds
those images and the scripts that apply the settings.

## Images

| Image | Dockerfile | What runs |
| --- | --- | --- |
| `drishti-worker` | `Dockerfile` | the single `drishti` binary in `worker` mode (`drishti worker --input F --out DIR`) |
| `drishti-angr` | `Dockerfile.angr` | the angr adapter (`drishti_angr.py`) with its own interpreter |
| `drishti-ghidra` | `Dockerfile.ghidra` | extends `drishti-worker` with JDK 25 + Ghidra 12.2, so the binary can drive headless Ghidra in-container (`GHIDRA_INSTALL_DIR`, `JAVA_HOME` set) |

Build all three: `make docker-worker`.

## Running a worker (all §8.2 settings applied)

```sh
docker/run-worker.sh INPUT OUTPUT                  # core worker
DRISHTI_WORKER_IMAGE=drishti-ghidra docker/run-worker.sh IN OUT
```

`run-worker.sh` applies, in one place:

- `--network none`
- `--read-only`, with `-v INPUT:/in/input.bin:ro` and `-v OUTPUT:/out:rw`
- `--tmpfs /tmp` (memory, not disk)
- `--user 10000:10000`
- `--cap-drop ALL` and `--security-opt no-new-privileges`
- `--security-opt seccomp=…` (default `docker/seccomp.json`; override with
  `DRISHTI_SECCOMP=docker/seccomp-strict.json`)
- `--pids-limit`, `--memory`, `--cpus`
- a wall-clock `timeout` (the container has no built-in deadline)

## The server dispatching through the workers (C2)

`drishti serve --tools docker` (or `DRISHTI_TOOLS_BACKEND=docker`) makes the
server run **Ghidra and angr inside these images** instead of as sandboxed
host subprocesses (`crates/drishti-server/src/tools/docker.rs`). The worker
contract is unchanged (`tools::run`, the task queue, the result cache):

- every `run-worker.sh` setting is applied: `--network none`, `--read-only`,
  `--tmpfs /tmp`, a non-root `--user` (the owner of the data directory, so
  results stay readable; never root), `--cap-drop ALL`,
  `no-new-privileges`, the default seccomp profile (embedded in the binary
  and written to the data directory), pid/memory/CPU limits;
- host paths are mounted at the **same** path inside the container — the
  run's work directory read-write, every input and script the arguments name
  read-only — so the adapters' arguments are not rewritten. macOS paths are
  mounted under both spellings (`/var/…` and `/private/var/…`);
- environment values go through an `--env-file` (mode 0600, deleted after
  the run), never the command line;
- on timeout the container is killed by name (`docker kill`), not just the
  `docker` client;
- the cached result's tool version is the image id (`docker-<id>`), so a
  rebuilt image does not reuse old results.

Engines without an image (radare2, JADX, …) keep the subprocess sandbox.
Settings → Tools shows the backend and which images are built.

Acceptance test through the dispatch path itself (needs Docker and the
`drishti-angr` image):

```sh
DRISHTI_DOCKER_TEST=1 cargo test -p drishti-server dispatched_worker_has_no_network
```

It runs code in the dispatched angr worker and requires a connection to a raw
IP to fail, the work directory to be writable and the image to be read-only.
Verified 2026-11-28 (Docker 29.6.2): passes; an angr decompile of
`netclient`'s `parse_port` through `--tools docker` returns the same C as the
host engine, with version `docker-c1113849cb04`. The Ghidra image was not
rebuilt in that session (it needs the full Rust + JDK + Ghidra build); it
uses the same dispatch path.

## Verifying the sandbox

```sh
make docker-test   # builds the images and runs every no-network check
```

`docker/test-no-network.sh IMAGE PROBE [SEccomp]` runs a network probe against a
**raw IP** (so a DNS failure cannot masquerade as network denial) inside the
same hardened container and requires the connection to fail. `PROBE` is `curl`
or `python`, whichever the image has. This is the Phase-3 acceptance criterion
"workers verified to have no network access".

## seccomp profiles

Two profiles, because one size does not fit every engine:

- **`seccomp.json`** (default) — a default-allow profile with the deny list
  Docker's own profile uses (mount, ptrace, bpf, the module and keyring
  syscalls, …). **Socket syscalls are allowed**: the JVM opens a loopback
  `ServerSocket` (Ghidra's `FileIDFactory`) and a total socket block makes it
  abort with `ExceptionInInitializerError`. Network isolation is the network
  namespace's job (`--network none`), not seccomp's.
- **`seccomp-strict.json`** (opt-in) — the above **plus every networking
  syscall denied**, so the worker cannot even open a loopback socket. Use it
  for engines that never touch a socket (the core worker, angr). It is
  documented as incompatible with the JVM.

## Verified (2026-11-23, linux/arm64, Docker 29.6.2)

- All three images build.
- `drishti-worker` produces a `normalized.json` that validates against
  `schema/drishti.schema.json` under the full hardening (15 functions on
  `switches-arm64-O0`).
- `drishti-angr` runs its adapter in-container (`--list` → 9 functions on
  `netclient-arm64-O2`).
- `drishti-ghidra` imports a real Mach-O under `--network none` + the default
  seccomp (`Import succeeded`; the only noise is a log4j `UnknownHostException`
  because there is no DNS — non-fatal).
- No-network checks pass for all three: `curl: (7) Failed to connect`; under the
  strict profile the angr probe shows `socket()` itself denied
  (`PermissionError: Operation not permitted`).
- Two real bugs were found and fixed: the runtime image was `bookworm-slim`
  while the Rust builder was trixie, so the binary died with `GLIBC_2.39 not
  found` (runtime is now `trixie-slim`); and the original single profile blocked
  sockets, which broke Ghidra.

## Notes / limits

- Docker images are for the **self-hosted server** mode. The desktop build
  keeps using the host's `sandbox-exec` profile (DECISIONS #33), which gives
  the same two guarantees without a container runtime.
- The server does not yet *dispatch* engines through these images — that is the
  remaining C2 (server mode) step; the images and their sandbox test exist now.
- The images target `linux/arm64` here; `docker build --platform linux/amd64`
  works unchanged (the JDK path uses `TARGETARCH`).
