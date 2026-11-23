#!/usr/bin/env bash
# Run one Drishti engine worker in a hardened container (spec §8.2).
#
#   docker/run-worker.sh INPUT OUTPUT [engine...]
#
# Every setting the spec requires is applied here:
#   --network none                 no network namespace at all
#   --read-only                    read-only root filesystem
#   -v INPUT:/in/input.bin:ro      input mounted read-only
#   -v OUTPUT:/out                the only writable directory
#   --tmpfs /tmp                   scratch is memory, not disk
#   --user 10000:10000             non-root
#   --cap-drop ALL                 every Linux capability dropped
#   --security-opt no-new-privileges
#   --security-opt seccomp=…       custom syscall deny list
#   --pids-limit / --memory / --cpus   resource caps
#
# The wall-clock timeout is enforced by the caller (the Drishti scheduler, or
# `timeout` here) since a container has no built-in run deadline.
set -euo pipefail

IMAGE="${DRISHTI_WORKER_IMAGE:-drishti-worker}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
TIMEOUT="${DRISHTI_WORKER_TIMEOUT:-600}"
# Default profile works for every engine (incl. the JVM). Opt into the stricter
# socket-blocking profile for engines that never open a socket.
SECCOMP="${DRISHTI_SECCOMP:-$ROOT/docker/seccomp.json}"

if [ "$#" -lt 2 ]; then
  echo "usage: $0 INPUT OUTPUT [engine...]" >&2
  exit 2
fi

INPUT="$1"; shift
OUTPUT="$1"; shift
INPUT="$(cd "$(dirname "$INPUT")" && pwd)/$(basename "$INPUT")"
mkdir -p "$OUTPUT"
OUTPUT="$(cd "$OUTPUT" && pwd)"

run() {
  timeout --signal=KILL "$TIMEOUT" \
  docker run --rm \
    --network none \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,size=256m \
    -v "$INPUT:/in/input.bin:ro" \
    -v "$OUTPUT:/out:rw" \
    --user 10000:10000 \
    --cap-drop ALL \
    --security-opt no-new-privileges \
    --security-opt "seccomp=$SECCOMP" \
    --pids-limit 256 \
    --memory 2g --memory-swap 2g \
    --cpus 2 \
    "$IMAGE" "$@"
}

if [ "$#" -eq 0 ]; then
  run worker --input /in/input.bin --out /out
else
  run worker --input /in/input.bin --out /out --options "{\"engines\":[$(
    printf '"%s",' "$@" | sed 's/,$//')]}"
fi
