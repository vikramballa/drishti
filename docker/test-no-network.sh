#!/usr/bin/env bash
# Spec §8.3 acceptance: a worker must not be able to reach the network.
#
# Runs a network probe inside the *same* hardened container the worker uses and
# requires the connection to fail. A raw IP is used so DNS cannot be blamed for
# the failure. The test fails loudly if the connection succeeds.
#
#   docker/test-no-network.sh [image] [probe]
#     image  default drishti-worker (env DRISHTI_WORKER_IMAGE)
#     probe  "curl" (default) or "python" — whichever the image has
set -euo pipefail

IMAGE="${1:-${DRISHTI_WORKER_IMAGE:-drishti-worker}}"
PROBE="${2:-curl}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
SECCOMP="${3:-$ROOT/docker/seccomp.json}"

common=(--rm --network none --read-only
        --tmpfs /tmp:rw,noexec,nosuid,size=64m
        --user 10000:10000 --cap-drop ALL
        --security-opt no-new-privileges
        --security-opt "seccomp=$SECCOMP"
        --pids-limit 64 --memory 256m --cpus 1)

echo "→ running no-network check inside $IMAGE (probe: $PROBE, seccomp: $(basename "$SECCOMP"))"
set +e
if [ "$PROBE" = "python" ]; then
  OUT=$(docker run "${common[@]}" --entrypoint /usr/local/bin/python \
        -v "$HERE/netprobe.py:/probe.py:ro" "$IMAGE" /probe.py 2>&1)
else
  OUT=$(docker run "${common[@]}" --entrypoint /usr/bin/curl \
        "$IMAGE" -sS -m 5 http://1.1.1.1/ 2>&1)
fi
CODE=$?
set -e

echo "probe exit=$CODE output=${OUT:-<none>}"
if [ "$CODE" -eq 0 ]; then
  echo "FAIL: worker reached the network" >&2
  exit 1
fi
echo "PASS: worker could not reach the network"
