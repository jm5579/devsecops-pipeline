#!/usr/bin/env bash
# k8s/tests/wait-for-job.sh <namespace> <job> <timeout-seconds>
#
# Waits until a Job succeeds or fails, prints its logs, and exits 0 only if
# it succeeded. `kubectl wait --for=condition=complete` alone would sit
# until the timeout when a Job fails, so this checks both outcomes.
set -euo pipefail
ns="$1"; job="$2"; timeout="$3"

for _ in $(seq 1 "$timeout"); do
  succeeded=$(kubectl -n "$ns" get job "$job" -o jsonpath='{.status.succeeded}')
  failed=$(kubectl -n "$ns" get job "$job" -o jsonpath='{.status.failed}')
  if [ "${succeeded:-0}" -ge 1 ]; then
    kubectl -n "$ns" logs "job/$job"
    exit 0
  fi
  if [ "${failed:-0}" -ge 1 ]; then
    kubectl -n "$ns" logs "job/$job" || true
    kubectl -n "$ns" describe job "$job"
    exit 1
  fi
  sleep 1
done

echo "Timed out after ${timeout}s waiting for job $ns/$job" >&2
kubectl -n "$ns" describe job "$job"
kubectl -n "$ns" logs "job/$job" || true
exit 1
