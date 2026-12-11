#!/usr/bin/env bash
# The Rust client's session tests against a real daemon: builds plimsolld, starts it on
# 127.0.0.1 with the docker provider and sessions on (nothing billed), runs the live session
# tests with PLIMSOLL_RUST_LIVE_SESSIONS_URL set, and stops the daemon however they end. It
# needs the images `make docker-images` builds (plimsoll/sandbox and plimsoll/sandbox-python)
# and runs docker containers, so on this machine run it under the docker lock:
#   clients/rust/live-sessions.sh (under the repository's shared docker lock, as `make rust-sessions-live` runs it)
# The daemon's log goes to the repository's tmp/rust-live-sessions-plimsolld.log.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
cargo="${CARGO:-$HOME/.cargo/bin/cargo}"
for img in plimsoll/sandbox:latest plimsoll/sandbox-python:latest; do
  docker image inspect "$img" >/dev/null 2>&1 || { echo "image $img is not present (run make docker-images)" >&2; exit 1; }
done
mkdir -p "$root/tmp"
go -C "$root" build -o "$root/tmp/rust-live-plimsolld" ./cmd/plimsolld

port="$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
log="$root/tmp/rust-live-sessions-plimsolld.log"
# A fresh bearer token for this run only; it lives in this process's environment and the
# daemon's, never on disk.
token="$(python3 -I -c 'import secrets; print(secrets.token_hex(24))')"
env -i PATH="$PATH" HOME="$HOME" DOCKER_HOST="${DOCKER_HOST:-}" SANDBOX_PROVIDER=docker \
  SANDBOX_DOCKER_IMAGE=plimsoll/sandbox:latest SANDBOX_DOCKER_PROJECT_IMAGE=plimsoll/sandbox-python:latest \
  SANDBOX_DOCKER_SECCOMP="$root/docker/seccomp.json" SANDBOX_MAX_SESSIONS=3 SANDBOX_MAX_CONCURRENT=6 \
  PLIMSOLL_ADDR="127.0.0.1:$port" PLIMSOLL_TOKEN="$token" \
  "$root/tmp/rust-live-plimsolld" >"$log" 2>&1 &
daemon=$!
trap 'kill "$daemon" 2>/dev/null || true; wait "$daemon" 2>/dev/null || true' EXIT

for _ in $(seq 600); do
  if curl -fsS -o /dev/null "http://127.0.0.1:$port/readyz" 2>/dev/null; then break; fi
  kill -0 "$daemon" 2>/dev/null || { echo "plimsolld exited; its log:" >&2; cat "$log" >&2; exit 1; }
  sleep 0.2
done
curl -fsS -o /dev/null "http://127.0.0.1:$port/readyz" || { echo "plimsolld never became ready; its log:" >&2; cat "$log" >&2; exit 1; }

cd "$here"
PLIMSOLL_RUST_LIVE_SESSIONS_URL="http://127.0.0.1:$port" PLIMSOLL_RUST_LIVE_SESSIONS_TOKEN="$token" \
  "$cargo" test --offline --locked --test live_sessions -- --nocapture --test-threads 1
