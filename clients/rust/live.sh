#!/usr/bin/env bash
# The Rust client's whole suite, with its live tests against a real daemon: builds
# plimsolld, starts it on 127.0.0.1 with the wasm provider (in-process QuickJS, process
# tier, no docker, nothing billed), runs `cargo test` with PLIMSOLL_RUST_LIVE_URL set, once
# as the crate is built by default and once with its tls feature; then starts a second
# plimsolld serving TLS with a certificate from a throwaway test authority
# (testdata/tls-certs.sh) and runs the live tests over https:// against it. It stops both
# daemons however the tests end. Run from anywhere; the daemons' logs go to the
# repository's tmp/rust-live-plimsolld.log and tmp/rust-live-plimsolld-tls.log.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/../.." && pwd)"
cargo="${CARGO:-$HOME/.cargo/bin/cargo}"
# `--offline` unless RUST_OFFLINE says otherwise (set, even empty: CI downloads the packages).
offline="${RUST_OFFLINE---offline}"
mkdir -p "$root/tmp"
go -C "$root" build -o "$root/tmp/rust-live-plimsolld" ./cmd/plimsolld

# A free port, chosen by the kernel.
port="$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
log="$root/tmp/rust-live-plimsolld.log"
# A fresh bearer token for this run only, so the client's credential is exercised too; it
# lives in this process's environment and the daemon's, never on disk.
token="$(python3 -I -c 'import secrets; print(secrets.token_hex(24))')"
env -i PATH="$PATH" HOME="$HOME" SANDBOX_PROVIDER=wasm PLIMSOLL_ADDR="127.0.0.1:$port" PLIMSOLL_TOKEN="$token" \
  PLIMSOLL_METRICS_ADDR=off \
  "$root/tmp/rust-live-plimsolld" >"$log" 2>&1 &
daemon=$!
tls_daemon=""
trap 'kill "$daemon" $tls_daemon 2>/dev/null || true; wait "$daemon" $tls_daemon 2>/dev/null || true' EXIT

for _ in $(seq 100); do
  if curl -fsS -o /dev/null "http://127.0.0.1:$port/readyz" 2>/dev/null; then break; fi
  kill -0 "$daemon" 2>/dev/null || { echo "plimsolld exited; its log:" >&2; cat "$log" >&2; exit 1; }
  sleep 0.1
done
curl -fsS -o /dev/null "http://127.0.0.1:$port/readyz" || { echo "plimsolld never became ready; its log:" >&2; cat "$log" >&2; exit 1; }

cd "$here"
PLIMSOLL_RUST_LIVE_URL="http://127.0.0.1:$port" PLIMSOLL_RUST_LIVE_TOKEN="$token" "$cargo" test $offline --locked -- --nocapture
PLIMSOLL_RUST_LIVE_URL="http://127.0.0.1:$port" PLIMSOLL_RUST_LIVE_TOKEN="$token" \
  "$cargo" test $offline --locked --features tls -- --nocapture

# The same live tests over https://, against a daemon serving TLS with a certificate for
# 127.0.0.1 from a test authority made for this run; the client trusts that authority
# through its root-certificate file and nothing else.
certs="$root/tmp/rust-live-tls-certs"
"$here/testdata/tls-certs.sh" "$certs" >/dev/null
tls_port="$(python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
tls_log="$root/tmp/rust-live-plimsolld-tls.log"
env -i PATH="$PATH" HOME="$HOME" SANDBOX_PROVIDER=wasm PLIMSOLL_ADDR="127.0.0.1:$tls_port" PLIMSOLL_TOKEN="$token" \
  PLIMSOLL_TLS_CERT="$certs/good.pem" PLIMSOLL_TLS_KEY="$certs/good.key" PLIMSOLL_METRICS_ADDR=off \
  "$root/tmp/rust-live-plimsolld" >"$tls_log" 2>&1 &
tls_daemon=$!
for _ in $(seq 100); do
  if curl -fsS -o /dev/null --cacert "$certs/ca.pem" "https://127.0.0.1:$tls_port/readyz" 2>/dev/null; then break; fi
  kill -0 "$tls_daemon" 2>/dev/null || { echo "plimsolld (TLS) exited; its log:" >&2; cat "$tls_log" >&2; exit 1; }
  sleep 0.1
done
curl -fsS -o /dev/null --cacert "$certs/ca.pem" "https://127.0.0.1:$tls_port/readyz" ||
  { echo "plimsolld (TLS) never became ready; its log:" >&2; cat "$tls_log" >&2; exit 1; }
PLIMSOLL_RUST_LIVE_URL="https://127.0.0.1:$tls_port" PLIMSOLL_RUST_LIVE_TOKEN="$token" PLIMSOLL_RUST_LIVE_CA="$certs/ca.pem" \
  "$cargo" test $offline --locked --features tls --test live -- --nocapture
