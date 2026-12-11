#!/usr/bin/env bash
# The Rust client's outside packages, checked: built as it is by default (without the tls
# feature) the crate must have none at all, so `cargo tree` lists the crate alone; with the
# feature, cargo-audit and cargo-deny (deny.toml) check every package Cargo.lock pins
# against the RustSec advisory database, the licenses allowed, the sources allowed and one
# version of each package. Both tools fetch the advisory database (free, from GitHub) on
# each run. Installed under ~/.cargo: cargo-audit 0.22.2, cargo-deny 0.20.2
# (cargo install --locked cargo-audit@0.22.2 cargo-deny@0.20.2; CI installs the projects' release
# binaries of those versions by SHA-256, .github/workflows/audit.yml).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cargo="${CARGO:-$HOME/.cargo/bin/cargo}"
# `--offline` unless RUST_OFFLINE says otherwise (set, even empty: CI downloads the packages).
offline="${RUST_OFFLINE---offline}"
cd "$here"

off="$("$cargo" tree $offline --locked -e normal,build --prefix none)"
# The crate itself and nothing else, at whatever version Cargo.toml states (a release sets it).
version="$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)"
if [ -z "$version" ] || [ "$off" != "plimsoll-client v$version ($here)" ]; then
  echo "without the tls feature the crate must have no outside packages; cargo tree lists:" >&2
  echo "$off" >&2
  exit 1
fi
# tests/package.rs runs this far only, on a copy of the crate set to a release's version.
if [ -n "${CHECK_DEPS_TREE_ONLY:-}" ]; then
  echo "rust deps: none without the tls feature (plimsoll-client v$version)"
  exit 0
fi
on="$("$cargo" tree $offline --locked --features tls -e normal,build --prefix none --no-dedupe | sort -u | grep -vc '^plimsoll-client ')"
echo "rust deps: none without the tls feature; $on outside packages with it (Linux, build-time ones included)"

"$cargo" audit --deny warnings
"$cargo" deny --locked check
