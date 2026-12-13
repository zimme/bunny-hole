#!/bin/sh
# Run a command in the pinned CI Rust container, for hosts without a local toolchain.
# Usage, from the repository or worktree root:
#   sh scripts/rust-docker.sh 'sh scripts/check-rust.sh'
#   sh scripts/rust-docker.sh 'cargo test --locked --test sessions'
# The current directory is mounted at /w. The cargo registry is shared across
# worktrees; each worktree gets its own target volume so parallel builds do not collide.
set -eu
name=$(basename "$PWD" | tr -c 'a-zA-Z0-9\n' '-')
exec docker run --rm -v "$PWD":/w -w /w \
  -v bunny-hole-cargo-registry:/usr/local/cargo/registry \
  -v "bunny-hole-target-$name":/target -e CARGO_TARGET_DIR=/target \
  rust:1.93.1-slim-bookworm@sha256:5b9332190bb3b9ece73b810cd1f1e9f06343b294ce184bcb067f0747d7d333ea \
  sh -c "rustup component add clippy rustfmt >/dev/null 2>&1; $1"
