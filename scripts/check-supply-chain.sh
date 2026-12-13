#!/bin/sh
# O02 dependency, license and source review with a pinned cargo-deny.
# Fails closed: a missing or different cargo-deny version, an advisory, an
# unapproved license, an unknown source or a malformed lockfile all fail.
# Usage: sh scripts/check-supply-chain.sh
set -eu
CARGO_DENY_VERSION=0.19.0

have=$(cargo deny --version 2>/dev/null | sed -n 's/^cargo-deny \([0-9.]*\).*/\1/p' || true)
if [ "$have" != "$CARGO_DENY_VERSION" ]; then
  cargo install cargo-deny --version "$CARGO_DENY_VERSION" --locked
fi

# Policy fixtures must be rejected for the right reason (offline checks), so the
# gate cannot pass vacuously.
repo=$(pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
if (cd scripts/fixtures/license-reject && cargo deny check --config "$repo/deny.toml" licenses) \
  >"$work/license" 2>&1 || ! grep -Fq 'GPL-3.0-only' "$work/license"; then
  cat "$work/license"
  echo "check-supply-chain: GPL fixture was not rejected for its license" >&2
  exit 1
fi
mkdir "$work/bad" "$work/bad/src"
cp Cargo.toml "$work/bad/"
cp -R src "$work/bad/"
printf 'this is not a lockfile\n' > "$work/bad/Cargo.lock"
if (cd "$work/bad" && cargo deny --locked check --config "$repo/deny.toml" sources) \
  >"$work/lock" 2>&1 || ! grep -qi 'lock' "$work/lock"; then
  cat "$work/lock"
  echo "check-supply-chain: malformed lockfile was not rejected" >&2
  exit 1
fi

# The real gate: advisories (fetches the RustSec database), bans, licenses, sources.
cargo deny --locked check
echo "check-supply-chain: ok"
