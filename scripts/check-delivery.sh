#!/bin/sh
# O01 delivery contract: reproducible locked build, toolchain pin, no Deno
# runtime dependency, no unreviewed dependency sources. Never weaken.
set -eu
fail() { echo "check-delivery: $*" >&2; exit 1; }

# Toolchain pin must equal every CI, Dockerfile, devcontainer, and helper pin.
pinned=$(sed -n 's/^channel = "\(.*\)"$/\1/p' rust-toolchain.toml)
[ -n "$pinned" ] || fail "missing channel in rust-toolchain.toml"
ci_pins=$(sed -n 's/.*container: rust:\([0-9.]*\)-.*/\1/p' .github/workflows/ci.yml)
[ -n "$ci_pins" ] || fail "no rust container pin found in .github/workflows/ci.yml"
for tag in $ci_pins; do
  [ "$pinned" = "$tag" ] || fail "rust-toolchain.toml ($pinned) != CI container ($tag)"
done
for tag in $(sed -n 's/.*rustup toolchain install \([0-9.]*\).*/\1/p' .github/workflows/ci.yml); do
  [ "$pinned" = "$tag" ] || fail "rust-toolchain.toml ($pinned) != CI rustup pin ($tag)"
done
expected_digest=$(sed -n "s/.*container: \(rust:${pinned}-slim-bookworm@sha256:[0-9a-f]\{64\}\).*/\1/p" .github/workflows/ci.yml | head -n 1)
[ -n "$expected_digest" ] || fail "missing digest-pinned CI rust image for $pinned"
for file in .github/workflows/ci.yml Dockerfile .devcontainer/Dockerfile scripts/rust-docker.sh; do
  grep -Fq "$expected_digest" "$file" || fail "$file does not match pinned Rust image $expected_digest"
done
for image in $(grep -hoE 'rust:[0-9.]+-slim-bookworm@sha256:[0-9a-f]{64}' .github/workflows/ci.yml Dockerfile .devcontainer/Dockerfile scripts/rust-docker.sh | sort -u); do
  [ "$image" = "$expected_digest" ] || fail "mismatched Rust image pin: $image != $expected_digest"
done

# Every direct Cargo.toml dependency must appear in docs/development.md.
direct_deps=$(awk '
  /^\[.*dependencies\]$/ { in_deps = 1; next }
  /^\[/ { in_deps = 0 }
  in_deps && /^[A-Za-z0-9_-]+[[:space:]]*=/ {
    sub(/[[:space:]]*=.*/, "", $0)
    print
  }
' Cargo.toml | sort -u)
for dep in $direct_deps; do
  grep -Fq "\`$dep\`" docs/development.md || fail "direct dependency '$dep' missing from docs/development.md"
done

# Only targets that CI builds may be claimed: no extra targets in the toolchain file.
! grep -q '^targets' rust-toolchain.toml || fail "rust-toolchain.toml claims targets CI does not build"

# No Deno runtime dependency in the Rust build, and no build scripts.
[ ! -e build.rs ] || fail "build.rs is not allowed"
! grep -q 'build-dependencies' Cargo.toml || fail "build-dependencies are not allowed"
pattern=$(printf 'de%s' 'no')
if grep -rIiq "$pattern" Cargo.toml Cargo.lock rust-toolchain.toml src tests/*.rs; then
  fail "Rust sources must not reference the Deno runtime"
fi

# Dependencies come from the locked registry only.
if awk '/^\[/ { d = ($0 ~ /dependencies|^\[(patch|replace)/) } d' Cargo.toml |
  grep -Eq '^[^#]*(git *=|path *=|\[patch|\[replace|= *"\*")'; then
  fail "git, path, patch or wildcard dependencies are not allowed"
fi
! grep -q '^source = "git' Cargo.lock || fail "git source in Cargo.lock"

# Lockfile consistency, and unlocked builds must fail.
cargo metadata --locked --format-version 1 >/dev/null || fail "Cargo.lock is out of date"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/src"
cp Cargo.toml rust-toolchain.toml "$work/"
cp -R src dashboard "$work/"
cp Cargo.lock "$work/"
# Clean-checkout build of only tracked inputs, with a fresh target directory.
(cd "$work" && CARGO_TARGET_DIR="$work/target" cargo build --locked --release --bins) \
  || fail "clean build failed"
rm "$work/Cargo.lock"
if (cd "$work" && CARGO_TARGET_DIR="$work/target" cargo build --locked --bins) >"$work/out" 2>&1; then
  fail "build without Cargo.lock was accepted"
fi
grep -q 'lock file' "$work/out" || { cat "$work/out"; fail "unlocked build failed for another reason"; }

# Host refuses to start without configuration.
if "$work/target/release/carrothole-host" >/dev/null 2>&1; then
  fail "host started without configuration"
fi
echo "check-delivery: ok"
