#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
for path in deno*.json deno*.lock Dockerfile.rust* compose.rust.yaml third_party/frp.* apps packages; do
  if [ -e "$path" ]; then echo "Retired product input: $path" >&2; exit 1; fi
done
if grep -Ein 'deno[ :/@.]|frp[ :/@.]|bunny-hole-rust-|Dockerfile\.rust' Dockerfile compose*.yaml .github/workflows/*.yml; then
  echo 'Unexpected legacy build or release path' >&2
  exit 1
fi
for file in scripts/*.sh; do sh -n "$file"; done
for target in host connector; do
  grep -Eq "^FROM .*@sha256:[0-9a-f]{64} AS $target$" Dockerfile
  grep -q "^      target: $target$" compose.test.yaml
done
grep -Fq 'cargo build --offline --locked --release --bin bunny-hole-host --bin bunny-hole' Dockerfile
release=.github/workflows/release.yml
grep -Fxq '    environment: Release' "$release"
grep -Fq 'sh scripts/check-release.sh "$TAG"' "$release"
ci=.github/workflows/ci.yml
grep -Fq 'sh scripts/check-image.sh "$RUNNER_TEMP/host-image-id" "$RUNNER_TEMP/connector-image-id"' "$ci"
grep -Fq 'sh scripts/prepare-release-inputs.sh' "$ci"
grep -Fq 'python3 scripts/fetch-release-inputs.py' "$release"
if grep -Eq 'check-image\.sh|docker (build |compose )|cargo build' "$release"; then
  echo 'Unexpected build in the tag workflow' >&2
  exit 1
fi
for role in host connector; do
  grep -Fq "ghcr.io/\${{ github.repository }}-$role" "$release"
done
echo 'check-product: ok'
