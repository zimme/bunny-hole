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
cmp -s .agents/skills/bunny-hole-setup/references/handoff-schema.md \
  templates/bunny-deployment/.agents/skills/bunny-hole-setup/references/handoff-schema.md || {
  echo 'handoff-schema.md drifted between root and templates/bunny-deployment' >&2
  exit 1
}
# Check relative Markdown links using pure POSIX sh + awk.
broken_links=0
for md in $(find AGENTS.md README.md CONTRIBUTING.md SECURITY.md SUPPORT.md npm/README.md \
  .github/copilot-instructions.md .agents docs templates/bunny-deployment -name '*.md' -type f | sort); do
  dir=$(dirname "$md")
  links=$(awk '
    {
      line = $0
      while (match(line, /\]\([^)]+\)/)) {
        target = substr(line, RSTART + 2, RLENGTH - 3)
        sub(/^[[:space:]]+/, "", target)
        sub(/[[:space:]]+$/, "", target)
        print target
        line = substr(line, RSTART + RLENGTH)
      }
    }
  ' "$md")
  for href in $links; do
    case "$href" in
      http://*|https://*|mailto:*|\#*) continue ;;
    esac
    path="${href%%#*}"
    [ -n "$path" ] || continue
    if [ ! -e "$dir/$path" ]; then
      echo "Broken markdown link in $md -> $href" >&2
      broken_links=1
    fi
  done
done
[ "$broken_links" -eq 0 ] || exit 1
echo 'check-product: ok'
