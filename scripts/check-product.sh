#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
for path in CHANGELOG.md deno*.json deno*.lock Dockerfile.rust* compose.rust.yaml third_party/frp.* apps packages; do
  if [ -e "$path" ]; then echo "Retired product input: $path" >&2; exit 1; fi
done
if grep -Ein 'deno[ :/@.]|frp[ :/@.]|Dockerfile\.rust' Dockerfile compose*.yaml .github/workflows/*.yml; then
  echo 'Unexpected legacy build or release path' >&2
  exit 1
fi
# Prevent stale pre-rename product branding without embedding the literal token here.
old_brand=$(printf 'bun%s[-_ ]?hole' 'ny')
if git ls-files -z 2>/dev/null | xargs -0 grep -IinE "$old_brand" -- >&2; then
  echo 'Stale product branding found in tracked files' >&2
  exit 1
fi
for file in scripts/*.sh .devcontainer/*.sh tests/check_release_test.sh; do sh -n "$file"; done
for file in templates/bunny-deployment/scripts/*.sh; do bash -n "$file"; done
if command -v python3 >/dev/null 2>&1; then
  python3 -c '
import json, pathlib, py_compile, sys
for p in sorted(pathlib.Path(".").rglob("*.py")):
    if any(part in {".git", "target", ".terraform", "__pycache__"} for part in p.parts):
        continue
    py_compile.compile(str(p), doraise=True)
for p in sorted(pathlib.Path(".").rglob("*.json")):
    if any(part in {".git", "target", ".terraform", "node_modules"} for part in p.parts):
        continue
    json.loads(p.read_text(encoding="utf-8"))
'
fi
grep -Eq '^FROM .*@sha256:[0-9a-f]{64} AS runtime-base$' Dockerfile
for target in host connector; do
  grep -Eq "^FROM runtime-base AS $target$" Dockerfile
  grep -q "^      target: $target$" compose.test.yaml
done
grep -Fq 'cargo build --offline --locked --release --bin carrothole-host --bin carrothole --bin carrothole-controller' Dockerfile
tf_version=$(tr -d '[:space:]' < templates/bunny-deployment/.terraform-version)
for wf in .github/workflows/ci.yml templates/bunny-deployment/.github/workflows/check.yml templates/bunny-deployment/.github/workflows/plan.yml templates/bunny-deployment/.github/workflows/apply.yml; do
  grep -Fq "terraform_version: $tf_version" "$wf" || {
    echo "Terraform version in $wf does not match templates/bunny-deployment/.terraform-version ($tf_version)" >&2
    exit 1
  }
done
for skill_file in .agents/skills/*/SKILL.md; do
  skill_dir=$(basename "$(dirname "$skill_file")")
  awk -v dir="$skill_dir" -v file="$skill_file" '
    NR == 1 && $0 != "---" { print "Missing YAML frontmatter in " file > "/dev/stderr"; exit 1 }
    NR > 1 && $0 == "---" { closed = 1; exit }
    /^name:[[:space:]]*/ { n = $0; sub(/^name:[[:space:]]*/, "", n); gsub(/^["'\'']|["'\'']$/, "", n); name = n }
    /^description:[[:space:]]*/ { d = $0; sub(/^description:[[:space:]]*/, "", d); desc = d }
    END {
      if (!closed) { print "Unclosed YAML frontmatter in " file > "/dev/stderr"; exit 1 }
      if (name != dir) { print "Skill name " name " != directory " dir " in " file > "/dev/stderr"; exit 1 }
      if (desc == "") { print "Missing description in " file > "/dev/stderr"; exit 1 }
    }
  ' "$skill_file" || exit 1
  grep -Fq "\`$skill_dir\`" AGENTS.md || {
    echo "Skill '$skill_dir' is not listed in root AGENTS.md" >&2
    exit 1
  }
done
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
cmp -s .agents/skills/carrothole-setup/references/handoff-schema.md \
  templates/bunny-deployment/.agents/skills/carrothole-setup/references/handoff-schema.md || {
  echo 'handoff-schema.md drifted between root and templates/bunny-deployment' >&2
  exit 1
}

# Pure POSIX sh + awk Markdown link and #heading-anchor checker.
slugify_headings() {
  awk '
    /^```/ || /^~~~/ { fence = !fence; next }
    fence { next }
    /^#+[ \t]+/ {
      match($0, /^#+/)
      if (RLENGTH > 6) next
      line = substr($0, RLENGTH + 1)
      sub(/^[ \t]+/, "", line)
      sub(/[ \t]+#+[ \t]*$/, "", line)
      sub(/[ \t]+$/, "", line)
      line = tolower(line)
      gsub(/`/, "", line)
      # Strip inline markdown links [text](url) -> text without interval/backreference quirks
      while (match(line, /\[[^][]+\]\([^()]+\)/)) {
        chunk = substr(line, RSTART + 1, RLENGTH - 1)
        mid = index(chunk, "](")
        label = substr(chunk, 1, mid - 1)
        line = substr(line, 1, RSTART - 1) label substr(line, RSTART + RLENGTH)
      }
      # GitHub-style slug: keep ASCII alnum, underscore, hyphen, space; drop other punctuation
      out = ""
      n = length(line)
      for (i = 1; i <= n; i++) {
        c = substr(line, i, 1)
        if (c ~ /[a-z0-9_ -]/) out = out c
      }
      gsub(/ /, "-", out)
      if (out != "") {
        cnt = seen[out]++
        if (cnt == 0) print out
        else print out "-" cnt
      }
    }
  ' "$1"
}

broken_links=0
anchor_cache=$(mktemp -d)
trap 'rm -rf "$anchor_cache"' EXIT

check_anchor() {
  target_file=$1
  want=$2
  source_md=$3
  href=$4
  case "$target_file" in
    *.md) ;;
    *) return 0 ;;
  esac
  cache_key=$(printf '%s' "$target_file" | tr '/' '_')
  cache_file="$anchor_cache/$cache_key"
  if [ ! -f "$cache_file" ]; then
    slugify_headings "$target_file" > "$cache_file"
  fi
  if ! grep -Fxq -- "$want" "$cache_file"; then
    echo "Broken markdown anchor in $source_md -> $href (missing #$want in $target_file)" >&2
    broken_links=1
  fi
}

em_dash=$(printf '\342\200\224')
for md in $(find AGENTS.md README.md CONTRIBUTING.md SECURITY.md SUPPORT.md \
  .agents docs templates/bunny-deployment \
  -path '*/.terraform' -prune -o -name '*.md' -type f -print | sort); do
  if awk -v em="$em_dash" '
    /^```/ || /^~~~/ { fence = !fence; next }
    fence { next }
    index($0, em) > 0 { print FILENAME ":" NR; bad = 1 }
    END { exit bad ? 0 : 1 }
  ' "$md" >&2; then
    echo "Em dash found in $md (use colons, commas, or separate sentences)" >&2
    broken_links=1
  fi
  dir=$(dirname "$md")
  links=$(awk '
    /^```/ || /^~~~/ { fence = !fence; next }
    fence { next }
    {
      line = $0
      gsub(/`[^`]*`/, "", line)
      while (match(line, /\]\([^)]+\)/)) {
        target = substr(line, RSTART + 2, RLENGTH - 3)
        sub(/^[[:space:]]+/, "", target)
        sub(/[[:space:]]+$/, "", target)
        # Skip inline code spans immediately preceding if needed; print target
        print target
        line = substr(line, RSTART + RLENGTH)
      }
    }
  ' "$md")
  old_ifs=$IFS
  IFS='
'
  for href in $links; do
    IFS=$old_ifs
    case "$href" in
      http://*|https://*|mailto:*) continue ;;
    esac
    case "$href" in
      \#*)
        anchor=${href#\#}
        [ -n "$anchor" ] && check_anchor "$md" "$anchor" "$md" "$href"
        continue
        ;;
    esac
    path="${href%%#*}"
    anchor=""
    case "$href" in
      *#*) anchor="${href#*#}" ;;
    esac
    [ -n "$path" ] || continue
    target="$dir/$path"
    if [ ! -e "$target" ]; then
      echo "Broken markdown link in $md -> $href" >&2
      broken_links=1
      continue
    fi
    if [ -n "$anchor" ] && [ -f "$target" ]; then
      check_anchor "$target" "$anchor" "$md" "$href"
    fi
  done
  IFS=$old_ifs
done
[ "$broken_links" -eq 0 ] || exit 1
echo 'check-product: ok'
