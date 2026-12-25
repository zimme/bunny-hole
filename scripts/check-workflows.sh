#!/bin/sh
# O02 static workflow policy. Fails closed. Usage:
#   sh scripts/check-workflows.sh            check .github/workflows and run the self-test
#   sh scripts/check-workflows.sh DIR|FILE   check only the given workflows
# Policy (per workflow file):
#   - every `uses:` is a local action or owner/repo@<40-hex commit SHA>; no docker://
#   - every literal `container:`/`image:` reference carries an @sha256 digest
#     (expression values cannot be judged statically and are skipped)
#   - a `permissions:` block exists (workflow or job level) (least privilege is the default)
#   - `run:` blocks never interpolate `${{ ... }}` directly (pass values via `env:`)
#   - pull_request workflows never use pull_request_target, `secrets.`, id-token or
#     any write permission except security-events (CodeQL result upload)
set -eu

check_file() {
  f="$1"
  rc=0
  bad() { echo "check-workflows: $f: $*" >&2; rc=1; }

  grep -Eq '^[[:space:]]*permissions:' "$f" || bad "missing permissions block"

  grep -E '^[[:space:]-]*uses:' "$f" | while IFS= read -r line; do
    ref=$(printf '%s' "$line" | sed -E 's/^[[:space:]-]*uses:[[:space:]]*//; s/[[:space:]]+#.*$//; s/["'\'']//g')
    case "$ref" in
      ./*) ;;
      docker://*) echo "check-workflows: $f: docker:// action: $ref" >&2; exit 1 ;;
      *@*) printf '%s' "${ref#*@}" | grep -Eq '^[0-9a-f]{40}$' ||
        { echo "check-workflows: $f: action not pinned to a full commit SHA: $ref" >&2; exit 1; } ;;
      *) echo "check-workflows: $f: unpinned action: $ref" >&2; exit 1 ;;
    esac
  done || rc=1

  awk '
    /^[[:space:]]*(container|image):/ {
      val = $0
      sub(/^[[:space:]]*(container|image):[[:space:]]*/, "", val)
      sub(/[[:space:]]+#.*$/, "", val)
      if (val != "" && index(val, "${{") == 0 && index(val, "@sha256:") == 0) {
        found = 1
      }
    }
    END { exit found ? 0 : 1 }
  ' "$f" && bad "container/image reference without @sha256 digest"

  awk '
    function indent_of(line) {
      match(line, /^[[:space:]]*/)
      return RLENGTH
    }
    in_run {
      if ($0 ~ /^[[:space:]]*$/) next
      if (indent_of($0) > run_indent) {
        if (index($0, "${{") > 0) bad = 1
        next
      }
      in_run = 0
    }
    /^[[:space:]-]*run:[[:space:]]*/ {
      val = $0
      sub(/^[[:space:]-]*run:[[:space:]]*/, "", val)
      if (val ~ /^[|>][+-]?[[:space:]]*$/) {
        in_run = 1
        run_indent = indent_of($0)
      } else if (index(val, "${{") > 0) {
        bad = 1
      }
    }
    END { exit bad ? 0 : 1 }
  ' "$f" && bad "run block interpolates \${{ }} directly; pass through env:"

  # Conservative: any mention of pull_request marks the workflow as PR-triggered.
  if grep -Eq 'pull_request' "$f"; then
    grep -Eq 'pull_request_target' "$f" && bad "pull_request_target is not allowed"
    grep -Eiq '\$\{\{[^}]*secrets[.[]|tojson\(secrets\)|^[[:space:]]*secrets:[[:space:]]*inherit' "$f" &&
      bad "pull request workflow references secrets"
    grep -Eq 'id-token:[[:space:]]*write' "$f" && bad "pull request workflow requests id-token: write"
    grep -Eq '^[[:space:]]*permissions:[[:space:]]*write-all([[:space:]]|#|$)' "$f" &&
      bad "pull request workflow requests write permission"
    grep -E ':[[:space:]]*write([[:space:]]+#.*|[[:space:]]*$)' "$f" | grep -Ev 'security-events:' | grep -q . &&
      bad "pull request workflow requests write permission"
  fi
  return $rc
}

check_all() {
  status=0
  for f in "$@"; do
    [ -e "$f" ] || continue
    check_file "$f" || status=1
  done
  return $status
}

target="${1:-}"
if [ -n "$target" ]; then
  if [ -d "$target" ]; then set -- "$target"/*.yml "$target"/*.yaml; else set -- "$target"; fi
  check_all "$@"
  echo "check-workflows: ok"
  exit 0
fi

check_all .github/workflows/*.yml .github/workflows/*.yaml

# Self-test: every fixture must be rejected, for the reason named in its file.
for fixture in scripts/fixtures/workflows/*.yml scripts/fixtures/workflows/*.yaml; do
  [ -e "$fixture" ] || continue
  expect=$(sed -n 's/^# expect: //p' "$fixture")
  [ -n "$expect" ] || { echo "check-workflows: $fixture lacks '# expect:'" >&2; exit 1; }
  if out=$(sh "$0" "$fixture" 2>&1); then
    echo "check-workflows: fixture $fixture was accepted" >&2
    exit 1
  fi
  printf '%s' "$out" | grep -Fq "$expect" || {
    echo "check-workflows: fixture $fixture failed for the wrong reason: $out" >&2
    exit 1
  }
done
echo "check-workflows: ok"
