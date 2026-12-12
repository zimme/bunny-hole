#!/bin/sh
# O02 static workflow policy. Fails closed. Usage:
#   sh scripts/check-workflows.sh            check .github/workflows and run the self-test
#   sh scripts/check-workflows.sh DIR|FILE   check only the given workflows
# Policy (per workflow file):
#   - every `uses:` is a local action or owner/repo@<40-hex commit SHA>; no docker://
#   - every literal `container:`/`image:` reference carries an @sha256 digest
#     (expression values cannot be judged statically and are skipped)
#   - a `permissions:` block exists (workflow or job level) (least privilege is the default)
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

  grep -E '^[[:space:]]*(container|image):' "$f" | grep -Fv '${{' | grep -Fv '@sha256:' | grep -q . &&
    bad "container/image reference without @sha256 digest"

  # Conservative: any mention of pull_request marks the workflow as PR-triggered.
  if grep -Eq 'pull_request' "$f"; then
    grep -Eq 'pull_request_target' "$f" && bad "pull_request_target is not allowed"
    grep -Eq '\$\{\{[^}]*secrets[.[]|toJSON\(secrets\)|^[[:space:]]*secrets:[[:space:]]*inherit' "$f" &&
      bad "pull request workflow references secrets"
    grep -Eq 'id-token:[[:space:]]*write' "$f" && bad "pull request workflow requests id-token: write"
    grep -E ':[[:space:]]*write[[:space:]]*$' "$f" | grep -Ev 'security-events:' | grep -q . &&
      bad "pull request workflow requests write permission"
  fi
  return $rc
}

check_all() {
  status=0
  for f in "$@"; do
    check_file "$f" || status=1
  done
  return $status
}

target="${1:-}"
if [ -n "$target" ]; then
  if [ -d "$target" ]; then set -- "$target"/*.yml; else set -- "$target"; fi
  check_all "$@"
  echo "check-workflows: ok"
  exit 0
fi

check_all .github/workflows/*.yml

# Self-test: every fixture must be rejected, for the reason named in its file.
for fixture in scripts/fixtures/workflows/*.yml; do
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
