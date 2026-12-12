#!/bin/sh
# O02 secret scan with the same patterns as scripts/secret_scan.ts, without a
# Deno dependency so the Rust CI job can run it. Prints file names only, never
# matched text. Usage: sh scripts/check-secrets.sh [DIR]  (default: .)
set -eu
root="${1:-.}"

scan() {
  # Patterns are POSIX ERE; keep in step with scripts/secret_scan.ts.
  grep -rIlE \
    -e '-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----' \
    -e 'BUNNYNET_API_KEY[[:space:]]*[:=][[:space:]]*["'\'']?[A-Za-z0-9_-]{16,}' \
    -e '(gh[oprsu]|github_pat)_[A-Za-z0-9_]{20,}' \
    -e '"privateKey"[[:space:]]*:[[:space:]]*"[A-Za-z0-9_-]{43}"' \
    --exclude-dir=.git --exclude-dir=target --exclude-dir=node_modules \
    --exclude-dir=coverage --exclude-dir=dist "$1" || true
}

found=$(scan "$root")
if [ -n "$found" ]; then
  echo "check-secrets: possible secrets in:" >&2
  echo "$found" >&2
  exit 1
fi

# Self-test: a planted token must be detected (fail closed if the scanner is broken).
# The token is assembled at run time so this file is not itself a finding.
if [ "$root" = "." ]; then
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  printf '%s_%s\n' ghp "$(printf 'a%.0s' $(seq 1 30))" > "$tmp/planted.txt"
  [ -n "$(scan "$tmp")" ] || { echo "check-secrets: scanner failed to detect planted token" >&2; exit 1; }
fi
echo "check-secrets: ok"
