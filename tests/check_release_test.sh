#!/bin/sh
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
repo="$work/repo"
mkdir -p "$repo/scripts"
cp "$root/scripts/check-release.sh" "$repo/scripts/check-release.sh"
cd "$repo"
git init -q
git config user.name "Release guard test"
git config user.email release-guard@example.invalid
git config commit.gpgsign false
git config tag.gpgsign false
git config core.hooksPath /dev/null
write_version() { cat > Cargo.toml <<EOF
[package]
name = "release-guard-fixture"
version = "$1"
EOF
}
commit() {
  printf '%s\n' "$1" >> history.txt
  git add Cargo.toml history.txt
  git commit -qm "$1"
  git update-ref refs/remotes/origin/main HEAD
}
release_tag() {
  git tag "$1"
  sh scripts/check-release.sh "$1"
}
reject_tag() {
  if sh scripts/check-release.sh "$1" >"$work/out" 2>&1; then
    echo "Expected release guard to reject $1" >&2
    exit 1
  fi
}

write_version 0.1.0
commit 'chore: initial release'
release_tag 0.1.0

write_version 0.2.0-rc.1
commit 'feat: add an approved route'
release_tag 0.2.0-rc.1

write_version 0.2.0-rc.2
commit 'fix: close a route race'
release_tag 0.2.0-rc.2

write_version 0.2.0
commit 'docs: mark the candidate stable'
release_tag 0.2.0

write_version 0.3.0
commit 'feat!: change the public control contract'
git tag 0.3.0
reject_tag 0.3.0

write_version 1.0.0
commit 'feat!: replace the public control contract'
release_tag 1.0.0

# A correctly shaped tag cannot relabel a different committed Cargo version.
write_version 1.1.0
commit 'feat: prepare next line'
git tag 1.1.0-rc.1
reject_tag 1.1.0-rc.1
grep -q 'does not match Cargo.toml' "$work/out"

# A release candidate must follow the exact prior candidate sequence.
write_version 1.1.0-rc.3
commit 'feat: skip a candidate'
git tag 1.1.0-rc.3
reject_tag 1.1.0-rc.3
grep -q 'candidate sequence' "$work/out"

# Exercise the candidate rollover using the same candidate number as the first unified build.
for n in 4 5 6 7 8 9 10; do
  write_version "1.1.0-rc.$n"
  commit "fix: candidate $n"
  release_tag "1.1.0-rc.$n"
done

# A tag on an unreviewed side branch cannot be published.
git checkout -q -b unpublished
write_version 1.2.0
printf '%s\n' 'unreviewed' >> history.txt
git add Cargo.toml
git add history.txt
git commit -qm 'feat: unreviewed change'
git tag 1.2.0
reject_tag 1.2.0

grep -q 'ancestor of origin/main' "$work/out"

echo 'check-release test: immutable ComVer and Cargo guards passed'
