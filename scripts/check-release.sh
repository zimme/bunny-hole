#!/bin/sh
# Validate a product release tag against Cargo.toml and immutable ComVer history.
set -eu

fail() {
  echo "check-release: $*" >&2
  exit 1
}

[ "$#" -eq 1 ] || fail "usage: sh scripts/check-release.sh TAG"
tag=$1
printf '%s\n' "$tag" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.0(-rc\.[1-9][0-9]*)?$' ||
  fail "release tag must be MAJOR.MINOR.0 or MAJOR.MINOR.0-rc.N"

package_version=$(awk '
  /^\[package\]$/ { package = 1; next }
  /^\[/ { package = 0 }
  package && /^version[[:space:]]*=/ {
    sub(/^[^=]*=[[:space:]]*/, "")
    gsub(/["[:space:]]/, "")
    print
    exit
  }
' Cargo.toml)
[ -n "$package_version" ] || fail "Cargo.toml has no package version"
base=${tag%%-rc.*}
[ "$tag" = "$package_version" ] ||
  fail "tag $tag does not match Cargo.toml version $package_version"

tag_commit=$(git rev-parse --verify "refs/tags/$tag^{commit}" 2>/dev/null) ||
  fail "tag $tag does not resolve to a commit"
head_commit=$(git rev-parse --verify 'HEAD^{commit}') || fail "HEAD does not resolve to a commit"
[ "$tag_commit" = "$head_commit" ] || fail "checked out commit does not match tag $tag"
git merge-base --is-ancestor "$head_commit" origin/main 2>/dev/null ||
  fail "tagged commit must be an ancestor of origin/main"

# Compare nonnegative decimal integers without shell arithmetic overflow.
compare_number() {
  left=$1 right=$2
  [ "${#left}" -gt "${#right}" ] && { printf '1'; return; }
  [ "${#left}" -lt "${#right}" ] && { printf '%s' '-1'; return; }
  if [ "$left" = "$right" ]; then printf '0'
  elif [ "$(printf '%s\n%s\n' "$left" "$right" | LC_ALL=C sort | head -n 1)" = "$left" ]; then printf '%s' '-1'
  else printf '1'
  fi
}

increment_number() {
  awk -v value="$1" 'BEGIN {
    carry = 1
    result = ""
    for (i = length(value); i > 0; i--) {
      digit = substr(value, i, 1) + 0
      if (carry && digit == 9) digit = 0
      else if (carry) { digit++; carry = 0 }
      result = digit result
    }
    if (carry) result = "1" result
    print result
  }'
}

# Compare release versions; stable is newer than every candidate of its base.
compare_version() {
  left=$1 right=$2
  left_base=${left%%-rc.*}; right_base=${right%%-rc.*}
  left_major=${left_base%%.*}; left_minor=${left_base#*.}; left_minor=${left_minor%%.*}
  right_major=${right_base%%.*}; right_minor=${right_base#*.}; right_minor=${right_minor%%.*}
  result=$(compare_number "$left_major" "$right_major"); [ "$result" = 0 ] || { printf '%s' "$result"; return; }
  result=$(compare_number "$left_minor" "$right_minor"); [ "$result" = 0 ] || { printf '%s' "$result"; return; }
  case "$left" in *-rc.*) left_candidate=${left##*-rc.} ;; *) left_candidate=stable ;; esac
  case "$right" in *-rc.*) right_candidate=${right##*-rc.} ;; *) right_candidate=stable ;; esac
  if [ "$left_candidate" = stable ]; then
    [ "$right_candidate" = stable ] && printf '0' || printf '1'
  elif [ "$right_candidate" = stable ]; then printf '%s' '-1'
  else compare_number "$left_candidate" "$right_candidate"
  fi
}

latest=
latest_stable=
latest_stable_tag=
latest_candidate=
for old_tag in $(git tag --list); do
  [ "$old_tag" = "$tag" ] && continue
  printf '%s\n' "$old_tag" | grep -Eq '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.0(-rc\.[1-9][0-9]*)?$' || continue
  if [ -z "$latest" ] || [ "$(compare_version "$old_tag" "$latest")" -gt 0 ]; then latest=$old_tag; fi
  case "$old_tag" in
    *-rc.*)
      [ "$old_tag" = "$base-rc.${old_tag##*-rc.}" ] || continue
      if [ "${old_tag%%-rc.*}" = "$base" ]; then
        if [ -z "$latest_candidate" ] || [ "$(compare_version "$old_tag" "$latest_candidate")" -gt 0 ]; then latest_candidate=$old_tag; fi
      fi
      ;;
    *)
      if [ -z "$latest_stable" ] || [ "$(compare_version "$old_tag" "$latest_stable")" -gt 0 ]; then
        latest_stable=$old_tag
        latest_stable_tag=$old_tag
      fi
      ;;
  esac
done

if [ -n "$latest" ] && [ "$(compare_version "$tag" "$latest")" -le 0 ]; then
  fail "release version must increase across all release tags"
fi

case "$tag" in
  *-rc.*)
    requested_candidate=${tag##*-rc.}
    if [ -n "$latest_candidate" ]; then
      prior_candidate=${latest_candidate##*-rc.}
      next_candidate=$(increment_number "$prior_candidate")
    else next_candidate=1
    fi
    [ "$requested_candidate" = "$next_candidate" ] ||
      fail "candidate sequence must start at rc.1 and increase by one"
    ;;
esac

if [ -n "$latest_stable" ]; then
  stable_commit=$(git rev-parse --verify "refs/tags/$latest_stable_tag^{commit}") ||
    fail "latest stable release tag cannot be resolved"
  git merge-base --is-ancestor "$stable_commit" "$head_commit" 2>/dev/null ||
    fail "latest stable release must be an ancestor of the tagged commit"
  breaking=0
  if git log "$latest_stable_tag..$head_commit" --format='%s%n%b' | grep -Eq '^[[:alpha:]][[:alnum:]-]*(\([^)]*\))?!:|^BREAKING([ -])CHANGE:'; then breaking=1; fi
  current_major=${base%%.*}; current_minor=${base#*.}; current_minor=${current_minor%%.*}
  previous_major=${latest_stable%%.*}; previous_minor=${latest_stable#*.}; previous_minor=${previous_minor%%.*}
  if [ "$breaking" -eq 1 ]; then
    expected_major=$(increment_number "$previous_major")
    [ "$current_major" = "$expected_major" ] && [ "$current_minor" = 0 ] ||
      fail "breaking changes require the next major ComVer line"
  else
    expected_minor=$(increment_number "$previous_minor")
    [ "$current_major" = "$previous_major" ] && [ "$current_minor" = "$expected_minor" ] ||
      fail "non-breaking changes require a minor ComVer bump"
  fi
fi

echo "check-release: $tag matches Cargo.toml and immutable release history"
