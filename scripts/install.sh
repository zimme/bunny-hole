#!/bin/sh
# Verified POSIX installer for Carrothole CLI (Linux amd64/arm64, macOS arm64).
set -eu

REPO="${CARROTHOLE_REPO:-zimme/carrothole}"
VERSION="${CARROTHOLE_VERSION:-}"
BASE_URL="${CARROTHOLE_BASE_URL:-}"
INSTALL_DIR="${CARROTHOLE_INSTALL_DIR:-${XDG_BIN_HOME:-$HOME/.local/bin}}"
VERIFY_ATTESTATION="${CARROTHOLE_VERIFY_ATTESTATION:-0}"

fail() {
  printf 'carrothole install: %s\n' "$*" >&2
  exit 1
}

need() {
  command -v "$1" >/dev/null 2>&1 || fail "required command not found: $1"
}

detect_target() {
  os=$(uname -s)
  arch=$(uname -m)
  case "$os" in
    Linux)
      case "$arch" in
        x86_64|amd64) printf 'linux-amd64\n' ;;
        aarch64|arm64) printf 'linux-arm64\n' ;;
        *) fail "unsupported Linux architecture: $arch" ;;
      esac
      ;;
    Darwin)
      case "$arch" in
        arm64|aarch64) printf 'darwin-arm64\n' ;;
        *) fail "unsupported macOS architecture: $arch (only arm64 is published)" ;;
      esac
      ;;
    *)
      fail "unsupported operating system: $os"
      ;;
  esac
}

resolve_version() {
  if [ -n "$VERSION" ]; then
    printf '%s\n' "${VERSION#v}"
    return 0
  fi
  if [ -n "$BASE_URL" ]; then
    fail "CARROTHOLE_VERSION is required when CARROTHOLE_BASE_URL is set"
  fi
  api_url="https://api.github.com/repos/$REPO/releases/latest"
  body=$(curl -fsSL "$api_url") || fail "failed to resolve latest stable release from $api_url (for prereleases, set CARROTHOLE_VERSION=<tag>)"
  tag=$(printf '%s' "$body" | awk -F'"' '{for (i = 1; i < NF; i++) if ($i == "tag_name") { print $(i + 2); exit }}')
  [ -n "$tag" ] || fail "could not determine latest stable release tag from $api_url (for prereleases, set CARROTHOLE_VERSION=<tag>)"
  printf '%s\n' "${tag#v}"
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  else
    fail "required sha256sum or shasum command not found"
  fi
}

verify_checksum() {
  archive_path="$1"
  sums_path="$2"
  expected_name="$3"

  matches=$(awk -v name="$expected_name" '
    NF >= 2 {
      file = $2
      sub(/^\*/, "", file)
      if (file == name) {
        count++
        digest = tolower($1)
      }
    }
    END {
      if (count == 1) print digest
      else if (count > 1) print "DUPLICATE"
      else print "MISSING"
    }
  ' "$sums_path")

  case "$matches" in
    MISSING) fail "checksum entry missing for $expected_name in SHA256SUMS" ;;
    DUPLICATE) fail "duplicate checksum entry for $expected_name in SHA256SUMS" ;;
  esac
  printf '%s\n' "$matches" | grep -Eq '^[0-9a-f]{64}$' ||
    fail "invalid SHA-256 digest for $expected_name in SHA256SUMS"

  actual=$(sha256_file "$archive_path")
  if [ "$actual" != "$matches" ]; then
    fail "SHA-256 mismatch for $expected_name (expected $matches, got $actual)"
  fi
}

install_binary() {
  src="$1"
  name="$2"
  mkdir -p "$INSTALL_DIR"
  tmp_dest="$INSTALL_DIR/.${name}.tmp.$$"
  cp "$src" "$tmp_dest"
  chmod 0755 "$tmp_dest"
  mv -f "$tmp_dest" "$INSTALL_DIR/$name"
}

main() {
  need curl
  need tar
  need mktemp
  need awk

  printf '%s\n' "$REPO" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' ||
    fail "invalid repository format: $REPO"

  target=$(detect_target)
  version=$(resolve_version)
  printf '%s\n' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$' ||
    fail "invalid version format: $version"

  archive_name="carrothole-${target}.tar.gz"
  if [ -n "$BASE_URL" ]; then
    base="${BASE_URL%/}"
  else
    base="https://github.com/$REPO/releases/download/$version"
  fi

  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  curl -fsSL "$base/$archive_name" -o "$tmp/$archive_name" ||
    fail "failed to download $base/$archive_name"
  curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS" ||
    fail "failed to download $base/SHA256SUMS"

  verify_checksum "$tmp/$archive_name" "$tmp/SHA256SUMS" "$archive_name"

  if [ "$VERIFY_ATTESTATION" = "1" ]; then
    need gh
    gh attestation verify "$tmp/$archive_name" --repo "$REPO" ||
      fail "GitHub attestation verification failed for $archive_name"
  fi

  mkdir -p "$tmp/extract"
  tar -xzf "$tmp/$archive_name" -C "$tmp/extract"
  [ -f "$tmp/extract/carrothole" ] || fail "archive missing carrothole binary"

  install_binary "$tmp/extract/carrothole" carrothole
  if [ -f "$tmp/extract/carrothole-controller" ]; then
    install_binary "$tmp/extract/carrothole-controller" carrothole-controller
  fi

  installed_version=$("$INSTALL_DIR/carrothole" --version) ||
    fail "installed binary failed --version check"
  printf 'Installed %s to %s/carrothole\n' "$installed_version" "$INSTALL_DIR"
  case ":$PATH:" in
    *":$INSTALL_DIR:"*) ;;
    *) printf 'Add %s to your PATH to run carrothole directly.\n' "$INSTALL_DIR" ;;
  esac
}

main "$@"
