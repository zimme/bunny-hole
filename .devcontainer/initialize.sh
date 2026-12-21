#!/bin/sh
set -eu
repo_dir=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd -P)

# Keep same-named worktrees isolated while letting plain Compose and the
# Dev Container adapter share this one development service.
if [ -z "${COMPOSE_PROJECT_NAME:-}" ] &&
  ! grep -Eq '^[[:space:]]*COMPOSE_PROJECT_NAME=' "$repo_dir/.env" 2>/dev/null; then
  path_hash=$(printf '%s' "$repo_dir" | git hash-object --stdin | cut -c 1-12)
  printf '\nCOMPOSE_PROJECT_NAME=carrothole-%s\n' "$path_hash" >> "$repo_dir/.env"
fi
