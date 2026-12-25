#!/bin/sh
# Unified local and CI validation entrypoint for Carrothole.
# Usage:
#   sh scripts/check-all.sh           # fast checks + Rust checks (if cargo is available)
#   sh scripts/check-all.sh --fast    # fast policy, doc, JS, workflow, secret, installer, manifest, and template script checks
#   sh scripts/check-all.sh --full    # full suite: fast + Rust + delivery + supply-chain + production image checks
set -eu
cd "$(dirname "$0")/.."

mode=default
case "${1:-}" in
  "") ;;
  --fast) mode=fast ;;
  --full) mode=full ;;
  -h|--help)
    sed -n '2,6p' "$0" | sed 's/^# \{0,1\}//'
    exit 0
    ;;
  *)
    echo "check-all: unknown option '$1' (expected --fast, --full, or --help)" >&2
    exit 2
    ;;
esac

run() {
  echo "=== $* ==="
  "$@"
}

run sh scripts/check-product.sh
run sh scripts/check-workflows.sh
run sh scripts/check-workflows.sh templates/bunny-deployment/.github/workflows
run sh scripts/check-secrets.sh
run sh tests/check_release_test.sh

if command -v docker >/dev/null 2>&1; then
  run sh scripts/check-javascript.sh
elif [ "$mode" = full ]; then
  echo "check-all: docker is required for check-javascript.sh in --full" >&2
  exit 1
else
  echo "check-all: skipping check-javascript.sh (docker not installed)" >&2
fi

if command -v python3 >/dev/null 2>&1; then
  run python3 tests/test_release_inputs.py
  run python3 tests/test_installers.py
  run python3 tests/test_package_manifests.py
elif [ "$mode" = full ]; then
  echo "check-all: python3 is required for --full" >&2
  exit 1
else
  echo "check-all: skipping python3 checks (python3 not installed)" >&2
fi

if command -v shellcheck >/dev/null 2>&1; then
  run shellcheck -S warning scripts/*.sh .devcontainer/*.sh tests/check_release_test.sh
fi

if [ "$mode" = fast ]; then
  echo "check-all: fast ok"
  exit 0
fi

if command -v cargo >/dev/null 2>&1; then
  run env CARROTHOLE_SKIP_SUBCHECKS=1 sh scripts/check-rust.sh
elif [ "$mode" = full ]; then
  echo "check-all: cargo is required for --full" >&2
  exit 1
else
  echo "check-all: skipping check-rust.sh (cargo not installed)" >&2
fi

if [ "$mode" = default ]; then
  echo "check-all: ok"
  exit 0
fi

run sh scripts/check-delivery.sh
run sh scripts/check-supply-chain.sh
run sh scripts/check-image.sh

echo "check-all: full ok"
