#!/bin/sh
# Keep the JavaScript toolchain out of the Rust workspace and product images.
set -eu
cd "$(dirname "$0")/.."
image=node:26.15.0-bookworm-slim@sha256:4a5807762790d6e489c993634938788d597859e636be4c5219f4f3690119ba2f
# Send only test inputs. Do not mount the checkout, npm credentials or Git metadata.
archive=$(mktemp)
trap 'rm -f "$archive"' EXIT
COPYFILE_DISABLE=1 tar --format=ustar -cf "$archive" dashboard scripts/check-dashboard.sh \
  tests/dashboard/*.js tests/dashboard/package*.json docs/rfcs/control.openapi.yaml \
  .github/workflows templates/bunny-deployment/.github/workflows \
  npm/package.json npm/manifest.json npm/README.md npm/index.js npm/bin npm/scripts npm/test
docker run --rm -i --user node --workdir /tmp "$image" sh -ec '
  mkdir check
  cd check
  tar xf -
  sh scripts/check-dashboard.sh
  node --test npm/test/*.test.js
' < "$archive"
