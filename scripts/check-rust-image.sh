#!/bin/sh
# Local listener and image check. No real credentials or hosted resources.
set -eu
cd "$(dirname "$0")/.."
sh .devcontainer/initialize.sh
compose_rust() {
  docker compose -f compose.rust.yaml "$@"
}
trap 'compose_rust rm --stop --force rust-host' EXIT
compose_rust build rust-host rust-connector
compose_rust run --rm --no-deps -T rust-connector --help | grep -q 'connector --trust-cert'
compose_rust up --no-build --detach rust-host
management=$(compose_rust port rust-host 8080)
application=$(compose_rust port rust-host 8081)
host=bunny-hole.example.test
probe() {
  curl --noproxy '*' --silent --show-error --max-time 5 -H "Host: $host" "$@"
}
test "$(probe --fail --retry 5 --retry-connrefused "http://$management/healthz")" = ok
probe --fail "http://$management/" | grep -q 'Bunny Hole'
for asset in app.js digest.js grants.js style.css; do
  probe --fail --output /dev/null "http://$management/dashboard/$asset"
done
test "$(probe --output /dev/null --write-out '%{http_code}' "http://$management/api/v1/owner/overview")" = 401
test "$(probe --output /dev/null --write-out '%{http_code}' "http://$application/")" = 404
path=/.well-known/bunny-hole
test "$(probe --fail --output /dev/null --write-out '%{content_type}' "http://$management$path")" = application/vnd.bunny-hole.descriptor
test "$(probe --output /dev/null --write-out '%{http_code}' "http://$application$path")" = 404
echo 'Rust image served discovery only on the management socket'
