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
test "$(probe --fail --output /dev/null --write-out '%{content_type}' "http://$management$path/quic")" = application/vnd.bunny-hole.quic
test "$(probe --output /dev/null --write-out '%{http_code}' "http://$application$path/quic")" = 404
# The connector endpoint must reject browser origins and application ingress.
upgrade_status() {
  probe --http1.1 -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
    -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Protocol: bunny-hole.v1' \
    -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
    --output /dev/null --write-out '%{http_code}' "$@"
}
test "$(upgrade_status -H 'Origin: https://example.test' "http://$management/bunny-hole/v1/connect")" = 404
test "$(upgrade_status "http://$application/bunny-hole/v1/connect")" = 404
container=$(compose_rust ps -q rust-host)
image_id=$(docker inspect --format '{{.Image}}' "$container")
test "$(docker image inspect --format '{{.Config.User}}' "$image_id")" = 65532:65532
docker cp "$container:/usr/share/licenses/webpki-roots/LICENSE" - | tar -xO | cmp - third_party/webpki-roots.LICENSE
echo 'Rust image served discovery only on the management socket'
if [ "$#" -eq 1 ]; then
  printf '%s\n' "$image_id" > "$1"
fi
