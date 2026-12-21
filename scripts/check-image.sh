#!/bin/sh
# Local listener and image check. No real credentials or hosted resources.
set -eu
cd "$(dirname "$0")/.."
project=$(pwd -P | git hash-object --stdin | cut -c1-12)
compose_test() {
  docker compose -p "ch-test-$project" -f compose.test.yaml "$@"
}
trap 'compose_test down --volumes' EXIT
compose_test build host connector
compose_test create --no-build connector
connector_id=$(docker inspect --format '{{.Image}}' "$(compose_test ps -aq connector)")
test "$(docker image inspect --format '{{.Config.User}}' "$connector_id")" = 65532:65532
version=$(awk -F'"' '/^version =/ {print $2; exit}' Cargo.toml)
test "$(docker run --rm "$connector_id" --version)" = "carrothole $version"
docker run --rm "$connector_id" --help | grep -q 'connector --trust-cert'
docker run --rm --entrypoint /usr/local/bin/carrothole-controller "$connector_id" --help | grep -q "Carrothole persistent route controller"
compose_test up --no-build --detach host
management=$(compose_test port host 8080)
application=$(compose_test port host 8081)
host=carrothole.example.test
probe() {
  curl --noproxy '*' --silent --show-error --max-time 5 -H "Host: $host" "$@"
}
# Docker can accept and reset a connection before the host binds its socket.
# Retry only startup transport errors. HTTP failures and wrong bodies are fatal.
attempt=0
until health=$(probe --fail "http://$management/healthz"); do
  status=$?
  case "$status" in 7|52|56) ;; *) exit "$status" ;; esac
  attempt=$((attempt + 1))
  [ "$attempt" -lt 10 ] || exit "$status"
  sleep 1
done
test "$health" = ok
test "$(probe --fail "http://$management/livez")" = ok
test "$(probe --fail "http://$management/readyz")" = '{"ready":true}'
probe --fail "http://$management/" | grep -q 'Carrothole'
for asset in app.js digest.js grants.js style.css; do
  probe --fail --output /dev/null "http://$management/dashboard/$asset"
done
test "$(probe --output /dev/null --write-out '%{http_code}' "http://$management/api/v1/owner/overview")" = 401
test "$(probe --output /dev/null --write-out '%{http_code}' "http://$application/")" = 404
path=/.well-known/carrothole
test "$(probe --fail --output /dev/null --write-out '%{content_type}' "http://$management$path")" = application/vnd.carrothole.descriptor
test "$(probe --output /dev/null --write-out '%{http_code}' "http://$application$path")" = 404
test "$(probe --fail --output /dev/null --write-out '%{content_type}' "http://$management$path/quic")" = application/vnd.carrothole.quic
test "$(probe --output /dev/null --write-out '%{http_code}' "http://$application$path/quic")" = 404
# The connector endpoint must reject browser origins and application ingress.
upgrade_status() {
  probe --http1.1 -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
    -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Protocol: carrothole.v1' \
    -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
    --output /dev/null --write-out '%{http_code}' "$@"
}
test "$(upgrade_status -H 'Origin: https://example.test' "http://$management/carrothole/v1/connect")" = 404
test "$(upgrade_status "http://$application/carrothole/v1/connect")" = 404
container=$(compose_test ps -q host)
image_id=$(docker inspect --format '{{.Image}}' "$container")
test "$(docker run --rm "$image_id" --version)" = "carrothole-host $version"
test "$(docker image inspect --format '{{.Config.User}}' "$image_id")" = 65532:65532
docker cp "$container:/usr/share/licenses/webpki-roots/LICENSE" - | tar -xO | cmp - third_party/webpki-roots.LICENSE
if docker logs "$container" 2>&1 | grep -q 'bnyscpd_'; then
  echo 'Provisioning credential reached host logs' >&2
  exit 1
fi
echo 'Host image served discovery only on the management socket'
if [ "$#" -ge 1 ]; then
  printf '%s\n' "$image_id" > "$1"
fi
if [ "$#" -eq 2 ]; then
  printf '%s\n' "$connector_id" > "$2"
fi
