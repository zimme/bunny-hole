#!/bin/sh
# Keep the binaries and images from the same production-image smoke test.
set -eu
[ "$#" -eq 3 ]
directory=$1
host_id=$(cat "$2")
connector_id=$(cat "$3")
[ "$(git rev-parse HEAD)" = "$GITHUB_SHA" ]
mkdir "$directory"

save_image() (
  role=$1 image_id=$2 executable=$3
  printf '%s\n' "$image_id" | grep -Eq '^sha256:[0-9a-f]{64}$'
  [ "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image_id")" = linux/amd64 ]
  docker image save --output "$directory/$role.tar" "$image_id"
  container=$(docker create "$image_id")
  trap 'docker rm "$container" >/dev/null' EXIT
  docker cp "$container:/usr/local/bin/$executable" "$directory/$executable-linux-amd64"
  if [ "$role" = connector ]; then
    docker cp "$container:/usr/local/bin/bunny-hole-controller" "$directory/bunny-hole-controller-linux-amd64"
  fi
)

save_image host "$host_id" bunny-hole-host
save_image connector "$connector_id" bunny-hole
cp LICENSE third_party/webpki-roots.LICENSE "$directory/"

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp "$directory/bunny-hole-linux-amd64" "$stage/bunny-hole"
cp "$directory/bunny-hole-controller-linux-amd64" "$stage/bunny-hole-controller"
cp LICENSE third_party/webpki-roots.LICENSE "$stage/"
chmod 0755 "$stage/bunny-hole" "$stage/bunny-hole-controller"
tar -czf "$directory/bunny-hole-linux-amd64.tar.gz" -C "$stage" \
  bunny-hole bunny-hole-controller LICENSE webpki-roots.LICENSE

git archive --output="$directory/deployment.tar" HEAD:templates/bunny-deployment
version=$(awk -F'"' '/^version =/ {print $2; exit}' Cargo.toml)
jq -n --arg commit "$GITHUB_SHA" --arg version "$version" \
  --argjson run_id "$GITHUB_RUN_ID" --argjson run_attempt "$GITHUB_RUN_ATTEMPT" \
  --arg host_id "$host_id" --arg connector_id "$connector_id" \
  '{commit: $commit, version: $version, run_id: $run_id, run_attempt: $run_attempt,
    host_id: $host_id, connector_id: $connector_id}' > "$directory/build.json"
