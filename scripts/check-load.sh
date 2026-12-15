#!/bin/sh
# Run in the pinned Linux build container with the locked dependencies cached.
set -eu
export CARGO_PROFILE_TEST_DEBUG=0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cargo test --locked --offline --no-run --lib --test tcp --test udp --message-format=json >"$work/build"
binary() {
  # Only run fresh Cargo test artifacts for this checkout, never stale glob matches.
  sed -n '/"reason":"compiler-artifact"/{ /"name":"'"$1"'"/{ /"test":true/s/.*"executable":"\([^"]*\)".*/\1/p; }; }' "$work/build"
}
client=$(binary bunny_hole)
tcp=$(binary tcp)
udp=$(binary udp)
for file in "$client" "$tcp" "$udp"; do test -x "$file"; done
run() {
  log=$1
  shift
  timeout 60 "$@" >"$work/$log" 2>&1 || { cat "$work/$log"; return 1; }
  grep -E '^test result: ok\. [1-9][0-9]* passed' "$work/$log"
}
run client "$client" client::tests:: --test-threads=3 &
one=$!
run tcp "$tcp" --test-threads=4 &
two=$!
run udp "$udp" --test-threads=4 &
three=$!
failed=0
for job in "$one" "$two" "$three"; do wait "$job" || failed=1; done
exit "$failed"
