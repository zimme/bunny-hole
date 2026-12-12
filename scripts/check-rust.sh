#!/bin/sh
set -eu
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

# Mutate private copies. A compilation failure is not a successful witness.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp Cargo.toml Cargo.lock "$work/"
cp -R src "$work/"
mkdir "$work/tests"
cp tests/*.rs "$work/tests/"

require_failed_test() {
  test_name="$1"
  shift
  if (cd "$work" && cargo test --locked "$@" "$test_name" -- --exact) > "$work/result" 2>&1 ||
    ! grep -Fq "test $test_name ... FAILED" "$work/result"; then
    cat "$work/result"
    echo "Expected mutation failure in $test_name" >&2
    exit 1
  fi
  echo "Mutation rejected by $test_name"
}

sed 's/if key != \&self.key {/if false {/' src/lib.rs > "$work/src/lib.rs"
require_failed_test tests::confirmation_binds_device_protocol_ports_lifetime_and_target --lib
cp src/lib.rs "$work/src/lib.rs"

sed 's/if failure == DiscoveryFailure::AuthoritativeNxDomain {/if true {/' \
  src/discovery.rs > "$work/src/discovery.rs"
require_failed_test fallback_is_permitted_only_for_authoritative_nxdomain --test discovery
