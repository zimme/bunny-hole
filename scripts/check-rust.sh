#!/bin/sh
set -eu

# O02 static gates: workflow policy (with its failing fixtures) and secret scan.
sh scripts/check-workflows.sh
sh scripts/check-secrets.sh

cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked

# O02 artifact/lockfile drift: a locked build must not change Cargo.lock, and a
# malformed lockfile must be rejected rather than silently regenerated.
lock_before=$(cksum < Cargo.lock)
cargo build --locked --bins
[ "$lock_before" = "$(cksum < Cargo.lock)" ] || { echo "Cargo.lock changed during a locked build" >&2; exit 1; }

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
  if (cd "$work" && CARGO_TARGET_DIR="$work/target" cargo test --locked "$@" "$test_name" -- --exact) > "$work/result" 2>&1 ||
    ! grep -Fq "test $test_name ... FAILED" "$work/result"; then
    cat "$work/result"
    echo "Expected mutation failure in $test_name" >&2
    exit 1
  fi
  echo "Mutation rejected by $test_name"
  rejected=$((rejected + 1))
}
rejected=0

sed 's/if key != \&self.key {/if false {/' src/lib.rs > "$work/src/lib.rs"
require_failed_test tests::confirmation_binds_device_protocol_ports_lifetime_and_target --lib
cp src/lib.rs "$work/src/lib.rs"

sed 's/if failure == DiscoveryFailure::AuthoritativeNxDomain {/if true {/' \
  src/discovery.rs > "$work/src/discovery.rs"
require_failed_test fallback_is_permitted_only_for_authoritative_nxdomain --test discovery

sed 's/if management_listen == application_listen {/if false {/' \
  src/config.rs > "$work/src/config.rs"
require_failed_test management_and_application_listeners_must_differ --test config
cp src/config.rs "$work/src/config.rs"

# Transport framing must reject an oversize declared length before reading or allocating
# the payload.
sed 's/if declared > max {/if false {/' src/transport.rs > "$work/src/transport.rs"
require_failed_test oversize_declared_length_is_rejected_before_payload_is_read_or_allocated --test transport
cp src/transport.rs "$work/src/transport.rs"

# A lease must authorize the exact endpoint a stream names, not just the route.
sed 's/if &lease.public != public {/if false {/' src/transport.rs > "$work/src/transport.rs"
require_failed_test authorization_comes_from_context_leases_not_frame_fields --test transport
cp src/transport.rs "$work/src/transport.rs"

# Identifiers must be strictly increasing so a closed or duplicate ID is never reused.
sed 's/open.stream <= last/false/' src/transport.rs > "$work/src/transport.rs"
require_failed_test duplicate_reused_and_unknown_stream_ids_are_rejected --test transport
cp src/transport.rs "$work/src/transport.rs"

# UDP associations are refused unless datagrams were negotiated.
sed 's/if !self.negotiated.udp_available() {/if false {/' src/transport.rs > "$work/src/transport.rs"
require_failed_test udp_requires_negotiated_datagrams --test transport
cp src/transport.rs "$work/src/transport.rs"

# A02 identity, descriptor and enrollment witnesses. Start from pristine sources;
# the enrollment tests read the committed descriptor fixtures.
rm -rf "$work/src"
cp -R src "$work/"
cp -R tests/fixtures "$work/tests/"

sed 's/if !descriptor.host_key.verify(payload, signature) {/if false {/' \
  src/identity/descriptor.rs > "$work/src/identity/descriptor.rs"
require_failed_test tampered_descriptor_fixture_is_rejected --test enrollment
cp src/identity/descriptor.rs "$work/src/identity/descriptor.rs"

sed '/"revoked" => Err(EnrollmentError::Revoked),/d' \
  src/store/enrollment.rs > "$work/src/store/enrollment.rs"
require_failed_test store::enrollment::tests::duplicate_request_cannot_update_key_or_reactivate_revoked_device --lib
cp src/store/enrollment.rs "$work/src/store/enrollment.rs"

sed 's/if pending >= MAX_PENDING {/if false {/' \
  src/store/enrollment.rs > "$work/src/store/enrollment.rs"
require_failed_test admission_is_bounded_under_saturation --test enrollment
cp src/store/enrollment.rs "$work/src/store/enrollment.rs"

sed 's/if device != query.device {/if false {/' \
  src/store/enrollment.rs > "$work/src/store/enrollment.rs"
require_failed_test status_is_visible_only_to_the_requesting_key --test enrollment
cp src/store/enrollment.rs "$work/src/store/enrollment.rs"

# Strict Ed25519 verification rejects small-order R that cofactorless verify accepts.
sed 's/key.verify_strict(message, &Signature::from_bytes(signature))/ed25519_dalek::Verifier::verify(\&key, message, \&Signature::from_bytes(signature))/' \
  src/identity/mod.rs > "$work/src/identity/mod.rs"
require_failed_test small_order_r_signature_is_rejected --test enrollment
cp src/identity/mod.rs "$work/src/identity/mod.rs"

# Signed requests are accepted only inside their issue window.
sed 's/return Err(RequestError::Stale);/return Ok(());/' \
  src/identity/mod.rs > "$work/src/identity/mod.rs"
require_failed_test replayed_request_is_idempotent_and_bounded_in_time --test enrollment
cp src/identity/mod.rs "$work/src/identity/mod.rs"

# A status proof for another host must not read this host's enrollment.
sed 's/if query.host != self.host {/if false {/' \
  src/store/enrollment.rs > "$work/src/store/enrollment.rs"
require_failed_test status_query_verified_for_another_host_is_rejected --test enrollment
cp src/store/enrollment.rs "$work/src/store/enrollment.rs"

# An existing database forbids creating a new identity.
sed 's/!database_exists)/true)/' src/store/mod.rs > "$work/src/store/mod.rs"
require_failed_test missing_identity_beside_existing_database_stops_startup --test enrollment
cp src/store/mod.rs "$work/src/store/mod.rs"

# R02 QUIC session witnesses. The stream budget is the one owner of both the host-wide
# and per-session caps.
sed 's/(used < self.max).then_some(used + 1)/Some(used + 1)/' \
  src/quic/mod.rs > "$work/src/quic/mod.rs"
require_failed_test per_session_stream_cap_refuses_excess_opens --test quic
cp src/quic/mod.rs "$work/src/quic/mod.rs"

# A session is stale as soon as it no longer holds the owner's current generation.
sed 's/\*self.0.borrow() == generation.get()/true/' \
  src/quic/mod.rs > "$work/src/quic/mod.rs"
require_failed_test stale_generation_is_rejected_at_bind_and_while_running --test quic
cp src/quic/mod.rs "$work/src/quic/mod.rs"

# An admission is bound to the connection (and session) it was issued for.
sed 's/if expected != admitted.channel_binding {/if false {/' \
  src/quic/conn.rs > "$work/src/quic/conn.rs"
require_failed_test admission_from_another_connection_or_session_is_rejected --test quic
cp src/quic/conn.rs "$work/src/quic/conn.rs"

# An expired admission must not become a session.
sed 's/if Instant::now() >= admitted.expires_at {/if false {/' \
  src/quic/conn.rs > "$work/src/quic/conn.rs"
require_failed_test expired_admission_is_rejected --test quic
cp src/quic/conn.rs "$work/src/quic/conn.rs"

# Before admission the peer may open only the control stream.
sed 's/t.max_concurrent_bidi_streams(VarInt::from_u32(1));/t.max_concurrent_bidi_streams(VarInt::from_u32(limits.max_streams_per_session()));/' \
  src/quic/conn.rs > "$work/src/quic/conn.rs"
require_failed_test pre_admission_peer_may_open_only_the_control_stream --test quic
cp src/quic/conn.rs "$work/src/quic/conn.rs"

# A replaced session must be closed by its watcher, not left to stream.
sed 's/if !shared.current.is_current(shared.generation) {/if false {/' \
  src/quic/conn.rs > "$work/src/quic/conn.rs"
require_failed_test a_superseded_session_closes_promptly_and_delivers_nothing_more --test quic
cp src/quic/conn.rs "$work/src/quic/conn.rs"

# accept itself must refuse a stale generation.
sed 's|self.shared.live()?; // accept-live|();|' \
  src/quic/conn.rs > "$work/src/quic/conn.rs"
require_failed_test accept_refuses_peer_streams_once_the_generation_is_stale --test quic
cp src/quic/conn.rs "$work/src/quic/conn.rs"

# A pending connection holds its handshake slot until bound or dropped.
sed 's/Some(slot),/None,/' src/quic/endpoint.rs > "$work/src/quic/endpoint.rs"
require_failed_test pending_connections_hold_a_slot_until_bound_or_dropped --test quic
cp src/quic/endpoint.rs "$work/src/quic/endpoint.rs"

# O02: a skipped or removed witness must not pass silently.
declared=$(grep -c '^require_failed_test ' "$0")
[ "$rejected" -ge 23 ] && [ "$rejected" -eq "$declared" ] || {
  echo "Expected $declared mutation witnesses (at least 23), ran $rejected" >&2
  exit 1
}

sh scripts/check-delivery.sh
