#!/bin/sh
set -eu

# O02 static gates: workflow policy (with its failing fixtures) and secret scan.
if [ "${CARROTHOLE_SKIP_SUBCHECKS:-0}" != 1 ]; then
  sh scripts/check-workflows.sh
  sh scripts/check-secrets.sh
fi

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
cp -R src dashboard "$work/"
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

# An asynchronous certificate must stay on the recorded hostname and is never deletable.
sed 's/\&\& receipt.id == host.id/\&\& true/' src/provision/bunny.rs > "$work/src/provision/bunny.rs"
require_failed_test observed_certificate_requires_unchanged_hostname_and_cannot_authorize_deletion --test bunny_provider
sed 's/if config.integrated \&\& intent.operation == super::Operation::Ensure {/if config.integrated {/' src/provision/bunny.rs > "$work/src/provision/bunny.rs"
require_failed_test observed_certificate_requires_unchanged_hostname_and_cannot_authorize_deletion --test bunny_provider
cp src/provision/bunny.rs "$work/src/provision/bunny.rs"

# Integrated publication must be fenced at the provider and at viewer dispatch.
sed 's/if self.id == \*id/if true/' src/api/server/application.rs > "$work/src/api/server/application.rs"
require_failed_test api::server::application::publication_is_bound_to_the_attached_request_and_generation --lib
cp src/api/server/application.rs "$work/src/api/server/application.rs"

sed 's/if !self$/if false \&\& !self/' src/api/server/integrated.rs > "$work/src/api/server/integrated.rs"
require_failed_test api::server::integrated::tests::delayed_provider_calls_are_fenced_even_for_certificate_gets --lib
sed 's/meta.mode() \& 0o7777 == 0o600/true/' src/fs_private.rs > "$work/src/fs_private.rs"
require_failed_test api::server::integrated::tests::file_key_rejects_links_exposure_and_multiple_lines --lib
cp src/fs_private.rs "$work/src/fs_private.rs"
cp src/api/server/integrated.rs "$work/src/api/server/integrated.rs"

sed 's/if isolated || zone != Some(domain)/if isolated/' src/config.rs > "$work/src/config.rs"
require_failed_test integrated_publication_requires_complete_scoped_settings_and_redacts_keys --test config
cp src/config.rs "$work/src/config.rs"

sed 's/|| crate::policy::protected_http_label(label)/|| false/' src/provision/mod.rs > "$work/src/provision/mod.rs"
require_failed_test integrated_reuses_only_an_exact_certified_binding_without_writes --test bunny_provider
cp src/provision/mod.rs "$work/src/provision/mod.rs"

sed 's/|| row.disabled/|| false/' src/provision/bunny.rs > "$work/src/provision/bunny.rs"
require_failed_test integrated_reuses_only_an_exact_certified_binding_without_writes --test bunny_provider
sed 's/if !host.has_certificate {/if false {/' src/provision/bunny.rs > "$work/src/provision/bunny.rs"
require_failed_test integrated_reuses_only_an_exact_certified_binding_without_writes --test bunny_provider
sed 's/if config.integrated$/if false/' src/provision/bunny.rs > "$work/src/provision/bunny.rs"
require_failed_test existing_pull_hostname_blocks_new_dns_in_shared_zone --test bunny_provider
cp src/provision/bunny.rs "$work/src/provision/bunny.rs"

sed 's/if !allowed_endpoint(/if false \&\& !allowed_endpoint(/' src/provision/native.rs > "$work/src/provision/native.rs"
require_failed_test provision::native::tests::restricts_authentication_to_exact_bunny_requests --lib
sed 's/key.set_sensitive(true)/key.set_sensitive(false)/' src/provision/native.rs > "$work/src/provision/native.rs"
require_failed_test provision::native::tests::restricts_authentication_to_exact_bunny_requests --lib
sed 's/0 | 10 | 127 | 224/0 | 10 | 224/' src/provision/native.rs > "$work/src/provision/native.rs"
require_failed_test provision::native::tests::accepts_only_public_addresses_for_tls --lib
sed 's/actual_id != id/false/' src/provision/native.rs > "$work/src/provision/native.rs"
require_failed_test provision::native::tests::checks_dns_response_identity_and_distinguishes_name_absence --lib
cp src/provision/native.rs "$work/src/provision/native.rs"

sed 's/if stopping {/if false {/' src/api/server/commands.rs > "$work/src/api/server/commands.rs"
require_failed_test api::server::commands::tests::only_stop_waits_for_a_busy_database_and_the_wait_is_bounded --lib
cp src/api/server/commands.rs "$work/src/api/server/commands.rs"

sed 's/if executable != "bunny" {/if true {/' src/bin/carrothole-provision.rs > "$work/src/bin/carrothole-provision.rs"
require_failed_test unix_app::tests::provider_writes_require_fresh_authority_after_preflight --bin carrothole-provision
cp src/bin/carrothole-provision.rs "$work/src/bin/carrothole-provision.rs"

sed 's/!dynamic_http \&\& websocket_hosts.contains(name)/websocket_hosts.contains(name)/' src/api/server/application.rs > "$work/src/api/server/application.rs"
require_failed_test api::server::application::tests::trusted_http_cannot_inherit_a_viewer_websocket_allowlist --lib
cp src/api/server/application.rs "$work/src/api/server/application.rs"

sed 's/parent == zone/true/' src/client/commands.rs > "$work/src/client/commands.rs"
require_failed_test client::commands::tests::delegated_names_are_exact_and_limited_to_one_child --lib
cp src/client/commands.rs "$work/src/client/commands.rs"

sed 's/\&\& record.comment.as_deref() == Some(\&marker)/\&\& true/' src/provision/bunny.rs > "$work/src/provision/bunny.rs"
require_failed_test dns_requires_exact_comment_target_and_ledger_id --test bunny_provider
sed 's/includeCertificate=true/includeCertificate=false/' src/provision/bunny.rs > "$work/src/provision/bunny.rs"
require_failed_test base64_certificate_from_pullzone_enables_verified_cleanup_and_force_ssl --test bunny_provider
sed 's/"ForceSSL": true/"ForceSSL": false/g' src/provision/bunny.rs > "$work/src/provision/bunny.rs"
require_failed_test base64_certificate_from_pullzone_enables_verified_cleanup_and_force_ssl --test bunny_provider
cp src/provision/bunny.rs "$work/src/provision/bunny.rs"

sed 's/if grants.is_empty() {/if true {/' src/policy/mod.rs > "$work/src/policy/mod.rs"
require_failed_test one_approval_binds_all_permissions_and_rolls_back_conflicts --test grants
cp src/policy/mod.rs "$work/src/policy/mod.rs"

# Approval and access extension must authorize different effects for the same terms.
sed 's/"enrollment-access-extension"/"enrollment-grants"/' src/policy/mod.rs > "$work/src/policy/mod.rs"
require_failed_test one_extension_binds_the_ordered_batch_and_rolls_back_conflicts --test grants
cp src/policy/mod.rs "$work/src/policy/mod.rs"

sed 's/if spec.private_network {/if false {/' src/policy/store/grants.rs > "$work/src/policy/store/grants.rs"
require_failed_test initial_permissions_reject_private_origins_ranges_and_reserved_names --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

sed 's/if ports.contains(\&port)/if !ports.is_empty()/' src/config.rs > "$work/src/config.rs"
require_failed_test public_ports_are_exact_separate_and_opt_in --test config
cp src/config.rs "$work/src/config.rs"

sed 's/self.packets == 0 || size > self.bytes/self.packets == 0/' src/api/server/udp_listener.rs > "$work/src/api/server/udp_listener.rs"
require_failed_test api::server::udp_listener::public_udp_limits_packets_and_bytes_per_peer --lib
cp src/api/server/udp_listener.rs "$work/src/api/server/udp_listener.rs"

sed 's/if key != \&self.key {/if false {/' src/lib.rs > "$work/src/lib.rs"
require_failed_test tests::confirmation_binds_device_protocol_ports_lifetime_and_target --lib
cp src/lib.rs "$work/src/lib.rs"

sed 's/if failure == DiscoveryFailure::AuthoritativeNxDomain {/if true {/' \
  src/discovery.rs > "$work/src/discovery.rs"
require_failed_test fallback_is_permitted_only_for_authoritative_nxdomain --test discovery
cp src/discovery.rs "$work/src/discovery.rs"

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

sed 's/if !descriptor.host_key.verify(payload, &signature) {/if false {/' \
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
sed 's/key.verify_strict(message, &Ed25519Signature::from_bytes(ed_sig_bytes))/ed25519_dalek::Verifier::verify(\&key, message, \&Ed25519Signature::from_bytes(ed_sig_bytes))/' \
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

# A03 owner access witnesses. Start from pristine sources.
rm -rf "$work/src"
cp -R src "$work/"

# A consumed challenge is deleted before verification: neither a replayed proof nor
# a retry after a failed ceremony can succeed.
sed 's/"DELETE FROM owner_challenges WHERE id = ?1"/"DELETE FROM owner_challenges WHERE id = ?1 AND 0"/' \
  src/owner/service.rs > "$work/src/owner/service.rs"
require_failed_test challenge_is_single_use_even_after_success --test owner
cp src/owner/service.rs "$work/src/owner/service.rs"

# Owner proofs are purpose separated: a proof for another purpose never verifies.
sed 's/push_bytes(&mut m, scope.purpose.tag());/push_bytes(\&mut m, b"");/' \
  src/owner/proof.rs > "$work/src/owner/proof.rs"
require_failed_test owner_key_proof_for_another_purpose_is_rejected --test owner
cp src/owner/proof.rs "$work/src/owner/proof.rs"

# The request Origin must equal the management origin exactly.
sed 's/if presented != rp.origin() {/if false {/' \
  src/owner/session.rs > "$work/src/owner/session.rs"
require_failed_test management_origin_must_match_exactly --test owner
cp src/owner/session.rs "$work/src/owner/session.rs"

# The WebAuthn ceremony origin must equal the management origin exactly.
sed 's/if origin != rp.origin {/if false {/' \
  src/owner/webauthn.rs > "$work/src/owner/webauthn.rs"
require_failed_test ceremony_origin_rp_id_type_and_context_must_match_exactly --test owner
cp src/owner/webauthn.rs "$work/src/owner/webauthn.rs"

# Passkeys require user verification.
sed 's/if flags & FLAG_UV == 0 {/if false {/' \
  src/owner/webauthn.rs > "$work/src/owner/webauthn.rs"
require_failed_test user_verification_and_presence_are_required --test owner
cp src/owner/webauthn.rs "$work/src/owner/webauthn.rs"

# Writes require the session's own CSRF token.
sed 's/if !csrf_ok {/if false {/' src/owner/service.rs > "$work/src/owner/service.rs"
require_failed_test writes_require_the_sessions_own_csrf_token --test owner
cp src/owner/service.rs "$work/src/owner/service.rs"

# A signature counter that does not advance is rejected.
sed 's/if !counter_advances(stored, count) {/if false {/' \
  src/owner/service.rs > "$work/src/owner/service.rs"
require_failed_test signature_counter_must_advance_unless_the_authenticator_has_none --test owner
cp src/owner/service.rs "$work/src/owner/service.rs"

# Revoking a passkey ends its sessions in the same transaction (schema trigger).
sed 's/DELETE FROM owner_sessions WHERE credential = NEW.id;/SELECT 1;/' \
  src/store/v2.sql > "$work/src/store/v2.sql"
require_failed_test revoked_credential_cannot_sign_in_and_its_sessions_end --test owner
cp src/store/v2.sql "$work/src/store/v2.sql"

# A03 review witnesses. Failure events are capped on their own: pruning never removes
# success or state-change history.
sed "s/WHERE event LIKE 'failed:%' AND seq <= (/WHERE seq <= (/" \
  src/owner/service.rs > "$work/src/owner/service.rs"
require_failed_test audit_failures_cannot_erase_success_history --test owner
cp src/owner/service.rs "$work/src/owner/service.rs"

# Unknown or expired ceremonies are counted in memory, never written to the audit log.
sed 's/self.unknown_ceremonies.fetch_add(1, Ordering::Relaxed);/audit(conn, now, "failed:unknown-ceremony", None, None, None, None)?;/' \
  src/owner/service.rs > "$work/src/owner/service.rs"
require_failed_test audit_failures_cannot_erase_success_history --test owner
cp src/owner/service.rs "$work/src/owner/service.rs"

# A full unbound challenge pool refuses new challenges instead of evicting.
sed 's/if pending >= MAX_UNBOUND_CHALLENGES {/if false {/' \
  src/owner/service.rs > "$work/src/owner/service.rs"
require_failed_test challenges_expire_and_unbound_ones_are_bounded --test owner
cp src/owner/service.rs "$work/src/owner/service.rs"

# Each purpose has its own pool: a sign-in flood cannot block recovery.
sed 's/WHERE session IS NULL AND purpose = ?1/WHERE session IS NULL AND ?1 = ?1/' \
  src/owner/service.rs > "$work/src/owner/service.rs"
require_failed_test challenges_expire_and_unbound_ones_are_bounded --test owner
cp src/owner/service.rs "$work/src/owner/service.rs"

# A registration ceremony is finished only in the session that opened it.
sed 's/if challenge.session != session.map(|s| \*s.id()) {/if false {/' \
  src/owner/service.rs > "$work/src/owner/service.rs"
require_failed_test registration_ceremony_is_bound_to_the_commands_session --test owner
cp src/owner/service.rs "$work/src/owner/service.rs"

# Only a RemovePasskey command removes a passkey.
sed 's/if command.action() != OwnerAction::RemovePasskey {/if false {/' \
  src/owner/service.rs > "$work/src/owner/service.rs"
require_failed_test stale_revisions_are_rejected --test owner
cp src/owner/service.rs "$work/src/owner/service.rs"

# authenticatorData must end after its attested data and extensions.
sed 's/if !rest.is_empty() {/if false {/' \
  src/owner/webauthn.rs > "$work/src/owner/webauthn.rs"
require_failed_test authenticator_data_with_trailing_bytes_is_rejected --test owner
cp src/owner/webauthn.rs "$work/src/owner/webauthn.rs"

# An ES256 COSE key must name the P-256 curve.
sed 's/(Some(2), Some(COSE_ES256), Some(1))/(Some(2), Some(COSE_ES256), Some(_))/' \
  src/owner/webauthn.rs > "$work/src/owner/webauthn.rs"
require_failed_test cose_key_curve_must_match_the_algorithm --test owner
cp src/owner/webauthn.rs "$work/src/owner/webauthn.rs"

# clientDataJSON may continue only with further members and must end with its brace.
sed 's/if !(rest == "}" ||/if false \&\& (rest == "}" ||/' \
  src/owner/webauthn.rs > "$work/src/owner/webauthn.rs"
require_failed_test client_data_json_must_end_after_its_members --test owner
cp src/owner/webauthn.rs "$work/src/owner/webauthn.rs"

# Schema triggers: counters never decrease and revocation is terminal.
sed "s/SELECT RAISE(ABORT, 'signature counter must not decrease');/SELECT 1;/" \
  src/store/v2.sql > "$work/src/store/v2.sql"
require_failed_test schema_keeps_counters_monotonic_and_revocation_terminal --test owner
cp src/store/v2.sql "$work/src/store/v2.sql"

sed "s/SELECT RAISE(ABORT, 'credential revocation is terminal');/SELECT 1;/" \
  src/store/v2.sql > "$work/src/store/v2.sql"
require_failed_test schema_keeps_counters_monotonic_and_revocation_terminal --test owner
cp src/store/v2.sql "$work/src/store/v2.sql"

# The store takes SQLite's exclusive locking mode only inside its EXCLUSIVE opening
# transaction; a waiting opener in exclusive mode keeps a SHARED lock that stops the
# current writer from committing, so concurrent first starts could all time out.
sed 's/PRAGMA synchronous = FULL;"/PRAGMA locking_mode = EXCLUSIVE; PRAGMA synchronous = FULL;"/' \
  src/store/mod.rs > "$work/src/store/mod.rs"
require_failed_test waiting_opener_does_not_block_the_current_writer_from_committing --test enrollment
cp src/store/mod.rs "$work/src/store/mod.rs"

# A04 grant and route approval witnesses. Start from pristine sources.
rm -rf "$work/src"
cp -R src "$work/"

# The transactional status check: a revoked enrollment, grant or request never
# authorizes a later session issuance or provisioning callback.
sed "s/\"r.status = 'approved' AND g.status = 'active' AND e.status = 'active'\"/\"1\"/" \
  src/policy/store/mod.rs > "$work/src/policy/store/mod.rs"
require_failed_test revocation_wins_against_delayed_confirmation_session_issuance_and_provisioning --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# An owner command authorizes only its own action (role confusion).
sed 's/if command.action() != action {/if false {/' \
  src/policy/store/mod.rs > "$work/src/policy/store/mod.rs"
require_failed_test owner_actions_cannot_stand_in_for_each_other --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# A passkey revoked after verification no longer authorizes a mutation.
sed 's/if !command.signer_is_active(tx).map_err(owner_error)? {/if false {/' \
  src/policy/store/mod.rs > "$work/src/policy/store/mod.rs"
require_failed_test a_passkey_revoked_after_verification_cannot_change_policy --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# A confirmation binds the exact request digest (target substitution).
sed 's/if command.subject() != subject {/if false {/' \
  src/policy/store/mod.rs > "$work/src/policy/store/mod.rs"
require_failed_test a_confirmation_binds_exactly_one_request --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# The expected revision must be current (compare-and-set).
sed 's/if command.expected_revision() != revision {/if false {/' \
  src/policy/store/mod.rs > "$work/src/policy/store/mod.rs"
require_failed_test stale_revisions_are_rejected_for_every_owner_mutation --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# Overlapping grants are refused by the store and, independently, by the schema.
# Both the early check and schema error translation use this scope predicate.
sed 's/(existing, proposed) => existing.overlaps(proposed)/(existing, proposed) => false/' \
  src/policy/store/grants.rs > "$work/src/policy/store/grants.rs"
require_failed_test overlapping_grants_are_rejected_across_enrollments --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

sed "s/SELECT RAISE(ABORT, 'overlapping grant');/SELECT 1;/" \
  src/store/v7.sql > "$work/src/store/v7.sql"
require_failed_test overlapping_grants_are_rejected_across_enrollments --test grants
cp src/store/v7.sql "$work/src/store/v7.sql"

# Grants per enrollment are bounded. The store witness removes both its check and
# its naming of the schema refusal.
sed 's/if held >= MAX_GRANTS as usize {/if false {/' \
  src/policy/store/grants.rs > "$work/src/policy/store/grants.rs"
sed 's/^        >= MAX_GRANTS as usize$/        > usize::MAX - 1/' \
  src/policy/store/requests.rs > "$work/src/policy/store/requests.rs"
require_failed_test grants_per_enrollment_are_bounded --test grants
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"

# Management names, the apex and infrastructure ports are never granted.
sed 's/^        reserved.check(&self.scope)$/        Ok(())/' \
  src/policy/mod.rs > "$work/src/policy/mod.rs"
require_failed_test grant_terms_are_bounded_exact_and_never_cover_reserved_bindings --test grants
cp src/policy/mod.rs "$work/src/policy/mod.rs"

# A private-network destination needs request consent and a permitting grant.
sed 's/(AddressClass::Private, false) => return Err(PolicyError::PrivateNetworkConsent),/(AddressClass::Private, false) => {}/' \
  src/policy/mod.rs > "$work/src/policy/mod.rs"
require_failed_test private_network_destinations_need_consent_and_a_permitting_grant --test grants
cp src/policy/mod.rs "$work/src/policy/mod.rs"

sed 's/if spec.private_network \&\& !grant.spec.private_network {/if false {/' \
  src/policy/store/requests.rs > "$work/src/policy/store/requests.rs"
require_failed_test private_network_destinations_need_consent_and_a_permitting_grant --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# Open requests per grant are bounded by its quota.
sed 's/if open >= grant.spec.quota {/if false {/' \
  src/policy/store/requests.rs > "$work/src/policy/store/requests.rs"
require_failed_test quotas_bound_open_requests_under_contention --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# A replayed operation with changed contents is a conflict, never a substitution.
sed 's/if raw.intent != \*intent.as_bytes() {/if false {/' \
  src/policy/store/requests.rs > "$work/src/policy/store/requests.rs"
require_failed_test replayed_operations_are_idempotent_and_reject_changed_targets --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# Only the enrollment's own key may request or release its routes.
sed 's/if e.device != \*device {/if false {/' \
  src/policy/store/mod.rs > "$work/src/policy/store/mod.rs"
require_failed_test a_device_cannot_act_on_another_enrollment --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# An authorization ends exclusively at its expiry, even before a write sweeps it.
sed 's/if now >= view.expires_at || now >= from_sql(grant_expires)? {/if false {/' \
  src/policy/store/mod.rs > "$work/src/policy/store/mod.rs"
require_failed_test expiry_is_exclusive_and_time_cannot_revive_anything --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# Schema: route request terminal states, grant cascade and revocation work queue.
sed "s/SELECT RAISE(ABORT, 'route request state is terminal');/SELECT 1;/" \
  src/store/v3.sql > "$work/src/store/v3.sql"
require_failed_test schema_enforces_terminal_states_and_immutable_terms --test grants
cp src/store/v3.sql "$work/src/store/v3.sql"

sed "s/WHERE grant_id = NEW.id AND status IN ('awaiting', 'approved');/WHERE 0;/" \
  src/store/v3.sql > "$work/src/store/v3.sql"
require_failed_test revoking_a_grant_ends_only_its_own_requests --test grants
cp src/store/v3.sql "$work/src/store/v3.sql"

sed "s/SELECT 'disconnect', NEW.id, NULL, NEW.revision WHERE OLD.status = 'active';/SELECT 'disconnect', NEW.id, NULL, NEW.revision WHERE 0;/" \
  src/store/v3.sql > "$work/src/store/v3.sql"
require_failed_test revocation_wins_against_delayed_confirmation_session_issuance_and_provisioning --test grants
cp src/store/v3.sql "$work/src/store/v3.sql"

# A04 review witnesses.

# A presented decision whose terms differ from the stored ones is refused.
sed 's/if !current.same_terms(authorization) {/if false {/' \
  src/policy/store/mod.rs > "$work/src/policy/store/mod.rs"
require_failed_test policy::store::tests::a_substituted_decision_fails_the_recheck --lib
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# Cloud metadata inside a private range is never routable.
sed 's/IpAddr::V6(v6) if DENIED_V6.contains(&v6) =>/IpAddr::V6(v6) if false =>/' \
  src/policy/mod.rs > "$work/src/policy/mod.rs"
require_failed_test private_network_destinations_need_consent_and_a_permitting_grant --test grants
cp src/policy/mod.rs "$work/src/policy/mod.rs"

# IPv6 scope IDs and flow labels are refused, not stored.
sed 's/(v6.scope_id() != 0 || v6.flowinfo() != 0)/false/' \
  src/policy/mod.rs > "$work/src/policy/mod.rs"
require_failed_test private_network_destinations_need_consent_and_a_permitting_grant --test grants
cp src/policy/mod.rs "$work/src/policy/mod.rs"

# A confirmation must arrive within the confirmation window.
sed 's/Some((now + CONFIRMATION_WINDOW).min(expires_at))/Some(expires_at)/' \
  src/policy/store/requests.rs > "$work/src/policy/store/requests.rs"
require_failed_test a_long_route_must_be_confirmed_within_the_confirmation_window --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# A clock reading far beyond the durable high-water mark is refused.
sed 's/if now > high.saturating_add(MAX_CLOCK_JUMP as i64) {/if false {/' \
  src/policy/store/mod.rs > "$work/src/policy/store/mod.rs"
require_failed_test a_wrong_clock_cannot_end_policy_or_purge_history --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# Retention is measured from the previous high-water mark, never a fresh jump.
sed 's/            high.min(now)$/            now/' \
  src/policy/store/mod.rs > "$work/src/policy/store/mod.rs"
require_failed_test a_wrong_clock_cannot_end_policy_or_purge_history --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# Device audit is capped per enrollment.
sed 's/AND enrollment = ?2 AND seq <= (/AND seq <= (/' \
  src/policy/store/mod.rs > "$work/src/policy/store/mod.rs"
require_failed_test device_audit_is_capped_per_enrollment --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# Pending cleanup work pushes back on the device causing it.
sed 's/if backlog >= MAX_PENDING_CLEANUP {/if false {/' \
  src/policy/store/requests.rs > "$work/src/policy/store/requests.rs"
require_failed_test ended_requests_and_cleanup_work_stay_bounded --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# Ended requests per enrollment are bounded.
sed 's/LIMIT -1 OFFSET ?2)/LIMIT 0 OFFSET ?2)/' \
  src/policy/store/mod.rs > "$work/src/policy/store/mod.rs"
require_failed_test ended_requests_and_cleanup_work_stay_bounded --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# Ended requests are purged after retention.
sed 's/         AND expires_at < ?1$/         AND 0 AND ?1/' \
  src/policy/store/mod.rs > "$work/src/policy/store/mod.rs"
require_failed_test ended_requests_are_purged_after_retention --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# A stored request is verified against its digest on every read.
sed 's/if view.compute_digest() != view.digest {/if false {/' \
  src/policy/store/requests.rs > "$work/src/policy/store/requests.rs"
require_failed_test a_tampered_stored_request_is_refused_on_read --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# Revoking a revoked enrollment changes and audits nothing.
sed 's/if e.status == "revoked" {/if false {/' \
  src/policy/store/grants.rs > "$work/src/policy/store/grants.rs"
require_failed_test session_issuance_checks_the_enrollment_inside_its_transaction --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# Granted web names lie inside the configured zone.
sed 's/if !name.is_under(&self.zone) {/if false {/' \
  src/policy/mod.rs > "$work/src/policy/mod.rs"
require_failed_test grant_terms_are_bounded_exact_and_never_cover_reserved_bindings --test grants
cp src/policy/mod.rs "$work/src/policy/mod.rs"

# One open request per public hostname, enforced by the schema.
sed 's/CREATE UNIQUE INDEX route_requests_open_hostname/CREATE INDEX route_requests_open_hostname/' \
  src/store/v3.sql > "$work/src/store/v3.sql"
require_failed_test schema_enforces_limits_protocols_and_unique_open_bindings --test grants
cp src/store/v3.sql "$work/src/store/v3.sql"

# One open request per protocol and public port, enforced by the schema.
sed 's/CREATE UNIQUE INDEX route_requests_open_port/CREATE INDEX route_requests_open_port/' \
  src/store/v3.sql > "$work/src/store/v3.sql"
require_failed_test schema_enforces_limits_protocols_and_unique_open_bindings --test grants
cp src/store/v3.sql "$work/src/store/v3.sql"

# A05 authenticated session witnesses. Start from pristine sources.
rm -rf "$work/src"
cp -R src "$work/"

# The host verifies the device proof before anything else is decided.
sed 's/if !device.verify(&device_proof_message(&transcript), &presented_signature) {/if false {/' \
  src/session/handshake.rs > "$work/src/session/handshake.rs"
require_failed_test bad_proofs_are_refused_before_any_enrollment_status_is_revealed --test sessions
cp src/session/handshake.rs "$work/src/session/handshake.rs"

# A proof must arrive before its challenge expires (read deadline and check).
sed -e 's/(Instant::now() + phase_timeout).min(challenge_deadline),/Instant::now() + phase_timeout,/' \
  -e 's/if Instant::now() >= challenge_deadline {/if false {/' \
  src/session/handshake.rs > "$work/src/session/handshake.rs"
require_failed_test a_proof_after_the_challenge_expired_is_refused --test sessions
cp src/session/handshake.rs "$work/src/session/handshake.rs"

# The connector accepts only an admission signed by the host key it pinned.
sed 's/if !signed_by_host {/if false {/' \
  src/session/handshake.rs > "$work/src/session/handshake.rs"
require_failed_test connector_verifies_order_session_and_admission_signature --test sessions
cp src/session/handshake.rs "$work/src/session/handshake.rs"

# The proof is bound to this connection's TLS channel binding.
sed 's/    m.extend_from_slice(t.binding.as_bytes());//' \
  src/session/mod.rs > "$work/src/session/mod.rs"
require_failed_test a_proof_replayed_on_another_connection_fails_even_with_repeated_nonces --test sessions
cp src/session/mod.rs "$work/src/session/mod.rs"

# Only a transport loss before the challenge may fall back to another transport.
sed 's/matches!(self, Self::Unreachable)/true/' \
  src/session/mod.rs > "$work/src/session/mod.rs"
require_failed_test retry_and_fallback_follow_the_failure_kind_and_backoff_is_bounded --test sessions
cp src/session/mod.rs "$work/src/session/mod.rs"

# Issuance runs the final active-device check inside its transaction.
sed 's/                other => other?,/                _ => 1,/' \
  src/session/store.rs > "$work/src/session/store.rs"
require_failed_test unknown_foreign_pending_and_revoked_enrollments_are_refused_with_typed_reasons --test sessions
cp src/session/store.rs "$work/src/session/store.rs"

# Activation makes the new generation current, so the older cannot bind.
sed 's/        slot.current.advance(self.generation);//' \
  src/session/owner.rs > "$work/src/session/owner.rs"
require_failed_test out_of_order_completion_and_late_release_never_displace_the_newer_session --test sessions
cp src/session/owner.rs "$work/src/session/owner.rs"

# A late release of a replaced session never removes its successor (generation
# comparison).
sed 's/.is_some_and(|active| active.generation == self.generation)/.is_some()/' \
  src/session/owner.rs > "$work/src/session/owner.rs"
require_failed_test out_of_order_completion_and_late_release_never_displace_the_newer_session --test sessions
cp src/session/owner.rs "$work/src/session/owner.rs"

# Revocation work cancels the live session with Revoked.
sed 's/slot.cancel_all(CloseReason::Revoked, &mut released);/std::mem::forget(slot);/' \
  src/session/owner.rs > "$work/src/session/owner.rs"
require_failed_test revocation_closes_the_live_session_and_acknowledges_its_work --test sessions
cp src/session/owner.rs "$work/src/session/owner.rs"

# A session cancelled (revoked) during its handshake cannot be bound.
sed 's/if let Some(reason) = admitted.cancel.reason() {/if let Some(reason) = None::<CloseReason> {/' \
  src/quic/conn.rs > "$work/src/quic/conn.rs"
require_failed_test revocation_during_the_handshake_wins --test sessions
cp src/quic/conn.rs "$work/src/quic/conn.rs"

# Pending connections are capped per peer.
sed 's/if \*count >= self.max {/if false {/' \
  src/session/peers.rs > "$work/src/session/peers.rs"
require_failed_test per_peer_pending_cap_refuses_excess_and_frees_on_bind_or_drop --test sessions
cp src/session/peers.rs "$work/src/session/peers.rs"

# A05 review: shutdown fences issuance and activation under the slots lock.
sed 's/if state.closed {/if false {/;s/if lock(&self.slots).closed {/if false {/' \
  src/session/owner.rs > "$work/src/session/owner.rs"
require_failed_test shutdown_fences_issuance_and_activation --test sessions
require_failed_test shutdown_fences_an_issuance_blocked_in_the_store --test sessions
cp src/session/owner.rs "$work/src/session/owner.rs"

# A05 review: concurrent disconnect drains cannot acknowledge before cleanup settles.
sed 's/let _drain = self.disconnect_drain.lock().await;/let _drain = ();/' \
  src/session/owner.rs > "$work/src/session/owner.rs"
require_failed_test overlapping_disconnect_drains_wait_for_the_first_acknowledgement --test sessions
cp src/session/owner.rs "$work/src/session/owner.rs"

# A pending session that drops unbound leaves the live one in place.
sed 's/let removed = slot.pending.remove(&self.generation);/let removed = slot.active.take();/' \
  src/session/owner.rs > "$work/src/session/owner.rs"
require_failed_test a_newer_handshake_that_never_binds_leaves_the_live_session_in_place --test sessions
cp src/session/owner.rs "$work/src/session/owner.rs"

# The host installs a session only after the connector confirmed the admission.
sed '/Phase 4: the connector confirms/,/^        }$/d' \
  src/session/handshake.rs > "$work/src/session/handshake.rs"
require_failed_test a_newer_handshake_that_never_binds_leaves_the_live_session_in_place --test sessions
cp src/session/handshake.rs "$work/src/session/handshake.rs"

# Shutdown reports only its own cleanup timeouts.
sed 's/                blocked += 1;/                blocked = self.blocked_cleanups();/' \
  src/session/owner.rs > "$work/src/session/owner.rs"
require_failed_test shutdown_counts_only_its_own_blocked_cleanups --test sessions
cp src/session/owner.rs "$work/src/session/owner.rs"

# An expired approval window is terminal, not "pending".
sed 's/PolicyError::Expired => HandshakeError::ApprovalExpired,/PolicyError::Expired => HandshakeError::PendingApproval,/' \
  src/session/handshake.rs > "$work/src/session/handshake.rs"
require_failed_test unknown_foreign_pending_and_revoked_enrollments_are_refused_with_typed_reasons --test sessions
cp src/session/handshake.rs "$work/src/session/handshake.rs"

# One peer cannot hold every global pending slot.
sed 's/PeerLimiter::new(options.max_pending_per_peer)/PeerLimiter::new(u32::MAX)/' \
  src/quic/endpoint.rs > "$work/src/quic/endpoint.rs"
require_failed_test one_peer_cannot_exhaust_the_global_pending_slots --test sessions
cp src/quic/endpoint.rs "$work/src/quic/endpoint.rs"

# The v4 triggers keep the durable generation from moving back or being deleted.
sed 's/^WHEN NEW.high_water <= OLD.high_water$/WHEN 0/' \
  src/store/v4.sql > "$work/src/store/v4.sql"
require_failed_test the_durable_generation_never_moves_back_or_disappears --test sessions
cp src/store/v4.sql "$work/src/store/v4.sql"

sed "s/    SELECT RAISE(ABORT, 'session generation cannot be deleted');/    SELECT 1;/" \
  src/store/v4.sql > "$work/src/store/v4.sql"
require_failed_test the_durable_generation_never_moves_back_or_disappears --test sessions
cp src/store/v4.sql "$work/src/store/v4.sql"

# R03 witnesses start from pristine sources.
rm -rf "$work/src"
cp -R src "$work/"

# R03 WSS fallback witnesses. Fallback happens only for an unavailable transport.
sed 's/(Err(FailureClass::TransportUnavailable), Identity::Valid) => Selection::Wss,/(Err(_), Identity::Valid) => Selection::Wss,/' \
  src/wss/select.rs > "$work/src/wss/select.rs"
require_failed_test fallback_is_selected_only_for_transport_unavailability_with_a_valid_identity --test wss
cp src/wss/select.rs "$work/src/wss/select.rs"

# The queue cap, not only max_streams_per_session, bounds the WSS stream count.
sed 's/\.min(by_queue - 2)/.min(by_queue + 62)/' \
  src/wss/mod.rs > "$work/src/wss/mod.rs"
require_failed_test the_queue_cap_bounds_the_stream_count --test wss
cp src/wss/mod.rs "$work/src/wss/mod.rs"

# accept itself must refuse a stale generation.
sed 's|self.shared.live()?; // accept-live|();|' \
  src/wss/conn.rs > "$work/src/wss/conn.rs"
require_failed_test accept_refuses_peer_streams_once_the_generation_is_stale --test wss
cp src/wss/conn.rs "$work/src/wss/conn.rs"

# A replaced session must be closed by its watcher, not left to stream.
sed 's/if !shared.current.is_current(shared.generation) {/if false {/' \
  src/wss/conn.rs > "$work/src/wss/conn.rs"
require_failed_test a_superseded_session_closes_promptly_and_delivers_nothing_more --test wss
cp src/wss/conn.rs "$work/src/wss/conn.rs"

# An admission is bound to the connection (and session) it was issued for.
sed 's/if self.binding(admitted.session) != admitted.channel_binding {/if false {/' \
  src/wss/conn.rs > "$work/src/wss/conn.rs"
require_failed_test admission_from_another_connection_or_session_is_rejected --test wss
cp src/wss/conn.rs "$work/src/wss/conn.rs"

# Before admission the peer may open only the control stream.
sed 's/if \*seen {/if false {/' \
  src/wss/conn.rs > "$work/src/wss/conn.rs"
require_failed_test pre_bind_peers_get_one_control_stream_and_nothing_else --test wss
cp src/wss/conn.rs "$work/src/wss/conn.rs"

# A text frame is a protocol violation; only binary messages carry data.
awk '{
  if (index($0, "Message::Text(_) => {") > 0) {
    sub(/Message::Text\(_\) => \{/, "Message::Text(_) => continue,")
    print
    print "                        Message::Frame(_) if false => {"
  } else {
    print
  }
}' src/wss/io.rs > "$work/src/wss/io.rs"
require_failed_test text_frames_are_rejected_and_binary_frames_are_not --test wss
cp src/wss/io.rs "$work/src/wss/io.rs"

# The library enforces the maximum message and frame size.
sed 's/\.max_message_size(Some(MAX_MESSAGE_BYTES))/.max_message_size(None)/; s/\.max_frame_size(Some(MAX_MESSAGE_BYTES))/.max_frame_size(None)/' \
  src/wss/endpoint.rs > "$work/src/wss/endpoint.rs"
require_failed_test oversized_and_malformed_messages_are_rejected --test wss
cp src/wss/endpoint.rs "$work/src/wss/endpoint.rs"

# A pending WSS connection holds its handshake slot until bound or dropped.
sed 's/slot: Some(slot),/slot: None,/' src/wss/endpoint.rs > "$work/src/wss/endpoint.rs"
require_failed_test pending_connections_hold_a_slot_until_bound_or_dropped --test wss
cp src/wss/endpoint.rs "$work/src/wss/endpoint.rs"

# R03 review fixes.
# A QUIC peer's close reason decides the fallback: only Unavailable may select WSS.
sed 's/QuicError::PeerClosed(reason) | QuicError::Cancelled(reason) => classify_reason(\*reason),/QuicError::PeerClosed(_) | QuicError::Cancelled(_) => FailureClass::TransportUnavailable,/' \
  src/wss/select.rs > "$work/src/wss/select.rs"
require_failed_test a_peer_close_reason_decides_the_class_and_only_unavailable_falls_back --test wss
cp src/wss/select.rs "$work/src/wss/select.rs"

# R02 must carry the host's close reason out of the QUIC error.
sed 's/QuicError::PeerClosed(reason_from_code(close.error_code.into_inner()))/QuicError::Closed/' \
  src/quic/endpoint.rs > "$work/src/quic/endpoint.rs"
require_failed_test a_quic_host_close_with_a_decision_never_selects_the_fallback --test wss
cp src/quic/endpoint.rs "$work/src/quic/endpoint.rs"

# A reset never follows a partly written frame (the marker would read as payload).
sed 's/&& !partial/\&\& true/' \
  src/wss/stream.rs > "$work/src/wss/stream.rs"
require_failed_test a_reset_in_the_middle_of_a_frame_injects_no_bytes --test wss
cp src/wss/stream.rs "$work/src/wss/stream.rs"

# shutdown after a reset is an error, not a clean finish.
sed '/fn poll_shutdown/,/^    }/ s/if let Some(reason) = this.local_reset {/if let Some(reason) = this.local_reset.filter(|_| false) {/' \
  src/wss/stream.rs > "$work/src/wss/stream.rs"
require_failed_test shutdown_and_flush_after_a_reset_are_errors --test wss
cp src/wss/stream.rs "$work/src/wss/stream.rs"

# A Yamux end without END is a reset, never a clean end of stream.
sed '/ended without END/{n;s/return Poll::Ready(Err(this.fail_read(this.terminal())));/this.read_end = Some(ReadEnd::Eof); return Poll::Ready(Ok(()));/;}' \
  src/wss/stream.rs > "$work/src/wss/stream.rs"
require_failed_test wss::stream::tests::a_yamux_end_without_the_end_frame_is_a_reset_not_a_clean_end --lib
cp src/wss/stream.rs "$work/src/wss/stream.rs"

# DATA frames carry 1..=MAX_CHUNK bytes.
sed 's/TAG_DATA if (1..=MAX_CHUNK).contains/TAG_DATA if (0..=MAX_CHUNK + 1).contains/' \
  src/wss/stream.rs > "$work/src/wss/stream.rs"
require_failed_test wss::stream::tests::data_frames_must_carry_between_one_and_max_chunk_bytes --lib
cp src/wss/stream.rs "$work/src/wss/stream.rs"

# Only the origin-form request target is upgraded.
sed 's/if uri.scheme().is_some() || uri.authority().is_some() {/if false {/' \
  src/wss/endpoint.rs > "$work/src/wss/endpoint.rs"
require_failed_test only_the_origin_form_target_with_one_host_and_no_query_is_upgraded --test wss
cp src/wss/endpoint.rs "$work/src/wss/endpoint.rs"

# The WebSocket library must refuse unmasked client frames.
sed 's/\.accept_unmasked_frames(false)/.accept_unmasked_frames(true)/' \
  src/wss/endpoint.rs > "$work/src/wss/endpoint.rs"
require_failed_test unmasked_client_frames_are_a_protocol_violation --test wss
cp src/wss/endpoint.rs "$work/src/wss/endpoint.rs"

# A closing listener aborts its in-flight handshakes.
sed 's/handshakes.spawn(async move {/tokio::spawn(async move {/' \
  src/wss/endpoint.rs > "$work/src/wss/endpoint.rs"
require_failed_test a_closed_listener_delivers_no_connection_that_finished_late --test wss
cp src/wss/endpoint.rs "$work/src/wss/endpoint.rs"

# A client refuses any peer stream before it is admitted.
sed 's/seen: role == Role::Client,/seen: false,/' \
  src/wss/conn.rs > "$work/src/wss/conn.rs"
require_failed_test the_client_pending_phase_refuses_any_peer_stream --test wss
cp src/wss/conn.rs "$work/src/wss/conn.rs"

# A negotiated cap the queue cap cannot carry is refused at bind.
sed 's/if negotiated_streams > self.plan.streams {/if false {/' \
  src/wss/conn.rs > "$work/src/wss/conn.rs"
require_failed_test a_negotiated_cap_above_what_the_queue_cap_carries_is_refused_at_bind --test wss
cp src/wss/conn.rs "$work/src/wss/conn.rs"

# The connection-wide window ceiling is the queue cap.
sed 's/set_max_connection_receive_window(Some(self.window))/set_max_connection_receive_window(Some(self.window * 16))/' \
  src/wss/mod.rs > "$work/src/wss/mod.rs"
require_failed_test wss::tests::yamux_enforces_the_configured_receive_credit_ceiling --lib
cp src/wss/mod.rs "$work/src/wss/mod.rs"

# R03/A05. A QUIC decision cannot be retried through another transport.
sed 's/if error.permits_fallback() {/if true {/' src/wss/select.rs > "$work/src/wss/select.rs"
require_failed_test post_quic_wss_fallback_requires_the_a05_handshake_permission --test wss
cp src/wss/select.rs "$work/src/wss/select.rs"

# A session ID by itself cannot bind a proof to its inner TLS connection.
sed 's/hash.update(self.exporter.as_slice());/hash.update([0u8; 32]);/' src/wss/conn.rs > "$work/src/wss/conn.rs"
require_failed_test client_and_server_derive_the_same_binding_and_no_other --test wss
cp src/wss/conn.rs "$work/src/wss/conn.rs"

# The pending replacement must activate before checking its new generation.
sed 's/if let Err(reason) = commit() {/if let Err(reason) = Ok::<(), CloseReason>(()) {/' src/wss/conn.rs > "$work/src/wss/conn.rs"
require_failed_test authenticated_wss_with_distinct_certificates_replaces_quic_only_after_binding --test sessions
cp src/wss/conn.rs "$work/src/wss/conn.rs"

# A06 resource cleanup must be confirmed before a binding enters quarantine.
sed 's/if !resources_removed {/if false {/' src/routes.rs > "$work/src/routes.rs"
require_failed_test temporary_lease_expiry_fences_route_and_quarantines_binding_until_cleanup --test grants
cp src/routes.rs "$work/src/routes.rs"

# R04 rejects the exact expiry boundary before connecting to an origin.
sed 's/authorization.expires_at() <= now/authorization.expires_at() < now/' src/tcp.rs > "$work/src/tcp.rs"
require_failed_test target_requires_a_live_exact_tcp_authorization --test tcp
cp src/tcp.rs "$work/src/tcp.rs"

# WSS control traffic also consumes the pre-authentication input budget.
sed 's/disarm.begin_inner_tls();/disarm.disarm();/' src/wss/endpoint.rs > "$work/src/wss/endpoint.rs"
require_failed_test inner_tls_counts_control_frames_against_its_aggregate_budget --test wss
cp src/wss/endpoint.rs "$work/src/wss/endpoint.rs"

# A06 never activates a route before the local binding has been confirmed.
sed 's/ || !local_binding_confirmed ||/ ||/' src/routes.rs > "$work/src/routes.rs"
require_failed_test route_lease_requires_current_enrollment_session_and_verified_readiness --test sessions
cp src/routes.rs "$work/src/routes.rs"

# Retention must not remove requests still referenced by quarantined reservations.
sed 's/AND id NOT IN (SELECT request FROM route_reservations)//' src/policy/store/mod.rs > "$work/src/policy/store/mod.rs"
require_failed_test temporary_lease_expiry_fences_route_and_quarantines_binding_until_cleanup --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# Superseded handles cannot reserve even a previously unused binding.
sed 's/ || !session.is_current()//' src/routes.rs > "$work/src/routes.rs"
require_failed_test route_lease_requires_current_enrollment_session_and_verified_readiness --test sessions
cp src/routes.rs "$work/src/routes.rs"

# A07 peer aliases, independent quotas, saturation and the device-proof precheck.
sed 's/let peer = canonical_ip(peer);/let peer = peer;/' src/api/mod.rs > "$work/src/api/mod.rs"
require_failed_test api::tests::canonicalizes_mapped_ipv4_and_ipv6_prefixes --lib
sed 's/if \*used >= config.limit {/if false {/' src/api/mod.rs > "$work/src/api/mod.rs"
require_failed_test api::tests::each_purpose_has_an_independent_budget --lib
sed 's/if table.counts.len() >= config.capacity {/if false {/' src/api/mod.rs > "$work/src/api/mod.rs"
require_failed_test api::tests::full_table_denies_new_keys_without_eviction_then_reclaims_expired_entries --lib
sed 's/Purpose::FailedDeviceAuthentication, peer, now_ms, false/Purpose::FailedDeviceAuthentication, peer, now_ms, true/' src/api/mod.rs > "$work/src/api/mod.rs"
require_failed_test api::tests::authentication_precheck_is_free_but_rejects_exhausted_peers --lib
cp src/api/mod.rs "$work/src/api/mod.rs"

# Discovery must not answer for another hostname; local health probes reject foreign hostnames.
sed 's/if hosts.next().map(|h| h.as_bytes()) != Some(site.host.as_bytes())/if { let _ = hosts.next(); false }/' src/api/server.rs > "$work/src/api/server.rs"
require_failed_test discovery_is_signed_persistent_and_management_only --test control
sed 's/host.parse::<std::net::IpAddr>().is_ok()/true/' src/api/server.rs > "$work/src/api/server.rs"
require_failed_test discovery_is_signed_persistent_and_management_only --test control
cp src/api/server.rs "$work/src/api/server.rs"

sed 's/if admission != Admission::Allowed {/if false {/' src/api/server/enrollment.rs > "$work/src/api/server/enrollment.rs"
require_failed_test discovery_is_signed_persistent_and_management_only --test control
cp src/api/server/enrollment.rs "$work/src/api/server/enrollment.rs"

sed 's/pin.as_ref().map(|d| \&d.host_key)/None/' src/client/mod.rs > "$work/src/client/mod.rs"
require_failed_test client::tests::pairing_requires_tls_confirmation_and_persistent_host_identity --lib
sed 's/if !confirm(origin, \&host_fingerprint(host)) {/if false {/' src/client/mod.rs > "$work/src/client/mod.rs"
require_failed_test client::tests::pairing_requires_tls_confirmation_and_persistent_host_identity --lib
cp src/client/mod.rs "$work/src/client/mod.rs"

sed 's/if !host.eq_ignore_ascii_case(\&route.public_host) {/if false {/' src/http_bridge.rs > "$work/src/http_bridge.rs"
require_failed_test malformed_or_mismatched_host_authorities_fail_before_origin_connect --test http_bridge
sed 's/name.starts_with("x-carrothole-")/false/' src/http_bridge.rs > "$work/src/http_bridge.rs"
require_failed_test streams_sse_and_preserves_application_headers_while_stripping_spoofing --test http_bridge
sed 's/ \&\& !route.websocket/ \&\& false/' src/http_bridge.rs > "$work/src/http_bridge.rs"
require_failed_test websocket_requires_an_explicit_route_and_valid_nonce --test http_bridge
cp src/http_bridge.rs "$work/src/http_bridge.rs"
sed 's/!= Some(self.accept.as_str())/== Some("never")/' src/http_bridge/websocket.rs > "$work/src/http_bridge/websocket.rs"
require_failed_test websocket_authenticates_the_upgrade_and_cancels_both_halves --test http_bridge
cp src/http_bridge/websocket.rs "$work/src/http_bridge/websocket.rs"

sed 's/if !datagrams_negotiated {/if false {/' src/udp.rs > "$work/src/udp.rs"
require_failed_test udp_requires_negotiated_datagrams --test udp
sed 's/if dispatch.generation != self.generation || self.cancel.is_cancelled() {/if self.cancel.is_cancelled() {/' src/udp.rs > "$work/src/udp.rs"
require_failed_test malformed_unknown_oversized_and_stale_packets_are_rejected --test udp
cp src/udp.rs "$work/src/udp.rs"

# Owner bootstrap cannot replace an existing credential set, even with a valid key.
sed 's/if revision != 0 {/if false {/' src/api/server/owner.rs > "$work/src/api/server/owner.rs"
require_failed_test dashboard::first_passkey_requires_offline_signature_and_cannot_replace_an_owner --test owner
cp src/api/server/owner.rs "$work/src/api/server/owner.rs"
sed 's/if input.subject != hex(subject.as_bytes())/if false/' src/client/bootstrap.rs > "$work/src/client/bootstrap.rs"
require_failed_test dashboard::first_passkey_requires_offline_signature_and_cannot_replace_an_owner --test owner
cp src/client/bootstrap.rs "$work/src/client/bootstrap.rs"
sed 's/s.next == token \&\& s.filter == query.status/s.next == token/' src/api/server/devices/mod.rs > "$work/src/api/server/devices/mod.rs"
require_failed_test api::server::devices::tests::snapshots_are_immutable_query_bound_and_single_use --lib
cp src/api/server/devices/mod.rs "$work/src/api/server/devices/mod.rs"
cp src/api/server/devices/commands.rs "$work/src/api/server/devices/commands.rs"
cp src/api/server/devices/serialize.rs "$work/src/api/server/devices/serialize.rs"

# Grant requests must bind the actual terms to the challenged digest.
sed 's/if subject != expected_subject {/if false {/' src/api/server/devices/commands.rs > "$work/src/api/server/devices/commands.rs"
require_failed_test dashboard::passkey_dashboard_requires_session_csrf_and_fresh_device_proof --test owner
cp src/api/server/devices/mod.rs "$work/src/api/server/devices/mod.rs"
cp src/api/server/devices/commands.rs "$work/src/api/server/devices/commands.rs"
cp src/api/server/devices/serialize.rs "$work/src/api/server/devices/serialize.rs"

# A cancelled HTTP request cannot release a still-running database job.
sed 's/let _permit = permit;/drop(permit);/' src/api/server.rs > "$work/src/api/server.rs"
require_failed_test api::server::tests::database_keeps_capacity_until_cancelled_work_finishes --lib
cp src/api/server.rs "$work/src/api/server.rs"

# Status must recheck the pinned host and the saved device binding.
sed 's/Some(\&pin.host_key)/None/' src/client/status.rs > "$work/src/client/status.rs"
require_failed_test client::tests::pairing_requires_tls_confirmation_and_persistent_host_identity --lib
sed 's/if record.device != hex(key.public_key().as_bytes()) {/if false {/' src/client/status.rs > "$work/src/client/status.rs"
require_failed_test client::tests::pairing_requires_tls_confirmation_and_persistent_host_identity --lib
cp src/client/status.rs "$work/src/client/status.rs"

# A stale Pong cannot establish readiness.
sed 's/if n == nonce =>/if true =>/' src/session/heartbeat.rs > "$work/src/session/heartbeat.rs"
require_failed_test session::heartbeat::tests::rejects_stale_reply_and_wrong_direction --lib
cp src/session/heartbeat.rs "$work/src/session/heartbeat.rs"

# Direct transport keys must remain private.
sed 's/metadata.mode() \& 0o077 != 0/false/' src/api/server.rs > "$work/src/api/server.rs"
require_failed_test api::server::tests::private_der_requires_owner_only_regular_files --lib
cp src/api/server.rs "$work/src/api/server.rs"

# Denial requires a distinct signed action and remains distinguishable from release.
sed 's/OwnerAction::DenyRequest/OwnerAction::ConfirmRequest/' src/policy/store/requests.rs > "$work/src/policy/store/requests.rs"
require_failed_test owner_denial_is_terminal_and_advances_the_current_enrollment_revision --test grants
sed 's/if self.denied {/if false {/' src/policy/store/requests.rs > "$work/src/policy/store/requests.rs"
require_failed_test owner_denial_is_terminal_and_advances_the_current_enrollment_revision --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# A page token cannot follow the owner to another device.
sed 's/s.enrollment == enrollment/true/' src/api/server/devices/mod.rs > "$work/src/api/server/devices/mod.rs"
require_failed_test dashboard::route_request_dashboard_is_enrollment_scoped_and_decisions_need_fresh_proofs --test owner
cp src/api/server/devices/mod.rs "$work/src/api/server/devices/mod.rs"
cp src/api/server/devices/commands.rs "$work/src/api/server/devices/commands.rs"
cp src/api/server/devices/serialize.rs "$work/src/api/server/devices/serialize.rs"

# C03: local peer ownership and request boundary.
sed 's/if Some(actual) != expected {/if false {/' src/client/ipc.rs > "$work/src/client/ipc.rs"
require_failed_test client::ipc::unix_ipc::tests::rejects_other_and_unknown_users --lib
sed 's/if md.mode() \& 0o077 != 0 {/if false {/' src/client/ipc.rs > "$work/src/client/ipc.rs"
require_failed_test client::ipc::unix_ipc::tests::private_socket_ownership_survives_replacement --lib
cp src/client/ipc.rs "$work/src/client/ipc.rs"
sed 's/if body.len() > 4096 {/if false {/' src/client/commands.rs > "$work/src/client/commands.rs"
require_failed_test client::commands::tests::enforces_stream_limit_before_decode --lib
sed 's/private_network: private_ip.is_some(),/private_network: true,/' src/client/commands.rs > "$work/src/client/commands.rs"
require_failed_test client::commands::tests::scoped_requests_never_take_an_origin_or_identity --lib
cp src/client/commands.rs "$work/src/client/commands.rs"

# TCP streams cannot switch bindings or outlive their local registration.
sed 's/if entry.public != public {/if false {/' src/client/relay.rs > "$work/src/client/relay.rs"
require_failed_test client::relay::tests::tcp_origin_is_fixed_by_the_local_request --lib
sed 's/if [*]entry[.]expires[.]borrow() <= now {/if false {/' src/client/relay.rs > "$work/src/client/relay.rs"
require_failed_test client::relay::tests::tcp_origin_is_fixed_by_the_local_request --lib
cp src/client/relay.rs "$work/src/client/relay.rs"

# HTTP must never cross protocol boundaries or select another service port.
sed 's/if entry[.]udp || entry[.]hostname[.]is_some() != http {/if false {/' src/client/relay.rs > "$work/src/client/relay.rs"
require_failed_test client::relay::tests::tcp_origin_is_fixed_by_the_local_request --lib
sed 's/if http \&\& port != 80 {/if false {/' src/client/relay.rs > "$work/src/client/relay.rs"
require_failed_test client::relay::tests::preamble_requires_magic_and_a_nonzero_binding --lib
sed 's/if now >= [*]entry[.]expires[.]borrow() || now >= expires {/if now >= expires {/' src/client/relay.rs > "$work/src/client/relay.rs"
require_failed_test client::relay::tests::renewal_extends_an_existing_stream_and_never_resurrects_it --lib
cp src/client/relay.rs "$work/src/client/relay.rs"

# Explicit start consumes only the same unexpired local request.
sed 's/if RequestId::parse(expected) != Some(id) {/if false {/' src/client/commands.rs > "$work/src/client/commands.rs"
require_failed_test client::commands::tests::only_a_matching_explicit_start_uses_a_saved_intent --lib
sed 's/route.matches_binding(binding)).then_some(route)/true).then_some(route)/' src/client/commands.rs > "$work/src/client/commands.rs"
require_failed_test client::commands::tests::only_a_matching_explicit_start_uses_a_saved_intent --lib
sed 's/route.until > now \&\& route.matches_binding(binding)/route.until >= now \&\& route.matches_binding(binding)/' src/client/commands.rs > "$work/src/client/commands.rs"
require_failed_test client::commands::tests::only_a_matching_explicit_start_uses_a_saved_intent --lib
cp src/client/commands.rs "$work/src/client/commands.rs"

# Session restoration must reject duplicate companion cookies.
sed 's/if found.is_some() {/if false {/' src/api/server/owner.rs > "$work/src/api/server/owner.rs"
require_failed_test dashboard::passkey_dashboard_requires_session_csrf_and_fresh_device_proof --test owner
cp src/api/server/owner.rs "$work/src/api/server/owner.rs"

# Replacing the transport certificate must invalidate the host signature.
sed 's/if !pin.verify(\&message, &signature) {/if false {/' src/identity/quic_discovery.rs > "$work/src/identity/quic_discovery.rs"
require_failed_test identity::quic_discovery::tests::swapping_certificate_or_descriptor_is_rejected --lib
cp src/identity/quic_discovery.rs "$work/src/identity/quic_discovery.rs"

sed 's/self.application_listen.ip().is_loopback() || self.public_http/true/' src/config.rs > "$work/src/config.rs"
require_failed_test public_http_requires_explicit_opt_in --test config
cp src/config.rs "$work/src/config.rs"

sed '/|| req.headers().contains_key(header::ORIGIN)/d' src/wss/host_adapter.rs > "$work/src/wss/host_adapter.rs"
require_failed_test wss::host_adapter::tests::only_exact_non_browser_upgrades_are_accepted --lib
cp src/wss/host_adapter.rs "$work/src/wss/host_adapter.rs"

# Advertising the generic QUIC stream limit must break the WSS integration.
sed 's/crate::wss::effective_stream_cap(limits).map_err(|_| HandshakeError::Protocol)/Ok(limits.max_streams_per_session())/' src/session/handshake.rs > "$work/src/session/handshake.rs"
require_failed_test client::tests::paired_device_uses_signed_ephemeral_bundle_for_wss_sessions --lib
cp src/session/handshake.rs "$work/src/session/handshake.rs"

# Recovery must move a released HTTP reservation into quarantine.
sed 's/store.complete_route_cleanup(item.seq, now, true)?;/store.complete_policy_work(item.seq)?;/' src/api/server/application.rs > "$work/src/api/server/application.rs"
require_failed_test client::tests::paired_device_uses_signed_ephemeral_bundle_for_wss_sessions --lib
cp src/api/server/application.rs "$work/src/api/server/application.rs"

# Reject oversized wire frames on both sides of an admitted QUIC session.
sed 's/data.len() > MAX - HEADER/data.len() > MAX/' src/udp/wire.rs > "$work/src/udp/wire.rs"
require_failed_test udp::wire::tests::bounded_udp_envelope_rejects_malformed_associations --lib
sed 's/HEADER\.\.=MAX/HEADER..=usize::MAX/' src/udp/wire.rs > "$work/src/udp/wire.rs"
require_failed_test udp::wire::tests::bounded_udp_envelope_rejects_malformed_associations --lib
cp src/udp/wire.rs "$work/src/udp/wire.rs"

# A durable provisioning intent needs both a signature and current authority.
sed '/signed.verify(host_key)?;/d' src/provision/mod.rs > "$work/src/provision/mod.rs"
require_failed_test rejects_forgery_and_idempotency_key_reuse_with_changed_contents --test provision
sed 's/if !authority.current(intent).map_err(|_| Error::Storage)? {/if false {/' src/provision/mod.rs > "$work/src/provision/mod.rs"
require_failed_test authorization_is_rechecked_before_writes_and_stale_work_stops --test provision
cp src/provision/mod.rs "$work/src/provision/mod.rs"

# Provisioning polls and snapshots bind both identities, freshness and the nonce.
sed 's/if now.abs_diff(poll.issued) > 30/if false/' \
  src/provision/snapshot.rs > "$work/src/provision/snapshot.rs"
require_failed_test provision::snapshot::tests::poll_requires_fresh_worker_signature_and_pinned_host --lib
sed 's/|| !worker_key.verify(/|| false \&\& !worker_key.verify(/' \
  src/provision/snapshot.rs > "$work/src/provision/snapshot.rs"
require_failed_test provision::snapshot::tests::poll_requires_fresh_worker_signature_and_pinned_host --lib
sed 's/\[SNAPSHOT, nonce\].concat()/[SNAPSHOT, \&nonce.map(|_| 0)].concat()/' \
  src/provision/snapshot.rs > "$work/src/provision/snapshot.rs"
require_failed_test provision::snapshot::tests::poll_requires_fresh_worker_signature_and_pinned_host --lib
cp src/provision/snapshot.rs "$work/src/provision/snapshot.rs"

sed 's/ || used.contains_key(\&nonce)//' \
  src/api/server/provision.rs > "$work/src/api/server/provision.rs"
require_failed_test api::server::provision::tests::replay_is_refused_even_inside_clock_window --lib

# Persisted reservations alone cannot make signed provisioning work actionable.
sed 's/if !activity.serving(/if false \&\& !activity.serving(/' \
  src/api/server/provision.rs > "$work/src/api/server/provision.rs"
require_failed_test api::server::provision::tests::only_a_live_dynamic_route_in_the_current_zone_is_publishable --lib
sed 's/b.lease_expires_at>?1/b.lease_expires_at>0/' \
  src/api/server/provision.rs > "$work/src/api/server/provision.rs"
require_failed_test api::server::provision::tests::only_a_live_dynamic_route_in_the_current_zone_is_publishable --lib
sed 's/g.hostname=?2/?2 IS NOT NULL/' \
  src/api/server/provision.rs > "$work/src/api/server/provision.rs"
require_failed_test api::server::provision::tests::only_a_live_dynamic_route_in_the_current_zone_is_publishable --lib
sed 's/ AND g.dynamic_http=1//' \
  src/api/server/provision.rs > "$work/src/api/server/provision.rs"
require_failed_test api::server::provision::tests::only_a_live_dynamic_route_in_the_current_zone_is_publishable --lib
cp src/api/server/provision.rs "$work/src/api/server/provision.rs"

# The worker must compare current signed contents, and bound the HTTP reply.
sed 's/current.contains(expected)/current.iter().any(|entry| entry.intent.id == expected.intent.id)/' \
  src/bin/carrothole-provision.rs > "$work/src/bin/carrothole-provision.rs"
require_failed_test unix_app::tests::authority_requires_the_exact_signed_intent --bin carrothole-provision
sed 's/(body.len() <= MAX_SNAPSHOT_BYTES).then_some(body.len())/Some(body.len())/' \
  src/bin/carrothole-provision.rs > "$work/src/bin/carrothole-provision.rs"
require_failed_test unix_app::tests::snapshot_response_must_be_http_200_and_bounded --bin carrothole-provision
sed 's/ || meta.mode() \& 0o7777 != 0o600//' \
  src/bin/carrothole-provision.rs > "$work/src/bin/carrothole-provision.rs"
require_failed_test unix_app::tests::identity_read_rejects_non_private_linked_and_malformed_files --bin carrothole-provision
cp src/bin/carrothole-provision.rs "$work/src/bin/carrothole-provision.rs"

# Discovery cannot authorize private access or prune on a failed listing.
sed 's/!private_granted/false/g' src/controllers/mod.rs > "$work/src/controllers/mod.rs"
require_failed_test private_route_requires_both_consent_and_external_grant --test controllers
sed 's/let mut prune_safe = snapshot.authoritative();/let mut prune_safe = true;/' src/controllers/mod.rs > "$work/src/controllers/mod.rs"
require_failed_test partial_and_unavailable_discovery_never_delete_and_complete_empty_does --test controllers
cp src/controllers/mod.rs "$work/src/controllers/mod.rs"

sed 's/|expected| expected != zone/|_| false/' src/client/commands.rs > "$work/src/client/commands.rs"
require_failed_test client::commands::tests::controller_zone_must_match_the_actual_host --lib
cp src/client/commands.rs "$work/src/client/commands.rs"

sed 's/|h| h.as_str() != Some(host)/|_| false/' src/controllers/kubernetes.rs > "$work/src/controllers/kubernetes.rs"
require_failed_test gateway_constraints_cannot_be_ignored_when_translating_routes --test controllers
sed 's/"--namespace", ns/"--namespace", "foreign"/' src/controllers/kubernetes.rs > "$work/src/controllers/kubernetes.rs"
require_failed_test controllers::kubernetes::tests::discovery_reads_only_configured_namespaces_and_rejects_foreign_results --lib
cp src/controllers/kubernetes.rs "$work/src/controllers/kubernetes.rs"

sed 's/if matches!(cmd, Command::QueryV1 { .. }) {/if true {/' src/client/commands.rs > "$work/src/client/commands.rs"
require_failed_test client::commands::tests::only_explicitly_busy_status_reads_are_retried --lib
cp src/client/commands.rs "$work/src/client/commands.rs"

# Trusted HTTP approval binds fresh passkey authority, the deployment zone and all limits.
sed 's/if !matches!(command.signer(), CommandSigner::Passkey(_)) {/if false {/' \
  src/policy/store/grants.rs > "$work/src/policy/store/grants.rs"
require_failed_test trusted_http_needs_a_fresh_passkey_over_the_exact_terms_and_transition --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"
sed 's/if reserved.trusted_http_zone() != Some(\&self.zone) {/if false {/' \
  src/policy/mod.rs > "$work/src/policy/mod.rs"
require_failed_test trusted_http_needs_a_fresh_passkey_over_the_exact_terms_and_transition --test grants
cp src/policy/mod.rs "$work/src/policy/mod.rs"
sed 's/canonical\[32\.\.\].copy_from_slice(grant.as_bytes());/canonical[32..].fill(0);/' \
  src/policy/mod.rs > "$work/src/policy/mod.rs"
require_failed_test trusted_http_needs_a_fresh_passkey_over_the_exact_terms_and_transition --test grants
cp src/policy/mod.rs "$work/src/policy/mod.rs"
sed 's/"enrollment-trusted-http-extension"/"enrollment-trusted-http"/' \
  src/policy/mod.rs > "$work/src/policy/mod.rs"
require_failed_test trusted_http_approval_digest_matches_the_dashboard_vectors --test grants
cp src/policy/mod.rs "$work/src/policy/mod.rs"

# A trusted grant can claim one exact eligible hostname and cannot override exact grants.
sed 's/single_label_below(name, zone).ok_or(PolicyError::OutsideZone)?/name.as_str()/' \
  src/policy/mod.rs > "$work/src/policy/mod.rs"
require_failed_test trusted_http_requests_are_exact_temporary_loopback_and_respect_ownership --test grants
cp src/policy/mod.rs "$work/src/policy/mod.rs"
sed 's/if protected_http_label(label) {/if false {/' \
  src/policy/mod.rs > "$work/src/policy/mod.rs"
require_failed_test trusted_http_requests_are_exact_temporary_loopback_and_respect_ownership --test grants
cp src/policy/mod.rs "$work/src/policy/mod.rs"
sed 's/if foreign_grant {/if false {/' \
  src/policy/store/grants.rs > "$work/src/policy/store/grants.rs"
require_failed_test trusted_http_requests_are_exact_temporary_loopback_and_respect_ownership --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"
sed 's/\&\& trusted_http_name_in_use(conn, enrollment, name)?/\&\& false/' \
  src/policy/store/grants.rs > "$work/src/policy/store/grants.rs"
require_failed_test trusted_http_requests_are_exact_temporary_loopback_and_respect_ownership --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"
sed 's/\.filter(|g| !matches!(g.spec.scope, GrantScope::HttpDynamic(_)))/.filter(|_| true)/' \
  src/policy/store/requests.rs > "$work/src/policy/store/requests.rs"
require_failed_test trusted_http_needs_a_fresh_passkey_over_the_exact_terms_and_transition --test grants
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"

# Invalid controller discovery cannot be treated as authoritative.
sed 's/if !valid_scale || !valid_deploy {/if !valid_scale \&\& !valid_deploy {/' src/controllers/compose.rs > "$work/src/controllers/compose.rs"
require_failed_test compose_invalid_service_and_replica_settings_are_never_authoritative --test controllers
cp src/controllers/compose.rs "$work/src/controllers/compose.rs"
sed 's/!allowed_namespaces.contains(scoped_name)/(!allowed_namespaces.contains(scoped_name) \&\& false)/' src/controllers/kubernetes.rs > "$work/src/controllers/kubernetes.rs"
require_failed_test discovery_rejects_malformed_or_ambiguous_snapshot_identities --test controllers
cp src/controllers/kubernetes.rs "$work/src/controllers/kubernetes.rs"

# A replacement pairing cannot inherit a prior connector's destinations.
sed 's/saved.owner != journal.owner/false/' src/client/commands/journal.rs > "$work/src/client/commands/journal.rs"
require_failed_test client::commands::journal::tests::journal_requires_matching_pairing_private_file_and_explicit_start --lib
cp src/client/commands/journal.rs "$work/src/client/commands/journal.rs"

# Store contention cannot extend a worker beyond the freshness window.
sed 's/now.duration_since(self.0) < POLICY_FRESHNESS/true/' src/api/server/listener.rs > "$work/src/api/server/listener.rs"
require_failed_test api::server::listener::tests::sustained_contention_or_confirmed_denial_ends_the_route --lib
cp src/api/server/listener.rs "$work/src/api/server/listener.rs"

# Private controller origins require independent local and host checks.
sed 's/private_grants.get(key) == Some(&command.route)/private_grants.contains_key(key)/' src/controllers/mod.rs > "$work/src/controllers/mod.rs"
require_failed_test private_allowlist_requires_exact_resource_protocol_endpoint_and_destination --test controllers
cp src/controllers/mod.rs "$work/src/controllers/mod.rs"
sed 's/Some(ip) if ip.is_private() => ip,/Some(ip) if true => ip,/' src/api/server/listener.rs > "$work/src/api/server/listener.rs"
require_failed_test api::server::listener::tests::attachment_rejects_non_rfc1918_explicit_addresses_even_if_stored --lib
cp src/api/server/listener.rs "$work/src/api/server/listener.rs"
sed 's/[*]stored == request_destination(SocketAddr::from((ip, local.get())))/stored.address().port() == request_destination(SocketAddr::from((ip, local.get()))).address().port()/' src/api/server/listener.rs > "$work/src/api/server/listener.rs"
require_failed_test api::server::listener::tests::attachment_matches_the_exact_granted_address_port_and_protocol --lib
cp src/api/server/listener.rs "$work/src/api/server/listener.rs"
sed 's/if private_ip.is_some_and(|ip| !ip.is_private()) {/if false {/' src/client/relay.rs > "$work/src/client/relay.rs"
require_failed_test client::relay::tests::connector_addresses_require_rfc1918_opt_in_for_every_protocol --lib
cp src/client/relay.rs "$work/src/client/relay.rs"
sed 's/source == SocketAddr::V4(local) && size <= MAX - HEADER/size <= MAX - HEADER/' src/client/udp_relay.rs > "$work/src/client/udp_relay.rs"
require_failed_test client::udp_relay::tests::only_replies_from_the_registered_udp_origin_are_forwarded --lib
cp src/client/udp_relay.rs "$work/src/client/udp_relay.rs"
sed 's/!address.is_private() || !persistent || !exact/!address.is_private() || !persistent/' src/client/commands.rs > "$work/src/client/commands.rs"
require_failed_test client::commands::tests::private_commands_require_exact_persistent_rfc1918_routes --lib
cp src/client/commands.rs "$work/src/client/commands.rs"

sed 's/ \&\& r.source.checked_private_ip() == Some(None)//' src/client/commands/journal.rs > "$work/src/client/commands/journal.rs"
require_failed_test client::commands::journal::tests::journal_requires_matching_pairing_private_file_and_explicit_start --lib
cp src/client/commands/journal.rs "$work/src/client/commands/journal.rs"
sed 's/meta.mode() \& 0o7777 != 0o600/false/' src/controllers/mod.rs > "$work/src/controllers/mod.rs"
require_failed_test private_allowlist_file_requires_private_regular_file_and_exact_entries --test controllers
cp src/controllers/mod.rs "$work/src/controllers/mod.rs"

# Kubernetes status updates cannot target a stale resource version or a foreign class.
sed '/"op":"test","path":"\/metadata\/resourceVersion","value":version/d' src/controllers/status.rs > "$work/src/controllers/status.rs"
require_failed_test controllers::status::tests::pins_status_write_to_observed_route_and_preserves_other_parents --lib
cp src/controllers/status.rs "$work/src/controllers/status.rs"
sed 's/== Some(controllers::status::CONTROLLER_NAME)/!= None/' src/bin/carrothole-controller.rs > "$work/src/bin/carrothole-controller.rs"
require_failed_test tests::status_requires_our_class_and_only_patches_status --bin carrothole-controller
cp src/bin/carrothole-controller.rs "$work/src/bin/carrothole-controller.rs"

# Busy never grants more time. Only started persistent bindings may reattach.
sed 's/Some(Reply::BusyV1) => {}/Some(Reply::BusyV1) => registry.forget(\&id),/' src/client/commands.rs > "$work/src/client/commands.rs"
require_failed_test client::commands::tests::busy_renewal_never_extends_a_lease_and_refusal_cancels_it --lib
sed 's/r.resume \&\& r.retry_at <= now/r.retry_at <= now/' src/client/commands.rs > "$work/src/client/commands.rs"
require_failed_test client::commands::tests::restore_retries_only_inactive_started_routes_before_expiry --lib
cp src/client/commands.rs "$work/src/client/commands.rs"

# Kubernetes policy withdrawal stops only current withdrawn routes and clears status.
sed 's/\*generation >= old\.revision/true/' src/controllers/mod.rs > "$work/src/controllers/mod.rs"
require_failed_test authoritative_policy_withdrawal_stops_only_the_current_route --test controllers
sed 's/\&\& (prune_safe || revoked(key))/\&\& prune_safe/' src/controllers/mod.rs > "$work/src/controllers/mod.rs"
require_failed_test authoritative_policy_withdrawal_stops_only_the_current_route --test controllers
sed 's/if old_host == new_host/if true/' src/controllers/mod.rs > "$work/src/controllers/mod.rs"
require_failed_test controller_replaces_persistent_http_route_atomically_and_retains_on_refusal --test controllers
cp src/controllers/mod.rs "$work/src/controllers/mod.rs"
sed 's/for (key, revision) in withdrawn {/for (key, revision) in withdrawn.iter().take(0) {/' src/controllers/status.rs > "$work/src/controllers/status.rs"
require_failed_test controllers::status::tests::withdrawal_replaces_programmed_status_only_after_removal --lib
cp src/controllers/status.rs "$work/src/controllers/status.rs"
sed 's/rustix::process::geteuid().as_raw()/u32::MAX/' src/fs_private.rs > "$work/src/fs_private.rs"
require_failed_test identity::keyfile::tests::effective_identity_matches_the_kernel_file_owner --lib
cp src/fs_private.rs "$work/src/fs_private.rs"

# Atomic persistent HTTP route replacement requires schema v8, automatic grant, and exact staged target.
sed 's/WHEN NEW.request <> OLD.request AND NOT (/WHEN 0 AND NOT (/' src/store/v8.sql > "$work/src/store/v8.sql"
require_failed_test schema_v8_blocks_unauthorized_reservation_transfers --test grants
cp src/store/v8.sql "$work/src/store/v8.sql"
sed 's/if grant.spec.consent != Consent::Automatic {/if false {/' src/policy/store/requests.rs > "$work/src/policy/store/requests.rs"
require_failed_test atomic_http_route_replacement_swaps_reservation_and_preserves_old_route_on_refusal --test sessions
sed 's/if spec.private_network \&\& !grant.spec.private_network {/if false {/' src/policy/store/requests.rs > "$work/src/policy/store/requests.rs"
require_failed_test atomic_http_route_replacement_swaps_reservation_and_preserves_old_route_on_refusal --test sessions
cp src/policy/store/mod.rs "$work/src/policy/store/mod.rs"
cp src/policy/store/grants.rs "$work/src/policy/store/grants.rs"
cp src/policy/store/requests.rs "$work/src/policy/store/requests.rs"
cp src/policy/store/queries.rs "$work/src/policy/store/queries.rs"
sed 's/\&\& entry.local == local/\&\& true/' src/api/server/listener.rs > "$work/src/api/server/listener.rs"
require_failed_test api::server::listener::tests::staged_replacement_is_single_use_exact_and_bounded --lib
cp src/api/server/listener.rs "$work/src/api/server/listener.rs"


# Post-quantum hybrid TLS 1.3 key exchange and dual Ed25519 + ML-DSA-65 verification.
sed 's/&pq_kx::X25519_MLKEM768,//' src/tls_config/mod.rs > "$work/src/tls_config/mod.rs"
require_failed_test tls_config::pq_kx::tests::tls13_negotiates_hybrid_x25519_mlkem768_by_default --lib
cp src/tls_config/mod.rs "$work/src/tls_config/mod.rs"
sed 's/ed_ok && mldsa_ok/mldsa_ok/' src/identity/mod.rs > "$work/src/identity/mod.rs"
require_failed_test identity::tests::hybrid_signature_requires_both_ed25519_and_mldsa65 --lib
sed 's/ed_ok && mldsa_ok/ed_ok/' src/identity/mod.rs > "$work/src/identity/mod.rs"
require_failed_test identity::tests::hybrid_signature_requires_both_ed25519_and_mldsa65 --lib
cp src/identity/mod.rs "$work/src/identity/mod.rs"

# O02: a skipped or removed witness must not pass silently.
declared=$(grep -c '^require_failed_test ' "$0")
[ "$rejected" -ge 238 ] && [ "$rejected" -eq "$declared" ] || {
  echo "Expected $declared mutation witnesses (at least 238), ran $rejected" >&2
  exit 1
}

if [ "${CARROTHOLE_SKIP_SUBCHECKS:-0}" != 1 ]; then
  sh scripts/check-delivery.sh
fi
