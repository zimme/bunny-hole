# RFC 0002: First owner passkey and dashboard access

Implemented. Supplements the [management contract](control.openapi.yaml).

## Trust boundary

The owner runs `carrothole owner-init` on a private device (Linux, macOS arm64, or Windows
amd64), which defaults to `$XDG_CONFIG_HOME/carrothole` (`~/.config/carrothole` on Unix;
override with `CARROTHOLE_STATE_DIR`). The command prints only the 64-hex SHA-256 commitment
(`OwnerKeyCommitment`) to the hybrid `Ed25519 + ML-DSA-65` offline owner key. Configure
that public commitment as `CARROTHOLE_OWNER_PUBLIC_KEY` on the host. Keep the
entire `offline-owner` directory on the owner device and back it up privately. Its
signing seed must never enter a browser, agent conversation, deployment, or log. A host
restart with a changed owner key revokes existing owner sessions and passkeys. Do not
rotate this setting as a way to troubleshoot login.

Serve the management listener behind HTTPS with caching disabled and the exact Host
header preserved. The trusted operator records the host fingerprint from the host
startup log over an independent channel. The management origin must be trusted to serve
the dashboard code. An administrator with control of that origin can change the code the
browser runs.

## First registration

Open `https://carrothole.<domain>/` and expand **Register the first owner passkey**.
Create a challenge. In the private owner terminal run `carrothole owner-passkey`. Paste
the displayed single-line JSON into that interactive prompt. Verify the fingerprint
against the host startup log before confirming. Enter the returned one-use signature in
the dashboard and complete the browser passkey prompt. Keep the signature private. It
authorizes a registration ceremony. Sign in with the new passkey. An interrupted attempt
requires a new challenge.

The [offline signer](../../src/client/bootstrap.rs) reconstructs a command for
`passkey.register` only (tag `carrothole/owner-proof/v2`). It requires the digest of the
empty credential set at revision zero, the compact 64-hex host fingerprint digest
(`hostKey`), a 32-byte nonce, and a lifetime of at most five minutes. This keeps the
challenge JSON compact (~324 bytes) so it pastes cleanly in macOS and Linux interactive
terminals. Neither a recovery action nor an arbitrary byte string can be signed.

The bootstrap endpoints are distinct from session-authorized owner commands. Each uses
POST, exact Origin validation, a pre-authentication rate budget and no-store. None
accepts private key material. The [adapter](../../src/api/server/owner.rs) refuses all
three operations once the credential revision advances. Recovery after loss of the first
passkey still requires a separate private workflow.

| Path under `/api/v1/owner/passkeys` | Input                                                                     | Success                                                                                           |
| ----------------------------------- | ------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `/challenges`                       | Empty                                                                     | 200 with ceremony, compact 64-hex hostKey digest, subject, expectedRevision, nonce, expiresAt     |
| `/options`                          | ceremony and 7,143-char canonical base64url hybrid `OfflineOwnerProof`    | 200 with a fresh registration ceremony, challenge, rpId, userId, timeoutMs and excludeCredentials |
| `/finish`                           | Registration ceremony, credentialId, clientDataJSON and attestationObject | 204 after verified user presence and verification                                                 |

Ceremony IDs are opaque and single-use. The registration ceremony differs from the
offline proof ceremony. Binary WebAuthn fields use unpadded base64url. The browser
requests no identifying attestation. Invalid or consumed proofs cannot grant a session.

## Owner reads and commands

The dashboard signs in with a separate passkey assertion. A refresh or a new tab can
resume a session without a passkey for up to 15 minutes of inactivity and four hours
total. Sign-in sets two secure, host-only, HTTP-only cookies with strict same-site
policy. The second holds the session's random CSRF value. A POST without a request body
to `/api/v1/owner/sign-in/resume` verifies the exact origin and both cookies before
returning that value in a no-store response header. The dashboard keeps its copy in
memory. All mutations still require an explicit CSRF header. sign-out invalidates the session and expires both cookies. Each approval and revocation requires a new proof bound to
the action, object digest, current revision and session. The device label, key,
enrollment ID and verification phrase determine the digest. Approval can be
identity-only or include initial route grants in the same ceremony.

Every enrollment page authenticates again. A snapshot holds at most 1024 records. At
most eight unfinished snapshots are kept for one minute. A cursor is single-use and
bound to the status filter. The overview lists at most 100 reservations with persistent
bindings first and 20 recent owner events. No private target addresses or raw credential
values are returned. Durable state alone cannot establish that a connector is online. Each overview
reservation includes `serving` to indicate whether the host currently holds an active
forwarding worker and lease at snapshot time (without probing public reachability).

## Evidence

- [Owner tests](../../tests/owner.rs) use a synthetic authenticator against a real HTTP
  listener and SQLite, including replay, CSRF, activation, revocation and logout.
- [Browser digest test](../../tests/dashboard/digest.test.js) and
  [Rust digest test](../../src/owner/proof.rs) use a common command vector.
- [Snapshot tests](../../src/api/server/devices/mod.rs) check filter binding and replay.
- [Image check](../../scripts/check-image.sh) verifies asset delivery and listener
  isolation.
