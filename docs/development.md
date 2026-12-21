# Development

Use the pinned toolchain locally or run `sh scripts/rust-docker.sh 'cargo test --locked'`
with Docker. For an interactive checkout, run `sh .devcontainer/initialize.sh`,
`docker compose up --build --detach development` and
`docker compose exec --user vscode development bash`. Run `docker compose down` when finished.
The production smoke test uses a separate per-worktree project.

Rust builds the host and connector without Node or Deno. The host embeds the
browser's ES modules directly. Run the isolated JavaScript checks with Docker
from the checkout. CI uses Node 26.15.0 LTS for those checks only. They type-check
dashboard JSDoc with no emitted code and exercise the modules. The locked test
dependencies install with lifecycle scripts disabled.
The image check requires Docker Compose and curl on the host.

```sh
sh scripts/check-product.sh
sh scripts/check-javascript.sh
sh tests/check_release_test.sh
sh scripts/check-rust.sh
sh scripts/check-supply-chain.sh
sh scripts/check-image.sh
```

## Rust delivery contract

The Rust runtime is one crate, `carrothole`: a library plus four executables. A workspace
split waits for a dependency boundary that needs it. The toolchain is pinned in
`rust-toolchain.toml` to the CI container version (1.93.1 with clippy and rustfmt);
`scripts/check-delivery.sh` rejects drift.

| Executable              | Role                                                                                        |
| ----------------------- | ------------------------------------------------------------------------------------------- |
| `carrothole`            | CLI and connector. The local control daemon is a subcommand of this binary.                 |
| `carrothole-host`       | Host: management listener, application listener, SQLite policy, identity, and provisioning. |
| `carrothole-controller` | Declarative Docker Compose and Kubernetes Gateway API route reconciler.                     |
| `carrothole-provision`  | Optional isolated Unix provisioning worker (separate credential domain).                    |

**Supported targets.**

| Target | Built & verified in CI | Artifacts |
| --- | --- | --- |
| `x86_64-unknown-linux-gnu` | `rust`, `production-image` | `carrothole-host`, `carrothole`, `carrothole-controller`, `carrothole-linux-amd64.tar.gz`, host & connector images |
| `aarch64-unknown-linux-gnu` | `connector-arm64` | `carrothole-linux-arm64.tar.gz`, connector image (multi-arch index) |
| `aarch64-apple-darwin` | `cli-darwin-arm64` | `carrothole-darwin-arm64.tar.gz` (`carrothole`, `carrothole-controller`) |
| `x86_64-pc-windows-msvc` | `cli-windows-amd64` | `carrothole-windows-amd64.zip` (`carrothole.exe`) |

`carrothole-host` and `carrothole-provision` remain Unix/Linux host binaries; the Windows
build ships the `carrothole.exe` CLI and connector using Windows SID ACLs and
authenticated loopback TCP IPC (`127.0.0.1:0` with a constant-time token in `control.sock`).

**Configuration.** Typed in `src/config.rs`; behavior covered by `tests/config.rs`. No
required setting has a default, errors name a setting but never its value, and unknown
`CARROTHOLE_*` names are rejected. CI, development and project-name variables never
select behavior.

| Setting                         | Used by   | Rule                                                   |
| ------------------------------- | --------- | ------------------------------------------------------ |
| `CARROTHOLE_DOMAIN`             | host      | required lowercase DNS name, two or more labels        |
| `CARROTHOLE_STATE_DIR`          | both      | required absolute path                                 |
| `CARROTHOLE_MANAGEMENT_LISTEN`  | host      | required socket address                                |
| `CARROTHOLE_APPLICATION_LISTEN` | host      | required socket address, differs from management       |
| `CARROTHOLE_CONTROL_SOCKET`     | connector | optional absolute path, default `<state>/control.sock` |
| `CARROTHOLE_OWNER_PUBLIC_KEY`   | host      | required 64-hex SHA-256 commitment to the hybrid Ed25519 + ML-DSA-65 owner key |

**Local commands.** Without a local toolchain, run these in the pinned CI image.

```sh
cargo build --locked                  # build both executables
cargo test --locked                   # behavior tests
sh scripts/check-rust.sh              # format, lint, tests, mutation witnesses, delivery
sh scripts/check-delivery.sh          # clean locked build, lockfile and policy checks
```

`check-delivery.sh` builds a copy containing only tracked build inputs with a fresh
target directory, requires `--locked` to reject a missing `Cargo.lock`, rejects git,
path, patch and wildcard dependencies and build scripts, and rejects any reference to
a second runtime in Rust sources. Always pass `--locked`.

**Dependency and license inventory.** Add an entry here (crate, version, license,
enabled features, purpose) with each direct dependency. Default features are
disabled unless listed.

| Crate                    | Version | License                                            | Features                               | Purpose                                                                              |
| ------------------------ | ------- | -------------------------------------------------- | -------------------------------------- | ------------------------------------------------------------------------------------ |
| `rusqlite`               | 0.44.0  | MIT                                                | `bundled`                              | SQLite policy store, bundled SQLite 3.55.0                                           |
| `ed25519-dalek`          | 3.0.0   | BSD-3-Clause                                       | `zeroize`                              | Classical half of hybrid host/device/owner signatures                                |
| `ml-kem`                 | 0.3.8   | Apache-2.0 OR MIT                                  | `alloc`, `zeroize`                     | Pure-Rust FIPS 203 ML-KEM-768 for hybrid `X25519MLKEM768` TLS 1.3 key exchange       |
| `ml-dsa`                 | 0.1.3   | Apache-2.0 OR MIT                                  | `alloc`, `zeroize`                     | Pure-Rust FIPS 204 ML-DSA-65 post-quantum half of hybrid signatures                  |
| `libc`                   | 0.2.191 | MIT OR Apache-2.0                                  | none                                   | `O_NOFOLLOW`, `O_NONBLOCK`, `ELOOP` constants only (no unsafe)                       |
| `curve25519-dalek` (dev) | 5.1.0   | BSD-3-Clause                                       | none                                   | Test-only small-order-R signature vector                                             |
| `getrandom`              | 0.4.4   | MIT OR Apache-2.0                                  | none                                   | OS randomness for keys and enrollment IDs                                            |
| `sha2`                   | 0.11.3  | MIT OR Apache-2.0                                  | none                                   | Digests and verification phrase derivation                                           |
| `zeroize`                | 1.9.2   | Apache-2.0 OR MIT                                  | none                                   | Wipe key file buffers and seeds                                                      |
| `base64`                 | 0.22.1  | MIT OR Apache-2.0                                  | `std`                                  | Canonical WebAuthn binary field encoding                                             |
| `webpki-roots`           | 1.0.12  | CDLA-Permissive-2.0                                | none                                   | Public HTTPS trust anchors for CLI discovery and enrollment                          |
| `serde`                  | 1.0.230 | MIT OR Apache-2.0                                  | `std`, `derive`                        | Strict device request schemas                                                        |
| `serde_json`             | 1.0.157 | MIT OR Apache-2.0                                  | `std`                                  | Bounded JSON request and response encoding                                           |
| `hyper`                  | 1.13.1  | MIT                                                | `client`, `http1`, `server`            | HTTP/1 parsing and streaming on both sides                                           |
| `hyper-util`             | 0.1.22  | MIT                                                | `tokio`                                | Tokio socket adapter for Hyper                                                       |
| `http-body-util`         | 0.1.5   | MIT                                                | none                                   | Bounded discovery replies and stream adapters                                        |
| `http`                   | 1.6.0   | MIT OR Apache-2.0                                  | none                                   | Typed HTTP messages and headers                                                      |
| `bytes`                  | 1.12.2  | MIT                                                | none                                   | Shared immutable response bodies                                                     |
| `quinn`                  | 0.11.12 | MIT OR Apache-2.0                                  | `runtime-tokio`, `rustls-ring`         | QUIC listener and connector (`src/quic/`)                                            |
| `rustls`                 | 0.23.49 | Apache-2.0 OR ISC OR MIT                           | `ring`, `std`                          | TLS 1.3 only, explicit trust root, hybrid `X25519MLKEM768` with `ring` fallback      |
| `tokio`                  | 1.54.2  | MIT                                                | `rt`, `time`, `sync`, `net`, `io-util`, `macros`, `signal` | Async runtime, timers, channels, sockets, and signal handling    |
| `tokio` (dev)            | 1.54.2  | MIT                                                | adds `test-util`                       | `#[tokio::test]` and paused-time helpers in tests                                    |
| `rcgen`                  | 0.14.12 | MIT OR Apache-2.0                                  | `ring`                                 | Ephemeral self-signed TLS certificates                                               |
| `time`                   | 0.3.55  | MIT OR Apache-2.0                                  | `std`                                  | Certificate validity timestamps                                                      |
| `p256`                   | 0.14.0  | Apache-2.0 OR MIT                                  | `ecdsa`                                | ES256 owner passkey assertion verification (pure Rust)                               |
| `yamux`                  | 0.14.1  | MIT OR Apache-2.0                                  | none                                   | Stream multiplexing over one WebSocket (`src/wss/`); enforces window and stream caps |
| `tokio-tungstenite`      | 0.30.0  | MIT                                                | `handshake`                            | WebSocket upgrade and binary framing; message/frame size limits                      |
| `tokio-rustls`           | 0.26.6  | MIT OR Apache-2.0                                  | `ring`                                 | TLS 1.3 under the WebSocket; exporter for channel binding                            |
| `futures-util`           | 0.3.34  | MIT OR Apache-2.0                                  | `std`, `sink`, `io`                    | Sink/stream and futures-io adapters for yamux                                        |
| `rustix`                 | 1.1.6   | Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | `process`                             | Safe `geteuid()` for state directory ownership checks without procfs (macOS/Linux)   |

Transitive crates (`Cargo.lock`): `curve25519-dalek` (also direct in tests), `subtle`
(BSD-3-Clause); `libsqlite3-sys` (MIT, compiles the bundled SQLite C source with `cc`);
`ed25519`, `signature`, `digest`, `block-buffer`, `crypto-common`, `hybrid-array`,
`typenum`, `cpufeatures`, `cfg-if`, `bitflags`, `smallvec`, `fallible-iterator`,
`fallible-streaming-iterator`, and the build-only `rustc_version`, `semver`, `cc`,
`find-msvc-tools`, `shlex`, `pkg-config` and `vcpkg` (all MIT and/or Apache-2.0). The
descriptor and signed requests use hand-written canonical encoding in `src/identity/`.

QUIC transitive crates, all inside the existing `deny.toml` allowlist with no change:
`ring` 0.17.14 (`Apache-2.0 AND ISC`, both allowed; it compiles C and assembly with `cc`
and is the only native code beyond bundled SQLite), `untrusted` and `rustls-webpki`
(ISC), `rustls-pki-types`, `quinn-proto`, `quinn-udp`, `socket2`, `mio`, `bytes`,
`tracing`, `thiserror`, `rand`, `rustc-hash`, `slab`, `lru-slab`, `tinyvec`,
`pin-project-lite`, `once_cell` and a second `getrandom` 0.2 (MIT and/or Apache-2.0,
Zlib or MIT for `tinyvec`/`lru-slab`). Test-only: `rcgen` with `yasna`, `time` and their
small helper crates. `cargo deny` reports duplicate `getrandom` and `syn` versions as
warnings only. **TLS and QUIC review notes:** TLS 1.3 only (rustls `tls12` is off), no
system or webpki roots (a single configured trust root), no client certificates, no
tickets or 0-RTT. Hybrid post-quantum TLS 1.3 key exchange (`X25519MLKEM768`,
`0x11ec`) is implemented in pure Rust in `src/tls_config/pq_kx.rs` using `ml-kem` 0.3.8
and preferred by default in `src/tls_config/mod.rs` across QUIC, inner WSS TLS, and
outbound HTTPS clients, with classical `ring` `X25519` and `secp256r1` fallback.
No `aws-lc-rs` or C/CMake TLS dependency is required.

`p256` adds the RustCrypto `ecdsa`, `elliptic-curve`, `primefield`, `primeorder`,
`crypto-bigint`, `ff`, `group`, `wnaf`, `sec1`, `der`, `const-oid`, `base16ct`,
`rfc6979`, `hmac`, `rand_core`, `cmov`, `ctutils`, `cpubits`, `num-traits` and the
build-only `autocfg` (all MIT and/or Apache-2.0). Its signing half is used only by
tests: the synthetic authenticator in `tests/owner.rs` and the verifier fuzz test.

**WebAuthn verifier decision.** Carrothole keeps its
hand-written relying-party verifier in `src/owner/webauthn.rs` instead of a WebAuthn
library. The audited candidate, `webauthn-rs`/`webauthn-rs-core` 0.6.3, links OpenSSL,
which the pinned slim CI image does not provide, and is MPL-2.0, which would need a
license exception to the `deny.toml` allowlist. The pure-Rust `webauthn_rp` 0.3.0 is
unaudited and requires `rsa` 0.9, which carries an unfixed RustSec advisory. A library
would also add little trust: a passkey is trusted because an earlier owner proof (the
offline owner key or an existing passkey) authorized its registration ceremony, not
because of its attestation.

The scope is frozen: ES256 (`p256`) and EdDSA (`ed25519-dalek`) only, attestation
conveyance `none`, required user presence and verification, exact RP ID hash, and
WebAuthn Level 3 limited `clientDataJSON` verification with an exact origin. Its bounded
CBOR decoder rejects indefinite lengths, tags, floats, duplicate keys and excess depth.
Any extension (another algorithm, attestation format, extension processing or
`clientDataJSON` member) needs a new security review. Evidence: behavior tests in
`tests/owner.rs`, mutation witnesses in `scripts/check-rust.sh`, and a deterministic,
dependency-free fuzz-style test in `src/owner/webauthn.rs` that drives random and
mutated inputs through the CBOR decoder, `authenticatorData` and `clientDataJSON`
parsers and asserts that no mutated signed assertion verifies. The verifier still needs
an independent security review before the owner dashboard is exposed.

WSS additions: `tungstenite` 0.30.0 (MIT OR Apache-2.0) with `http`, `httparse`,
`sha1`, `data-encoding` and `utf-8`, plus `futures-*` helpers, `const-oid`, `itoa`; all
MIT and/or Apache-2.0 and inside the `deny.toml` allowlist. **WSS review notes:** yamux
gives every stream a fixed 256 KiB initial window and a connection-wide window ceiling
(`set_max_connection_receive_window`), which `src/wss/` sets to `max_queued_bytes`. So
the queue cap, not only `max_streams_per_session`, bounds the stream count:
`effective_stream_cap(limits)` (default 4 MiB gives 14; one stream is the control stream
and one is refusal headroom). `HelloAck` advertises that value for WSS. A yamux
reset carries no reason and looks like EOF, so streams carry in-band DATA/END/RESET
frames; a stream that ends without END is a reset. WSS uses its own TLS configuration
(ALPN `http/1.1`, TLS 1.3 only, no tickets or early data) and the subprotocol
`carrothole.v1` at `/carrothole/v1/connect` (defined in `src/wss/mod.rs`).

### Rust CI and supply-chain gates

`.github/workflows/ci.yml` runs these jobs on every pull request and on `main`, in the
digest-pinned Rust container. They use locked dependencies,
`permissions: contents: read`, `persist-credentials: false`, and no secrets. Pull
requests publish nothing.

| Required check (job id)                 | Command                            | Fails on                                                                                                                                                 |
| --------------------------------------- | ---------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `rust`                                  | `sh scripts/check-rust.sh`         | format, clippy warnings, test failures, `Cargo.lock` drift after a locked build, a mutation that survives or a skipped witness, delivery-contract breaks |
| `supply-chain`                          | `sh scripts/check-supply-chain.sh` | RustSec advisory or yanked crate, license outside the `deny.toml` allowlist, non-crates.io or git source, wildcard requirement, malformed lockfile       |
| `workflow-policy`                       | `sh scripts/check-workflows.sh`    | an action not pinned to a full commit SHA, missing `permissions`, secrets, `pull_request_target` or write permissions in pull request workflows          |
| `secret-scan`                           | `sh scripts/check-secrets.sh`      | private keys, Bunny API keys, GitHub tokens; prints file names only                                          |
| `review` (workflow "Dependency review") | `actions/dependency-review-action` | newly introduced vulnerable dependencies of moderate or higher severity                                                                                  |

The checks fail closed and prove it: `scripts/fixtures/workflows/` holds one
deliberately bad workflow per rule (each names its expected failure), the secret scan
plants a token and requires detection, `scripts/fixtures/license-reject/` is a GPL
dependency that `cargo deny` must reject, and the supply-chain script feeds `cargo deny`
a malformed lockfile. `check-rust.sh` counts its mutation witnesses against the
`require_failed_test` calls so a removed or skipped witness fails. cargo-deny is
installed at the exact version pinned in `scripts/check-supply-chain.sh` with
`--locked`. Policy lives in `deny.toml`; change it only with a reviewed entry in the
dependency inventory above. Workflow rules that need repository settings (required
checks, protected `Release` environment) cannot be verified from the checkout.

## Connector check

Use `sh scripts/check-image.sh` to build the non-root host and connector images and
check their entry points, dashboard assets and listener isolation. The Compose smoke
test uses temporary state. It publishes only random loopback ports.

Run the authenticated local test with synthetic identities and certificates.

```sh
sh scripts/rust-docker.sh 'cargo test --locked --lib client::tests'
```

The [fixture](../src/client/tests.rs) pairs over a test HTTPS gateway, checks the
pending status, approves the device, restarts the same host, then connects over QUIC
using a loopback address in place of DNS. Readiness requires a matching heartbeat reply.
The fixture checks that the socket is released and a replacement signing identity is
refused. It does not exercise Bunny DNS, Anycast or application routing.

For a separate private lab, complete the [owner setup](rfcs/0002-owner-bootstrap.md).
Configure the listen address and authority with exactly one TLS option. Choose a
certificate and key file pair or enable a fresh certificate on each startup. Omit all
five settings to disable the direct transport.

| Host setting                | Meaning                                                                                    |
| --------------------------- | ------------------------------------------------------------------------------------------ |
| `CARROTHOLE_QUIC_LISTEN`    | UDP socket address on the host                                                             |
| `CARROTHOLE_QUIC_AUTHORITY` | Canonical DNS name and optional public port, with 443 omitted                              |
| `CARROTHOLE_QUIC_CERT_DER`  | Absolute path to a single DER certificate for that name                                    |
| `CARROTHOLE_QUIC_KEY_DER`   | Absolute path to the host-only PKCS#8 DER key, owned by the runtime user with mode 0600    |
| `CARROTHOLE_QUIC_EPHEMERAL` | Set to `true` to generate a temporary key and certificate in memory instead of using files |

Use a DNS name resolving directly to the host for QUIC. The management origin needs
HTTPS and its exact Host header. For file mode, keep the private key on the host.
Independently verify the public certificate before installing it on the device. Paths to
both certificate and key must be regular files. Do not use symlinks.

With a private absolute `CARROTHOLE_STATE_DIR` on the device, run
`carrothole login example.com` and compare the host fingerprint independently. After
owner approval, `carrothole status` should report an active enrollment.

- In file mode, use `carrothole connector --trust-cert /absolute/path/to/public.der`.
  The paired descriptor supplies the QUIC authority.
- In temporary certificate mode, use `carrothole connector`. Each start fetches
  `/.well-known/carrothole/quic` over HTTPS from the pinned management origin. The
  previously paired host key must verify the signed descriptor and certificate together.
  No new pairing is required after the host restarts with the same identity. A stale
  response can prevent a connection. Disable caching for this path.

- To use WebSocket transport with temporary certificates, run
  `carrothole connector --wss`. The client uses the same signed discovery response, then
  connects to the management origin on HTTPS port 443. Enable WebSocket upgrades on the
  management CDN and preserve the original Host header. A second TLS connection inside
  the WebSocket authenticates the host behind the CDN. No public UDP mapping or Anycast
  address is required for this mode. The host still needs the QUIC settings above for
  certificate generation. Its UDP listener can bind to loopback.

All three commands run in the foreground and replace any existing session for this
enrollment. Direct QUIC requires a reachable UDP port separate from the HTTPS CDN.

### Review a route request

With the foreground connector running, use another terminal under the same account and
state directory. Create a confirmation grant in the dashboard for TCP 3100, with at
least one hour of remaining validity and a one-hour route lifetime.

```sh
carrothole tcp 22 --public-port 3100
```

The request targets loopback port 22. Review its binding and destination in the
dashboard. Use `carrothole status <request-id>` to read the decision and
`carrothole stop <request-id>` to release it. HTTP and UDP use the same flow. The
connector accepts local commands only from the same user. A second connector cannot take
over its state directory while running. If a response is lost, check the dashboard
before creating another request. There is no automatic replay. Approval alone does not
open a viewer listener for requests that need confirmation.

After the owner approves, run `carrothole start <request-id>` within five minutes of the
original request in the same connector session. This works for temporary HTTP routes
with explicit names and temporary TCP routes with explicit public ports. The connector
keeps at most 64 pending requests. Start checks the original binding, uses the original
local port and consumes the pending request once. Status is read-only. Wait for a
serving or listening response before testing. If the connector restarted or the local
entry expired, release the request and issue a new one.

The default local socket is `control.sock` under the private state directory.
`CARROTHOLE_CONTROL_SOCKET` can select an absolute path ending in `.sock` directly
inside that directory. Use the same path for the connector and each CLI caller. Only the
default socket supports stale file recovery. On SIGTERM or Ctrl-C the host stops
accepting HTTP work and gives active requests up to two seconds to finish. A failed
drain results in a nonzero exit.

### Public trust anchor data

Only `webpki-roots` 1.0.12 has a package-specific CDLA-Permissive-2.0 exception. This
data provides public trust roots for HTTPS discovery and enrollment. It does not replace
direct QUIC certificate verification. Redistribution includes the
[packaged agreement](../third_party/webpki-roots.LICENSE) in both images at
`/usr/share/licenses/webpki-roots/LICENSE`. Review the data and license again before
updating the dependency. Keep the agreement with any distributed native binary.

### Local HTTP check

Bind the host application listener to loopback and pair a direct QUIC connector. For a
management origin of `https://carrothole.example.test`, grant the device automatic,
temporary HTTP access to `api.example.test` with a loopback destination. Allow a
one-hour route lifetime and leave more than an hour on the grant. Start an HTTP service
on connector loopback port 8080 and run `carrothole http 8080 --name api`.

Wait for the serving response. From the host network namespace, send
`curl -N -H 'Host: api.example.test' http://127.0.0.1:8081/events` with the actual
application listener port and path. Stop it with `carrothole stop <request-id>`. The connector renews short leases within the grant lifetime. This check does not configure DNS, TLS or public ingress.
Approval after a pending decision does not start forwarding automatically.

### HTTP through a separate application CDN

For a non-loopback application listener, explicitly enable
`CARROTHOLE_PUBLIC_HTTP=true`. Leave this unset until the application endpoint is
isolated from management. Use a separate CDN endpoint on the application port with
caching and retries disabled, preserve the viewer Host header, and provision TLS and DNS
for the exact granted hostname. Never point application hostnames at the management
listener. The same grant, route lifetime, and local destination checks apply to both
transports. A WebSocket carrying the connector session does not enable viewer WebSocket
upgrades.

Stopping a route cancels its worker. Startup and periodic cleanup verify that the
local registration is gone or the loopback port can be rebound before entering
quarantine. Shared DNS and CDN settings remain in place.

### Local TCP check

This development check requires a direct QUIC host and a paired connector. Set
`CARROTHOLE_TCP_LOOPBACK=true` on the host before startup. The default is off. Run a
disposable echo service bound to 127.0.0.1 on connector port 8080. Grant the test device
automatic TCP access to exactly port 3100, with temporary routes, loopback destinations
and a one-hour route lifetime. Leave more than one hour on the grant. Run
`carrothole tcp 8080 --public-port 3100` on the device.

Only a listening response confirms that the host bound 127.0.0.1 on port 3100. Connect
from the host network namespace and verify the echo. Use `carrothole stop <request-id>`
to close it. Use distinct local and ingress ports, with ingress above 1023.
For UDP, set `CARROTHOLE_UDP_LOOPBACK=true`, use a direct QUIC connector and
an explicit UDP grant, and run `carrothole udp 8080 --public-port 3100`.
Neither check provisions DNS or a public Anycast listener.

For a persistent grant, add `--persistent` when requesting the route. Wait for
approval and issue `carrothole start <request-id>`. Keep the connector state directory on a private durable volume.
The connector records persistent loopback requests in `persistent-v1.json` there.
Only a started route can resume. On restart the connector checks the paired
host, device, enrollment and exact binding, then requests fresh attachment.
Restart never extends the original one-hour request lifetime. A prepared
request still needs an explicit start. Stop removes local resume intent before
requesting release. If a stop fails, check the host and retry the release.
Temporary requests are never restored. A corrupt, exposed or foreign journal
prevents startup. Preserve the file for diagnosis and reconcile reservations
with the owner before replacing it or changing the pairing.

### Private controller process test

Inside the isolated Linux development service, run the following with a
private IPv4 address assigned to its bridge. Do not select a public interface.

```sh
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
cargo build --locked --bin carrothole-controller
CARROTHOLE_TEST_PRIVATE_IP="$(hostname -i | cut -d' ' -f1)" \
CARROTHOLE_TEST_CONTROLLER="$CARGO_TARGET_DIR/debug/carrothole-controller" \
cargo test --locked --lib paired_device_uses_signed_ephemeral_bundle_for_wss_sessions
```

This starts the controller binary once for a rendered Compose snapshot and
once for a Gateway API snapshot. Each forwards a request to an ephemeral
HTTP service on the private bridge IP and verifies withdrawal after a complete
empty route inventory. The snapshots are synthetic. No Docker socket, Kubernetes
credentials or public network endpoint is required.
