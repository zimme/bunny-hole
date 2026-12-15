# Development

The Deno version pinned in `.tool-versions` is the only task runner and is also the
compiler, dependency manager, formatter, linter, test runner, coverage tool, and build
tool. The template-pinned Terraform version exists only to validate the copyable
consumer deployment configuration against its pinned provider. Python's standard library
runs the consumer template's offline workflow guard tests; Deno remains the task runner.
The image-pinned Node and npm versions exist in the development image only for GitHub
Copilot CLI, Dev Container tooling, and validating the actual npm package. There are no
npm task wrappers or repository `package.json`.

Deno, Node and Terraform versions come from `.tool-versions`. Other development tools
are pinned by the defaults in `.devcontainer/Dockerfile` and mirrored into Compose.
`version:check` enforces required Docker/Compose/CI/template mirrors and the shared
immutable integration image in `scripts/toolchain.ts`. A Deno upgrade must also select
its verified image digest; changing a version label cannot substitute a mutable image
tag.

## Compose-native toolchain

The complete environment is an ordinary Compose service:

```sh
sh .devcontainer/initialize.sh
docker compose up --build --detach development
docker compose exec --user vscode development deno task setup
docker compose exec --user vscode development deno task validate
docker compose down
```

This works without a Dev Container CLI. The equivalent Deno shorthands are:

```sh
deno task devcontainer:up
deno task devcontainer:exec -- deno task validate
deno task devcontainer:down
```

`.devcontainer/devcontainer.json` is only an editor adapter pointing at that same
service. It has no Features, lifecycle tool installation, or separate toolchain, so
there is no Dev Container Feature lockfile to drift. It explicitly disables Dev
Container UID rewriting so the editor path retains the same `vscode` UID as plain
Compose and the rootless engine. The development service includes the Docker CLI and
Compose plugin. It connects to the pinned rootless Docker-in-Docker service in
`compose.yaml`, so validation can build and exercise the sibling production-image
topology without exposing the host Docker socket.

Copilot's setup action declares `COMPOSE_BAKE=false` on the action step itself. The
embedded review runner does not inherit the workflow-level environment, and Bake would
reject the Dev Container CLI's generated Dockerfile outside the checkout. The explicit
step environment keeps embedded and standalone setup on the same Compose builder.

The startup entrypoint leaves repository sources host-owned and makes only the ignored
`.tmp`, `coverage`, and `dist` directories writable by the fixed development user.
Compose configures Git to trust only `/workspaces/bunny-hole` despite that ownership
difference and disables the host's filesystem monitor. It never trusts every directory.
Validation requires readable Git commit metadata before its checks, so ownership errors
cannot silently skip tracked-file, history, or release checks. A regression queries the
actual Git configuration, and a mutation witness rejects wildcard trust. Integration
writes only a secret-free Compose override beneath `.tmp`. It streams the ephemeral
connector configuration over standard input into a per-run Docker volume, where the file
is owned by the production connector user with mode `0600`. Private keys therefore never
enter command arguments, environment variables, host bind mounts, or the repository
workspace.

Inside the service, run `deno task setup` once and then focused tasks such as `fmt`,
`lint`, `check`, `test`, `coverage`, `integration`, `build`, `package:check`, `audit`,
or `container:smoke`. `deno task validate` is authoritative and executes, in order:

- agent, workflow, version, deployment-template, generated-file, and license policy
  checks, including real backend-free Terraform initialization, validation, and
  mock-provider regression tests;
- frozen dependency resolution, formatting, spelling, Deno lint and type checking;
- documentation checks, tests, and coverage threshold enforcement;
- the production host/connector image integration topology;
- native production builds plus container build and smoke checks; and
- dependency audit, secret scan, and Conventional Commit validation.

Three independent settings describe an execution:

| Setting                                                   | Meaning                                                                                                                                                                                                                |
| --------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CI=true`                                                 | Signals an unattended runner to tools that recognize `CI`. It does not choose tests, start services, or tear them down. GitHub Actions sets it automatically, and the Dev Container action passes it into the service. |
| `BUNNY_HOLE_DEVELOPMENT=true` / connector `--development` | Explicitly enables HTTP and direct transport behavior for isolated fixtures with reserved test or loopback hostnames. This opt-in is independent of `CI` and is never inferred from an environment name.               |
| `BUNNY_HOLE_ENVIRONMENT_NAME`                             | Descriptive name for validation output, defaulting to `development`. It can be `ci-e2e-tests`, `copilot`, or another useful label; it changes no behavior.                                                             |

`COMPOSE_PROJECT_NAME` is a separate technical identity: it scopes containers, networks,
and volumes so worktrees do not interfere. A job can therefore run with `CI=true`, local
development behavior, and the name `ci-e2e-tests` at the same time. The selected command
controls validation (`deno task validate` or a focused task); the caller controls
lifecycle (`up`, `exec`, and `down`). CI and release workflows explicitly tear down
their Compose projects after running, while Copilot setup leaves its service available
for the agent. GitHub Actions runs the same tasks inside the same development service.

The initializer writes a path-derived `COMPOSE_PROJECT_NAME` to the ignored `.env` file
unless one is already configured, and creates the external Deno cache volume. The Dev
Container adapter runs it during startup; GitHub workflows run it before
`devcontainers/ci` reads Compose for its build. `deno task devcontainer:up` does too.
This keeps same-named Git worktrees in separate projects, each with its own rootless
Docker daemon data and host state. It also mounts the Git common directory at its
original path, so linked worktrees can run tracked-file, secret, and commit checks
inside the container. Before entering RootlessKit, the nested daemon selects a private
address pool disjoint from its outer connected routes. This prevents a nested fixture IP
from capturing responses to a development client's Docker API requests. Its default
bridge and project networks use that pool; startup fails if no safe pool is available or
a route cannot be parsed. Docker selects project subnets and published host ports within
that isolation. Inside a Compose project, services resolve `host.test`,
`connector-gateway.test`, and `origin` through Docker's project-local DNS. Nothing needs
to be added to the developer machine's `/etc/hosts`. From the host machine, use
`docker compose --profile tunnel port host 8080` to find the loopback-bound HTTP port.
The `host.test` alias is only available inside the Compose networks, so host tools can
connect to `127.0.0.1` at that port and send `Host: host.test` when exercising
management APIs. Set `BUNNY_HOLE_HOST_HTTP_PORT` only when a stable port is needed and
unused. The connector listener stays inside Compose networking and has no published host
port.

Use Docker Engine 28 or newer when relying on loopback port publishing for host-only
access. Earlier Engine releases could expose loopback-published ports to peers on the
same local network. The container network aliases do not make the advertised `host.test`
management URL resolve in a host browser; this fixture is intended for container and
command-line integration checks. Browser passkey testing needs a separately reachable,
trusted management origin.

The `copilot-setup-steps.yml` workflow uses the pinned `devcontainers/ci` action to
start this service and runs `deno ci` inside it. That command installs the frozen
dependencies; it does not run the validation pipeline or stop the service. Copilot can
then use `docker compose exec -T --user vscode development deno task ...` for focused
checks. The CI workflow uses the same action and service with `deno task validate` as
its `runCmd` to execute the full gate. The action forwards GitHub's `CI` variable into
the container. CI also forwards `COMPOSE_PARALLEL_LIMIT=1` so nested integration startup
uses one Docker engine call at a time on the hosted runner. A local agent can start the
service directly with Compose, without running either GitHub workflow. The workflows set
`COMPOSE_BAKE=false` on the runner because the Dev Container CLI generates its
Dockerfile outside the checkout, which Bake refuses without additional filesystem
entitlements. The development service also disables Bake, so nested builds use the same
Compose builder and honor its service-build parallelism limit instead of a separate Bake
execution path. The Dockerfile and pinned toolchain stay the same.

On failure, CI and Copilot setup run `bash .devcontainer/diagnose.sh` before cleanup.
The script collects host memory and disk availability, container exit and out-of-memory
state, resource usage, nested Docker status, and the daemon's recent logs. Each command
has a 30-second timeout followed by a force kill after five more seconds, so an
unresponsive daemon cannot block the remaining evidence. It inspects selected lifecycle
fields without dumping container environments. These diagnostics do not retry validation
or turn a failed gate into a success.

## Rust delivery contract

The Rust runtime is one crate, `bunny-hole`: a library plus two executables. A workspace
split waits for a dependency boundary that needs it. The toolchain is pinned in
`rust-toolchain.toml` to the CI container version (1.93.1 with clippy and rustfmt);
`scripts/check-delivery.sh` rejects drift.

| Executable        | Role                                                                         |
| ----------------- | ---------------------------------------------------------------------------- |
| `bunny-hole`      | CLI and connector. The local control daemon is a subcommand of this binary.  |
| `bunny-hole-host` | Host: management listener, application listener, SQLite policy and identity. |

Both are skeletons until their owning tickets land. The management and provisioning
binaries named by O03 do not exist yet; O03 packages only binaries their owners add.

**Supported targets.** Only `x86_64-unknown-linux-gnu`, the target the CI container
builds and tests. macOS, Windows, musl and arm64 are unsupported until a CI job builds
and tests them (O08/G2). `rust-toolchain.toml` lists no extra targets.

**Wire contract.** The Rust wire protocol is a clean contract defined by the RFC. It
excludes FRP negotiation, FRP-compatible framing and import of Deno state.

**Configuration.** Typed in `src/config.rs`; behavior covered by `tests/config.rs`. No
required setting has a default, errors name a setting but never its value, and unknown
`BUNNY_HOLE_*` names are rejected. CI, development and project-name variables never
select behavior.

| Setting                         | Used by   | Rule                                                   |
| ------------------------------- | --------- | ------------------------------------------------------ |
| `BUNNY_HOLE_DOMAIN`             | host      | required lowercase DNS name, two or more labels        |
| `BUNNY_HOLE_STATE_DIR`          | both      | required absolute path                                 |
| `BUNNY_HOLE_MANAGEMENT_LISTEN`  | host      | required socket address                                |
| `BUNNY_HOLE_APPLICATION_LISTEN` | host      | required socket address, differs from management       |
| `BUNNY_HOLE_CONTROL_SOCKET`     | connector | optional absolute path, default `<state>/control.sock` |
| `BUNNY_HOLE_OWNER_PUBLIC_KEY`   | host      | required Ed25519 owner key, 64 lowercase hex digits    |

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
the Deno runtime in Rust sources. Always pass `--locked`.

**Dependency and license inventory.** Add an entry here (crate, version, license,
enabled features, purpose, reviewer) with each direct dependency. Default features are
disabled unless listed.

| Crate                    | Version | License                  | Features                       | Purpose                                                                              | Reviewer             |
| ------------------------ | ------- | ------------------------ | ------------------------------ | ------------------------------------------------------------------------------------ | -------------------- |
| `rusqlite`               | 0.44.0  | MIT                      | `bundled`                      | SQLite policy store, bundled SQLite 3.55.0                                           | A02, needs peer      |
| `ed25519-dalek`          | 3.0.0   | BSD-3-Clause             | `zeroize`                      | Host and device Ed25519 signatures                                                   | A02, needs peer      |
| `libc`                   | 0.2.191 | MIT OR Apache-2.0        | none                           | `O_NOFOLLOW`, `O_NONBLOCK`, `ELOOP` constants only (no unsafe)                       | A02, needs peer      |
| `curve25519-dalek` (dev) | 5.1.0   | BSD-3-Clause             | none                           | Test-only small-order-R signature vector                                             | A02, needs peer      |
| `getrandom`              | 0.4.4   | MIT OR Apache-2.0        | none                           | OS randomness for keys and enrollment IDs                                            | A02, needs peer      |
| `sha2`                   | 0.11.3  | MIT OR Apache-2.0        | none                           | Verification phrase digest                                                           | A02, needs peer      |
| `zeroize`                | 1.9.2   | Apache-2.0 OR MIT        | none                           | Wipe key file buffers and seeds                                                      | A02, needs peer      |
| `base64`                 | 0.22.1  | MIT OR Apache-2.0        | `std`                          | Canonical WebAuthn binary field encoding                                             | A07, needs peer      |
| `webpki-roots`           | 1.0.12  | CDLA-Permissive-2.0      | none                           | Public HTTPS trust anchors for CLI discovery and enrollment                          | C02, see below       |
| `serde`                  | 1.0.230 | MIT OR Apache-2.0        | `std`, `derive`                | Strict device request schemas                                                        | A07, needs peer      |
| `serde_json`             | 1.0.157 | MIT OR Apache-2.0        | `std`                          | Bounded JSON request and response encoding                                           | A07, needs peer      |
| `hyper`                  | 1.13.1  | MIT                      | `client`, `http1`, `server`    | HTTP/1 parsing and streaming on both sides                                           | A07, R05, needs peer |
| `hyper-util`             | 0.1.22  | MIT                      | `tokio`                        | Tokio socket adapter for Hyper                                                       | A07, R05, needs peer |
| `http-body-util`         | 0.1.5   | MIT                      | none                           | Bounded discovery replies and stream adapters                                        | A07, R05, needs peer |
| `http`                   | 1.6.0   | MIT OR Apache-2.0        | none                           | Typed HTTP messages and headers                                                      | A07, R05, needs peer |
| `bytes`                  | 1.12.2  | MIT                      | none                           | Shared immutable response bodies                                                     | A07, R05, needs peer |
| `quinn`                  | 0.11.12 | MIT OR Apache-2.0        | `runtime-tokio`, `rustls-ring` | QUIC listener/connector for R02 (`src/quic/`)                                        | R02, needs peer      |
| `rustls`                 | 0.23.49 | Apache-2.0 OR ISC OR MIT | `ring`, `std`                  | TLS 1.3 only, explicit trust root, ring provider (classical key exchange only)       | R02, needs peer      |
| `tokio`                  | 1.54.2  | MIT                      | `rt`, `time`, `sync`, `net`    | Timers, tasks and channels under quinn; deadlines and cancellation                   | R02, needs peer      |
| `tokio` (dev)            | 1.54.2  | MIT                      | adds `macros`, `io-util`       | `#[tokio::test]`, `select!` and stream I/O helpers in tests                          | R02, needs peer      |
| `rcgen` (dev)            | 0.14.12 | MIT OR Apache-2.0        | `ring`                         | Ephemeral self-signed test certificates; never shipped                               | R02, needs peer      |
| `p256`                   | 0.14.0  | Apache-2.0 OR MIT        | `ecdsa`                        | ES256 owner passkey assertion verification (A03, pure Rust)                          | A03, needs peer      |
| `tokio` (added)          | 1.54.2  | MIT                      | adds `macros`, `io-util`       | WSS selection and TCP stream I/O                                                     | R03, needs peer      |
| `yamux`                  | 0.14.1  | MIT OR Apache-2.0        | none                           | Stream multiplexing over one WebSocket (`src/wss/`); enforces window and stream caps | R03, needs peer      |
| `tokio-tungstenite`      | 0.30.0  | MIT                      | `handshake`                    | WebSocket upgrade and binary framing; message/frame size limits                      | R03, needs peer      |
| `tokio-rustls`           | 0.26.6  | MIT OR Apache-2.0        | `ring`                         | TLS 1.3 under the WebSocket; exporter for channel binding                            | R03, needs peer      |
| `futures-util`           | 0.3.34  | MIT OR Apache-2.0        | `std`, `sink`, `io`            | Sink/stream and futures-io adapters for yamux                                        | R03, needs peer      |

Transitive crates (`Cargo.lock`): `curve25519-dalek` (also direct in tests), `subtle`
(BSD-3-Clause); `libsqlite3-sys` (MIT, compiles the bundled SQLite C source with `cc`);
`ed25519`, `signature`, `digest`, `block-buffer`, `crypto-common`, `hybrid-array`,
`typenum`, `cpufeatures`, `cfg-if`, `bitflags`, `smallvec`, `fallible-iterator`,
`fallible-streaming-iterator`, and the build-only `rustc_version`, `semver`, `cc`,
`find-msvc-tools`, `shlex`, `pkg-config` and `vcpkg` (all MIT and/or Apache-2.0). No DNS
or serialization framework is used yet: the descriptor and signed requests use the
hand-written canonical encoding in `src/identity/`. TLS is used only for the R02 QUIC
transport (below); socket/TLS serving of the descriptor arrives with A07.

R02 transitive crates, all inside the existing `deny.toml` allowlist with no change:
`ring` 0.17.14 (`Apache-2.0 AND ISC`, both allowed; it compiles C and assembly with `cc`
and is the only native code beyond bundled SQLite), `untrusted` and `rustls-webpki`
(ISC), `rustls-pki-types`, `quinn-proto`, `quinn-udp`, `socket2`, `mio`, `bytes`,
`tracing`, `thiserror`, `rand`, `rustc-hash`, `slab`, `lru-slab`, `tinyvec`,
`pin-project-lite`, `once_cell` and a second `getrandom` 0.2 (MIT and/or Apache-2.0,
Zlib or MIT for `tinyvec`/`lru-slab`). Test-only: `rcgen` with `yasna`, `time` and their
small helper crates. `cargo deny` reports duplicate `getrandom` and `syn` versions as
warnings only. **TLS and QUIC review notes:** TLS 1.3 only (rustls `tls12` is off), no
system or webpki roots (a single configured trust root), no client certificates, no
tickets or 0-RTT. ring has no post-quantum key exchange; rustls marks its ring provider
deprecated for that reason, and `src/quic/tls.rs` allows the deprecation explicitly.
Switching to `aws-lc-rs` (hybrid post-quantum groups, heavier build and different
licenses) is an open decision for the operator before any public endpoint exists.

`p256` adds the RustCrypto `ecdsa`, `elliptic-curve`, `primefield`, `primeorder`,
`crypto-bigint`, `ff`, `group`, `wnaf`, `sec1`, `der`, `const-oid`, `base16ct`,
`rfc6979`, `hmac`, `rand_core`, `cmov`, `ctutils`, `cpubits`, `num-traits` and the
build-only `autocfg` (all MIT and/or Apache-2.0). Its signing half is used only by
tests: the synthetic authenticator in `tests/owner.rs` and the verifier fuzz test.

**WebAuthn verifier decision (A03, decided by the owner).** Bunny Hole keeps its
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

R03 (WSS) additions: `tungstenite` 0.30.0 (MIT OR Apache-2.0) with `http`, `httparse`,
`sha1`, `data-encoding` and `utf-8`, plus `futures-*` helpers, `const-oid`, `itoa`; all
MIT and/or Apache-2.0 and inside the `deny.toml` allowlist. **WSS review notes:** yamux
gives every stream a fixed 256 KiB initial window and a connection-wide window ceiling
(`set_max_connection_receive_window`), which `src/wss/` sets to `max_queued_bytes`. So
the queue cap, not only `max_streams_per_session`, bounds the stream count:
`effective_stream_cap(limits)` (default 4 MiB gives 14; one stream is the control stream
and one is refusal headroom). A05 must advertise that value in HelloAck for WSS. A yamux
reset carries no reason and looks like EOF, so streams carry in-band DATA/END/RESET
frames; a stream that ends without END is a reset. WSS uses its own TLS configuration
(ALPN `http/1.1`, TLS 1.3 only, no tickets or early data) and the subprotocol
`bunny-hole.v1` at `/bunny-hole/v1/connect`; R01 defined neither, so both live in
`src/wss/mod.rs`.

### Rust CI and supply-chain gates

`.github/workflows/ci.yml` runs these jobs on every pull request and on `main`, in the
digest-pinned Rust container. They use locked dependencies,
`permissions: contents:
read`, `persist-credentials: false`, and no secrets. Pull
requests publish nothing.

| Required check (job id)                 | Command                            | Fails on                                                                                                                                                 |
| --------------------------------------- | ---------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `rust`                                  | `sh scripts/check-rust.sh`         | format, clippy warnings, test failures, `Cargo.lock` drift after a locked build, a mutation that survives or a skipped witness, delivery-contract breaks |
| `supply-chain`                          | `sh scripts/check-supply-chain.sh` | RustSec advisory or yanked crate, license outside the `deny.toml` allowlist, non-crates.io or git source, wildcard requirement, malformed lockfile       |
| `workflow-policy`                       | `sh scripts/check-workflows.sh`    | an action not pinned to a full commit SHA, missing `permissions`, secrets, `pull_request_target` or write permissions in pull request workflows          |
| `secret-scan`                           | `sh scripts/check-secrets.sh`      | private keys, Bunny API keys, GitHub tokens (same patterns as `scripts/secret_scan.ts`); prints file names only                                          |
| `review` (workflow "Dependency review") | `actions/dependency-review-action` | newly introduced vulnerable dependencies of moderate or higher severity                                                                                  |

O08 and G1 mark these five contexts required in branch protection. The legacy Deno
`validate` and `windows-state` jobs stay until O08 retires them. `check-rust.sh` also
runs the workflow and secret checks so one local command covers them.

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

## Cache design

The development Dockerfile copies `deno.json`, `deno.lock`, and the smaller
`deno.runtime.json`/`deno.runtime.lock` production graph before source. It freezes and
prewarms both graphs, so dependency changes invalidate the layer while ordinary source
changes do not. It also prewarms the provider graph from the consumer template's frozen
Terraform lockfile. The split prevents repository-only tools such as cspell from being
embedded by `deno compile`; `deno task validate` checks both lockfiles. `/deno-dir` and
the image's Terraform provider cache are writable by the non-root `vscode` user. The
GHCR development prebuild is the primary CI toolchain/dependency cache, and BuildKit
registry layers cache production images.

No GitHub Actions dependency cache is layered on top: local volumes do not transfer to
hosted runners, and a second Deno cache would duplicate the image. npm caching is absent
because npm has no dependency lockfile in this repository and is not the task runner.

The development services in different worktrees share one external Deno dependency cache
volume, `bunny-hole-development-deno-cache-v1`. Deno's cache is designed to be shared
across projects, while each checkout retains its own frozen lockfiles and build output.
Docker does not remove this external cache with `compose down`, even with `--volumes`.
Terraform's provider cache remains prewarmed in the image; the rootless daemon's data
and host state remain project-local.

The isolated daemon and development container share the repository at the stable
`/workspaces/bunny-hole` path so nested integration bind mounts work identically on
Docker Desktop and Linux. Its data lives in the `development-docker-data` named volume.
The rootless daemon needs a privileged outer container to initialize its user namespace,
but its unauthenticated API is reachable only on the dedicated project-local `engine`
network, which contains the daemon and development service, and controls only the nested
daemon—not the host daemon. This is the boundary used by pull-request CI.

Ubuntu 24.04 and newer restrict unprivileged user namespaces through AppArmor. GitHub
workflows load the narrowly scoped profile recommended by RootlessKit before starting
the same Compose topology; Docker Desktop does not require that host compatibility step.
The profile permits user-namespace creation only for the RootlessKit binary in the
pinned sidecar image.

## Production topology tests

`deno task integration` creates an isolated Compose project, a per-run configuration
volume, and random credential material. It builds the exact `host-runtime` and
`connector-runtime` Dockerfile targets, enrolls a connector, approves its grant, starts
FRP over a verified local WSS gateway, and exercises public HTTP through the host to the
deterministic origin. It first proves that a different CA rejects the gateway
certificate and cannot establish a usable route, then trusts the gateway certificate and
runs the public-traffic checks. These cover concurrent isolation, streaming and binary
bodies, public-disconnect propagation, header stripping, oversized requests, origin
timeouts, route confusion, connector disconnect/recovery, origin 404 preservation, and
secret-free logs. The management origin remains local HTTP under explicit development
mode; this is not a Bunny CDN or public management-TLS acceptance test. Cleanup targets
only the generated Compose project and its exact configuration volume.

Bunny-specific acceptance remains a manual, protected-environment operation: verify the
Magic Container's persistent state across restarts, the exact CDN ports and custom TLS
hostnames, disabled caching/retries, connector WebSocket policy, DNS, and the
one-region, one-instance topology before a real deployment or material platform change.

`deno task container:smoke` verifies the production process user and health behavior.
The final images are distroless and contain only the compiled application plus `frps` or
`frpc`. The connector also carries its checksum-pinned public CA bundle for FRP WSS
verification; Deno and source files remain in build stages.

## Package and release artifacts

`deno task package:check` performs a JSR dry run, builds the dependency-free npm
tarball, installs it into an isolated Node consumer with lifecycle scripts disabled, and
exercises the exported control library. `deno task release:artifacts` is intentionally
tag-workflow work because it downloads a Deno runtime and checksum-verified FRP archive
for every Linux, macOS, and Windows target. It also bundles the same checksum-pinned
public CA file and MPL-2.0 license used by the connector OCI image; native users keep
`bunny-hole`, `frpc`, and `ca-certificates.crt` together.

When changing the native builder or its task permissions, run
`deno task release:artifacts` in the development service as well as the normal
validation gate. This builds all six targets without publishing anything. Downloads and
bundle assembly use a temporary directory under the ignored `dist/release` output tree,
covered by the task's scoped permissions and removed on success or failure.

Release SBOMs belong under the runner-owned `dist/release-sboms` directory: generating
them in the source checkout would make it dirty before JSR publication, while the
container-owned `dist/release` directory does not permit hosted-runner writes. The
shared development entrypoint makes only their parent `dist` writable by both users;
each creates and owns its own output directory. The release staging regression uses the
workflow's actual SBOM paths and Git ignore rules in a temporary repository, then runs
the real Deno publication dry run without `--allow-dirty`. Source changes must still
stop publication. SBOM attestation and GitHub release attachments use those same output
paths.

Every published release surface uses one immutable ComVer version: host OCI, connector
OCI, native bundle, and JSR module. Local npm packaging uses the same product version
for compatibility checks; npm registry publication is deferred. Releases occur only from
increasing `MAJOR.MINOR.0` or explicit `MAJOR.MINOR.0-rc.N` tags. See
[versioning](versioning.md).

## Contribution workflow

Install the Conventional Commit hook with `deno task hooks:install`. Add behavior tests
at the nearest boundary, run focused checks while iterating, then run the complete
Compose-native validation. Review the final diff for credentials, generated artifacts,
stale names, unsupported transport claims, and dependency/license changes.

## Correctness gates

Read [correctness engineering](correctness.md) before changing security or lifecycle
behavior. `deno task correctness:check` runs mutation witnesses in disposable copies;
the full validation command requires those witnesses to be rejected by behavior tests.

`deno task coverage` enforces a 90% whole-suite gate plus complete application source
accounting, application line/branch/function gates, and per-file line floors. See
[coverage accountability](correctness.md#coverage-accountability) for targets and
visible remaining gaps. Inspect `coverage/html/index.html` and
`coverage/application.lcov` after validation. CI also runs Windows configuration
replacement/recovery tests with the same pinned Deno version; the complete container
validation remains on Linux.

## Rust management image smoke test

Run `sh scripts/check-rust-image.sh` from the checkout with Docker Compose and curl. The
script builds [the Rust host](../Dockerfile.rust), runs it read-only as UID 65532 with
temporary private state, checks health and discovery on dynamically assigned loopback
ports and removes the test container. The example owner key is a public test vector.
Never use these settings or temporary storage in a live deployment.

This covers the host image only. The existing default Dockerfile and release workflow
still package the reference implementation. A hosted t

## Rust connector check

Use `sh scripts/check-rust-image.sh` to build the non-root host and connector images and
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
| `BUNNY_HOLE_QUIC_LISTEN`    | UDP socket address on the host                                                             |
| `BUNNY_HOLE_QUIC_AUTHORITY` | Canonical DNS name and optional public port, with 443 omitted                              |
| `BUNNY_HOLE_QUIC_CERT_DER`  | Absolute path to a single DER certificate for that name                                    |
| `BUNNY_HOLE_QUIC_KEY_DER`   | Absolute path to the host-only PKCS#8 DER key, owned by the runtime user with mode 0600    |
| `BUNNY_HOLE_QUIC_EPHEMERAL` | Set to `true` to generate a temporary key and certificate in memory instead of using files |

Use a DNS name resolving directly to the host for QUIC. The management origin needs
HTTPS and its exact Host header. For file mode, keep the private key on the host.
Independently verify the public certificate before installing it on the device. Paths to
both certificate and key must be regular files. Do not use symlinks.

With a private absolute `BUNNY_HOLE_STATE_DIR` on the device, run
`bunny-hole login example.com` and compare the host fingerprint independently. After
owner approval, `bunny-hole status` should report an active enrollment.

- In file mode, use `bunny-hole connector --trust-cert /absolute/path/to/public.der`.
  The paired descriptor supplies the QUIC authority.
- In temporary certificate mode, use `bunny-hole connector`. Each start fetches
  `/.well-known/bunny-hole/quic` over HTTPS from the pinned management origin. The
  previously paired host key must verify the signed descriptor and certificate together.
  No new pairing is required after the host restarts with the same identity. A stale
  response can prevent a connection. Disable caching for this path.

- To use WebSocket transport with temporary certificates, run
  `bunny-hole connector --wss`. The client uses the same signed discovery response, then
  connects to the management origin on HTTPS port 443. Enable WebSocket upgrades on the
  management CDN and preserve the original Host header. A second TLS connection inside
  the WebSocket authenticates the host behind the CDN. No public UDP mapping or Anycast
  address is required for this mode. The host still needs the QUIC settings above for
  certificate generation. Its UDP listener can bind to loopback.

All three commands run in the foreground and replace any existing session for this
enrollment. The connector exits on peer loss. Automatic reconnection and publication are
pending. Direct QUIC requires a reachable UDP port separate from the HTTPS CDN.

### Review a route request

With the foreground connector running, use another terminal under the same account and
state directory. Create a confirmation grant in the dashboard for TCP 3100, with at
least one hour of remaining validity and a one-hour route lifetime.

```sh
bunny-hole tcp 22 --public-port 3100
```

The request targets loopback port 22. Review its binding and destination in the
dashboard. Use `bunny-hole status <request-id>` to read the decision and
`bunny-hole stop <request-id>` to release it. HTTP and UDP use the same flow. The
connector accepts local commands only from the same user. A second connector cannot take
over its state directory while running. If a response is lost, check the dashboard
before creating another request. There is no automatic replay. Approval alone does not
open a viewer listener for requests that need confirmation.

After the owner approves, run `bunny-hole start <request-id>` within five minutes of the
original request in the same connector session. This works for temporary HTTP routes
with explicit names and temporary TCP routes with explicit public ports. The connector
keeps at most 64 pending requests. Start checks the original binding, uses the original
local port and consumes the pending request once. Status is read-only. Wait for a
serving or listening response before testing. If the connector restarted or the local
entry expired, release the request and issue a new one.

The default local socket is `control.sock` under the private state directory.
`BUNNY_HOLE_CONTROL_SOCKET` can select an absolute path ending in `.sock` directly
inside that directory. Use the same path for the connector and each CLI caller. Only the
default socket supports stale file recovery. On SIGTERM or Ctrl-C the host stops
accepting HTTP work and gives active requests up to two seconds to finish. A failed
drain results in a nonzero exit.

### Public trust anchor data

Only `webpki-roots` 1.0.12 has a package-specific CDLA-Permissive-2.0 exception. This
data provides public trust roots for HTTPS discovery and enrollment. It does not replace
direct QUIC certificate verification. Redistribution includes the
[packaged agreement](../third_party/webpki-roots.LICENSE) in both Rust images at
`/usr/share/licenses/webpki-roots/LICENSE`. Review the data and license again before
updating the dependency. Keep the agreement with any distributed native binary.

### Local HTTP check

Bind the host application listener to loopback and pair a direct QUIC connector. For a
management origin of `https://bunny-hole.example.test`, grant the device automatic,
temporary HTTP access to `api.example.test` with a loopback destination. Allow a
one-hour route lifetime and leave more than an hour on the grant. Start an HTTP service
on connector loopback port 8080 and run `bunny-hole http 8080 --name api`.

Wait for the serving response. From the host network namespace, send
`curl -N -H 'Host: api.example.test' http://127.0.0.1:8081/events` with the actual
application listener port and path. Stop it with `bunny-hole stop <request-id>`. This
check lasts at most 60 seconds. It does not configure DNS, TLS or public ingress.
Approval after a pending decision does not start forwarding automatically.

### HTTP through a separate application CDN

For a non-loopback application listener, explicitly enable
`BUNNY_HOLE_PUBLIC_HTTP=true`. Leave this unset until the application endpoint is
isolated from management. Use a separate CDN endpoint on the application port with
caching and retries disabled, preserve the viewer Host header, and provision TLS and DNS
for the exact granted hostname. Never point application hostnames at the management
listener. The same grant, route lifetime, and local destination checks apply to both
transports. A WebSocket carrying the connector session does not enable viewer WebSocket
upgrades.

After stopping a temporary HTTP route, disconnect the connector to allow cleanup. The
host checks for released reservations at startup and every two seconds. It waits for
both the registration and the active device session to disappear, then holds the
hostname for ten minutes before reuse. This does not remove shared CDN or DNS settings.
Persistent bindings and TCP reservations need separate cleanup.

### Local TCP check

This development check requires a direct QUIC host and a paired connector. Set
`BUNNY_HOLE_TCP_LOOPBACK=true` on the host before startup. The default is off. Run a
disposable echo service bound to 127.0.0.1 on connector port 8080. Grant the test device
automatic TCP access to exactly port 3100, with temporary routes, loopback destinations
and a one-hour route lifetime. Leave more than one hour on the grant. Run
`bunny-hole tcp 8080 --public-port 3100` on the device.

Only a listening response confirms that the host bound 127.0.0.1 on port 3100. Connect
from the host network namespace and verify the echo. Use `bunny-hole stop <request-id>`
to close it. The data path is limited to 60 seconds and does not renew. Use distinct
local and ingress ports, with ingress above 1023. Only explicit ports on a new
automatically approved TCP request activate this check. Pending approvals, persistent
requests and automatic port selection still use the decision flow only. A released port
may remain reserved until cleanup. No DNS, Anycast listener or public port is
provisioned.
