# Compatible Versioning

Bunny Hole follows the canonical
[Compatible Versioning specification](https://gitlab.com/staltz/comver), expressed in
its recommended SemVer-compatible `MAJOR.MINOR.0` form. The patch component is always
zero and must never be incremented. Major zero follows exactly the same compatibility
rules as every other major version.

## Declared public API

The documented CLI, configuration variables, OCI image names, entry points,
management health and discovery endpoints, and [security guarantees](threat-model.md)
form the public contract. The wire format, SQLite schema, internal modules and test
fixtures are private. Deploy the host and connector from the same release.

A breaking change, including a breaking bug fix, increments the major and resets
the minor to zero. A compatible change increments the minor. Before stable release,
use `MAJOR.MINOR.0-rc.N` with positive increasing N and explicit evaluation opt-in.
A stable release closes that candidate line. Never move a tag or overwrite an asset.

## Release procedure

1. Set the package version in `Cargo.toml`, update the matching `Cargo.lock` entry,
   and run the [validation gates](development.md). Review and merge to main.
2. Wait for successful [CI](../.github/workflows/ci.yml) for the push to main
   at that exact commit. The platform jobs (`production-image`, `connector-arm64`,
   `cli-darwin-arm64`, `cli-windows-amd64`) keep the tested container images, native
   binaries/archives (`linux/amd64`, `linux/arm64`, `darwin/arm64`, `windows/amd64`),
   and deployment template inputs in four immutable Actions artifacts tied to that exact
   CI run and attempt for 30 days. Verify the Release environment requires human
   review (or matches the repository's configured protection) and permits the intended tag.
3. Push the exact version tag. The [release workflow](../.github/workflows/release.yml)
   checks the tag and verifies all four CI artifacts, attempt IDs, and digests before
   requesting approval. The protected job verifies the exact same artifacts again,
   publishes `bunny-hole-host` (`linux/amd64`) and the multi-arch
   `bunny-hole-connector` index (`linux/amd64` + `linux/arm64`), renders Homebrew, Scoop,
   Winget, and Chocolatey manifests from `SHA256SUMS`, generates SPDX SBOMs, and attests
   all images, archives, binaries, and manifests. Never publish manually.
4. Verify the `bunny-hole-host` and multi-arch `bunny-hole-connector` GHCR digests,
   provenance, SBOMs, deployment archive, platform archive checksums, and rendered
   package manifests before deployment. Record failures and use a new version for any
   replacement.

`BUILD-INFO.txt` links to the CI attempt that produced the released images and
binaries. If the artifact is missing or expired, rerun **all jobs** for that push
to main and wait for success before rerunning all jobs of a release that has yet
to publish assets. If a release has published any assets, preserve them and use a new version.
