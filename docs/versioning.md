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
2. Verify required reviewers on the Release environment and that its tag policy
   permits the intended version. Only tag a reviewed, validated main commit.
3. Push the exact version tag. A human must approve the protected
   [release workflow](../.github/workflows/release.yml). Never publish manually.
4. Verify the `bunny-hole-host` and `bunny-hole-connector` GHCR digests,
   provenance, SBOMs, deployment archive and Linux amd64 executable checksums before deployment.
   Record failures and use a new version for any replacement.
