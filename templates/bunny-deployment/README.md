# Carrothole deployment repository

This repository declaratively manages one Carrothole host on Bunny Magic Containers.
All desired host configuration (domain, region, pinned release version, OCI digest,
release channel, owner public key commitment, and exact application hostnames) lives in
`carrothole.json`.

No Terraform, OpenTofu, remote state bucket, or Bunny API keys in GitHub are required.

## Day 0 setup

1. Ensure `carrothole` and `bunny` are installed (`bunny login` completed once).
2. Run the hidden operator setup command from this repository:

```sh
carrothole --initial-setup \
  --domain example.com \
  --region SE \
  --bunny-profile <profile> \
  --repo <owner/repo>
```

The command handles everything in one leak-free pass:

- Generates your offline hybrid `Ed25519 + ML-DSA-65` owner identity under
  `~/.config/carrothole/offline-owner` and writes only the 64-hex public commitment to
  `carrothole.json`.
- Creates or updates the Bunny DNS zone (when `manage_dns` is `true`), Magic
  Containers app, and hardened management/application Pull Zones (no cache, no retries,
  legacy TLS 1.0/1.1 disabled, WebSockets on management only).
- Mints a resource-pinned scoped Bunny API key and random webhook secret strictly in
  memory, deploys the pull-based Bunny Edge Script reconciler, stores both values in
  Bunny's encrypted write-only Edge Script secrets, and registers the GitHub webhook.
- For private repositories, opens a local one-shot loopback form with a pre-filled
  GitHub fine-grained PAT link (`contents: read` on this repo only) so the token goes
  directly into Bunny without touching AI chat, shell history, or logs.

Pass `--public-repo` for public deployment repositories (no GitHub read token needed),
`--no-gitops` to skip the Edge Script and manage deploys manually via
`carrothole --deploy`, or `--scaffold-only` to generate files without touching Bunny.

## Claim ownership and first tunnel

1. Back up `~/.config/carrothole/offline-owner` privately offline (keep
   `~/.config/carrothole` out of any dotfiles repo).
2. Open `https://carrothole.<domain>`, expand **Register the first owner passkey**,
   and click **Create registration challenge**.
3. In a private terminal, run `carrothole owner-passkey`, paste the challenge JSON,
   verify the host fingerprint, type `yes`, and paste the returned one-time signature
   back into the dashboard to register your passkey.
4. Click **Continue with passkey** to sign in.
5. Run `carrothole login <domain>`, approve the device in the dashboard, start
   `carrothole connector`, and expose a service (for example `carrothole http 3000`).

## Day 1+ changes (declarative GitOps)

1. Edit `carrothole.json` (version, `image_digest`, `channel`, `application_hostnames`,
   or `provisioning`).
2. Open a pull request. The secret-free `Check deployment` workflow verifies the release
   manifest with `carrothole --validate carrothole.json`.
3. Merge and push a CalVer tag (recommended, for example `2026.12.27` or
   `2026.12.27.1`; SemVer tags are also accepted) or publish a matching GitHub
   Release. Bunny's Edge Script verifies the webhook HMAC, fetches `carrothole.json` at
   that exact tag, validates every invariant, and converges Bunny. Set optional
   `gitops.tag_prefix` only if you want a custom prefix such as `prod-`.

To run the same reconciler manually instead of using the webhook:

```sh
carrothole --deploy carrothole.json --plan --bunny-profile <profile>
carrothole --deploy carrothole.json --bunny-profile <profile>
```

## Automated update PRs

`.github/workflows/check-updates.yml` runs weekly (or on demand) with zero Bunny
secrets. It checks `zimme/carrothole` releases matching `channel` (`stable` or `rc`),
verifies the GitHub SLSA attestation on `carrothole-deployment.tar.gz`, and opens a PR
updating `version` and `image_digest` in `carrothole.json`.

## Rules for AI agents

Read [AGENTS.md](AGENTS.md) and
[.agents/skills/carrothole-setup/SKILL.md](.agents/skills/carrothole-setup/SKILL.md)
before making changes. Never request, print, or commit secrets.
