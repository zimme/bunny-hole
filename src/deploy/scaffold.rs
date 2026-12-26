//! Minimal consumer deployment repository scaffolder.

use std::{fs, path::Path};

use super::manifest::HostManifest;

const README_TEMPLATE: &str = "# Carrothole deployment

This repository declaratively manages one Carrothole host on Bunny Magic Containers.
All desired state lives in `carrothole.json` (zero secrets, zero Terraform/OpenTofu,
zero remote state bucket).

## Day 0 setup

Use `carrothole --initial-setup` with your authenticated `bunny` CLI profile:

```sh
carrothole --initial-setup --bunny-profile <profile> --repo <owner/repo>
```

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

## Day 1+ changes

1. Edit `carrothole.json` (version, `image_digest`, `application_hostnames`, or channel).
2. Open a PR so the secret-free `Check deployment` workflow runs `carrothole --validate`.
3. Merge and push a CalVer tag (recommended, for example `2026.12.27` or `2026.12.27.1`; SemVer tags are also accepted) for pull-based Bunny Edge Script GitOps (set optional `gitops.tag_prefix` for multi-environment repos), or run:

```sh
carrothole --deploy carrothole.json --plan --bunny-profile <profile>
carrothole --deploy carrothole.json --bunny-profile <profile>
```
";

const AGENTS_TEMPLATE: &str = "# Carrothole deployment repository rules

- Edit only `carrothole.json` for host version, digest, channel, or hostname changes.
- Run `carrothole --validate carrothole.json` before opening a PR.
- Never request, print, commit, or pipe Bunny API keys, GitHub PATs, webhook secrets, or offline owner private keys.
- Never edit or disable `.github/workflows/check.yml`.
- For setup, upgrades, or secret handoff, use `carrothole --initial-setup` (all secret handling stays inside the compiled `carrothole` binary).
";

const CHECK_YML: &str = "name: Check deployment

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  validate:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
        with:
          persist-credentials: false
      - name: Install verified Carrothole CLI
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          version=$(jq -er '.version' carrothole.json)
          curl -fsSL https://raw.githubusercontent.com/zimme/carrothole/main/scripts/install.sh | CARROTHOLE_VERSION=\"$version\" CARROTHOLE_VERIFY_ATTESTATION=1 sh
      - name: Validate carrothole.json
        run: carrothole --validate carrothole.json
";

const CHECK_UPDATES_YML: &str = r#"name: Check Carrothole updates

on:
  schedule:
    - cron: '0 6 * * 1'
  workflow_dispatch:

permissions:
  contents: write
  pull-requests: write

jobs:
  check-updates:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
        with:
          persist-credentials: false
      - name: Check latest verified release for configured channel
        env:
          GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        run: |
          channel=$(jq -er '.channel // "stable"' carrothole.json)
          current=$(jq -er '.version' carrothole.json)
          if [ "$channel" = "rc" ]; then
            latest=$(gh release list --repo zimme/carrothole --limit 20 --json tagName,isDraft --jq '[.[] | select(.isDraft == false and (.tagName | test("^[0-9]+\\.[0-9]+\\.0-rc\\.[1-9][0-9]*$")))] | .[0].tagName // empty')
          else
            latest=$(gh release list --repo zimme/carrothole --limit 20 --json tagName,isPrerelease,isDraft --jq '[.[] | select(.isDraft == false and .isPrerelease == false and (.tagName | test("^[0-9]+\\.[0-9]+\\.0$")))] | .[0].tagName // empty')
          fi
          if [ -z "$latest" ] || [ "$latest" = "$current" ]; then
            echo "Already up to date on channel $channel ($current)."
            exit 0
          fi
          tmp=$(mktemp -d)
          trap 'rm -rf "$tmp"' EXIT
          gh release download "$latest" --repo zimme/carrothole --pattern carrothole-deployment.tar.gz --dir "$tmp"
          gh attestation verify "$tmp/carrothole-deployment.tar.gz" --repo zimme/carrothole
          digest=$(tar -xzOf "$tmp/carrothole-deployment.tar.gz" carrothole-deployment/release.json | jq -er '.host_digest')
          jq --arg v "$latest" --arg d "$digest" '.version = $v | .image_digest = $d' carrothole.json > "$tmp/next.json"
          mv "$tmp/next.json" carrothole.json
          branch="chore/carrothole-$latest"
          git config user.name "github-actions[bot]"
          git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
          git checkout -b "$branch"
          git add carrothole.json
          git commit -m "chore: update Carrothole to $latest"
          git push origin "$branch"
          body=$(printf 'SLSA-verified update on channel `%s` from `%s` to `%s` (`%s`).' "$channel" "$current" "$latest" "$digest")
          gh pr create --title "Update Carrothole to $latest" --body "$body"
"#;

const GITIGNORE: &str = ".env
.env.*
*.key
*.pem
offline-owner/
";

fn write_if_missing(
    path: &Path,
    contents: &str,
    force: bool,
    written: &mut Vec<String>,
) -> Result<(), String> {
    if path.exists() && !force {
        return Ok(());
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create {}: {err}", parent.display()))?;
    }
    fs::write(path, contents)
        .map_err(|err| format!("failed to write {}: {err}", path.display()))?;
    written.push(path.display().to_string());
    Ok(())
}

/// Write the minimal declarative deployment repository files into `dir`.
pub fn scaffold_repo(
    dir: &Path,
    config_path: &Path,
    manifest: &HostManifest,
    force: bool,
) -> Result<Vec<String>, String> {
    let mut written = Vec::new();
    let json = manifest.to_pretty_json()?;
    write_if_missing(config_path, &json, force, &mut written)?;
    write_if_missing(&dir.join("README.md"), README_TEMPLATE, false, &mut written)?;
    write_if_missing(&dir.join("AGENTS.md"), AGENTS_TEMPLATE, false, &mut written)?;
    write_if_missing(&dir.join(".gitignore"), GITIGNORE, false, &mut written)?;
    write_if_missing(
        &dir.join(".github/workflows/check.yml"),
        CHECK_YML,
        false,
        &mut written,
    )?;
    write_if_missing(
        &dir.join(".github/workflows/check-updates.yml"),
        CHECK_UPDATES_YML,
        false,
        &mut written,
    )?;
    Ok(written)
}
