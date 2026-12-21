#!/usr/bin/env python3
"""Render Homebrew, Scoop, Winget, and Chocolatey manifests from verified SHA256SUMS."""

import argparse
import json
from pathlib import Path
import re
import sys


VERSION_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

REQUIRED_ARCHIVES = (
    "carrothole-darwin-arm64.tar.gz",
    "carrothole-linux-amd64.tar.gz",
    "carrothole-linux-arm64.tar.gz",
    "carrothole-windows-amd64.zip",
)


def parse_checksums(path: Path) -> dict[str, str]:
    digests: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            raise ValueError(f"Malformed SHA256SUMS line: {raw!r}")
        digest = parts[0].lower()
        name = parts[1].lstrip("*")
        if not SHA256_RE.fullmatch(digest):
            raise ValueError(f"Invalid SHA-256 digest for {name}: {parts[0]!r}")
        if name in digests:
            raise ValueError(f"Duplicate SHA256SUMS entry for {name}")
        digests[name] = digest

    missing = [name for name in REQUIRED_ARCHIVES if name not in digests]
    if missing:
        raise ValueError(f"Missing required archives in SHA256SUMS: {', '.join(missing)}")
    return digests


def render_homebrew(version: str, repo: str, digests: dict[str, str]) -> str:
    base = f"https://github.com/{repo}/releases/download/{version}"
    return f"""# typed: false
# frozen_string_literal: true

class Carrothole < Formula
  desc "Post-quantum encrypted tunnels over Bunny CDN"
  homepage "https://github.com/{repo}"
  version "{version}"
  license "MIT"

  on_macos do
    on_arm do
      url "{base}/carrothole-darwin-arm64.tar.gz"
      sha256 "{digests['carrothole-darwin-arm64.tar.gz']}"
    end
  end

  on_linux do
    on_arm do
      url "{base}/carrothole-linux-arm64.tar.gz"
      sha256 "{digests['carrothole-linux-arm64.tar.gz']}"
    end
    on_intel do
      url "{base}/carrothole-linux-amd64.tar.gz"
      sha256 "{digests['carrothole-linux-amd64.tar.gz']}"
    end
  end

  def install
    bin.install "carrothole"
    bin.install "carrothole-controller" if File.exist?("carrothole-controller")
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/carrothole --version")
  end
end
"""


def render_scoop(version: str, repo: str, digests: dict[str, str]) -> str:
    url = f"https://github.com/{repo}/releases/download/{version}/carrothole-windows-amd64.zip"
    manifest = {
        "version": version,
        "description": "Post-quantum encrypted tunnels over Bunny CDN",
        "homepage": f"https://github.com/{repo}",
        "license": "MIT",
        "architecture": {
            "64bit": {
                "url": url,
                "hash": digests["carrothole-windows-amd64.zip"],
            }
        },
        "bin": "carrothole.exe",
        "checkver": {
            "github": f"https://github.com/{repo}",
        },
        "autoupdate": {
            "architecture": {
                "64bit": {
                    "url": f"https://github.com/{repo}/releases/download/$version/carrothole-windows-amd64.zip",
                    "hash": {
                        "url": f"https://github.com/{repo}/releases/download/$version/SHA256SUMS",
                    },
                }
            }
        },
    }
    return json.dumps(manifest, indent=2) + "\n"


def render_winget(version: str, repo: str, digests: dict[str, str]) -> dict[str, str]:
    owner = repo.split("/", 1)[0]
    win_url = f"https://github.com/{repo}/releases/download/{version}/carrothole-windows-amd64.zip"
    win_sha = digests["carrothole-windows-amd64.zip"].upper()
    version_yaml = f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.version.1.6.0.schema.json
PackageIdentifier: Zimme.Carrothole
PackageVersion: {version}
DefaultLocale: en-US
ManifestType: version
ManifestVersion: 1.6.0
"""
    installer_yaml = f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.installer.1.6.0.schema.json
PackageIdentifier: Zimme.Carrothole
PackageVersion: {version}
InstallerType: zip
NestedInstallerType: portable
NestedInstallerFiles:
  - RelativeFilePath: carrothole.exe
    PortableCommandAlias: carrothole
Installers:
  - Architecture: x64
    InstallerUrl: {win_url}
    InstallerSha256: {win_sha}
ManifestType: installer
ManifestVersion: 1.6.0
"""
    locale_yaml = f"""# yaml-language-server: $schema=https://aka.ms/winget-manifest.defaultLocale.1.6.0.schema.json
PackageIdentifier: Zimme.Carrothole
PackageVersion: {version}
PackageLocale: en-US
Publisher: {owner}
PublisherUrl: https://github.com/{owner}
PackageName: Carrothole
PackageUrl: https://github.com/{repo}
License: MIT
LicenseUrl: https://github.com/{repo}/blob/{version}/LICENSE
ShortDescription: Post-quantum encrypted tunnels over Bunny CDN.
Tags:
  - tunnel
  - cli
  - bunny
  - post-quantum
ManifestType: defaultLocale
ManifestVersion: 1.6.0
"""
    return {
        "Zimme.Carrothole.yaml": version_yaml,
        "Zimme.Carrothole.installer.yaml": installer_yaml,
        "Zimme.Carrothole.locale.en-US.yaml": locale_yaml,
    }


def render_chocolatey(version: str, repo: str, digests: dict[str, str]) -> tuple[str, str]:
    owner = repo.split("/", 1)[0]
    win_url = f"https://github.com/{repo}/releases/download/{version}/carrothole-windows-amd64.zip"
    win_sha = digests["carrothole-windows-amd64.zip"]
    nuspec = f"""<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>carrothole</id>
    <version>{version}</version>
    <title>Carrothole CLI</title>
    <authors>{owner}</authors>
    <projectUrl>https://github.com/{repo}</projectUrl>
    <licenseUrl>https://github.com/{repo}/blob/{version}/LICENSE</licenseUrl>
    <requireLicenseAcceptance>false</requireLicenseAcceptance>
    <summary>Post-quantum encrypted tunnels over Bunny CDN.</summary>
    <description>Carrothole CLI exposes local HTTP, TCP, and UDP services through a self-hosted Bunny CDN tunnel endpoint using post-quantum encrypted connections.</description>
    <tags>carrothole tunnel cli bunny post-quantum</tags>
  </metadata>
  <files>
    <file src="tools\\**" target="tools" />
  </files>
</package>
"""
    install_ps1 = f"""$ErrorActionPreference = 'Stop'
$toolsDir = "$(Split-Path -parent $MyInvocation.MyCommand.Definition)"
$packageArgs = @{{
  packageName    = $env:ChocolateyPackageName
  unzipLocation  = $toolsDir
  url64bit       = '{win_url}'
  checksum64     = '{win_sha}'
  checksumType64 = 'sha256'
}}
Install-ChocolateyZipPackage @packageArgs
"""
    return nuspec, install_ps1


def render_all(version: str, repo: str, checksums: Path, out: Path) -> None:
    if not VERSION_RE.fullmatch(version):
        raise ValueError(f"Invalid version: {version!r}")
    if not REPO_RE.fullmatch(repo):
        raise ValueError(f"Invalid repository: {repo!r}")
    digests = parse_checksums(checksums)

    homebrew_dir = out / "homebrew"
    scoop_dir = out / "scoop"
    winget_dir = out / "winget"
    choco_tools_dir = out / "chocolatey" / "tools"
    for directory in (homebrew_dir, scoop_dir, winget_dir, choco_tools_dir):
        directory.mkdir(parents=True, exist_ok=True)

    (homebrew_dir / "carrothole.rb").write_text(
        render_homebrew(version, repo, digests), encoding="utf-8"
    )
    (scoop_dir / "carrothole.json").write_text(
        render_scoop(version, repo, digests), encoding="utf-8"
    )
    for filename, content in render_winget(version, repo, digests).items():
        (winget_dir / filename).write_text(content, encoding="utf-8")
    nuspec, install_ps1 = render_chocolatey(version, repo, digests)
    (out / "chocolatey" / "carrothole.nuspec").write_text(nuspec, encoding="utf-8")
    (choco_tools_dir / "chocolateyinstall.ps1").write_text(install_ps1, encoding="utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", required=True)
    parser.add_argument("--repo", required=True)
    parser.add_argument("--checksums", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        render_all(args.version, args.repo, args.checksums, args.out)
    except (OSError, ValueError) as error:
        sys.exit(f"render-package-manifests: {error}")


if __name__ == "__main__":
    main()
