"""Offline tests for Homebrew, Scoop, Winget, and Chocolatey manifest generation."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "render-package-manifests.py"
DIGESTS = {
    "carrothole-darwin-arm64.tar.gz": "1" * 64,
    "carrothole-linux-amd64.tar.gz": "2" * 64,
    "carrothole-linux-arm64.tar.gz": "3" * 64,
    "carrothole-windows-amd64.zip": "a" * 64,
}


class PackageManifestsTest(unittest.TestCase):
    def run_render(self, checksums_text: str, version: str = "1.2.3-rc.1"):
        tmp = tempfile.TemporaryDirectory()
        base = Path(tmp.name)
        sums = base / "SHA256SUMS"
        sums.write_text(checksums_text, encoding="utf-8")
        out = base / "out"
        proc = subprocess.run(
            [
                sys.executable,
                str(SCRIPT),
                "--version",
                version,
                "--repo",
                "zimme/carrothole",
                "--checksums",
                str(sums),
                "--out",
                str(out),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        return tmp, out, proc

    def valid_sums(self) -> str:
        return "".join(f"{digest}  {name}\n" for name, digest in DIGESTS.items())

    def test_renders_all_package_manager_manifests(self):
        tmp, out, proc = self.run_render(self.valid_sums())
        try:
            self.assertEqual(proc.returncode, 0, proc.stderr)

            formula = (out / "homebrew" / "carrothole.rb").read_text(encoding="utf-8")
            self.assertIn("class Carrothole < Formula", formula)
            self.assertIn('version "1.2.3-rc.1"', formula)
            for name in (
                "carrothole-darwin-arm64.tar.gz",
                "carrothole-linux-amd64.tar.gz",
                "carrothole-linux-arm64.tar.gz",
            ):
                self.assertIn(name, formula)
                self.assertIn(DIGESTS[name], formula)

            scoop = json.loads((out / "scoop" / "carrothole.json").read_text(encoding="utf-8"))
            self.assertEqual(scoop["version"], "1.2.3-rc.1")
            self.assertEqual(
                scoop["architecture"]["64bit"]["hash"], DIGESTS["carrothole-windows-amd64.zip"]
            )
            self.assertEqual(
                scoop["architecture"]["64bit"]["url"],
                "https://github.com/zimme/carrothole/releases/download/1.2.3-rc.1/carrothole-windows-amd64.zip",
            )

            winget_dir = out / "winget"
            installer = (winget_dir / "Zimme.Carrothole.installer.yaml").read_text(encoding="utf-8")
            self.assertIn("PackageVersion: 1.2.3-rc.1", installer)
            self.assertIn(f"InstallerSha256: {DIGESTS['carrothole-windows-amd64.zip'].upper()}", installer)
            self.assertIn("RelativeFilePath: carrothole.exe", installer)
            self.assertTrue((winget_dir / "Zimme.Carrothole.yaml").is_file())
            self.assertTrue((winget_dir / "Zimme.Carrothole.locale.en-US.yaml").is_file())

            nuspec_text = (out / "chocolatey" / "carrothole.nuspec").read_text(encoding="utf-8")
            root = ET.fromstring(nuspec_text)
            ns = {"n": "http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd"}
            self.assertEqual(root.find("n:metadata/n:id", ns).text, "carrothole")
            self.assertEqual(root.find("n:metadata/n:version", ns).text, "1.2.3-rc.1")

            choco_ps1 = (
                out / "chocolatey" / "tools" / "chocolateyinstall.ps1"
            ).read_text(encoding="utf-8")
            self.assertIn("Install-ChocolateyZipPackage", choco_ps1)
            self.assertIn(DIGESTS["carrothole-windows-amd64.zip"], choco_ps1)
        finally:
            tmp.cleanup()

    def test_rejects_missing_archive(self):
        lines = self.valid_sums().splitlines()[:-1]
        tmp, _, proc = self.run_render("\n".join(lines) + "\n")
        try:
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Missing required archives", proc.stderr)
        finally:
            tmp.cleanup()

    def test_rejects_malformed_digest(self):
        bad = self.valid_sums().replace(DIGESTS["carrothole-windows-amd64.zip"], "xyz")
        tmp, _, proc = self.run_render(bad)
        try:
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("Invalid SHA-256 digest", proc.stderr)
        finally:
            tmp.cleanup()


if __name__ == "__main__":
    unittest.main()
