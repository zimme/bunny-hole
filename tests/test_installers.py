"""Offline tests for POSIX and PowerShell installers."""

import functools
import hashlib
import http.server
import io
import os
from pathlib import Path
import platform
import stat
import subprocess
import tarfile
import tempfile
import threading
import unittest


ROOT = Path(__file__).resolve().parents[1]
INSTALL_SH = ROOT / "scripts" / "install.sh"
INSTALL_PS1 = ROOT / "scripts" / "install.ps1"


def current_target() -> str:
    system = platform.system()
    machine = platform.machine().lower()
    if system == "Linux":
        if machine in ("x86_64", "amd64"):
            return "linux-amd64"
        if machine in ("aarch64", "arm64"):
            return "linux-arm64"
    if system == "Darwin" and machine in ("arm64", "aarch64"):
        return "darwin-arm64"
    raise unittest.SkipTest(f"Unsupported host target for install.sh test: {system}/{machine}")


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        pass


class InstallersTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.serve_dir = self.base / "serve"
        self.serve_dir.mkdir()
        self.install_dir = self.base / "bin"
        self.target = current_target()
        self.archive_name = f"bunny-hole-{self.target}.tar.gz"
        self.archive_path = self.serve_dir / self.archive_name
        self.build_archive(self.archive_path)
        self.digest = hashlib.sha256(self.archive_path.read_bytes()).hexdigest()
        (self.serve_dir / "SHA256SUMS").write_text(
            f"{self.digest}  {self.archive_name}\n", encoding="utf-8"
        )
        handler = functools.partial(QuietHandler, directory=str(self.serve_dir))
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.tmp.cleanup()

    def build_archive(self, destination: Path) -> None:
        script = b"#!/bin/sh\necho 'bunny-hole 1.2.3'\n"
        with tarfile.open(destination, "w:gz") as tar:
            info = tarfile.TarInfo("bunny-hole")
            info.size = len(script)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(script))

    def run_installer(self) -> subprocess.CompletedProcess[str]:
        env = dict(os.environ)
        env.update(
            {
                "BUNNY_HOLE_REPO": "zimme/bunny-hole",
                "BUNNY_HOLE_VERSION": "1.2.3",
                "BUNNY_HOLE_BASE_URL": f"http://127.0.0.1:{self.port}",
                "BUNNY_HOLE_INSTALL_DIR": str(self.install_dir),
                "BUNNY_HOLE_VERIFY_ATTESTATION": "0",
            }
        )
        return subprocess.run(
            ["sh", str(INSTALL_SH)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_install_sh_verifies_checksum_and_installs_executable(self):
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stderr)
        binary = self.install_dir / "bunny-hole"
        self.assertTrue(binary.is_file())
        mode = stat.S_IMODE(binary.stat().st_mode)
        self.assertEqual(mode, 0o755)
        self.assertIn("bunny-hole 1.2.3", result.stdout)

    def test_install_sh_rejects_tampered_checksum(self):
        bad = "0" * 64
        (self.serve_dir / "SHA256SUMS").write_text(
            f"{bad}  {self.archive_name}\n", encoding="utf-8"
        )
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA-256 mismatch", result.stderr)
        self.assertFalse((self.install_dir / "bunny-hole").exists())

    def test_install_sh_rejects_missing_checksum_entry(self):
        (self.serve_dir / "SHA256SUMS").write_text(
            f"{self.digest}  bunny-hole-other.tar.gz\n", encoding="utf-8"
        )
        result = self.run_installer()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("missing", result.stderr)
        self.assertFalse((self.install_dir / "bunny-hole").exists())

    def test_install_ps1_enforces_sha256_verification(self):
        content = INSTALL_PS1.read_text(encoding="utf-8")
        self.assertIn("Get-FileHash -Algorithm SHA256", content)
        self.assertIn("SHA256SUMS", content)
        self.assertIn("SHA-256 mismatch", content)
        self.assertIn("bunny-hole-windows-amd64.zip", content)
        self.assertIn("Remove-Item -Path $TempDir -Recurse -Force", content)


if __name__ == "__main__":
    unittest.main()
