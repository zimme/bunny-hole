"""Offline behavior checks for multi-platform release artifact selection and validation."""

from contextlib import redirect_stdout
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile


spec = importlib.util.spec_from_file_location(
    "fetch_release_inputs", Path(__file__).resolve().parents[1] / "scripts/fetch-release-inputs.py"
)
release = importlib.util.module_from_spec(spec)
spec.loader.exec_module(release)

COMMIT = "a" * 40
REPOSITORY_ID = 42
RUN_ID = 200
VERSION = "1.2.0"


class ReleaseInputsTest(unittest.TestCase):
    def setUp(self):
        self.run = {
            "id": RUN_ID,
            "run_attempt": 2,
            "event": "push",
            "head_branch": "main",
            "head_sha": COMMIT,
            "status": "completed",
            "conclusion": "success",
            "path": ".github/workflows/ci.yml@main",
            "repository": {"id": REPOSITORY_ID},
            "head_repository": {"id": REPOSITORY_ID},
        }
        self.runs = [self.run]
        self.builds = {
            "release-inputs": {
                "commit": COMMIT,
                "version": VERSION,
                "run_id": RUN_ID,
                "run_attempt": 2,
                "host_id": "sha256:" + "1" * 64,
                "connector_id": "sha256:" + "2" * 64,
            },
            "release-cli-linux-arm64": {
                "commit": COMMIT,
                "version": VERSION,
                "run_id": RUN_ID,
                "run_attempt": 2,
                "connector_id": "sha256:" + "3" * 64,
                "connector_tar_sha256": "sha256:" + "4" * 64,
            },
            "release-cli-darwin-arm64": {
                "commit": COMMIT,
                "version": VERSION,
                "run_id": RUN_ID,
                "run_attempt": 2,
            },
            "release-cli-windows-amd64": {
                "commit": COMMIT,
                "version": VERSION,
                "run_id": RUN_ID,
                "run_attempt": 2,
            },
        }
        self.files = {
            prefix: dict.fromkeys(expected_files, b"example payload")
            for prefix, expected_files, _, _ in release.PLATFORM_ARTIFACTS
        }
        self.artifacts = {}
        for idx, (prefix, _, _, _) in enumerate(release.PLATFORM_ARTIFACTS, start=300):
            self.artifacts[prefix] = {
                "id": idx,
                "name": f"{prefix}-{COMMIT}-2",
                "expired": False,
                "workflow_run": {
                    "id": RUN_ID,
                    "repository_id": REPOSITORY_ID,
                    "head_repository_id": REPOSITORY_ID,
                    "head_branch": "main",
                    "head_sha": COMMIT,
                },
            }

    def fetch(self, corrupt_prefix=None, expected=None, extract=True):
        payloads = {}
        for prefix, _, meta_name, _ in release.PLATFORM_ARTIFACTS:
            if prefix not in self.artifacts:
                continue
            self.files[prefix][meta_name] = json.dumps(self.builds[prefix])
            data = io.BytesIO()
            with zipfile.ZipFile(data, "w") as archive:
                for name, payload in self.files[prefix].items():
                    archive.writestr(name, payload)
            payload = data.getvalue()
            payloads[self.artifacts[prefix]["id"]] = payload
            self.artifacts[prefix].setdefault("digest", "sha256:" + hashlib.sha256(payload).hexdigest())

        def list_api(command):
            path = command[-1]
            if path.startswith("repos/owner/repo/actions/workflows/ci.yml/runs?"):
                return json.dumps([{"workflow_runs": self.runs}])
            self.assertTrue(path.startswith(f"repos/owner/repo/actions/runs/{RUN_ID}/artifacts?"))
            return json.dumps([{"artifacts": list(self.artifacts.values())}])

        def download(command, *, stdout, check):
            self.assertTrue(check)
            artifact_id = int(command[-1].split("/")[-2])
            payload = payloads[artifact_id]
            corrupt_id = self.artifacts[corrupt_prefix]["id"] if corrupt_prefix else None
            stdout.write(payload + b"corruption" if artifact_id == corrupt_id else payload)

        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "inputs"
            with (
                patch.object(release.subprocess, "check_output", side_effect=list_api),
                patch.object(release.subprocess, "run", side_effect=download),
                redirect_stdout(io.StringIO()),
            ):
                try:
                    result = release.fetch_inputs(
                        "owner/repo", REPOSITORY_ID, COMMIT, VERSION,
                        destination if extract else None, expected,
                    )
                except ValueError:
                    self.assertFalse(destination.exists())
                    raise
            if extract:
                expected_names = set().union(
                    *(expected_files for _, expected_files, _, _ in release.PLATFORM_ARTIFACTS)
                )
                self.assertEqual({path.name for path in destination.iterdir()}, expected_names)
            else:
                self.assertFalse(destination.exists())
            return result

    def test_accepts_exact_successful_push_and_ignores_newer_ineligible_runs(self):
        self.runs.extend([
            {**self.run, "id": 201, "event": "pull_request"},
            {**self.run, "id": 202, "head_sha": "b" * 40},
            {**self.run, "id": 203, "head_repository": {"id": 99}},
            {**self.run, "id": 204, "conclusion": "failure"},
        ])
        ci_run, selected = self.fetch(extract=False)
        self.assertEqual(ci_run, f"{RUN_ID}/attempts/2")
        self.assertEqual(set(selected.keys()), {p for p, _, _, _ in release.PLATFORM_ARTIFACTS})
        self.assertEqual(self.fetch(expected=selected), (ci_run, selected))

    def test_rejects_missing_platform_artifact(self):
        del self.artifacts["release-cli-windows-amd64"]
        with self.assertRaisesRegex(ValueError, "Expected one unexpired"):
            self.fetch()

    def test_rejects_artifact_that_changed_after_preflight(self):
        _, selected = self.fetch(extract=False)
        self.artifacts["release-cli-darwin-arm64"]["id"] += 1
        with self.assertRaisesRegex(ValueError, "changed since release preflight"):
            self.fetch(expected=selected)

    def test_rejects_missing_successful_push(self):
        self.run["status"] = "in_progress"
        with self.assertRaisesRegex(ValueError, "No successful main CI push"):
            self.fetch()

    def test_rejects_expired_or_stale_attempt_artifact(self):
        self.artifacts["release-inputs"]["expired"] = True
        with self.assertRaisesRegex(ValueError, "Expected one unexpired"):
            self.fetch()
        self.artifacts["release-inputs"]["expired"] = False
        self.run["run_attempt"] += 1
        with self.assertRaisesRegex(ValueError, "Expected one unexpired"):
            self.fetch()

    def test_rejects_corrupted_zip(self):
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.fetch(corrupt_prefix="release-cli-linux-arm64")

    def test_rejects_wrong_build_metadata(self):
        self.builds["release-cli-darwin-arm64"]["version"] = "2.0.0"
        with self.assertRaisesRegex(ValueError, "CI build metadata"):
            self.fetch()

    def test_rejects_identical_amd64_and_arm64_connector_ids(self):
        self.builds["release-cli-linux-arm64"]["connector_id"] = self.builds["release-inputs"]["connector_id"]
        with self.assertRaisesRegex(ValueError, "CI build metadata"):
            self.fetch()

    def test_rejects_unexpected_archive_names(self):
        self.files["release-cli-windows-amd64"]["../escape"] = b"untrusted content"
        with self.assertRaisesRegex(ValueError, "Unexpected CI artifact contents"):
            self.fetch()


if __name__ == "__main__":
    unittest.main()
