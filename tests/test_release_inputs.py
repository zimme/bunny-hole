"""Offline behavior checks for release artifact selection and validation."""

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
        self.build = {
            "commit": COMMIT,
            "version": VERSION,
            "run_id": RUN_ID,
            "run_attempt": 2,
            "host_id": "sha256:" + "1" * 64,
            "connector_id": "sha256:" + "2" * 64,
        }
        self.files = dict.fromkeys(release.BUNDLE_FILES, b"example payload")
        self.artifact = {
            "id": 300,
            "name": f"release-inputs-{COMMIT}-2",
            "expired": False,
            "workflow_run": {
                "id": RUN_ID,
                "repository_id": REPOSITORY_ID,
                "head_repository_id": REPOSITORY_ID,
                "head_branch": "main",
                "head_sha": COMMIT,
            },
        }
        self.artifacts = [self.artifact]

    def fetch(self, corrupt=False, expected=None, extract=True):
        self.files["build.json"] = json.dumps(self.build)
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            for name, payload in self.files.items():
                archive.writestr(name, payload)
        payload = data.getvalue()
        self.artifact.setdefault("digest", "sha256:" + hashlib.sha256(payload).hexdigest())

        def list_api(command):
            path = command[-1]
            if path.startswith("repos/owner/repo/actions/workflows/ci.yml/runs?"):
                return json.dumps([{"workflow_runs": self.runs}])
            self.assertTrue(path.startswith(f"repos/owner/repo/actions/runs/{RUN_ID}/artifacts?"))
            return json.dumps([{"artifacts": self.artifacts}])

        def download(command, *, stdout, check):
            self.assertTrue(check)
            self.assertEqual(command[-1], "repos/owner/repo/actions/artifacts/300/zip")
            stdout.write(payload + b"corruption" if corrupt else payload)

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
                self.assertEqual({path.name for path in destination.iterdir()}, release.BUNDLE_FILES)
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
        ci_run, artifact_id, artifact_digest = self.fetch(extract=False)
        self.assertEqual(ci_run, f"{RUN_ID}/attempts/2")
        self.assertEqual(self.fetch(expected=(artifact_id, artifact_digest)), (ci_run, artifact_id, artifact_digest))

    def test_rejects_artifact_that_changed_after_preflight(self):
        _, artifact_id, artifact_digest = self.fetch(extract=False)
        self.artifact["id"] += 1
        with self.assertRaisesRegex(ValueError, "changed since release preflight"):
            self.fetch(expected=(artifact_id, artifact_digest))

    def test_rejects_missing_successful_push(self):
        self.run["status"] = "in_progress"
        with self.assertRaisesRegex(ValueError, "No successful main CI push"):
            self.fetch()

    def test_rejects_expired_or_stale_attempt_artifact(self):
        self.artifact["expired"] = True
        with self.assertRaisesRegex(ValueError, "Expected one unexpired"):
            self.fetch()
        self.artifact["expired"] = False
        self.run["run_attempt"] += 1
        with self.assertRaisesRegex(ValueError, "Expected one unexpired"):
            self.fetch()

    def test_rejects_corrupted_zip(self):
        with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
            self.fetch(corrupt=True)

    def test_rejects_wrong_build_metadata(self):
        self.build["version"] = "2.0.0"
        with self.assertRaisesRegex(ValueError, "CI build metadata"):
            self.fetch()

    def test_rejects_unexpected_archive_names(self):
        self.files["../escape"] = b"untrusted content"
        with self.assertRaisesRegex(ValueError, "Unexpected CI artifact contents"):
            self.fetch()


if __name__ == "__main__":
    unittest.main()
