"""Retrieve the immutable inputs of a successful main CI attempt."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import zipfile


BUNDLE_FILES = {
    "build.json",
    "host.tar",
    "connector.tar",
    "deployment.tar",
    "bunny-hole-host-linux-amd64",
    "bunny-hole-linux-amd64",
    "LICENSE",
    "webpki-roots.LICENSE",
}
SHA256 = re.compile(r"sha256:[0-9a-f]{64}")


def fetch_inputs(repository, repository_id, commit, version, destination=None, expected=None):
    def api(path, field):
        pages = json.loads(subprocess.check_output(
            ["gh", "api", "--paginate", "--slurp", f"repos/{repository}/{path}"]
        ))
        return [item for page in pages for item in page[field]]

    runs = api(
        f"actions/workflows/ci.yml/runs?event=push&branch=main&status=success&head_sha={commit}&per_page=100",
        "workflow_runs",
    )
    eligible = [
        run for run in runs
        if run["event"] == "push"
        and run["head_branch"] == "main"
        and run["head_sha"] == commit
        and run["status"] == "completed"
        and run["conclusion"] == "success"
        and run["path"].split("@", 1)[0] == ".github/workflows/ci.yml"
        and run["repository"]["id"] == repository_id
        and run["head_repository"]["id"] == repository_id
    ]
    if not eligible:
        raise ValueError(f"No successful main CI push for {commit}")
    run = max(eligible, key=lambda item: item["id"])
    run_id = run["id"]
    attempt = run["run_attempt"]
    name = f"release-inputs-{commit}-{attempt}"
    artifacts = api(f"actions/runs/{run_id}/artifacts?name={name}&per_page=100", "artifacts")
    expected_run = {
        "id": run_id,
        "repository_id": repository_id,
        "head_repository_id": repository_id,
        "head_branch": "main",
        "head_sha": commit,
    }
    matches = [
        artifact for artifact in artifacts
        if artifact["name"] == name
        and artifact["expired"] is False
        and all(artifact["workflow_run"].get(key) == value for key, value in expected_run.items())
    ]
    if len(matches) != 1 or not SHA256.fullmatch(matches[0].get("digest") or ""):
        raise ValueError(f"Expected one unexpired, digest-verified {name} in CI run {run_id}")

    artifact = matches[0]
    selection = (str(artifact["id"]), artifact["digest"])
    if expected is not None and selection != expected:
        raise ValueError("Selected CI artifact changed since release preflight")
    with tempfile.TemporaryFile() as archive:
        subprocess.run(
            ["gh", "api", f"repos/{repository}/actions/artifacts/{artifact['id']}/zip"],
            stdout=archive,
            check=True,
        )
        archive.seek(0)
        digest = hashlib.file_digest(archive, "sha256").hexdigest()
        if f"sha256:{digest}" != artifact["digest"]:
            raise ValueError("CI artifact SHA-256 mismatch")
        with zipfile.ZipFile(archive) as bundle:
            if sorted(bundle.namelist()) != sorted(BUNDLE_FILES):
                raise ValueError("Unexpected CI artifact contents")
            build = json.loads(bundle.read("build.json"))
            if (
                build["commit"] != commit
                or build["version"] != version
                or build["run_id"] != run_id
                or build["run_attempt"] != attempt
                or not SHA256.fullmatch(build["host_id"])
                or not SHA256.fullmatch(build["connector_id"])
                or build["host_id"] == build["connector_id"]
            ):
                raise ValueError("CI build metadata does not match the tagged commit and selected attempt")
            if destination is not None:
                destination.mkdir()
                bundle.extractall(destination)

    print(f"Verified CI run {run_id} attempt {attempt}, artifact {artifact['id']} ({artifact['digest']})")
    return f"{run_id}/attempts/{attempt}", *selection


if __name__ == "__main__":
    try:
        destination = Path(sys.argv[1]) if len(sys.argv) > 1 else None
        expected = None
        if destination is not None:
            expected = (os.environ["EXPECTED_ARTIFACT_ID"], os.environ["EXPECTED_ARTIFACT_DIGEST"])
        ci_run, artifact_id, artifact_digest = fetch_inputs(
            os.environ["GITHUB_REPOSITORY"],
            int(os.environ["GITHUB_REPOSITORY_ID"]),
            os.environ["GITHUB_SHA"],
            os.environ["TAG"],
            destination,
            expected,
        )
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            print(f"ci_run={ci_run}", file=output)
            print(f"artifact_id={artifact_id}", file=output)
            print(f"artifact_digest={artifact_digest}", file=output)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        sys.exit(f"fetch-release-inputs: {error}")
