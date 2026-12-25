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
    "carrothole-host-linux-amd64",
    "carrothole-linux-amd64",
    "carrothole-controller-linux-amd64",
    "carrothole-linux-amd64.tar.gz",
    "LICENSE",
    "webpki-roots.LICENSE",
}

PLATFORM_ARTIFACTS = (
    (
        "release-inputs",
        BUNDLE_FILES,
        "build.json",
        ("host_id", "connector_id"),
    ),
    (
        "release-cli-linux-arm64",
        {"build-linux-arm64.json", "connector-arm64.tar", "carrothole-linux-arm64.tar.gz"},
        "build-linux-arm64.json",
        ("connector_id", "connector_tar_sha256"),
    ),
    (
        "release-cli-darwin-arm64",
        {"build-darwin-arm64.json", "carrothole-darwin-arm64.tar.gz"},
        "build-darwin-arm64.json",
        (),
    ),
    (
        "release-cli-windows-amd64",
        {"build-windows-amd64.json", "carrothole-windows-amd64.zip"},
        "build-windows-amd64.json",
        (),
    ),
)

SHA256 = re.compile(r"sha256:[0-9a-f]{64}")


def _verify_build_metadata(build, commit, version, run_id, attempt, id_fields):
    if (
        build["commit"] != commit
        or build["version"] != version
        or build["run_id"] != run_id
        or build["run_attempt"] != attempt
    ):
        raise ValueError("CI build metadata does not match the tagged commit and selected attempt")
    for field in id_fields:
        if not SHA256.fullmatch(build[field]):
            raise ValueError("CI build metadata does not match the tagged commit and selected attempt")
    if "host_id" in id_fields and "connector_id" in id_fields and build["host_id"] == build["connector_id"]:
        raise ValueError("CI build metadata does not match the tagged commit and selected attempt")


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

    all_artifacts = api(f"actions/runs/{run_id}/artifacts?per_page=100", "artifacts")
    expected_run = {
        "id": run_id,
        "repository_id": repository_id,
        "head_repository_id": repository_id,
        "head_branch": "main",
        "head_sha": commit,
    }

    selected = {}
    connector_ids = {}
    extracted = []

    if destination is not None and destination.exists():
        raise ValueError("Destination already exists")

    staging_parent = destination.parent if destination is not None else None
    with tempfile.TemporaryDirectory(dir=staging_parent) as staging_dir:
        staging = Path(staging_dir)
        for prefix, expected_files, meta_name, id_fields in PLATFORM_ARTIFACTS:
            name = f"{prefix}-{commit}-{attempt}"
            matches = [
                artifact for artifact in all_artifacts
                if artifact["name"] == name
                and artifact["expired"] is False
                and all(artifact["workflow_run"].get(key) == value for key, value in expected_run.items())
            ]
            if len(matches) != 1 or not SHA256.fullmatch(matches[0].get("digest") or ""):
                raise ValueError(f"Expected one unexpired, digest-verified {name} in CI run {run_id}")

            artifact = matches[0]
            selection = {"id": str(artifact["id"]), "digest": artifact["digest"]}
            if expected is not None and expected.get(prefix) != selection:
                raise ValueError("Selected CI artifact changed since release preflight")
            selected[prefix] = selection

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
                    if sorted(bundle.namelist()) != sorted(expected_files):
                        raise ValueError("Unexpected CI artifact contents")
                    build = json.loads(bundle.read(meta_name))
                    _verify_build_metadata(build, commit, version, run_id, attempt, id_fields)
                    if "connector_id" in id_fields:
                        connector_ids[prefix] = build["connector_id"]
                    if destination is not None:
                        part = staging / prefix
                        part.mkdir()
                        bundle.extractall(part)
                        extracted.append(part)

        if (
            expected is not None
            and sorted(expected.keys()) != sorted(selected.keys())
        ):
            raise ValueError("Selected CI artifact changed since release preflight")

        if connector_ids.get("release-inputs") == connector_ids.get("release-cli-linux-arm64"):
            raise ValueError("CI build metadata does not match the tagged commit and selected attempt")

        if destination is not None:
            destination.mkdir()
            for part in extracted:
                for entry in part.iterdir():
                    target = destination / entry.name
                    if target.exists():
                        raise ValueError(f"Duplicate extracted release input: {entry.name}")
                    entry.rename(target)

    print(
        f"Verified CI run {run_id} attempt {attempt}, "
        + ", ".join(f"{k}={v['id']} ({v['digest']})" for k, v in selected.items())
    )
    return f"{run_id}/attempts/{attempt}", selected


if __name__ == "__main__":
    try:
        destination = Path(sys.argv[1]) if len(sys.argv) > 1 else None
        expected = None
        if destination is not None:
            expected = json.loads(os.environ["EXPECTED_ARTIFACTS_JSON"])
        ci_run, selected = fetch_inputs(
            os.environ["GITHUB_REPOSITORY"],
            int(os.environ["GITHUB_REPOSITORY_ID"]),
            os.environ["GITHUB_SHA"],
            os.environ["TAG"],
            destination,
            expected,
        )
        with open(os.environ["GITHUB_OUTPUT"], "a") as output:
            print(f"ci_run={ci_run}", file=output)
            print(f"artifacts_json={json.dumps(selected, sort_keys=True)}", file=output)
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError, zipfile.BadZipFile) as error:
        sys.exit(f"fetch-release-inputs: {error}")
