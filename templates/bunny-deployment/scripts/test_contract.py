"""Offline tests for check_contract.py. The real tree must pass; every mutation of a
copy must fail for the intended reason. No Terraform, network or credentials."""

from pathlib import Path
import re
import shutil
import tempfile
import unittest

import check_contract

ROOT = Path(__file__).resolve().parents[1]


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "t"
        shutil.copytree(ROOT, self.root, ignore=shutil.ignore_patterns(".terraform", "__pycache__"))

    def mutate(self, rel, old, new, count=1, regex=False):
        path = self.root / rel
        text = path.read_text()
        if regex:
            changed = re.sub(old, new, text, count=count, flags=re.S)
        else:
            changed = text.replace(old, new, count)
        self.assertNotEqual(text == changed, True, f"mutation did not apply to {rel}")
        path.write_text(changed)

    def assertViolation(self, fragment):
        problems = check_contract.check(self.root)
        self.assertTrue(any(fragment in p for p in problems), f"{fragment!r} not in {problems}")

    def test_real_tree_passes(self):
        self.assertEqual(check_contract.check(ROOT), [])

    def test_wrong_region_set_fails(self):
        self.mutate("terraform/main.tf", "regions_allowed     = [var.region]", 'regions_allowed     = [var.region, "NY"]')
        self.assertViolation("regions_allowed")

    def test_region_validation_admitting_a_list_fails(self):
        self.mutate("terraform/variables.tf", r"\^\[A-Z\]\[A-Z0-9-\]\{1,15\}\$", "^[A-Z,]{2,15}$", regex=True)
        self.assertViolation("region validation")

    def test_hardcoded_or_scaled_replicas_fail(self):
        self.mutate("terraform/main.tf", "autoscaling_max     = var.replica_count", "autoscaling_max     = 2")
        self.assertViolation("autoscaling_max")

    def test_relaxed_replica_validation_fails(self):
        self.mutate("terraform/variables.tf", "var.replica_count == 1", "var.replica_count >= 1")
        self.assertViolation("replica_count validation")

    def test_missing_volume_fails(self):
        self.mutate("terraform/main.tf", r"\n  volume \{.*?\n  \}\n", "\n", regex=True)
        self.assertViolation("volume:")

    def test_missing_volume_mount_fails(self):
        self.mutate("terraform/main.tf", 'path = "/data"', 'path = "/tmp/state"')
        self.assertViolation("volume:")

    def test_dns_record_deletion_guard_removed_fails(self):
        text = (self.root / "terraform/main.tf").read_text()
        head = text.index('resource "bunnynet_dns_record"')
        tail = text[head:].replace("prevent_destroy = true", "prevent_destroy = false", 1)
        (self.root / "terraform/main.tf").write_text(text[:head] + tail)
        self.assertViolation("bunnynet_dns_record.pullzone lacks prevent_destroy")

    def test_management_port_and_application_port_are_enforced(self):
        self.mutate("terraform/main.tf", 'container = 8080', 'container = 7000')
        self.assertViolation("endpoints:")

    def test_rust_runtime_environment_is_complete_and_exact(self):
        self.mutate("terraform/main.tf", 'value = "127.0.0.1:7443"', 'value = "0.0.0.0:7443"')
        self.assertViolation("host-env:")

    def test_management_hostname_must_include_host_prefix(self):
        self.mutate("terraform/variables.tf", 'startswith(var.management_hostname, "carrothole.")', 'true')
        self.assertViolation("hostname:")

    def test_owner_key_requires_lowercase_hex(self):
        self.mutate("terraform/variables.tf", 'regex("^[0-9a-f]{64}$", var.owner_public_key)', 'regex(".*", var.owner_public_key)')
        self.assertViolation("owner key:")

    def test_management_and_application_websocket_policies_are_separate(self):
        self.mutate("terraform/main.tf", 'websockets_enabled         = true', 'websockets_enabled         = false')
        self.assertViolation("Pull Zone: management")

    def test_only_implemented_health_probe_is_used(self):
        self.mutate("terraform/main.tf", 'path            = "/healthz"', 'path            = "/readyz"')
        self.assertViolation("probes:")

    def test_credential_in_host_env_fails(self):
        self.mutate("terraform/main.tf", 'name  = "CARROTHOLE_OWNER_PUBLIC_KEY"', 'name  = "BUNNYNET_API_KEY"')
        self.assertViolation("host-env")

    def test_literal_provisioning_credential_in_dynamic_host_env_fails(self):
        self.mutate("terraform/locals.tf", "CARROTHOLE_PROVISION_API_KEY_FILE", "CARROTHOLE_PROVISION_API_KEY")
        self.assertViolation("optional provisioning")

    def test_provisioning_file_value_must_be_only_the_path(self):
        self.mutate("terraform/locals.tf", '"/data/provision-api-key"', 'file("/data/provision-api-key")')
        self.assertViolation("optional provisioning")

    def test_credential_variable_fails(self):
        (self.root / "terraform/variables.tf").write_text(
            (self.root / "terraform/variables.tf").read_text() + '\nvariable "bunny_api_key" {\n  type = string\n}\n')
        self.assertViolation("credential variable")

    def test_broad_key_scope_validation_removed_fails(self):
        self.mutate("terraform/variables.tf", "length(scope.resource_ids) >= 1", "true")
        self.assertViolation("empty resource_ids")

    def test_magic_containers_not_denied_fails(self):
        self.mutate("terraform/variables.tf", '!startswith(scope.product, "MagicContainers")', "true")
        self.assertViolation("MagicContainers")

    def test_artifact_upload_of_plan_fails(self):
        self.mutate(".github/workflows/plan.yml", "      - name: Produce a reviewable plan",
                    "      - uses: actions/upload-artifact@0000000000000000000000000000000000000000\n"
                    "        with:\n          path: terraform/reviewed.tfplan\n      - name: Produce a reviewable plan")
        self.assertViolation("upload/cache artifacts")

    def test_plan_path_in_workflow_fails(self):
        self.mutate(".github/workflows/plan.yml", "run: bash scripts/deployment.sh plan",
                    "run: terraform -chdir=terraform plan -out=reviewed.tfplan")
        self.assertViolation("plan or state paths")

    def test_trace_logging_fails(self):
        self.mutate(".github/workflows/apply.yml", 'TF_INPUT: "0"', 'TF_INPUT: "0"\n      TF_LOG: TRACE')
        self.assertViolation("verbose/trace")

    def test_step_summary_leaking_plan_path_fails(self):
        self.mutate("scripts/deployment.sh", "echo 'Initial bootstrap is required; this plan contains only the Magic Container app.' >&2",
                    'echo "$plan_path" >> "$GITHUB_STEP_SUMMARY"')
        self.assertViolation("step summary")

    def test_plan_not_removed_on_exit_fails(self):
        self.mutate("scripts/deployment.sh", "trap 'rm -rf \"$plan_dir\"' EXIT", "true")
        self.assertViolation("remove them on exit")

    def test_pull_request_trigger_on_live_workflow_fails(self):
        self.mutate(".github/workflows/plan.yml", "on:\n  workflow_dispatch:", "on:\n  pull_request:\n  workflow_dispatch:")
        self.assertViolation("must be manual")

    def test_missing_default_branch_or_environment_fails(self):
        self.mutate(".github/workflows/apply.yml", "environment: production", "")
        self.assertViolation("protected production environment")
        self.mutate(".github/workflows/plan.yml", "github.ref_name == github.event.repository.default_branch", "true")
        self.assertViolation("default branch")

    def test_secret_in_pr_check_fails(self):
        self.mutate(".github/workflows/check.yml", "      - name: Check formatting",
                    "      - name: Check formatting\n        env:\n          X: ${{ secrets.BUNNYNET_PLAN_KEY }}")
        self.assertViolation("pull-request path")

    def test_worker_credential_in_workflow_fails(self):
        self.mutate(".github/workflows/plan.yml", "BUNNYNET_API_KEY: ${{ secrets.BUNNYNET_PLAN_KEY }}",
                    "BUNNYNET_API_KEY: ${{ secrets.BUNNYNET_WORKER_KEY }}")
        self.assertViolation("unexpected secret")

    def test_missing_inventory_fails(self):
        (self.root / "PROVISIONING.md").unlink()
        self.assertViolation("PROVISIONING.md")

    def test_inventory_without_unverified_marker_fails(self):
        self.mutate("PROVISIONING.md", "UNVERIFIED", "checked", count=-1)
        self.assertViolation("unverified")

    def test_mutable_action_alongside_pinned_action_fails(self):
        self.mutate(".github/workflows/check.yml", "      - name: Check formatting",
                    "      - uses: actions/setup-python@v5\n      - name: Check formatting")
        self.assertViolation("mutable action reference")

    def test_worker_key_variable_fails_even_with_scopes_present(self):
        (self.root / "terraform/variables.tf").write_text(
            (self.root / "terraform/variables.tf").read_text() + '\nvariable "worker_runtime_key" {\n  type = string\n}\n')
        self.assertViolation("worker:")

    def test_tls_support_removal_fails(self):
        self.mutate("terraform/main.tf", "tls_support                = []", 'tls_support                = ["TLSv1.1"]')
        self.assertViolation("legacy TLS")

    def test_forbidden_compute_script_fails(self):
        (self.root / "terraform/main.tf").write_text(
            (self.root / "terraform/main.tf").read_text() + '\nresource "bunnynet_compute_script" "bad" {}\n')
        self.assertViolation("forbidden resource")

    def test_terraform_version_drift_fails(self):
        self.mutate(".github/workflows/check.yml", "terraform_version: 1.16.2", "terraform_version: 1.9.0")
        self.assertViolation("terraform_version")


if __name__ == "__main__":
    unittest.main()
