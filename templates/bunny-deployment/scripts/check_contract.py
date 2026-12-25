"""Offline static contract checks for the deployment template.

Usage: python3 scripts/check_contract.py [template-root]

Reads files only. It never runs Terraform, never contacts a provider and never needs a
credential. `check(root)` returns human-readable violations; an empty list passes.
"""

from pathlib import Path
import re
import sys

PROTECTED = {
    "bunnynet_compute_container_app",
    "bunnynet_pullzone",
    "bunnynet_pullzone_hostname",
    "bunnynet_dns_record",
}
SECRET_ENV = re.compile(r"(API_KEY|PRIVATE_KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL)", re.I)
# Secrets that may exist in workflows. The worker key must never be one of them.
WORKFLOW_SECRETS = {
    "BUNNYNET_PLAN_KEY",
    "BUNNYNET_BOOTSTRAP_KEY",
    "BUNNYNET_APPLY_KEY",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "TF_TOKEN_APP_TERRAFORM_IO",
}


def _blocks(text, header):
    """Yield (header_match, body) for each brace-balanced block starting at `header`."""
    for match in re.finditer(header, text):
        depth, i = 0, text.index("{", match.start())
        start = i
        while i < len(text):
            depth += text[i] == "{"
            depth -= text[i] == "}"
            i += 1
            if depth == 0:
                break
        yield match, text[start:i]


def check(root):
    root = Path(root)
    out = []
    tf = root / "terraform"
    main = (tf / "main.tf").read_text()
    variables = (tf / "variables.tf").read_text()
    locals_tf = (tf / "locals.tf").read_text()

    # Topology: one region, one instance.
    for needle, why in [
        ("regions_allowed     = [var.region]", "regions_allowed must be exactly [var.region]"),
        ("regions_required    = [var.region]", "regions_required must be exactly [var.region]"),
        ("regions_max_allowed = 1", "regions_max_allowed must be 1"),
        ("autoscaling_min     = var.replica_count", "autoscaling_min must be var.replica_count"),
        ("autoscaling_max     = var.replica_count", "autoscaling_max must be var.replica_count"),
    ]:
        if needle not in main:
            out.append(f"topology: {why}")
    replica = re.search(r'variable "replica_count" \{.*?\n\}', variables, re.S)
    if not replica or "var.replica_count == 1" not in replica.group(0):
        out.append("topology: replica_count validation must require == 1")
    region = re.search(r'variable "region" \{.*?\n\}', variables, re.S)
    pattern_match = re.search(r"regex\(\"([^\"]*)\"", region.group(0)) if region else None
    pattern = pattern_match.group(1) if pattern_match else ","
    if "," in re.sub(r"\{\d+,\d+\}", "", pattern):
        out.append("topology: region validation must admit exactly one code")


    # Rust runtime contract: two exact HTTP listeners, WSS on management, loopback
    # QUIC available for the inner WSS TLS session, and no retired FRP settings.
    endpoint_ports = re.findall(
        r'endpoint \{\s*name = "([^"]+)".*?port \{.*?container = (\d+)',
        main,
        re.S,
    )
    if endpoint_ports != [("application", "8081"), ("management", "8080")]:
        out.append("endpoints: application must be 8081 and management/WSS must be 8080 in provider name order")
    env = {}
    for _, body in _blocks(main, r"\n    env \{"):
        name_match = re.search(r'name\s*=\s*"([^"]+)"', body)
        value_match = re.search(r'value\s*=\s*(.+)', body)
        if name_match and value_match:
            env[name_match.group(1)] = value_match.group(1).strip()
    expected_env = {
        "CARROTHOLE_APPLICATION_LISTEN": '"0.0.0.0:8081"',
        "CARROTHOLE_DOMAIN": 'trimprefix(var.management_hostname, "carrothole.")',
        "CARROTHOLE_MANAGEMENT_LISTEN": '"0.0.0.0:8080"',
        "CARROTHOLE_OWNER_PUBLIC_KEY": "var.owner_public_key",
        "CARROTHOLE_PUBLIC_HTTP": '"true"',
        "CARROTHOLE_QUIC_AUTHORITY": '"${var.management_hostname}:7443"',
        "CARROTHOLE_QUIC_EPHEMERAL": '"true"',
        "CARROTHOLE_QUIC_LISTEN": '"127.0.0.1:7443"',
        "CARROTHOLE_STATE_DIR": '"/data/state"',
    }
    if env != expected_env:
        differing = sorted(key for key in set(env) | set(expected_env) if env.get(key) != expected_env.get(key))
        out.append(f"host-env: Rust host settings differ from the supported deployment contract: {differing}")
    hostname = re.search(r'variable "management_hostname" \{.*?\n\}', variables, re.S)
    if not hostname or 'startswith(var.management_hostname, "carrothole.")' not in hostname.group(0) or 'length(split(".", var.management_hostname)) >= 3' not in hostname.group(0):
        out.append("hostname: management_hostname must be carrothole.<domain> with at least two domain labels")
    owner = re.search(r'variable "owner_public_key" \{.*?\n\}', variables, re.S)
    if not owner or 'regex("^[0-9a-f]{64}$", var.owner_public_key)' not in owner.group(0):
        out.append("owner key: must be 64 lower-case hexadecimal characters")
    if main.count('path            = "/healthz"') != 3 or "/readyz" in main:
        out.append("probes: exactly three /healthz probes are required and /readyz is not implemented")
    management = re.search(r'resource "bunnynet_pullzone" "management" \{.*?\n\}', main, re.S)
    application = re.search(r'resource "bunnynet_pullzone" "application" \{.*?\n\}', main, re.S)
    for label, match, websockets in (("management", management, "true"), ("application", application, "false")):
        block = match.group(0) if match else ""
        if not block or f"websockets_enabled         = {websockets}" not in block or "cache_enabled              = false" not in block or "forward_host_header   = true" not in block:
            out.append(f"Pull Zone: {label} must preserve Host, disable caching, and apply the expected WebSocket policy")
        if "tls_support                = []" not in block:
            out.append(f"Pull Zone: {label} must disable legacy TLS (tls_support = [])")
    if "bunnynet_compute_script" in main or "bunnynet_database" in main:
        out.append("forbidden resource: bunnynet_compute_script and bunnynet_database are not allowed")
    if "7000" in main or "FRP" in main or "CARROTHOLE_CONNECTOR_PORT" in main:
        out.append("legacy runtime: FRP port/settings must not appear in the Rust template")

    # Required persistent volume, mounted where the host keeps identity and state.
    volumes = re.findall(r'\n  volume \{\s*name = "([^"]+)"\s*size = var\.volume_size_gb', main)
    mounts = re.findall(r'volumemount \{\s*name = "([^"]+)"\s*path = "/data"', main)
    if len(volumes) != 1 or volumes != mounts:
        out.append("volume: exactly one volume sized by volume_size_gb mounted at /data is required")
    size = re.search(r'variable "volume_size_gb" \{.*?\n\}', variables, re.S)
    if not size or "var.volume_size_gb >= 1" not in size.group(0):
        out.append("volume: volume_size_gb must be at least 1")

    # Record/hostname/zone/app deletion must be blocked.
    seen = set()
    for template_file in tf.glob("*.tf"):
        for match, body in _blocks(template_file.read_text(), r'resource "(\w+)" "(\w+)" \{'):
            kind = match.group(1)
            if kind in PROTECTED:
                seen.add(kind)
                if not re.search(r"lifecycle \{[^\n]*\n(?:.*\n)*?\s*prevent_destroy = true", body):
                    out.append(f"lifecycle: {kind}.{match.group(2)} lacks prevent_destroy = true")
    for kind in PROTECTED - seen:
        out.append(f"lifecycle: expected resource type {kind} was not found")

    # Terraform may pass public provisioning settings and the fixed private-file
    # path. It must not pass the runtime key itself.
    optional_provision_env = {
        "CARROTHOLE_PROVISION_API_KEY_FILE": '"/data/provision-api-key"',
        "CARROTHOLE_PROVISION_DNS_TARGET": "var.bunny_provision_dns_target",
        "CARROTHOLE_PROVISION_DNS_ZONE_ID": 'var.dns_zone_id == null ? "" : tostring(var.dns_zone_id)',
        "CARROTHOLE_PROVISION_PULL_ZONE_ID": "var.application_pullzone_id",
        "CARROTHOLE_PROVISION_PUBLIC_KEY": "var.provision_public_key",
    }
    provision_env = re.findall(r"^\s*(CARROTHOLE_PROVISION_\w+)\s*=\s*(.+)$", locals_tf, re.M)
    if dict(provision_env) != optional_provision_env or len(provision_env) != len(optional_provision_env):
        out.append("host-env: optional provisioning may pass only the private file path and reviewed public settings")
    dynamic_env = [re.sub(r"\s+", " ", body).strip() for _, body in _blocks(main, r'\n    dynamic "env" \{')]
    if dynamic_env != [
        '{ for_each = local.provision_env content { name = env.key value = env.value } }',
        '{ for_each = local.trusted_http_zone == null ? [] : [local.trusted_http_zone] content { name = "CARROTHOLE_TRUSTED_HTTP_ZONE" value = env.value } }',
    ]:
        out.append("host-env: unexpected dynamic environment injection")

    for _, body in _blocks(main, r"\n    env \{"):
        name_match = re.search(r'name\s*=\s*"([^"]+)"', body)
        if not name_match:
            out.append("host-env: env block is missing a literal name")
            continue
        name = name_match.group(1)
        if SECRET_ENV.search(name):
            out.append(f"host-env: {name} looks like a credential and may not reach the host")
    for template_file in tf.glob("*.tf"):
        text = template_file.read_text()
        for match in re.finditer(r'variable "(worker\w*(?:key|secret|token)\w*)"', text, re.I):
            if match.group(1) != "worker_key_scopes":
                out.append(f"worker: {template_file.name} declares a worker credential variable ({match.group(1)})")
        if re.search(r'variable "\w*(api_key|secret|token|password)\w*"', text, re.I):
            out.append(f"credential: {template_file.name} declares a credential variable")

    # Key scope inputs must be bounded.
    scopes = re.search(r'variable "worker_key_scopes" \{.*?\n\}\n', variables, re.S)
    body = scopes.group(0) if scopes else ""
    for needle, why in [
        ("length(scope.resource_ids) >= 1", "empty resource_ids (all resources) must be rejected"),
        ('"MagicContainers"', "MagicContainers must be denied to the worker key"),
        ('"All"', "grant-all names must be rejected"),
        ("worker_dns_zone_id", "DnsZone scopes must be pinned to the dedicated zone"),
    ]:
        if needle not in body:
            out.append(f"scopes: {why}")

    # Workflows.
    tf_version_file = root / ".terraform-version"
    tf_version = tf_version_file.read_text().strip() if tf_version_file.exists() else ""
    wf_dir = root / ".github/workflows"
    for wf in sorted(wf_dir.glob("*.yml")):
        text = wf.read_text()
        name = wf.name
        if tf_version and f"terraform_version: {tf_version}" not in text:
            out.append(f"workflow: {name} terraform_version does not match .terraform-version ({tf_version})")
        if re.search(r"upload-artifact|actions/cache|download-artifact", text):
            out.append(f"workflow: {name} may not upload/cache artifacts (state and plans stay private)")
        if re.search(r"pull_request_target", text):
            out.append(f"workflow: {name} may not use pull_request_target")
        if re.search(r"TF_LOG|set -x|--debug|\b(?:xtrace)\b", text):
            out.append(f"workflow: {name} enables verbose/trace logging")
        if name != "check.yml" and re.search(r"\.tfplan|-out=|(?:terraform|tofu) (?:\S+ )?show(?!\s+-json)", text):
            out.append(f"workflow: {name} references plan or state paths directly")
        for line in text.splitlines():
            m = re.match(r'^\s*-?\s*uses:\s*(\S+)', line)
            if not m:
                continue
            ref = m.group(1).strip('"\'')
            if not ref.startswith("./") and not re.search(r"@[0-9a-f]{40}$", ref):
                out.append(f"workflow: {name} uses mutable action reference: {ref}")
        for secret in re.findall(r"secrets\.([A-Z0-9_]+)|secrets\[", text):
            if secret and secret not in WORKFLOW_SECRETS:
                out.append(f"workflow: {name} uses unexpected secret {secret}")
        for dynamic in re.findall(r"secrets\[[^\]]*\]", text):
            for key in re.findall(r"'([A-Z0-9_]+)'", dynamic):
                if key not in WORKFLOW_SECRETS:
                    out.append(f"workflow: {name} uses unexpected secret {key}")
        if re.search(r"(?i)worker|provision", re.sub(r"#.*", "", "\n".join(
                line for line in text.splitlines() if "secrets" in line))):
            out.append(f"workflow: {name} may not reference a runtime provisioning credential")
        if name == "check.yml":
            if "secrets." in text or "secrets[" in text or "environment:" in text:
                out.append("workflow: check.yml (pull-request path) may not use secrets or environments")
        else:
            if not re.search(r"^on:\s*\n\s+workflow_dispatch:", text, re.M) or re.search(r"^\s+(push|pull_request|schedule):", text, re.M):
                out.append(f"workflow: {name} must be manual (workflow_dispatch only)")
            if "github.ref_name == github.event.repository.default_branch" not in text:
                out.append(f"workflow: {name} must be restricted to the default branch")
            if "environment: production" not in text:
                out.append(f"workflow: {name} must use the protected production environment")
            if "persist-credentials: false" not in text:
                out.append(f"workflow: {name} must not persist checkout credentials")

    # Scripts must not print or retain plans, state or credentials.
    script = (root / "scripts/deployment.sh").read_text()
    if re.search(r"set -x|\bcat\b[^\n]*(tfplan|reviewed)|\becho\b[^\n]*BUNNYNET_API_KEY|(?:terraform|tofu|\"\$TF_BIN\")[^\n]*state pull", script):
        out.append("script: deployment.sh prints or pulls plans, state or credentials")
    if 'trap \'rm -rf "$plan_dir"\' EXIT' not in script or "umask 077" not in script:
        out.append("script: deployment.sh must keep plans private (umask 077) and remove them on exit")
    if any("GITHUB_STEP_SUMMARY" in line and re.search(r"plan_path|plan_dir|reviewed\.|\.tfplan|state", line)
           for line in script.splitlines()):
        out.append("script: deployment.sh writes plan or state paths to the step summary")

    # The documentation inventories must exist and mark what is unverified.
    inv = root / "PROVISIONING.md"
    if not inv.exists():
        out.append("docs: PROVISIONING.md (ownership and permission inventories) is missing")
    else:
        text = inv.read_text()
        for heading in ("## Resource ownership inventory", "## Permission inventory", "## Queue and API boundary"):
            if heading not in text:
                out.append(f"docs: PROVISIONING.md lacks '{heading}'")
        if "UNVERIFIED" not in text:
            out.append("docs: PROVISIONING.md must mark unverified permission claims")
    return out


if __name__ == "__main__":
    problems = check(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).resolve().parents[1])
    for problem in problems:
        print(problem, file=sys.stderr)
    sys.exit(1 if problems else 0)
