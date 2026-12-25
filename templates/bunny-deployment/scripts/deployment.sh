#!/usr/bin/env bash
# Called only by protected default-branch workflows. Never run locally with credentials
# in an agent-controlled terminal. Plan/apply/import each require human authorization.
set -euo pipefail
umask 077
: "${BUNNYNET_API_KEY:?Missing the Bunny key for this operation}"
TF_BIN="${TF_BIN:-terraform}"
[[ "$TF_BIN" == terraform || "$TF_BIN" == tofu ]] || {
  echo "Unsupported TF_BIN '$TF_BIN'; expected terraform or tofu." >&2
  exit 1
}
mode="${1:?Expected plan or apply}"
[[ "$mode" == plan || "$mode" == apply ]]
[[ "${OPERATION:?Expected bootstrap or apply}" == bootstrap || "$OPERATION" == apply ]]
if [[ "$mode" == apply ]]; then
  [[ "${REVIEWED_PLAN_SHA256:?Expected reviewed digest}" =~ ^[0-9a-f]{64}$ ]]
fi
# Verify the ID/domain pair before a full plan or apply. The provider's
# domain-only data source would enumerate all DNS zones.
if [[ "$OPERATION" == apply ]]; then
  public_config=terraform/deployment.auto.tfvars.json
  zone_id="$(jq -er '
    if .dns_zone_id == null then "unset"
    elif (.dns_zone_id | type) == "number" and .dns_zone_id > 0 and
         (.dns_zone_id | floor) == .dns_zone_id then (.dns_zone_id | tostring)
    else error("invalid dns_zone_id") end
  ' "$public_config")"
  if [[ "$zone_id" != unset ]]; then
    [[ "$zone_id" =~ ^[1-9][0-9]*$ ]]
    zone_domain="$(jq -er '.dns_zone_domain | select(type == "string" and length > 0)' "$public_config")"
    printf 'AccessKey: %s\n' "$BUNNYNET_API_KEY" |
      curl --silent --show-error --fail --header @- "https://api.bunny.net/dnszone/$zone_id" |
      jq -e --arg id "$zone_id" --arg domain "$zone_domain" \
        '(.Id | tostring) == $id and .Domain == $domain' >/dev/null || {
        echo 'Unable to verify the configured DNS zone ID and domain.' >&2
        exit 1
      }
  fi
fi
# Keep plans and normalized JSON private and ephemeral, never upload either.
plan_dir="$(mktemp -d "${RUNNER_TEMP:-/tmp}/carrothole-plan.XXXXXX")"
trap 'rm -rf "$plan_dir"' EXIT
plan_path="$plan_dir/reviewed.tfplan"
if [[ "$OPERATION" == "bootstrap" ]] && ! "$TF_BIN" -chdir=terraform state show bunnynet_compute_container_app.host >/dev/null 2>&1; then
  echo 'Initial bootstrap is required; this plan contains only the Magic Container app.' >&2
  "$TF_BIN" -chdir=terraform plan -no-color -lock-timeout=5m \
    -target=bunnynet_compute_container_app.host \
    -out="$plan_path"
elif [[ "$OPERATION" == "bootstrap" ]]; then
  echo 'The host exists; refresh-only bootstrap plan will be followed by Pull Zone adoption.' >&2
  "$TF_BIN" -chdir=terraform plan -no-color -lock-timeout=5m \
    -refresh-only \
    -target=bunnynet_compute_container_app.host \
    -out="$plan_path"
else
  if ! "$TF_BIN" -chdir=terraform state show bunnynet_compute_container_app.host >/dev/null 2>&1; then
    echo 'Initial bootstrap is required; run Plan deployment with operation=bootstrap first.' >&2
    exit 1
  fi
  for zone in management application; do
    "$TF_BIN" -chdir=terraform state show "bunnynet_pullzone.${zone}" >/dev/null 2>&1 || {
      echo "Pull Zone ${zone} is not adopted; run Plan deployment with operation=bootstrap first." >&2
      exit 1
    }
  done
  "$TF_BIN" -chdir=terraform plan -no-color -lock-timeout=5m \
    -out="$plan_path"
fi
"$TF_BIN" -chdir=terraform show -json "$plan_path" |
  jq -S 'del(.timestamp)' > "$plan_dir/reviewed.json"
if command -v sha256sum >/dev/null 2>&1; then
  actual_plan_sha256="$(sha256sum "$plan_dir/reviewed.json" | cut -d ' ' -f1)"
else
  actual_plan_sha256="$(shasum -a 256 "$plan_dir/reviewed.json" | cut -d ' ' -f1)"
fi
if [[ "$mode" == plan ]]; then
  {
    echo "Reviewed commit: $(git rev-parse HEAD)"
    echo "Reviewed Terraform plan SHA-256: $actual_plan_sha256"
  } | tee -a "${GITHUB_STEP_SUMMARY:?Expected workflow summary}"
  exit 0
fi
test "$actual_plan_sha256" = "$REVIEWED_PLAN_SHA256" || {
  echo 'Plan changed since review; run Plan deployment again and review the new digest.' >&2
  exit 1
}
bash scripts/verify-tip.sh
"$TF_BIN" -chdir=terraform apply -auto-approve "$plan_path"
[[ "$OPERATION" == bootstrap ]] || exit 0

adopt_pullzone() {
  local resource="$1"
  local output_name="$2"
  local endpoint_id state_list state_output state_id

  endpoint_id="$("$TF_BIN" -chdir=terraform output -raw "$output_name")"
  [[ "$endpoint_id" =~ ^[1-9][0-9]*$ ]] || {
    echo "$output_name did not return one valid Pull Zone ID" >&2
    return 1
  }
  state_list="$("$TF_BIN" -chdir=terraform state list)" || {
    echo "Unable to inspect Terraform state for $resource; refusing adoption." >&2
    return 1
  }
  if grep -Fqx -- "$resource" <<< "$state_list"; then
    state_output="$("$TF_BIN" -chdir=terraform state show -no-color "$resource")" || {
      echo "Unable to read Terraform state for $resource; refusing adoption." >&2
      return 1
    }
    state_id="$(printf '%s\n' "$state_output" | awk '$1 == "id" && $2 == "=" { value = $3; gsub(/^"/, "", value); gsub(/"$/, "", value); print value }')"
    [[ "$state_id" =~ ^[1-9][0-9]*$ ]] || {
      echo "Terraform state for $resource has no unambiguous ID; refusing adoption." >&2
      return 1
    }
    if [[ "$state_id" != "$endpoint_id" ]]; then
      echo "Terraform state ID for $resource does not match $output_name; refusing adoption." >&2
      return 1
    fi
    echo "$resource already adopts the endpoint-generated Pull Zone $endpoint_id."
  else
    "$TF_BIN" -chdir=terraform import "$resource" "$endpoint_id"
  fi
}

adopt_pullzone bunnynet_pullzone.management bootstrap_management_pullzone_id
adopt_pullzone bunnynet_pullzone.application bootstrap_application_pullzone_id
{
  echo '## Safe bootstrap handoff'
  "$TF_BIN" -chdir=terraform output -json bootstrap_handoff | jq -S .
} >> "$GITHUB_STEP_SUMMARY"
