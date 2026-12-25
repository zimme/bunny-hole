variable "application_name" {
  description = "Bunny Magic Containers application name. Keep it stable after bootstrap."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9-]{1,61}[A-Za-z0-9]$", var.application_name))
    error_message = "application_name must be 3-63 ASCII letters, digits, or hyphens and may not start or end with a hyphen."
  }
}

variable "region" {
  description = "One Bunny Magic Containers region code, for example DE, NY, or SG."
  type        = string

  validation {
    condition     = can(regex("^[A-Z][A-Z0-9-]{1,15}$", var.region))
    error_message = "region must be an uppercase Bunny region code such as DE or NY. Confirm availability in the Bunny dashboard."
  }
}

variable "management_hostname" {
  description = "Exact lower-case Carrothole management hostname. It must be carrothole.<domain>; the host adds the carrothole. prefix to CARROTHOLE_DOMAIN."
  type        = string

  validation {
    condition     = length(var.management_hostname) <= 253 && startswith(var.management_hostname, "carrothole.") && length(split(".", var.management_hostname)) >= 3 && can(regex("^carrothole\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$", var.management_hostname)) && !strcontains(var.management_hostname, "*")
    error_message = "management_hostname must be an exact lower-case carrothole.<domain> hostname with at least two domain labels and no scheme, path, wildcard, or trailing dot."
  }
}

variable "application_hostnames" {
  description = "Exact lower-case application route hostnames to attach to the 8081 Pull Zone."
  type        = set(string)
  default     = []

  validation {
    condition = alltrue([
      for hostname in var.application_hostnames :
      length(hostname) <= 253 && can(regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$", hostname)) && !strcontains(hostname, "*")
    ])
    error_message = "application_hostnames must contain only lower-case exact DNS names without schemes, paths, wildcards, or trailing dots."
  }

  validation {
    condition     = !contains(var.application_hostnames, var.management_hostname)
    error_message = "application_hostnames may not include management_hostname: management and application endpoints are separate."
  }
}


variable "management_pullzone_name" {
  description = "Actual generated name of the adopted 8080 management Pull Zone. Bootstrap starts with its sentinel, then the imported name must be committed before full convergence."
  type        = string
  default     = "REPLACE_WITH_BOOTSTRAP_MANAGEMENT_PULLZONE_NAME"

  validation {
    condition     = length(trimspace(var.management_pullzone_name)) >= 1 && length(var.management_pullzone_name) <= 250
    error_message = "management_pullzone_name must be the non-empty actual Bunny Pull Zone name recorded by bootstrap_handoff."
  }
}

variable "application_pullzone_name" {
  description = "Actual generated name of the adopted 8081 application Pull Zone. Bootstrap starts with its sentinel, then the imported name must be committed before full convergence."
  type        = string
  default     = "REPLACE_WITH_BOOTSTRAP_APPLICATION_PULLZONE_NAME"

  validation {
    condition     = length(trimspace(var.application_pullzone_name)) >= 1 && length(var.application_pullzone_name) <= 250
    error_message = "application_pullzone_name must be the non-empty actual Bunny Pull Zone name recorded by bootstrap_handoff."
  }
}

variable "management_pullzone_id" {
  description = "Actual generated ID of the adopted 8080 management Pull Zone. Bootstrap starts with its sentinel, then the imported ID must be committed before full convergence."
  type        = string
  default     = "REPLACE_WITH_BOOTSTRAP_MANAGEMENT_PULLZONE_ID"

  validation {
    condition = (
      var.management_pullzone_id == "REPLACE_WITH_BOOTSTRAP_MANAGEMENT_PULLZONE_ID" ||
      can(regex("^[1-9][0-9]*$", var.management_pullzone_id))
    )
    error_message = "management_pullzone_id must be the bootstrap sentinel or a positive numeric Bunny Pull Zone ID recorded by bootstrap_handoff."
  }
}

variable "application_pullzone_id" {
  description = "Actual generated ID of the adopted 8081 application Pull Zone. Bootstrap starts with its sentinel, then the imported ID must be committed before full convergence."
  type        = string
  default     = "REPLACE_WITH_BOOTSTRAP_APPLICATION_PULLZONE_ID"

  validation {
    condition = (
      var.application_pullzone_id == "REPLACE_WITH_BOOTSTRAP_APPLICATION_PULLZONE_ID" ||
      can(regex("^[1-9][0-9]*$", var.application_pullzone_id))
    )
    error_message = "application_pullzone_id must be the bootstrap sentinel or a positive numeric Bunny Pull Zone ID recorded by bootstrap_handoff."
  }
}

variable "image_namespace" {
  description = "Public GHCR owner/namespace."
  type        = string
  default     = "zimme"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{0,38}$", var.image_namespace))
    error_message = "image_namespace must be a lower-case GHCR owner name."
  }
}

variable "image_name" {
  description = "Public GHCR host image name."
  type        = string
  default     = "carrothole-host"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9._-]{0,127}$", var.image_name))
    error_message = "image_name must be a lower-case OCI image name."
  }
}

variable "allow_release_candidate" {
  description = "Explicitly opt into an unstable released rc.N image for evaluation. Stable releases remain the default."
  type        = bool
  default     = false
}

variable "image_tag" {
  description = "Immutable ComVer host release tag (MAJOR.MINOR.0)."
  type        = string

  validation {
    condition = (
      can(regex("^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.0$", var.image_tag)) ||
      (var.allow_release_candidate && can(regex("^(0|[1-9][0-9]*)\\.(0|[1-9][0-9]*)\\.0-rc\\.[1-9][0-9]*$", var.image_tag)))
    )
    error_message = "image_tag must be a released MAJOR.MINOR.0 version; a MAJOR.MINOR.0-rc.N candidate requires allow_release_candidate=true. Mutable tags are forbidden."
  }
}

variable "image_digest" {
  description = "sha256 digest for the already-tested host image, including the sha256: prefix."
  type        = string

  validation {
    condition     = can(regex("^sha256:[0-9a-f]{64}$", var.image_digest))
    error_message = "image_digest must be a lower-case immutable sha256 digest."
  }
}

variable "owner_public_key" {
  description = "64-hex SHA-256 commitment to the hybrid Ed25519 + ML-DSA-65 owner public key printed by carrothole owner-init. This is public configuration, never the private key."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.owner_public_key))
    error_message = "owner_public_key must be 64 lower-case hexadecimal characters encoding the SHA-256 commitment to the hybrid Ed25519 + ML-DSA-65 owner key. Never provide the private key."
  }
}

variable "volume_size_gb" {
  description = "Encrypted Bunny persistent-volume size in GB."
  type        = number
  default     = 2

  validation {
    condition     = var.volume_size_gb >= 1 && var.volume_size_gb <= 100 && floor(var.volume_size_gb) == var.volume_size_gb
    error_message = "volume_size_gb must be a whole number from 1 through 100."
  }
}


variable "management_websocket_limit" {
  description = "Maximum simultaneous connector WebSockets accepted by the management Pull Zone; Bunny requires increments of 100."
  type        = number
  default     = 500

  validation {
    condition     = var.management_websocket_limit >= 100 && var.management_websocket_limit <= 10000 && var.management_websocket_limit % 100 == 0
    error_message = "management_websocket_limit must be from 100 through 10000 in increments of 100."
  }
}

variable "dns_zone_domain" {
  description = "Optional existing Bunny DNS zone domain. Terraform never creates this zone or changes its nameservers."
  type        = string
  default     = null
  nullable    = true

  validation {
    # `||` is not a null-value guard in Terraform: both operands can be
    # evaluated while validating an expression. The conditional expression keeps
    # the optional null value from reaching string-only functions.
    condition = var.dns_zone_domain == null ? true : (
      length(var.dns_zone_domain) <= 253 &&
      can(regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$", var.dns_zone_domain)) &&
      !strcontains(var.dns_zone_domain, "*")
    )
    error_message = "dns_zone_domain must be null or a lower-case existing DNS zone name without a wildcard or trailing dot."
  }
}

variable "dns_ttl" {
  description = "TTL for optional Bunny DNS PullZone records."
  type        = number
  default     = 300

  validation {
    condition     = var.dns_ttl >= 60 && var.dns_ttl <= 86400 && floor(var.dns_ttl) == var.dns_ttl
    error_message = "dns_ttl must be a whole number between 60 and 86400 seconds."
  }
}

variable "enable_hostname_tls" {
  description = "Creates custom-hostname resources with Bunny-managed TLS and forced HTTPS only after DNS is published and propagation is reviewed."
  type        = bool
  default     = false
}
variable "public_ghcr_registry_id" {
  description = "Verified numeric ID of the anonymous GitHub registry. Null enables discovery."
  type        = number
  default     = null

  validation {
    condition     = var.public_ghcr_registry_id == null ? true : var.public_ghcr_registry_id > 0 && floor(var.public_ghcr_registry_id) == var.public_ghcr_registry_id
    error_message = "The public GHCR registry ID must be a positive integer."
  }
}

variable "dns_zone_id" {
  description = "Verified ID of dns_zone_domain for direct DNS record access."
  type        = number
  default     = null

  validation {
    condition     = var.dns_zone_id == null ? true : var.dns_zone_domain != null && var.dns_zone_id > 0 && floor(var.dns_zone_id) == var.dns_zone_id
    error_message = "dns_zone_id must be a positive integer paired with dns_zone_domain."
  }
}

variable "bunny_provision_dns_target" {
  description = "Exact generated application CDN hostname from bootstrap_handoff. Set only after policy convergence and private key installation to enable integrated Bunny provisioning."
  type        = string
  default     = null

  validation {
    condition = var.bunny_provision_dns_target == null ? true : (
      length(var.bunny_provision_dns_target) <= 253 &&
      can(regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?[.]b-cdn[.]net$", var.bunny_provision_dns_target))
    )
    error_message = "bunny_provision_dns_target must be the exact application b-cdn.net hostname from bootstrap without a scheme, port or trailing dot."
  }
}

variable "provision_public_key" {
  description = "Optional external worker 64-hex SHA-256 commitment to its hybrid Ed25519 + ML-DSA-65 public key. Requires a dedicated worker DNS zone and cannot be combined with integrated Bunny provisioning."
  type        = string
  default     = null

  validation {
    condition = var.provision_public_key == null ? true : (
      can(regex("^[0-9a-f]{64}$", var.provision_public_key)) &&
      var.provision_public_key != var.owner_public_key
    )
    error_message = "provision_public_key must be 64 lowercase hexadecimal characters and differ from owner_public_key."
  }
}

variable "replica_count" {
  description = "Fixed Magic Containers instance count. Exactly 1: SQLite state and live connector sessions are process-local."
  type        = number
  default     = 1

  validation {
    condition     = var.replica_count == 1
    error_message = "replica_count must be exactly 1. Carrothole supports one region, one host instance and one active connector per enrollment."
  }
}

variable "worker_dns_zone_domain" {
  description = "Optional dedicated Bunny DNS zone whose records are owned by the provisioning worker, never by this Terraform root or by the host. Must differ from dns_zone_domain."
  type        = string
  default     = null
  nullable    = true

  validation {
    condition = var.worker_dns_zone_domain == null ? true : (
      length(var.worker_dns_zone_domain) <= 253 &&
      can(regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$", var.worker_dns_zone_domain)) &&
      !strcontains(var.worker_dns_zone_domain, "*")
    )
    error_message = "worker_dns_zone_domain must be null or a lower-case exact zone name without a wildcard or trailing dot."
  }

  validation {
    condition = (var.worker_dns_zone_domain == null || var.dns_zone_domain == null) ? true : (
      var.worker_dns_zone_domain != var.dns_zone_domain &&
      !endswith(var.worker_dns_zone_domain, ".${var.dns_zone_domain}") &&
      !endswith(var.dns_zone_domain, ".${var.worker_dns_zone_domain}")
    )
    error_message = "worker_dns_zone_domain must be a separate zone: it may not equal, contain or sit inside dns_zone_domain, so worker and Terraform records cannot collide."
  }
}

variable "worker_dns_zone_id" {
  description = "Verified numeric ID of worker_dns_zone_domain. Documentation/review input only; Terraform never reads or writes records in this zone."
  type        = number
  default     = null
  nullable    = true

  validation {
    condition     = var.worker_dns_zone_id == null ? true : var.worker_dns_zone_domain != null && var.worker_dns_zone_id > 0 && floor(var.worker_dns_zone_id) == var.worker_dns_zone_id
    error_message = "worker_dns_zone_id must be a positive integer paired with worker_dns_zone_domain."
  }

  validation {
    condition     = var.worker_dns_zone_id == null || var.dns_zone_id == null ? true : var.worker_dns_zone_id != var.dns_zone_id
    error_message = "worker_dns_zone_id must differ from dns_zone_id."
  }
}

variable "worker_key_scopes" {
  description = "Declared scopes of the separately held provisioning-worker API key, for review and the permission inventory. Each entry must name selected resource IDs; Terraform never creates, reads or receives the key. Product/action names match Bunny's scoped-key permission list as observed on 2026-12-12 (see PROVISIONING.md)."
  type = list(object({
    product      = string
    action       = string
    resource_ids = list(string)
  }))
  default = []

  validation {
    condition = alltrue([
      for scope in var.worker_key_scopes :
      can(regex("^[A-Z][A-Za-z]{1,40}$", scope.product)) && can(regex("^[A-Z][A-Za-z]{1,40}$", scope.action))
    ])
    error_message = "worker_key_scopes product and action must be plain product/action names such as DnsZone and Read; wildcards and 'All' are rejected."
  }

  validation {
    condition = alltrue([
      for scope in var.worker_key_scopes :
      !contains(["All", "Admin", "Any"], scope.product) && !contains(["All", "Admin", "Any", "Delete"], scope.action)
    ])
    error_message = "worker_key_scopes may not use a grant-all product/action or a blanket Delete action."
  }

  validation {
    condition = alltrue([
      for scope in var.worker_key_scopes :
      length(scope.resource_ids) >= 1 && alltrue([for id in scope.resource_ids : can(regex("^[1-9][0-9]*$", id))])
    ])
    error_message = "Every worker_key_scopes entry must list selected numeric resource IDs. An empty list means all resources of that product and is rejected."
  }

  validation {
    condition = alltrue([
      for scope in var.worker_key_scopes :
      !startswith(scope.product, "MagicContainers") && !contains(["Account", "Billing", "ApiKey", "User", "Team"], scope.product)
    ])
    error_message = "The worker key may never hold Magic Containers, account, billing, API-key or team permissions; changing the host or Terraform-owned resources is reviewed provisioning."
  }

  validation {
    condition = alltrue([
      for scope in var.worker_key_scopes :
      scope.product != "DnsZone" ? true : (var.worker_dns_zone_id == null ? false : scope.resource_ids == [tostring(var.worker_dns_zone_id)])
    ])
    error_message = "DnsZone scopes must select exactly the dedicated worker_dns_zone_id so a worker key cannot reach another zone."
  }
}
