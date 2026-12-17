output "application_id" {
  description = "Bunny Magic Containers application ID. Safe to share with an operator or deployment agent."
  value       = bunnynet_compute_container_app.host.id
}

output "host_container_id" {
  description = "Bunny host container ID."
  value       = bunnynet_compute_container_app.host.container[0].id
}

output "management_endpoint_id" {
  description = "Bunny management HTTP and WebSocket endpoint on container port 8080."
  value       = bunnynet_compute_container_app.host.container[0].endpoint[1].id
}

output "application_endpoint_id" {
  description = "Bunny application HTTP endpoint on container port 8081."
  value       = bunnynet_compute_container_app.host.container[0].endpoint[0].id
}

output "management_pullzone_id" {
  description = "Adopted Bunny Pull Zone ID for management and connector WSS."
  value       = bunnynet_pullzone.management.id
}

output "application_pullzone_id" {
  description = "Adopted Bunny Pull Zone ID for exact application hostnames."
  value       = bunnynet_pullzone.application.id
}

output "management_pullzone_name" {
  description = "Actual imported management Pull Zone name."
  value       = bunnynet_pullzone.management.name
}

output "application_pullzone_name" {
  description = "Actual imported application Pull Zone name."
  value       = bunnynet_pullzone.application.name
}

output "bootstrap_management_pullzone_id" {
  description = "Auto-generated management Pull Zone ID exposed by the application; use it for the first import."
  value       = bunnynet_compute_container_app.host.container[0].endpoint[1].cdn[0].pullzone_id
}

output "bootstrap_application_pullzone_id" {
  description = "Auto-generated application Pull Zone ID exposed by the application; use it for the first import."
  value       = bunnynet_compute_container_app.host.container[0].endpoint[0].cdn[0].pullzone_id
}

output "management_cdn_domain" {
  description = "Bunny CDN domain for the adopted management Pull Zone."
  value       = bunnynet_pullzone.management.cdn_domain
}

output "application_cdn_domain" {
  description = "Bunny CDN domain for the adopted application Pull Zone."
  value       = bunnynet_pullzone.application.cdn_domain
}

output "management_url" {
  description = "Configured HTTPS management URL."
  value       = "https://${var.management_hostname}"
}

output "connector_url" {
  description = "Configured WSS connector URL through the management endpoint."
  value       = "wss://${var.management_hostname}/bunny-hole/v1/connect"
}

output "application_hostnames" {
  description = "Exact hostnames attached to the 8081 application Pull Zone."
  value       = sort(tolist(var.application_hostnames))
}

output "image_reference" {
  description = "Immutable tested image reference."
  value       = "ghcr.io/${var.image_namespace}/${var.image_name}:${var.image_tag}@${var.image_digest}"
}

output "bootstrap_handoff" {
  description = "Secret-free bootstrap record. After both imports, commit its exact Pull Zone IDs and generated names before running a full convergence plan."
  value = {
    schema = "bunny-hole-setup/v1"
    status = "awaiting-edge-or-identity"
    bunny = {
      applicationId = bunnynet_compute_container_app.host.id
      containerName = "host"
      region        = var.region
      endpointIds = {
        management = bunnynet_compute_container_app.host.container[0].endpoint[1].id
        public     = bunnynet_compute_container_app.host.container[0].endpoint[0].id
      }
      pullZoneIds = {
        management = bunnynet_pullzone.management.id
        public     = bunnynet_pullzone.application.id
      }
      pullZoneNames = {
        management = bunnynet_pullzone.management.name
        public     = bunnynet_pullzone.application.name
      }
      cdnDomains = {
        management = bunnynet_pullzone.management.cdn_domain
        public     = bunnynet_pullzone.application.cdn_domain
      }
    }
    edge = {
      managementHostname = var.management_hostname
      managementWss      = "configured-not-verified"
      routeHostnames     = sort(tolist(var.application_hostnames))
      dns                = var.dns_zone_domain == null ? "external-not-configured" : "bunny-records-pending"
      tls                = "not-requested"
    }
    pendingManualItems = [
      "Commit the generated Pull Zone IDs and names from this handoff before full convergence.",
      "Publish DNS records and verify propagation before enabling hostname TLS.",
    ]
    nextAction = "Commit the exact imported Pull Zone IDs/names, then review a full policy-and-DNS plan with enable_hostname_tls=false."
  }
}

output "deployment_handoff" {
  description = "Secret-free handoff matching .agents/skills/bunny-hole-setup/references/handoff-schema.md."
  value = {
    schema = "bunny-hole-setup/v1"
    status = var.enable_hostname_tls ? "pending-manual-items" : "awaiting-edge-or-identity"
    release = {
      version            = var.image_tag
      imageDigest        = var.image_digest
      provenanceVerified = false
    }
    bunny = {
      applicationId = bunnynet_compute_container_app.host.id
      containerName = "host"
      region        = var.region
      endpointIds = {
        management = bunnynet_compute_container_app.host.container[0].endpoint[1].id
        public     = bunnynet_compute_container_app.host.container[0].endpoint[0].id
      }
      pullZoneIds = {
        management = bunnynet_pullzone.management.id
        public     = bunnynet_pullzone.application.id
      }
      pullZoneNames = {
        management = bunnynet_pullzone.management.name
        public     = bunnynet_pullzone.application.name
      }
      cdnDomains = {
        management = bunnynet_pullzone.management.cdn_domain
        public     = bunnynet_pullzone.application.cdn_domain
      }
    }
    edge = {
      managementHostname = var.management_hostname
      managementWss      = "configured-not-verified"
      routeHostnames     = sort(tolist(var.application_hostnames))
      tls                = var.enable_hostname_tls ? "requested-not-verified" : "not-requested"
      dns                = var.dns_zone_domain == null ? "external-not-verified" : "bunny-records-not-verified"
      websockets         = "configured-not-verified"
      cacheDisabled      = "configured-not-verified"
    }
    pendingManualItems = var.enable_hostname_tls ? [
      "Verify DNS propagation, managed TLS issuance, exact-host routing, caching, and connector WSS externally.",
      ] : [
      "Publish DNS records and verify propagation before enabling hostname TLS in a separately reviewed apply.",
    ]
    nextAction = var.enable_hostname_tls ? "Verify deployed edge behavior before marking the handoff verified." : "After DNS propagation, set enable_hostname_tls=true in a separately reviewed apply."
  }
}

output "ownership_inventory" {
  description = "Secret-free resource ownership summary. Terraform owns the app, volume, endpoints, adopted Pull Zones and configured exact hostnames and DNS records. Only the selected runtime owns provider changes it creates. See PROVISIONING.md."
  value = {
    terraform = {
      application      = var.application_name
      region           = var.region
      replicaCount     = var.replica_count
      persistentVolume = { name = "state", mountPath = "/data", stateDir = "/data/state", sizeGb = var.volume_size_gb }
      hostnames        = sort(tolist(local.all_hostnames))
      dnsRecordKeys    = sort(keys(local.dns_records))
    }
    integratedProvisioning = local.bunny_provision_enabled ? {
      dnsZoneDomain = local.site_domain
      dnsZoneId     = var.dns_zone_id
      pullZoneId    = var.application_pullzone_id
      dnsTarget     = var.bunny_provision_dns_target
    } : null
    provisioningWorker = {
      dnsZoneDomain = var.worker_dns_zone_domain
      dnsZoneId     = var.worker_dns_zone_id
      declaredScopes = [
        for scope in var.worker_key_scopes : "${scope.product}.${scope.action}:${join(",", scope.resource_ids)}"
      ]
    }
  }
}
