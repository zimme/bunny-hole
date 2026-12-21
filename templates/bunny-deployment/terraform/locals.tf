locals {
  site_domain = trimprefix(var.management_hostname, "carrothole.")

  bunny_provision_enabled = var.bunny_provision_dns_target != null
  provision_env = local.bunny_provision_enabled ? {
    CARROTHOLE_PROVISION_API_KEY_FILE = "/data/provision-api-key"
    CARROTHOLE_PROVISION_DNS_TARGET   = var.bunny_provision_dns_target
    CARROTHOLE_PROVISION_DNS_ZONE_ID  = var.dns_zone_id == null ? "" : tostring(var.dns_zone_id)
    CARROTHOLE_PROVISION_PULL_ZONE_ID = var.application_pullzone_id
    } : var.provision_public_key != null ? {
    CARROTHOLE_PROVISION_PUBLIC_KEY = var.provision_public_key
  } : {}

  trusted_http_zone = local.bunny_provision_enabled ? local.site_domain : (
    var.provision_public_key == null ? null : var.worker_dns_zone_domain
  )

  bootstrap_pullzone_sentinels = {
    application_id   = "REPLACE_WITH_BOOTSTRAP_APPLICATION_PULLZONE_ID"
    application_name = "REPLACE_WITH_BOOTSTRAP_APPLICATION_PULLZONE_NAME"
    management_id    = "REPLACE_WITH_BOOTSTRAP_MANAGEMENT_PULLZONE_ID"
    management_name  = "REPLACE_WITH_BOOTSTRAP_MANAGEMENT_PULLZONE_NAME"
  }

  pullzone_adoption_handoff_complete = (
    var.management_pullzone_id != local.bootstrap_pullzone_sentinels.management_id &&
    var.application_pullzone_id != local.bootstrap_pullzone_sentinels.application_id &&
    var.management_pullzone_name != local.bootstrap_pullzone_sentinels.management_name &&
    var.application_pullzone_name != local.bootstrap_pullzone_sentinels.application_name
  )

  # BunnyWay/bunnynet 0.18.2 reports cdn_domain as the CDN suffix ("b-cdn.net")
  # rather than the full Pull Zone hostname ("<name>.b-cdn.net"). Normalize both forms.
  management_cdn_domain = (
    startswith(bunnynet_pullzone.management.cdn_domain, "${bunnynet_pullzone.management.name}.")
    ? bunnynet_pullzone.management.cdn_domain
    : "${bunnynet_pullzone.management.name}.${bunnynet_pullzone.management.cdn_domain}"
  )
  application_cdn_domain = (
    startswith(bunnynet_pullzone.application.cdn_domain, "${bunnynet_pullzone.application.name}.")
    ? bunnynet_pullzone.application.cdn_domain
    : "${bunnynet_pullzone.application.name}.${bunnynet_pullzone.application.cdn_domain}"
  )
  application_adopted_cdn_domain = try(
    startswith(data.bunnynet_pullzone.application_adopted[0].cdn_domain, "${data.bunnynet_pullzone.application_adopted[0].name}.")
    ? data.bunnynet_pullzone.application_adopted[0].cdn_domain
    : "${data.bunnynet_pullzone.application_adopted[0].name}.${data.bunnynet_pullzone.application_adopted[0].cdn_domain}",
    null,
  )

  management_hostnames = toset([var.management_hostname])
  all_hostnames        = setunion(local.management_hostnames, var.application_hostnames)

  dns_targets = merge(
    {
      for hostname in local.management_hostnames : "management/${hostname}" => {
        hostname      = hostname
        pullzone_id   = bunnynet_pullzone.management.id
        pullzone_name = bunnynet_pullzone.management.name
        record_name   = hostname
      }
    },
    {
      for hostname in var.application_hostnames : "application/${hostname}" => {
        hostname      = hostname
        pullzone_id   = bunnynet_pullzone.application.id
        pullzone_name = bunnynet_pullzone.application.name
        record_name   = hostname
      }
    },
  )

  dns_records = var.dns_zone_domain == null ? {} : {
    for key, target in local.dns_targets : key => merge(target, {
      record_name = target.hostname == var.dns_zone_domain ? "" : trimsuffix(target.hostname, ".${var.dns_zone_domain}")
      }) if(target.hostname == var.dns_zone_domain || endswith(target.hostname, ".${var.dns_zone_domain}")) && !(
      # Records inside the dedicated worker zone belong to the provisioning worker's
      # ledger; Terraform must never also own (or later delete) them.
      var.worker_dns_zone_domain == null ? false : (
        target.hostname == var.worker_dns_zone_domain || endswith(target.hostname, ".${var.worker_dns_zone_domain}")
      )
    )
  }
}
