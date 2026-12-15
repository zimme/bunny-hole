locals {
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
