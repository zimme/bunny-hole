# Offline contract tests with a mocked provider: no credentials, no network, no
# provider calls. They prove the fixed one-region/one-replica topology and the review
# inputs that bound the separately held provisioning-worker key.
mock_provider "bunnynet" {
  mock_data "bunnynet_compute_container_imageregistry" {
    defaults = {
      id = 1
    }
  }

  mock_data "bunnynet_pullzone" {
    defaults = {
      id   = 1
      name = "unused"
    }
  }
}

variables {
  application_name           = "bunny-hole-test"
  region                     = "DE"
  management_hostname        = "bunny-hole.hole.example"
  application_hostnames      = ["app.hole.example"]
  management_pullzone_id     = "REPLACE_WITH_BOOTSTRAP_MANAGEMENT_PULLZONE_ID"
  management_pullzone_name   = "REPLACE_WITH_BOOTSTRAP_MANAGEMENT_PULLZONE_NAME"
  application_pullzone_id    = "REPLACE_WITH_BOOTSTRAP_APPLICATION_PULLZONE_ID"
  application_pullzone_name  = "REPLACE_WITH_BOOTSTRAP_APPLICATION_PULLZONE_NAME"
  image_tag                  = "0.1.0"
  image_digest               = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  owner_public_key           = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  volume_size_gb             = 2
  replica_count              = 1
  dns_zone_domain            = null
  bunny_provision_dns_target = null
  provision_public_key       = null
  worker_dns_zone_domain     = null
  worker_dns_zone_id         = null
  worker_key_scopes          = []
  enable_hostname_tls        = false
  management_websocket_limit = 500
}

run "fixed_topology_plans" {
  command = plan

  plan_options {
    target = [bunnynet_compute_container_app.host]
  }

  assert {
    condition     = bunnynet_compute_container_app.host.regions_allowed == toset(["DE"]) && bunnynet_compute_container_app.host.regions_max_allowed == 1
    error_message = "The app must be limited to exactly the one configured region."
  }

  assert {
    condition     = bunnynet_compute_container_app.host.autoscaling_min == 1 && bunnynet_compute_container_app.host.autoscaling_max == 1
    error_message = "The app must be fixed at one instance."
  }
}

run "two_replicas_are_rejected" {
  command         = plan
  expect_failures = [var.replica_count]
  variables {
    replica_count = 2
  }
}

run "zero_replicas_are_rejected" {
  command         = plan
  expect_failures = [var.replica_count]
  variables {
    replica_count = 0
  }
}

run "multi_region_value_is_rejected" {
  command         = plan
  expect_failures = [var.region]
  variables {
    region = "DE,NY"
  }
}

run "lowercase_region_is_rejected" {
  command         = plan
  expect_failures = [var.region]
  variables {
    region = "de"
  }
}

run "zero_volume_is_rejected" {
  command         = plan
  expect_failures = [var.volume_size_gb]
  variables {
    volume_size_gb = 0
  }
}

run "worker_zone_may_not_overlap_terraform_zone" {
  command = plan
  plan_options {
    target = [bunnynet_compute_container_app.host]
  }

  expect_failures = [var.worker_dns_zone_domain]
  variables {
    dns_zone_domain        = "hole.example"
    worker_dns_zone_domain = "apps.hole.example"
  }
}

run "worker_scope_with_all_resources_is_rejected" {
  command = plan
  # Not targeted: an untargeted plan evaluates every variable validation. The
  # sentinel adoption gate necessarily fails too, so both failures are expected.
  expect_failures = [var.worker_key_scopes, terraform_data.pullzone_adoption]
  variables {
    worker_key_scopes = [{ product = "PullZone", action = "Read", resource_ids = [] }]
  }
}

run "worker_scope_with_wildcard_is_rejected" {
  command = plan
  # Not targeted: an untargeted plan evaluates every variable validation. The
  # sentinel adoption gate necessarily fails too, so both failures are expected.
  expect_failures = [var.worker_key_scopes, terraform_data.pullzone_adoption]
  variables {
    worker_key_scopes = [{ product = "*", action = "Read", resource_ids = ["1"] }]
  }
}

run "worker_scope_may_not_include_magic_containers" {
  command = plan
  # Not targeted: an untargeted plan evaluates every variable validation. The
  # sentinel adoption gate necessarily fails too, so both failures are expected.
  expect_failures = [var.worker_key_scopes, terraform_data.pullzone_adoption]
  variables {
    worker_key_scopes = [{ product = "MagicContainers", action = "Update", resource_ids = ["1"] }]
  }
}

run "worker_dns_scope_must_name_the_dedicated_zone" {
  command = plan
  # Not targeted: an untargeted plan evaluates every variable validation. The
  # sentinel adoption gate necessarily fails too, so both failures are expected.
  expect_failures = [var.worker_key_scopes, terraform_data.pullzone_adoption]
  variables {
    worker_dns_zone_domain = "apps.example.net"
    worker_dns_zone_id     = 47
    worker_key_scopes      = [{ product = "DnsZone", action = "Read", resource_ids = ["48"] }]
  }
}


run "management_hostname_requires_host_prefix_and_domain" {
  command         = plan
  expect_failures = [var.management_hostname]
  variables {
    management_hostname = "manage.hole.example"
  }
}

run "owner_public_key_requires_lowercase_hex" {
  command         = plan
  expect_failures = [var.owner_public_key]
  variables {
    owner_public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
  }
}

run "management_hostname_may_not_be_an_application_hostname" {
  command = plan
  plan_options {
    target = [bunnynet_compute_container_app.host]
  }

  expect_failures = [var.application_hostnames]
  variables {
    application_hostnames = ["bunny-hole.hole.example"]
  }
}

run "worker_zone_scoped_to_one_zone_is_accepted" {
  command = plan

  plan_options {
    target = [bunnynet_compute_container_app.host]
  }

  variables {
    worker_dns_zone_domain = "apps.example.net"
    worker_dns_zone_id     = 47
    worker_key_scopes      = [{ product = "DnsZone", action = "Read", resource_ids = ["47"] }]
  }
}

run "integrated_provisioning_configures_only_safe_public_values_and_private_file_path" {
  command = plan

  plan_options {
    target = [bunnynet_compute_container_app.host]
  }

  override_data {
    target = data.bunnynet_pullzone.application_adopted[0]
    values = {
      id         = 102
      name       = "application-generated"
      cdn_domain = "application-generated.b-cdn.net"
    }
  }

  variables {
    management_pullzone_id     = "101"
    management_pullzone_name   = "management-generated"
    application_pullzone_id    = "102"
    application_pullzone_name  = "application-generated"
    dns_zone_domain            = "hole.example"
    dns_zone_id                = 47
    bunny_provision_dns_target = "application-generated.b-cdn.net"
  }

  assert {
    condition = tomap({
      for pair in bunnynet_compute_container_app.host.container[0].env : pair.name => pair.value
      if startswith(pair.name, "BUNNY_HOLE_PROVISION_") || pair.name == "BUNNY_HOLE_TRUSTED_HTTP_ZONE"
      }) == tomap({
      BUNNY_HOLE_PROVISION_API_KEY_FILE = "/data/provision-api-key"
      BUNNY_HOLE_PROVISION_DNS_TARGET   = "application-generated.b-cdn.net"
      BUNNY_HOLE_PROVISION_DNS_ZONE_ID  = "47"
      BUNNY_HOLE_PROVISION_PULL_ZONE_ID = "102"
      BUNNY_HOLE_TRUSTED_HTTP_ZONE      = "hole.example"
    })
    error_message = "Integrated provisioning must use the same site zone and private file reference without passing a key."
  }
}

run "integrated_provisioning_accepts_provider_suffix_cdn_domain" {
  command = plan

  plan_options {
    target = [bunnynet_compute_container_app.host]
  }

  override_data {
    target = data.bunnynet_pullzone.application_adopted[0]
    values = {
      id         = 102
      name       = "application-generated"
      cdn_domain = "b-cdn.net"
    }
  }

  variables {
    management_pullzone_id     = "101"
    management_pullzone_name   = "management-generated"
    application_pullzone_id    = "102"
    application_pullzone_name  = "application-generated"
    dns_zone_domain            = "hole.example"
    dns_zone_id                = 47
    bunny_provision_dns_target = "application-generated.b-cdn.net"
  }

  assert {
    condition     = local.application_adopted_cdn_domain == "application-generated.b-cdn.net"
    error_message = "Bunny provider 0.18.2 suffix cdn_domain ('b-cdn.net') must normalize to '<name>.b-cdn.net'."
  }
}

run "integrated_provisioning_rejects_partial_bootstrap_configuration" {
  command = plan

  plan_options {
    target = [bunnynet_compute_container_app.host]
  }

  variables {
    bunny_provision_dns_target = "application-generated.b-cdn.net"
  }

  expect_failures = [bunnynet_compute_container_app.host]
}

run "integrated_provisioning_rejects_a_different_cdn_target" {
  command = plan

  plan_options {
    target = [bunnynet_compute_container_app.host]
  }

  override_data {
    target = data.bunnynet_pullzone.application_adopted[0]
    values = {
      id         = 102
      name       = "application-generated"
      cdn_domain = "application-generated.b-cdn.net"
    }
  }

  variables {
    management_pullzone_id     = "101"
    management_pullzone_name   = "management-generated"
    application_pullzone_id    = "102"
    application_pullzone_name  = "application-generated"
    dns_zone_domain            = "hole.example"
    dns_zone_id                = 47
    bunny_provision_dns_target = "other-generated.b-cdn.net"
  }

  expect_failures = [bunnynet_compute_container_app.host]
}

run "integrated_provisioning_rejects_external_worker_key" {
  command = plan

  plan_options {
    target = [bunnynet_compute_container_app.host]
  }

  override_data {
    target = data.bunnynet_pullzone.application_adopted[0]
    values = {
      id         = 102
      name       = "application-generated"
      cdn_domain = "application-generated.b-cdn.net"
    }
  }

  variables {
    management_pullzone_id     = "101"
    management_pullzone_name   = "management-generated"
    application_pullzone_id    = "102"
    application_pullzone_name  = "application-generated"
    dns_zone_domain            = "hole.example"
    dns_zone_id                = 47
    bunny_provision_dns_target = "application-generated.b-cdn.net"
    provision_public_key       = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  }

  expect_failures = [bunnynet_compute_container_app.host]
}

run "external_worker_configures_only_its_public_identity_and_child_zone" {
  command = plan

  plan_options {
    target = [bunnynet_compute_container_app.host]
  }

  variables {
    provision_public_key   = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    worker_dns_zone_domain = "apps.hole.example"
    worker_dns_zone_id     = 48
  }

  assert {
    condition = tomap({
      for pair in bunnynet_compute_container_app.host.container[0].env : pair.name => pair.value
      if startswith(pair.name, "BUNNY_HOLE_PROVISION_") || pair.name == "BUNNY_HOLE_TRUSTED_HTTP_ZONE"
      }) == tomap({
      BUNNY_HOLE_PROVISION_PUBLIC_KEY = var.provision_public_key
      BUNNY_HOLE_TRUSTED_HTTP_ZONE    = var.worker_dns_zone_domain
    })
    error_message = "External worker mode must pass only the public key and delegated child zone."
  }
}

run "pullzones_disable_legacy_tls" {
  command = plan

  variables {
    management_pullzone_id    = "101"
    management_pullzone_name  = "management-generated"
    application_pullzone_id   = "102"
    application_pullzone_name = "application-generated"
  }

  override_data {
    target = data.bunnynet_pullzone.management_adopted[0]
    values = {
      id         = 101
      name       = "management-generated"
      cdn_domain = "management-generated.b-cdn.net"
    }
  }

  override_data {
    target = data.bunnynet_pullzone.application_adopted[0]
    values = {
      id         = 102
      name       = "application-generated"
      cdn_domain = "application-generated.b-cdn.net"
    }
  }

  assert {
    condition     = length(bunnynet_pullzone.application.tls_support) == 0 && length(bunnynet_pullzone.management.tls_support) == 0
    error_message = "Both Pull Zones must disable legacy TLS 1.0 and TLS 1.1."
  }
}
