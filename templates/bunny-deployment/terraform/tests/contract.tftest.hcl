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
