# These plans use Terraform's mock provider: they never authenticate to Bunny or create
# infrastructure. They exercise the bootstrap target exactly as the protected workflow
# does, including the default null DNS zone and the four Pull Zone sentinels.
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

# Every input is explicit so consumer auto tfvars cannot change these scenarios.
variables {
  application_name           = "bunny-hole-test"
  region                     = "DE"
  management_hostname        = "bunny-hole.hole.example"
  application_hostnames      = ["app.hole.example"]
  management_pullzone_id     = "REPLACE_WITH_BOOTSTRAP_MANAGEMENT_PULLZONE_ID"
  management_pullzone_name   = "REPLACE_WITH_BOOTSTRAP_MANAGEMENT_PULLZONE_NAME"
  application_pullzone_id    = "REPLACE_WITH_BOOTSTRAP_APPLICATION_PULLZONE_ID"
  application_pullzone_name  = "REPLACE_WITH_BOOTSTRAP_APPLICATION_PULLZONE_NAME"
  image_namespace            = "zimme"
  image_name                 = "bunny-hole-host"
  image_tag                  = "0.1.0"
  image_digest               = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  owner_public_key           = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  allow_release_candidate    = false
  volume_size_gb             = 2
  management_websocket_limit = 500
  dns_zone_domain            = null
  dns_ttl                    = 300
  enable_hostname_tls        = false
}

run "bootstrap_permits_null_dns_zone_and_sentinels" {
  command = plan

  plan_options {
    target = [bunnynet_compute_container_app.host]
  }

  variables {
    application_name    = "bunny-hole-test"
    region              = "DE"
    management_hostname = "bunny-hole.hole.example"
    application_hostnames = [
      "app.hole.example",
    ]
    management_pullzone_id    = "REPLACE_WITH_BOOTSTRAP_MANAGEMENT_PULLZONE_ID"
    management_pullzone_name  = "REPLACE_WITH_BOOTSTRAP_MANAGEMENT_PULLZONE_NAME"
    application_pullzone_id   = "REPLACE_WITH_BOOTSTRAP_APPLICATION_PULLZONE_ID"
    application_pullzone_name = "REPLACE_WITH_BOOTSTRAP_APPLICATION_PULLZONE_NAME"
    image_tag                 = "0.1.0"
    image_digest              = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    owner_public_key          = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    dns_zone_domain           = null
  }
}

run "bootstrap_accepts_an_existing_dns_zone_within_scope" {
  command = plan

  plan_options {
    target = [bunnynet_compute_container_app.host]
  }

  variables {
    application_name    = "bunny-hole-test"
    region              = "DE"
    management_hostname = "bunny-hole.hole.example"
    application_hostnames = [
      "app.hole.example",
    ]
    management_pullzone_id    = "REPLACE_WITH_BOOTSTRAP_MANAGEMENT_PULLZONE_ID"
    management_pullzone_name  = "REPLACE_WITH_BOOTSTRAP_MANAGEMENT_PULLZONE_NAME"
    application_pullzone_id   = "REPLACE_WITH_BOOTSTRAP_APPLICATION_PULLZONE_ID"
    application_pullzone_name = "REPLACE_WITH_BOOTSTRAP_APPLICATION_PULLZONE_NAME"
    image_tag                 = "0.1.0"
    image_digest              = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    owner_public_key          = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    dns_zone_domain           = "hole.example"
  }
}

# A normal plan must reject sentinels with the adoption precondition, not fail by
# indexing the zero-count adopted-Pull-Zone data sources.
run "full_plan_reports_the_adoption_gate_for_sentinels" {
  command = plan

  expect_failures = [
    terraform_data.pullzone_adoption,
  ]

  variables {
    application_name    = "bunny-hole-test"
    region              = "DE"
    management_hostname = "bunny-hole.hole.example"
    application_hostnames = [
      "app.hole.example",
    ]
    management_pullzone_id    = "REPLACE_WITH_BOOTSTRAP_MANAGEMENT_PULLZONE_ID"
    management_pullzone_name  = "REPLACE_WITH_BOOTSTRAP_MANAGEMENT_PULLZONE_NAME"
    application_pullzone_id   = "REPLACE_WITH_BOOTSTRAP_APPLICATION_PULLZONE_ID"
    application_pullzone_name = "REPLACE_WITH_BOOTSTRAP_APPLICATION_PULLZONE_NAME"
    image_tag                 = "0.1.0"
    image_digest              = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    owner_public_key          = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    dns_zone_domain           = null
  }
}

# The hostname resources must be able to plan with external DNS (`null`) once
# the generated Pull Zones have been adopted. The adopted data-source values
# are deterministic; endpoint Pull Zone IDs remain unknown during a plan, as
# they do in the real bootstrap phase. No provider calls occur.
run "adopted_external_dns_can_plan_hostname_tls" {
  command = plan

  override_data {
    target = data.bunnynet_pullzone.management_adopted[0]
    values = {
      id   = 101
      name = "management-generated"
    }
  }

  override_data {
    target = data.bunnynet_pullzone.application_adopted[0]
    values = {
      id   = 102
      name = "application-generated"
    }
  }

  variables {
    application_name    = "bunny-hole-test"
    region              = "DE"
    management_hostname = "bunny-hole.hole.example"
    application_hostnames = [
      "app.hole.example",
    ]
    management_pullzone_id    = "101"
    management_pullzone_name  = "management-generated"
    application_pullzone_id   = "102"
    application_pullzone_name = "application-generated"
    image_tag                 = "0.1.0"
    image_digest              = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    owner_public_key          = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    dns_zone_domain           = null
    enable_hostname_tls       = true
  }

  assert {
    condition     = length(bunnynet_pullzone_hostname.management) == 1
    error_message = "external DNS must not prevent the management hostname resource from planning."
  }

  assert {
    condition     = length(bunnynet_pullzone_hostname.application) == 1
    error_message = "external DNS must not prevent the application hostname resource from planning."
  }

  assert {
    condition     = bunnynet_pullzone.management.websockets_enabled && !bunnynet_pullzone.application.websockets_enabled
    error_message = "WebSockets must be enabled only on the management Pull Zone; application ingress is HTTP only."
  }

  assert {
    condition     = !bunnynet_pullzone.management.cache_enabled && !bunnynet_pullzone.application.cache_enabled
    error_message = "Dynamic management and application traffic must not be cached."
  }

  assert {
    condition     = bunnynet_pullzone.management.origin.forward_host_header && bunnynet_pullzone.application.origin.forward_host_header
    error_message = "Both endpoints must preserve the viewer Host header."
  }
}
run "explicit_registry_skips_discovery" {
  command = plan

  variables {
    public_ghcr_registry_id = 47
  }

  plan_options {
    target = [bunnynet_compute_container_app.host]
  }

  assert {
    condition     = length(data.bunnynet_compute_container_imageregistry.ghcr_public) == 0 && bunnynet_compute_container_app.host.container[0].image_registry == 47
    error_message = "An explicit registry ID must bypass registry discovery."
  }
}
