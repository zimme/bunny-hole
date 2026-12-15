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
  image_tag                  = "1.0.0-rc.1"
  image_digest               = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  owner_public_key           = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  allow_release_candidate    = false
  volume_size_gb             = 2
  management_websocket_limit = 500
  dns_zone_domain            = null
  dns_ttl                    = 300
  enable_hostname_tls        = false
}

run "candidate_requires_consent" {
  command = plan
  plan_options { target = [bunnynet_compute_container_app.host] }
  expect_failures = [var.image_tag]
}

run "candidate_with_consent" {
  command = plan
  plan_options { target = [bunnynet_compute_container_app.host] }
  variables {
    allow_release_candidate = true
  }
}

run "stable_needs_no_consent" {
  command = plan
  plan_options { target = [bunnynet_compute_container_app.host] }
  variables {
    image_tag = "1.0.0"
  }
}

run "candidate_nonzero_patch_rejected" {
  command = plan
  plan_options { target = [bunnynet_compute_container_app.host] }
  variables {
    allow_release_candidate = true
    image_tag               = "1.0.1-rc.1"
  }
  expect_failures = [var.image_tag]
}

run "candidate_leading_zero_rejected" {
  command = plan
  plan_options { target = [bunnynet_compute_container_app.host] }
  variables {
    allow_release_candidate = true
    image_tag               = "1.0.0-rc.01"
  }
  expect_failures = [var.image_tag]
}
