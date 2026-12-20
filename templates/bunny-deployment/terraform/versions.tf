terraform {
  required_version = ">= 1.9.0, < 2.0.0"

  required_providers {
    bunnynet = {
      source  = "registry.terraform.io/bunnyway/bunnynet"
      version = "= 0.18.2"
    }
  }
}

provider "bunnynet" {
  # The provider reads this from BUNNYNET_API_KEY. Never put a key in a tfvars file,
  # a provider argument, a plan artifact, or an AI-agent prompt.
}
