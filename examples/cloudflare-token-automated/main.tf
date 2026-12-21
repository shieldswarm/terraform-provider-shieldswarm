# Advanced: create the Cloudflare API token with Terraform instead of storing
# one in a secrets manager.
#
# Only use this if you accept both costs:
#   - The runner needs a Cloudflare credential with "API Tokens: Edit", which
#     can create tokens with any permission, so it is effectively account admin.
#   - cloudflare_api_token.value is stored in plaintext in your Terraform state.
#
# ShieldSwarm itself never stores the token in state: api_token is write-only.

terraform {
  required_version = ">= 1.11"
  required_providers {
    shieldswarm = {
      source  = "shieldswarm/shieldswarm"
      version = "~> 0.1"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.13" # policies.resources is a JSON string from 5.13
    }
  }
}

provider "shieldswarm" {
  workspace = var.shieldswarm_workspace
}

# CLOUDFLARE_API_TOKEN must hold a token with API Tokens: Edit.
provider "cloudflare" {}

variable "shieldswarm_workspace" {
  type        = string
  description = "Workspace to manage, as workspaces/{uuid}."
}

variable "cloudflare_zone_id" {
  type        = string
  description = "Cloudflare zone to protect."
}

data "cloudflare_api_token_permission_groups_list" "all" {}

locals {
  shieldswarm_permission_groups = [
    for group in data.cloudflare_api_token_permission_groups_list.all.result : group.id
    if contains(["Zone Read", "Zone WAF Write", "Analytics Read"], group.name) && contains(group.scopes, "com.cloudflare.api.account.zone")
  ]
}

resource "cloudflare_api_token" "shieldswarm" {
  name = "shieldswarm"
  policies = [{
    effect            = "allow"
    permission_groups = [for id in local.shieldswarm_permission_groups : { id = id }]
    resources = jsonencode({
      "com.cloudflare.api.account.zone.${var.cloudflare_zone_id}" = "*"
    })
  }]

  # When the token is replaced, ShieldSwarm receives the new one before the
  # old one is revoked, so zones stay protected.
  lifecycle {
    create_before_destroy = true
  }
}

resource "shieldswarm_cloudflare_connection" "main" {
  display_name = "Cloudflare"
  api_token    = cloudflare_api_token.shieldswarm.value
}

resource "shieldswarm_enforcement_point" "www" {
  connection_name = shieldswarm_cloudflare_connection.main.name
  resource_id     = var.cloudflare_zone_id
}
