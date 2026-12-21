# Connects one Cloudflare account and one AWS account to ShieldSwarm and adds
# one zone and one Web ACL as enforcement points. Only the service account key
# is created in the ShieldSwarm UI.

terraform {
  required_version = ">= 1.11" # write-only api_token
  required_providers {
    shieldswarm = {
      source  = "shieldswarm/shieldswarm"
      version = "~> 0.1"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 5.0"
    }
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

# SHIELDSWARM_API_KEY holds a service account key with the
# "Enforcement points: Write" capability.
provider "shieldswarm" {
  workspace = var.shieldswarm_workspace
}

provider "cloudflare" {}

provider "aws" {
  region = var.aws_region
}

# --- Cloudflare: one token, then one enforcement point per zone -------------

data "cloudflare_zone" "www" {
  zone_id = var.cloudflare_zone_id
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
      "com.cloudflare.api.account.zone.${data.cloudflare_zone.www.zone_id}" = "*"
    })
  }]
}

resource "shieldswarm_cloudflare_connection" "main" {
  display_name = "Cloudflare"
  api_token    = cloudflare_api_token.shieldswarm.value # write-only; a new token rotates in place
}

resource "shieldswarm_enforcement_point" "www" {
  connection_name = shieldswarm_cloudflare_connection.main.name
  resource_id     = data.cloudflare_zone.www.zone_id
  nickname        = "www-prod"
}

# --- AWS: prepare, create the role, verify, then one point per Web ACL ------

data "aws_caller_identity" "current" {}

resource "shieldswarm_aws_waf_connection" "prod" {
  display_name       = "AWS prod"
  account_id         = data.aws_caller_identity.current.account_id
  regions            = [var.aws_region]
  include_cloudfront = false
  permission_profile = var.permission_profile
}

module "shieldswarm_role" {
  source = "shieldswarm/waf-role/aws"

  principal_arn      = shieldswarm_aws_waf_connection.prod.trusted_principal_arn
  external_id        = shieldswarm_aws_waf_connection.prod.external_id
  connection_id      = shieldswarm_aws_waf_connection.prod.connection_id
  account_id         = data.aws_caller_identity.current.account_id
  regions            = [var.aws_region]
  permission_profile = var.permission_profile
}

resource "shieldswarm_aws_waf_connection_verification" "prod" {
  connection_name = shieldswarm_aws_waf_connection.prod.name
  role_arn        = module.shieldswarm_role.role_arn
}

data "aws_wafv2_web_acl" "checkout" {
  name  = var.aws_web_acl_name
  scope = "REGIONAL"
}

resource "shieldswarm_enforcement_point" "checkout" {
  connection_name = shieldswarm_aws_waf_connection_verification.prod.connection_name
  resource_id     = data.aws_wafv2_web_acl.checkout.arn
  nickname        = "checkout-prod"
}

# If you manage the zone's WAF ruleset or the Web ACL with Terraform yourself,
# ignore their rules there; otherwise every apply removes ShieldSwarm's rules:
#
# resource "aws_wafv2_web_acl" "checkout" {
#   ...
#   lifecycle {
#     ignore_changes = [rule]
#   }
# }
