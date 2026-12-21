# Connects one Cloudflare account and one AWS account to ShieldSwarm and adds
# one zone and one Web ACL as enforcement points. Only the service account key
# is created in the ShieldSwarm UI.
#
# The Cloudflare API token is created once, outside Terraform, and kept in AWS
# Secrets Manager. Terraform reads it ephemerally, so it never reaches the plan
# or state, and the runner needs no Cloudflare credential.

terraform {
  required_version = ">= 1.11" # write-only api_token
  required_providers {
    shieldswarm = {
      source  = "shieldswarm/shieldswarm"
      version = "~> 0.1"
    }
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.77.0" # ephemeral aws_secretsmanager_secret_version
    }
  }
}

# SHIELDSWARM_API_KEY holds a service account key. The service account needs
# only the "Enforcement points: Write" capability.
provider "shieldswarm" {
  workspace = var.shieldswarm_workspace
}

provider "aws" {
  region = var.aws_region
}

# --- Cloudflare: one token, then one enforcement point per zone -------------

# Create the token once in the Cloudflare dashboard, preferably as an
# account-owned token, with Zone Read, Zone WAF Write and Analytics Read on the
# zones to protect, and store it as the secret's value. Updating the secret
# rotates the token in place on the next apply; zones stay protected.
ephemeral "aws_secretsmanager_secret_version" "cloudflare" {
  secret_id = var.cloudflare_token_secret_id
}

resource "shieldswarm_cloudflare_connection" "main" {
  display_name = "Cloudflare"
  api_token    = ephemeral.aws_secretsmanager_secret_version.cloudflare.secret_string
}

resource "shieldswarm_enforcement_point" "www" {
  connection_name = shieldswarm_cloudflare_connection.main.name
  resource_id     = var.cloudflare_zone_id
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
  # exact_arns lists the Web ACLs ShieldSwarm may update; other profiles take none.
  allowed_web_acl_arns = var.permission_profile == "exact_arns" ? [data.aws_wafv2_web_acl.checkout.arn] : null
}

module "shieldswarm_role" {
  source = "shieldswarm/waf-role/aws"

  # IAM exposes the external ID in the trust policy. Keep its sensitivity
  # marker off the policy so an unchanged role imports without an update.
  principal_arn      = shieldswarm_aws_waf_connection.prod.trusted_principal_arn
  external_id        = nonsensitive(shieldswarm_aws_waf_connection.prod.external_id)
  connection_id      = shieldswarm_aws_waf_connection.prod.connection_id
  account_id         = data.aws_caller_identity.current.account_id
  regions            = [var.aws_region]
  permission_profile = var.permission_profile
  # The module expects an empty list for profiles without an allowlist.
  allowed_web_acl_arns = coalesce(shieldswarm_aws_waf_connection.prod.allowed_web_acl_arns, [])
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
