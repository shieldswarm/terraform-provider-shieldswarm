---
page_title: "ShieldSwarm Provider"
description: |-
  Connect Cloudflare WAF, AWS WAF and Azure Application Gateway WAF to ShieldSwarm and choose which zones, Web ACLs and WAF policies it protects.
---

# ShieldSwarm Provider

Connect your WAF accounts to ShieldSwarm and choose which Cloudflare zones, AWS WAF Web ACLs and Azure Application Gateway WAF policies it protects. The only step in the ShieldSwarm UI is creating a service account key. The service account needs only the **Enforcement points: Write** capability; it does not need an admin role.

Requires Terraform 1.11 or later, because `shieldswarm_cloudflare_connection.api_token` and `shieldswarm_azure_waf_connection.client_secret` are write-only arguments.

## Example Usage

```terraform
terraform {
  required_providers {
    shieldswarm = {
      source = "shieldswarm/shieldswarm"
    }
  }
}

# Prefer SHIELDSWARM_API_KEY and SHIELDSWARM_WORKSPACE in the environment.
provider "shieldswarm" {
  api_key   = var.shieldswarm_api_key
  workspace = "workspaces/0d6c0c4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f"
}

variable "shieldswarm_api_key" {
  type      = string
  sensitive = true
}
```

## Onboarding Cloudflare, AWS WAF and Azure

Each resource is one ShieldSwarm object:

| Resource | What it does |
| --- | --- |
| `shieldswarm_cloudflare_connection` | Connects a Cloudflare account with a scoped API token. |
| `shieldswarm_aws_waf_connection` | Prepares an AWS connection and returns the trusted principal and external ID for the IAM role. |
| `shieldswarm_aws_waf_connection_verification` | Verifies the role and activates the AWS connection. |
| `shieldswarm_azure_waf_connection` | Connects one Azure resource group with an app registration and client secret. |
| `shieldswarm_enforcement_point` | Adds one zone, Web ACL or Application Gateway WAF policy. |

AWS takes two resources because the role's trust policy needs the external ID ShieldSwarm generates, and ShieldSwarm can only verify the role once it exists. Terraform orders the steps for you: prepare, create the role with the [`shieldswarm/waf-role/aws`](https://registry.terraform.io/modules/shieldswarm/waf-role/aws) module, verify, then add Web ACLs. Pass the same `permission_profile` value to the connection and the module.

```terraform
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
```

## Onboarding Azure Application Gateway WAF

ShieldSwarm supports Application Gateway WAF policies (the WAF_v2 tier), not Azure Front Door. A connection covers one resource group: ShieldSwarm signs in as a dedicated app registration's service principal with a client secret, and needs a role on that resource group with the permissions below. Add each WAF policy as a `shieldswarm_enforcement_point`, using the policy's resource ID, such as `azurerm_web_application_firewall_policy.shop.id` or the gateway's `firewall_policy_id`; the gateway's own ID is rejected.

```terraform
# A dedicated app registration whose service principal ShieldSwarm signs in as.
resource "azuread_application" "shieldswarm" {
  display_name = "ShieldSwarm WAF"
}

resource "azuread_service_principal" "shieldswarm" {
  client_id = azuread_application.shieldswarm.client_id
}

data "azurerm_client_config" "current" {}

data "azurerm_resource_group" "shop" {
  name = "shop-prod"
}

# Only the permissions ShieldSwarm asks for, scoped to one resource group.
resource "azurerm_role_definition" "shieldswarm" {
  name  = "ShieldSwarm Application Gateway WAF"
  scope = data.azurerm_resource_group.shop.id

  permissions {
    actions = [
      "Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/read",
      "Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/write",
      "Microsoft.Network/locations/operations/read",
      "Microsoft.Insights/logs/*/read",
      "Microsoft.Insights/diagnosticSettings/read",
    ]
  }

  assignable_scopes = [data.azurerm_resource_group.shop.id]
}

resource "azurerm_role_assignment" "shieldswarm" {
  scope              = data.azurerm_resource_group.shop.id
  role_definition_id = azurerm_role_definition.shieldswarm.role_definition_resource_id
  principal_id       = azuread_service_principal.shieldswarm.object_id
}

# Create the client secret once, store it in Key Vault and read it
# ephemerally, so it never reaches plan or state. Pin the version: ShieldSwarm
# cannot rotate Azure secrets in place yet.
ephemeral "azurerm_key_vault_secret" "shieldswarm" { # azurerm >= 4.11.0
  name         = "shieldswarm-client-secret"
  key_vault_id = var.key_vault_id
  version      = var.client_secret_version
}

resource "shieldswarm_azure_waf_connection" "shop" {
  display_name    = "Azure shop-prod"
  subscription_id = data.azurerm_client_config.current.subscription_id
  resource_group  = data.azurerm_resource_group.shop.name
  tenant_id       = data.azurerm_client_config.current.tenant_id
  client_id       = azuread_application.shieldswarm.client_id
  client_secret   = ephemeral.azurerm_key_vault_secret.shieldswarm.value

  # ShieldSwarm verifies access when it connects.
  depends_on = [azurerm_role_assignment.shieldswarm]
}
```

A policy can become an enforcement point only when it is in the connection's resource group, is enabled, has provisioned successfully and is attached to an Application Gateway, listener or path rule. Blocking Shields also need the policy in Prevention mode. Policies in other resource groups need another connection.

A new client secret or role assignment can take a few minutes to reach Azure Resource Manager. The provider retries the connection until its create timeout, five minutes by default. ShieldSwarm cannot rotate an Azure client secret in place yet: a changed `client_secret` fails at apply and leaves the connection unchanged, so give the secret a long enough expiry and keep it valid.

## AWS permissions for the Terraform runner

The `shieldswarm/waf-role/aws` module creates one IAM role, `ShieldSwarmAWSWAF-{connection id}`, with inline policies. The credentials Terraform runs with need these actions on `arn:aws:iam::{account}:role/ShieldSwarmAWSWAF-*`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ManageShieldSwarmRole",
      "Effect": "Allow",
      "Action": [
        "iam:CreateRole",
        "iam:GetRole",
        "iam:UpdateAssumeRolePolicy",
        "iam:TagRole",
        "iam:UntagRole",
        "iam:ListRoleTags",
        "iam:PutRolePolicy",
        "iam:GetRolePolicy",
        "iam:DeleteRolePolicy",
        "iam:ListRolePolicies",
        "iam:ListAttachedRolePolicies",
        "iam:ListInstanceProfilesForRole",
        "iam:DeleteRole"
      ],
      "Resource": "arn:aws:iam::123456789012:role/ShieldSwarmAWSWAF-*"
    }
  ]
}
```

The complete example also reads the Cloudflare token secret (`secretsmanager:GetSecretValue` on that secret, plus `kms:Decrypt` if it uses a customer managed key) and looks up the Web ACL (`wafv2:ListWebACLs` and `wafv2:GetWebACL`). It needs no WAF write permissions: ShieldSwarm changes Web ACLs through the role.

## Supplying the Cloudflare API token

Create the token once in the Cloudflare dashboard, preferably as an account-owned token, with **Zone Read**, **Zone WAF Write** and **Analytics Read** on the zones ShieldSwarm should protect. Store it in a secrets manager and read it with an ephemeral resource, as the example above does with `aws_secretsmanager_secret_version` (AWS provider 5.77.0 or later). The token then never appears in your plan or state, and your Terraform runner needs no Cloudflare credential. To rotate the token, update the secret: the next apply rotates it in place and zones stay protected.

Without a secrets manager, pass the token in an ephemeral variable and set it with `TF_VAR_cloudflare_api_token`:

```terraform
variable "cloudflare_api_token" {
  type      = string
  ephemeral = true
  sensitive = true
}

resource "shieldswarm_cloudflare_connection" "main" {
  display_name = "Cloudflare"
  api_token    = var.cloudflare_api_token
}
```

### Advanced: creating the token with Terraform

You can create the token with `cloudflare_api_token` instead. This has two costs: the runner needs a Cloudflare credential with **API Tokens: Edit**, which can create tokens with any permission and is effectively account admin, and `cloudflare_api_token.value` is stored in plaintext in your state.

```terraform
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
```

## Keep ShieldSwarm's rules when you manage your WAF with Terraform

ShieldSwarm writes its rules into your Cloudflare zone ruleset, AWS Web ACL and Azure WAF policy's custom rules. Terraform's `cloudflare_ruleset`, `aws_wafv2_web_acl` and `azurerm_web_application_firewall_policy` own the whole rule list, so if you manage those resources with Terraform, each apply deletes ShieldSwarm's rules until ShieldSwarm adds them back. Ignore rule changes on those resources:

```terraform
resource "aws_wafv2_web_acl" "checkout" {
  # ...
  lifecycle {
    ignore_changes = [rule]
  }
}

resource "cloudflare_ruleset" "zone_waf" {
  # ...
  lifecycle {
    ignore_changes = [rules]
  }
}

resource "azurerm_web_application_firewall_policy" "shop" {
  # ...
  lifecycle {
    ignore_changes = [custom_rules]
  }
}
```

## Destroying resources removes protection

Destroying a `shieldswarm_enforcement_point` removes ShieldSwarm's rules from that zone, Web ACL or policy. Destroying a connection disconnects the account and removes ShieldSwarm's rules from every zone, Web ACL or policy it connected. Terraform waits until the teardown finishes; set `timeouts { delete = "..." }` to wait longer.

## Retries and concurrent changes

The provider generates each connection and enforcement point ID before its first request and derives idempotency keys from it, so a retried request replays instead of creating a duplicate. Updates send the version Terraform last read, so a change made in the UI in the meantime fails with a conflict instead of being overwritten; run `terraform apply` again to pick it up.

<!-- schema generated by tfplugindocs -->
## Schema

### Optional

- `api_key` (String, Sensitive) Service account API key. The service account needs only the Enforcement points: Write capability. Defaults to `SHIELDSWARM_API_KEY`.
- `endpoint` (String) ShieldSwarm control plane origin that exchanges the key; HTTPS unless the host is loopback. Defaults to `SHIELDSWARM_ENDPOINT`, then `https://app.shieldswarm.com`. The Data Zone origin comes from the exchange.
- `workspace` (String) Workspace to manage, as `workspaces/{uuid}`. Defaults to `SHIELDSWARM_WORKSPACE`.
