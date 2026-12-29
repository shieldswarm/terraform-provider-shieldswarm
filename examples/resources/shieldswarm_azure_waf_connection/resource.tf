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
