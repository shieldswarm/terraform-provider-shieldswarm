# A Cloudflare zone.
resource "shieldswarm_enforcement_point" "www" {
  connection_name = shieldswarm_cloudflare_connection.main.name
  resource_id     = data.cloudflare_zone.www.zone_id
  nickname        = "www-prod"
}

# An AWS WAF Web ACL. Reference the verification, not the connection, so the
# Web ACL is added only once the role is verified.
resource "shieldswarm_enforcement_point" "checkout" {
  connection_name = shieldswarm_aws_waf_connection_verification.prod.connection_name
  resource_id     = aws_wafv2_web_acl.checkout.arn
  nickname        = "checkout-prod"
}

# An Azure Application Gateway WAF policy in the connection's resource group.
# Pass the policy's ID, not the gateway's; Front Door policies are not supported.
resource "shieldswarm_enforcement_point" "shop" {
  connection_name = shieldswarm_azure_waf_connection.shop.name
  resource_id     = azurerm_web_application_firewall_policy.shop.id
  nickname        = "shop-prod"
}
