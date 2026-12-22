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

# A Google Cloud Armor security policy, by name. Reference the verification so
# the policy is added only once Google trusts ShieldSwarm.
resource "shieldswarm_enforcement_point" "api" {
  connection_name = shieldswarm_gcp_cloud_armor_connection_verification.prod.connection_name
  resource_id     = google_compute_security_policy.api.name
  nickname        = "api-prod"
}
