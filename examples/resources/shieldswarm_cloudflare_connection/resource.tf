resource "shieldswarm_cloudflare_connection" "main" {
  display_name         = "Cloudflare"
  api_token            = cloudflare_api_token.shieldswarm.value # write-only, never stored in state
  alert_centre_enabled = false
}
