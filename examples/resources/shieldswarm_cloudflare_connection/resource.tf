# The scoped token lives in a secrets manager and is read ephemerally, so it is
# never stored in plan or state. Updating the secret rotates it in place.
ephemeral "aws_secretsmanager_secret_version" "cloudflare" {
  secret_id = "shieldswarm/cloudflare-api-token"
}

resource "shieldswarm_cloudflare_connection" "main" {
  display_name         = "Cloudflare"
  api_token            = ephemeral.aws_secretsmanager_secret_version.cloudflare.secret_string
  alert_centre_enabled = false
}

# Without a secrets manager, pass the token in an ephemeral variable instead,
# set with TF_VAR_cloudflare_api_token:
#
# variable "cloudflare_api_token" {
#   type      = string
#   ephemeral = true
#   sensitive = true
# }
#
# resource "shieldswarm_cloudflare_connection" "main" {
#   display_name = "Cloudflare"
#   api_token    = var.cloudflare_api_token
# }
