resource "shieldswarm_gcp_cloud_armor_connection_verification" "prod" {
  connection_name       = shieldswarm_gcp_cloud_armor_connection.prod.name
  service_account_email = module.cloud_armor_access.service_account_email
}
