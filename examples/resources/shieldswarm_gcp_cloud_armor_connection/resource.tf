resource "shieldswarm_gcp_cloud_armor_connection" "prod" {
  display_name               = "Cloud Armor prod"
  project_id                 = "example-project"
  workload_identity_provider = "projects/123456789012/locations/global/workloadIdentityPools/shieldswarm/providers/shieldswarm-aws"
  service_account_email      = "shieldswarm-armor@example-project.iam.gserviceaccount.com"
}
